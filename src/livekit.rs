//! LiveKit share tokens (v1.1.2): the app's screen / camera share
//! now rides LiveKit Cloud (an SFU) instead of peer-to-peer WebRTC.
//!
//! Why the move: P2P ICE kept failing mobile-data ↔ Wi-Fi (CGNAT
//! needs a working TURN relay), and the P2P stack was the flaky
//! part of the share. With an SFU both phones connect to LiveKit
//! and LiveKit forwards the media — no direct P2P path is needed.
//!
//! Privacy, by design:
//! * This server NEVER sees media. It only mints short-lived
//!   LiveKit access tokens (HS256 JWT, official `livekit-api`
//!   crate) for callers who prove the share password.
//! * The API secret NEVER leaves this server: it lives in the
//!   LIVEKIT_API_SECRET env var (Render dashboard, never in the
//!   app, never in git). The app only ever receives the minted
//!   token, which expires after 24h.
//! * E2EE: the app derives the shared E2EE key from the share
//!   password itself (`livekit_client` E2EEOptions.sharedKey), so
//!   even LiveKit Cloud cannot decrypt the media. This server
//!   never sees the key — it only checks the password hash.
//! * No recording is ever requested (no Egress calls anywhere).
//!
//!   POST /livekit/share-token (authed, app) — {room_id, password}.
//!     Validates exactly like /share/join, except the HOST is also
//!     allowed (the host needs a token to publish). Returns
//!     {url, token, room, host_username, kind} where `room` is the
//!     LiveKit room name (`share_<room_id>`) and `url` is the
//!     LiveKit Cloud WebSocket URL from LIVEKIT_URL.
//!   GET /livekit/web-token?room=&p= (no auth, browser viewer) —
//!     same password check as /share/info (the password in the link
//!     is the only credential). Returns the same shape; the
//!     identity is a random `web-<8>` id.
//!
//! If the three LIVEKIT_* env vars are not set, both endpoints
//! answer 503 "livekit is not configured" — the app then shows
//! that message instead of a cryptic connection failure.

use crate::{
    auth,
    db,
    errors::ApiError,
    handlers::require_auth,
    state::AppState,
};
use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use livekit_api::access_token::{AccessToken, VideoGrants};
use rand::{distributions::Alphanumeric, Rng};
use rusqlite::params;
use serde::Deserialize;
use serde_json::json;
use std::{collections::HashMap, time::Duration};

/// LiveKit room names are namespaced per share so they can never
/// collide with anything else (calls stay peer-to-peer, they are
/// not on LiveKit).
fn livekit_room_name(room_id: &str) -> String {
    format!("share_{room_id}")
}

fn random_token(len: usize) -> String {
    rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(len)
        .map(char::from)
        .collect()
}

struct LiveKitConfig {
    url: String,
    api_key: String,
    api_secret: String,
}

fn livekit_config() -> Option<LiveKitConfig> {
    let url = std::env::var("LIVEKIT_URL").ok()?;
    let api_key = std::env::var("LIVEKIT_API_KEY").ok()?;
    let api_secret = std::env::var("LIVEKIT_API_SECRET").ok()?;
    if url.trim().is_empty() || api_key.trim().is_empty() || api_secret.trim().is_empty() {
        return None;
    }
    Some(LiveKitConfig {
        url: url.trim().to_string(),
        api_key: api_key.trim().to_string(),
        api_secret: api_secret.trim().to_string(),
    })
}

fn livekit_config_or_503() -> Result<LiveKitConfig, ApiError> {
    livekit_config().ok_or_else(|| {
        ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "livekit is not configured on this server — set LIVEKIT_URL, LIVEKIT_API_KEY and LIVEKIT_API_SECRET",
        )
    })
}

/// Mint a 24h token for one participant in one share room.
/// Shares can run long (a screen share left on for hours), so the
/// token lives longer than LiveKit's 6h default — it still dies
/// with the share, because the room empties when the host leaves.
fn mint_token(
    cfg: &LiveKitConfig,
    room: &str,
    identity: &str,
    name: &str,
) -> Result<String, ApiError> {
    AccessToken::with_api_key(&cfg.api_key, &cfg.api_secret)
        .with_identity(identity)
        .with_name(name)
        .with_grants(VideoGrants {
            room_join: true,
            room: room.to_string(),
            can_publish: true,
            can_subscribe: true,
            can_publish_data: true,
            ..Default::default()
        })
        .with_ttl(Duration::from_secs(24 * 3600))
        .to_jwt()
        .map_err(|e| ApiError::internal(format!("livekit token failed: {e}")))
}

struct ShareRow {
    host_user_id: String,
    viewer_username: String,
    password_hash: String,
    kind: String,
    expires_at: i64,
    revoked: i64,
}

/// Row lookup + revoked / expired / password checks, shared by
/// both token endpoints. The `allowed` rule differs per caller and
/// is applied by the caller — the app token allows the host too,
/// the web token does not check who the viewer is at all (same as
/// /share/info: the password in the link is the credential).
async fn lookup_share_row(
    state: &AppState,
    room_id: &str,
    password: &str,
) -> Result<ShareRow, ApiError> {
    let row: Option<(String, String, String, String, i64, i64)> = {
        let db = state.db.lock().await;
        db.query_row(
            "SELECT host_user_id, viewer_username, password_hash, kind, expires_at, revoked
             FROM share_sessions WHERE room_id = ?1",
            params![room_id.trim()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .ok()
    };
    let (host_user_id, viewer_username, password_hash, kind, expires_at, revoked) =
        match row {
            Some(v) => v,
            // Generic answer — do not confirm or deny the room.
            None => return Err(ApiError::not_found("share link is invalid or expired")),
        };
    let now = chrono::Utc::now().timestamp();
    if revoked != 0 || now >= expires_at {
        return Err(ApiError::not_found("share link is invalid or expired"));
    }
    if !auth::verify_secret(password.trim(), &password_hash) {
        return Err(ApiError::unauthorized("wrong share password"));
    }
    Ok(ShareRow {
        host_user_id,
        viewer_username,
        password_hash,
        kind,
        expires_at,
        revoked,
    })
}

#[derive(Deserialize)]
pub struct ShareTokenReq {
    pub room_id: String,
    pub password: String,
}

pub async fn share_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<ShareTokenReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let cfg = livekit_config_or_503()?;
    let user_id = require_auth(&state, &headers, &query)?;
    if !state.limiter.allow(
        &format!("livekit-token:{}", req.room_id),
        10,
        Duration::from_secs(600),
    ) {
        return Err(ApiError::too_many_requests(
            "too many token requests — try again later",
        ));
    }
    let row = lookup_share_row(&state, &req.room_id, &req.password).await?;
    let db = state.db.lock().await;
    let me = db::get_user_by_id(&db, &user_id)?
        .ok_or_else(|| ApiError::unauthorized("unknown user — log in again"))?;
    // Host may publish; open-link sessions allow any logged-in
    // user except the host; one-peer sessions require the invited
    // username. Same rule as /share/join, plus the host.
    let allowed = user_id == row.host_user_id
        || (row.viewer_username == "*" && user_id != row.host_user_id)
        || me.username == row.viewer_username;
    if !allowed {
        return Err(ApiError::not_found("share link is invalid or expired"));
    }
    let host = db::get_user_by_id(&db, &row.host_user_id)?
        .ok_or_else(|| ApiError::not_found("share link is invalid or expired"))?;
    drop(db);
    // v0.6.6: remember WHO is watching this room, so a Stop
    // (revoke) or a dead host socket can END their screen — the
    // server pushes share-bye to these viewers on revoke. The
    // host themself is not a viewer.
    if user_id != row.host_user_id {
        let mut viewers = state.share_app_viewers.lock().await;
        let list = viewers
            .entry(req.room_id.trim().to_string())
            .or_default();
        if !list.contains(&user_id) {
            list.push(user_id.clone());
        }
    }
    let room = livekit_room_name(req.room_id.trim());
    let token = mint_token(&cfg, &room, &me.username, &me.username)?;
    Ok(Json(json!({
        "url": cfg.url,
        "token": token,
        "room": room,
        "host_username": host.username,
        "kind": row.kind,
    })))
}

pub async fn web_share_token(
    State(state): State<AppState>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let cfg = livekit_config_or_503()?;
    let room = query.get("room").cloned().unwrap_or_default();
    let password = query
        .get("pwd")
        .cloned()
        .or_else(|| query.get("p").cloned())
        .unwrap_or_default();
    if !state
        .limiter
        .allow(&format!("livekit-web-token:{room}"), 10, Duration::from_secs(600))
    {
        return Err(ApiError::too_many_requests(
            "too many token requests — try again later",
        ));
    }
    let row = lookup_share_row(&state, &room, &password).await?;
    let host_username = {
        let db = state.db.lock().await;
        db::get_user_by_id(&db, &row.host_user_id)?
            .map(|u| u.username)
            .unwrap_or_default()
    };
    let identity = format!("web-{}", random_token(8));
    let livekit_room = livekit_room_name(room.trim());
    let token = mint_token(&cfg, &livekit_room, &identity, "Web viewer")?;
    Ok(Json(json!({
        "url": cfg.url,
        "token": token,
        "room": livekit_room,
        "host_username": host_username,
        "kind": row.kind,
    })))
}
