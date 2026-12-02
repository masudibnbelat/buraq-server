//! Share sessions: short-lived Screen / Camera Share rooms.
//!
//! A share is NOT a call and NOT a stored message. The server only
//! mints and validates the room: it never sees SDP, ICE, or video
//! (those ride the live WebSocket `signal` relay, opaque to the
//! server, exactly like calls — see ws.rs).
//!
//!   POST /share/create   (authed) — host creates a session. With a
//!     real `viewer_username` it is for ONE invited peer only;
//!     with `viewer_username` empty or "*" it is an OPEN LINK
//!     session — anyone logged in with the link can join (the
//!     inbox 3-dot menu share). Returns {room_id, password, kind,
//!     viewer_username, expires_at}. The password is shown to the
//!     host once, inside the share link; only its Argon2id hash is
//!     stored. NO time expiry (v1.1.14): the link works until the
//!     host stops sharing (revoke), however long that is.
//!   POST /share/join     (authed) — viewer proves the password.
//!     Checks the hash, the expiry, the revoked flag, AND that the
//!     caller is the invited peer (or anyone, for open sessions).
//!     Returns {room_id, kind, host_username, expires_at} — the
//!     host name is how the viewer's app knows who to signal.
//!   POST /share/revoke   (authed, host only) — kills the session at
//!     once, so a saved link dies the moment sharing stops.
//!
//! Table + DDL live here (not db.rs — that file is owned by the
//! coordinator this phase). main.rs must call
//! `share::init_share_tables(&conn)` once at startup and add the
//! three routes (exact patch in the Phase 3 report).

use crate::{
    auth,
    db,
    errors::ApiError,
    handlers::require_auth,
    state::AppState,
};
use axum::{
    extract::{Query, State},
    http::HeaderMap,
    Json,
};
use rand::{distributions::Alphanumeric, Rng};
use rusqlite::{params, Connection};
use serde::Deserialize;
use serde_json::json;
use std::{collections::HashMap, time::Duration};

/// No time expiry (v1.1.14): a share link must work until the host
/// stops sharing — there is no time limit any more.
/// "never" — the session still dies the moment the host stops
/// (revoke deletes the row) and the janitor still cleans up rows
/// whose host account is gone.
pub const SHARE_TTL_SECS: i64 = 10 * 365 * 24 * 60 * 60; // 10 years
const ROOM_ID_LEN: usize = 12;
const PASSWORD_LEN: usize = 8;

pub fn init_share_tables(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS share_sessions (
             room_id TEXT PRIMARY KEY,
             host_user_id TEXT NOT NULL,
             viewer_username TEXT NOT NULL,
             password_hash TEXT NOT NULL,
             kind TEXT NOT NULL,
             created_at INTEGER NOT NULL,
             expires_at INTEGER NOT NULL,
             revoked INTEGER NOT NULL DEFAULT 0
         );
         CREATE INDEX IF NOT EXISTS idx_share_host ON share_sessions(host_user_id);",
    )?;
    Ok(())
}

fn random_token(len: usize) -> String {
    rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(len)
        .map(char::from)
        .collect()
}

#[derive(Deserialize)]
pub struct CreateShareReq {
    pub viewer_username: String,
    /// "screen" or "camera".
    pub kind: String,
}

pub async fn create_share(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<CreateShareReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let host_user_id = require_auth(&state, &headers, &query)?;
    if !state
        .limiter
        .allow(&format!("share-create:{host_user_id}"), 10, Duration::from_secs(3600))
    {
        return Err(ApiError::too_many_requests(
            "too many share sessions — try again later",
        ));
    }
    let kind = req.kind.trim().to_lowercase();
    if kind != "screen" && kind != "camera" {
        return Err(ApiError::bad_request("kind must be \"screen\" or \"camera\""));
    }
    let viewer_username = req.viewer_username.trim().to_lowercase();
    // Open link session: empty or "*" means anyone with the link
    // can join — no invited peer to validate. Stored as "*".
    let open_link = viewer_username.is_empty() || viewer_username == "*";
    let viewer_username = if open_link {
        "*".to_string()
    } else {
        viewer_username
    };
    let db = state.db.lock().await;
    if !open_link {
        auth::validate_username(&viewer_username)?;
        let viewer = db::get_user_by_username(&db, &viewer_username)?
            .ok_or_else(|| ApiError::not_found("no such username"))?;
        if viewer.id == host_user_id {
            return Err(ApiError::bad_request("you cannot share with yourself"));
        }
    }
    let room_id = random_token(ROOM_ID_LEN);
    let password = random_token(PASSWORD_LEN);
    let password_hash = auth::hash_secret(&password)?;
    let now = chrono::Utc::now().timestamp();
    db.execute(
        "INSERT INTO share_sessions (room_id, host_user_id, viewer_username, password_hash, kind, created_at, expires_at, revoked)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0)",
        params![room_id, host_user_id, viewer_username, password_hash, kind, now, now + SHARE_TTL_SECS],
    )?;
    db::touch_last_active(&db, &host_user_id)?;
    tracing::info!(room_id = %room_id, kind = %kind, "share session created");
    // DB BACKUP (v0.6.4): the share session lives in signal.db, and
    // the DB is backed up on register / hourly / shutdown only — a
    // session created after the last backup was LOST on any Render
    // restart/redeploy, so the link 404'd as "invalid or expired"
    // even though the TTL is 10 years. Back up at once, like
    // register does (fire-and-forget; never blocks the response).
    tokio::spawn(crate::backup::backup_now(state.clone()));
    Ok(Json(json!({
        "room_id": room_id,
        "password": password,
        "kind": kind,
        "viewer_username": viewer_username,
        "expires_at": now + SHARE_TTL_SECS,
    })))
}

#[derive(Deserialize)]
pub struct JoinShareReq {
    pub room_id: String,
    pub password: String,
}

pub async fn join_share(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<JoinShareReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    if !state
        .limiter
        .allow(&format!("share-join:{}", req.room_id), 10, Duration::from_secs(600))
    {
        return Err(ApiError::too_many_requests(
            "too many join attempts — try again later",
        ));
    }
    let db = state.db.lock().await;
    let row: Option<(String, String, String, String, i64, i64)> = db
        .query_row(
            "SELECT host_user_id, viewer_username, password_hash, kind, expires_at, revoked
             FROM share_sessions WHERE room_id = ?1",
            params![req.room_id.trim()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )
        .ok();
    let (host_user_id, viewer_username, password_hash, kind, expires_at, revoked) =
        match row {
            Some(v) => v,
            // Generic answer — do not confirm or deny the room.
            None => return Err(ApiError::not_found("share link is invalid or expired")),
        };
    let me = db::get_user_by_id(&db, &user_id)?
        .ok_or_else(|| ApiError::unauthorized("unknown user — log in again"))?;
    let now = chrono::Utc::now().timestamp();
    // Open link session ("*"): any logged-in user may join — except
    // the host themself, who has nothing to watch. One-peer
    // sessions still require the invited username.
    let allowed = if viewer_username == "*" {
        user_id != host_user_id
    } else {
        me.username == viewer_username
    };
    if revoked != 0 || now >= expires_at || !allowed {
        return Err(ApiError::not_found("share link is invalid or expired"));
    }
    if !auth::verify_secret(req.password.trim(), &password_hash) {
        return Err(ApiError::unauthorized("wrong share password"));
    }
    let host = db::get_user_by_id(&db, &host_user_id)?
        .ok_or_else(|| ApiError::not_found("share link is invalid or expired"))?;
    db::touch_last_active(&db, &user_id)?;
    Ok(Json(json!({
        "room_id": req.room_id.trim(),
        "kind": kind,
        "host_username": host.username,
        "expires_at": expires_at,
    })))
}

#[derive(Deserialize)]
pub struct RevokeShareReq {
    pub room_id: String,
}

pub async fn revoke_share(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<RevokeShareReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    let db = state.db.lock().await;
    let changed = db.execute(
        "DELETE FROM share_sessions WHERE room_id = ?1 AND host_user_id = ?2",
        params![req.room_id.trim(), user_id],
    )?;
    if changed == 0 {
        return Err(ApiError::not_found("no such share session"));
    }
    tracing::info!(room_id = %req.room_id, "share session revoked");
    Ok(Json(json!({ "status": "revoked" })))
}

/// Janitor helper (call from main.rs next to cleanup_stale): drop
/// expired sessions, and sessions whose host account is gone.
pub fn cleanup_expired_shares(conn: &Connection) -> Result<usize, rusqlite::Error> {
    let now = chrono::Utc::now().timestamp();
    let n = conn.execute(
        "DELETE FROM share_sessions WHERE expires_at < ?1
         OR host_user_id NOT IN (SELECT id FROM users)",
        params![now],
    )?;
    Ok(n)
}
