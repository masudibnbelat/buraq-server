//! Browser share viewer (v0.6.5): watch a screen/camera/microphone
//! share in ANY browser — no Buraq app install needed for the viewer.
//!
//! The user asked for a link that can be pasted into Chrome (or any
//! browser, phone or desktop) and just plays. The old link was
//! `buraq://share/<room>?pwd=<pwd>`, which only the app understood.
//! The new link is `https://<server>/share/<room>?p=<pwd>`.
//!
//! How it works, without a second protocol:
//! * `GET /share/:roomId` serves the self-contained viewer page
//!   (src/share_viewer.html, no build step, no npm). It fetches
//!   `/share/info` to validate the link, then opens
//!   `GET /share/ws?room=<room>&pwd=<pwd>`.
//! * The browser socket is ANONYMOUS — it has no Buraq account and
//!   no /ws token, so it cannot use the normal peers map. The
//!   server validates the room password (Argon2id hash, same as
//!   /share/join) and registers the tab in
//!   `AppState.share_viewers` keyed by room id.
//! * The server forwards a `share-join` to the HOST app over the
//!   host's normal /ws socket as soon as the tab connects, with
//!   from/from_username "web-viewer". The host offers exactly as
//!   it does for an app viewer (ShareService._onSignal
//!   'share-join' -> _offerToViewer). The host addresses its
//!   offer/ICE/bye to the pseudo-user "web-viewer"; ws.rs
//!   intercepts that name and forwards the frame to the tab
//!   instead of resolving a username (there is no such account).
//! * The tab's answer/ICE ride its own /share/ws socket back to
//!   the host the same way. The page is receive-only: it never
//!   sends audio or video, never asks for mic/camera.
//! * Revoke still kills everything at once: the host's Stop sends
//!   `share-bye` to "web-viewer", ws.rs forwards it, and the tab
//!   shows "Share ended". A tab closing sends `share-bye` (with
//!   viewer_kind "web") to the host so the host frees its
//!   PeerConnection for the next viewer WITHOUT revoking the
//!   session — the link stays live until the host presses Stop.
//! * One browser viewer per room at a time; a new tab replaces the
//!   old one. The password in the URL is the only credential —
//!   the same 8-char secret the app link already carried — and
//!   /share/info never returns it, only the kind + host name.

use crate::{
    auth,
    db,
    errors::ApiError,
    state::AppState,
};
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Path, Query, State,
    },
    response::{Html, IntoResponse},
    Json,
};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::{collections::HashMap, time::Duration};
use tokio::sync::mpsc;

/// The viewer page. The room id comes from the URL path; the page
/// itself reads the password from `?p=` and validates via
/// /share/info before it opens the signalling socket.
pub async fn share_page(Path(_room_id): Path<String>) -> Html<&'static str> {
    Html(include_str!("share_viewer.html"))
}

/// One validated share session: what the viewer page and the
/// browser socket both need, without ever returning the password.
#[derive(Clone)]
struct ShareSessionInfo {
    room_id: String,
    host_user_id: String,
    kind: String,
    expires_at: i64,
}

/// Validate a room + password against the stored Argon2id hash.
/// Same checks as share::join_share (revoked / expired / wrong
/// password) with the same generic "invalid or expired" answer —
/// the page must not learn whether the room exists.
async fn lookup_share(
    state: &AppState,
    room: &str,
    password: &str,
) -> Result<ShareSessionInfo, ApiError> {
    let row: Option<(String, String, String, i64, i64)> = {
        let db = state.db.lock().await;
        db.query_row(
            "SELECT host_user_id, password_hash, kind, expires_at, revoked
             FROM share_sessions WHERE room_id = ?1",
            rusqlite::params![room.trim()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .ok()
    };
    let (host_user_id, password_hash, kind, expires_at, revoked) = match row {
        Some(v) => v,
        None => return Err(ApiError::not_found("share link is invalid or expired")),
    };
    let now = chrono::Utc::now().timestamp();
    if revoked != 0 || now >= expires_at {
        return Err(ApiError::not_found("share link is invalid or expired"));
    }
    if !auth::verify_secret(password.trim(), &password_hash) {
        return Err(ApiError::unauthorized("wrong share password"));
    }
    Ok(ShareSessionInfo {
        room_id: room.trim().to_string(),
        host_user_id,
        kind,
        expires_at,
    })
}

/// Public, no-login: validate the link and tell the viewer page
/// what it is watching (screen vs camera vs microphone, host name). The password
/// is the credential; a wrong one gets the generic 404.
pub async fn share_info(
    State(state): State<AppState>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<Value>, ApiError> {
    let room = query.get("room").cloned().unwrap_or_default();
    let password = query
        .get("pwd")
        .cloned()
        .or_else(|| query.get("p").cloned())
        .unwrap_or_default();
    if !state
        .limiter
        .allow(&format!("share-info:{room}"), 30, Duration::from_secs(600))
    {
        return Err(ApiError::too_many_requests(
            "too many attempts — try again later",
        ));
    }
    let info = lookup_share(&state, &room, &password).await?;
    let host_username = {
        let db = state.db.lock().await;
        db::get_user_by_id(&db, &info.host_user_id)?
            .map(|u| u.username)
            .unwrap_or_default()
    };
    Ok(Json(json!({
        "room_id": info.room_id,
        "kind": info.kind,
        "host_username": host_username,
        "expires_at": info.expires_at,
    })))
}

/// Anonymous browser signalling socket. Validated the same way as
/// /share/info; a bad link never gets an upgrade.
pub async fn share_ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    Query(query): Query<HashMap<String, String>>,
) -> Result<impl IntoResponse, ApiError> {
    let room = query.get("room").cloned().unwrap_or_default();
    let password = query
        .get("pwd")
        .cloned()
        .or_else(|| query.get("p").cloned())
        .unwrap_or_default();
    let info = lookup_share(&state, &room, &password).await?;
    Ok(ws.on_upgrade(move |socket| handle_share_ws(socket, state, info)))
}

/// Send one signal frame to the host app over its normal /ws
/// socket, addressed from the pseudo-user "web-viewer".
async fn forward_to_host(state: &AppState, host_user_id: &str, payload: Value) {
    let frame = json!({
        "type": "signal",
        "from": "web-viewer",
        "from_username": "web-viewer",
        "payload": payload,
    })
    .to_string();
    let peers = state.peers.lock().await;
    if let Some((tx, _)) = peers.get(host_user_id) {
        let _ = tx.send(frame);
    }
}

async fn handle_share_ws(socket: WebSocket, state: AppState, info: ShareSessionInfo) {
    let (mut sender, mut receiver) = socket.split();
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    let conn_id = uuid::Uuid::new_v4().to_string();
    {
        let mut viewers = state.share_viewers.lock().await;
        // One browser viewer per room: a new tab replaces the old
        // one (the old tab's channel just stops delivering).
        viewers.insert(info.room_id.clone(), (tx, conn_id.clone()));
    }
    // The host offers as soon as it hears this — the tab itself
    // never sends a join frame (a second join would make the host
    // offer twice, and a failed second offer ends the share).
    forward_to_host(
        &state,
        &info.host_user_id,
        json!({
            "kind": "share-join",
            "room_id": info.room_id,
            "from": "web-viewer",
        }),
    )
    .await;

    let mut send_task = tokio::spawn(async move {
        while let Some(frame) = rx.recv().await {
            if sender.send(Message::Text(frame)).await.is_err() {
                break;
            }
        }
    });

    let state2 = state.clone();
    let host_user_id = info.host_user_id.clone();
    let room_id = info.room_id.clone();
    let mut recv_task = tokio::spawn(async move {
        while let Some(Ok(msg)) = receiver.next().await {
            let text = match msg {
                Message::Text(t) => t,
                Message::Close(_) => break,
                _ => continue,
            };
            let value: Value = match serde_json::from_str(&text) {
                Ok(v) => v,
                Err(_) => continue,
            };
            if value.get("type").and_then(|v| v.as_str()) != Some("signal") {
                continue;
            }
            let payload = match value.get("payload") {
                Some(p) => p.clone(),
                None => continue,
            };
            // The tab's answer / ICE / bye go straight to the host
            // app, which handles them exactly like an app viewer's
            // (share-answer / share-ice / share-bye in
            // ShareService._onSignal).
            forward_to_host(&state2, &host_user_id, payload).await;
        }
    });

    tokio::select! {
        _ = &mut send_task => recv_task.abort(),
        _ = &mut recv_task => send_task.abort(),
    }
    {
        let mut viewers = state.share_viewers.lock().await;
        let stale = viewers
            .get(&room_id)
            .map(|(_, id)| id == &conn_id)
            .unwrap_or(false);
        if stale {
            viewers.remove(&room_id);
        }
    }
    // Tab closed: free the host's PeerConnection for the next
    // viewer. viewer_kind "web" is what stops the host revoking
    // the session here — the link stays live until Stop.
    forward_to_host(
        &state,
        &info.host_user_id,
        json!({
            "kind": "share-bye",
            "room_id": info.room_id,
            "from": "web-viewer",
            "viewer_kind": "web",
        }),
    )
    .await;
    tracing::info!(room_id = %info.room_id, "browser share viewer disconnected");
}
