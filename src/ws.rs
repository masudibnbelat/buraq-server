//! WebSocket relay — `GET /ws?token=<token>`.
//!
//! The server is a postman, never a reader:
//! * Client sends `{"type":"send","to":"<username>","envelope":"<base64>","id":"<client-msg-id>"}`.
//!   `envelope` is the sender's E2EE ciphertext. The server forwards it
//!   verbatim if the recipient is online, otherwise stores it in SQLite
//!   and deletes it on delivery. It is NEVER logged and NEVER decrypted.
//!   `id` is the client's UUID `client_msg_id` (v1.0.0): the server
//!   records it in `sent_envelopes` (delivery.rs) and answers `sent`
//!   WITHOUT re-forwarding when the same id arrives again — a retry
//!   after a crash or a reconnect can never duplicate the message.
//! * Client sends `{"type":"ack","id":"<envelope-id>"}` after receiving
//!   an envelope — the stored copy (if any) is deleted.
//! * Client sends `{"type":"delivered","id":"...","to":"<sender username>"}`
//!   when an envelope reaches its device, and `{"type":"read",...}`
//!   when the chat is opened. The server forwards each to the
//!   original sender (live, or recorded for their next connect) so
//!   the sender's ticks are real — never synthesised.
//! * `{"type":"typing","to":"<username>"}` and
//!   `{"type":"signal","to":"<username>","payload":{...}}` (call
//!   setup SDP/ICE for Phase 3) are forwarded live-only, never stored
//!   — EXCEPT a call `offer` to an offline peer, which is stored as
//!   a `missed-call` envelope (v1.1.14) so the peer sees it on their
//!   next connect instead of the call vanishing silently.
//!   Signal frames also carry `from_username` (v1.1.14): `from` is
//!   the sender's user id (a UUID), which the client cannot answer
//!   to — the username is what the client routes the answer to.
//! * On connect the server immediately delivers any stored envelopes,
//!   then deletes them.
//!
//! Frames the server sends:
//!   {"type":"message","from":"<user-id>","envelope":"...","id":"..."}
//!   {"type":"sent"|"queued","id":"..."}   — ack for a send
//!   {"type":"delivered"|"read","id":"...","from":"<reader user-id>","by":"<reader username>"}
//!   {"type":"typing","from":"<user-id>"}
//!   {"type":"signal","from":"<user-id>","from_username":"<username>","payload":{...}}
//!   {"type":"recovery_warning","message":"..."} — sent on connect when
//!   a recovery is pending on this account (old-device warning).

use crate::{db, delivery, errors::ApiError, state::AppState};
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Query, State,
    },
    response::IntoResponse,
};
use base64::Engine as _;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::collections::HashMap;
use tokio::sync::mpsc;

pub async fn ws_handler(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<impl IntoResponse, ApiError> {
    let token = params
        .get("token")
        .cloned()
        .ok_or_else(|| ApiError::unauthorized("missing token — pass ?token=<token>"))?;
    let user_id = crate::auth::verify_token(&state.config.token_secret, &token)?;
    Ok(ws.on_upgrade(move |socket| handle_socket(socket, state, user_id)))
}

async fn handle_socket(socket: WebSocket, state: AppState, user_id: String) {
    let (mut sender, mut receiver) = socket.split();
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();

    // Register this connection so other users' sends can reach it.
    {
        let mut peers = state.peers.lock().await;
        peers.insert(user_id.clone(), tx);
    }
    // Connecting is activity — it resets the 30-day inactivity clock.
    {
        let db = state.db.lock().await;
        let _ = db::touch_last_active(&db, &user_id);
    }
    tracing::info!(user_id = %user_id, "websocket connected");

    // Deliver anything stored while this user was offline, then delete it.
    // (Only envelope ids / sender ids are logged — never the ciphertext.)
    let pending: Vec<db::Envelope> = {
        let db = state.db.lock().await;
        db::take_pending_envelopes(&db, &user_id).unwrap_or_else(|e| {
            tracing::error!(error = %e, "failed to load pending envelopes");
            Vec::new()
        })
    };
    for env in &pending {
        let frame = json!({
            "type": "message",
            "from": env.from_user_id,
            "envelope": env.envelope,
            "id": env.id,
        })
        .to_string();
        if sender.send(Message::Text(frame)).await.is_err() {
            break;
        }
    }
    if !pending.is_empty() {
        tracing::info!(user_id = %user_id, count = pending.len(), "delivered stored envelopes");
    }

    // Deliver any delivered/read receipts that arrived while this
    // user was offline (recorded by delivery.rs), then delete them.
    // The client must already know the sender username for the
    // `by` field — it is looked up here, not trusted from the wire.
    let pending_receipts: Vec<(String, String, String)> = {
        let db = state.db.lock().await;
        let _ = delivery::ensure_delivery_tables(&db);
        delivery::take_pending_receipts(&db, &user_id).unwrap_or_else(|e| {
            tracing::error!(error = %e, "failed to load pending receipts");
            Vec::new()
        })
    };
    for (envelope_id, by_user_id, kind) in &pending_receipts {
        let by_username = {
            let db = state.db.lock().await;
            db::get_user_by_id(&db, by_user_id)
                .ok()
                .flatten()
                .map(|u| u.username)
                .unwrap_or_default()
        };
        let frame = json!({
            "type": kind,
            "id": envelope_id,
            "from": by_user_id,
            "by": by_username,
        })
        .to_string();
        if sender.send(Message::Text(frame)).await.is_err() {
            break;
        }
    }

    // Warn about a pending recovery (old-device warning, plan page 8).
    {
        let db = state.db.lock().await;
        if let Ok(Some(rec)) = db::get_open_recovery(&db, &user_id) {
            let frame = json!({
                "type": "recovery_warning",
                "status": rec.status,
                "message": "A password recovery is pending on this account. If that was not you, cancel it from Settings.",
            })
            .to_string();
            let _ = sender.send(Message::Text(frame)).await;
        }
    }

    // Pump server->client frames from the channel.
    let mut send_task = tokio::spawn(async move {
        while let Some(frame) = rx.recv().await {
            if sender.send(Message::Text(frame)).await.is_err() {
                break;
            }
        }
    });

    // Handle client->server frames.
    let state2 = state.clone();
    let user_id2 = user_id.clone();
    let mut recv_task = tokio::spawn(async move {
        while let Some(Ok(msg)) = receiver.next().await {
            let text = match msg {
                Message::Text(t) => t,
                Message::Close(_) => break,
                _ => continue, // Binary / Ping / Pong: ignore (axum answers pings).
            };
            if let Err(e) = handle_frame(&state2, &user_id2, &text).await {
                tracing::warn!(user_id = %user_id2, error = %e, "bad websocket frame");
            }
        }
    });

    // End when either direction closes, then unregister.
    tokio::select! {
        _ = &mut send_task => recv_task.abort(),
        _ = &mut recv_task => send_task.abort(),
    }
    {
        let mut peers = state.peers.lock().await;
        peers.remove(&user_id);
    }
    tracing::info!(user_id = %user_id, "websocket disconnected");
}

async fn handle_frame(state: &AppState, from_user_id: &str, text: &str) -> Result<(), ApiError> {
    let value: Value =
        serde_json::from_str(text).map_err(|_| ApiError::bad_request("frame is not valid JSON"))?;
    let msg_type = value.get("type").and_then(|v| v.as_str()).unwrap_or("");
    let client_id = value
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    match msg_type {
        "send" => {
            let to_username = value
                .get("to")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ApiError::bad_request("send needs \"to\""))?;
            let envelope = value
                .get("envelope")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ApiError::bad_request("send needs \"envelope\""))?;
            if envelope.len() > 1024 * 1024 {
                return Err(ApiError::bad_request("envelope too large (max 1 MB)"));
            }
            // v1.0.0: `id` is the client's UUID `client_msg_id`.
            // A retry of the same id (offline flush, reconnect
            // replay) is answered `sent` and NOT re-forwarded or
            // re-stored — the recipient never sees a duplicate.
            let envelope_id = if client_id.is_empty() {
                uuid::Uuid::new_v4().to_string()
            } else {
                client_id.clone()
            };
            // Resolve recipient username -> user id (exact match only).
            let to_user_id = {
                let db = state.db.lock().await;
                db::get_user_by_username(&db, to_username)?
                    .map(|u| u.id)
                    .ok_or_else(|| ApiError::not_found("no such username"))?
            };
            {
                let db = state.db.lock().await;
                if delivery::already_seen(&db, &envelope_id) {
                    reply(state, from_user_id, &json!({"type": "sent", "id": envelope_id})).await;
                    return Ok(());
                }
                delivery::record_sent(&db, &envelope_id, &to_user_id, from_user_id)?;
            }
            let frame = json!({
                "type": "message",
                "from": from_user_id,
                "envelope": envelope,
                "id": envelope_id,
            })
            .to_string();
            let online = {
                let peers = state.peers.lock().await;
                match peers.get(&to_user_id) {
                    Some(tx) => tx.send(frame).is_ok(),
                    None => false,
                }
            };
            if online {
                reply(state, from_user_id, &json!({"type": "sent", "id": envelope_id})).await;
            } else {
                let db = state.db.lock().await;
                delivery::store_envelope_dedup(&db, &envelope_id, &to_user_id, from_user_id, envelope)?;
                reply(state, from_user_id, &json!({"type": "queued", "id": envelope_id})).await;
            }
        }
        "delivered" | "read" => {
            // Real receipt for the ORIGINAL sender: the client sends
            // the sender's username in `to`, the server resolves it
            // to a user id (never trusts a client-supplied id) and
            // forwards {"type": kind, "id", "from": <reader id>,
            // "by": <reader username>}. Recorded too, so an offline
            // sender still gets the tick on their next connect.
            // `read` also implies `delivered` — the client shows the
            // higher of the two, so no second frame is needed.
            let to_username = value
                .get("to")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ApiError::bad_request("receipt needs \"to\""))?;
            if client_id.is_empty() {
                return Err(ApiError::bad_request("receipt needs \"id\""));
            }
            let (to_user_id, by_username) = {
                let db = state.db.lock().await;
                let to_user_id = db::get_user_by_username(&db, to_username)?
                    .map(|u| u.id)
                    .ok_or_else(|| ApiError::not_found("no such username"))?;
                let by_username = db::get_user_by_id(&db, from_user_id)?
                    .map(|u| u.username)
                    .unwrap_or_default();
                (to_user_id, by_username)
            };
            {
                let db = state.db.lock().await;
                delivery::record_receipt(&db, &client_id, from_user_id, msg_type)?;
            }
            let frame = json!({
                "type": msg_type,
                "id": client_id,
                "from": from_user_id,
                "by": by_username,
            })
            .to_string();
            let peers = state.peers.lock().await;
            if let Some(tx) = peers.get(&to_user_id) {
                let _ = tx.send(frame);
            }
        }
        "ack" => {
            // Recipient confirms receipt — drop any stored copy.
            if !client_id.is_empty() {
                let db = state.db.lock().await;
                db::delete_envelope(&db, &client_id)?;
            }
        }
        "typing" | "signal" => {
            // Live-only relay, never stored — except a call `offer`
            // to an offline peer (missed call, stored below).
            // `signal` carries Phase 3 call-setup (SDP/ICE) — opaque
            // to the server, like envelopes.
            let to_username = value
                .get("to")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ApiError::bad_request("frame needs \"to\""))?;
            let to_user_id = {
                let db = state.db.lock().await;
                db::get_user_by_username(&db, to_username)?
                    .map(|u| u.id)
                    .ok_or_else(|| ApiError::not_found("no such username"))?
            };
            // The sender's username, looked up here (never trusted
            // from the wire). The client MUST answer to this name:
            // `from` is the sender's user id (a UUID) and answering
            // to a UUID never reaches anyone — that was the v1.1.13
            // "call never connects / accept does nothing" bug.
            let from_username = {
                let db = state.db.lock().await;
                db::get_user_by_id(&db, from_user_id)
                    .ok()
                    .flatten()
                    .map(|u| u.username)
                    .unwrap_or_default()
            };
            let mut frame = json!({
                "type": msg_type,
                "from": from_user_id,
                "from_username": from_username,
            });
            if msg_type == "signal" {
                if let Some(payload) = value.get("payload") {
                    frame["payload"] = payload.clone();
                }
            }
            let online = {
                let peers = state.peers.lock().await;
                match peers.get(&to_user_id) {
                    Some(tx) => tx.send(frame.to_string()).is_ok(),
                    None => false,
                }
            };
            // Missed call (v1.1.14): an offer to an offline peer
            // used to vanish silently — no ring, no missed-call row.
            // Store it as a `missed-call` envelope; the peer's app
            // picks it up on its next connect and shows the row.
            if msg_type == "signal" && !online {
                let payload = value.get("payload");
                let is_offer = payload
                    .and_then(|p| p.get("kind"))
                    .and_then(|k| k.as_str())
                    == Some("offer");
                if is_offer {
                    let is_video = payload
                        .and_then(|p| p.get("isVideo"))
                        .and_then(|v| v.as_bool())
                        .unwrap_or(true);
                    let label = if is_video {
                        "Missed video call"
                    } else {
                        "Missed voice call"
                    };
                    let envelope_json = json!({
                        "from": from_username,
                        "kind": "missed-call",
                        "text": label,
                    })
                    .to_string();
                    let envelope = base64::Engine::encode(
                        &base64::engine::general_purpose::STANDARD,
                        envelope_json.as_bytes(),
                    );
                    let id = uuid::Uuid::new_v4().to_string();
                    let db = state.db.lock().await;
                    let _ = delivery::store_envelope_dedup(
                        &db,
                        &id,
                        &to_user_id,
                        from_user_id,
                        &envelope,
                    );
                    // OFFLINE-SIGNAL REPLY (v0.4.2): the caller is
                    // waiting on an answer that will never come —
                    // tell it at once that the peer is offline, so
                    // the call screen can stop ringing and show
                    // "offline" instead of hanging. Best-effort via
                    // reply(): the sender is connected by definition
                    // (it just sent this frame). The missed-call
                    // envelope above is unchanged.
                    reply(
                        state,
                        from_user_id,
                        &json!({"type": "signal_offline", "to": to_username}),
                    )
                    .await;
                }
            }
        }
        _ => {
            reply(
                state,
                from_user_id,
                &json!({"type": "error", "message": "unknown frame type"}),
            )
            .await;
        }
    }
    Ok(())
}

/// Send a small server frame back to one connected user (best effort).
async fn reply(state: &AppState, user_id: &str, frame: &Value) {
    let peers = state.peers.lock().await;
    if let Some(tx) = peers.get(user_id) {
        let _ = tx.send(frame.to_string());
    }
}
