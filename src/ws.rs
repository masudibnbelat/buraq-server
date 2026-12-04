//! WebSocket relay — `GET /ws?token=<token>`.
//!
//! The server is a postman, never a reader:
//! * Client sends `{"type":"send","to":"<username>","envelope":"<base64>","id":"<client-msg-id>"}`.
//!   `envelope` is the sender's E2EE ciphertext. The server
//!   forwards it verbatim if the recipient is online, otherwise stores it in SQLite
//!   and deletes it once its frame was accepted by the recipient's
//!   socket. It is NEVER logged and NEVER decrypted.
//!   `id` is the client's UUID `client_msg_id` (v1.0.0): the server
//!   records it in `sent_envelopes` (delivery.rs) and answers `sent`
//!   WITHOUT re-forwarding when the same id arrives again — a retry
//!   after a crash or a reconnect can never duplicate the message.
//!   v0.6.0 store-first: EVERY send is stored before the live
//!   attempt, because a dead socket can still sit in the peers map
//!   and swallow a live frame — the stored copy is the only thing
//!   that survives that. A live send that is still unacked after
//!   ~20s gets an FCM push (the recipient's socket must be dead);
//!   an ack deletes the stored copy, so an acked message is never
//!   pushed twice.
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
//!   — EXCEPT a call `offer` to an offline peer, which is held as a
//!   pending call (v0.6.0 push-to-ring, max 30s) and the callee is
//!   woken with a real FCM `call` push, so the closed phone rings
//!   instead of only getting a missed call. The caller is answered
//!   `signal_ringing` and keeps waiting (its 30s timer bounds the
//!   wait). A pending call that expires, or is cancelled / hung up
//!   before the callee connects, becomes a `missed-call` envelope
//!   (the v1.1.14 shape) + missed-call push; a `decline` from the
//!   callee just drops it (the callee's app records its own
//!   missed-call row). Other signal kinds to an offline peer store
//!   nothing.
//!   Signal frames also carry `from_username` (v1.1.14): `from` is
//!   the sender's user id (a UUID), which the client cannot answer
//!   to — the username is what the client routes the answer to.
//! * On connect the server immediately delivers any stored envelopes,
//!   then deletes ONLY the ones whose frame the socket accepted —
//!   anything unsent stays stored for the next connect (v0.2.0: it
//!   used to delete everything on fetch, losing messages whenever
//!   delivery broke mid-list).
//! * `{"type":"ping"}` is answered with `{"type":"pong"}` — the
//!   client heartbeat that keeps the socket (and Render's proxy)
//!   from silently dropping an idle connection.
//!
//! Presence (v0.6.0 follow-up): the server records the last-seen
//! time of EVERY frame from each peer (pings included — the client
//! pings every 25s). A peer with no frame for ~60s is treated as
//! OFFLINE for delivery even if its channel still sits in the peers
//! map: mobile NATs drop idle sockets without a close frame, so
//! `tx.send()` "succeeds" into the void and the call/message never
//! arrives — exactly what happened with both apps open in the inbox.
//! A stale peer found at delivery time has its peers entry removed
//! (same conn_id just looked up, so a fresh reconnect is never
//! clobbered) and the sender takes the offline path: stored envelope
//! + immediate FCM for messages, pending call + `call` FCM +
//! `signal_ringing` for offers. The 20s delayed unacked FCM stays
//! as a backstop for the live path.
//!
//! Frames the server sends:
//!   {"type":"message","from":"<user-id>","envelope":"...","id":"..."}
//!   {"type":"sent"|"queued","id":"..."}   — ack for a send
//!   {"type":"delivered"|"read","id":"...","from":"<reader user-id>","by":"<reader username>"}
//!   {"type":"typing","from":"<user-id>"}
//!   {"type":"signal","from":"<user-id>","from_username":"<username>","payload":{...}}
//!   {"type":"signal_ringing","to":"<username>"} — v0.6.0: an offer
//!   to an offline peer is held as a pending call and the callee is
//!   woken by FCM, so the caller keeps waiting instead of being
//!   told at once that the peer is offline.
//!   {"type":"recovery_warning","message":"..."} — sent on connect when
//!   a recovery is pending on this account (old-device warning).

use base64::{engine::general_purpose::STANDARD, Engine as _};
use crate::{
    db,
    delivery,
    errors::ApiError,
    state::{AppState, PendingCall},
};
use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Query, State,
    },
    response::IntoResponse,
};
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
    // One id per connection (v1.1.26): unregister only removes
    // the peers entry when it still belongs to THIS socket.
    let conn_id = uuid::Uuid::new_v4().to_string();

    // Register this connection so other users' sends can reach it.
    {
        let mut peers = state.peers.lock().await;
        peers.insert(user_id.clone(), (tx, conn_id.clone()));
    }
    // Connecting proves liveness — record it so the presence check
    // does not treat a just-connected peer as stale before its
    // first 25s ping arrives.
    mark_alive(&state, &user_id).await;
    // Connecting is activity — it resets the 30-day inactivity clock.
    {
        let db = state.db.lock().await;
        let _ = db::touch_last_active(&db, &user_id);
    }
    // Presence (v0.6.10): tell every connected socket this user
    // just came online, so an open chat header flips to "Online"
    // at once instead of waiting for a poll.
    {
        let username = {
            let db = state.db.lock().await;
            db::get_user_by_id(&db, &user_id)
                .ok()
                .flatten()
                .map(|u| u.username)
        };
        if let Some(username) = username {
            broadcast_presence(&state, &user_id, &username, true, None).await;
        }
    }
    tracing::info!(user_id = %user_id, "websocket connected");

    // Deliver anything stored while this user was offline, then delete
    // ONLY the envelopes whose frame the socket actually accepted.
    // (Only envelope ids / sender ids are logged — never the ciphertext.)
    // A send error stops the loop WITHOUT deleting the remainder: those
    // rows stay stored and are delivered on the next connect.
    let pending: Vec<db::Envelope> = {
        let db = state.db.lock().await;
        db::take_pending_envelopes(&db, &user_id).unwrap_or_else(|e| {
            tracing::error!(error = %e, "failed to load pending envelopes");
            Vec::new()
        })
    };
    let mut sent_ids: Vec<String> = Vec::new();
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
        sent_ids.push(env.id.clone());
    }
    if !sent_ids.is_empty() {
        let db = state.db.lock().await;
        if let Err(e) = db::delete_envelopes(&db, &sent_ids) {
            tracing::error!(error = %e, "failed to delete delivered envelopes");
        }
    }
    if !pending.is_empty() {
        tracing::info!(
            user_id = %user_id,
            sent = sent_ids.len(),
            total = pending.len(),
            "delivered stored envelopes (unsent ones stay stored)"
        );
    }

    // v0.6.0 push-to-ring: a call offer that arrived while this user
    // was offline waits in the pending-call store (max 30s). A fresh
    // one is forwarded as a live offer frame — same shape as a live
    // offer — so the phone can ring; an expired one becomes a
    // missed call instead of vanishing silently.
    let pending_call = {
        let mut pending_calls = state.pending_calls.lock().await;
        pending_calls.remove(&user_id)
    };
    if let Some(pc) = pending_call {
        if pc.created_at.elapsed() < std::time::Duration::from_secs(30) {
            let frame = json!({
                "type": "signal",
                "from": pc.from_user_id,
                "from_username": pc.from_username,
                "payload": pc.offer_payload,
            })
            .to_string();
            if sender.send(Message::Text(frame)).await.is_err() {
                // Socket died mid-delivery — put the call back so
                // the next connect (or the expiry path) still sees
                // it instead of the call vanishing silently.
                let mut pending_calls = state.pending_calls.lock().await;
                pending_calls.insert(user_id.clone(), pc);
            } else {
                tracing::info!(user_id = %user_id, call_id = %pc.call_id, "forwarded pending call offer on connect");
            }
        } else {
            store_missed_call(
                &state,
                &user_id,
                &pc.from_user_id,
                &pc.from_username,
                pc.is_video,
            )
            .await;
            tracing::info!(user_id = %user_id, "pending call expired — stored as missed call");
        }
    }

    // Deliver any delivered/read receipts that arrived while this
    // user was offline (recorded by delivery.rs), then delete ONLY
    // the ones whose frame the socket actually accepted.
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
    let mut sent_receipts: Vec<(String, String, String)> = Vec::new();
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
        sent_receipts.push((
            envelope_id.clone(),
            by_user_id.clone(),
            kind.clone(),
        ));
    }
    if !sent_receipts.is_empty() {
        let db = state.db.lock().await;
        if let Err(e) = delivery::delete_pending_receipts(&db, &sent_receipts) {
            tracing::error!(error = %e, "failed to delete delivered receipts");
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
    // Presence (v0.6.10): set by the unregister block below when
    // THIS socket owned the peers entry — the user just went
    // offline. Handled after the block (not inside it) because
    // broadcast_presence locks the peers map too.
    let mut went_offline = false;
    {
        let mut peers = state.peers.lock().await;
        // Only unregister when this socket still owns the entry:
        // a newer socket for the same user must keep working.
        let stale = peers
            .get(&user_id)
            .map(|(_, id)| id == &conn_id)
            .unwrap_or(false);
        if stale {
            peers.remove(&user_id);
            // This socket owned the entry, so its heartbeat goes
            // too — a newer socket for the same user keeps its own.
            let mut last_ping = state.last_ping.lock().await;
            last_ping.remove(&user_id);
            went_offline = true;
        }
        // v0.6.6 — HOST DIED, END THE SHARE (grace window): if
        // this user was hosting a screen/camera share and their
        // socket does not come back (app swiped away, process
        // killed), the viewers would otherwise sit on a frozen
        // last frame forever — the host is dead, so no share-bye
        // can ever arrive. After the grace, end their shares
        // server-side: viewers get a share-bye and the session
        // is deleted. A reconnect inside the window (a network
        // blip, a fast app restart) cancels it — the share
        // survives a brief drop.
        // v1.0.7 — AUTO-RECONNECT: the grace is 30 s, not 10 s.
        // A Wi-Fi → mobile-data switch is manual (the user has
        // to turn mobile data on by hand) while the host WS
        // reconnects, so 10 s was too short to survive it.
        // Trade-off: when the host genuinely dies (app killed),
        // viewers now wait up to 30 s for "Share ended" — but
        // they see the honest "Reconnecting…" state meanwhile,
        // and the server's share-bye still ends them.
        if stale {
            let grace_state = state.clone();
            let grace_user = user_id.clone();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                let still_gone = {
                    let peers = grace_state.peers.lock().await;
                    !peers.contains_key(&grace_user)
                };
                if still_gone {
                    crate::share::end_shares_for_host(&grace_state, &grace_user)
                        .await;
                }
            });
        }
    }
    if went_offline {
        // Presence (v0.6.10): record last-seen now and tell every
        // connected socket at once, so open chat headers flip to
        // "Last seen <time>" instead of showing a stale "Online".
        let (username, last_seen) = {
            let db = state.db.lock().await;
            let _ = db::touch_last_seen(&db, &user_id);
            let username = db::get_user_by_id(&db, &user_id)
                .ok()
                .flatten()
                .map(|u| u.username);
            let last_seen = db::get_last_seen(&db, &user_id).ok().flatten();
            (username, last_seen)
        };
        if let Some(username) = username {
            broadcast_presence(&state, &user_id, &username, false, last_seen).await;
        }
    }
    tracing::info!(user_id = %user_id, "websocket disconnected");
}

async fn handle_frame(state: &AppState, from_user_id: &str, text: &str) -> Result<(), ApiError> {
    // Any frame from this socket proves it is alive — mobile NATs
    // silently drop idle sockets, so receipt (not just pings) is
    // what keeps a peer deliverable. A peer actively messaging is
    // obviously alive even between its 25s pings.
    mark_alive(state, from_user_id).await;
    let value: Value =
        serde_json::from_str(text).map_err(|_| ApiError::bad_request("frame is not valid JSON"))?;
    let msg_type = value.get("type").and_then(|v| v.as_str()).unwrap_or("");
    let client_id = value
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    match msg_type {
        "ping" => {
            // Client heartbeat — answered so the client knows the
            // socket is really alive (Render's proxy / mobile NATs
            // silently drop idle sockets otherwise).
            reply(state, from_user_id, &json!({"type": "pong"})).await;
        }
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
                // v0.6.0 store-first: EVERY send is stored before the
                // live attempt. A dead socket can still sit in the
                // peers map — its channel accepts the frame and the
                // send task drops it when the socket write fails —
                // so "live succeeded" never proves delivery. The
                // stored copy survives that, is delivered on the
                // recipient's next connect, and is deleted on ack.
                delivery::store_envelope_dedup(&db, &envelope_id, &to_user_id, from_user_id, envelope)?;
            }
            let frame = json!({
                "type": "message",
                "from": from_user_id,
                "envelope": envelope,
                "id": envelope_id,
            })
            .to_string();
            // Presence-gated live attempt: a peer with no frame for
            // ~60s is treated as offline (its stale peers entry is
            // removed inside) so the sender takes the offline path
            // below — stored envelope + immediate FCM — instead of
            // the frame vanishing into a dead socket.
            let online = send_to_live_peer(state, &to_user_id, frame).await;
            if online {
                reply(state, from_user_id, &json!({"type": "sent", "id": envelope_id})).await;
                // v0.6.0 delayed unacked push: if the envelope is
                // still stored ~20s later the recipient never acked
                // — the socket that accepted the frame must be dead
                // — so push now. An ack in time deletes the stored
                // copy and no push is sent (no double notification).
                // The task owns its own clones; the DB guard is
                // never held across the FCM await.
                let push_state = state.clone();
                let push_envelope_id = envelope_id.clone();
                let push_to_user_id = to_user_id.clone();
                let push_from_user_id = from_user_id.to_string();
                tokio::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(20)).await;
                    let still_stored = {
                        let db = push_state.db.lock().await;
                        db::envelope_exists(&db, &push_envelope_id)
                    };
                    if !still_stored {
                        return;
                    }
                    let (from_username, fcm_token) = {
                        let db = push_state.db.lock().await;
                        let from_username = db::get_user_by_id(&db, &push_from_user_id)
                            .ok()
                            .flatten()
                            .map(|u| u.username)
                            .unwrap_or_default();
                        let fcm_token = delivery::get_fcm_token(&db, &push_to_user_id);
                        (from_username, fcm_token)
                    };
                    let data = vec![
                        ("type".to_string(), "message".to_string()),
                        (
                            "chat_id".to_string(),
                            format!("live-{from_username}"),
                        ),
                        ("from_user".to_string(), from_username.clone()),
                        ("preview".to_string(), "New message".to_string()),
                    ];
                    delivery::try_send_fcm_push(
                        &push_state,
                        fcm_token,
                        &push_to_user_id,
                        "Tabut",
                        "New message",
                        &data,
                    )
                    .await;
                });
            } else {
                // Fetch the sender username + the recipient's FCM
                // token inside the lock — then DROP the guard
                // before the network call. The DB MutexGuard must
                // never be held across an FCM await. The envelope
                // is already stored (store-first above).
                let (from_username, fcm_token) = {
                    let db = state.db.lock().await;
                    let from_username = db::get_user_by_id(&db, from_user_id)
                        .ok()
                        .flatten()
                        .map(|u| u.username)
                        .unwrap_or_default();
                    let fcm_token = delivery::get_fcm_token(&db, &to_user_id);
                    (from_username, fcm_token)
                };
                // Closed-app push (v0.3.0): real FCM HTTP v1 send.
                // `chat_id` is the contract with the app's
                // notification-tap handler ('live-<username>').
                let data = vec![
                    ("type".to_string(), "message".to_string()),
                    (
                        "chat_id".to_string(),
                        format!("live-{from_username}"),
                    ),
                    ("from_user".to_string(), from_username.clone()),
                    ("preview".to_string(), "New message".to_string()),
                ];
                delivery::try_send_fcm_push(
                    state,
                    fcm_token,
                    &to_user_id,
                    "Tabut",
                    "New message",
                    &data,
                )
                .await;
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
            if let Some((tx, _)) = peers.get(&to_user_id) {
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
            // Live relay: `signal` carries Phase 3 call-setup
            // (SDP/ICE) — opaque to the server, like envelopes.
            // EXCEPTION: a call `offer` to an offline peer is held
            // as a pending call (v0.6.0 push-to-ring) and the callee
            // is woken with a real FCM `call` push, so the closed
            // phone rings instead of only getting a missed call.
            let to_username = value
                .get("to")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ApiError::bad_request("frame needs \"to\""))?;
            // v1.1.26: the relayed frame carries `from_username`
            // (looked up from the DB, never trusted from the
            // client) so the callee never depends on the payload's
            // `from` field to know who is calling.
            let from_username = {
                let db = state.db.lock().await;
                db::get_user_by_id(&db, from_user_id)
                    .ok()
                    .flatten()
                    .map(|u| u.username)
                    .unwrap_or_default()
            };
            // BROWSER SHARE VIEWER (v0.6.5): the host app addresses
            // a browser tab as the pseudo-user "web-viewer" — there
            // is no such account, so the username lookup below
            // would 404 and the offer/ICE would die. Forward the
            // frame to the tab watching this room instead (see
            // web_share.rs). The room id is inside the payload.
            if to_username == "web-viewer" {
                let room_id = value
                    .get("payload")
                    .and_then(|p| p.get("room_id"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let frame = json!({
                    "type": "signal",
                    "from": from_user_id,
                    "from_username": from_username,
                    "payload": value.get("payload").cloned().unwrap_or(json!({})),
                })
                .to_string();
                let viewers = state.share_viewers.lock().await;
                if let Some((tx, _)) = viewers.get(room_id) {
                    let _ = tx.send(frame);
                }
                return Ok(());
            }
            let to_user_id = {
                let db = state.db.lock().await;
                db::get_user_by_username(&db, to_username)?
                    .map(|u| u.id)
                    .ok_or_else(|| ApiError::not_found("no such username"))?
            };
            let signal_kind = value
                .get("payload")
                .and_then(|p| p.get("kind"))
                .and_then(|k| k.as_str())
                .unwrap_or("");
            let is_video = value
                .get("payload")
                .and_then(|p| p.get("isVideo"))
                .and_then(|v| v.as_bool())
                .unwrap_or(true);
            if msg_type == "signal" {
                // v0.6.0: `cancel` / `hangup` from the CALLER to a
                // peer with a matching pending call from that caller
                // converts it to a missed call (the callee never got
                // the offer live). The frame is NOT forwarded — the
                // pending call means the peer is offline, and the
                // missed-call envelope + push is the delivery.
                if signal_kind == "cancel" || signal_kind == "hangup" {
                    let pending = {
                        let mut pending_calls = state.pending_calls.lock().await;
                        match pending_calls.get(&to_user_id) {
                            Some(pc) if pc.from_user_id == from_user_id => {
                                pending_calls.remove(&to_user_id)
                            }
                            _ => None,
                        }
                    };
                    if let Some(pc) = pending {
                        store_missed_call(
                            state,
                            &to_user_id,
                            from_user_id,
                            &pc.from_username,
                            pc.is_video,
                        )
                        .await;
                        return Ok(());
                    }
                }
                // `decline` comes from the CALLEE: the pending call
                // is keyed by callee (= this sender). Delete it ONLY
                // — the callee's app records its own missed-call
                // row. The frame still forwards live below so the
                // caller stops ringing.
                if signal_kind == "decline" {
                    let mut pending_calls = state.pending_calls.lock().await;
                    if let Some(pc) = pending_calls.get(from_user_id) {
                        if pc.from_user_id == to_user_id {
                            pending_calls.remove(from_user_id);
                        }
                    }
                }
            }
            let mut frame = json!({ "type": msg_type, "from": from_user_id, "from_username": from_username });
            if msg_type == "signal" {
                if let Some(payload) = value.get("payload") {
                    frame["payload"] = payload.clone();
                }
            }
            // Presence-gated live attempt (same stale-peer rule as
            // "send"): a dead socket must NOT swallow an offer — a
            // stale callee takes the pending-call + FCM path below.
            let live = send_to_live_peer(state, &to_user_id, frame.to_string()).await;
            if msg_type == "signal" && live && signal_kind == "offer" {
                // The live offer supersedes any stored pending call
                // for this callee from this caller (connect race: the
                // peer connected after the offer was stored but
                // before the connect handler took it) — drop it so
                // the callee is never offered the same call twice.
                let mut pending_calls = state.pending_calls.lock().await;
                if let Some(pc) = pending_calls.get(&to_user_id) {
                    if pc.from_user_id == from_user_id {
                        pending_calls.remove(&to_user_id);
                    }
                }
            }
            if msg_type == "signal" && !live && signal_kind == "offer" {
                // v0.6.0 push-to-ring: hold the offer for at most
                // 30s and wake the callee with a real FCM `call`
                // push, so the closed phone rings. Do NOT store a
                // missed-call envelope at offer time — that happens
                // only if the call expires / is cancelled / hung up.
                let call_id = uuid::Uuid::new_v4().to_string();
                // Replace any existing pending call for this callee;
                // a DIFFERENT caller's call is converted to a missed
                // call first so it is not silently lost.
                let replaced = {
                    let mut pending_calls = state.pending_calls.lock().await;
                    let old = pending_calls.insert(
                        to_user_id.clone(),
                        PendingCall {
                            from_user_id: from_user_id.to_string(),
                            from_username: from_username.clone(),
                            is_video,
                            offer_payload: value
                                .get("payload")
                                .cloned()
                                .unwrap_or(json!({})),
                            created_at: std::time::Instant::now(),
                            call_id: call_id.clone(),
                        },
                    );
                    match old {
                        Some(pc) if pc.from_user_id != from_user_id => Some(pc),
                        _ => None,
                    }
                };
                if let Some(pc) = replaced {
                    store_missed_call(
                        state,
                        &to_user_id,
                        &pc.from_user_id,
                        &pc.from_username,
                        pc.is_video,
                    )
                    .await;
                }
                // v0.6.3 — SERVER-SIDE no-answer expiry. Before this,
                // a pending call only became a missed call if the
                // caller sent cancel/hangup or the callee connected
                // after 30s: if the caller's app died mid-wait (or
                // its cancel never arrived), the pending call sat in
                // memory forever and NO missed-call push was ever
                // sent — the callee saw nothing until they reopened
                // the app. This task owns the 30s bound: it removes
                // the pending call ONLY when it is still this exact
                // call (call_id match), so a callee connect, a
                // caller cancel, or a newer call replacing this one
                // all win the race and exactly one path converts it
                // to a missed call — never two.
                {
                    let expiry_state = state.clone();
                    let expiry_to_user_id = to_user_id.clone();
                    let expiry_call_id = call_id.clone();
                    tokio::spawn(async move {
                        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                        let expired = {
                            let mut pending_calls =
                                expiry_state.pending_calls.lock().await;
                            match pending_calls.get(&expiry_to_user_id) {
                                Some(pc) if pc.call_id == expiry_call_id => {
                                    pending_calls.remove(&expiry_to_user_id)
                                }
                                _ => None,
                            }
                        };
                        if let Some(pc) = expired {
                            store_missed_call(
                                &expiry_state,
                                &expiry_to_user_id,
                                &pc.from_user_id,
                                &pc.from_username,
                                pc.is_video,
                            )
                            .await;
                            tracing::info!(
                                user_id = %expiry_to_user_id,
                                call_id = %expiry_call_id,
                                "pending call expired (30s, no answer) — stored as missed call"
                            );
                        }
                    });
                }
                // Fetch the FCM token inside the lock, then DROP the
                // guard before the network call — the DB MutexGuard
                // must never be held across an FCM await.
                let fcm_token = {
                    let db = state.db.lock().await;
                    delivery::get_fcm_token(&db, &to_user_id)
                };
                let data = vec![
                    ("type".to_string(), "call".to_string()),
                    ("from_user".to_string(), from_username.clone()),
                    ("is_video".to_string(), is_video.to_string()),
                    ("call_id".to_string(), call_id.clone()),
                    (
                        "chat_id".to_string(),
                        format!("live-{from_username}"),
                    ),
                ];
                delivery::try_send_fcm_push(
                    state,
                    fcm_token,
                    &to_user_id,
                    if is_video {
                        "Incoming video call"
                    } else {
                        "Incoming voice call"
                    },
                    &format!("{from_username} is calling…"),
                    &data,
                )
                .await;
                // The caller keeps waiting (its 30s timer bounds the
                // wait) — the callee's app wakes on the push and
                // connects to pick the offer up. `signal_offline`
                // (v0.4.2) is gone: it ended the call at once.
                reply(
                    state,
                    from_user_id,
                    &json!({"type": "signal_ringing", "to": to_username}),
                )
                .await;
                tracing::info!(
                    to_user_id = %to_user_id,
                    is_video,
                    call_id = %call_id,
                    "stored pending call for offline peer (push-to-ring)"
                );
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

/// Store a missed-call envelope + missed-call FCM push for a call
/// that never reached the callee (v0.6.0 push-to-ring). Shared by
/// the cancel/hangup path, the connect-expiry path and the
/// pending-call replace path, so a missed call is never silently
/// lost. The envelope shape is the contract with the v1.1.7 app:
/// base64(json {"from", "kind": "missed-call", "text", "is_video"}).
/// The caller username comes from the DB (never trust client
/// 'from'). The DB guard is dropped before the FCM await.
async fn store_missed_call(
    state: &AppState,
    to_user_id: &str,
    from_user_id: &str,
    caller_username: &str,
    is_video: bool,
) {
    let inner = json!({
        "from": caller_username,
        "kind": "missed-call",
        "text": if is_video { "Missed video call" } else { "Missed voice call" },
        "is_video": is_video,
    });
    let envelope = STANDARD.encode(inner.to_string());
    let missed_id = uuid::Uuid::new_v4().to_string();
    // Store the envelope and fetch the FCM token inside the lock,
    // then DROP the guard before the network call — the DB
    // MutexGuard must never be held across an FCM await.
    let fcm_token = {
        let db = state.db.lock().await;
        let _ = delivery::store_envelope_dedup(
            &db, &missed_id, to_user_id, from_user_id, &envelope,
        );
        delivery::get_fcm_token(&db, to_user_id)
    };
    let data = vec![
        ("type".to_string(), "missed_call".to_string()),
        ("from_user".to_string(), caller_username.to_string()),
        ("is_video".to_string(), is_video.to_string()),
        (
            "chat_id".to_string(),
            format!("live-{caller_username}"),
        ),
    ];
    delivery::try_send_fcm_push(
        state,
        fcm_token,
        to_user_id,
        "Tabut",
        if is_video {
            "Missed video call"
        } else {
            "Missed voice call"
        },
        &data,
    )
    .await;
}

/// A peer is treated as offline for delivery when no frame has been
/// received from it for this long. The client pings every 25s, so
/// 60s allows two missed beats plus margin before the server stops
/// trusting the socket. (The client itself force-reconnects after
/// 60s of silence, so the two sides agree on the threshold.)
const STALE_AFTER: std::time::Duration = std::time::Duration::from_secs(60);

/// Record that this user is alive right now (any received frame
/// proves the socket is live — pings included).
async fn mark_alive(state: &AppState, user_id: &str) {
    let mut last_ping = state.last_ping.lock().await;
    last_ping.insert(user_id.to_string(), std::time::Instant::now());
}

/// Presence (v0.6.10): is this user online RIGHT NOW — a socket in
/// the peers map that has been heard from within STALE_AFTER.
/// Same freshness rule as delivery, so the chat header and the
/// delivery path never disagree about a peer.
pub async fn is_peer_online(state: &AppState, user_id: &str) -> bool {
    if !state.peers.lock().await.contains_key(user_id) {
        return false;
    }
    let last_ping = state.last_ping.lock().await;
    match last_ping.get(user_id) {
        Some(t) => t.elapsed() <= STALE_AFTER,
        None => false,
    }
}

/// Presence (v0.6.10): broadcast one user's online/offline change
/// to every connected socket, so an open chat header flips at once
/// instead of waiting for a poll. Best effort — a dead channel is
/// skipped, never an error. The frame shape is
/// {"type":"presence","from":"<user-id>","username":"<name>",
///  "online":bool,"last_seen_at":<unix>|null}.
async fn broadcast_presence(
    state: &AppState,
    user_id: &str,
    username: &str,
    online: bool,
    last_seen_at: Option<i64>,
) {
    let frame = json!({
        "type": "presence",
        "from": user_id,
        "username": username,
        "online": online,
        "last_seen_at": last_seen_at,
    })
    .to_string();
    let senders: Vec<mpsc::UnboundedSender<String>> = {
        let peers = state.peers.lock().await;
        peers.values().map(|(tx, _)| tx.clone()).collect()
    };
    for tx in senders {
        let _ = tx.send(frame.clone());
    }
}

/// Try a live delivery to one peer. Returns true only when the frame
/// was accepted by a socket that has been heard from recently. A
/// peer whose last frame is older than STALE_AFTER is treated as
/// offline: its peers entry is removed and false is returned so the
/// caller takes the offline path (stored envelope + immediate FCM
/// for messages, pending call + call FCM for offers).
///
/// Staleness is checked while the peers lock is held, so a
/// reconnect cannot register a fresh socket between the check and
/// the removal — the entry removed is the one just looked up, and
/// its heartbeat is cleared with it.
async fn send_to_live_peer(state: &AppState, to_user_id: &str, frame: String) -> bool {
    let mut peers = state.peers.lock().await;
    let (tx, conn_id) = match peers.get(to_user_id) {
        Some((tx, conn_id)) => (tx.clone(), conn_id.clone()),
        None => return false,
    };
    let stale = {
        let last_ping = state.last_ping.lock().await;
        match last_ping.get(to_user_id) {
            Some(t) => t.elapsed() > STALE_AFTER,
            // No heartbeat ever recorded — never trust the entry.
            None => true,
        }
    };
    if stale {
        peers.remove(to_user_id);
        let mut last_ping = state.last_ping.lock().await;
        last_ping.remove(to_user_id);
        tracing::info!(
            user_id = %to_user_id,
            conn_id = %conn_id,
            "removing stale peer (no frame for 60s) — treating as offline"
        );
        return false;
    }
    tx.send(frame).is_ok()
}

/// Send a small server frame back to one connected user (best effort).
async fn reply(state: &AppState, user_id: &str, frame: &Value) {
    let peers = state.peers.lock().await;
    if let Some((tx, _)) = peers.get(user_id) {
        let _ = tx.send(frame.to_string());
    }
}
