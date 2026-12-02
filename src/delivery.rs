//! Delivery, dedup and read receipts (Phase 1, v1.0.0).
//!
//! Everything in this file is new in v1.0.0 and lives here — NOT in
//! handlers.rs / db.rs / main.rs — so the coordinator can wire it in
//! with a small patch (see the Phase 1 report for the exact text).
//!
//! Tables (created lazily by [`ensure_delivery_tables`], so an
//! existing database upgrades itself on the next connection):
//! * `sent_envelopes` — every `client_msg_id` the server has ever
//!   accepted, with sender + recipient. A retry that re-sends the
//!   same id (offline queue flush after a crash, reconnect replay)
//!   is answered `sent` again WITHOUT re-forwarding or re-storing
//!   the envelope — the recipient never sees a duplicate.
//! * `delivery_receipts` — (envelope_id, user_id, kind) rows for
//!   `delivered` / `read` receipts, so a receipt is never lost if
//!   the sender is offline when it arrives (they are re-sent on
//!   their next connect — see `take_pending_receipts`).
//! * `fcm_tokens` — one FCM device token per user (latest wins).
//!   Used ONLY by [`try_send_fcm_push`].
//!
//! FCM — REAL SEND (v0.3.0, see [`crate::fcm`] + [`try_send_fcm_push`]):
//! a message/call to an offline peer is pushed through FCM HTTP v1
//! (service-account OAuth2, `android.priority: HIGH`) when the env
//! vars are set. Env vars: `FCM_PROJECT_ID` (optional — falls back
//! to the `project_id` inside the service-account JSON) and
//! `FCM_SERVICE_ACCOUNT_JSON` (the whole service-account JSON as one
//! env var; secret, never committed). Without them the outcome is
//! `FcmOutcome::NotConfigured` and nothing is sent. A push that
//! comes back UNREGISTERED (HTTP 404/410) means the device token is
//! dead — the stored token row is deleted so it stops failing
//! forever. v0.6.0 push-to-ring: a call offer to an offline peer is
//! held as a pending call and woken with a `call` push, so the
//! closed phone rings and picks the offer up on connect (see
//! ws.rs) — the missed-call push is only the fallback when the
//! call expires or is cancelled before the callee connects.

use crate::{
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
use rusqlite::{params, Connection};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;

// ---------------------------------------------------------------------------
// Tables
// ---------------------------------------------------------------------------

/// CREATE TABLE IF NOT EXISTS for the three tables above. Idempotent
/// — safe to call on every connection / receipt.
pub fn ensure_delivery_tables(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS sent_envelopes (
             client_msg_id TEXT PRIMARY KEY,
             to_user_id TEXT NOT NULL,
             from_user_id TEXT NOT NULL,
             created_at INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS delivery_receipts (
             envelope_id TEXT NOT NULL,
             user_id TEXT NOT NULL,
             kind TEXT NOT NULL,
             created_at INTEGER NOT NULL,
             PRIMARY KEY (envelope_id, user_id, kind)
         );
         CREATE TABLE IF NOT EXISTS fcm_tokens (
             user_id TEXT PRIMARY KEY,
             token TEXT NOT NULL,
             updated_at INTEGER NOT NULL
         );",
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Dedup (client_msg_id)
// ---------------------------------------------------------------------------

/// True when this client message id was already accepted (forwarded
/// live or stored offline). Callers must answer `sent` and do
/// nothing else.
pub fn already_seen(conn: &Connection, client_msg_id: &str) -> bool {
    if client_msg_id.is_empty() {
        return false;
    }
    let _ = ensure_delivery_tables(conn);
    let n: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sent_envelopes WHERE client_msg_id = ?1",
            params![client_msg_id],
            |row| row.get(0),
        )
        .unwrap_or(0);
    n > 0
}

/// Record a client message id as accepted. INSERT OR IGNORE so a
/// concurrent retry cannot error.
pub fn record_sent(
    conn: &Connection,
    client_msg_id: &str,
    to_user_id: &str,
    from_user_id: &str,
) -> Result<(), rusqlite::Error> {
    let _ = ensure_delivery_tables(conn);
    conn.execute(
        "INSERT OR IGNORE INTO sent_envelopes
         (client_msg_id, to_user_id, from_user_id, created_at)
         VALUES (?1, ?2, ?3, ?4)",
        params![
            client_msg_id,
            to_user_id,
            from_user_id,
            chrono::Utc::now().timestamp()
        ],
    )?;
    Ok(())
}

/// Store an offline envelope, deduped: returns Ok(false) — and
/// stores nothing — when the id was already seen. The caller then
/// just replies `sent`/`queued` for the original.
pub fn store_envelope_dedup(
    conn: &Connection,
    id: &str,
    to_user_id: &str,
    from_user_id: &str,
    envelope: &str,
) -> Result<bool, rusqlite::Error> {
    if already_seen(conn, id) {
        return Ok(false);
    }
    record_sent(conn, id, to_user_id, from_user_id)?;
    db::store_envelope(conn, id, to_user_id, from_user_id, envelope)?;
    Ok(true)
}

// ---------------------------------------------------------------------------
// Receipts (delivered / read)
// ---------------------------------------------------------------------------

/// Record a delivered/read receipt (idempotent — same receipt twice
/// is one row). The sender picks pending receipts up on connect.
pub fn record_receipt(
    conn: &Connection,
    envelope_id: &str,
    by_user_id: &str,
    kind: &str,
) -> Result<(), rusqlite::Error> {
    let _ = ensure_delivery_tables(conn);
    conn.execute(
        "INSERT OR IGNORE INTO delivery_receipts
         (envelope_id, user_id, kind, created_at) VALUES (?1, ?2, ?3, ?4)",
        params![envelope_id, by_user_id, kind, chrono::Utc::now().timestamp()],
    )?;
    Ok(())
}

/// Receipts waiting for a user (they were offline when the receipt
/// arrived). Fetch ONLY — nothing is deleted here. The caller MUST
/// delete exactly the receipts it actually sent (see
/// [`delete_pending_receipts`]); deleting on fetch lost every receipt
/// after the first failed send.
pub fn take_pending_receipts(
    conn: &Connection,
    user_id: &str,
) -> Result<Vec<(String, String, String)>, rusqlite::Error> {
    // (envelope_id, by_user_id, kind)
    let _ = ensure_delivery_tables(conn);
    let mut stmt = conn.prepare(
        "SELECT envelope_id, user_id, kind FROM delivery_receipts
         WHERE user_id != ?1
         AND envelope_id IN (SELECT client_msg_id FROM sent_envelopes
                             WHERE from_user_id = ?1)
         ORDER BY created_at ASC",
    )?;
    let rows = stmt
        .query_map(params![user_id], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Delete exactly the given pending receipts — call only for receipts
/// whose frame was actually accepted by the socket. Anything not
/// listed stays stored for the next connect.
pub fn delete_pending_receipts(
    conn: &Connection,
    receipts: &[(String, String, String)],
) -> Result<(), rusqlite::Error> {
    let _ = ensure_delivery_tables(conn);
    for (envelope_id, by_user_id, kind) in receipts {
        conn.execute(
            "DELETE FROM delivery_receipts
             WHERE envelope_id = ?1 AND user_id = ?2 AND kind = ?3",
            params![envelope_id, by_user_id, kind],
        )?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// FCM tokens + (stub) push
// ---------------------------------------------------------------------------

pub fn set_fcm_token(
    conn: &Connection,
    user_id: &str,
    token: &str,
) -> Result<(), rusqlite::Error> {
    let _ = ensure_delivery_tables(conn);
    conn.execute(
        "INSERT INTO fcm_tokens (user_id, token, updated_at)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(user_id) DO UPDATE SET token = ?2, updated_at = ?3",
        params![user_id, token, chrono::Utc::now().timestamp()],
    )?;
    Ok(())
}

pub fn get_fcm_token(conn: &Connection, user_id: &str) -> Option<String> {
    let _ = ensure_delivery_tables(conn);
    conn.query_row(
        "SELECT token FROM fcm_tokens WHERE user_id = ?1",
        params![user_id],
        |row| row.get(0),
    )
    .ok()
}

pub fn delete_fcm_token(conn: &Connection, user_id: &str) -> Result<(), rusqlite::Error> {
    let _ = ensure_delivery_tables(conn);
    conn.execute(
        "DELETE FROM fcm_tokens WHERE user_id = ?1",
        params![user_id],
    )?;
    Ok(())
}

/// Outcome of a push attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FcmOutcome {
    /// FCM credentials env vars are not set — nothing was sent.
    NotConfigured,
    /// No token stored for this user — nothing to send to.
    NoToken,
    /// FCM accepted the message (HTTP 2xx).
    Sent,
    /// The send failed (no access token, network error, FCM 4xx/5xx,
    /// or the token was dead and has just been deleted).
    Failed,
}

/// Send a real FCM HTTP v1 push (v0.3.0).
///
/// `token` is the recipient's device token, fetched by the caller
/// with [`get_fcm_token`] BEFORE this call — it is deliberately NOT
/// taken as a `&Connection` here: the caller must drop the DB
/// `MutexGuard` before awaiting this function, because the DB lock
/// must never be held across a network call. Callers (ws.rs) fetch
/// the token inside the lock block, drop the guard, then await this.
///
/// On `InvalidToken` (UNREGISTERED / 404 / 410) the stored token
/// row is deleted here, so a dead token stops failing forever.
/// Callers must treat `NotConfigured` / `NoToken` / `Failed` as
/// "the user was NOT notified" — never as a delivery.
pub async fn try_send_fcm_push(
    state: &AppState,
    token: Option<String>,
    to_user_id: &str,
    title: &str,
    body: &str,
    data: &[(String, String)],
) -> FcmOutcome {
    let token = match token {
        Some(t) if !t.trim().is_empty() => t,
        _ => {
            // v0.6.3: this used to return silently — when a user
            // gets no push at all, the Render log showed nothing.
            // A missing token means the app never registered one
            // (first registration needs one app-open after login).
            tracing::warn!(
                to_user_id = %to_user_id,
                "FCM: no token stored for user — push NOT sent (app must open once after login to register its token)"
            );
            return FcmOutcome::NoToken;
        }
    };
    let creds = match crate::fcm::load_service_account() {
        Ok(c) => c,
        Err(e) => {
            tracing::warn!(
                "FCM not configured ({e}) — push NOT sent (set FCM_SERVICE_ACCOUNT_JSON)"
            );
            return FcmOutcome::NotConfigured;
        }
    };
    let project = crate::fcm::project_id(&creds);
    if project.trim().is_empty() {
        tracing::warn!("FCM project id is empty — push NOT sent");
        return FcmOutcome::NotConfigured;
    }
    match state
        .fcm
        .send_message(&project, &creds, &token, title, body, data)
        .await
    {
        crate::fcm::FcmSend::Sent => {
            tracing::info!(to_user_id = %to_user_id, title = %title, "FCM push sent");
            FcmOutcome::Sent
        }
        crate::fcm::FcmSend::InvalidToken => {
            tracing::warn!(
                to_user_id = %to_user_id,
                "FCM token is dead (UNREGISTERED) — deleting stored token"
            );
            // Brief re-lock AFTER the network call, only to delete.
            let db = state.db.lock().await;
            let _ = delete_fcm_token(&db, to_user_id);
            FcmOutcome::Failed
        }
        crate::fcm::FcmSend::Failed => FcmOutcome::Failed,
    }
}

// ---------------------------------------------------------------------------
// HTTP handlers — wire these in main.rs (coordinator patch):
//   .route("/users/me/fcm-token", post(delivery::set_fcm_token_handler))
//   .route("/receipts", post(delivery::receipt_handler))
//   and add `mod delivery;` next to the other `mod` lines.
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct FcmTokenReq {
    pub fcm_token: String,
}

/// POST /users/me/fcm-token {"fcm_token": "..."} — store (or
/// replace) this device's FCM token. Requires a Firebase project +
/// google-services.json on the client first (see NotificationService
/// in the Flutter app). Returns {"ok": true}.
pub async fn set_fcm_token_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<FcmTokenReq>,
) -> Result<Json<Value>, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    let token = req.fcm_token.trim().to_string();
    if token.is_empty() || token.len() > 4096 {
        return Err(ApiError::bad_request("fcm_token is required"));
    }
    let db = state.db.lock().await;
    set_fcm_token(&db, &user_id, &token)
        .map_err(|_| ApiError::internal("could not store fcm token"))?;
    db::touch_last_active(&db, &user_id)?;
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
pub struct ReceiptReq {
    /// Client message id (UUID) of the original message.
    pub id: String,
    /// "delivered" | "read".
    pub kind: String,
    /// Username of the original sender (the receipt goes to them).
    pub to: String,
}

/// POST /receipts {"id": "...", "kind": "delivered"|"read", "to":
/// "<sender username>"} — REST fallback for receipts when the
/// sender's WebSocket is down (the Flutter app uses this only when
/// its socket is down; the WS `delivered` / `read` frames are the
/// primary path). Forwards live when the sender is online, records
/// it for their next connect when they are not. Returns
/// {"ok": true, "live": bool}.
pub async fn receipt_handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<ReceiptReq>,
) -> Result<Json<Value>, ApiError> {
    let reader_id = require_auth(&state, &headers, &query)?;
    if req.id.trim().is_empty()
        || (req.kind != "delivered" && req.kind != "read")
    {
        return Err(ApiError::bad_request(
            "receipt needs an id and kind delivered|read",
        ));
    }
    let (to_user_id, reader_username) = {
        let db = state.db.lock().await;
        let to_user_id = db::get_user_by_username(&db, &req.to)?
            .map(|u| u.id)
            .ok_or_else(|| ApiError::not_found("no such username"))?;
        let reader_username = db::get_user_by_id(&db, &reader_id)?
            .map(|u| u.username)
            .unwrap_or_default();
        (to_user_id, reader_username)
    };
    {
        let db = state.db.lock().await;
        record_receipt(&db, &req.id, &reader_id, &req.kind)
            .map_err(|_| ApiError::internal("could not record receipt"))?;
    }
    let frame = json!({
        "type": req.kind,
        "id": req.id,
        "from": reader_id,
        "by": reader_username,
    })
    .to_string();
    let live = {
        let peers = state.peers.lock().await;
        match peers.get(&to_user_id) {
            Some((tx, _)) => tx.send(frame).is_ok(),
            None => false,
        }
    };
    Ok(Json(json!({ "ok": true, "live": live })))
}
