//! Recovery-words recovery (v1.0.3): the ONE recovery credential.
//! The user chooses 1-3 words at registration (or later, in
//! Settings); the SAME words reset the account password AND prove
//! the Black Hole "Forgot PIN" (via handlers::recovery_verify_words).
//! The old 12-word phrase is gone as a credential — it is never
//! generated, never returned, never verified.
//!
//!   POST /recovery/secret/set      (authed) — set/change my words.
//!     Body {recovery_words, password}: the words are normalised
//!     (lowercase, single spaces) and only their Argon2id hash is
//!     stored in users.recovery_secret_hash — the words themselves
//!     are never stored, never logged, never returned. The account
//!     password must be supplied as confirmation, and the call is
//!     rate-limited 5/hour per user.
//!   POST /recovery/secret/confirm  (public) — {username,
//!     recovery_words, new_password}. On a match the new password
//!     is staged: it takes effect 24h AFTER confirmation (same
//!     recovery_requests row, same RECOVERY_DELAY_SECS), the old
//!     password still works until then, and a logged-in device
//!     can cancel it at POST /recovery/cancel.
//!   GET  /recovery/words/status    (authed) — {"set": bool}.
//!
//! Migration: old accounts have recovery_secret_hash NULL — no
//! words set. Every forgot flow must then say plainly to set the
//! words in Settings first; there is no fallback credential.
//! main.rs must call `recovery::init_recovery_secret_column(&conn)`
//! once at startup and add the routes. No change to db.rs is needed:
//! the new column is added here, and the existing db:: recovery
//! helpers are reused.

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
use rusqlite::{params, Connection};
use serde::Deserialize;
use serde_json::json;
use std::{collections::HashMap, time::Duration};

/// Migration for databases created before secrets existed: adding
/// an existing column errors, so the error is ignored on purpose
/// (same pattern as db.rs).
pub fn init_recovery_secret_column(conn: &Connection) -> Result<(), rusqlite::Error> {
    let _ = conn.execute(
        "ALTER TABLE users ADD COLUMN recovery_secret_hash TEXT",
        [],
    );
    Ok(())
}

#[derive(Deserialize)]
pub struct SetSecretReq {
    pub recovery_words: String,
    /// The account password, as confirmation that the owner —
    /// not just a stolen token — is setting the words. Required:
    /// at registration the app sends the password just typed.
    pub password: String,
}

pub async fn set_secret(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<SetSecretReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    if !state.limiter.allow(
        &format!("recovery-words-set:{user_id}"),
        5,
        Duration::from_secs(3600),
    ) {
        return Err(ApiError::too_many_requests(
            "too many recovery-words changes — try again later",
        ));
    }
    let words = auth::normalize_recovery_words(&req.recovery_words);
    auth::validate_recovery_words(&words)?;
    let db = state.db.lock().await;
    let user = db::get_user_by_id(&db, &user_id)?
        .ok_or_else(|| ApiError::unauthorized("unknown user — log in again"))?;
    if !auth::verify_secret(&req.password, &user.password_hash) {
        return Err(ApiError::unauthorized("wrong password"));
    }
    let hash = auth::hash_secret(&words)?;
    let changed = db.execute(
        "UPDATE users SET recovery_secret_hash = ?1 WHERE id = ?2",
        params![hash, user_id],
    )?;
    if changed == 0 {
        return Err(ApiError::unauthorized("unknown user — log in again"));
    }
    db::touch_last_active(&db, &user_id)?;
    Ok(Json(json!({ "status": "saved" })))
}

/// Whether this account has recovery words set (Settings shows
/// "Set" vs "Not set" from this — the words are never returned).
pub async fn words_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    let db = state.db.lock().await;
    let set = db::get_recovery_words_hash(&db, &user_id)?.is_some();
    Ok(Json(json!({ "set": set })))
}

#[derive(Deserialize)]
pub struct ConfirmSecretReq {
    pub username: String,
    pub recovery_words: String,
    pub new_password: String,
}

pub async fn confirm_secret(
    State(state): State<AppState>,
    Json(req): Json<ConfirmSecretReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if !state.limiter.allow(
        &format!("recovery-secret:{}", req.username.trim().to_lowercase()),
        5,
        Duration::from_secs(3600),
    ) {
        return Err(ApiError::too_many_requests(
            "too many recovery attempts — try again later",
        ));
    }
    auth::validate_password(&req.new_password)?;
    let db = state.db.lock().await;
    let user = db::get_user_by_username(&db, req.username.trim())?
        .ok_or_else(|| ApiError::not_found("no recovery words set for this account"))?;
    let stored = match &db::get_recovery_words_hash(&db, &user.id)? {
        Some(h) => h.clone(),
        // No words on this account — there is no fallback
        // credential. The user must set words in Settings first
        // (from a logged-in device).
        None => {
            return Err(ApiError::not_found(
                "no recovery words set for this account — set your recovery words in Settings first",
            ))
        }
    };
    let words = auth::normalize_recovery_words(&req.recovery_words);
    if !auth::verify_secret(&words, &stored) {
        return Err(ApiError::unauthorized("wrong recovery words"));
    }
    // Reuse the open request if one exists, else start one — then
    // confirm it with the same 24h delay.
    let rec_id = match db::get_open_recovery(&db, &user.id)? {
        Some(rec) if rec.status == "pending" => rec.id,
        Some(_) => {
            return Err(ApiError::bad_request(
                "a recovery is already confirmed for this account",
            ))
        }
        None => {
            let id = uuid::Uuid::new_v4().to_string();
            db::create_recovery_request(&db, &id, &user.id)?;
            id
        }
    };
    let effective_at = chrono::Utc::now().timestamp() + db::RECOVERY_DELAY_SECS;
    let new_hash = auth::hash_secret(&req.new_password)?;
    db::confirm_recovery(&db, &rec_id, &new_hash, effective_at)?;
    tracing::info!(username = %user.username, "words recovery confirmed — new password effective in 24h");
    Ok(Json(json!({
        "status": "confirmed",
        "username": user.username,
        "effective_at": effective_at,
        "message": "Recovery words correct. The new password takes effect 24 hours from now. Your old password still works until then, and you can cancel this recovery from a logged-in device.",
    })))
}
