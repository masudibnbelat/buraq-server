//! Secret-based recovery: username + a secret word/number set at
//! registration, as an ADDITION to the 12-word phrase — never a
//! replacement. The phrase flow (handlers::recovery_start /
//! recovery_confirm) is untouched.
//!
//!   POST /recovery/secret/set      (authed) — set/change my secret.
//!     Body {secret} (4-64 chars). Only its Argon2id hash is stored
//!     in users.recovery_secret_hash — the secret itself is never
//!     stored, never logged, never returned.
//!   POST /recovery/secret/confirm  (public) — {username, secret,
//!     new_password}. On a match the new password is staged exactly
//!     like the phrase flow: it takes effect 24h AFTER confirmation
//!     (same recovery_requests row, same RECOVERY_DELAY_SECS), the
//!     old password still works until then, and a logged-in device
//!     can cancel it at POST /recovery/cancel.
//!
//! Migration: old accounts have recovery_secret_hash NULL — they
//! keep phrase recovery only, and the secret is optional until set.
//! main.rs must call `recovery::init_recovery_secret_column(&conn)`
//! once at startup and add the two routes (exact patch in the
//! Phase 3 report). No change to db.rs is needed: the new column is
//! added here, and the existing db:: recovery helpers are reused.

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
    pub secret: String,
}

pub async fn set_secret(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<SetSecretReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    let secret = req.secret.trim().to_string();
    if secret.chars().count() < 4 || secret.chars().count() > 64 {
        return Err(ApiError::bad_request(
            "recovery secret must be 4-64 characters",
        ));
    }
    let hash = auth::hash_secret(&secret)?;
    let db = state.db.lock().await;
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

#[derive(Deserialize)]
pub struct ConfirmSecretReq {
    pub username: String,
    pub secret: String,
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
        .ok_or_else(|| ApiError::not_found("no secret recovery set for this account"))?;
    let stored = match &user_recovery_secret_hash(&db, &user.id)? {
        Some(h) => h.clone(),
        // No secret on this account — phrase recovery is the way.
        None => {
            return Err(ApiError::not_found(
                "no secret recovery set for this account — use your 12-word recovery phrase",
            ))
        }
    };
    if !auth::verify_secret(req.secret.trim(), &stored) {
        return Err(ApiError::unauthorized("wrong recovery secret"));
    }
    // Reuse the open request if one exists, else start one — then
    // confirm it with the same 24h delay as the phrase flow.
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
    tracing::info!(username = %user.username, "secret recovery confirmed — new password effective in 24h");
    Ok(Json(json!({
        "status": "confirmed",
        "username": user.username,
        "effective_at": effective_at,
        "message": "Secret correct. The new password takes effect 24 hours from now. Your old password still works until then, and you can cancel this recovery from a logged-in device.",
    })))
}

/// users.recovery_secret_hash is not part of db::User (db.rs is owned
/// by the coordinator this phase), so read it directly. The column
/// is created by init_recovery_secret_column() at startup.
fn user_recovery_secret_hash(
    conn: &Connection,
    user_id: &str,
) -> Result<Option<String>, rusqlite::Error> {
    use rusqlite::OptionalExtension;
    conn.query_row(
        "SELECT recovery_secret_hash FROM users WHERE id = ?1",
        params![user_id],
        |row| row.get::<_, Option<String>>(0),
    )
    .optional()
    .map(|row| row.flatten())
}
