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
    delivery,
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

/// Delete the account (Settings → Delete account): the 1-3
/// recovery words are the ONLY credential — no password, no
/// token (the user's call). Same 5/hour per-user rate limit as
/// the recovery confirm, so the words cannot be guessed at
/// speed. Words not set → 404 (set them in Settings first);
/// wrong words → 401. On success the account is gone for good:
/// the users row, queued envelopes to/from the user, uploaded
/// media rows + files, recovery requests, stories (+ audience /
/// view rows + media files), group memberships (groups left with
/// no members are deleted too, with their invites, nicknames and
/// avatar file), invites the user created, nicknames on the user,
/// the FCM token and any live share sessions. Messages need no
/// deletion — they are local-only on devices, relayed as base64,
/// with no server message DB. Files are removed best-effort
/// after the rows, like delete_story.
#[derive(Deserialize)]
pub struct DeleteAccountReq {
    pub username: String,
    pub recovery_words: String,
}

pub async fn delete_account(
    State(state): State<AppState>,
    Json(req): Json<DeleteAccountReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    if !state.limiter.allow(
        &format!("account-delete:{}", req.username.trim().to_lowercase()),
        5,
        Duration::from_secs(3600),
    ) {
        return Err(ApiError::too_many_requests(
            "too many delete attempts — try again later",
        ));
    }
    let user = {
        let db = state.db.lock().await;
        db::get_user_by_username(&db, req.username.trim())?
            .ok_or_else(|| ApiError::not_found("account not found"))?
    };
    let stored = {
        let db = state.db.lock().await;
        match db::get_recovery_words_hash(&db, &user.id)? {
            Some(h) => h,
            // No words on this account — there is no fallback
            // credential. The user must set words in Settings
            // first (from a logged-in device).
            None => {
                return Err(ApiError::not_found(
                    "no recovery words set for this account — set your recovery words in Settings first",
                ))
            }
        }
    };
    let words = auth::normalize_recovery_words(&req.recovery_words);
    if !auth::verify_secret(&words, &stored) {
        return Err(ApiError::unauthorized("Wrong recovery words, try again."));
    }
    // Words correct — delete everything, rows first, files after.
    // The user's id + username are kept in locals: the users row
    // is deleted below, so nothing is read back from it after.
    let user_id = user.id.clone();
    let username = user.username.clone();
    let mut files: Vec<std::path::PathBuf> = Vec::new();
    {
        let mut db = state.db.lock().await;
        // Delivery tables (fcm_tokens, sent_envelopes,
        // delivery_receipts) are created lazily by the delivery
        // functions, never at startup — make sure they exist
        // before deleting from them, or a fresh DB 500s here.
        delivery::ensure_delivery_tables(&db)?;
        // One transaction: a failure anywhere rolls the whole
        // delete back instead of leaving a half-deleted account.
        let tx = db.transaction()?;
        let db = &tx;
        // Stories by this author: rows + media files. The
        // media_path column is the rel path under MEDIA_DIR
        // (same shape delete_story removes).
        let story_media: Vec<Option<String>> = {
            let mut stmt = db.prepare(
                "SELECT media_path FROM stories WHERE author_user_id = ?1",
            )?;
            let rows = stmt
                .query_map(params![user_id], |row| row.get(0))?
                .collect::<Result<Vec<_>, _>>()?;
            rows
        };
        for rel in story_media.into_iter().flatten() {
            files.push(state.media_dir.join(rel));
        }
        db.execute(
            "DELETE FROM story_views WHERE story_id IN (SELECT id FROM stories WHERE author_user_id = ?1)",
            params![user_id],
        )?;
        db.execute(
            "DELETE FROM story_visible_to WHERE story_id IN (SELECT id FROM stories WHERE author_user_id = ?1)",
            params![user_id],
        )?;
        db.execute(
            "DELETE FROM stories WHERE author_user_id = ?1",
            params![user_id],
        )?;
        // Rows where this user is only a viewer / audience member.
        db.execute(
            "DELETE FROM story_visible_to WHERE user_id = ?1",
            params![user_id],
        )?;
        db.execute(
            "DELETE FROM story_views WHERE viewer_user_id = ?1",
            params![user_id],
        )?;
        // Queued messages + delivery records, both directions.
        db.execute(
            "DELETE FROM envelopes WHERE to_user_id = ?1 OR from_user_id = ?1",
            params![user_id],
        )?;
        db.execute(
            "DELETE FROM sent_envelopes WHERE to_user_id = ?1 OR from_user_id = ?1",
            params![user_id],
        )?;
        db.execute(
            "DELETE FROM delivery_receipts WHERE user_id = ?1",
            params![user_id],
        )?;
        // Uploaded media rows + their files (<MEDIA_DIR>/<id>.bin).
        let media_ids: Vec<String> = {
            let mut stmt = db.prepare(
                "SELECT id FROM media WHERE owner_user_id = ?1",
            )?;
            let rows = stmt
                .query_map(params![user_id], |row| row.get(0))?
                .collect::<Result<Vec<_>, _>>()?;
            rows
        };
        for id in &media_ids {
            files.push(state.media_dir.join(format!("{id}.bin")));
        }
        db.execute(
            "DELETE FROM media WHERE owner_user_id = ?1",
            params![user_id],
        )?;
        db.execute(
            "DELETE FROM recovery_requests WHERE user_id = ?1",
            params![user_id],
        )?;
        // Groups: leave every group, then delete the groups left
        // with no members at all (with their invites, nicknames
        // and avatar file — a dead group keeps nothing behind).
        db.execute(
            "DELETE FROM group_members WHERE user_id = ?1",
            params![user_id],
        )?;
        let empty_groups: Vec<(String, Option<String>)> = {
            let mut stmt = db.prepare(
                "SELECT id, photo_path FROM groups WHERE id NOT IN (SELECT group_id FROM group_members)",
            )?;
            let rows = stmt
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                .collect::<Result<Vec<_>, _>>()?;
            rows
        };
        for (group_id, photo_path) in &empty_groups {
            if let Some(rel) = photo_path {
                files.push(state.media_dir.join(rel));
            }
            db.execute(
                "DELETE FROM group_invites WHERE group_id = ?1",
                params![group_id],
            )?;
            db.execute(
                "DELETE FROM group_nicknames WHERE group_id = ?1",
                params![group_id],
            )?;
            db.execute("DELETE FROM groups WHERE id = ?1", params![group_id])?;
        }
        // Invites this user created (for groups that survive) and
        // nicknames on this user.
        db.execute(
            "DELETE FROM group_invites WHERE created_by = ?1",
            params![user_id],
        )?;
        db.execute(
            "DELETE FROM group_nicknames WHERE user_id = ?1",
            params![user_id],
        )?;
        db.execute("DELETE FROM fcm_tokens WHERE user_id = ?1", params![user_id])?;
        db.execute(
            "DELETE FROM share_sessions WHERE host_user_id = ?1 OR viewer_username = ?2",
            params![user_id, username],
        )?;
        db.execute("DELETE FROM users WHERE id = ?1", params![user_id])?;
        tx.commit()?;
    }
    // Files, best-effort (a missing file is already gone).
    for path in &files {
        let _ = std::fs::remove_file(path);
    }
    for ext in ["jpg", "png", "webp"] {
        let _ = std::fs::remove_file(
            state
                .media_dir
                .join("avatars")
                .join(format!("{user_id}.{ext}")),
        );
    }
    tracing::info!(username = %username, "account deleted");
    Ok(Json(json!({
        "status": "deleted",
        "username": username,
        "message": "Account deleted.",
    })))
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
