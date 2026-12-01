//! Unified user form: ONE endpoint, username + password only.
//!
//!   POST /auth/user-form {username, password, public_key?, dob?}
//!
//! The server decides, the client never guesses:
//!   * username exists + password matches -> login. The response
//!     carries created=false, a fresh token, and recovery_pending
//!     (same 24h-delay recovery handling as POST /login).
//!   * username exists + password wrong -> 401 "wrong password".
//!     NO account is created, nothing is overwritten — an existing
//!     username can never be re-registered through this endpoint.
//!   * username does not exist -> a new account is created exactly
//!     like POST /register (Argon2id password hash, fresh 12-word
//!     recovery phrase shown ONCE, 30-day token). The response
//!     carries created=true and the phrase.
//!
//! Enumeration note: like /register ("username is already taken"),
//! this endpoint necessarily reveals whether a name is taken to
//! someone who already knows the password or is registering —
//! that is inherent to username registration, not a new leak, and
//! /users/:username/exists already answers the same question.
//! What it does NOT do is let anyone log in as, or overwrite, an
//! existing account without its password.
//!
//! main.rs must add `mod userform;` and the route
//! `.route("/auth/user-form", post(userform::user_form))`
//! (exact patch in the Phase 3 report). /register and /login stay
//! as they are — nothing else changes.

use crate::{
    auth,
    db::{self, User},
    errors::ApiError,
    state::AppState,
};
use axum::{extract::State, Json};
use serde::{Deserialize, Serialize};

use std::time::Duration;

#[derive(Deserialize)]
pub struct UserFormReq {
    pub username: String,
    pub password: String,
    /// Required only when creating an account (placeholder public
    /// key from the client until real E2EE identity keys land).
    pub public_key: Option<String>,
    /// Optional date of birth ("YYYY-MM-DD"), registration only.
    /// Only its Argon2id hash is stored, identification only.
    pub dob: Option<String>,
}

#[derive(Serialize)]
pub struct UserFormRes {
    pub created: bool,
    pub user_id: String,
    pub username: String,
    /// Shown ONCE, only when created == true. Null on login.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery_phrase: Option<String>,
    pub token: String,
    pub expires_at: i64,
    pub recovery_pending: bool,
}

pub async fn user_form(
    State(state): State<AppState>,
    Json(req): Json<UserFormReq>,
) -> Result<(axum::http::StatusCode, Json<UserFormRes>), ApiError> {
    if !state.limiter.allow(
        &format!("user-form:{}", req.username.trim().to_lowercase()),
        10,
        Duration::from_secs(600),
    ) {
        return Err(ApiError::too_many_requests(
            "too many attempts — try again later",
        ));
    }
    auth::validate_username(&req.username)?;
    auth::validate_password(&req.password)?;
    let username = req.username.trim().to_lowercase();

    let db = state.db.lock().await;
    if let Some(user) = db::get_user_by_username(&db, &username)? {
        // ---- exists: login-or-error, NEVER create over it --------
        // Apply a confirmed recovery whose 24h delay has passed
        // (same logic as handlers::login).
        let mut recovery_pending = false;
        if let Some(rec) = db::get_open_recovery(&db, &user.id)? {
            if rec.status == "confirmed" {
                if let (Some(new_hash), Some(effective_at)) =
                    (rec.new_password_hash.clone(), rec.effective_at)
                {
                    if chrono::Utc::now().timestamp() >= effective_at {
                        db::set_password(&db, &user.id, &new_hash)?;
                        db::apply_recovery(&db, &rec.id)?;
                    } else {
                        recovery_pending = true;
                    }
                }
            } else if rec.status == "pending" {
                recovery_pending = true;
            }
        }
        let user = db::get_user_by_username(&db, &username)?
            .ok_or_else(|| ApiError::unauthorized("wrong username or password"))?;
        if !auth::verify_secret(&req.password, &user.password_hash) {
            return Err(ApiError::unauthorized("wrong password"));
        }
        db::touch_last_active(&db, &user.id)?;
        let (token, expires_at) = auth::issue_token(&state.config.token_secret, &user.id);
        return Ok((
            axum::http::StatusCode::OK,
            Json(UserFormRes {
                created: false,
                user_id: user.id,
                username: user.username,
                recovery_phrase: None,
                token,
                expires_at,
                recovery_pending,
            }),
        ));
    }

    // ---- does not exist: register, exactly like /register --------
    let public_key = req.public_key.unwrap_or_default();
    if public_key.trim().is_empty() || public_key.len() > 8192 {
        return Err(ApiError::bad_request(
            "public_key is required (max 8192 chars)",
        ));
    }
    let dob_hash = match &req.dob {
        Some(dob) if !dob.trim().is_empty() => Some(auth::hash_secret(dob.trim())?),
        _ => None,
    };
    let phrase = auth::generate_recovery_phrase()?;
    let user = User {
        id: uuid::Uuid::new_v4().to_string(),
        username: username.clone(),
        password_hash: auth::hash_secret(&req.password)?,
        dob_hash,
        public_key,
        recovery_phrase_hash: auth::hash_secret(&phrase)?,
        display_name: None,
        avatar_path: None,
    };
    db::create_user(&db, &user)?;
    let (token, expires_at) = auth::issue_token(&state.config.token_secret, &user.id);
    tracing::info!(username = %user.username, "registered new user (user-form)");
    // DB BACKUP (v0.3.0): this is the endpoint the app actually uses
    // to register — back the DB up at once, fire-and-forget.
    tokio::spawn(crate::backup::backup_now(state.clone()));
    Ok((
        axum::http::StatusCode::CREATED,
        Json(UserFormRes {
            created: true,
            user_id: user.id,
            username: user.username,
            recovery_phrase: Some(phrase),
            token,
            expires_at,
            recovery_pending: false,
        }),
    ))
}
