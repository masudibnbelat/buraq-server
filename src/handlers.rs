//! HTTP handlers — Phase 1 only.
//!
//! Public:  GET  /            GET  /health
//!           POST /register   POST /login
//!           GET  /users/:username/exists
//!           GET  /users/:username/public-key
//!           POST /recovery/start   POST /recovery/confirm
//! Authed (Bearer token, or ?token= for downloads): POST /recovery/cancel
//!
//! The server never sees a plaintext message: /ws carries only opaque
//! envelopes and /media carries only encrypted blobs. Nothing in this
//! file logs message content, envelopes, or media bytes — at most a
//! length, a username, or a media id.

use crate::{
    auth,
    db::{self, User},
    errors::ApiError,
    state::AppState,
};
use axum::{
    extract::{ConnectInfo, Path, Query, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{collections::HashMap, net::SocketAddr, time::Duration};

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

fn client_ip(addr: SocketAddr) -> String {
    addr.ip().to_string()
}

/// Authenticate from `Authorization: Bearer <token>` or `?token=`.
/// Returns the user_id. Used by the protected endpoints.
pub fn require_auth(
    state: &AppState,
    headers: &HeaderMap,
    query: &HashMap<String, String>,
) -> Result<String, ApiError> {
    let token = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(|s| s.to_string())
        .or_else(|| query.get("token").cloned());
    let token = token.ok_or_else(|| ApiError::unauthorized("missing token — log in first"))?;
    auth::verify_token(&state.config.token_secret, &token)
}

fn rate_limited(
    state: &AppState,
    key: &str,
    max: u32,
    window: Duration,
    what: &str,
) -> Result<(), ApiError> {
    if !state.limiter.allow(key, max, window) {
        return Err(ApiError::too_many_requests(format!(
            "too many {what} attempts — try again later"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Health / info
// ---------------------------------------------------------------------------

pub async fn root() -> Json<serde_json::Value> {
    Json(json!({
        "name": "signal-clone-server",
        "phase": 1,
        "status": "ok",
        "description": "Axum relay only — it delivers encrypted envelopes, it never reads messages.",
        "endpoints": ["/health", "/register", "/login", "/users/:username/exists",
                      "/users/:username/public-key", "/recovery/start",
                      "/recovery/confirm", "/recovery/cancel", "/ws", "/media/upload", "/media/:id"]
    }))
}

pub async fn health() -> Json<serde_json::Value> {
    Json(json!({ "status": "ok", "version": env!("CARGO_PKG_VERSION"), "phase": 1 }))
}

// ---------------------------------------------------------------------------
// Register / login
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct RegisterReq {
    pub username: String,
    pub password: String,
    pub public_key: String,
    /// Optional date of birth ("YYYY-MM-DD"). Only its Argon2id hash is
    /// stored, and only to *identify* the account during recovery —
    /// never as proof (plan pages 2 & 8).
    pub dob: Option<String>,
}

#[derive(Serialize)]
pub struct RegisterRes {
    pub user_id: String,
    pub username: String,
    /// Shown ONCE. The server stores only its hash and can never show
    /// it again — the client must make the user write it down.
    pub recovery_phrase: String,
    pub token: String,
    pub expires_at: i64,
}

pub async fn register(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(req): Json<RegisterReq>,
) -> Result<(StatusCode, Json<RegisterRes>), ApiError> {
    rate_limited(
        &state,
        &format!("{}:register", client_ip(addr)),
        5,
        Duration::from_secs(3600),
        "registration",
    )?;
    auth::validate_username(&req.username)?;
    auth::validate_password(&req.password)?;
    if req.public_key.trim().is_empty() || req.public_key.len() > 8192 {
        return Err(ApiError::bad_request("public_key is required (max 8192 chars)"));
    }
    let dob_hash = match &req.dob {
        Some(dob) if !dob.trim().is_empty() => Some(auth::hash_secret(dob.trim())?),
        _ => None,
    };

    let db = state.db.lock().await;
    if db::get_user_by_username(&db, &req.username)?.is_some() {
        return Err(ApiError::bad_request("username is already taken"));
    }
    let phrase = auth::generate_recovery_phrase()?;
    let user = User {
        id: uuid::Uuid::new_v4().to_string(),
        username: req.username.clone(),
        password_hash: auth::hash_secret(&req.password)?,
        dob_hash,
        public_key: req.public_key,
        recovery_phrase_hash: auth::hash_secret(&phrase)?,
    };
    db::create_user(&db, &user)?;
    let (token, expires_at) = auth::issue_token(&state.config.token_secret, &user.id);
    tracing::info!(username = %user.username, "registered new user");
    Ok((
        StatusCode::CREATED,
        Json(RegisterRes {
            user_id: user.id,
            username: user.username,
            recovery_phrase: phrase,
            token,
            expires_at,
        }),
    ))
}

#[derive(Deserialize)]
pub struct LoginReq {
    pub username: String,
    pub password: String,
}

#[derive(Serialize)]
pub struct LoginRes {
    pub user_id: String,
    pub username: String,
    pub token: String,
    pub expires_at: i64,
    /// True when a confirmed recovery is waiting out its 24h delay —
    /// the app should warn the user (and offer Cancel).
    pub recovery_pending: bool,
}

pub async fn login(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(req): Json<LoginReq>,
) -> Result<Json<LoginRes>, ApiError> {
    rate_limited(
        &state,
        &format!("{}:login:{}", client_ip(addr), req.username),
        10,
        Duration::from_secs(600),
        "login",
    )?;
    let db = state.db.lock().await;
    let user = db::get_user_by_username(&db, &req.username)?
        .ok_or_else(|| ApiError::unauthorized("wrong username or password"))?;

    // Apply a confirmed recovery whose 24h delay has passed.
    let mut recovery_pending = false;
    if let Some(rec) = db::get_open_recovery(&db, &user.id)? {
        if rec.status == "confirmed" {
            if let (Some(new_hash), Some(effective_at)) = (rec.new_password_hash.clone(), rec.effective_at) {
                if chrono::Utc::now().timestamp() >= effective_at {
                    db::set_password(&db, &user.id, &new_hash)?;
                    db::apply_recovery(&db, &rec.id)?;
                    tracing::info!(username = %user.username, "recovery applied after 24h delay");
                } else {
                    recovery_pending = true;
                }
            }
        } else if rec.status == "pending" {
            recovery_pending = true;
        }
    }

    // Re-read the (possibly just rotated) password hash.
    let user = db::get_user_by_username(&db, &req.username)?
        .ok_or_else(|| ApiError::unauthorized("wrong username or password"))?;
    if !auth::verify_secret(&req.password, &user.password_hash) {
        return Err(ApiError::unauthorized("wrong username or password"));
    }
    let (token, expires_at) = auth::issue_token(&state.config.token_secret, &user.id);
    Ok(Json(LoginRes {
        user_id: user.id,
        username: user.username,
        token,
        expires_at,
        recovery_pending,
    }))
}

// ---------------------------------------------------------------------------
// Directory: exact-username lookup only (plan page 2 — no prefix search,
// no user listing, so nobody can enumerate usernames).
// ---------------------------------------------------------------------------

pub async fn user_exists(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(username): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    rate_limited(
        &state,
        &format!("{}:exists", client_ip(addr)),
        30,
        Duration::from_secs(60),
        "username lookups",
    )?;
    let db = state.db.lock().await;
    let exists = db::get_user_by_username(&db, &username)?.is_some();
    Ok(Json(json!({ "username": username, "exists": exists })))
}

pub async fn public_key(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(username): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    rate_limited(
        &state,
        &format!("{}:pubkey", client_ip(addr)),
        30,
        Duration::from_secs(60),
        "username lookups",
    )?;
    let db = state.db.lock().await;
    let user = db::get_user_by_username(&db, &username)?
        .ok_or_else(|| ApiError::not_found("no such username"))?;
    Ok(Json(json!({
        "username": user.username,
        "user_id": user.id,
        "public_key": user.public_key,
    })))
}

// ---------------------------------------------------------------------------
// Recovery — DOB only identifies, the 12-word phrase is the only proof.
// New password takes effect 24h AFTER the phrase is confirmed.
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct RecoveryStartReq {
    pub username: String,
    /// Date of birth ("YYYY-MM-DD"), if the account has one stored.
    pub dob: Option<String>,
    /// Alias for `dob` (the task spec names this field `dob_hash`).
    /// Either field is accepted; the value is verified against the
    /// stored Argon2id hash — a raw hash is never accepted as proof.
    pub dob_hash: Option<String>,
}

pub async fn recovery_start(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(req): Json<RecoveryStartReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    rate_limited(
        &state,
        &format!("{}:recovery-start", client_ip(addr)),
        5,
        Duration::from_secs(3600),
        "recovery",
    )?;
    let db = state.db.lock().await;
    let user = match db::get_user_by_username(&db, &req.username)? {
        Some(u) => u,
        None => {
            // Generic answer — do not confirm or deny the account here.
            return Err(ApiError::not_found("account not found or identification failed"));
        }
    };
    // If the account stored a DOB, the supplied one must match it.
    // If no DOB was stored, identification proceeds on username alone
    // and the phrase still has to be proven at /recovery/confirm.
    if let Some(stored) = &user.dob_hash {
        let supplied = req.dob.as_deref().or(req.dob_hash.as_deref());
        match supplied {
            Some(value) if auth::verify_secret(value.trim(), stored) => {}
            _ => {
                return Err(ApiError::not_found(
                    "account not found or identification failed",
                ))
            }
        }
    }
    // One open request at a time — reuse the existing one if present.
    if db::get_open_recovery(&db, &user.id)?.is_none() {
        db::create_recovery_request(&db, &uuid::Uuid::new_v4().to_string(), &user.id)?;
    }
    tracing::info!(username = %user.username, "recovery started (identification only)");
    Ok(Json(json!({
        "status": "pending",
        "username": user.username,
        "message": "Account identified. Confirm with your 12-word recovery phrase at /recovery/confirm. The new password takes effect 24 hours AFTER the phrase is confirmed, and the old device can cancel until then.",
    })))
}

#[derive(Deserialize)]
pub struct RecoveryConfirmReq {
    pub username: String,
    pub recovery_phrase: String,
    pub new_password: String,
}

pub async fn recovery_confirm(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(req): Json<RecoveryConfirmReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    rate_limited(
        &state,
        &format!("{}:recovery-confirm", client_ip(addr)),
        5,
        Duration::from_secs(3600),
        "recovery",
    )?;
    auth::validate_password(&req.new_password)?;
    let db = state.db.lock().await;
    let user = db::get_user_by_username(&db, &req.username)?
        .ok_or_else(|| ApiError::not_found("no recovery was started for this account"))?;
    let rec = db::get_open_recovery(&db, &user.id)?
        .ok_or_else(|| ApiError::bad_request("no recovery was started — call /recovery/start first"))?;
    if rec.status != "pending" {
        return Err(ApiError::bad_request("this recovery request is already confirmed"));
    }
    if rec.attempts >= db::RECOVERY_MAX_ATTEMPTS {
        db::lock_recovery(&db, &rec.id)?;
        return Err(ApiError::too_many_requests(
            "too many wrong phrases — this recovery request is locked. Start a new one.",
        ));
    }
    if !auth::verify_secret(req.recovery_phrase.trim(), &user.recovery_phrase_hash) {
        let attempts = rec.attempts + 1;
        db::bump_recovery_attempts(&db, &rec.id, attempts)?;
        if attempts >= db::RECOVERY_MAX_ATTEMPTS {
            db::lock_recovery(&db, &rec.id)?;
            return Err(ApiError::too_many_requests(
                "too many wrong phrases — this recovery request is locked. Start a new one.",
            ));
        }
        return Err(ApiError::unauthorized(format!(
            "wrong recovery phrase (attempt {attempts} of {})",
            db::RECOVERY_MAX_ATTEMPTS
        )));
    }
    let effective_at = chrono::Utc::now().timestamp() + db::RECOVERY_DELAY_SECS;
    let new_hash = auth::hash_secret(&req.new_password)?;
    db::confirm_recovery(&db, &rec.id, &new_hash, effective_at)?;
    tracing::info!(username = %user.username, "recovery confirmed — new password effective in 24h");
    Ok(Json(json!({
        "status": "confirmed",
        "username": user.username,
        "effective_at": effective_at,
        "message": "Phrase correct. The new password takes effect 24 hours from now. Your old password still works until then, and you can cancel this recovery from a logged-in device.",
    })))
}

pub async fn recovery_cancel(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    let db = state.db.lock().await;
    let rec = db::get_open_recovery(&db, &user_id)?
        .ok_or_else(|| ApiError::not_found("no pending recovery to cancel"))?;
    db::cancel_recovery(&db, &rec.id)?;
    tracing::info!(user_id = %user_id, "recovery cancelled by account owner");
    Ok(Json(json!({ "status": "cancelled" })))
}
