//! HTTP handlers — Phase 1 only.
//!
//! Public:  GET  /            GET  /health
//!           POST /register   POST /login
//!           GET  /users/:username/exists
//!           GET  /users/:username/public-key
//!           GET  /users/:username/profile
//!           GET  /users/:username/avatar
//!           POST /recovery/start   POST /recovery/confirm
//! Authed (Bearer token, or ?token= for downloads): POST /recovery/cancel
//!           POST /users/me/display-name   POST /users/me/avatar
//!           DELETE /users/me/avatar
//!           POST /groups   GET /groups/mine
//!           POST /groups/:id/messages
//!
//! The server never sees a plaintext message: /ws carries only opaque
//! envelopes and /media carries only encrypted blobs. Nothing in this
//! file logs message content, envelopes, or media bytes — at most a
//! length, a username, or a media id. Group text is the one exception
//! to "never read": send_group_message builds each member's envelope
//! from the sender's username + text, exactly like the client's own
//! 1-1 envelope shape, so the client's decoder works unchanged.
//! Group text is still never logged and never stored as plain text —
//! only inside the base64 envelope, which is deleted on delivery.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use crate::{
    auth,
    db::{self, User},
    errors::ApiError,
    state::AppState,
};
use axum::{
    body::Bytes,
    extract::{ConnectInfo, Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::Response,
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
        "name": "tabut",
        "phase": 1,
        "status": "ok",
        "description": "Axum relay only — it delivers encrypted envelopes, it never reads messages.",
        "endpoints": ["/health", "/register", "/login", "/users/:username/exists",
                      "/users/:username/public-key", "/users/:username/profile",
                      "/users/:username/avatar", "/users/me/display-name",
                      "/users/me/avatar", "/groups", "/groups/mine",
                      "/groups/:id/messages", "/recovery/start",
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
        display_name: None,
        avatar_path: None,
    };
    db::create_user(&db, &user)?;
    let (token, expires_at) = auth::issue_token(&state.config.token_secret, &user.id);
    tracing::info!(username = %user.username, "registered new user");
    // DB BACKUP (v0.3.0): a new account exists now — back the DB up
    // at once (fire-and-forget; never blocks or fails the response).
    // The db lock guard drops when this function returns, so the
    // backup's checkpoint runs after the insert is committed.
    tokio::spawn(crate::backup::backup_now(state.clone()));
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
    // A successful login is activity — it resets the 30-day clock.
    db::touch_last_active(&db, &user.id)?;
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
// Profile: public display name + avatar. Anyone can READ a profile;
// only the owner (Bearer token) can change their own.
// ---------------------------------------------------------------------------

pub async fn get_profile(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(username): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    rate_limited(
        &state,
        &format!("{}:profile", client_ip(addr)),
        30,
        Duration::from_secs(60),
        "profile lookups",
    )?;
    let db = state.db.lock().await;
    let user = db::get_user_by_username(&db, &username)?
        .ok_or_else(|| ApiError::not_found("no such username"))?;
    Ok(Json(json!({
        "username": user.username,
        "display_name": user.display_name,
        "has_avatar": user.avatar_path.is_some(),
    })))
}

// ---------------------------------------------------------------------------
// Presence (v0.6.10): is this user online right now, and when were
// they last seen? Public like the profile — anyone can read it, so
// a chat header can show "Online" / "Last seen 11:37 PM".
// `online` uses the same freshness rule as delivery (socket in the
// peers map + a frame within 60s); `last_seen_at` is the unix time
// written when their socket last disconnected (null = never seen).
// ---------------------------------------------------------------------------

pub async fn get_presence(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Path(username): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    rate_limited(
        &state,
        &format!("{}:presence", client_ip(addr)),
        30,
        Duration::from_secs(60),
        "presence lookups",
    )?;
    let (user_id, last_seen) = {
        let db = state.db.lock().await;
        let user = db::get_user_by_username(&db, &username)?
            .ok_or_else(|| ApiError::not_found("no such username"))?;
        let last_seen = db::get_last_seen(&db, &user.id)?;
        (user.id, last_seen)
    };
    let online = crate::ws::is_peer_online(&state, &user_id).await;
    Ok(Json(json!({
        "username": username,
        "online": online,
        "last_seen_at": last_seen,
    })))
}

#[derive(Deserialize)]
pub struct DisplayNameReq {
    pub display_name: String,
}

#[derive(Deserialize)]
pub struct UsernameReq {
    pub username: String,
}

pub async fn set_display_name(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<DisplayNameReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    let name = req.display_name.trim().to_string();
    if name.is_empty() || name.chars().count() > 32 {
        return Err(ApiError::bad_request(
            "display_name must be 1..=32 characters",
        ));
    }
    let db = state.db.lock().await;
    // FALSE-SUCCESS FIX (v0.4.1): require_auth only verifies the
    // token signature — a wiped DB leaves a valid token with no user
    // row, and the UPDATE below would silently affect 0 rows while
    // this returned 200. Same check as set_username.
    if db::get_user_by_id(&db, &user_id)?.is_none() {
        return Err(ApiError::unauthorized("unknown user — log in again"));
    }
    db::set_display_name(&db, &user_id, Some(&name))?;
    db::touch_last_active(&db, &user_id)?;
    Ok(Json(json!({ "display_name": name })))
}

/// Change my own username. Same rules as registration (4-32 chars,
/// lowercase letters/digits/dot/underscore, must not start with a
/// digit). The token carries the user id, not the username, so it
/// stays valid after the change — no re-login. Old invite links
/// (/invite/<old>) stop working; the new one is /invite/<new>.
/// No cooldown is enforced yet (last_username_change is written for
/// the future 30-day rule).
pub async fn set_username(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<UsernameReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    let new_username = req.username.trim().to_lowercase();
    auth::validate_username(&new_username)?;
    let db = state.db.lock().await;
    let me = db::get_user_by_id(&db, &user_id)?
        .ok_or_else(|| ApiError::unauthorized("unknown user — log in again"))?;
    if me.username == new_username {
        return Ok(Json(json!({ "username": me.username })));
    }
    if let Some(other) = db::get_user_by_username(&db, &new_username)? {
        if other.id != user_id {
            return Err(ApiError::conflict("that username is already taken"));
        }
    }
    if !db::set_username(&db, &user_id, &new_username)? {
        return Err(ApiError::unauthorized("unknown user — log in again"));
    }
    db::touch_last_active(&db, &user_id)?;
    Ok(Json(json!({ "username": new_username })))
}

/// Avatar uploads are small on purpose: a square-ish JPEG/PNG/WebP
/// up to 512 KB, stored at <MEDIA_DIR>/avatars/<user_id>.jpg|.png|
/// .webp and served publicly. The client should crop/resize before
/// uploading. WebP accepted since 0.6.15 (the app sends WebP first
/// since 1.6.5, with a JPEG fallback for older servers).
pub const AVATAR_MAX_BYTES: usize = 512 * 1024;

pub async fn upload_avatar(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body: Bytes,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    // FALSE-SUCCESS FIX (v0.4.1): require_auth only verifies the
    // token signature — if the DB was wiped (Render redeploy) the
    // user row is gone but the token still verifies, and the UPDATEs
    // below would silently affect 0 rows while this returned 200
    // {"has_avatar": true} (the app then said "Profile photo
    // updated." for a photo nobody could ever see). Check the row
    // exists first, like set_username already does — before writing
    // any file, so no orphan avatar is left on disk either.
    {
        let db = state.db.lock().await;
        if db::get_user_by_id(&db, &user_id)?.is_none() {
            return Err(ApiError::unauthorized("unknown user — log in again"));
        }
    }
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim();
    let ext = match content_type {
        "image/jpeg" => "jpg",
        "image/png" => "png",
        // v0.6.15: WebP avatars — the app sends WebP first since
        // 1.6.5. Extension "webp", stored as <user_id>.webp.
        "image/webp" => "webp",
        _ => {
            return Err(ApiError::bad_request(
                "avatar must be image/jpeg, image/png or image/webp",
            ))
        }
    };
    if body.len() > AVATAR_MAX_BYTES {
        return Err(ApiError::bad_request("avatar too large (max 512 KB)"));
    }
    // Sniff the magic bytes — the header alone is not proof.
    let is_jpeg =
        body.len() >= 3 && body[0] == 0xFF && body[1] == 0xD8 && body[2] == 0xFF;
    let is_png = body.len() >= 4
        && body[0] == 0x89
        && body[1] == 0x50
        && body[2] == 0x4E
        && body[3] == 0x47;
    // WebP: RIFF....WEBP (12 bytes: "RIFF" + size + "WEBP").
    let is_webp = body.len() >= 12
        && body[0] == b'R'
        && body[1] == b'I'
        && body[2] == b'F'
        && body[3] == b'F'
        && body[8] == b'W'
        && body[9] == b'E'
        && body[10] == b'B'
        && body[11] == b'P';
    if (ext == "jpg" && !is_jpeg)
        || (ext == "png" && !is_png)
        || (ext == "webp" && !is_webp)
    {
        return Err(ApiError::bad_request("not a JPEG, PNG or WebP image"));
    }
    let dir = state.media_dir.join("avatars");
    std::fs::create_dir_all(&dir)
        .map_err(|_| ApiError::internal("could not create avatar directory"))?;
    let file_name = format!("{user_id}.{ext}");
    let rel_path = format!("avatars/{file_name}");
    std::fs::write(dir.join(&file_name), &body)
        .map_err(|_| ApiError::internal("could not save avatar"))?;
    // A re-upload in a different format leaves the old file
    // behind (<user_id>.jpg next to the new <user_id>.webp) —
    // remove the other extensions so no orphan avatar is kept
    // on disk (or resurrected by a backup restore).
    for old_ext in ["jpg", "png", "webp"] {
        if old_ext != ext {
            let _ = std::fs::remove_file(dir.join(format!("{user_id}.{old_ext}")));
        }
    }
    let db = state.db.lock().await;
    db::set_avatar_path(&db, &user_id, &rel_path)?;
    db::touch_last_active(&db, &user_id)?;
    // AVATAR BACKUP (v0.4.0): a new photo exists now — back the DB
    // AND the avatars up at once (fire-and-forget; the db lock
    // guard drops when this function returns, so the backup runs
    // after the path is committed).
    tokio::spawn(crate::backup::backup_now(state.clone()));
    Ok(Json(json!({ "has_avatar": true })))
}

/// Delete my profile photo (v0.4.2): clears avatar_path in the DB
/// AND deletes the avatar file from disk, so no orphan file is
/// left behind and has_avatar stops claiming a photo. Same
/// false-success guard as upload_avatar (v0.4.1): 401 "unknown
/// user" when the user row is gone. Deleting when there is no
/// avatar is still 200 {"has_avatar": false} — idempotent, so the
/// client can call it without checking first.
pub async fn delete_avatar(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    let rel_path = {
        let db = state.db.lock().await;
        let user = db::get_user_by_id(&db, &user_id)?
            .ok_or_else(|| ApiError::unauthorized("unknown user — log in again"))?;
        user.avatar_path
    };
    if let Some(rel) = rel_path {
        // File already gone (e.g. a Render restart wiped it)? The
        // DB flag is what matters — a missing file is not an error.
        let _ = std::fs::remove_file(state.media_dir.join(&rel));
        let db = state.db.lock().await;
        db::clear_avatar_path(&db, &user_id)?;
        db::touch_last_active(&db, &user_id)?;
        // AVATAR BACKUP (v0.4.0): the DB changed — back it up at
        // once (fire-and-forget, like upload_avatar) so the backup
        // never resurrects the deleted photo.
        tokio::spawn(crate::backup::backup_now(state.clone()));
    }
    Ok(Json(json!({ "has_avatar": false })))
}

pub async fn get_avatar(
    State(state): State<AppState>,
    Path(username): Path<String>,
) -> Result<Response, ApiError> {
    let (user_id, rel_path, content_type) = {
        let db = state.db.lock().await;
        let user = db::get_user_by_username(&db, &username)?
            .ok_or_else(|| ApiError::not_found("no such username"))?;
        let rel = user
            .avatar_path
            .clone()
            .ok_or_else(|| ApiError::not_found("no avatar"))?;
        // v0.6.15: WebP avatars are served as image/webp — the
        // old fallthrough returned image/jpeg for a .webp file.
        let ct = if rel.ends_with(".webp") {
            "image/webp"
        } else if rel.ends_with(".png") {
            "image/png"
        } else {
            "image/jpeg"
        };
        (user.id, rel, ct)
    };
    let bytes = match std::fs::read(state.media_dir.join(&rel_path)) {
        Ok(b) => b,
        Err(_) => {
            // The file is gone (a Render restart wiped it) but the
            // DB still claims an avatar — clear the stale flag so
            // has_avatar stops lying, then 404 honestly (v0.4.0).
            let db = state.db.lock().await;
            let _ = db::clear_avatar_path(&db, &user_id);
            return Err(ApiError::not_found("no avatar"));
        }
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .body(axum::body::Body::from(bytes))
        .map_err(|_| ApiError::internal("could not build avatar response"))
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

#[derive(Deserialize)]
pub struct RecoveryVerifyPhraseReq {
    pub username: String,
    pub recovery_phrase: String,
}

/// Verify-only phrase check (server 1.0.2): proves the 12-word
/// recovery phrase WITHOUT starting a password recovery — the
/// app's Black Hole "Forgot PIN" uses this. The phrase is
/// compared against the stored Argon2id hash with the exact
/// same `auth::verify_secret` call as `/recovery/confirm`,
/// and the same 5/hour per-IP rate limit applies — but nothing
/// is created or changed on success: no recovery request, no
/// new password, no 24h delay. `/recovery/confirm` cannot do
/// this job: it requires an open recovery request and queues a
/// password change, so reusing it for a PIN reset would silently
/// start an account password recovery.
pub async fn recovery_verify_phrase(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(req): Json<RecoveryVerifyPhraseReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    rate_limited(
        &state,
        &format!("{}:recovery-verify", client_ip(addr)),
        5,
        Duration::from_secs(3600),
        "recovery",
    )?;
    let db = state.db.lock().await;
    let user = match db::get_user_by_username(&db, &req.username)? {
        Some(u) => u,
        None => {
            // Generic answer — do not confirm or deny the account.
            return Err(ApiError::not_found("account not found"));
        }
    };
    if !auth::verify_secret(req.recovery_phrase.trim(), &user.recovery_phrase_hash) {
        return Err(ApiError::unauthorized("wrong recovery phrase"));
    }
    tracing::info!(username = %user.username, "recovery phrase verified (no recovery started)");
    Ok(Json(json!({
        "ok": true,
        "username": user.username,
        "message": "Phrase correct.",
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
    db::touch_last_active(&db, &user_id)?;
    tracing::info!(user_id = %user_id, "recovery cancelled by account owner");
    Ok(Json(json!({ "status": "cancelled" })))
}

// ---------------------------------------------------------------------------
// Groups — a group is only a named member list. A group message is one
// envelope per OTHER member, relayed exactly like a 1-1 envelope:
// live via the peers map when the member is online (same frame shape
// as ws.rs: {"type":"message","from":<sender user id>,"envelope":...,
// "id":...}), stored in SQLite when offline and delivered on their
// next connect. The envelope itself is base64 JSON
// {"from":<sender username>,"kind":"group","group_id":...,"text":...}
// — the same shape the client's 1-1 envelope decoder already reads.
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct CreateGroupReq {
    pub name: String,
    /// Usernames to add. The creator is auto-added even if not listed,
    /// so an empty list still creates a working solo group.
    pub members: Vec<String>,
}

pub async fn create_group(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<CreateGroupReq>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    let name = req.name.trim().to_string();
    if name.is_empty() || name.chars().count() > 32 {
        return Err(ApiError::bad_request(
            "group name must be 1..=32 characters",
        ));
    }
    if req.members.len() > 49 {
        return Err(ApiError::bad_request(
            "a group can have at most 50 members",
        ));
    }
    let db = state.db.lock().await;
    // Resolve each username (exact match, deduped); unknown names fail
    // the whole request so the creator knows which name was wrong.
    let mut ids: Vec<String> = Vec::new();
    let mut usernames: Vec<String> = Vec::new();
    for uname in &req.members {
        let uname = uname.trim();
        if uname.is_empty() {
            continue;
        }
        let user = db::get_user_by_username(&db, uname)?.ok_or_else(|| {
            ApiError::bad_request(format!("unknown username: {uname}"))
        })?;
        if !ids.contains(&user.id) {
            ids.push(user.id);
            usernames.push(user.username);
        }
    }
    // Creator is always a member, listed first.
    let creator = db::get_user_by_id(&db, &user_id)?
        .ok_or_else(|| ApiError::unauthorized("account not found"))?;
    if !ids.contains(&creator.id) {
        ids.insert(0, creator.id.clone());
        usernames.insert(0, creator.username.clone());
    }
    if ids.len() > 50 {
        return Err(ApiError::bad_request(
            "a group can have at most 50 members",
        ));
    }
    let group_id = uuid::Uuid::new_v4().to_string();
    db::create_group(&db, &group_id, &name, &user_id, &ids)?;
    db::touch_last_active(&db, &user_id)?;
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "group_id": group_id,
            "name": name,
            "members": usernames,
        })),
    ))
}

pub async fn list_my_groups(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    let db = state.db.lock().await;
    let groups = db::get_groups_for_user(&db, &user_id)?;
    Ok(Json(json!({
        "groups": groups
            .iter()
            .map(|g| json!({
                "group_id": g.group_id,
                "name": g.name,
                "members": g.members,
                "created_at": g.created_at,
            }))
            .collect::<Vec<_>>(),
    })))
}

#[derive(Deserialize)]
pub struct GroupMessageReq {
    pub text: String,
    // Reply quote (v1.4.30 / server 0.6.10): carried into every
    // member's envelope, like the text itself. All optional —
    // old apps send plain text and keep working.
    #[serde(default)]
    pub reply_to: Option<String>,
    #[serde(default)]
    pub reply_sender: Option<String>,
    #[serde(default)]
    pub reply_mine: Option<bool>,
    #[serde(default)]
    pub reply_kind: Option<String>,
    #[serde(default)]
    pub reply_id: Option<String>,
    // Media / sticker (v1.4.37 / server 0.6.12): carried into
    // every member's envelope, like the text itself. Without
    // these a group sticker arrived as plain text ("sticker:...")
    // and a group photo never arrived at all.
    #[serde(default)]
    pub media_kind: Option<String>,
    #[serde(default)]
    pub media_id: Option<String>,
    #[serde(default)]
    pub file_name: Option<String>,
    // Voice length in whole seconds (v1.4.41 / server 0.6.13):
    // carried into every member's envelope, like media_kind.
    // Without it every group voice showed 0:00 on the receivers.
    #[serde(default)]
    pub duration_sec: Option<i64>,
}

pub async fn send_group_message(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Path(group_id): Path<String>,
    Json(req): Json<GroupMessageReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    let text = req.text.trim().to_string();
    if text.is_empty() || text.chars().count() > 5000 {
        return Err(ApiError::bad_request(
            "text must be 1..=5000 characters",
        ));
    }
    // Membership + sender name + member ids, in one db lock.
    let (sender_username, others) = {
        let db = state.db.lock().await;
        if !db::is_group_member(&db, &group_id, &user_id)? {
            return Err(ApiError::forbidden(
                "you are not a member of this group",
            ));
        }
        let sender = db::get_user_by_id(&db, &user_id)?
            .ok_or_else(|| ApiError::unauthorized("account not found"))?;
        let mut others = db::get_group_member_ids(&db, &group_id)?;
        others.retain(|id| id != &user_id);
        (sender.username, others)
    };
    // Same envelope shape the client decodes for 1-1 messages.
    // Reply quote fields ride along when the sender quoted one.
    let mut envelope_json = json!({
        "from": sender_username,
        "kind": "group",
        "group_id": group_id,
        "text": text,
    });
    if let Some(reply_to) = &req.reply_to {
        envelope_json["reply_to"] = json!(reply_to);
    }
    if let Some(reply_sender) = &req.reply_sender {
        envelope_json["reply_sender"] = json!(reply_sender);
    }
    if req.reply_mine.unwrap_or(false) {
        envelope_json["reply_mine"] = json!(true);
    }
    if let Some(reply_kind) = &req.reply_kind {
        envelope_json["reply_kind"] = json!(reply_kind);
    }
    if let Some(reply_id) = &req.reply_id {
        envelope_json["reply_id"] = json!(reply_id);
    }
    // Media / sticker (v1.4.37 / server 0.6.12): same shape the
    // client decodes for 1-1 messages, so members render stickers
    // as stickers and auto-download group media.
    if let Some(media_kind) = &req.media_kind {
        envelope_json["media_kind"] = json!(media_kind);
    }
    if let Some(media_id) = &req.media_id {
        envelope_json["media_id"] = json!(media_id);
    }
    if let Some(file_name) = &req.file_name {
        envelope_json["file_name"] = json!(file_name);
    }
    // Voice length (v1.4.41 / server 0.6.13): same shape the
    // client decodes for 1-1 messages.
    if let Some(duration_sec) = &req.duration_sec {
        envelope_json["duration_sec"] = json!(duration_sec);
    }
    let envelope = STANDARD.encode(envelope_json.to_string().as_bytes());
    let mut sent_to = 0usize;
    for member_id in &others {
        let envelope_id = uuid::Uuid::new_v4().to_string();
        // Same live frame ws.rs sends for 1-1 messages.
        let frame = json!({
            "type": "message",
            "from": user_id,
            "envelope": envelope,
            "id": envelope_id,
        })
        .to_string();
        let online = {
            let peers = state.peers.lock().await;
            match peers.get(member_id) {
                Some((tx, _)) => tx.send(frame).is_ok(),
                None => false,
            }
        };
        if !online {
            // Offline: stored, delivered (then deleted) on next connect.
            let db = state.db.lock().await;
            db::store_envelope(&db, &envelope_id, member_id, &user_id, &envelope)?;
        }
        sent_to += 1;
    }
    {
        let db = state.db.lock().await;
        db::touch_last_active(&db, &user_id)?;
    }
    Ok(Json(json!({ "sent_to": sent_to })))
}
