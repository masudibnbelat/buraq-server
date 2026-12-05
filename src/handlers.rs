//! HTTP handlers — Phase 1 only.
//!
//! Public:  GET  /            GET  /health
//!           POST /register   POST /login
//!           GET  /users/:username/exists
//!           GET  /users/:username/public-key
//!           GET  /users/:username/profile
//!           GET  /users/:username/avatar
//!           POST /recovery/start   POST /recovery/verify-phrase
//! Authed (Bearer token, or ?token= for downloads): POST /recovery/cancel
//!           POST /users/me/display-name   POST /users/me/avatar
//!           DELETE /users/me/avatar
//!           POST /groups   GET /groups/mine   GET /groups/:id
//!           POST /groups/:id/messages
//!           POST /groups/:id/rename   POST /groups/:id/members
//!           POST /groups/:id/members/remove   POST /groups/:id/leave
//!           POST /groups/:id/nickname
//!           POST /groups/:id/photo   DELETE /groups/:id/photo
//!           GET /groups/:id/photo   POST /groups/:id/invite
//!           GET /group-invite/:code   POST /group-invite/:code/join
//!           GET /invite-group/:code (public join page)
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
//! Group-event sentences are the second exception: each group
//! mutation handler composes one short sentence from the actor
//! username + the change (never message content) and fans it out
//! as a kind "group-event" envelope — the app renders it as a
//! system row. Same envelope-only storage, deleted on delivery.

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
    response::{Html, Response},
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
                      "/recovery/verify-phrase", "/recovery/cancel", "/ws", "/media/upload", "/media/:id"]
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
    // v1.0.3: no recovery phrase is generated any more. The
    // recovery credential is the 1-3 words the user sets right
    // after registration (POST /recovery/secret/set). The
    // recovery_phrase_hash column is NOT NULL and old rows carry
    // a hash in it, so it is filled with the hash of a random
    // value nobody can ever present — a placeholder, never
    // returned, never verified against anything.
    let user = User {
        id: uuid::Uuid::new_v4().to_string(),
        username: req.username.clone(),
        password_hash: auth::hash_secret(&req.password)?,
        dob_hash,
        public_key: req.public_key,
        recovery_phrase_hash: auth::hash_secret(&uuid::Uuid::new_v4().to_string())?,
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
/// .webp|.tpe and served publicly. The client should crop/resize
/// before uploading. WebP accepted since 0.6.15 (the app sends
/// WebP first since 1.6.5, with a JPEG fallback for older
/// servers). Encrypted photos (app 2.3.0, server 1.1.6) arrive as
/// `application/octet-stream` with the "TPE1" magic and are stored
/// as .tpe — the server never sees the photo.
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
    // v1.1.6 (photo E2EE): an encrypted photo arrives as
    // `application/octet-stream` with the "TPE1" magic — the
    // server stores the ciphertext opaquely and never sees the
    // photo. Stored as <user_id>.tpe, served as octet-stream.
    // Anything else with that content type is still rejected.
    let is_encrypted = content_type == "application/octet-stream"
        && body.len() >= 4
        && body[0] == b'T'
        && body[1] == b'P'
        && body[2] == b'E'
        && body[3] == b'1';
    let ext = match content_type {
        "image/jpeg" => "jpg",
        "image/png" => "png",
        // v0.6.15: WebP avatars — the app sends WebP first since
        // 1.6.5. Extension "webp", stored as <user_id>.webp.
        "image/webp" => "webp",
        "application/octet-stream" if is_encrypted => "tpe",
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
    // (Encrypted photos carry their own "TPE1" magic, checked
    // above — no image sniffing applies to them.)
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
    if ext != "tpe"
        && ((ext == "jpg" && !is_jpeg)
            || (ext == "png" && !is_png)
            || (ext == "webp" && !is_webp))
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
    for old_ext in ["jpg", "png", "webp", "tpe"] {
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
        // v1.1.6: encrypted photos (.tpe) are served as opaque
        // bytes — the app decrypts them, the server never sees
        // the photo.
        let ct = if rel.ends_with(".webp") {
            "image/webp"
        } else if rel.ends_with(".png") {
            "image/png"
        } else if rel.ends_with(".tpe") {
            "application/octet-stream"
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
// Recovery — DOB only identifies, the 1-3 recovery words are the
// only proof. New password takes effect 24h AFTER the words are
// confirmed.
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
    // and the recovery words still have to be proven next.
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
        "message": "Account identified. Enter your recovery words and a new password. The new password takes effect 24 hours AFTER confirmation, and the old device can cancel until then.",
    })))
}

#[derive(Deserialize)]
pub struct RecoveryVerifyWordsReq {
    pub username: String,
    pub recovery_words: String,
}

/// Verify-only words check (server 1.0.2 checked the 12-word
/// phrase; v1.0.3 checks the 1-3 recovery words instead): proves
/// the words WITHOUT starting a password recovery — the app's
/// Black Hole "Forgot PIN" uses this. The words are compared
/// against the stored Argon2id hash (db::get_recovery_words_hash)
/// with `auth::verify_secret`, and the same 5/hour per-IP rate
/// limit applies — but nothing is created or changed on success:
/// no recovery request, no new password, no 24h delay. The
/// password-recovery confirm cannot do this job: it queues a
/// password change, so reusing it for a PIN reset would silently
/// start an account password recovery. No words set on the
/// account → 404 telling the user to set them in Settings first
/// (there is no fallback credential).
pub async fn recovery_verify_words(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    Json(req): Json<RecoveryVerifyWordsReq>,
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
    let stored = match db::get_recovery_words_hash(&db, &user.id)? {
        Some(h) => h,
        None => {
            return Err(ApiError::not_found(
                "no recovery words set for this account — set your recovery words in Settings first",
            ));
        }
    };
    let words = auth::normalize_recovery_words(&req.recovery_words);
    if !auth::verify_secret(&words, &stored) {
        return Err(ApiError::unauthorized("wrong recovery words"));
    }
    tracing::info!(username = %user.username, "recovery words verified (no recovery started)");
    Ok(Json(json!({
        "ok": true,
        "username": user.username,
        "message": "Recovery words correct.",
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
        "groups": groups.iter().map(group_json).collect::<Vec<_>>(),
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
    if text.is_empty() || text.chars().count() > 100000 {
        return Err(ApiError::bad_request(
            "text must be 1..=100000 characters",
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

// ---------------------------------------------------------------------------
// Group management (v1.0.4) — every member can do all of these.
//
// The old app kept renames / adds / removes / nicknames in
// SharedPreferences on one phone only, so a rename never showed in
// the chat list, in the inbox header, or on the other phone, and a
// member added locally never received the group's messages (the
// server did not know them). Now the server is the source of truth:
// every change below writes the DB and fans a kind "group-meta"
// envelope out to the members, so their apps refresh the group
// from /groups/mine at once — live when online, stored + delivered
// on reconnect when offline.
// ---------------------------------------------------------------------------

/// One group's public shape, shared by list / get / mutations:
/// name, members, photo flag + version (the app's `?v=`
/// cache-buster), and nicknames as a {username: nickname} map.
fn group_json(g: &db::GroupInfo) -> serde_json::Value {
    json!({
        "group_id": g.group_id,
        "name": g.name,
        "members": g.members,
        "created_at": g.created_at,
        "has_photo": g.photo_path.is_some(),
        "photo_version": g.photo_version,
        "nicknames": g
            .nicknames
            .iter()
            .map(|(u, n)| (u.clone(), n.clone()))
            .collect::<HashMap<String, String>>(),
    })
}

/// Require membership of a group (404 when the group does not
/// exist, 403 when the caller is not a member). Returns the group
/// row + the caller's username, so the caller can reuse both.
async fn require_group_member(
    state: &AppState,
    group_id: &str,
    user_id: &str,
) -> Result<(db::GroupInfo, String), ApiError> {
    let (group, actor) = {
        let db = state.db.lock().await;
        let group = db::get_group(&db, group_id)?
            .ok_or_else(|| ApiError::not_found("no such group"))?;
        if !db::is_group_member(&db, group_id, user_id)? {
            return Err(ApiError::forbidden(
                "you are not a member of this group",
            ));
        }
        let actor = db::get_user_by_id(&db, user_id)?
            .ok_or_else(|| ApiError::unauthorized("account not found"))?;
        (group, actor.username)
    };
    Ok((group, actor))
}

/// Fan a kind "group-meta" envelope out to `recipients`: the
/// envelope carries only the group id — the app refreshes the
/// group from /groups/mine on receipt. Same live-or-stored
/// delivery as a group message (live frame when the member's
/// socket is up, stored envelope otherwise), so an offline
/// member still picks the change up on reconnect. The actor
/// never gets their own event back.
async fn fan_out_group_meta(
    state: &AppState,
    group_id: &str,
    actor_id: &str,
    actor_username: &str,
    recipients: &[String],
) {
    let envelope = STANDARD.encode(
        json!({
            "from": actor_username,
            "kind": "group-meta",
            "group_id": group_id,
            "text": "",
        })
        .to_string()
        .as_bytes(),
    );
    for member_id in recipients {
        if member_id == actor_id {
            continue;
        }
        let envelope_id = uuid::Uuid::new_v4().to_string();
        // Same live frame ws.rs sends for 1-1 messages.
        let frame = json!({
            "type": "message",
            "from": actor_id,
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
            let _ = db::store_envelope(&db, &envelope_id, member_id, actor_id, &envelope);
        }
    }
}

/// Fan a kind "group-event" envelope out to `recipients` — a
/// WhatsApp-style system row for a group change (rename, photo,
/// nickname, add, remove, leave, join). The server composes the
/// sentence, so every member sees the identical text. Unlike the
/// meta fan-out, the ACTOR is included: their phone needs the
/// row in its own inbox too (it only made an HTTP call — no
/// envelope would ever reach it otherwise). Same live-or-stored
/// delivery as a group message, so an offline member picks the
/// event up on reconnect; the phone persists the row in its
/// local history, like the accept / decline rows.
async fn fan_out_group_event(
    state: &AppState,
    group_id: &str,
    actor_id: &str,
    actor_username: &str,
    recipients: &[String],
    event_text: &str,
) {
    let envelope = STANDARD.encode(
        json!({
            "from": actor_username,
            "kind": "group-event",
            "group_id": group_id,
            "text": event_text,
        })
        .to_string()
        .as_bytes(),
    );
    for member_id in recipients {
        let envelope_id = uuid::Uuid::new_v4().to_string();
        // Same live frame ws.rs sends for 1-1 messages.
        let frame = json!({
            "type": "message",
            "from": actor_id,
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
            let _ = db::store_envelope(&db, &envelope_id, member_id, actor_id, &envelope);
        }
    }
}

/// Fresh group row after a mutation, or 404 when the group vanished.
fn fresh_group(
    db: &tokio::sync::MutexGuard<'_, rusqlite::Connection>,
    group_id: &str,
) -> Result<db::GroupInfo, ApiError> {
    db::get_group(db, group_id)?.ok_or_else(|| ApiError::not_found("no such group"))
}

#[derive(Deserialize)]
pub struct RenameGroupReq {
    pub name: String,
}

/// Rename a group. Any member may do it — no admin gate.
pub async fn rename_group(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Path(group_id): Path<String>,
    Json(req): Json<RenameGroupReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    let name = req.name.trim().to_string();
    if name.is_empty() || name.chars().count() > 32 {
        return Err(ApiError::bad_request(
            "group name must be 1..=32 characters",
        ));
    }
    let (_group, actor_username) =
        require_group_member(&state, &group_id, &user_id).await?;
    let (fresh, member_ids) = {
        let db = state.db.lock().await;
        db::rename_group(&db, &group_id, &name)?;
        db::touch_last_active(&db, &user_id)?;
        let fresh = fresh_group(&db, &group_id)?;
        let member_ids = db::get_group_member_ids(&db, &group_id)?;
        (fresh, member_ids)
    };
    fan_out_group_meta(
        &state,
        &group_id,
        &user_id,
        &actor_username,
        &member_ids,
    )
    .await;
    fan_out_group_event(
        &state,
        &group_id,
        &user_id,
        &actor_username,
        &member_ids,
        &format!("@{actor_username} changed the group name to {name}"),
    )
    .await;
    Ok(Json(group_json(&fresh)))
}

#[derive(Deserialize)]
pub struct AddGroupMemberReq {
    pub username: String,
}

/// Add one member. Any member may do it — including re-adding a
/// member who was removed (INSERT OR IGNORE makes that a plain
/// success). The new member gets the meta event too, so the group
/// appears in their list at once, before their first message.
pub async fn add_group_member(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Path(group_id): Path<String>,
    Json(req): Json<AddGroupMemberReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    let (_group, actor_username) =
        require_group_member(&state, &group_id, &user_id).await?;
    let uname = req.username.trim().to_string();
    if uname.is_empty() {
        return Err(ApiError::bad_request("username is required"));
    }
    let (fresh, member_ids) = {
        let db = state.db.lock().await;
        let target = db::get_user_by_username(&db, &uname)?.ok_or_else(|| {
            ApiError::bad_request(format!("unknown username: {uname}"))
        })?;
        db::add_group_member(&db, &group_id, &target.id)?;
        db::touch_last_active(&db, &user_id)?;
        let fresh = fresh_group(&db, &group_id)?;
        let member_ids = db::get_group_member_ids(&db, &group_id)?;
        (fresh, member_ids)
    };
    fan_out_group_meta(
        &state,
        &group_id,
        &user_id,
        &actor_username,
        &member_ids,
    )
    .await;
    fan_out_group_event(
        &state,
        &group_id,
        &user_id,
        &actor_username,
        &member_ids,
        &format!("@{actor_username} added @{uname}"),
    )
    .await;
    Ok(Json(group_json(&fresh)))
}

#[derive(Deserialize)]
pub struct RemoveGroupMemberReq {
    pub username: String,
}

/// Remove one member. Any member may do it — no admin gate. The
/// removed member gets the meta event too, so their phone drops
/// the group from its list at once. Removing yourself is refused
/// here: leave the group instead (POST /groups/:id/leave).
pub async fn remove_group_member(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Path(group_id): Path<String>,
    Json(req): Json<RemoveGroupMemberReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    let (_group, actor_username) =
        require_group_member(&state, &group_id, &user_id).await?;
    let uname = req.username.trim().to_string();
    if uname.is_empty() {
        return Err(ApiError::bad_request("username is required"));
    }
    if uname == actor_username {
        return Err(ApiError::bad_request(
            "you cannot remove yourself — leave the group instead",
        ));
    }
    let (fresh, recipients) = {
        let db = state.db.lock().await;
        let target = db::get_user_by_username(&db, &uname)?.ok_or_else(|| {
            ApiError::bad_request(format!("unknown username: {uname}"))
        })?;
        if !db::is_group_member(&db, &group_id, &target.id)? {
            return Err(ApiError::bad_request(
                "that user is not a member of this group",
            ));
        }
        db::remove_group_member(&db, &group_id, &target.id)?;
        db::touch_last_active(&db, &user_id)?;
        let fresh = fresh_group(&db, &group_id)?;
        let mut recipients = db::get_group_member_ids(&db, &group_id)?;
        // The removed member is told too — their list drops the
        // group instead of keeping a dead row that still gets
        // messages (the old local-only remove did exactly that).
        recipients.push(target.id);
        (fresh, recipients)
    };
    fan_out_group_meta(
        &state,
        &group_id,
        &user_id,
        &actor_username,
        &recipients,
    )
    .await;
    fan_out_group_event(
        &state,
        &group_id,
        &user_id,
        &actor_username,
        &recipients,
        &format!("@{actor_username} removed @{uname}"),
    )
    .await;
    Ok(Json(group_json(&fresh)))
}

/// Leave a group. Any member may leave at any time; the server
/// drops the membership, so the leaver stops receiving the
/// group's messages for real (the old local-only leave kept
/// them on the server's member list, so messages kept arriving).
pub async fn leave_group(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Path(group_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    let (_group, actor_username) =
        require_group_member(&state, &group_id, &user_id).await?;
    let member_ids = {
        let db = state.db.lock().await;
        db::remove_group_member(&db, &group_id, &user_id)?;
        db::touch_last_active(&db, &user_id)?;
        db::get_group_member_ids(&db, &group_id)?
    };
    fan_out_group_meta(
        &state,
        &group_id,
        &user_id,
        &actor_username,
        &member_ids,
    )
    .await;
    fan_out_group_event(
        &state,
        &group_id,
        &user_id,
        &actor_username,
        &member_ids,
        &format!("@{actor_username} left the group"),
    )
    .await;
    Ok(Json(json!({ "group_id": group_id, "left": true })))
}

#[derive(Deserialize)]
pub struct SetGroupNicknameReq {
    pub username: String,
    pub nickname: String,
}

/// Set (or clear, with an empty nickname) one member's nickname
/// in this group. Any member may nickname any member — no admin
/// gate. The nickname lives on the server now, so every member
/// sees the same name in the member list and in message bubbles.
pub async fn set_group_nickname(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Path(group_id): Path<String>,
    Json(req): Json<SetGroupNicknameReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    let (_group, actor_username) =
        require_group_member(&state, &group_id, &user_id).await?;
    let uname = req.username.trim().to_string();
    let nickname = req.nickname.trim().to_string();
    if uname.is_empty() {
        return Err(ApiError::bad_request("username is required"));
    }
    if nickname.chars().count() > 32 {
        return Err(ApiError::bad_request(
            "nickname must be at most 32 characters",
        ));
    }
    let (fresh, member_ids) = {
        let db = state.db.lock().await;
        let target = db::get_user_by_username(&db, &uname)?.ok_or_else(|| {
            ApiError::bad_request(format!("unknown username: {uname}"))
        })?;
        if !db::is_group_member(&db, &group_id, &target.id)? {
            return Err(ApiError::bad_request(
                "that user is not a member of this group",
            ));
        }
        db::set_group_nickname(&db, &group_id, &target.id, &nickname)?;
        db::touch_last_active(&db, &user_id)?;
        let fresh = fresh_group(&db, &group_id)?;
        let member_ids = db::get_group_member_ids(&db, &group_id)?;
        (fresh, member_ids)
    };
    fan_out_group_meta(
        &state,
        &group_id,
        &user_id,
        &actor_username,
        &member_ids,
    )
    .await;
    let event_text = if nickname.is_empty() {
        format!("@{actor_username} removed @{uname}'s nickname")
    } else {
        format!("@{actor_username} set @{uname}'s nickname to {nickname}")
    };
    fan_out_group_event(
        &state,
        &group_id,
        &user_id,
        &actor_username,
        &member_ids,
        &event_text,
    )
    .await;
    Ok(Json(group_json(&fresh)))
}

/// One group by id (name, members, photo, nicknames). Any member
/// may read it — the app uses it to refresh the group after
/// opening Group Info or returning from it.
pub async fn get_group(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Path(group_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    let (group, _) = require_group_member(&state, &group_id, &user_id).await?;
    Ok(Json(group_json(&group)))
}

/// Validate an image upload (group photo — same rules as a
/// profile avatar: JPEG / PNG / WebP by content type AND magic
/// bytes, max 512 KB). Returns the extension to store it under.
/// v1.1.6 (photo E2EE): an encrypted photo arrives as
/// `application/octet-stream` with the "TPE1" magic — stored as
/// .tpe, served as opaque bytes, never inspected.
fn image_ext_for_upload(
    content_type: &str,
    body: &[u8],
) -> Result<&'static str, ApiError> {
    // Encrypted photos carry their own magic — checked before
    // any image sniffing.
    let is_encrypted = content_type == "application/octet-stream"
        && body.len() >= 4
        && body[0] == b'T'
        && body[1] == b'P'
        && body[2] == b'E'
        && body[3] == b'1';
    if is_encrypted {
        if body.len() > AVATAR_MAX_BYTES {
            return Err(ApiError::bad_request("photo too large (max 512 KB)"));
        }
        return Ok("tpe");
    }
    let ext = match content_type {
        "image/jpeg" => "jpg",
        "image/png" => "png",
        "image/webp" => "webp",
        _ => {
            return Err(ApiError::bad_request(
                "photo must be image/jpeg, image/png or image/webp",
            ))
        }
    };
    if body.len() > AVATAR_MAX_BYTES {
        return Err(ApiError::bad_request("photo too large (max 512 KB)"));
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
    Ok(ext)
}

/// Set a group's photo. Any member may do it — no admin gate.
/// Stored at <MEDIA_DIR>/group-avatars/<group_id>.<ext>; the
/// version bumps, so the app's `?v=` URL shows the new photo in
/// the chat list, the inbox header and the group profile at once.
pub async fn upload_group_photo(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Path(group_id): Path<String>,
    body: Bytes,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    let (_group, actor_username) =
        require_group_member(&state, &group_id, &user_id).await?;
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim();
    let ext = image_ext_for_upload(content_type, &body)?;
    let dir = state.media_dir.join("group-avatars");
    std::fs::create_dir_all(&dir)
        .map_err(|_| ApiError::internal("could not create group photo directory"))?;
    let file_name = format!("{group_id}.{ext}");
    let rel_path = format!("group-avatars/{file_name}");
    std::fs::write(dir.join(&file_name), &body)
        .map_err(|_| ApiError::internal("could not save group photo"))?;
    // A re-upload in a different format leaves the old file
    // behind — remove the other extensions (same as avatars).
    for old_ext in ["jpg", "png", "webp", "tpe"] {
        if old_ext != ext {
            let _ = std::fs::remove_file(dir.join(format!("{group_id}.{old_ext}")));
        }
    }
    let (version, member_ids) = {
        let db = state.db.lock().await;
        let version = db::set_group_photo(&db, &group_id, &rel_path)?;
        db::touch_last_active(&db, &user_id)?;
        let member_ids = db::get_group_member_ids(&db, &group_id)?;
        (version, member_ids)
    };
    fan_out_group_meta(
        &state,
        &group_id,
        &user_id,
        &actor_username,
        &member_ids,
    )
    .await;
    fan_out_group_event(
        &state,
        &group_id,
        &user_id,
        &actor_username,
        &member_ids,
        &format!("@{actor_username} changed the group photo"),
    )
    .await;
    Ok(Json(json!({ "has_photo": true, "photo_version": version })))
}

/// Remove a group's photo. Any member may do it. Idempotent —
/// removing when there is no photo still returns 200.
pub async fn delete_group_photo(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Path(group_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    let (_group, actor_username) =
        require_group_member(&state, &group_id, &user_id).await?;
    let (old_path, member_ids) = {
        let db = state.db.lock().await;
        let old = db::clear_group_photo(&db, &group_id)?;
        db::touch_last_active(&db, &user_id)?;
        let member_ids = db::get_group_member_ids(&db, &group_id)?;
        (old, member_ids)
    };
    if let Some(rel) = old_path {
        let _ = std::fs::remove_file(state.media_dir.join(&rel));
    }
    let version = {
        let db = state.db.lock().await;
        db::get_group(&db, &group_id)
            .ok()
            .flatten()
            .map(|g| g.photo_version)
            .unwrap_or(0)
    };
    fan_out_group_meta(
        &state,
        &group_id,
        &user_id,
        &actor_username,
        &member_ids,
    )
    .await;
    fan_out_group_event(
        &state,
        &group_id,
        &user_id,
        &actor_username,
        &member_ids,
        &format!("@{actor_username} removed the group photo"),
    )
    .await;
    Ok(Json(json!({ "has_photo": false, "photo_version": version })))
}

/// Serve a group's photo by group id (public, like avatars — the
/// group id is an unguessable UUID, and the app's NetworkImage
/// cannot send an auth header). 404 when the group has no photo.
pub async fn get_group_photo(
    State(state): State<AppState>,
    Path(group_id): Path<String>,
) -> Result<Response, ApiError> {
    let (rel_path, content_type) = {
        let db = state.db.lock().await;
        let (rel, _version) = db::get_group_photo(&db, &group_id)?
            .ok_or_else(|| ApiError::not_found("no group photo"))?;
        let ct = if rel.ends_with(".webp") {
            "image/webp"
        } else if rel.ends_with(".png") {
            "image/png"
        } else if rel.ends_with(".tpe") {
            // v1.1.6: encrypted group photo — opaque bytes.
            "application/octet-stream"
        } else {
            "image/jpeg"
        };
        (rel, ct)
    };
    let bytes = match std::fs::read(state.media_dir.join(&rel_path)) {
        Ok(b) => b,
        Err(_) => {
            // The file is gone (a Render restart wiped it) but the
            // DB still claims a photo — clear the stale flag so
            // has_photo stops lying, then 404 honestly (same as
            // get_avatar).
            let db = state.db.lock().await;
            let _ = db::clear_group_photo(&db, &group_id);
            return Err(ApiError::not_found("no group photo"));
        }
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .body(axum::body::Body::from(bytes))
        .map_err(|_| ApiError::internal("could not build group photo response"))
}

// ---------------------------------------------------------------------------
// Group invites (v1.0.4)
// ---------------------------------------------------------------------------

/// One stable invite code per group: 16 alphanumeric chars.
fn random_invite_code() -> String {
    use rand::{distributions::Alphanumeric, Rng};
    rand::thread_rng()
        .sample_iter(&Alphanumeric)
        .take(16)
        .map(char::from)
        .collect()
}

/// Create (or return the existing) invite code for a group. Any
/// member may do it. The code never changes, so a shared QR keeps
/// working. The app builds the shareable link from this code:
/// `<server>/invite-group/<code>`.
pub async fn create_group_invite(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Path(group_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    let (_group, _) = require_group_member(&state, &group_id, &user_id).await?;
    let code = {
        let db = state.db.lock().await;
        // Retry once on a (vanishingly unlikely) code collision
        // with another group's code.
        match db::get_or_create_group_invite(&db, &group_id, &user_id, &random_invite_code())
        {
            Ok(c) => c,
            Err(_) => db::get_or_create_group_invite(
                &db,
                &group_id,
                &user_id,
                &random_invite_code(),
            )?,
        }
    };
    Ok(Json(json!({ "group_id": group_id, "invite_code": code })))
}

/// Invite preview (authed): what the app shows before joining —
/// name, member count, photo flag, and whether I am already a
/// member. 404 for an unknown code.
pub async fn preview_group_invite(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Path(code): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    let (group, is_member) = {
        let db = state.db.lock().await;
        let group_id = db::get_group_id_by_invite_code(&db, &code)?
            .ok_or_else(|| ApiError::not_found("unknown invite code"))?;
        let group = db::get_group(&db, &group_id)?
            .ok_or_else(|| ApiError::not_found("unknown invite code"))?;
        let is_member = db::is_group_member(&db, &group_id, &user_id)?;
        (group, is_member)
    };
    Ok(Json(json!({
        "group_id": group.group_id,
        "name": group.name,
        "member_count": group.members.len(),
        "has_photo": group.photo_path.is_some(),
        "photo_version": group.photo_version,
        "is_member": is_member,
    })))
}

/// Join a group through its invite code. Idempotent — joining a
/// group I am already in is a plain success returning the group.
pub async fn join_group_via_invite(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Path(code): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    let actor_username = {
        let db = state.db.lock().await;
        let actor = db::get_user_by_id(&db, &user_id)?
            .ok_or_else(|| ApiError::unauthorized("account not found"))?;
        actor.username
    };
    let group_id = {
        let db = state.db.lock().await;
        db::get_group_id_by_invite_code(&db, &code)?
            .ok_or_else(|| ApiError::not_found("unknown invite code"))?
    };
    let (fresh, member_ids) = {
        let db = state.db.lock().await;
        db::add_group_member(&db, &group_id, &user_id)?;
        db::touch_last_active(&db, &user_id)?;
        let fresh = fresh_group(&db, &group_id)?;
        let member_ids = db::get_group_member_ids(&db, &group_id)?;
        (fresh, member_ids)
    };
    fan_out_group_meta(
        &state,
        &group_id,
        &user_id,
        &actor_username,
        &member_ids,
    )
    .await;
    fan_out_group_event(
        &state,
        &group_id,
        &user_id,
        &actor_username,
        &member_ids,
        &format!("@{actor_username} joined the group"),
    )
    .await;
    Ok(Json(group_json(&fresh)))
}

/// Escape user text for the invite page (group names are user input).
fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// The public join page for a group invite link:
/// GET /invite-group/<code>. No login needed — the code is the
/// credential, like the share viewer page. Shows the group name
/// and a big "Open in Tabut" button (tabut:// deep link, handled
/// by the app); an unknown code gets a plain invalid-link page.
/// The page never reveals more than the group name + member count.
pub async fn group_invite_page(
    State(state): State<AppState>,
    Path(code): Path<String>,
) -> Html<String> {
    let group = {
        let db = state.db.lock().await;
        match db::get_group_id_by_invite_code(&db, &code) {
            Ok(Some(id)) => db::get_group(&db, &id).ok().flatten(),
            _ => None,
        }
    };
    let page = match group {
        None => format!(
            r#"<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Tabut — Invalid invite</title>
<style>body{{background:#111;color:#eee;font-family:system-ui,sans-serif;display:flex;min-height:100vh;margin:0;align-items:center;justify-content:center}}main{{text-align:center;padding:24px;max-width:420px}}h1{{font-size:22px}}p{{color:#aaa;line-height:1.5}}</style>
</head><body><main><h1>This invite link is invalid or expired</h1>
<p>Ask a group member for a fresh invite link, or scan the group's QR code in the Tabut app.</p></main></body></html>"#
        ),
        Some(g) => {
            let name = html_escape(&g.name);
            let count = g.members.len();
            let members = if count == 1 {
                "1 member".to_string()
            } else {
                format!("{count} members")
            };
            format!(
                r#"<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Tabut — Join {name}</title>
<style>body{{background:#111;color:#eee;font-family:system-ui,sans-serif;display:flex;min-height:100vh;margin:0;align-items:center;justify-content:center}}main{{text-align:center;padding:24px;max-width:420px}}h1{{font-size:24px;margin:8px 0 4px}}p{{color:#aaa;line-height:1.5}}a.btn{{display:inline-block;margin-top:20px;padding:14px 28px;border-radius:999px;background:#2D36EF;color:#fff;text-decoration:none;font-weight:700;font-size:17px}}small{{display:block;margin-top:16px;color:#777}}</style>
</head><body><main><div style="font-size:13px;letter-spacing:2px;color:#888">TABUT GROUP INVITE</div>
<h1>{name}</h1><p>{members}</p>
<a class="btn" href="tabut://group-invite/{code}">Open in Tabut to join</a>
<small>Tap the button above — Tabut opens and joins you to the group.<br>Or open Tabut and scan the group's QR code instead.</small></main></body></html>"#,
                name = name,
                members = members,
                code = code,
            )
        }
    };
    Html(page)
}

/// Profile invite page (v1.1.1): `GET /invite/:username` — the
/// https link every profile QR now encodes. Modelled on
/// [group_invite_page]: an invalid username gets a plain page,
/// a real user gets their name + an "Open in Tabut" button that
/// deep-links `tabut://user/<username>` into the app's profile.
/// Public — no auth, same as the group invite page. The button
/// colour is the current app blue (#0079FF, v2.0.3).
pub async fn user_invite_page(
    State(state): State<AppState>,
    Path(username): Path<String>,
) -> Html<String> {
    let user = {
        let db = state.db.lock().await;
        db::get_user_by_username(&db, &username.to_lowercase()).ok().flatten()
    };
    let page = match user {
        None => format!(
            r#"<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Tabut — Invalid invite</title>
<style>body{{background:#111;color:#eee;font-family:system-ui,sans-serif;display:flex;min-height:100vh;margin:0;align-items:center;justify-content:center}}main{{text-align:center;padding:24px;max-width:420px}}h1{{font-size:22px}}p{{color:#aaa;line-height:1.5}}</style>
</head><body><main><h1>This invite link is invalid</h1>
<p>No Tabut user with that name exists. Ask them for a fresh invite link, or scan their QR code in the Tabut app.</p></main></body></html>"#
        ),
        Some(u) => {
            let name = html_escape(
                u.display_name.as_deref().unwrap_or("").trim(),
            );
            let shown = if name.is_empty() {
                html_escape(&u.username)
            } else {
                name
            };
            let uname = html_escape(&u.username);
            format!(
                r#"<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Tabut — Chat with {shown}</title>
<style>body{{background:#111;color:#eee;font-family:system-ui,sans-serif;display:flex;min-height:100vh;margin:0;align-items:center;justify-content:center}}main{{text-align:center;padding:24px;max-width:420px}}h1{{font-size:24px;margin:8px 0 4px}}p{{color:#aaa;line-height:1.5}}a.btn{{display:inline-block;margin-top:20px;padding:14px 28px;border-radius:999px;background:#0079FF;color:#fff;text-decoration:none;font-weight:700;font-size:17px}}small{{display:block;margin-top:16px;color:#777}}</style>
</head><body><main><div style="font-size:13px;letter-spacing:2px;color:#888">TABUT PROFILE INVITE</div>
<h1>{shown}</h1><p>@{uname}</p>
<a class="btn" href="tabut://user/{uname}">Open in Tabut</a>
<small>Tap the button above — Tabut opens their profile.<br>Or open Tabut and scan their QR code instead.</small></main></body></html>"#,
                shown = shown,
                uname = uname,
            )
        }
    };
    Html(page)
}
