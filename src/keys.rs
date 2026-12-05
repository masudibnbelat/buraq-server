//! E2EE identity-key directory (v1.1.4).
//!
//! The app's 1-1 message E2EE (X25519 + AES-256-GCM, client-side
//! crypto) needs a place to publish and fetch public keys. This
//! module is ONLY a directory: it stores the base64 X25519 public
//! key a user uploads and serves it to anyone who asks. The server
//! NEVER does crypto here — no key generation, no encryption, no
//! decryption; it cannot read messages, and a key it serves is
//! public by design.
//!
//! Endpoints (wired in main.rs):
//!   POST /keys            upload/replace my public key (authed)
//!   GET  /keys/:username  fetch a user's public key (authed)
//!
//! NOTE: this is separate from the `public_key` column on the
//! users table (served at GET /users/:username/public-key), which
//! is the key collected at registration. identity_keys holds the
//! X25519 key the E2EE client uploads and rotates via POST /keys;
//! it is validated here to be exactly 32 bytes of base64.

use crate::{
    db,
    errors::ApiError,
    handlers::require_auth,
    state::AppState,
};
use axum::{
    extract::{Path, Query, State},
    http::HeaderMap,
    Json,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;

/// DDL for the identity_keys table. Called once at startup in
/// main.rs, right after ensure_story_tables — also safe to call on
/// an existing database (IF NOT EXISTS).
pub fn ensure_identity_keys_table(
    conn: &rusqlite::Connection,
) -> Result<(), rusqlite::Error> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS identity_keys (
             user_id TEXT PRIMARY KEY,
             public_key TEXT NOT NULL,
             updated_at INTEGER NOT NULL
         );",
    )
}

/// POST /keys — upload (or replace) my X25519 public key.
/// Body: {"public_key": "<base64, 32-byte X25519 public key>"}.
/// Anything else is a 400: empty, not base64, or not 32 bytes.
#[derive(Deserialize)]
pub struct UploadKeyReq {
    pub public_key: String,
}

pub async fn upload_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<UploadKeyReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    let key = req.public_key.trim();
    if key.is_empty() {
        return Err(ApiError::bad_request("public_key is required"));
    }
    let decoded = STANDARD
        .decode(key)
        .map_err(|_| ApiError::bad_request("public_key is not valid base64"))?;
    if decoded.len() != 32 {
        return Err(ApiError::bad_request(
            "public_key must be a 32-byte X25519 public key",
        ));
    }
    let now = chrono::Utc::now().timestamp();
    let db = state.db.lock().await;
    db::upsert_identity_key(&db, &user_id, key, now)?;
    Ok(Json(json!({ "ok": true })))
}

/// GET /keys/:username — fetch a user's X25519 public key.
/// 404 when the username does not exist OR the user has no key —
/// deliberately the same answer either way, so the endpoint does
/// not reveal which usernames exist.
pub async fn fetch_key(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Path(username): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    require_auth(&state, &headers, &query)?;
    let username = username.trim().to_lowercase();
    let db = state.db.lock().await;
    let user = db::get_user_by_username(&db, &username)?
        .ok_or_else(|| ApiError::not_found("no key for this user"))?;
    let key = db::get_identity_key(&db, &user.id)?
        .ok_or_else(|| ApiError::not_found("no key for this user"))?;
    Ok(Json(json!({
        "username": username,
        "public_key": key,
    })))
}
