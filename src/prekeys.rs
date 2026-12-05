//! X3DH one-time prekeys (v1.1.7).
//!
//! The app's Double Ratchet (v2.2.0) roots its very first message
//! in the static shared secret — recoverable if the static key is
//! stolen AND that first message was recorded. X3DH fixes the
//! first message: the sender fetches the receiver's prekey bundle
//! (a long-lived signed prekey + one one-time prekey), mixes four
//! DH outputs into the session secret, and the receiver DELETES
//! the one-time prekey after using it — so even a later static-key
//! theft cannot re-derive the first message's key.
//!
//! This module is ONLY a directory, like keys.rs: it stores the
//! base64 X25519 public keys a user uploads and serves them to
//! anyone who asks. The server NEVER does crypto here — no key
//! generation, no encryption, no decryption. A served key is
//! public by design; the one-time prekey's PRIVATE half never
//! leaves the owner's phone.
//!
//! Endpoints (wired in main.rs):
//!   POST /prekeys            upload my signed prekey and/or a
//!                            batch of one-time prekeys (authed).
//!                            A signed prekey in the body REPLACES
//!                            the user's whole prekey set (a new
//!                            signed prekey means a new identity
//!                            session — reinstall/regeneration —
//!                            and the old one-time keys are dead:
//!                            their private halves are gone with
//!                            the old install). A batch without a
//!                            signed prekey only ADDS keys.
//!   GET  /prekeys/:username  fetch a user's bundle (authed):
//!                            {signed_prekey, one_time_prekey,
//!                            onetime_remaining}. The one-time
//!                            prekey is CONSUMED by the fetch
//!                            (deleted in the same locked section,
//!                            so two senders never get the same
//!                            one). Null when none is left — the
//!                            sender then does X3DH without DH4
//!                            (Signal's fallback). Same 404 for an
//!                            unknown user or no prekeys at all
//!                            (no enumeration).
//!   GET  /prekeys/me         my own signed prekey + how many
//!                            one-time prekeys I have left (authed,
//!                            for the app's top-up check).
//!
//! NOTE: there is NO signature on the signed prekey in v1 —
//! X25519 is a DH key, not a signing key, so the app has no
//! signing identity to sign it with. The bundle is trusted via
//! the same server trust as the /keys directory (a server that
//! serves a fake signed prekey could already serve a fake
//! identity key). An Ed25519 signing identity is the future step
//! if first-contact server-MITM resistance is wanted.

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

/// DDL for the prekeys table. Called once at startup in main.rs,
/// right after ensure_identity_keys_table — also safe to call on
/// an existing database (IF NOT EXISTS).
pub fn ensure_prekeys_table(
    conn: &rusqlite::Connection,
) -> Result<(), rusqlite::Error> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS prekeys (
             user_id TEXT NOT NULL,
             kind TEXT NOT NULL,
             key_id INTEGER NOT NULL,
             public_key TEXT NOT NULL,
             created_at INTEGER NOT NULL,
             PRIMARY KEY (user_id, kind, key_id)
         );",
    )
}

/// One public key in an upload body: {id, public_key}.
#[derive(Deserialize)]
pub struct PrekeyUpload {
    pub id: i64,
    pub public_key: String,
}

/// POST /prekeys — upload my signed prekey and/or one-time
/// prekeys. Body: {"signed_prekey": {"id", "public_key"}?,
/// "one_time_prekeys": [{"id", "public_key"}]}. Every public key
/// must be valid base64 of exactly 32 bytes; every id must be a
/// positive integer. A signed prekey replaces the user's whole
/// prekey set (see the module docs); otherwise keys are added
/// (existing ids are left alone).
#[derive(Deserialize)]
pub struct UploadPrekeysReq {
    pub signed_prekey: Option<PrekeyUpload>,
    #[serde(default)]
    pub one_time_prekeys: Vec<PrekeyUpload>,
}

fn valid_prekey(key: &str) -> Result<(), ApiError> {
    let k = key.trim();
    if k.is_empty() {
        return Err(ApiError::bad_request("public_key is required"));
    }
    let decoded = STANDARD
        .decode(k)
        .map_err(|_| ApiError::bad_request("public_key is not valid base64"))?;
    if decoded.len() != 32 {
        return Err(ApiError::bad_request(
            "public_key must be a 32-byte X25519 public key",
        ));
    }
    Ok(())
}

pub async fn upload_prekeys(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<UploadPrekeysReq>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    if let Some(spk) = &req.signed_prekey {
        if spk.id <= 0 {
            return Err(ApiError::bad_request("signed prekey id must be > 0"));
        }
        valid_prekey(&spk.public_key)?;
    }
    for opk in &req.one_time_prekeys {
        if opk.id <= 0 {
            return Err(ApiError::bad_request(
                "one-time prekey id must be > 0",
            ));
        }
        valid_prekey(&opk.public_key)?;
    }
    if req.signed_prekey.is_none() && req.one_time_prekeys.is_empty() {
        return Err(ApiError::bad_request("nothing to upload"));
    }
    let now = chrono::Utc::now().timestamp();
    let db = state.db.lock().await;
    if let Some(spk) = &req.signed_prekey {
        // A new signed prekey means a new identity session — the
        // old one-time keys are dead (their private halves are
        // gone with the old install), so the whole set is replaced.
        db::delete_prekeys(&db, &user_id)?;
        db::upsert_prekey(
            &db,
            &user_id,
            "signed",
            spk.id,
            spk.public_key.trim(),
            now,
        )?;
    }
    for opk in &req.one_time_prekeys {
        db::upsert_prekey(
            &db,
            &user_id,
            "onetime",
            opk.id,
            opk.public_key.trim(),
            now,
        )?;
    }
    let count = db::count_onetime_prekeys(&db, &user_id)?;
    Ok(Json(json!({ "ok": true, "onetime_count": count })))
}

/// GET /prekeys/me — my own signed prekey + how many one-time
/// prekeys I have left (for the app's top-up check).
pub async fn my_prekeys(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    let db = state.db.lock().await;
    let spk = db::get_signed_prekey(&db, &user_id)?;
    let count = db::count_onetime_prekeys(&db, &user_id)?;
    Ok(Json(json!({
        "signed_prekey": spk.map(|(id, key)| json!({"id": id, "public_key": key})),
        "onetime_count": count,
    })))
}

/// GET /prekeys/:username — fetch a user's bundle and consume one
/// one-time prekey. Same 404 for an unknown user or no prekeys
/// (no enumeration, same rule as /keys/:username).
pub async fn fetch_bundle(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Path(username): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let _caller = require_auth(&state, &headers, &query)?;
    let db = state.db.lock().await;
    let user = db::get_user_by_username(&db, &username)?
        .ok_or_else(|| ApiError::not_found("no prekeys for this user"))?;
    let spk = db::get_signed_prekey(&db, &user.id)?
        .ok_or_else(|| ApiError::not_found("no prekeys for this user"))?;
    // Consume the OLDEST one-time prekey (lowest id, FIFO) in
    // the same locked section as the read — two senders can
    // never be handed the same one.
    let opk = db::take_onetime_prekey(&db, &user.id)?;
    let remaining = db::count_onetime_prekeys(&db, &user.id)?;
    Ok(Json(json!({
        "username": username.to_lowercase(),
        "signed_prekey": {"id": spk.0, "public_key": spk.1},
        "one_time_prekey": opk.map(|(id, key)| json!({"id": id, "public_key": key})),
        "onetime_remaining": remaining,
    })))
}
