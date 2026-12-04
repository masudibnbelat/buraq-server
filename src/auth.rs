//! Auth helpers: username rules, Argon2id password hashing, recovery
//! words (1-3 user-chosen words, normalised), and hand-rolled
//! HMAC-SHA256 tokens.
//!
//! No paid auth service, no JWT provider. A token is:
//!   base64url(user_id) "." base64url(expires_unix) "." base64url(hmac)
//! where hmac = HMAC-SHA256(secret, "user_id.expires").
//! Tokens live 30 days. The secret comes from `TOKEN_SECRET` — never
//! commit a real one (see `.env.example`).

use crate::errors::ApiError;
use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

pub const TOKEN_TTL_SECS: i64 = 30 * 24 * 60 * 60; // 30 days

/// Username rule: 4-32 chars (user asked for min 4, was 5),
/// lowercase English, digits, dot and underscore only; must not
/// start with a digit. Frontend enforces the same (models.dart).
pub fn validate_username(username: &str) -> Result<(), ApiError> {
    if username.len() < 4 || username.len() > 32 {
        return Err(ApiError::bad_request(
            "username must be 4-32 characters long",
        ));
    }
    if username
        .chars()
        .next()
        .map(|c| c.is_ascii_digit())
        .unwrap_or(true)
    {
        return Err(ApiError::bad_request(
            "username must not start with a digit",
        ));
    }
    if !username
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '_')
    {
        return Err(ApiError::bad_request(
            "username may only contain lowercase letters, digits, dot and underscore",
        ));
    }
    Ok(())
}

pub fn validate_password(password: &str) -> Result<(), ApiError> {
    // Min 4 (user asked for 4, was 8). Frontend enforces the same.
    if password.chars().count() < 4 {
        return Err(ApiError::bad_request(
            "password must be at least 4 characters long",
        ));
    }
    if password.chars().count() > 128 {
        return Err(ApiError::bad_request("password is too long"));
    }
    Ok(())
}

/// Argon2id hash of a password (or a DOB / recovery words — the same
/// one-way function, so the server never stores the raw value).
pub fn hash_secret(value: &str) -> Result<String, ApiError> {
    let salt = SaltString::generate(&mut OsRng);
    let hash = Argon2::default()
        .hash_password(value.as_bytes(), &salt)
        .map_err(ApiError::from)?;
    Ok(hash.to_string())
}

/// Constant-time-ish verification against a stored Argon2id hash.
/// Returns false (not an error) when the value simply does not match.
pub fn verify_secret(value: &str, stored_hash: &str) -> bool {
    let parsed = match PasswordHash::new(stored_hash) {
        Ok(p) => p,
        Err(_) => return false,
    };
    Argon2::default()
        .verify_password(value.as_bytes(), &parsed)
        .is_ok()
}

/// Normalise recovery words (v1.0.3): lowercase, trim, collapse
/// any run of whitespace to a single space. The words themselves
/// are unchanged — only case and spacing are ignored, so
/// "Apple  BANANA" and "apple banana" are the same words.
/// Applied identically at set-time and at every verify, so the
/// stored Argon2id hash always covers the normalised form.
pub fn normalize_recovery_words(value: &str) -> String {
    value
        .split_whitespace()
        .map(|w| w.to_lowercase())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Validate normalised recovery words: 1-3 words, 3-64 chars
/// joined. One word is allowed ("mango"); four words are not.
pub fn validate_recovery_words(normalized: &str) -> Result<(), ApiError> {
    let count = normalized.split(' ').filter(|w| !w.is_empty()).count();
    if count < 1 || count > 3 {
        return Err(ApiError::bad_request(
            "recovery words must be 1-3 words",
        ));
    }
    if normalized.chars().count() < 3 || normalized.chars().count() > 64 {
        return Err(ApiError::bad_request(
            "recovery words must be 3-64 characters",
        ));
    }
    Ok(())
}

pub fn issue_token(secret: &str, user_id: &str) -> (String, i64) {
    let expires_at = chrono::Utc::now().timestamp() + TOKEN_TTL_SECS;
    let payload = format!("{user_id}.{expires_at}");
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .expect("HMAC key must accept any length");
    mac.update(payload.as_bytes());
    let sig = mac.finalize().into_bytes();
    let token = format!(
        "{}.{}.{}",
        URL_SAFE_NO_PAD.encode(user_id),
        URL_SAFE_NO_PAD.encode(expires_at.to_string()),
        URL_SAFE_NO_PAD.encode(sig)
    );
    (token, expires_at)
}

/// Verify a token. Returns the user_id, or an ApiError (401 / expired).
pub fn verify_token(secret: &str, token: &str) -> Result<String, ApiError> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(ApiError::unauthorized("invalid token"));
    }
    let user_id = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|_| ApiError::unauthorized("invalid token"))?;
    let user_id = String::from_utf8(user_id)
        .map_err(|_| ApiError::unauthorized("invalid token"))?;
    let expires_at: i64 = URL_SAFE_NO_PAD
        .decode(parts[1])
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| ApiError::unauthorized("invalid token"))?;
    if expires_at < chrono::Utc::now().timestamp() {
        return Err(ApiError::unauthorized("token expired — log in again"));
    }
    let payload = format!("{user_id}.{expires_at}");
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes())
        .expect("HMAC key must accept any length");
    mac.update(payload.as_bytes());
    let expected = mac.finalize().into_bytes();
    let provided = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|_| ApiError::unauthorized("invalid token"))?;
    // Constant-time comparison so a timing probe cannot forge a token.
    if expected.len() != provided.len()
        || !expected
            .iter()
            .zip(provided.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            .eq(&0)
    {
        return Err(ApiError::unauthorized("invalid token"));
    }
    Ok(user_id)
}
