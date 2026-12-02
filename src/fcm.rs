//! FCM HTTP v1 push (v0.3.0) — the REAL send.
//!
//! Flow for one push:
//! 1. Load the Google service-account JSON from the
//!    `FCM_SERVICE_ACCOUNT_JSON` env var (the user generates it in
//!    Firebase console > Project settings > Service accounts — it is
//!    a secret, it never goes in the repo or in chat).
//! 2. Build a short-lived JWT (RS256, signed with the account's PEM
//!    private key via the `rsa` crate) and exchange it at Google's OAuth2
//!    token endpoint for an access token (cached in memory until
//!    ~1 minute before expiry).
//! 3. POST the message to
//!    `https://fcm.googleapis.com/v1/projects/{project}/messages:send`
//!    with `android.priority: HIGH` so it wakes a dozing phone.
//!
//! HONEST LIMIT: this sends the push. It cannot make a live call
//! ring on a fully-closed phone — a WebRTC offer needs a live
//! socket, which a closed app does not have. The missed-call push
//! is the closed-app call behaviour: the user sees "Missed video
//! call" and can call back. Do not claim live-call ringing on a
//! killed app anywhere.
//!
//! Project id: `FCM_PROJECT_ID` env var wins, otherwise the
//! `project_id` inside the service-account JSON. Firebase project
//! for Buraq is `buraq-69`.

use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use rsa::pkcs8::DecodePrivateKey;
use rsa::sha2::Sha256;
use rsa::PrivateKey;
use serde::Deserialize;
use tokio::sync::Mutex;

const FCM_SCOPE: &str = "https://www.googleapis.com/auth/firebase.messaging";
const DEFAULT_TOKEN_URI: &str = "https://oauth2.googleapis.com/token";
const FCM_SEND_URL: &str = "https://fcm.googleapis.com/v1/projects/{project}/messages:send";

/// A Google service-account JSON (as downloaded from Firebase
/// console > Project settings > Service accounts). Only the fields
/// this client needs; extra fields in the file are ignored.
#[derive(Debug, Deserialize)]
pub struct ServiceAccount {
    pub client_email: String,
    pub private_key: String,
    pub project_id: String,
    #[serde(default = "default_token_uri")]
    pub token_uri: String,
}

fn default_token_uri() -> String {
    DEFAULT_TOKEN_URI.to_string()
}

/// Load + parse the service account from `FCM_SERVICE_ACCOUNT_JSON`.
/// The JSON may be pasted as one line in a Render env var — serde
/// handles the `\n` escapes inside `private_key`.
pub fn load_service_account() -> Result<ServiceAccount, String> {
    let raw = std::env::var("FCM_SERVICE_ACCOUNT_JSON")
        .map_err(|_| "FCM_SERVICE_ACCOUNT_JSON is not set".to_string())?;
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("FCM_SERVICE_ACCOUNT_JSON is empty".to_string());
    }
    let mut creds: ServiceAccount = serde_json::from_str(raw)
        .map_err(|e| format!("FCM_SERVICE_ACCOUNT_JSON is not valid JSON: {e}"))?;
    // PASTE-PROOF (v0.6.1): the key arrives broken in predictable
    // ways depending on how it was pasted into Render — literal
    // `\n` (backslash-n) instead of real newlines, or stray `\r`.
    // Without this, the PEM parser sees one giant line and the PEM parse
    // fails with the generic "invalid service-account private
    // key". Accept every form: turn literal escapes into real
    // newlines first. A correct key is untouched (base64 has no
    // backslashes), so this is a no-op when nothing is broken.
    creds.private_key = creds
        .private_key
        .replace("\\r\\n", "\n")
        .replace("\\n", "\n")
        .replace('\r', "");
    Ok(creds)
}

/// Startup check (v0.6.1): log whether FCM can actually sign, so a
/// bad key is visible in the boot log instead of only when the first
/// push fails. Logs lengths only, never key material.
pub fn log_boot_status() {
    match load_service_account() {
        Ok(creds) => match build_jwt(&creds) {
            Ok(_) => tracing::info!(
                project = %project_id(&creds),
                "FCM ready — service-account key parses, pushes will send"
            ),
            Err(e) => tracing::warn!(
                "FCM key present but unusable at boot: {e} — pushes will fail until FCM_SERVICE_ACCOUNT_JSON is fixed"
            ),
        },
        Err(e) => tracing::warn!(
            "FCM not configured at boot: {e} — pushes will fail until FCM_SERVICE_ACCOUNT_JSON is set"
        ),
    }
}

/// Project id for the FCM send URL: `FCM_PROJECT_ID` wins, else the
/// `project_id` from the service-account JSON.
pub fn project_id(creds: &ServiceAccount) -> String {
    match std::env::var("FCM_PROJECT_ID") {
        Ok(v) if !v.trim().is_empty() => v.trim().to_string(),
        _ => creds.project_id.clone(),
    }
}

#[derive(Debug, Clone)]
struct CachedToken {
    access_token: String,
    /// Unix seconds when the token stops being usable.
    expires_at: i64,
}

/// Outcome of one FCM HTTP v1 send attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FcmSend {
    /// FCM accepted the message (HTTP 2xx).
    Sent,
    /// The device token is dead (HTTP 404/410, or an UNREGISTERED
    /// error) — the app was uninstalled or the token rotated.
    /// Callers must delete the stored token.
    InvalidToken,
    /// Anything else (no access token, network error, FCM 4xx/5xx).
    Failed,
}

/// Minimal FCM HTTP v1 client: one reqwest client (10s timeout) +
/// an in-memory OAuth2 access-token cache. Cheap to construct;
/// `AppState` holds one in an `Arc`.
pub struct FcmClient {
    http: reqwest::Client,
    cached: Mutex<Option<CachedToken>>,
}

impl FcmClient {
    pub fn new() -> Self {
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self {
            http,
            cached: Mutex::new(None),
        }
    }

    /// OAuth2 access token for the service account, from the cache
    /// when it is still valid (with a 60s safety margin), otherwise
    /// fetched fresh via the signed-JWT exchange.
    pub async fn access_token(&self, creds: &ServiceAccount) -> Result<String, String> {
        {
            let guard = self.cached.lock().await;
            if let Some(c) = guard.as_ref() {
                if c.expires_at > chrono::Utc::now().timestamp() + 60 {
                    return Ok(c.access_token.clone());
                }
            }
        }
        let jwt = build_jwt(creds)?;
        let resp = self
            .http
            .post(creds.token_uri.as_str())
            .form(&[
                (
                    "grant_type",
                    "urn:ietf:params:oauth:grant-type:jwt-bearer",
                ),
                ("assertion", jwt.as_str()),
            ])
            .send()
            .await
            .map_err(|e| format!("OAuth2 token request failed: {e}"))?;
        let status = resp.status();
        if !status.is_success() {
            let text = resp.text().await.unwrap_or_default();
            return Err(format!("OAuth2 token endpoint returned {status}: {text}"));
        }
        let token: TokenResponse = resp
            .json()
            .await
            .map_err(|e| format!("OAuth2 token endpoint returned bad JSON: {e}"))?;
        let expires_in = if token.expires_in > 0 {
            token.expires_in
        } else {
            3600
        };
        let expires_at = chrono::Utc::now().timestamp() + expires_in;
        let access = token.access_token.clone();
        *self.cached.lock().await = Some(CachedToken {
            access_token: token.access_token,
            expires_at,
        });
        Ok(access)
    }

    /// Send one push. `data` is a string map — the Flutter app reads
    /// `chat_id` / `type` / `from_user` from it on notification tap.
    ///
    /// RESERVED-KEY GUARD (v0.6.9): FCM HTTP v1 rejects the whole
    /// message (400 INVALID_ARGUMENT, "Invalid data payload key")
    /// when `message.data` contains a reserved key — `from` is the
    /// one that bit us (every push failed on 2026-12-02, so offline
    /// phones were never woken). `from` is renamed to `from_user`
    /// here, and `message_type` / `collapse_key` / `google.*` /
    /// `gcm.*` keys are dropped, so no future caller can 400 the
    /// push again by passing a reserved key.
    pub async fn send_message(
        &self,
        project: &str,
        creds: &ServiceAccount,
        device_token: &str,
        title: &str,
        body: &str,
        data: &[(String, String)],
    ) -> FcmSend {
        let access = match self.access_token(creds).await {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!("FCM: could not get OAuth2 access token: {e}");
                return FcmSend::Failed;
            }
        };
        let data_map = sanitize_fcm_data(data);
        let payload = serde_json::json!({
            "message": {
                "token": device_token,
                "notification": { "title": title, "body": body },
                "data": data_map,
                "android": { "priority": "HIGH" },
            }
        });
        let url = FCM_SEND_URL.replace("{project}", project);
        let resp = match self
            .http
            .post(url)
            .bearer_auth(access)
            .json(&payload)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!("FCM send request failed: {e}");
                return FcmSend::Failed;
            }
        };
        let status = resp.status();
        if status.is_success() {
            return FcmSend::Sent;
        }
        let text = resp.text().await.unwrap_or_default();
        // UNREGISTERED (or 404/410) = the token is dead: the app was
        // uninstalled or the token rotated. Never retry it forever.
        if status.as_u16() == 404
            || status.as_u16() == 410
            || text.contains("UNREGISTERED")
        {
            return FcmSend::InvalidToken;
        }
        tracing::warn!("FCM send failed ({status}): {text}");
        FcmSend::Failed
    }
}

/// Build the `message.data` map for an FCM send, with the
/// reserved-key guard applied (see `send_message`): `from` is
/// renamed to `from_user`, `message_type` / `collapse_key` /
/// `google.*` / `gcm.*` keys are dropped. Every value stays a
/// string, as FCM requires. Pure function so it is unit-testable
/// without credentials or network.
fn sanitize_fcm_data(data: &[(String, String)]) -> serde_json::Map<String, serde_json::Value> {
    data.iter()
        .filter_map(|(k, v)| {
            let key = if k == "from" {
                "from_user".to_string()
            } else if k == "message_type"
                || k == "collapse_key"
                || k.starts_with("google.")
                || k.starts_with("gcm.")
                || k.starts_with("google_")
                || k.starts_with("gcm_")
            {
                tracing::warn!("FCM: dropping reserved data key '{k}'");
                return None;
            } else {
                k.clone()
            };
            Some((key, serde_json::Value::String(v.clone())))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reserved_from_key_is_renamed_not_dropped() {
        // The exact 2026-12-02 failure: a `from` data key made
        // FCM reject the whole push with 400 INVALID_ARGUMENT.
        let data = vec![
            ("type".to_string(), "message".to_string()),
            ("from".to_string(), "professor".to_string()),
            ("chat_id".to_string(), "live-professor".to_string()),
            ("preview".to_string(), "New message".to_string()),
        ];
        let map = sanitize_fcm_data(&data);
        assert!(!map.contains_key("from"), "reserved key must be gone");
        assert_eq!(
            map.get("from_user").and_then(|v| v.as_str()),
            Some("professor")
        );
        assert_eq!(map.get("type").and_then(|v| v.as_str()), Some("message"));
        assert!(map.values().all(|v| v.is_string()));
    }

    #[test]
    fn other_reserved_keys_are_dropped() {
        let data = vec![
            ("from".to_string(), "devil".to_string()),
            ("message_type".to_string(), "x".to_string()),
            ("collapse_key".to_string(), "x".to_string()),
            ("google.ttl".to_string(), "x".to_string()),
            ("gcm.foo".to_string(), "x".to_string()),
            ("call_id".to_string(), "abc".to_string()),
        ];
        let map = sanitize_fcm_data(&data);
        assert_eq!(map.len(), 2);
        assert_eq!(
            map.get("from_user").and_then(|v| v.as_str()),
            Some("devil")
        );
        assert_eq!(map.get("call_id").and_then(|v| v.as_str()), Some("abc"));
    }
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default)]
    expires_in: i64,
}

/// Build the signed JWT for the OAuth2 service-account exchange:
/// header `{"alg":"RS256","typ":"JWT"}`, claims `iss` (service
/// account email), `scope` (firebase.messaging), `aud` (token uri),
/// `iat`/`exp` (now / now+3600). Signed RS256 with the PEM private
/// key (converted PEM -> DER, then the `rsa` crate — v0.6.2: `ring`
/// rejected this exact key even though openssl accepts it).
fn build_jwt(creds: &ServiceAccount) -> Result<String, String> {
    let now = chrono::Utc::now().timestamp();
    let header = serde_json::json!({"alg": "RS256", "typ": "JWT"});
    let claims = serde_json::json!({
        "iss": creds.client_email,
        "scope": FCM_SCOPE,
        "aud": creds.token_uri,
        "exp": now + 3600,
        "iat": now,
    });
    let header_b64 = URL_SAFE_NO_PAD.encode(header.to_string());
    let claims_b64 = URL_SAFE_NO_PAD.encode(claims.to_string());
    let signing_input = format!("{header_b64}.{claims_b64}");
    let der = pem_to_der(&creds.private_key).map_err(|e| {
        // Lengths only, never key material.
        format!(
            "{e} (key_len={} has_begin={})",
            creds.private_key.len(),
            creds.private_key.contains("BEGIN PRIVATE KEY")
        )
    })?;
    let private_key = PrivateKey::from_pkcs8_der(&der).map_err(|e| {
        // Lengths only, never key material. der_len tells the
        // next failure apart at a glance: a truncated key decodes
        // to a short DER, a wrong key type to a plausible one.
        // The rsa error kind is included (it never contains key
        // material) so a future rejection says why.
        format!(
            "invalid service-account private key (der_len={} key_len={} has_begin={} rsa_err={e})",
            der.len(),
            creds.private_key.len(),
            creds.private_key.contains("BEGIN PRIVATE KEY")
        )
    })?;
    let signature = private_key
        .pkcs1v15_sign::<Sha256>(signing_input.as_bytes())
        .map_err(|e| format!("failed to sign service-account JWT: {e}"))?;
    Ok(format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature)
    ))
}

/// Strip the `-----BEGIN/END PRIVATE KEY-----` lines and base64-decode
/// the rest (PKCS#8 DER).
fn pem_to_der(pem: &str) -> Result<Vec<u8>, String> {
    let b64: String = pem
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("-----"))
        .collect();
    if b64.is_empty() {
        return Err("service-account private_key is empty".to_string());
    }
    STANDARD
        .decode(b64)
        .map_err(|_| "service-account private_key is not valid base64 PEM".to_string())
}
