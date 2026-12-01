//! Shared server state: configuration (from env) and the `AppState`
//! every handler receives (database, rate limiter, online peers).

use crate::{fcm::FcmClient, ratelimit::RateLimiter};
use std::{collections::HashMap, path::PathBuf, sync::Arc};
use tokio::sync::{mpsc, Mutex};

#[derive(Debug, Clone)]
pub struct Config {
    pub port: u16,
    pub database_path: String,
    pub media_dir: PathBuf,
    pub token_secret: String,
}

impl Config {
    pub fn from_env() -> Self {
        let port = std::env::var("PORT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(3000);
        let database_path =
            std::env::var("DATABASE_PATH").unwrap_or_else(|_| "data/buraq.db".to_string());
        let media_dir = PathBuf::from(
            std::env::var("MEDIA_DIR").unwrap_or_else(|_| "data/media".to_string()),
        );
        // A missing TOKEN_SECRET must never silently become a fixed
        // default — that would let anyone forge tokens. Generate an
        // ephemeral one and warn loudly; set a real secret in production.
        let token_secret = match std::env::var("TOKEN_SECRET") {
            Ok(s) if !s.trim().is_empty() => s,
            _ => {
                tracing::warn!(
                    "TOKEN_SECRET is not set — using a random secret that changes on every restart. \
                     All tokens will stop working after a restart. Set TOKEN_SECRET in production!"
                );
                use rand::RngCore;
                let mut bytes = [0u8; 32];
                rand::thread_rng().fill_bytes(&mut bytes);
                bytes.iter().map(|b| format!("{b:02x}")).collect()
            }
        };
        Self {
            port,
            database_path,
            media_dir,
            token_secret,
        }
    }
}

#[derive(Clone)]
pub struct AppState {
    pub db: Arc<Mutex<rusqlite::Connection>>,
    pub config: Arc<Config>,
    pub limiter: Arc<RateLimiter>,
    /// Online users: user_id -> (channel that feeds their
    /// WebSocket, connection id). The connection id is what makes
    /// unregister safe: an OLD socket closing must not remove the
    /// entry of a NEW socket for the same user (v1.1.26 — that race
    /// made the peer look offline, so calls/messages were not
    /// delivered live). Unregister only removes the entry when
    /// its connection id still matches this socket.
    pub peers: Arc<Mutex<HashMap<String, (mpsc::UnboundedSender<String>, String)>>>,
    pub media_dir: PathBuf,
    /// FCM HTTP v1 client (v0.3.0): one reqwest client + an in-memory
    /// OAuth2 access-token cache. Never holds the DB lock — see
    /// delivery::try_send_fcm_push.
    pub fcm: Arc<FcmClient>,
}
