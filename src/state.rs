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
            std::env::var("DATABASE_PATH").unwrap_or_else(|_| "data/tabut.db".to_string());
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
    /// Last-seen heartbeat per user (v0.6.0 presence): user_id ->
    /// Instant of the last frame received on their socket (any frame,
    /// pings included). A peer with no frame for ~60s is treated as
    /// offline for delivery even though its channel may still sit in
    /// `peers` — mobile NATs silently drop idle sockets, and the
    /// channel accepts frames into the void. Set on connect, updated
    /// on every received frame, cleared on unregister (only when this
    /// socket still owned the peers entry) and when a delivery-time
    /// check finds the peer stale.
    pub last_ping: Arc<Mutex<HashMap<String, std::time::Instant>>>,
    pub media_dir: PathBuf,
    /// FCM HTTP v1 client (v0.3.0): one reqwest client + an in-memory
    /// OAuth2 access-token cache. Never holds the DB lock — see
    /// delivery::try_send_fcm_push.
    pub fcm: Arc<FcmClient>,
    /// Pending call offers for offline callees (v0.6.0 push-to-ring):
    /// callee user id -> the waiting offer. In-memory only — a
    /// restart drops them, and the caller's 30s timer bounds the
    /// wait. On connect the stored offer is forwarded as a live
    /// signal frame; on expiry (or cancel/hangup) it becomes a
    /// missed call instead of vanishing silently.
    pub pending_calls: Arc<Mutex<HashMap<String, PendingCall>>>,
    /// Browser share viewers (v0.6.5): room_id -> (channel that
    /// feeds their /share/ws socket, connection id). A browser tab
    /// has no Buraq account and no /ws token, so it cannot be in
    /// `peers` — the host app addresses it as the pseudo-user
    /// "web-viewer" and ws.rs forwards those frames here instead
    /// of resolving a username. One viewer per room at a time
    /// (a new tab replaces the old one); unregister only removes
    /// the entry when it still belongs to THIS socket.
    pub share_viewers: Arc<Mutex<HashMap<String, (mpsc::UnboundedSender<String>, String)>>>,
    /// App share viewers (v0.6.6): room_id -> viewer user ids, as
    /// recorded by POST /share/join. The host's Stop (revoke) and a
    /// dead host socket must END the viewers' screens — the old
    /// code only deleted the session row, so a viewer whose
    /// share-bye signal was lost (or whose host was swiped away)
    /// sat on a frozen last frame forever. notify_share_ended
    /// (share.rs) pushes a share-bye to every id here AND to the
    /// browser tab in share_viewers. In-memory only: a restart
    /// drops it, and the viewers' own disconnect watchdogs are the
    /// fallback then.
    pub share_app_viewers: Arc<Mutex<HashMap<String, Vec<String>>>>,
}

/// A call offer waiting for an offline callee (v0.6.0 push-to-ring).
/// The offer is held for at most 30s while FCM wakes the callee's
/// app; the callee picks it up on connect as a live signal frame.
#[derive(Clone)]
pub struct PendingCall {
    pub from_user_id: String,
    pub from_username: String,
    pub is_video: bool,
    /// The original signal payload JSON (SDP offer + kind).
    pub offer_payload: serde_json::Value,
    pub created_at: std::time::Instant,
    /// UUID v4 — the app matches the FCM `call` push to the offer
    /// it picks up on connect.
    pub call_id: String,
}
