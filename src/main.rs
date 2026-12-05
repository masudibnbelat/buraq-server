//! Buraq — Axum server.
//!
//! The server is ONLY a relay / postman:
//!   * register / login by username + password (Argon2id hashes only)
//!   * public-key directory (exact-username lookup)
//!   * WebSocket relay of opaque E2EE envelopes (online = instant,
//!     offline = stored encrypted envelope, deleted on delivery)
//!   * chunked upload / re-downloadable (7 days) encrypted media blobs
//!   * recovery that DOB can only *identify* — the 1-3 recovery
//!     words are the only proof, and a new password takes effect
//!     24h after they are confirmed.
//! It NEVER stores a plaintext message, a private key, or a password.
//! No paid service anywhere (see README.md — zero-cost rule).

mod auth;
mod backup;
mod db;
mod delivery;
mod errors;
mod fcm;
mod handlers;
mod keys;
mod livekit;
mod media;
mod prekeys;
mod ratelimit;
mod recovery;
mod share;
mod state;
mod stories;
mod userform;
mod web_share;
mod ws;

use axum::{
    extract::DefaultBodyLimit,
    routing::{get, post},
    Router,
};
use state::{AppState, Config};
use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};
use tokio::sync::Mutex;
use tower_http::{cors::CorsLayer, trace::TraceLayer};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

#[tokio::main]
async fn main() {
    dotenvy::dotenv().ok();
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "buraq_server=info,tower_http=info".into()),
        )
        .with(tracing_subscriber::fmt::layer())
        .init();

    let config = Arc::new(Config::from_env());
    // DB BACKUP (v0.3.0): log whether backup is on, and restore from
    // the private GitHub backup BEFORE init_db opens/creates the DB —
    // on Render free the file is wiped on every redeploy, so a fresh
    // container starts with no users unless the backup is restored.
    // Read the backup env once so the disabled warning is logged
    // exactly once at boot (not once per function that checks it).
    let backup_cfg = backup::BackupConfig::from_env();
    backup::log_boot_status(&backup_cfg);
    // FCM (v0.6.1): say at boot whether pushes can actually send.
    fcm::log_boot_status();
    backup::maybe_restore(&config, &backup_cfg).await;
    let conn = db::init_db(&config.database_path).expect("failed to open SQLite database");
    stories::ensure_story_tables(&conn).expect("failed to create story tables");
    keys::ensure_identity_keys_table(&conn).expect("failed to create identity_keys table");
    prekeys::ensure_prekeys_table(&conn).expect("failed to create prekeys table");
    share::init_share_tables(&conn).expect("failed to init share tables");
    recovery::init_recovery_secret_column(&conn).expect("failed to add recovery secret column");
    std::fs::create_dir_all(&config.media_dir).expect("failed to create media directory");
    std::fs::create_dir_all(config.media_dir.join("tmp")).expect("failed to create media tmp directory");
    std::fs::create_dir_all(config.media_dir.join("avatars")).expect("failed to create avatars directory");
    std::fs::create_dir_all(config.media_dir.join("group-avatars"))
        .expect("failed to create group avatars directory");

    // FRIENDS-ONLY STORIES (v1.0.8): purge any stories posted as
    // public before the change — rows + audience/view rows here,
    // media files below. Runs on every boot (no-op when none are
    // left) and AFTER maybe_restore, so public stories restored
    // from an older backup are purged too. The janitor's first
    // backup (shortly after boot) then replaces stories.enc /
    // buraq.db.enc with the purged state — the backup files are
    // replaced whole, never appended.
    match stories::delete_public_stories(&conn) {
        Ok(ids) => {
            if !ids.is_empty() {
                tracing::info!(stories = ids.len(), "deleted public stories (friends-only policy)");
            }
            for id in ids {
                let _ = std::fs::remove_file(
                    config.media_dir.join("stories").join(format!("{id}.bin")),
                );
                let _ = std::fs::remove_file(
                    config
                        .media_dir
                        .join("stories")
                        .join(format!("{id}_thumb.bin")),
                );
            }
        }
        Err(e) => tracing::error!(error = %e, "public-story purge failed"),
    }

    // v1.1.3: backfill thumbnails for photo stories posted before
    // thumbs existed — the grid then shows them without waiting
    // for a re-post. Never fails the boot.
    stories::backfill_story_thumbs(&conn, &config.media_dir);

    let state = AppState {
        db: Arc::new(Mutex::new(conn)),
        config: config.clone(),
        limiter: Arc::new(ratelimit::RateLimiter::new()),
        peers: Arc::new(Mutex::new(HashMap::new())),
        last_ping: Arc::new(Mutex::new(HashMap::new())),
        media_dir: config.media_dir.clone(),
        fcm: Arc::new(fcm::FcmClient::new()),
        pending_calls: Arc::new(Mutex::new(HashMap::new())),
        share_viewers: Arc::new(Mutex::new(HashMap::new())),
        share_app_viewers: Arc::new(Mutex::new(HashMap::new())),
    };

    // Hourly janitor: drop envelopes older than 7 days and media older
    // than 7 days (files included), AND delete accounts inactive for
    // 30+ days with all their envelopes / media / recovery requests
    // (30-day inactivity rule — see db::delete_inactive_users).
    // Runs in the background, never blocks requests.
    {
        let janitor = state.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(3600));
            loop {
                interval.tick().await;
                let (stale_files, stale_avatars): (Vec<String>, Vec<String>) = {
                    let db = janitor.db.lock().await;
                    let mut files = Vec::new();
                    let mut avatars = Vec::new();
                    match db::cleanup_stale(&db) {
                        Ok((envs, media)) => {
                            if envs > 0 || !media.is_empty() {
                                tracing::info!(envelopes = envs, media = media.len(), "janitor cleaned stale rows");
                            }
                            files.extend(media);
                        }
                        Err(e) => {
                            tracing::error!(error = %e, "janitor failed");
                        }
                    }
                    match db::delete_inactive_users(&db) {
                        Ok((users, media, avatar_paths)) => {
                            if !users.is_empty() {
                                tracing::info!(users = users.len(), media = media.len(), "janitor deleted inactive accounts (30+ days)");
                            }
                            files.extend(media);
                            avatars.extend(avatar_paths);
                        }
                        Err(e) => {
                            tracing::error!(error = %e, "janitor inactive-user cleanup failed");
                        }
                    }
                    match stories::delete_expired_stories(&db) {
                        Ok(ids) => {
                            for id in ids {
                                let _ = std::fs::remove_file(janitor.media_dir.join("stories").join(format!("{id}.bin")));
                                let _ = std::fs::remove_file(janitor.media_dir.join("stories").join(format!("{id}_thumb.bin")));
                            }
                        }
                        Err(e) => tracing::error!(error = %e, "janitor story cleanup failed"),
                    }
                    match share::cleanup_expired_shares(&db) {
                        Ok(n) => {
                            if n > 0 {
                                tracing::info!(shares = n, "janitor cleaned expired share sessions");
                            }
                        }
                        Err(e) => tracing::error!(error = %e, "janitor share cleanup failed"),
                    }
                    (files, avatars)
                };
                for id in stale_files {
                    let _ = std::fs::remove_file(janitor.media_dir.join(format!("{id}.bin")));
                }
                for rel in stale_avatars {
                    let _ = std::fs::remove_file(janitor.media_dir.join(rel));
                }
                // DB BACKUP (v0.3.0): hourly encrypted backup to the
                // private GitHub repo (no-op when backup is disabled).
                // The first interval tick fires at once, so the first
                // backup also happens shortly after boot.
                backup::backup_now(janitor.clone()).await;
            }
        });
    }

    // Keep a clone for the shutdown backup: the Router takes `state`
    // by value below, so clone before it is moved.
    let shutdown_backup_state = state.clone();
    let app = Router::new()
        .route("/", get(handlers::root))
        .route("/health", get(handlers::health))
        .route("/register", post(handlers::register))
        .route("/login", post(handlers::login))
        .route("/users/:username/exists", get(handlers::user_exists))
        .route("/users/:username/public-key", get(handlers::public_key))
        .route("/users/:username/profile", get(handlers::get_profile))
        .route("/users/:username/presence", get(handlers::get_presence))
        .route("/users/:username/avatar", get(handlers::get_avatar))
        .route("/users/me/display-name", post(handlers::set_display_name))
        .route("/users/me/username", post(handlers::set_username))
        .route(
            "/users/me/avatar",
            post(handlers::upload_avatar).delete(handlers::delete_avatar),
        )
        .route("/groups", post(handlers::create_group))
        .route("/groups/mine", get(handlers::list_my_groups))
        .route("/groups/:id", get(handlers::get_group))
        .route("/groups/:id/messages", post(handlers::send_group_message))
        // Group management (v1.0.4): every member may rename, add /
        // remove members, leave, nickname, change the photo and
        // create an invite — no admin gate on any of these.
        .route("/groups/:id/rename", post(handlers::rename_group))
        .route("/groups/:id/members", post(handlers::add_group_member))
        .route(
            "/groups/:id/members/remove",
            post(handlers::remove_group_member),
        )
        .route("/groups/:id/leave", post(handlers::leave_group))
        .route("/groups/:id/nickname", post(handlers::set_group_nickname))
        .route(
            "/groups/:id/photo",
            get(handlers::get_group_photo)
                .post(handlers::upload_group_photo)
                .delete(handlers::delete_group_photo),
        )
        .route("/groups/:id/invite", post(handlers::create_group_invite))
        // Group invite: preview + join (authed) and the public
        // browser join page the shared link opens.
        .route("/group-invite/:code", get(handlers::preview_group_invite))
        .route(
            "/group-invite/:code/join",
            post(handlers::join_group_via_invite),
        )
        .route("/invite-group/:code", get(handlers::group_invite_page))
        // v1.1.1: profile invite page — the https link every QR
        // encodes now (`/invite/<username>`), modelled on the
        // group invite page above.
        .route("/invite/:username", get(handlers::user_invite_page))
        .route("/recovery/start", post(handlers::recovery_start))
        .route(
            "/recovery/verify-phrase",
            post(handlers::recovery_verify_words),
        )
        .route("/recovery/cancel", post(handlers::recovery_cancel))
        .route("/auth/user-form", post(userform::user_form))
        .route("/users/me/fcm-token", post(delivery::set_fcm_token_handler))
        .route("/receipts", post(delivery::receipt_handler))
        .route("/stories", post(stories::create_story))
        .route("/stories/feed", get(stories::list_feed))
        .route("/stories/:id/view", post(stories::view_story))
        .route("/stories/:id/viewers", get(stories::list_viewers))
        .route("/stories/:id/media", get(stories::get_story_media))
        // E2EE identity-key directory (v1.1.4): the app's 1-1
        // message E2EE publishes/fetches X25519 public keys here.
        // The server only stores and serves them — never crypto.
        .route("/keys", post(keys::upload_key))
        .route("/keys/:username", get(keys::fetch_key))
        // X3DH prekeys (v1.1.7): the Double Ratchet's first
        // message is rooted in the receiver's prekey bundle, not
        // just the static key. The static /prekeys/me route must
        // be registered before the dynamic :username one.
        .route("/prekeys", post(prekeys::upload_prekeys))
        .route("/prekeys/me", get(prekeys::my_prekeys))
        .route("/prekeys/:username", get(prekeys::fetch_bundle))
        .route("/stories/:id/thumb", get(stories::get_story_thumb))
        .route("/stories/:id", axum::routing::delete(stories::delete_story))
        .route("/share/create", post(share::create_share))
        .route("/share/join", post(share::join_share))
        .route("/share/revoke", post(share::revoke_share))
        // LiveKit share tokens (v1.1.2): screen / camera share
        // rides LiveKit Cloud (SFU) now, not P2P. The app asks for
        // a token with the share password; the browser viewer asks
        // without login, password only.
        .route("/livekit/share-token", post(livekit::share_token))
        .route("/livekit/web-token", get(livekit::web_share_token))
        // Browser viewer (v0.6.5): GET /share/:roomId serves the
        // watch page, /share/info validates the link, /share/ws is
        // the anonymous signalling socket. No login needed — the
        // password in the link is the credential.
        .route("/share/:roomId", get(web_share::share_page))
        .route("/share/info", get(web_share::share_info))
        .route("/share/ws", get(web_share::share_ws_handler))
        .route("/recovery/secret/set", post(recovery::set_secret))
        .route("/recovery/secret/confirm", post(recovery::confirm_secret))
        .route("/recovery/words/status", get(recovery::words_status))
        .route("/account/delete", post(recovery::delete_account))
        .route("/ws", get(ws::ws_handler))
        .route("/media/upload", post(media::upload_chunk))
        .route("/media/:id", get(media::download))
        .layer(TraceLayer::new_for_http())
        // Flutter Web runs in the browser, so CORS must allow it.
        // Permissive here for Phase 1 dev; lock `allow_origin` to your
        // real web origin before opening the server to the internet.
        .layer(CorsLayer::permissive())
        // Media: video blobs up to 100 MB + chunk overhead.
        .layer(DefaultBodyLimit::max(110 * 1024 * 1024))
        .with_state(state);

    let addr = SocketAddr::from(([0, 0, 0, 0], config.port));
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("failed to bind server port");
    tracing::info!(port = config.port, "buraq-server listening on {}", addr);
    tracing::info!("health check: curl http://localhost:{}/health", config.port);

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    .expect("server error");
    // DB BACKUP (v0.3.0): one last encrypted backup on SIGTERM /
    // Ctrl+C, best-effort with a short timeout so shutdown never
    // hangs on the network. No-op when backup is disabled.
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(35),
        backup::backup_now(shutdown_backup_state),
    )
    .await;
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };
    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => tracing::info!("Ctrl+C received — shutting down gracefully"),
        _ = terminate => tracing::info!("SIGTERM received — shutting down gracefully"),
    }
}
