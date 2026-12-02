//! Encrypted backup / restore of the SQLite database to a PRIVATE
//! GitHub repo — the fix for Render-free data loss (v0.3.0).
//!
//! THE PROBLEM: Render free web services have an ephemeral filesystem.
//! `data/buraq.db` lives inside the container, so every redeploy or
//! restart wipes ALL users, groups and pending envelopes. After a
//! wipe the usernames are free again, so re-registering "works" as a
//! brand-new empty account and search finds nobody.
//!
//! THE FIX (free, no card, no DB-layer rewrite): after every register
//! and once an hour, the whole `buraq.db` file is encrypted with
//! AES-256-GCM and pushed to ONE private GitHub repo as
//! `buraq.db.enc` (GitHub Contents API). On boot, if the local DB is
//! missing or has zero users, the backup is downloaded, decrypted
//! and restored BEFORE `init_db` runs. If the local DB already has
//! users it is NEVER overwritten (accounts created after a wipe must
//! not be destroyed by a restore).
//!
//! Env vars (all three required, otherwise backup is DISABLED and the
//! server logs a warning at boot but still works exactly as before):
//!   GITHUB_BACKUP_TOKEN — fine-grained PAT, Contents read+write,
//!                         on ONE private repo only.
//!   GITHUB_BACKUP_REPO  — `owner/repo` of that private repo.
//!   BACKUP_KEY          — 64 hex chars = 32 bytes, the AES-256 key.
//!                         Generate once: `openssl rand -hex 32`.
//!                         NEVER change it afterwards — old backups
//!                         become unreadable. NEVER make the repo
//!                         public — it holds the whole user database
//!                         (password hashes + envelopes), encrypted.
//!
//! NOT backed up: other media files under `data/media` — they are
//! still ephemeral on Render free. Only the SQLite DB is backed up
//! (accounts, groups, pending envelopes, receipts, share sessions)
//! — plus the AVATARS (v0.4.0): the avatars dir is packed into a
//! second encrypted file, `avatars.enc`, in the same repo, with the
//! same key — no new env vars. Render restarts used to wipe every
//! photo while the DB still claimed has_avatar=true, so nobody
//! could see any profile picture.
//!
//! STORY MEDIA (v0.6.8): the same bug as avatars, found the hard
//! way — story rows live in the backed-up DB, but story media lives
//! in `data/media/stories/<id>.bin` on the ephemeral disk. Every
//! redeploy/restart wiped the files while the DB rows survived, so
//! the feed still listed the stories but GET /stories/:id/media
//! 404'd ("story media file is gone") and the app showed
//! "Could not load this story." The stories dir is now packed into
//! a third encrypted file, `stories.enc`, same repo, same key —
//! restored on boot (missing files only) and re-backed up on every
//! story post + hourly + shutdown, exactly like avatars. Stories
//! whose media was ALREADY wiped before 0.6.8 was deployed cannot
//! be recovered — their bytes were never backed up anywhere.
//!
//! v0.6.14 fixes, from the 2026-12-02 Render logs:
//!   * Story restore failed every boot with "backup file too short
//!     (no nonce)" — NOT a corrupt file: the GitHub Contents API
//!     omits `content` for files over 1 MB, and `stories.enc` had
//!     grown to 3.2 MB. Downloads now fall back to `download_url`
//!     when the decoded bytes don't match the `size` field.
//!   * Avatar backup failed with HTTP 409 (stale sha) — several
//!     `backup_now` runs (handlers, hourly janitor, shutdown) raced
//!     each other. Uploads are now serialized behind one async
//!     mutex, and a 409 re-fetches the sha and retries once.
//!   * A genuinely corrupt remote file is repaired on the next
//!     backup (replaced with a valid empty encrypted archive) so
//!     restore stops failing every boot.

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use rand::RngCore;
use rusqlite::OpenFlags;
use serde_json::json;
use std::path::Path;

use crate::state::{AppState, Config};

/// Name of the encrypted backup file inside the backup repo.
const BACKUP_PATH: &str = "buraq.db.enc";

/// Name of the encrypted AVATAR backup file (v0.4.0): the packed
/// avatars dir, same key, same repo — no new env vars.
const AVATARS_PATH: &str = "avatars.enc";

/// Name of the encrypted STORY-MEDIA backup file (v0.6.8): the
/// packed `data/media/stories` dir, same key, same repo — no new
/// env vars. See the module docs for why this exists.
const STORIES_PATH: &str = "stories.enc";

/// GitHub API base for the Contents endpoint.
const GITHUB_API: &str = "https://api.github.com";

/// Backup settings, read from env. `None` = backup disabled.
pub struct BackupConfig {
    pub token: String,
    pub repo: String,
    pub key: [u8; 32],
}

impl BackupConfig {
    /// Read env; log ONE clear warning per missing piece and return
    /// None when anything is absent or invalid. Never logs secrets.
    pub fn from_env() -> Option<Self> {
        let token = std::env::var("GITHUB_BACKUP_TOKEN").unwrap_or_default();
        let repo = std::env::var("GITHUB_BACKUP_REPO").unwrap_or_default();
        let key_hex = std::env::var("BACKUP_KEY").unwrap_or_default();
        if token.trim().is_empty() || repo.trim().is_empty() || key_hex.trim().is_empty() {
            tracing::warn!(
                "DB backup DISABLED — set GITHUB_BACKUP_TOKEN, GITHUB_BACKUP_REPO and BACKUP_KEY to enable it. \
                 Without a backup, the next Render redeploy/restart will wipe all accounts again."
            );
            return None;
        }
        if !repo.contains('/') || repo.split('/').count() != 2 {
            tracing::warn!(
                "DB backup DISABLED — GITHUB_BACKUP_REPO must be `owner/repo`, got an invalid value."
            );
            return None;
        }
        let key = match decode_hex(key_hex.trim()) {
            Some(bytes) if bytes.len() == 32 => {
                let mut k = [0u8; 32];
                k.copy_from_slice(&bytes);
                k
            }
            _ => {
                tracing::warn!(
                    "DB backup DISABLED — BACKUP_KEY must be 64 hex chars (32 bytes). Generate one with `openssl rand -hex 32`."
                );
                return None;
            }
        };
        Some(Self {
            token: token.trim().to_string(),
            repo: repo.trim().to_string(),
            key,
        })
    }
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(s.len() / 2);
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_val(bytes[i])?;
        let lo = hex_val(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// AES-256-GCM: 12-byte random nonce prepended to the ciphertext.
fn encrypt(key: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    // new_from_slice returns Result in aes-gcm 0.10; the key is
    // already validated as exactly 32 bytes by BackupConfig.
    let cipher = Aes256Gcm::new_from_slice(key).expect("BACKUP_KEY is 32 bytes");
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);
    let mut out = nonce_bytes.to_vec();
    out.extend(cipher.encrypt(nonce, plaintext).expect("AES-GCM encryption"));
    out
}

fn decrypt(key: &[u8; 32], blob: &[u8]) -> Result<Vec<u8>, String> {
    if blob.len() < 12 {
        return Err("backup file too short (no nonce)".to_string());
    }
    let cipher = Aes256Gcm::new_from_slice(key).expect("BACKUP_KEY is 32 bytes");
    let nonce = Nonce::from_slice(&blob[..12]);
    cipher
        .decrypt(nonce, &blob[12..])
        .map_err(|_| "backup decryption failed — wrong BACKUP_KEY?".to_string())
}

fn contents_url(repo: &str, path: &str) -> String {
    format!("{GITHUB_API}/repos/{repo}/contents/{path}")
}

fn client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .user_agent("buraq-server")
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|e| format!("could not build HTTP client: {e}"))
}

/// GET a backup file from GitHub. Ok(None) = no backup exists yet
/// (404). Returns (sha, encrypted bytes) when it exists.
///
/// v0.6.14 — LARGE-FILE FIX: the GitHub Contents API returns the
/// `content` field ONLY for files up to 1 MB. For larger files the
/// field is EMPTY and the raw bytes must be fetched from
/// `download_url` instead. `stories.enc` grew past 1 MB (the log
/// showed a 3,187,777-byte story backup), so `download_backup`
/// decoded an empty string into 0 bytes and every boot restore
/// failed with "backup file too short (no nonce)" — while the file
/// on GitHub was a perfectly valid encrypted backup. The DB
/// (270 KB) and avatars (149 KB) are under 1 MB, which is why only
/// stories ever hit this. We now compare the decoded length against
/// the `size` field and fall back to `download_url` on any mismatch.
async fn download_backup(
    cfg: &BackupConfig,
    path: &str,
) -> Result<Option<(String, Vec<u8>)>, String> {
    let res = client()?
        .get(contents_url(&cfg.repo, path))
        .header("Authorization", format!("Bearer {}", cfg.token))
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| format!("GitHub backup download failed: {e}"))?;
    if res.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !res.status().is_success() {
        return Err(format!(
            "GitHub backup download failed: HTTP {}",
            res.status()
        ));
    }
    let body: serde_json::Value = res
        .json()
        .await
        .map_err(|e| format!("GitHub backup response was not JSON: {e}"))?;
    let sha = body["sha"].as_str().unwrap_or_default().to_string();
    let size = body["size"].as_u64().unwrap_or(0);
    let content_b64 = body["content"]
        .as_str()
        .unwrap_or_default()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>();
    let mut bytes = STANDARD
        .decode(content_b64)
        .map_err(|e| format!("GitHub backup content was not base64: {e}"))?;
    if bytes.len() as u64 != size {
        // Content truncated or omitted (files > 1 MB) — fetch the
        // raw bytes from download_url instead. The repo is private,
        // so the token goes on the first request; reqwest drops the
        // Authorization header on the cross-host redirect to the
        // signed media URL, which needs no auth.
        let Some(url) = body["download_url"].as_str() else {
            return Err(format!(
                "GitHub backup content was truncated (got {} of {size} bytes) and no download_url was provided",
                bytes.len()
            ));
        };
        let raw = client()?
            .get(url)
            .header("Authorization", format!("Bearer {}", cfg.token))
            .header("Accept", "application/octet-stream")
            .send()
            .await
            .map_err(|e| format!("GitHub backup raw download failed: {e}"))?;
        if !raw.status().is_success() {
            return Err(format!(
                "GitHub backup raw download failed: HTTP {}",
                raw.status()
            ));
        }
        bytes = raw
            .bytes()
            .await
            .map_err(|e| format!("GitHub backup raw download failed: {e}"))?
            .to_vec();
        if bytes.len() as u64 != size {
            return Err(format!(
                "GitHub backup download was truncated (got {} of {size} bytes)",
                bytes.len()
            ));
        }
    }
    Ok(Some((sha, bytes)))
}

/// PUT an encrypted backup to GitHub (create, or update when a sha
/// is known). The base64 content must have no newlines.
async fn upload_backup(
    cfg: &BackupConfig,
    path: &str,
    encrypted: &[u8],
    sha: Option<&str>,
) -> Result<(), String> {
    let mut body = json!({
        "message": format!("Buraq backup {} {}", path, chrono::Utc::now().to_rfc3339()),
        "content": STANDARD.encode(encrypted),
    });
    if let Some(sha) = sha {
        body["sha"] = json!(sha);
    }
    let res = client()?
        .put(contents_url(&cfg.repo, path))
        .header("Authorization", format!("Bearer {}", cfg.token))
        .header("Accept", "application/vnd.github+json")
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("GitHub backup upload failed: {e}"))?;
    if !res.status().is_success() {
        let status = res.status();
        let text = res.text().await.unwrap_or_default();
        return Err(format!("GitHub backup upload failed: HTTP {status}: {text}"));
    }
    Ok(())
}

/// PUT an encrypted backup to GitHub, retrying ONCE on a 409
/// Conflict with a freshly fetched sha (v0.6.14).
///
/// WHY: `backup_now` is spawned concurrently from many places
/// (register / story post / share create / userform handlers, the
/// hourly janitor task, and the shutdown backup). Two runs used to
/// interleave — both fetched the same sha, the first PUT won, the
/// second PUT failed with HTTP 409 "is at <sha> but expected
/// <old sha>". The global lock below serializes runs, and this
/// retry covers any sha that still goes stale between the fetch
/// and the PUT.
async fn upload_backup_with_retry(
    cfg: &BackupConfig,
    path: &str,
    encrypted: &[u8],
) -> Result<(), String> {
    let mut sha = match download_backup(cfg, path).await {
        Ok(Some((sha, _))) => Some(sha),
        Ok(None) => None,
        Err(e) => {
            return Err(format!(
                "GitHub backup upload failed — could not read the current backup: {e}"
            ));
        }
    };
    for attempt in 0..2 {
        match upload_backup(cfg, path, encrypted, sha.as_deref()).await {
            Ok(()) => return Ok(()),
            Err(e) if e.contains("409") && attempt == 0 => {
                tracing::warn!(
                    path,
                    "Backup upload hit a 409 Conflict (stale sha) — re-fetching the sha and retrying once."
                );
                sha = match download_backup(cfg, path).await {
                    Ok(Some((sha, _))) => Some(sha),
                    Ok(None) => None,
                    Err(e) => {
                        return Err(format!(
                            "GitHub backup upload failed — could not re-read the current backup: {e}"
                        ));
                    }
                };
            }
            Err(e) => return Err(e),
        }
    }
    Err("GitHub backup upload failed: 409 Conflict even after retry".to_string())
}

/// One backup upload runs at a time (v0.6.14). `backup_now` is
/// spawned from handlers, the hourly janitor and the shutdown
/// backup — without this lock two runs interleave their
/// fetch-sha → PUT sequences and one of them 409s. The lock is
/// held for the whole `backup_now` call; a waiting caller simply
/// runs after, with a fresh sha. Never held while holding the DB
/// lock (the DB is checkpointed + read before any upload), so no
/// lock ordering hazard exists.
static BACKUP_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// If the remote backup at `path` exists but cannot be decrypted
/// (corrupt / truncated — e.g. a failed upload), replace it with a
/// valid empty encrypted archive so boot restore stops failing
/// every deploy. A VALID remote file is NEVER touched — only an
/// undecryptable one is repaired, and its contents were already
/// unrecoverable. Called from `backup_now` when the local dir is
/// empty (nothing to upload), so a good backup is never replaced
/// by an empty one while local files exist.
async fn maybe_repair_remote_backup(cfg: &BackupConfig, path: &str) {
    let bytes = match download_backup(cfg, path).await {
        Ok(Some((_, bytes))) => bytes,
        Ok(None) => return, // No remote file — nothing to repair.
        Err(e) => {
            tracing::warn!(error = %e, path, "Could not check the remote backup for repair.");
            return;
        }
    };
    if decrypt(&cfg.key, &bytes).is_ok() {
        return; // Valid backup — leave it alone.
    }
    tracing::warn!(
        path,
        "Remote backup is corrupt/unreadable — replacing it with a valid empty backup so restore stops failing."
    );
    let empty = encrypt(&cfg.key, &[]);
    match upload_backup_with_retry(cfg, path, &empty).await {
        Ok(()) => {
            tracing::info!(path, "Corrupt remote backup replaced with a valid empty backup.");
        }
        Err(e) => {
            tracing::error!(error = %e, path, "Could not repair the corrupt remote backup.");
        }
    }
}
/// tables or the file. None = file missing / unreadable / no users
/// table — treated as "empty" by the restore check.
fn count_users_in_file(path: &str) -> Option<i64> {
    if !Path::new(path).exists() {
        return None;
    }
    let conn = rusqlite::Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .ok()?;
    conn.query_row("SELECT COUNT(*) FROM users", [], |row| row.get::<_, i64>(0))
        .ok()
}

/// Tiny archive for a flat dir of files (avatars, story media) — no
/// tar crate needed: [u32 name_len][name bytes][u64 data_len]
/// [data bytes] per file, in filename order. Names are file names
/// only (no directories), so unpacking can never escape the dir.
fn pack_flat_dir(dir: &Path) -> Vec<u8> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    let mut names: Vec<String> = entries
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            if e.path().is_file() {
                Some(name)
            } else {
                None
            }
        })
        .collect();
    names.sort();
    for name in names {
        let Ok(data) = std::fs::read(dir.join(&name)) else {
            continue;
        };
        out.extend_from_slice(&(name.len() as u32).to_be_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&(data.len() as u64).to_be_bytes());
        out.extend_from_slice(&data);
    }
    out
}

/// Write the archived files back, but ONLY files that do not
/// already exist locally — a restore must never overwrite a newer
/// file. Returns how many files were restored. Never panics; a
/// corrupt archive restores nothing past the bad entry.
fn unpack_flat_dir(blob: &[u8], dir: &Path) -> usize {
    let _ = std::fs::create_dir_all(dir);
    let mut restored = 0;
    let mut i = 0;
    while i + 4 <= blob.len() {
        let name_len =
            u32::from_be_bytes([blob[i], blob[i + 1], blob[i + 2], blob[i + 3]])
                as usize;
        i += 4;
        if i + name_len + 8 > blob.len() {
            break;
        }
        let name = String::from_utf8_lossy(&blob[i..i + name_len]).into_owned();
        i += name_len;
        let data_len =
            u64::from_be_bytes(blob[i..i + 8].try_into().unwrap()) as usize;
        i += 8;
        if i + data_len > blob.len() {
            break;
        }
        let data = &blob[i..i + data_len];
        i += data_len;
        // File names only — reject anything with a path separator.
        if name.contains('/') || name.contains('\\') || name.is_empty() {
            continue;
        }
        let path = dir.join(&name);
        if !path.exists() && std::fs::write(&path, data).is_ok() {
            restored += 1;
        }
    }
    restored
}

/// Restore avatar files from the `avatars.enc` backup: download,
/// decrypt, write only the files missing locally. Never overwrites.
/// Never panics — on any failure it logs and moves on.
async fn maybe_restore_avatars(config: &Config, cfg: &BackupConfig) {
    let downloaded = match download_backup(cfg, AVATARS_PATH).await {
        Ok(Some((_, bytes))) => bytes,
        Ok(None) => return, // No avatar backup yet — nothing to do.
        Err(e) => {
            tracing::error!(error = %e, "Avatar backup restore failed — avatars stay as they are.");
            return;
        }
    };
    let plain = match decrypt(&cfg.key, &downloaded) {
        Ok(p) => p,
        Err(e) => {
            tracing::error!(error = %e, "Avatar backup restore failed — avatars stay as they are.");
            return;
        }
    };
    let dir = config.media_dir.join("avatars");
    let restored = unpack_flat_dir(&plain, &dir);
    if restored > 0 {
        tracing::info!(files = restored, "Avatars restored from GitHub backup.");
    }
}

/// Restore story media files from the `stories.enc` backup (v0.6.8):
/// download, decrypt, write only the files missing locally. Never
/// overwrites. Never panics — on any failure it logs and moves on.
/// A story whose media was wiped BEFORE stories.enc ever existed
/// cannot be restored — there is nothing to restore from.
async fn maybe_restore_stories(config: &Config, cfg: &BackupConfig) {
    let downloaded = match download_backup(cfg, STORIES_PATH).await {
        Ok(Some((_, bytes))) => bytes,
        Ok(None) => return, // No story backup yet — nothing to do.
        Err(e) => {
            tracing::error!(error = %e, "Story backup restore failed — story media stays as it is.");
            return;
        }
    };
    let plain = match decrypt(&cfg.key, &downloaded) {
        Ok(p) => p,
        Err(e) => {
            // Tolerate a bad file: log, keep the local stories dir
            // as it is, and let the next backup repair/replace the
            // remote file (see maybe_repair_remote_backup) instead
            // of failing every boot.
            tracing::error!(error = %e, "Story backup restore failed — story media stays as it is. The next backup will repair or replace the remote file.");
            return;
        }
    };
    let dir = config.media_dir.join("stories");
    let restored = unpack_flat_dir(&plain, &dir);
    if restored > 0 {
        tracing::info!(files = restored, "Story media restored from GitHub backup.");
    }
}

/// Restore on boot, BEFORE init_db. If the local DB is missing or
/// has zero users AND a backup exists in GitHub, download, decrypt
/// and write it to `config.database_path`. If the local DB already
/// has users, NEVER overwrite it. Never panics — on any failure it
/// logs and lets the server boot with the local DB. Takes the
/// already-read config so boot logs the disabled warning only once.
pub async fn maybe_restore(config: &Config, cfg: &Option<BackupConfig>) {
    let Some(cfg) = cfg else {
        return;
    };
    // AVATARS (v0.4.0): restore any avatar files missing locally —
    // never overwrites a file that already exists. This runs even
    // when the DB already has users (the DB restore below may be
    // skipped), because avatar files are wiped by restarts
    // independently of the DB.
    maybe_restore_avatars(config, cfg).await;
    // STORY MEDIA (v0.6.8): same treatment — story rows are in the
    // DB, their files are not. Restores only missing files.
    maybe_restore_stories(config, cfg).await;
    match count_users_in_file(&config.database_path) {
        Some(n) if n > 0 => {
            tracing::info!(
                users = n,
                "DB backup restore skipped — local database already has users."
            );
            return;
        }
        Some(0) => {
            tracing::warn!("Local database has 0 users — attempting restore from GitHub backup.");
        }
        _ => {
            tracing::warn!("Local database missing or unreadable — attempting restore from GitHub backup.");
        }
    }
    let downloaded = match download_backup(&cfg, BACKUP_PATH).await {
        Ok(Some((_, bytes))) => bytes,
        Ok(None) => {
            tracing::warn!("No GitHub backup found — starting with an empty database.");
            return;
        }
        Err(e) => {
            tracing::error!(error = %e, "DB backup restore failed — starting with the local database.");
            return;
        }
    };
    let plain = match decrypt(&cfg.key, &downloaded) {
        Ok(p) => p,
        Err(e) => {
            tracing::error!(error = %e, "DB backup restore failed — starting with the local database.");
            return;
        }
    };
    if let Some(parent) = Path::new(&config.database_path).parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    // Drop stale WAL sidecars from a wiped/empty DB first, or the
    // restored file can be shadowed by them.
    let _ = std::fs::remove_file(format!("{}-wal", config.database_path));
    let _ = std::fs::remove_file(format!("{}-shm", config.database_path));
    match std::fs::write(&config.database_path, &plain) {
        Ok(()) => {
            tracing::info!(
                bytes = plain.len(),
                "Database restored from GitHub backup — accounts recovered."
            );
        }
        Err(e) => {
            tracing::error!(error = %e, "DB backup restore failed — could not write the database file.");
        }
    }
}

/// Back up the live DB file now: checkpoint WAL first (under the db
/// Mutex, so no write is in flight), read the file, encrypt, upload.
/// Fire-and-forget safe: never panics, never blocks the caller for
/// long (30s HTTP timeout), and a failure only logs. Disabled or
/// missing DB file = silent no-op. Takes AppState by value so
/// callers can `tokio::spawn` it.
pub async fn backup_now(state: AppState) {
    let Some(cfg) = BackupConfig::from_env() else {
        return;
    };
    // v0.6.14: serialize whole backup runs (see BACKUP_LOCK) so
    // two concurrent runs can never interleave fetch-sha → PUT
    // and 409 each other.
    let _guard = BACKUP_LOCK.lock().await;
    let db_bytes = {
        let db = state.db.lock().await;
        // Flush WAL into the main file so the bytes we read are whole.
        let _ = db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        match std::fs::read(&state.config.database_path) {
            Ok(b) => b,
            Err(_) => return, // DB file missing — nothing to back up.
        }
    };
    let encrypted = encrypt(&cfg.key, &db_bytes);
    match upload_backup_with_retry(&cfg, BACKUP_PATH, &encrypted).await {
        Ok(()) => {
            tracing::info!(bytes = db_bytes.len(), "Database backed up to GitHub.");
        }
        Err(e) => {
            tracing::error!(error = %e, "DB backup failed.");
        }
    }
    // AVATARS (v0.4.0): same encrypted GitHub backup, second file
    // `avatars.enc`. Skip when there are no avatar files at all.
    // A failure only logs — the DB backup above already succeeded.
    let packed = pack_flat_dir(&state.config.media_dir.join("avatars"));
    if packed.is_empty() {
        // Nothing local to upload — but a corrupt remote file
        // would fail restore every boot, so repair it if needed.
        maybe_repair_remote_backup(&cfg, AVATARS_PATH).await;
    } else {
        let encrypted = encrypt(&cfg.key, &packed);
        match upload_backup_with_retry(&cfg, AVATARS_PATH, &encrypted).await {
            Ok(()) => {
                tracing::info!(bytes = packed.len(), "Avatars backed up to GitHub.");
            }
            Err(e) => {
                tracing::error!(error = %e, "Avatar backup failed.");
            }
        }
    }
    // STORY MEDIA (v0.6.8): same encrypted GitHub backup, third
    // file `stories.enc`. Skip when there are no story files at
    // all. A failure only logs — the DB + avatar backups above
    // already succeeded. Note: expired stories' files are deleted
    // by the janitor, so the next backup naturally drops them.
    let packed = pack_flat_dir(&state.config.media_dir.join("stories"));
    if packed.is_empty() {
        // Nothing local to upload — but a corrupt remote file
        // would fail restore every boot, so repair it if needed.
        maybe_repair_remote_backup(&cfg, STORIES_PATH).await;
        return;
    }
    let encrypted = encrypt(&cfg.key, &packed);
    match upload_backup_with_retry(&cfg, STORIES_PATH, &encrypted).await {
        Ok(()) => {
            tracing::info!(bytes = packed.len(), "Story media backed up to GitHub.");
        }
        Err(e) => {
            tracing::error!(error = %e, "Story backup failed.");
        }
    }
}

/// Log the one boot line stating whether backup is on or off.
/// Call once from main() after tracing is set up.
pub fn log_boot_status(cfg: &Option<BackupConfig>) {
    match cfg {
        Some(cfg) => {
            tracing::info!(
                repo = %cfg.repo,
                "DB + avatar + story backup ENABLED — encrypted backups go to private repo."
            );
        }
        None => {
            tracing::warn!(
                "DB backup DISABLED — set GITHUB_BACKUP_TOKEN, GITHUB_BACKUP_REPO and BACKUP_KEY, or the next redeploy will wipe all accounts."
            );
        }
    }
}
