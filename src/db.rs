//! SQLite schema and queries. The server database stores ONLY what the
//! plan allows — never plaintext messages, never a private key:
//!
//!   users:    id, username (unique), password_hash (Argon2id),
//!             dob_hash (Argon2id, optional, identification only),
//!             public_key, recovery_phrase_hash (Argon2id), created_at,
//!             last_username_change (reserved for the Phase 4+
//!             30-day username-change rule; unused in Phase 1)
//!   envelopes: id, to_user_id, from_user_id, envelope (opaque
//!             base64 ciphertext from the sender — the server cannot
//!             read it), created_at. Deleted on delivery / ack.
//!   media:    id, owner_user_id, kind (image|video), size_bytes,
//!             created_at, downloaded (0/1). File lives on disk at
//!             <MEDIA_DIR>/<id>.bin and is deleted after one download.
//!   recovery_requests: id, user_id, requested_at, status
//!             (pending|confirmed|applied|cancelled|locked),
//!             attempts, new_password_hash (Argon2id, only after the
//!             phrase is proven), effective_at (new password becomes
//!             live 24h after confirmation, per plan page 8).

use rusqlite::{params, Connection, OptionalExtension};

pub const RECOVERY_DELAY_SECS: i64 = 24 * 60 * 60; // 24 hours
pub const RECOVERY_MAX_ATTEMPTS: i64 = 5;
pub const ENVELOPE_TTL_SECS: i64 = 7 * 24 * 60 * 60; // undelivered: 7 days
pub const MEDIA_TTL_SECS: i64 = 24 * 60 * 60; // un-downloaded media: 24h

pub fn init_db(path: &str) -> Result<Connection, rusqlite::Error> {
    if let Some(parent) = std::path::Path::new(path).parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
        }
    }
    let conn = Connection::open(path)?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA foreign_keys = ON;
         CREATE TABLE IF NOT EXISTS users (
             id TEXT PRIMARY KEY,
             username TEXT NOT NULL UNIQUE,
             password_hash TEXT NOT NULL,
             dob_hash TEXT,
             public_key TEXT NOT NULL,
             recovery_phrase_hash TEXT NOT NULL,
             created_at INTEGER NOT NULL,
             last_username_change INTEGER
         );
         CREATE TABLE IF NOT EXISTS envelopes (
             id TEXT PRIMARY KEY,
             to_user_id TEXT NOT NULL,
             from_user_id TEXT NOT NULL,
             envelope TEXT NOT NULL,
             created_at INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_envelopes_to ON envelopes(to_user_id);
         CREATE TABLE IF NOT EXISTS media (
             id TEXT PRIMARY KEY,
             owner_user_id TEXT NOT NULL,
             kind TEXT NOT NULL,
             size_bytes INTEGER NOT NULL,
             created_at INTEGER NOT NULL,
             downloaded INTEGER NOT NULL DEFAULT 0
         );
         CREATE TABLE IF NOT EXISTS recovery_requests (
             id TEXT PRIMARY KEY,
             user_id TEXT NOT NULL,
             requested_at INTEGER NOT NULL,
             status TEXT NOT NULL,
             attempts INTEGER NOT NULL DEFAULT 0,
             new_password_hash TEXT,
             effective_at INTEGER
         );
         CREATE INDEX IF NOT EXISTS idx_recovery_user ON recovery_requests(user_id);",
    )?;
    Ok(conn)
}

#[derive(Debug, Clone)]
pub struct User {
    pub id: String,
    pub username: String,
    pub password_hash: String,
    pub dob_hash: Option<String>,
    pub public_key: String,
    pub recovery_phrase_hash: String,
}

fn row_to_user(row: &rusqlite::Row) -> rusqlite::Result<User> {
    Ok(User {
        id: row.get(0)?,
        username: row.get(1)?,
        password_hash: row.get(2)?,
        dob_hash: row.get(3)?,
        public_key: row.get(4)?,
        recovery_phrase_hash: row.get(5)?,
    })
}

pub fn create_user(conn: &Connection, user: &User) -> Result<(), rusqlite::Error> {
    conn.execute(
        "INSERT INTO users (id, username, password_hash, dob_hash, public_key, recovery_phrase_hash, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            user.id,
            user.username,
            user.password_hash,
            user.dob_hash,
            user.public_key,
            user.recovery_phrase_hash,
            chrono::Utc::now().timestamp(),
        ],
    )?;
    Ok(())
}

pub fn get_user_by_username(conn: &Connection, username: &str) -> Result<Option<User>, rusqlite::Error> {
    conn.query_row(
        "SELECT id, username, password_hash, dob_hash, public_key, recovery_phrase_hash
         FROM users WHERE username = ?1",
        params![username],
        row_to_user,
    )
    .optional()
}

pub fn get_user_by_id(conn: &Connection, id: &str) -> Result<Option<User>, rusqlite::Error> {
    conn.query_row(
        "SELECT id, username, password_hash, dob_hash, public_key, recovery_phrase_hash
         FROM users WHERE id = ?1",
        params![id],
        row_to_user,
    )
    .optional()
}

pub fn set_password(conn: &Connection, user_id: &str, new_hash: &str) -> Result<(), rusqlite::Error> {
    conn.execute(
        "UPDATE users SET password_hash = ?1 WHERE id = ?2",
        params![new_hash, user_id],
    )?;
    Ok(())
}

// ---- Envelopes (offline relay) ------------------------------------------

#[derive(Debug, Clone)]
pub struct Envelope {
    pub id: String,
    pub from_user_id: String,
    pub envelope: String,
    pub created_at: i64,
}

pub fn store_envelope(
    conn: &Connection,
    id: &str,
    to_user_id: &str,
    from_user_id: &str,
    envelope: &str,
) -> Result<(), rusqlite::Error> {
    conn.execute(
        "INSERT INTO envelopes (id, to_user_id, from_user_id, envelope, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![id, to_user_id, from_user_id, envelope, chrono::Utc::now().timestamp()],
    )?;
    Ok(())
}

/// Fetch all pending envelopes for a user AND delete them (delivery).
/// The caller forwards them over the WebSocket immediately.
pub fn take_pending_envelopes(conn: &Connection, to_user_id: &str) -> Result<Vec<Envelope>, rusqlite::Error> {
    // Scope the prepared statement so its borrow of `conn` ends before
    // the DELETEs below (rusqlite borrows the connection immutably
    // while a statement is alive).
    let rows = {
        let mut stmt = conn.prepare(
            "SELECT id, from_user_id, envelope, created_at FROM envelopes
             WHERE to_user_id = ?1 ORDER BY created_at ASC",
        )?;
        let x = stmt
            .query_map(params![to_user_id], |row| {
                Ok(Envelope {
                    id: row.get(0)?,
                    from_user_id: row.get(1)?,
                    envelope: row.get(2)?,
                    created_at: row.get(3)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        x
    };
    for env in &rows {
        conn.execute("DELETE FROM envelopes WHERE id = ?1", params![env.id])?;
    }
    Ok(rows)
}

pub fn delete_envelope(conn: &Connection, id: &str) -> Result<(), rusqlite::Error> {
    conn.execute("DELETE FROM envelopes WHERE id = ?1", params![id])?;
    Ok(())
}

// ---- Media ---------------------------------------------------------------

pub fn store_media(
    conn: &Connection,
    id: &str,
    owner_user_id: &str,
    kind: &str,
    size_bytes: i64,
) -> Result<(), rusqlite::Error> {
    conn.execute(
        "INSERT INTO media (id, owner_user_id, kind, size_bytes, created_at, downloaded)
         VALUES (?1, ?2, ?3, ?4, ?5, 0)",
        params![id, owner_user_id, kind, size_bytes, chrono::Utc::now().timestamp()],
    )?;
    Ok(())
}

pub fn get_media(conn: &Connection, id: &str) -> Result<Option<(String, String, i64)>, rusqlite::Error> {
    conn.query_row(
        "SELECT owner_user_id, kind, size_bytes FROM media WHERE id = ?1 AND downloaded = 0",
        params![id],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )
    .optional()
}

pub fn delete_media(conn: &Connection, id: &str) -> Result<(), rusqlite::Error> {
    conn.execute("DELETE FROM media WHERE id = ?1", params![id])?;
    Ok(())
}

// ---- Recovery ------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct RecoveryRequest {
    pub id: String,
    pub user_id: String,
    pub requested_at: i64,
    pub status: String,
    pub attempts: i64,
    pub new_password_hash: Option<String>,
    pub effective_at: Option<i64>,
}

fn row_to_recovery(row: &rusqlite::Row) -> rusqlite::Result<RecoveryRequest> {
    Ok(RecoveryRequest {
        id: row.get(0)?,
        user_id: row.get(1)?,
        requested_at: row.get(2)?,
        status: row.get(3)?,
        attempts: row.get(4)?,
        new_password_hash: row.get(5)?,
        effective_at: row.get(6)?,
    })
}

pub fn create_recovery_request(conn: &Connection, id: &str, user_id: &str) -> Result<(), rusqlite::Error> {
    conn.execute(
        "INSERT INTO recovery_requests (id, user_id, requested_at, status, attempts)
         VALUES (?1, ?2, ?3, 'pending', 0)",
        params![id, user_id, chrono::Utc::now().timestamp()],
    )?;
    Ok(())
}

/// Latest open (pending/confirmed) recovery request for a user, if any.
pub fn get_open_recovery(conn: &Connection, user_id: &str) -> Result<Option<RecoveryRequest>, rusqlite::Error> {
    conn.query_row(
        "SELECT id, user_id, requested_at, status, attempts, new_password_hash, effective_at
         FROM recovery_requests WHERE user_id = ?1 AND status IN ('pending', 'confirmed')
         ORDER BY requested_at DESC LIMIT 1",
        params![user_id],
        row_to_recovery,
    )
    .optional()
}

pub fn bump_recovery_attempts(conn: &Connection, id: &str, attempts: i64) -> Result<(), rusqlite::Error> {
    conn.execute(
        "UPDATE recovery_requests SET attempts = ?1 WHERE id = ?2",
        params![attempts, id],
    )?;
    Ok(())
}

pub fn lock_recovery(conn: &Connection, id: &str) -> Result<(), rusqlite::Error> {
    conn.execute(
        "UPDATE recovery_requests SET status = 'locked' WHERE id = ?1",
        params![id],
    )?;
    Ok(())
}

pub fn confirm_recovery(
    conn: &Connection,
    id: &str,
    new_password_hash: &str,
    effective_at: i64,
) -> Result<(), rusqlite::Error> {
    conn.execute(
        "UPDATE recovery_requests SET status = 'confirmed', new_password_hash = ?1, effective_at = ?2 WHERE id = ?3",
        params![new_password_hash, effective_at, id],
    )?;
    Ok(())
}

pub fn apply_recovery(conn: &Connection, id: &str) -> Result<(), rusqlite::Error> {
    conn.execute(
        "UPDATE recovery_requests SET status = 'applied' WHERE id = ?1",
        params![id],
    )?;
    Ok(())
}

pub fn cancel_recovery(conn: &Connection, id: &str) -> Result<(), rusqlite::Error> {
    conn.execute(
        "UPDATE recovery_requests SET status = 'cancelled' WHERE id = ?1",
        params![id],
    )?;
    Ok(())
}

/// Hourly janitor: drop envelopes older than 7 days and media rows older
/// than 24h (their files are removed by the caller in main.rs).
/// Returns (envelope_ids_deleted, stale_media_ids) so files can be cleaned.
pub fn cleanup_stale(conn: &Connection) -> Result<(usize, Vec<String>), rusqlite::Error> {
    let now = chrono::Utc::now().timestamp();
    let env_deleted = conn.execute(
        "DELETE FROM envelopes WHERE created_at < ?1",
        params![now - ENVELOPE_TTL_SECS],
    )?;
    let stale: Vec<String> = {
        let mut stmt = conn.prepare(
            "SELECT id FROM media WHERE created_at < ?1 AND downloaded = 0",
        )?;
        let x = stmt
            .query_map(params![now - MEDIA_TTL_SECS], |row| row.get(0))?
            .collect::<Result<Vec<_>, _>>()?;
        x
    };
    for id in &stale {
        conn.execute("DELETE FROM media WHERE id = ?1", params![id])?;
    }
    Ok((env_deleted, stale))
}
