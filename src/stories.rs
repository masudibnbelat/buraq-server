//! Server-backed stories (Phase 2).
//!
//! Endpoints (wired by the coordinator in `main.rs` — see the
//! Phase 2 patch text; this file alone adds no routes):
//!   POST   /stories                 create (text / photo / video)
//!   GET    /stories/feed            stories I am allowed to see
//!   POST   /stories/:id/view        record a view (idempotent)
//!   GET    /stories/:id/viewers     author only
//!   GET    /stories/:id/media       story media bytes (NOT download-once)
//!   GET    /stories/:id/thumb       360px JPEG thumb for the grid (v1.1.3)
//!   DELETE /stories/:id             author only
//!
//! Rules enforced HERE, never left to the client:
//!   * 24h expiry — feed and view/media refuse expired stories, and
//!     `delete_expired_stories` (hourly janitor, wired in main.rs)
//!     removes their rows + files.
//!   * Audience — FRIENDS ONLY (v1.0.8): there is no public
//!     audience any more. `friends` / `specific` = only the user
//!     ids in `story_visible_to` (plus the author); create rejects
//!     `visibility=public`, and `delete_public_stories` (boot
//!     purge, called from main.rs) removes the public rows posted
//!     before the change. The server has NO friend graph — friend
//!     requests are local-only on the client — so for `friends`
//!     the client sends its accepted-chat snapshot as `visible_to`
//!     at post time. That snapshot is what the server enforces; a
//!     user accepted AFTER the story was posted does not
//!     retroactively gain access.
//!   * View count + viewer list come from `story_views`.
//!
//! Media: a photo/video story references a chunked upload made first
//! via POST /media/upload (kind image|video). Creating the story
//! CLAIMS that upload — the bytes move to
//! `<MEDIA_DIR>/stories/<story_id>.bin` and the media row is deleted —
//! so the story owns the bytes for its whole 24h life instead of
//! sharing them with the chat copy (which the janitor deletes 7 days
//! after upload). Story media is served by GET /stories/:id/media
//! and is deleted only when the story expires or is deleted.
//!
//! Backup (v0.6.8): story media is on Render's ephemeral disk, so
//! `create_story` spawns `backup::backup_now` (DB + avatars +
//! stories.enc) at creation, and the hourly/shutdown backups keep
//! it fresh. Without this, a redeploy wiped the files while the DB
//! rows survived and every story showed "Could not load this
//! story." — that is exactly what happened before 0.6.8.

use crate::{
    db::{self, User},
    errors::ApiError,
    handlers::require_auth,
    state::AppState,
};
use axum::{
    body::Body,
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::Response,
    Json,
};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;

pub const STORY_TTL_SECS: i64 = 24 * 60 * 60; // 24 hours
pub const STORY_TEXT_MAX_CHARS: usize = 200;

/// Longest side of a story thumbnail, in px (v1.1.3).
pub const STORY_THUMB_MAX_PX: u32 = 360;
/// Longest side of the stored full photo, in px (v1.1.3).
pub const STORY_FULL_MAX_PX: u32 = 960;
/// JPEG quality for both derivatives.
const STORY_DERIVATIVE_QUALITY: u8 = 70;

fn encode_jpeg(img: &image::DynamicImage, quality: u8) -> Option<Vec<u8>> {
    let mut buf = Vec::new();
    let encoder = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut buf, quality);
    img.write_with_encoder(encoder).ok()?;
    Some(buf)
}

/// Photo derivatives (v1.1.3). Returns (full_bytes, thumb_bytes).
///
/// The feed grid used to download the WHOLE photo per card, so on
/// the user's ~3 KB/s mobile data every story thumb spun forever
/// and the viewer crawled. Now the server makes the small versions
/// ONCE, at post time:
///   * thumb: longest side 360 px, JPEG q70 — ~20-40 KB, what the
///     grid downloads (about 10 s at 3 KB/s instead of minutes).
///   * full: longest side capped at 960 px, JPEG q70 — used only
///     when smaller than the original, so a WebP original that is
///     already smaller stays untouched.
/// GIFs are never re-encoded (the animation would die): the full
/// stays the original and only the thumb is made (first frame).
/// Any failure (undecodable bytes, absurd dimensions) returns the
/// original with no thumb — derivatives must never fail a post.
fn make_photo_derivatives(bytes: &[u8]) -> (Vec<u8>, Option<Vec<u8>>) {
    let decoded = match image::load_from_memory(bytes) {
        Ok(img) => img,
        Err(_) => return (bytes.to_vec(), None),
    };
    // A 64 MP original would eat ~256 MB decoded on a 512 MB
    // Render free instance — skip derivatives for absurd sizes.
    if decoded.width() > 4000 || decoded.height() > 4000 {
        return (bytes.to_vec(), None);
    }
    let thumb = {
        let t = decoded.thumbnail(STORY_THUMB_MAX_PX, STORY_THUMB_MAX_PX);
        encode_jpeg(&t, STORY_DERIVATIVE_QUALITY).filter(|b| b.len() < bytes.len())
    };
    let is_gif = image::guess_format(bytes).ok() == Some(image::ImageFormat::Gif);
    let full = if is_gif || (decoded.width() <= STORY_FULL_MAX_PX && decoded.height() <= STORY_FULL_MAX_PX) {
        bytes.to_vec()
    } else {
        let r = decoded.thumbnail(STORY_FULL_MAX_PX, STORY_FULL_MAX_PX);
        match encode_jpeg(&r, STORY_DERIVATIVE_QUALITY) {
            Some(b) if b.len() < bytes.len() => b,
            _ => bytes.to_vec(),
        }
    };
    (full, thumb)
}

/// Boot backfill (v1.1.3): photo stories posted before thumbs
/// existed get a thumb generated from the stored full file, so
/// the grid shows them without waiting for a re-post. Runs once
/// at boot, after the public-story purge; never fails the boot —
/// every error is skipped silently (a missing thumb just means
/// the grid falls back to the full photo).
pub fn backfill_story_thumbs(conn: &Connection, media_dir: &std::path::Path) {
    let rows: Vec<(String, String)> = match conn
        .prepare(
            "SELECT id, media_path FROM stories \
             WHERE kind = 'photo' AND media_path IS NOT NULL",
        )
        .and_then(|mut stmt| {
            stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .and_then(|mapped| mapped.collect::<Result<Vec<_>, _>>())
        }) {
        Ok(rows) => rows,
        Err(e) => {
            tracing::error!(error = %e, "story thumb backfill: could not list stories");
            return;
        }
    };
    let dir = media_dir.join("stories");
    let mut made = 0usize;
    for (id, media_path) in rows {
        let thumb_path = dir.join(format!("{id}_thumb.bin"));
        if thumb_path.exists() {
            continue;
        }
        let Ok(bytes) = std::fs::read(media_dir.join(&media_path)) else {
            continue;
        };
        let (full, thumb) = make_photo_derivatives(&bytes);
        // Old stories also get the 960px-capped full file, so the
        // viewer opens fast for them too — not just the grid.
        if full.len() < bytes.len() {
            let _ = std::fs::write(media_dir.join(&media_path), &full);
        }
        if let Some(t) = thumb {
            if std::fs::write(&thumb_path, &t).is_ok() {
                made += 1;
            }
        }
    }
    if made > 0 {
        tracing::info!(stories = made, "backfilled story thumbnails");
    }
}

/// DDL for the story tables. Called once at startup (coordinator
/// patch: in `main.rs`, right after `db::init_db`) — also safe to
/// call on an existing database, every statement is IF NOT EXISTS.
pub fn ensure_story_tables(conn: &Connection) -> Result<(), rusqlite::Error> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS stories (
             id TEXT PRIMARY KEY,
             author_user_id TEXT NOT NULL,
             kind TEXT NOT NULL,
             text TEXT NOT NULL DEFAULT '',
             media_path TEXT,
             visibility TEXT NOT NULL,
             created_at INTEGER NOT NULL,
             expires_at INTEGER NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_stories_author ON stories(author_user_id);
         CREATE INDEX IF NOT EXISTS idx_stories_expires ON stories(expires_at);
         CREATE TABLE IF NOT EXISTS story_visible_to (
             story_id TEXT NOT NULL,
             user_id TEXT NOT NULL,
             PRIMARY KEY (story_id, user_id)
         );
         CREATE INDEX IF NOT EXISTS idx_story_visible_user ON story_visible_to(user_id);
         CREATE TABLE IF NOT EXISTS story_views (
             story_id TEXT NOT NULL,
             viewer_user_id TEXT NOT NULL,
             viewed_at INTEGER NOT NULL,
             PRIMARY KEY (story_id, viewer_user_id)
         );
         CREATE INDEX IF NOT EXISTS idx_story_views_story ON story_views(story_id);",
    )?;
    Ok(())
}

/// Hourly janitor: delete expired stories and their audience/view
/// rows. Returns the story ids whose media files the caller must
/// remove from `<MEDIA_DIR>/stories/<id>.bin` (db.rs never touches
/// the filesystem, same pattern as `cleanup_stale`).
pub fn delete_expired_stories(
    conn: &Connection,
) -> Result<Vec<String>, rusqlite::Error> {
    let now = chrono::Utc::now().timestamp();
    let ids: Vec<String> = {
        let mut stmt = conn.prepare("SELECT id FROM stories WHERE expires_at <= ?1")?;
        let x = stmt
            .query_map(params![now], |row| row.get(0))?
            .collect::<Result<Vec<_>, _>>()?;
        x
    };
    for id in &ids {
        conn.execute("DELETE FROM story_views WHERE story_id = ?1", params![id])?;
        conn.execute(
            "DELETE FROM story_visible_to WHERE story_id = ?1",
            params![id],
        )?;
        conn.execute("DELETE FROM stories WHERE id = ?1", params![id])?;
    }
    Ok(ids)
}

/// Boot purge (friends-only, v1.0.8): delete every story whose
/// visibility is 'public' — rows + audience/view rows. Returns
/// the story ids whose media files the caller must remove from
/// `<MEDIA_DIR>/stories/<id>.bin` (same pattern as
/// `delete_expired_stories`). Runs on every boot (idempotent: a
/// no-op once none are left) AFTER `maybe_restore`, so public
/// stories restored from an older backup are purged too. The
/// next backup (`backup_now`, hourly + shortly after boot)
/// replaces `stories.enc` / `buraq.db.enc` whole — never
/// appended — so the deleted stories leave the backup as well.
pub fn delete_public_stories(
    conn: &Connection,
) -> Result<Vec<String>, rusqlite::Error> {
    let ids: Vec<String> = {
        let mut stmt = conn.prepare("SELECT id FROM stories WHERE visibility = 'public'")?;
        let x = stmt
            .query_map([], |row| row.get(0))?
            .collect::<Result<Vec<_>, _>>()?;
        x
    };
    for id in &ids {
        conn.execute("DELETE FROM story_views WHERE story_id = ?1", params![id])?;
        conn.execute(
            "DELETE FROM story_visible_to WHERE story_id = ?1",
            params![id],
        )?;
        conn.execute("DELETE FROM stories WHERE id = ?1", params![id])?;
    }
    Ok(ids)
}

// ---- Row / JSON ------------------------------------------------------------

#[derive(Debug, Clone)]
struct StoryRow {
    id: String,
    author_user_id: String,
    kind: String,
    text: String,
    media_path: Option<String>,
    visibility: String,
    created_at: i64,
    expires_at: i64,
}

fn row_to_story(row: &rusqlite::Row) -> rusqlite::Result<StoryRow> {
    Ok(StoryRow {
        id: row.get(0)?,
        author_user_id: row.get(1)?,
        kind: row.get(2)?,
        text: row.get(3)?,
        media_path: row.get(4)?,
        visibility: row.get(5)?,
        created_at: row.get(6)?,
        expires_at: row.get(7)?,
    })
}

fn get_story(conn: &Connection, id: &str) -> Result<Option<StoryRow>, rusqlite::Error> {
    use rusqlite::OptionalExtension;
    conn.query_row(
        "SELECT id, author_user_id, kind, text, media_path, visibility, created_at, expires_at
         FROM stories WHERE id = ?1",
        params![id],
        row_to_story,
    )
    .optional()
}

fn view_count(conn: &Connection, story_id: &str) -> Result<i64, rusqlite::Error> {
    conn.query_row(
        "SELECT COUNT(*) FROM story_views WHERE story_id = ?1",
        params![story_id],
        |row| row.get(0),
    )
}

fn viewed_by(conn: &Connection, story_id: &str, user_id: &str) -> Result<bool, rusqlite::Error> {
    let n: i64 = conn.query_row(
        "SELECT COUNT(*) FROM story_views WHERE story_id = ?1 AND viewer_user_id = ?2",
        params![story_id, user_id],
        |row| row.get(0),
    )?;
    Ok(n > 0)
}

/// Audience check. The author always can. Friends / specific =
/// membership in `story_visible_to`. There is NO public audience
/// any more (friends-only, v1.0.8): a surviving
/// `visibility='public'` row is visible to its author only — the
/// boot purge deletes such rows anyway.
fn can_view(conn: &Connection, story: &StoryRow, viewer_id: &str) -> Result<bool, rusqlite::Error> {
    if story.author_user_id == viewer_id {
        return Ok(true);
    }
    let n: i64 = conn.query_row(
        "SELECT COUNT(*) FROM story_visible_to WHERE story_id = ?1 AND user_id = ?2",
        params![story.id, viewer_id],
        |row| row.get(0),
    )?;
    Ok(n > 0)
}

fn story_json(
    conn: &Connection,
    story: &StoryRow,
    viewer_id: &str,
) -> Result<serde_json::Value, rusqlite::Error> {
    let author: Option<User> = db::get_user_by_id(conn, &story.author_user_id)?;
    let (username, display_name, has_avatar) = match author {
        Some(u) => (
            u.username,
            u.display_name,
            u.avatar_path.is_some(),
        ),
        None => ("unknown".to_string(), None, false),
    };
    Ok(json!({
        "id": story.id,
        "author_username": username,
        "author_display_name": display_name,
        "author_has_avatar": has_avatar,
        "kind": story.kind,
        "text": story.text,
        "media_url": story.media_path.as_ref().map(|_| format!("/stories/{}/media", story.id)),
        "visibility": story.visibility,
        "created_at": story.created_at,
        "expires_at": story.expires_at,
        "view_count": view_count(conn, &story.id)?,
        "viewed_by_me": viewed_by(conn, &story.id, viewer_id)?,
    }))
}

// ---- Create ----------------------------------------------------------------

#[derive(Deserialize)]
pub struct CreateStoryReq {
    pub kind: String,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub visibility: String,
    #[serde(default)]
    pub visible_to: Vec<String>,
    #[serde(default)]
    pub media_id: Option<String>,
}

pub async fn create_story(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Json(req): Json<CreateStoryReq>,
) -> Result<(StatusCode, Json<serde_json::Value>), ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    let kind = req.kind.trim().to_lowercase();
    if kind != "text" && kind != "photo" && kind != "video" {
        return Err(ApiError::bad_request("kind must be text, photo or video"));
    }
    // Friends-only (v1.0.8): no public stories. An empty
    // visibility defaults to friends, and `public` is rejected —
    // an old client (or a raw API call) cannot post one.
    let visibility = if req.visibility.trim().is_empty() {
        "friends".to_string()
    } else {
        req.visibility.trim().to_lowercase()
    };
    if visibility != "friends" && visibility != "specific" {
        return Err(ApiError::bad_request(
            "visibility must be friends or specific — public stories are not allowed",
        ));
    }
    let text = req.text.trim().to_string();
    if kind == "text" {
        if text.is_empty() || text.chars().count() > STORY_TEXT_MAX_CHARS {
            return Err(ApiError::bad_request(
                "text stories need 1..=200 characters",
            ));
        }
    }
    if kind != "text" && req.media_id.is_none() {
        return Err(ApiError::bad_request(
            "photo/video stories need a media_id from POST /media/upload",
        ));
    }

    // Resolve the audience usernames to user ids BEFORE inserting.
    // `specific` needs at least one real user; `friends` may be an
    // empty snapshot (author-only story). There is no `public`
    // branch any more (friends-only, v1.0.8).
    let mut audience_ids: Vec<String> = Vec::new();
    {
        let db = state.db.lock().await;
        if visibility == "specific" {
            if req.visible_to.is_empty() {
                return Err(ApiError::bad_request(
                    "specific stories need at least one contact",
                ));
            }
            for uname in &req.visible_to {
                let u = uname.trim().to_lowercase();
                if u.is_empty() {
                    continue;
                }
                let user = db::get_user_by_username(&db, &u)?
                    .ok_or_else(|| {
                        ApiError::bad_request(format!("unknown username: {u}"))
                    })?;
                if user.id != user_id && !audience_ids.contains(&user.id) {
                    audience_ids.push(user.id);
                }
            }
            if audience_ids.is_empty() {
                return Err(ApiError::bad_request(
                    "specific stories need at least one real contact",
                ));
            }
        } else if visibility == "friends" {
            for uname in &req.visible_to {
                let u = uname.trim().to_lowercase();
                if u.is_empty() {
                    continue;
                }
                if let Some(user) = db::get_user_by_username(&db, &u)? {
                    if user.id != user_id && !audience_ids.contains(&user.id) {
                        audience_ids.push(user.id);
                    }
                }
                // Unknown names in a friends snapshot are skipped, not
                // rejected — the snapshot may be stale after a rename.
            }
        }
    }

    let story_id = uuid::Uuid::new_v4().to_string();
    let now = chrono::Utc::now().timestamp();
    let expires_at = now + STORY_TTL_SECS;
    let media_path: Option<String> = if kind == "text" {
        None
    } else {
        Some(format!("stories/{story_id}.bin"))
    };

    // Claim the uploaded media: move its bytes under the story id and
    // delete the media row, so every allowed viewer can watch.
    if let Some(media_id) = &req.media_id {
        let (owner, media_kind, _size) = {
            let db = state.db.lock().await;
            match db::get_media(&db, media_id)? {
                Some(v) => v,
                None => {
                    return Err(ApiError::bad_request(
                        "media_id not found or already downloaded — upload it again",
                    ))
                }
            }
        };
        if owner != user_id {
            return Err(ApiError::forbidden("that media upload is not yours"));
        }
        let want = if kind == "photo" { "image" } else { "video" };
        if media_kind != want {
            return Err(ApiError::bad_request(format!(
                "media kind {media_kind} does not match story kind {kind}"
            )));
        }
        let src = state.media_dir.join(format!("{media_id}.bin"));
        let bytes = std::fs::read(&src)
            .map_err(|_| ApiError::bad_request("uploaded media file is gone"))?;
        let dir = state.media_dir.join("stories");
        std::fs::create_dir_all(&dir)
            .map_err(|_| ApiError::internal("could not create stories directory"))?;
        // v1.1.3: photo derivatives — a 360px thumb for the grid
        // plus a 960px-capped full file (see make_photo_derivatives).
        // Derivatives never fail the post: undecodable bytes are
        // stored as-is with no thumb.
        if kind == "photo" {
            let (full, thumb) = make_photo_derivatives(&bytes);
            std::fs::write(dir.join(format!("{story_id}.bin")), &full)
                .map_err(|_| ApiError::internal("could not store story media"))?;
            if let Some(t) = thumb {
                let _ = std::fs::write(dir.join(format!("{story_id}_thumb.bin")), &t);
            }
        } else {
            std::fs::write(dir.join(format!("{story_id}.bin")), &bytes)
                .map_err(|_| ApiError::internal("could not store story media"))?;
        }
        let _ = std::fs::remove_file(&src);
        let db = state.db.lock().await;
        db::delete_media(&db, media_id)?;
    }

    let created = {
        let db = state.db.lock().await;
        db.execute(
            "INSERT INTO stories (id, author_user_id, kind, text, media_path, visibility, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                story_id,
                user_id,
                kind,
                text,
                media_path,
                visibility,
                now,
                expires_at,
            ],
        )?;
        for uid in &audience_ids {
            db.execute(
                "INSERT OR IGNORE INTO story_visible_to (story_id, user_id) VALUES (?1, ?2)",
                params![story_id, uid],
            )?;
        }
        db::touch_last_active(&db, &user_id)?;
        let story = get_story(&db, &story_id)?
            .ok_or_else(|| ApiError::internal("story vanished after insert"))?;
        story_json(&db, &story, &user_id)?
    };
    tracing::info!(story_id = %story_id, kind = %kind, visibility = %visibility, "story created");
    // v0.6.8: back the new story's media up at once (stories.enc),
    // so a redeploy minutes later cannot orphan it — same pattern
    // as register and share-create. Fire-and-forget; never blocks
    // or fails the response.
    tokio::spawn(crate::backup::backup_now(state.clone()));
    Ok((StatusCode::CREATED, Json(json!({ "story": created }))))
}

// ---- Feed ------------------------------------------------------------------

pub async fn list_feed(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    let now = chrono::Utc::now().timestamp();
    let db = state.db.lock().await;
    let rows = {
        let mut stmt = db.prepare(
            "SELECT id, author_user_id, kind, text, media_path, visibility, created_at, expires_at
             FROM stories WHERE expires_at > ?1 ORDER BY created_at DESC LIMIT 200",
        )?;
        let x = stmt
            .query_map(params![now], row_to_story)?
            .collect::<Result<Vec<_>, _>>()?;
        x
    };
    let mut out = Vec::new();
    for story in &rows {
        if can_view(&db, story, &user_id)? {
            out.push(story_json(&db, story, &user_id)?);
        }
    }
    Ok(Json(json!({ "stories": out })))
}

// ---- View / viewers --------------------------------------------------------

pub async fn view_story(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Path(story_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    let now = chrono::Utc::now().timestamp();
    let db = state.db.lock().await;
    let story = get_story(&db, &story_id)?
        .ok_or_else(|| ApiError::not_found("no such story"))?;
    if story.expires_at <= now {
        return Err(ApiError::not_found("story has expired"));
    }
    if !can_view(&db, &story, &user_id)? {
        return Err(ApiError::forbidden("this story is not shared with you"));
    }
    db.execute(
        "INSERT OR IGNORE INTO story_views (story_id, viewer_user_id, viewed_at) VALUES (?1, ?2, ?3)",
        params![story_id, user_id, now],
    )?;
    db::touch_last_active(&db, &user_id)?;
    Ok(Json(json!({
        "view_count": view_count(&db, &story_id)?,
    })))
}

#[derive(Serialize)]
struct ViewerOut {
    username: String,
    display_name: Option<String>,
    has_avatar: bool,
    viewed_at: i64,
}

pub async fn list_viewers(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Path(story_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    let db = state.db.lock().await;
    let story = get_story(&db, &story_id)?
        .ok_or_else(|| ApiError::not_found("no such story"))?;
    if story.author_user_id != user_id {
        return Err(ApiError::forbidden("only the author can see viewers"));
    }
    let rows = {
        let mut stmt = db.prepare(
            "SELECT sv.viewer_user_id, sv.viewed_at FROM story_views sv
             WHERE sv.story_id = ?1 ORDER BY sv.viewed_at ASC",
        )?;
        let x = stmt
            .query_map(params![story_id], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        x
    };
    let mut out = Vec::new();
    for (viewer_id, viewed_at) in rows {
        if let Some(u) = db::get_user_by_id(&db, &viewer_id)? {
            out.push(ViewerOut {
                username: u.username,
                display_name: u.display_name,
                has_avatar: u.avatar_path.is_some(),
                viewed_at,
            });
        }
    }
    Ok(Json(json!({ "viewers": out })))
}

// ---- Media + delete --------------------------------------------------------

pub async fn get_story_media(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Path(story_id): Path<String>,
) -> Result<Response, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    let now = chrono::Utc::now().timestamp();
    let (kind, media_path) = {
        let db = state.db.lock().await;
        let story = get_story(&db, &story_id)?
            .ok_or_else(|| ApiError::not_found("no such story"))?;
        if story.expires_at <= now {
            return Err(ApiError::not_found("story has expired"));
        }
        if !can_view(&db, &story, &user_id)? {
            return Err(ApiError::forbidden("this story is not shared with you"));
        }
        match story.media_path {
            Some(p) => (story.kind, p),
            None => return Err(ApiError::not_found("text stories have no media")),
        }
    };
    let bytes = std::fs::read(state.media_dir.join(&media_path))
        .map_err(|_| ApiError::not_found("story media file is gone"))?;
    let content_type = if kind == "video" { "video/mp4" } else { "image/jpeg" };
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .body(Body::from(bytes))
        .map_err(|e| ApiError::internal(format!("cannot build response: {e}")))
}

/// Thumbnail for a photo story (v1.1.3): the 360px JPEG the feed
/// grid downloads instead of the full photo. Same auth + audience
/// + expiry checks as the full media; 404 when the story has no
/// thumb (posted before thumbs, or undecodable bytes) — the app
/// then falls back to the full media.
pub async fn get_story_thumb(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Path(story_id): Path<String>,
) -> Result<Response, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    let now = chrono::Utc::now().timestamp();
    {
        let db = state.db.lock().await;
        let story = get_story(&db, &story_id)?
            .ok_or_else(|| ApiError::not_found("no such story"))?;
        if story.expires_at <= now {
            return Err(ApiError::not_found("story has expired"));
        }
        if !can_view(&db, &story, &user_id)? {
            return Err(ApiError::forbidden("this story is not shared with you"));
        }
        if story.media_path.is_none() {
            return Err(ApiError::not_found("text stories have no media"));
        }
    };
    let bytes = std::fs::read(
        state
            .media_dir
            .join("stories")
            .join(format!("{story_id}_thumb.bin")),
    )
    .map_err(|_| ApiError::not_found("this story has no thumbnail"))?;
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "image/jpeg")
        .body(Body::from(bytes))
        .map_err(|e| ApiError::internal(format!("cannot build response: {e}")))
}

pub async fn delete_story(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Path(story_id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    let media_path = {
        let db = state.db.lock().await;
        let story = get_story(&db, &story_id)?
            .ok_or_else(|| ApiError::not_found("no such story"))?;
        if story.author_user_id != user_id {
            return Err(ApiError::forbidden("only the author can delete a story"));
        }
        db.execute(
            "DELETE FROM story_views WHERE story_id = ?1",
            params![story_id],
        )?;
        db.execute(
            "DELETE FROM story_visible_to WHERE story_id = ?1",
            params![story_id],
        )?;
        db.execute("DELETE FROM stories WHERE id = ?1", params![story_id])?;
        story.media_path
    };
    if let Some(rel) = media_path {
        let _ = std::fs::remove_file(state.media_dir.join(rel));
    }
    // v1.1.3: the thumb sits next to the full file.
    let _ = std::fs::remove_file(
        state
            .media_dir
            .join("stories")
            .join(format!("{story_id}_thumb.bin")),
    );
    Ok(Json(json!({ "deleted": true })))
}
