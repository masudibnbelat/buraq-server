//! Media relay — chunked upload of ENCRYPTED blobs, re-downloadable.
//!
//! The client compresses + encrypts on the phone first (plan page 5),
//! then uploads in chunks so a big video never sits whole in RAM:
//!
//!   POST /media/upload?kind=image|video
//!     Headers: Authorization: Bearer <token>
//!              X-Upload-Id: <client uuid>   X-Chunk-Index: 0..n-1
//!              X-Total-Chunks: <n>
//!     Body: raw bytes of this chunk (max 10 MB per chunk)
//!   -> {"status":"chunk_received","chunk_index":n}  (or, on the last
//!      chunk)  {"media_id":"...","kind":"image","size_bytes":1234,
//!                 "url":"/media/<id>"}
//!
//!   GET /media/<id>?token=<token>  (or Authorization header)
//!   -> raw bytes. Downloading does NOT delete anything: the file
//!      stays on disk, re-downloadable, until the hourly janitor
//!      deletes it 7 days after upload (MEDIA_TTL_SECS in db.rs).
//!      v0.2.0 changed this from download-once — the old behaviour
//!      404'd the receiver whenever they were not connected at send
//!      time, or the app retried a failed download. Limits (plan
//!      page 5): image 16 MB, video 100 MB — enforced when the
//!      chunks are assembled.

use crate::{errors::ApiError, handlers::require_auth, state::AppState};
use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::{header, HeaderMap, StatusCode},
    response::Response,
    Json,
};
use serde_json::json;
use std::collections::HashMap;

pub const IMAGE_MAX_BYTES: i64 = 16 * 1024 * 1024;
pub const VIDEO_MAX_BYTES: i64 = 100 * 1024 * 1024;
const CHUNK_MAX_BYTES: usize = 10 * 1024 * 1024;

fn upload_tmp_dir(state: &AppState, upload_id: &str) -> std::path::PathBuf {
    state.media_dir.join("tmp").join(upload_id)
}

pub async fn upload_chunk(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    body: Bytes,
) -> Result<Json<serde_json::Value>, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    let kind = query
        .get("kind")
        .cloned()
        .ok_or_else(|| ApiError::bad_request("query ?kind=image|video is required"))?;
    if kind != "image" && kind != "video" {
        return Err(ApiError::bad_request("kind must be image or video"));
    }
    let upload_id = headers
        .get("x-upload-id")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| ApiError::bad_request("missing X-Upload-Id header"))?;
    if upload_id.len() > 64 || upload_id.contains('/') || upload_id.contains("..") {
        return Err(ApiError::bad_request("invalid X-Upload-Id"));
    }
    let chunk_index: usize = headers
        .get("x-chunk-index")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| ApiError::bad_request("missing/invalid X-Chunk-Index header"))?;
    let total_chunks: usize = headers
        .get("x-total-chunks")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| ApiError::bad_request("missing/invalid X-Total-Chunks header"))?;
    if total_chunks == 0 || total_chunks > 1000 || chunk_index >= total_chunks {
        return Err(ApiError::bad_request("invalid chunk range"));
    }
    if body.len() > CHUNK_MAX_BYTES {
        return Err(ApiError::bad_request("chunk too large (max 10 MB per chunk)"));
    }

    let dir = upload_tmp_dir(&state, upload_id);
    std::fs::create_dir_all(&dir).map_err(|e| ApiError::internal(format!("cannot store chunk: {e}")))?;
    let chunk_path = dir.join(format!("chunk-{chunk_index}"));
    std::fs::write(&chunk_path, &body)
        .map_err(|e| ApiError::internal(format!("cannot store chunk: {e}")))?;

    if chunk_index + 1 != total_chunks {
        return Ok(Json(json!({
            "status": "chunk_received",
            "chunk_index": chunk_index,
            "total_chunks": total_chunks,
        })));
    }

    // Last chunk — assemble in order, enforce the size limit, then store.
    let mut assembled: Vec<u8> = Vec::new();
    for i in 0..total_chunks {
        let part = std::fs::read(dir.join(format!("chunk-{i}"))).map_err(|_| {
            ApiError::bad_request(format!("missing chunk {i} — re-upload the file"))
        })?;
        assembled.extend_from_slice(&part);
    }
    let limit = if kind == "image" { IMAGE_MAX_BYTES } else { VIDEO_MAX_BYTES };
    if assembled.len() as i64 > limit {
        let _ = std::fs::remove_dir_all(&dir);
        return Err(ApiError::bad_request(format!(
            "{kind} too large — max {} MB",
            limit / (1024 * 1024)
        )));
    }
    let media_id = uuid::Uuid::new_v4().to_string();
    let final_path = state.media_dir.join(format!("{media_id}.bin"));
    std::fs::write(&final_path, &assembled)
        .map_err(|e| ApiError::internal(format!("cannot store media: {e}")))?;
    let _ = std::fs::remove_dir_all(&dir);
    {
        let db = state.db.lock().await;
        crate::db::store_media(&db, &media_id, &user_id, &kind, assembled.len() as i64)?;
        // Uploading is activity — it resets the 30-day clock.
        let _ = crate::db::touch_last_active(&db, &user_id);
    }
    tracing::info!(media_id = %media_id, kind = %kind, size = assembled.len(), "media uploaded (encrypted blob)");
    Ok(Json(json!({
        "media_id": media_id,
        "kind": kind,
        "size_bytes": assembled.len(),
        "url": format!("/media/{media_id}"),
    })))
}

pub async fn download(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<HashMap<String, String>>,
    Path(media_id): Path<String>,
) -> Result<Response, ApiError> {
    let user_id = require_auth(&state, &headers, &query)?;
    {
        let db = state.db.lock().await;
        let _ = crate::db::touch_last_active(&db, &user_id);
    }
    let (kind, size) = {
        let db = state.db.lock().await;
        match crate::db::get_media(&db, &media_id)? {
            Some((_owner, kind, size)) => (kind, size),
            None => return Err(ApiError::not_found("media not found or expired")),
        }
    };
    let path = state.media_dir.join(format!("{media_id}.bin"));
    let bytes = std::fs::read(&path).map_err(|_| ApiError::not_found("media file is gone"))?;
    // Re-downloadable: only mark it downloaded. The row and the file
    // stay until the janitor deletes them 7 days after upload — the
    // receiver can retry a failed download, and can still fetch it
    // when they were offline at send time.
    {
        let db = state.db.lock().await;
        crate::db::mark_media_downloaded(&db, &media_id)?;
    }
    tracing::info!(media_id = %media_id, kind = %kind, size = size, "media downloaded (kept for 7 days)");
    let response = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{media_id}.bin\""),
        )
        .body(axum::body::Body::from(bytes))
        .map_err(|e| ApiError::internal(format!("cannot build response: {e}")))?;
    Ok(response)
}
