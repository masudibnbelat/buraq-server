//! Tiny in-memory rate limiter: fixed windows keyed by
//! "<ip>:<route>" (or "<ip>:<route>:<username>" for login).
//! No Redis, no paid service — Phase 1 scale is 10-100 users.
//! Limits are deliberately small on the sensitive routes:
//! register 5/hour, login 10/10 min, exact-username search 30/min,
//! recovery 5/hour. When the limit is hit the API answers 429.

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};

pub struct RateLimiter {
    buckets: Mutex<HashMap<String, (u32, Instant)>>,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Returns true when the request is allowed, false when rate-limited.
    pub fn allow(&self, key: &str, max_requests: u32, window: Duration) -> bool {
        let mut buckets = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        match buckets.get_mut(key) {
            Some((count, started)) => {
                if now.duration_since(*started) > window {
                    *count = 1;
                    *started = now;
                    true
                } else if *count < max_requests {
                    *count += 1;
                    true
                } else {
                    false
                }
            }
            None => {
                buckets.insert(key.to_string(), (1, now));
                true
            }
        }
    }
}
