# Signal clone server — optional multi-stage Dockerfile.
#
# Docker is NOT required and NOT the recommended path: the recommended
# deploy is the plain release binary + systemd (see README.md), which
# uses less RAM on the small Always Free VPS. This file exists only if
# you already run containers on the VPS.
#
#   docker build -t signal-server .
#   docker run -d --name signal-server --restart unless-stopped \
#     -p 127.0.0.1:3000:3000 \
#     -e TOKEN_SECRET="$(openssl rand -hex 32)" \
#     -v signal-data:/app/data \
#     signal-server

# Do NOT pin a Rust version here. Every build resolves the newest
# crates, and the newest crates keep needing newer Rust: 1.82 failed
# on base64ct (edition2024), then 1.85 failed on uuid 1.29.3
# ("requires rustc 1.89.0"). Pinning one version at a time is
# whack-a-mole — use the latest stable image instead, so the Rust
# version always matches whatever the newest crates need.
FROM rust:slim-bookworm AS builder
WORKDIR /app
# NOTE: only Cargo.toml is copied on purpose. If Cargo.lock were
# copied, the build would fail whenever it is missing from the repo
# (your PC generated one with `cargo run` — commit it for reproducible
# builds, but the build must not depend on it). The build below
# deliberately does NOT use --locked, so cargo generates/updates the
# lock file itself instead of failing on it.
COPY Cargo.toml ./
COPY src ./src
RUN apt-get update && apt-get install -y --no-install-recommends \
        pkg-config libssl-dev ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 signal
WORKDIR /app
COPY --from=builder /app/target/release/signal-axum-server ./signal-axum-server
RUN mkdir -p /app/data && chown -R signal:signal /app
USER signal
ENV PORT=3000 DATABASE_PATH=/app/data/signal.db MEDIA_DIR=/app/data/media RUST_LOG=info
EXPOSE 3000
CMD ["./signal-axum-server"]
