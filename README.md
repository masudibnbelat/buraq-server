# Buraq — Axum Server

The server is **only a relay / postman**. It delivers encrypted envelopes
and stores nothing it can read:

| Stored on the server (SQLite `data/buraq.db`) | NEVER stored |
|---|---|
| username, Argon2id password hash | plaintext messages |
| Argon2id hash of the date of birth (optional, identification only) | private keys |
| public key bundle (username → public key) | passwords (only Argon2id hashes) |
| Argon2id hash of the 12-word recovery phrase | message content of any kind |
| opaque E2EE envelopes, **only while the recipient is offline** — deleted on delivery / ack (max 7 days) | envelopes are never logged or decrypted |
| encrypted media blobs — deleted after **one** download (max 24h) | media bytes are never opened or logged |

**Zero-cost rule (plan page 10):** no paid service anywhere. No Twilio,
no LiveKit Cloud, no paid DB, no paid hosting. SQLite on disk, HMAC
tokens, self-hosted everything. Target: 10–100 users on the Oracle
Cloud Always Free VPS (ARM, 4 cores / 24 GB RAM).

## Account lifetime — 30-day inactivity rule

**Accounts inactive for 30 days are automatically deleted; you must register again.**

- Every account has a `last_active_at` timestamp. It is set at registration
  and refreshed on every login, WebSocket connect, media upload/download,
  and recovery cancel.
- Once an hour the janitor deletes every user whose `last_active_at` is
  older than 30 days — together with all their envelopes, media rows
  (and files), and recovery requests. A deleted username can no longer
  log in (`wrong username or password`) and can be registered again by
  anyone.
- Uninstalling the app **cannot** be detected by the server — there is no
  signal when an app is deleted from a phone. The 30-day rule *is* the
  mechanism for cleaning up abandoned accounts: register, then do nothing
  for 30 days, and the account is gone.
- Tokens still live 30 days, but a login (any activity) refreshes both
  the token and the inactivity clock.

## Run locally

```bash
# 1. Rust toolchain (once): https://rustup.rs  (stable)
#    On Ubuntu/Debian:  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
cargo --version   # needs Rust 1.75+

# 2. Configure
cp .env.example .env
# Edit .env — set a real TOKEN_SECRET:
#   openssl rand -hex 32

# 3. Run (creates data/buraq.db on first start)
cargo run
# Listening on 0.0.0.0:3000 — health check:
curl http://localhost:3000/health
# {"status":"ok","version":"0.1.0","phase":1}
```

## Encrypted DB backup (v0.3.0) — Render free wipes the DB on redeploy

`data/buraq.db` lives inside the container, so every Render redeploy
deletes all accounts. The server therefore backs the DB up encrypted
(AES-256-GCM) to a PRIVATE GitHub repo as `buraq.db.enc`, after every
registration, hourly, and on shutdown, and restores it on boot when
the local DB is missing or has zero users. Set these env vars
(full steps in DEPLOY-NOTES.md):

- `GITHUB_BACKUP_TOKEN` — fine-grained PAT, Contents read+write, one private repo only
- `GITHUB_BACKUP_REPO` — `owner/repo`
- `BACKUP_KEY` — 64 hex chars (`openssl rand -hex 32`), never change it afterwards

Without them the server logs `DB backup DISABLED` at boot and works
exactly as before — but the next redeploy will wipe accounts again.
Avatars are backed up too (v0.4.0): the avatars dir is packed into a
second encrypted file, `avatars.enc`, in the same repo. Other media
files under `data/media` are NOT backed up.

Release build (what the VPS runs):

```bash
cargo build --release
./target/release/buraq-server
```

## Environment variables

| Variable | Default | Notes |
|---|---|---|
| `PORT` | `3000` | Listens on `0.0.0.0:$PORT`. |
| `DATABASE_PATH` | `data/buraq.db` | SQLite file. Back it up separately, encrypted. |
| `MEDIA_DIR` | `data/media` | Encrypted blobs + `tmp/` chunk staging + `avatars/` (profile pictures). |
| `TOKEN_SECRET` | *(random per restart)* | **Required in production.** `openssl rand -hex 32`. If unset, tokens die on every restart — by design, never a fixed default. |
| `RUST_LOG` | `info` | `buraq_server=debug` for verbose logs. |
| `GITHUB_BACKUP_TOKEN` | *(none)* | Fine-grained PAT, Contents read+write, one private repo only. Backup disabled without it. |
| `GITHUB_BACKUP_REPO` | *(none)* | `owner/repo` of the private backup repo. |
| `BACKUP_KEY` | *(none)* | 64 hex chars (`openssl rand -hex 32`). Never change it afterwards — old backups become unreadable. |

## API — full table

Base URL locally: `http://localhost:3000`. In production:
`https://<your-domain>` (TLS via Caddy, see Deploy).

Auth: `Authorization: Bearer <token>` header, or `?token=<token>` for
`GET /media/:id` and `/ws`. Tokens live 30 days.

| Method & path | Auth | What it does |
|---|---|---|
| `GET /` | — | Server info + endpoint list. |
| `GET /health` | — | `{"status":"ok","version":"0.1.0","phase":1}`. |
| `POST /register` | — | New account. Returns `user_id`, `username`, `recovery_phrase` (**show once — the server stores only its hash**), `token`, `expires_at`. |
| `POST /login` | — | Returns `user_id`, `username`, `token`, `expires_at`, `recovery_pending`. |
| `GET /users/:username/exists` | — | Exact-username check: `{"username":"...","exists":true}`. No prefix search, no listing (anti-spam, plan page 2). |
| `GET /users/:username/public-key` | — | `{"username","user_id","public_key"}` for E2EE key exchange. |
| `GET /users/:username/profile` | — | Public profile: `{"username","display_name": "..."\|null,"has_avatar":true}`. |
| `GET /users/:username/avatar` | — | Raw avatar bytes (`image/jpeg` or `image/png`). 404 if the user has none. |
| `POST /users/me/display-name` | Bearer | Set your display name: `{"display_name":"..."}` (1–32 chars). Returns `{"display_name":"..."}`. |
| `POST /users/me/avatar` | Bearer | Upload your avatar: raw JPEG/PNG bytes (max 512 KB), `Content-Type: image/jpeg` or `image/png`. Returns `{"has_avatar":true}`. Re-upload replaces it. |
| `POST /groups` | Bearer | Create a group: `{"name":"...","members":["username",...]}` (name 1–32 chars, max 50 members total). The creator is auto-added even if not listed, so an empty `members` list makes a solo group. Returns `201 {"group_id","name","members"}` (members include the creator). |
| `GET /groups/mine` | Bearer | Your groups, newest first: `{"groups":[{"group_id","name","members":[usernames],"created_at"}]}`. |
| `POST /groups/:id/messages` | Bearer | Send to a group (members only, else 403): `{"text":"..."}` (1–5000 chars). One envelope per other member — live over their WebSocket if online, stored and delivered on next connect if offline. Returns `{"sent_to":N}`. |
| `POST /recovery/start` | — | Identify only (username + DOB). Creates a pending request. Never resets anything by itself. |
| `POST /recovery/confirm` | — | Prove with the 12-word phrase + new password. New password takes effect **24h after confirmation**. |
| `POST /recovery/cancel` | Bearer | Cancel a pending/confirmed recovery (the old device's escape hatch). |
| `GET /ws?token=...` | token | WebSocket relay (see below). |
| `POST /media/upload?kind=image\|video` | Bearer | Chunked upload of an encrypted blob (headers below). |
| `GET /media/:id` | Bearer / `?token=` | Download once — file + row are deleted immediately after. |

> **Render free tier warning:** the disk is ephemeral — avatars (and the
> SQLite DB itself) are lost on restart/redeploy, exactly like the
> encrypted media blobs. A display name survives only as long as the
> database does. For permanent avatars, move `MEDIA_DIR` to persistent
> storage (a Render paid disk, or an S3-compatible bucket) — the code
> needs no change, only the directory.

### Rate limits (in-memory, per IP)

| Route | Limit |
|---|---|
| `POST /register` | 5 / hour |
| `POST /login` | 10 / 10 min (per IP + username) |
| `GET /users/:username/exists`, `/public-key`, `/profile` | 30 / min |
| `POST /recovery/start`, `/recovery/confirm` | 5 / hour |
| Over the limit → `429 {"error":"too many ... attempts — try again later"}` | |

### Username + password rules

Username: 5–32 chars, lowercase `a-z`, digits, `.` and `_` only, must
not start with a digit. Password: 8–128 chars. Wrong login always
answers `401 {"error":"wrong username or password"}` (no user-enumeration).

### curl examples

```bash
BASE=http://localhost:3000

# Register (save the recovery phrase — it is shown exactly once)
curl -s -X POST $BASE/register -H 'Content-Type: application/json' -d '{
  "username": "masud.khan",
  "password": "correct-horse-battery-staple",
  "public_key": "BASE64-IDENTITY-PUBLIC-KEY-BUNDLE",
  "dob": "2000-01-15"
}'
# {"user_id":"...","username":"masud.khan",
#  "recovery_phrase":"word1 word2 ... word12",
#  "token":"...","expires_at":...}

# Login
curl -s -X POST $BASE/login -H 'Content-Type: application/json' -d '{
  "username": "masud.khan", "password": "correct-horse-battery-staple"
}'

# Exact-username check + public key (for starting a chat)
curl -s $BASE/users/masud.khan/exists
curl -s $BASE/users/masud.khan/public-key

# Recovery — step 1: identify only (DOB is NOT proof)
curl -s -X POST $BASE/recovery/start -H 'Content-Type: application/json' -d '{
  "username": "masud.khan", "dob": "2000-01-15"
}'
# {"status":"pending", ...} — nothing is reset yet.

# Recovery — step 2: prove with the phrase + new password
curl -s -X POST $BASE/recovery/confirm -H 'Content-Type: application/json' -d '{
  "username": "masud.khan",
  "recovery_phrase": "word1 word2 ... word12",
  "new_password": "new-strong-password-123"
}'
# {"status":"confirmed","effective_at":...} — new password works 24h later.
# Wrong phrase 5 times locks the request; start a new one.

# Recovery — cancel from a logged-in device
curl -s -X POST $BASE/recovery/cancel -H "Authorization: Bearer $TOKEN"
```

### WebSocket — `GET /ws?token=<token>`

Frames are JSON. The server forwards `envelope` verbatim and never
logs it. Max envelope 1 MB (text messages are far smaller; media goes
through `/media/upload`, never the socket).

```jsonc
// Client -> server: send an E2EE envelope to a username
{"type":"send","to":"masud.khan","envelope":"<base64 ciphertext>","id":"<client-msg-id>"}
// Server -> sender: {"type":"sent","id":"..."} (recipient online)
//                  or {"type":"queued","id":"..."} (stored until they connect)

// Server -> recipient: {"type":"message","from":"<sender user-id>","envelope":"...","id":"..."}
// Recipient -> server after receiving: {"type":"ack","id":"<envelope id>"}

// Typing indicator (live only, never stored):
{"type":"typing","to":"masud.khan"}
// Call setup, Phase 3 (SDP/ICE, opaque to the server, live only):
{"type":"signal","to":"masud.khan","payload":{ "...": "..." }}
// Server -> client on connect, when a recovery is pending:
{"type":"recovery_warning","status":"pending","message":"..."}
```

On connect the server delivers any stored envelopes first, then
deletes them. Envelopes older than 7 days are deleted by the hourly
janitor, media older than 24h likewise.

### Media — chunked upload

```bash
# Split the ENCRYPTED file into 5 MB chunks and upload in order.
# Headers per chunk: X-Upload-Id (one uuid for the whole file),
# X-Chunk-Index (0-based), X-Total-Chunks, kind in the query string.
curl -s -X POST "$BASE/media/upload?kind=image" \
  -H "Authorization: Bearer $TOKEN" \
  -H "X-Upload-Id: 11111111-2222-3333-4444-555555555555" \
  -H "X-Chunk-Index: 0" -H "X-Total-Chunks: 1" \
  --data-binary @photo.enc
# Last chunk returns: {"media_id":"...","kind":"image","size_bytes":1234,"url":"/media/<id>"}

# Download (re-downloadable for 7 days after upload):
curl -s "$BASE/media/<media_id>?token=$TOKEN" -o photo.enc
# After 7 days -> 404 {"error":"media not found or expired"}
```

Limits: image 16 MB, video 100 MB (enforced when chunks are
assembled), max 10 MB per chunk, max 1000 chunks.

## Deploy — Oracle Cloud Always Free VPS (Ubuntu)

Free tier: ARM Ampere A1, 4 OCPU / 24 GB RAM, 200 GB boot volume.
The server uses a few MB of RAM idle; the whole stack (Axum + later
LiveKit + coturn) fits easily.

```bash
# --- On the VPS (Ubuntu 22.04/24.04, ARM) ---
sudo apt update && sudo apt install -y curl build-essential pkg-config libssl-dev

# Rust (once)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source ~/.cargo/env

# Get the code (or scp the release binary instead of building on the VPS)
git clone https://github.com/masudibnbelat/buraq-server.git
cd buraq-server
cp .env.example .env
# Edit .env: TOKEN_SECRET=$(openssl rand -hex 32), PORT=3000

cargo build --release

# Install as a service
sudo useradd --system --create-home --home-dir /opt/buraq-server buraq
sudo mkdir -p /opt/buraq-server/data
sudo cp target/release/buraq-server /opt/buraq-server/
sudo cp systemd/buraq-server.service /etc/systemd/system/
sudo nano /etc/systemd/system/buraq-server.service   # set TOKEN_SECRET!
sudo chown -R buraq:buraq /opt/buraq-server
sudo systemctl daemon-reload
sudo systemctl enable --now buraq-server
sudo systemctl status buraq-server
curl http://127.0.0.1:3000/health
```

### Firewall (Oracle Cloud)

In the OCI console, open ingress on the **VCN security list** for the
instance: TCP 80 and 443 (from `0.0.0.0/0`), and TCP 22 for SSH.
On the instance itself: `sudo ufw allow 80,443/tcp && sudo ufw enable`
(or leave ufw off — the security list is the real firewall). The Axum
server itself listens only on `127.0.0.1:3000` behind the proxy; never
expose port 3000 to the internet.

### TLS with Caddy (free Let's Encrypt, auto-renew)

```bash
# Install Caddy (https://caddyserver.com/docs/install#debian-ubuntu-raspbian)
sudo apt install -y debian-keyring debian-archive-keyring apt-transport-https
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | sudo gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' | sudo tee /etc/apt/sources.list.d/caddy-stable.list
sudo apt update && sudo apt install -y caddy

# /etc/caddy/Caddyfile — replace api.example.com with your domain
# (or use the VPS public IP with http:// first, then add the domain).
sudo tee /etc/caddy/Caddyfile > /dev/null <<'EOF'
api.example.com {
    reverse_proxy 127.0.0.1:3000
}
EOF
sudo systemctl reload caddy
curl https://api.example.com/health
```

No domain yet? Point a free subdomain at the VPS IP (or use the IP
with plain `http://` for testing only — never for real users, tokens
and passwords would travel unencrypted). Prefer Caddy over hand-rolled
nginx + certbot: one file, certificates renew themselves.

### Updating the server

```bash
cd buraq-server && git pull && cargo build --release
sudo cp target/release/buraq-server /opt/buraq-server/
sudo systemctl restart buraq-server
sudo journalctl -u buraq-server -f
```

### Backups

`data/buraq.db` is the whole server state (usernames + hashes + keys).
Back it up encrypted, off the VPS, e.g.:

```bash
# On the VPS, as the buraq user:
sqlite3 /opt/buraq-server/data/buraq.db ".backup /tmp/buraq-backup.db"
# then copy /tmp/buraq-backup.db somewhere safe and delete the copy.
```

If the DB is lost, accounts cannot be recovered — there is no other
copy of the public keys or recovery-phrase hashes. (Messages are safe:
they live only on the users' phones.)

## Frontend wiring — next step (do NOT wire it yet)

When the Flutter app is connected (next task), it needs exactly one
config value plus the endpoints above:

```dart
// lib/config.dart (to be added by the wiring task)
class ApiConfig {
  // Android emulator: http://10.0.2.2:3000
  // Real phone on the same Wi-Fi: http://<your-PC-IP>:3000
  // Production: https://api.example.com
  static const String baseUrl = 'https://api.example.com';
}
```

Wiring checklist for that task (from the frontend README):
1. `POST /register` → replace the mock register; show the returned
   `recovery_phrase` on the existing recovery screen, store the token.
2. `POST /login` → replace the mock login; keep the token, show the
   `recovery_pending` warning.
3. `GET /users/:username/exists` + `/public-key` → the search screen's
   exact-username lookup.
4. `GET /ws?token=` → replace mock chat: send envelopes, receive
   `message` frames, send `ack` after storing locally.
5. `POST /media/upload` + `GET /media/:id` → replace mock media send.
6. Recovery screens → `/recovery/start` + `/recovery/confirm` (+
   `/recovery/cancel` in Settings).

## Project layout

```
buraq-server/
├── Cargo.toml            # axum 0.7 + tokio, rusqlite (bundled), argon2, bip39
├── src/
│   ├── main.rs           # config, router, graceful shutdown, janitor task
│   ├── state.rs          # Config + AppState (db, limiter, online peers)
│   ├── db.rs             # SQLite schema + queries (users/envelopes/media/recovery)
│   ├── auth.rs           # username rules, Argon2id, BIP39 phrases, HMAC tokens
│   ├── handlers.rs       # register/login/directory/recovery/health
│   ├── ws.rs             # WebSocket relay (online / offline envelopes)
│   ├── media.rs          # chunked upload, re-downloadable 7 days
│   ├── ratelimit.rs      # in-memory fixed-window limiter
│   └── errors.rs         # JSON ApiError
├── .env.example
├── .gitignore
├── systemd/buraq-server.service
└── Dockerfile            # optional; binary + systemd is recommended
```

## What Phase 1 does NOT include (later phases)

- Real E2EE crypto in the app (Phase 3: Rust crypto core, X3DH +
  Double Ratchet — the server already treats envelopes as opaque).
- Calls / screen & camera share (Phase 3: WebRTC/LiveKit + coturn on
  the same VPS; the `/ws` `signal` frame is ready for SDP/ICE).
- Stories (Phase 4: encrypted blobs, 24h expiry — same pattern as
  `/media`, different table).
- Username change (Phase 4+: 30-day rule; `last_username_change`
  column is already in the schema).
- Push notifications (FCM free tier, later; notifications carry no
  message text, only "open the app").
