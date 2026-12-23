# RushHush Server

[简体中文](./README.md) · **English**

The Go 1.25 **single-binary, Docker-free** self-hosted server for **RushHush**, featuring an embedded **Pion WebRTC v4 audio SFU**, pure-Go **SQLite (`modernc.org/sqlite`)**, automatic TLS via **`certmagic`**, embedded **`rushhush-web` static assets**, and a subprocess **`Supervisor`** for `easytier-core` (strict LGPL-3.0 process isolation).

## Key Features

- **Unzip-and-Run Single Binary**: Ships with the Web client and `/admin` console embedded — no Docker, Redis, or external database required.
- **Embedded Pion WebRTC v4 Audio SFU**: Multi-channel Opus audio forwarding with 4-tier multi-bitrate coexistence (`low 32k` / `voice 64k` / `high 96k` / `music 128k`) and seamless fallback for Web or constrained networks.
- **Dual-Mode Transport & Runtime Capability Negotiation**:
  - `GET /api/v1/server/info` advertises dynamic `capabilities` (e.g. `voice.opus`, `storage.presign`, `mesh.easytier`, `game.lan`).
  - `POST /api/v1/channels/{channelId}/join` accepts both `capabilities.supportsEasyTierP2p` and `capabilities.features`.
  - WebSocket `auth.hello` reports initial capabilities and **`session.capabilities_update`** handles runtime hot-toggles: when Desktop disables, crashes, or re-enables the EasyTier plugin mid-call, the server re-evaluates transport and sends `transport.switch` seamlessly.
- **Multi-Backend Object Storage & Attachments**: Supports `local` (proxy), `aliyun_oss` (Alibaba Cloud OSS), and `s3` (AWS S3 / Cloudflare R2 / MinIO / Tencent COS, etc.) with presigned direct/proxy uploads, thumbnails, AES-GCM secret encryption, `/admin` live switching, env-var locking, and scheduled orphan cleanup.
- **Control Plane & Operations**: JWT + Refresh Token auth, RBAC (`owner / admin / moderator / member / guest`), password-protected channels, invite codes, audit logs, moderation actions (mute/kick/move/ban with automatic `MeshTicket` key rotation), `doctor` diagnostics, self-update, and backup commands.

## Directory Structure

```text
cmd/rushhush-server/     # CLI entrypoint (serve / doctor / version / admin / service / update / backup)
internal/
├── api/                 # REST API routes, handlers, attachment/storage endpoints & tests
├── auth/                # Password hashing, JWT / Refresh Tokens & RBAC helpers
├── blobstore/           # Multi-backend storage registry (local / aliyun_oss / s3 + crypto)
├── config/              # YAML config schema, defaults & validation
├── id/                  # ULID resource ID generator
├── logbuf/              # Bounded in-memory log ring buffer for admin view
├── mesh/                # EasyTier MeshTicket issuer, IP allocation & secret rotation
├── protocol/            # Shared REST/WS types, capability normalization & audio tiers
├── service/             # OS service installer helpers
├── sfu/                 # Embedded Pion WebRTC v4 audio SFU
├── store/               # Pure-Go SQLite persistence layer
├── supervisor/          # Optional easytier-core child process supervisor
├── updater/             # Update check and replacement helpers
├── webui/               # embed.go and bundled rushhush-web dist assets
└── ws/                  # WebSocket Hub (auth.hello / session.capabilities_update / signaling)
```

## CLI Subcommands

```bash
rushhush-server version    # Print server version
rushhush-server doctor     # Run environment, port, config & dependency diagnostics
rushhush-server serve      # Start the server (accepts -config path)
rushhush-server admin      # Admin account management
rushhush-server service    # Install/manage OS background service
rushhush-server update     # Check for and apply updates
rushhush-server backup     # Back up SQLite database and configuration
```

## Configuration & Storage

- See [`rushhush-docs/deploy/`](https://github.com/RushHush/rushhush-docs/tree/main/deploy) for `config.example.yaml` and the full self-host guide.
- **Object Storage**: Configure `local`, `aliyun_oss`, or `s3` via `config.yaml` or live from `/admin` → **Storage** tab (includes `write / stat / presign / delete` probe and hot reload). When locked by environment variables, the Admin UI switches to read-only.
- **Plugin Registry**: the `plugins:` block in `config.yaml` sets `registry_url` (default/empty = official `https://rushhush.github.io/rushhush-plugins/index.json`), `trusted_public_keys` (custom registry Ed25519 keys as 44-char standard Base64, or `sha256:<hex>=<base64>`) and `allow_official_fallback` (default `false`); older config files without the block keep working. Admins can override `pluginRegistryUrl` / `pluginTrustedKeys` at runtime via `PATCH /api/v1/admin/settings` (persisted in SQLite, takes precedence over `config.yaml`, no restart; an empty string resets to the official registry). URLs must be `https://`; `http://` is only allowed for `localhost` / private LAN IPs. Effective values are exposed to clients in `GET /api/v1/server/info`.

## Development, Testing & Build

```bash
# Static analysis & full test suite
go vet ./...
go test ./...

# Run locally
go run ./cmd/rushhush-server version
go run ./cmd/rushhush-server doctor
go run ./cmd/rushhush-server serve

# Build single binary
go build -o bin/rushhush-server ./cmd/rushhush-server
```

## GitHub Actions & Releases

- `.github/workflows/ci.yml` — Runs `go vet ./...`, `go test ./...`, and build checks.
- `.github/workflows/release.yml` — Builds Linux / Windows release archives with checksums on `v*` tags.

## Ecosystem

[`rushhush-docs`](https://github.com/RushHush/rushhush-docs) · [`rushhush-server`](https://github.com/RushHush/rushhush-server) · [`rushhush-web`](https://github.com/RushHush/rushhush-web) · [`rushhush-desktop`](https://github.com/RushHush/rushhush-desktop) · [`rushhush-mobile`](https://github.com/RushHush/rushhush-mobile) · [`rushhush-website`](https://github.com/RushHush/rushhush-website)

## License Compliance (LGPL-3.0 Isolation)

`easytier-core` is launched as an isolated external process via `internal/supervisor` and is never statically linked into `rushhush-server`, allowing users to replace it freely. See [`THIRD_PARTY_NOTICES.md`](https://github.com/RushHush/rushhush-docs/blob/main/THIRD_PARTY_NOTICES.md).
