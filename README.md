# RushHush Server

**简体中文** · [English](./README.en.md)

**RushHush** 的 Go 1.25 **单二进制、零 Docker** 自托管服务端，内嵌 **Pion WebRTC v4 音频 SFU**、**纯 Go SQLite（`modernc.org/sqlite`）**、**`certmagic` 自动 TLS** 与 **`rushhush-web` 前端静态包**，并支持通过独立子进程 `Supervisor` 托管 `easytier-core`（LGPL-3.0 进程隔离）。

## 核心特性

- **开箱即用单二进制**：解压即可运行，内置 Web 客户端与 `/admin` 管理控制台，无需 Docker、Redis 或外部数据库。
- **内嵌 Pion WebRTC v4 音频 SFU**：支持多频道实时 Opus 音频转发、同频道四档码率共存（`low 32k` / `voice 64k` / `high 96k` / `music 128k`），弱网或 Web 端自动回落 SFU。
- **双模传输与动态能力协商**：
  - `GET /api/v1/server/info` 动态下发 `capabilities`（如 `voice.opus`、`storage.presign`、`mesh.easytier`、`game.lan`）。
  - `POST /api/v1/channels/{channelId}/join` 兼容接收 `capabilities.supportsEasyTierP2p` 与 `capabilities.features`。
  - WebSocket `auth.hello` 上报初始能力，并支持运行期 **`session.capabilities_update`**——桌面端在通话中热停用/崩溃/重新启用 EasyTier 插件时，服务端自动重算传输策略并下发 `transport.switch` 无缝切换 SFU / P2P。
- **多后端对象存储与附件系统**：支持 `local`（本地目录中转）、`aliyun_oss`（阿里云 OSS）与 `s3`（AWS S3 / R2 / MinIO / 腾讯云 COS 等），支持预签名直传与代理回退、缩略图、AES-GCM 凭证加密、`/admin` 热切换与环境变量锁定、定时清理孤儿附件。
- **完整控制面与运维能力**：JWT + Refresh Token 会话管理、RBAC 权限（`owner / admin / moderator / member / guest`）、频道管理与密码保护、邀请码、审计日志、频道管控（禁麦/踢出/移动/封禁并自动轮换 `MeshTicket` 密钥）、自检 `doctor`、在线升级与备份。

## 目录结构

```text
cmd/rushhush-server/     # CLI 入口（serve / doctor / version / admin / service / update / backup）
internal/
├── api/                 # REST API 路由、处理器、附件存储接口与集成测试
├── auth/                # 密码哈希、JWT / Refresh Token 与权限校验
├── blobstore/           # 多后端对象存储抽象与注册表（local / aliyun_oss / s3 + crypto）
├── config/              # YAML 配置解析、默认值与校验
├── id/                  # ULID 资源 ID 生成
├── logbuf/              # 内存环形日志缓冲（供管理端查看）
├── mesh/                # EasyTier MeshTicket 签发、虚拟 IP 分配与密钥轮换
├── protocol/            # REST / WS 共享数据结构、能力规范化与音频档位辅助函数
├── service/             # 系统服务安装与生命周期辅助
├── sfu/                 # 内嵌 Pion WebRTC v4 音频 SFU
├── store/               # 纯 Go SQLite 持久化层
├── supervisor/          # 可选外置 easytier-core 子进程托管与优雅退出
├── updater/             # 在线检查更新与热替换辅助
├── webui/               # embed.go 与构建内嵌的 rushhush-web 静态资源
└── ws/                  # WebSocket Hub（auth.hello / session.capabilities_update / 信令广播）
```

## CLI 子命令

```bash
rushhush-server version    # 查看版本号
rushhush-server doctor     # 运行环境、端口、配置与依赖自检
rushhush-server serve      # 启动服务端（支持 -config 指定配置路径）
rushhush-server admin      # 管理员账号初始化/维护命令
rushhush-server service    # 安装/卸载/管理操作系统后台服务
rushhush-server update     # 检查并执行版本更新
rushhush-server backup     # 备份 SQLite 数据库与运行配置
```

## 配置与对象存储

- 配置模板与部署指南详见 [`rushhush-docs/deploy/`](https://github.com/RushHush/rushhush-docs/tree/main/deploy)。
- **对象存储配置**：既可通过 `config.yaml` 启动配置，也可登录 Web `/admin` → **「文件与对象存储」** 在线配置 `local` / `aliyun_oss` / `s3`、执行连通性测试（`write / stat / presign / delete`）并热切换生效。若通过环境变量指定存储配置，后台会自动进入只读锁定态。
- **插件库（Plugin Registry）**：`config.yaml` 的 `plugins:` 区块可配置 `registry_url`（默认官方库 `https://rushhush.github.io/rushhush-plugins/index.json`，留空即官方库）、`trusted_public_keys`（自定义库的 Ed25519 公钥，标准 Base64 32 字节，或 `sha256:<hex>=<base64>`）与 `allow_official_fallback`（默认 `false`）；缺省该区块的旧配置文件保持兼容。管理员可通过 `PATCH /api/v1/admin/settings` 的 `pluginRegistryUrl` / `pluginTrustedKeys` 运行期覆盖（持久化于 SQLite，优先级高于 `config.yaml`，无需重启；传空字符串恢复官方库）。URL 必须为 `https://`，`http://` 仅允许 `localhost` / 私有局域网 IP。生效值通过 `GET /api/v1/server/info` 下发给客户端。

## 本地开发、测试与构建

```bash
# 运行静态检查与全部测试
go vet ./...
go test ./...

# 本地直接运行
go run ./cmd/rushhush-server version
go run ./cmd/rushhush-server doctor
go run ./cmd/rushhush-server serve

# 编译单二进制发行包
go build -o bin/rushhush-server ./cmd/rushhush-server
```

## GitHub Actions 与 Release

- `.github/workflows/ci.yml`：`go vet ./...`、`go test ./...` 与编译门禁。
- `.github/workflows/release.yml`：推送 `v*` 标签时构建 Linux / Windows 发行包并附带校验和发布至 GitHub Release。

## 生态仓库

[`rushhush-docs`](https://github.com/RushHush/rushhush-docs) · [`rushhush-server`](https://github.com/RushHush/rushhush-server) · [`rushhush-web`](https://github.com/RushHush/rushhush-web) · [`rushhush-desktop`](https://github.com/RushHush/rushhush-desktop) · [`rushhush-mobile`](https://github.com/RushHush/rushhush-mobile) · [`rushhush-website`](https://github.com/RushHush/rushhush-website)

## 开源合规（LGPL-3.0 隔离）

`easytier-core` 作为独立外部可执行文件由 `internal/supervisor` 以子进程方式托管，不与 `rushhush-server` 二进制静态链接，用户可按需自行替换。详见 [`THIRD_PARTY_NOTICES.md`](https://github.com/RushHush/rushhush-docs/blob/main/THIRD_PARTY_NOTICES.md)。
