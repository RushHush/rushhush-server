# RushHush Server

Go 控制面 + 无 Docker 子进程 Supervisor（托管 `livekit-server` 与 `easytier-core`）。

## 目录结构

```text
cmd/rushhush-server/   # 入口（serve / doctor / service / version）
internal/config/       # 配置结构与默认值（对应 rushhush-docs/deploy/config.example.yaml）
internal/protocol/     # REST / WS 共享类型、枚举与统一错误结构
internal/mesh/         # EasyTier MeshTicket 生成、密钥轮换与虚拟 IP 分配
internal/supervisor/   # livekit-server 与 easytier-core 子进程托管、日志聚合与优雅退出
```

## 本地验证（Phase 0 零外部依赖骨架）

```powershell
go run ./cmd/rushhush-server version
go run ./cmd/rushhush-server doctor
go run ./cmd/rushhush-server serve
```

协议规范见 `../rushhush-docs/specs/`。
