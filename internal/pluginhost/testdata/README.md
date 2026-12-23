# `internal/pluginhost/testdata`

## `plugin-v2/`

Verbatim fixtures ported from `RushHush/rushhush-docs` (`specs/fixtures/plugin-v2/`, commit `64f6a4f45fc4977ba8da8da550577d5b6d08ee8a`), plus `community.room-bot-0.1.0.rhplugin` built directly with `rushhush-docs/scripts/validate_plugin_specs.py:build_package()` (SHA-256 `b5072ecf3ec02c10f22b5989fbc8a944a62257b053dd55d6c8fddcb1c1527dcb`, 1823 bytes, matching `registry-index/valid/official-sample.json`).

**Do not convert line endings** inside `testdata/plugin-v2/signed-package/`: `manifest.json` is hashed and signed over its exact LF bytes.

## `wasm/`

Tiny precompiled WebAssembly test modules generated deterministically in pure Go by `testdata/wasmgen/main.go` (no external WAT/LLVM/TinyGo toolchain required). To regenerate:

```bash
cd internal/pluginhost
go run ./testdata/wasmgen
```

| File | Purpose |
| :--- | :--- |
| `events.wasm` | Imports `rushhush.log`, `rushhush.kv_set`, `rushhush.message_send`. Logs `"pong"` in `rh_init`; on each `rh_on_event` logs the JSON payload, stores it under KV key `"last"`, and sends `"pong"` to channel `"general"`. |
| `loop.wasm` | Infinite loop inside `rh_on_event`; verifies per-call timeout / context cancellation marks the plugin `crashed` without blocking the host. |
| `trap.wasm` | Executes `unreachable` inside `rh_on_event`; verifies guest panics/traps are isolated and mark the plugin `crashed`. |
| `bigmem.wasm` | Declares 2048 pages (128 MiB) of initial linear memory; verifies compile-time `ErrMemoryLimit` enforcement against host and manifest memory caps. |
| `grow.wasm` | Calls `memory.grow(4096)` (256 MiB) in `rh_on_event` and logs `"grow-denied"` when the runtime cap rejects it with `-1`. |
| `wasi.wasm` | Imports `wasi_snapshot_preview1.fd_write`; verifies WASI / filesystem imports are rejected with `ErrImportDenied`. |
| `initfail.wasm` | Returns `1` from `rh_init`; verifies non-zero init fails `Enable` cleanly. |
