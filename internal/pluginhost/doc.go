// Package pluginhost is the RushHush server-side plugin host (Plugin V2, Phase 2A).
//
// It verifies signed .rhplugin packages exactly as specified by rushhush-docs
// specs/plugin-package-and-registry.md (safe ZIP inspection, strict JSON, JCS
// canonical signing input, strict Ed25519, trusted/revoked key sets, developer mode)
// and runs kind=wasm plugins whose manifest `platforms` contains "server" inside the
// pure-Go wazero runtime, so the server keeps building with CGO_ENABLED=0.
//
// # Sandbox
//
//   - No WASI, no filesystem, no network, no clock/random imports: a module may only
//     import functions from the "rushhush" host module, and only those granted by its
//     manifest permissions. Any other import (including wasi_snapshot_preview1 or
//     memory/table imports) rejects the module with ErrImportDenied before it runs.
//   - Linear memory is capped at min(manifest limits.maxMemoryMiB, host cap) (default
//     host cap 64 MiB). A module declaring more (min or max) is rejected with
//     ErrMemoryLimit; memory.grow beyond the cap returns -1.
//   - Every guest call (start section, rh_init, rh_alloc + rh_on_event) runs under a
//     wall-clock deadline (default 250 ms; wazero has no fuel metering, so
//     limits.maxFuelPerCall is accepted but the deadline is the instruction budget).
//     On deadline, trap or panic the module is closed and the plugin is marked
//     "crashed"; the server process is unaffected. A crashed plugin stays stopped
//     until an operator re-enables it.
//   - Events are delivered asynchronously through a bounded per-plugin queue (default
//     64; overflow drops the event), so plugins never block HTTP / WS / SFU paths.
//
// # ABI (module "rushhush", ABI version 1)
//
// All pointers/lengths are i32 offsets into the guest's exported linear memory.
// Strings and payloads are UTF-8.
//
// Guest exports:
//
//	memory                                  linear memory (required when rh_on_event is exported)
//	rh_alloc(len i32) -> ptr i32             return a buffer of at least len bytes for host -> guest data
//	rh_init() -> i32                         optional; called once on enable; non-zero fails the enable
//	rh_on_event(kind i32, ptr i32, len i32) -> i32
//	                                         optional; receives one event whose JSON payload was
//	                                         written at ptr; return value is reserved (0 = ok) —
//	                                         Phase 2A events are observe-only
//
// Event kinds and the permission that gates their delivery:
//
//	1 EventMessageCreated  message.read   {"type":"message.created","channelId","messageId","authorId","authorName","content","createdAt"}
//	2 EventChannel         channel.read   {"type":"channel.<action>","channelId", ...}
//
// Host imports (only the ones granted by the manifest permissions are linkable):
//
//	log(level i32, ptr i32, len i32)                              always; level 0=debug 1=info 2=warn 3=error;
//	                                                              <=4 KiB per line, <=32 lines per call
//	kv_get(kptr, klen, vptr, vcap i32) -> i32                     storage.kv; value length (copied only when
//	                                                              <= vcap), -1 not found, -2 bad arguments
//	kv_set(kptr, klen, vptr, vlen i32) -> i32                     storage.kv; 0 ok, -2 bad arguments, -3 quota
//	                                                              (key 1..256 B, value <=64 KiB, <=1024 keys,
//	                                                              <=1 MiB total; persisted in <dir>/<id>/kv.json)
//	kv_delete(kptr, klen i32) -> i32                              storage.kv; 0 deleted, -1 not found, -2 bad args
//	message_send(cptr, clen, tptr, tlen i32) -> i32               message.send; 0 queued, -2 bad arguments
//	                                                              (text 1..4000 B), -3 per-call limit (5),
//	                                                              -4 messaging unavailable; messages are sent
//	                                                              after the guest call returns successfully
//	ui_publish(sptr, slen, nptr, nlen i32) -> i32                 ui.slots + ui.mode=="declarative"; server
//	                                                              no-op stub: 0 valid bounds/UTF-8 (slot
//	                                                              1..64 B, nodes 1..256 KiB), -2 bad args
//	ui_clear(sptr, slen i32) -> i32                               ui.slots + ui.mode=="declarative"; server
//	                                                              no-op stub: 0 valid (slen==0 clears all,
//	                                                              slot <=64 B UTF-8), -2 bad args
//
// # Storage layout
//
//	<data_dir>/plugins/<id>/state.json      {"version","enabled"}
//	<data_dir>/plugins/<id>/<version>/...   verified package files (incl. hashes.json / signature.json)
//	<data_dir>/plugins/<id>/kv.json         storage.kv data (kept across upgrades)
//
// Installed plugins are re-verified (hashes, signature, trust and revocation) every
// time they are loaded.
package pluginhost
