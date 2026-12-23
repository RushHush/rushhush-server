// Command wasmgen hand-assembles the tiny WebAssembly test modules used by the
// pluginhost tests (no WAT toolchain is needed: the binary format is written
// directly). Regenerate with:
//
//	cd internal/pluginhost && go run ./testdata/wasmgen
//
// The output is deterministic; see testdata/README.md for what each module does.
package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
)

const (
	i32 = 0x7f

	opUnreachable = 0x00
	opLoop        = 0x03
	opIf          = 0x04
	opEnd         = 0x0b
	opBr          = 0x0c
	opCall        = 0x10
	opDrop        = 0x1a
	opLocalGet    = 0x20
	opI32Const    = 0x41
	opI32Eq       = 0x46
	opMemoryGrow  = 0x40
	blockVoid     = 0x40
)

func uleb(v uint64) []byte {
	var out []byte
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if v != 0 {
			out = append(out, b|0x80)
			continue
		}
		return append(out, b)
	}
}

func sleb(v int64) []byte {
	var out []byte
	for {
		b := byte(v & 0x7f)
		v >>= 7
		if (v == 0 && b&0x40 == 0) || (v == -1 && b&0x40 != 0) {
			return append(out, b)
		}
		out = append(out, b|0x80)
	}
}

func name(s string) []byte { return append(uleb(uint64(len(s))), s...) }

func vec(items ...[]byte) []byte {
	out := uleb(uint64(len(items)))
	for _, it := range items {
		out = append(out, it...)
	}
	return out
}

func section(id byte, content []byte) []byte {
	return append(append([]byte{id}, uleb(uint64(len(content)))...), content...)
}

type functype struct{ params, results []byte }

type imp struct {
	module, field string
	typ           uint32
}

type fn struct {
	typ  uint32
	body []byte // instructions without the final end
}

type export struct {
	name string
	kind byte // 0 func, 2 memory
	idx  uint32
}

type data struct {
	offset int32
	bytes  string
}

type module struct {
	types   []functype
	imports []imp
	funcs   []fn
	memory  []byte // encoded limits; nil = no memory
	exports []export
	data    []data
}

func (m module) encode() []byte {
	var buf bytes.Buffer
	buf.Write([]byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00})
	if len(m.types) > 0 {
		var ts [][]byte
		for _, t := range m.types {
			ts = append(ts, append(append([]byte{0x60}, vec(bytesItems(t.params)...)...), vec(bytesItems(t.results)...)...))
		}
		buf.Write(section(1, vec(ts...)))
	}
	if len(m.imports) > 0 {
		var is [][]byte
		for _, i := range m.imports {
			is = append(is, append(append(append(name(i.module), name(i.field)...), 0x00), uleb(uint64(i.typ))...))
		}
		buf.Write(section(2, vec(is...)))
	}
	if len(m.funcs) > 0 {
		var fs [][]byte
		for _, f := range m.funcs {
			fs = append(fs, uleb(uint64(f.typ)))
		}
		buf.Write(section(3, vec(fs...)))
	}
	if m.memory != nil {
		buf.Write(section(5, vec(m.memory)))
	}
	if len(m.exports) > 0 {
		var es [][]byte
		for _, e := range m.exports {
			es = append(es, append(append(name(e.name), e.kind), uleb(uint64(e.idx))...))
		}
		buf.Write(section(7, vec(es...)))
	}
	if len(m.funcs) > 0 {
		var cs [][]byte
		for _, f := range m.funcs {
			body := append(append(vec(), f.body...), opEnd) // no locals
			cs = append(cs, append(uleb(uint64(len(body))), body...))
		}
		buf.Write(section(10, vec(cs...)))
	}
	if len(m.data) > 0 {
		var ds [][]byte
		for _, d := range m.data {
			seg := append([]byte{0x00, opI32Const}, sleb(int64(d.offset))...)
			seg = append(seg, opEnd)
			seg = append(seg, name(d.bytes)...)
			ds = append(ds, seg)
		}
		buf.Write(section(11, vec(ds...)))
	}
	return buf.Bytes()
}

func bytesItems(b []byte) [][]byte {
	out := make([][]byte, len(b))
	for i, x := range b {
		out[i] = []byte{x}
	}
	return out
}

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

func iconst(v int64) []byte      { return append([]byte{opI32Const}, sleb(v)...) }
func local(i uint32) []byte      { return append([]byte{opLocalGet}, uleb(uint64(i))...) }
func call(i uint32) []byte       { return append([]byte{opCall}, uleb(uint64(i))...) }
func memMin(pages uint32) []byte { return append([]byte{0x00}, uleb(uint64(pages))...) }

// Common signatures.
var (
	tLog     = functype{[]byte{i32, i32, i32}, nil}              // log(level, ptr, len)
	tFour    = functype{[]byte{i32, i32, i32, i32}, []byte{i32}} // kv_set / message_send / fd_write
	tAlloc   = functype{[]byte{i32}, []byte{i32}}                // rh_alloc(len) -> ptr
	tInit    = functype{nil, []byte{i32}}                        // rh_init() -> i32
	tOnEvent = functype{[]byte{i32, i32, i32}, []byte{i32}}      // rh_on_event(kind, ptr, len) -> i32
)

// guest builds a module with rh_alloc (fixed buffer at 1024), rh_init and
// rh_on_event on top of the given imports. Function indices of the defined
// functions follow the imports.
func guest(types []functype, imports []imp, initBody, eventBody []byte, mem []byte, dat []data) module {
	n := uint32(len(imports))
	tA, tI, tE := uint32(len(types)), uint32(len(types)+1), uint32(len(types)+2)
	return module{
		types:   append(append([]functype{}, types...), tAlloc, tInit, tOnEvent),
		imports: imports,
		funcs: []fn{
			{typ: tA, body: iconst(1024)},
			{typ: tI, body: initBody},
			{typ: tE, body: eventBody},
		},
		memory: mem,
		exports: []export{
			{"memory", 2, 0},
			{"rh_alloc", 0, n},
			{"rh_init", 0, n + 1},
			{"rh_on_event", 0, n + 2},
		},
		data: dat,
	}
}

func modules() map[string][]byte {
	out := map[string][]byte{}

	// events.wasm: logs on init; on every event logs the payload, stores it under
	// kv key "last" and sends "pong" to channel "general".
	out["events.wasm"] = guest(
		[]functype{tLog, tFour},
		[]imp{{"rushhush", "log", 0}, {"rushhush", "kv_set", 1}, {"rushhush", "message_send", 1}},
		cat(iconst(1), iconst(32), iconst(4), call(0), iconst(0)),
		cat(
			iconst(1), local(1), local(2), call(0),
			iconst(0), iconst(4), local(1), local(2), call(1), []byte{opDrop},
			iconst(16), iconst(7), iconst(32), iconst(4), call(2), []byte{opDrop},
			iconst(0),
		),
		memMin(1),
		[]data{{0, "last"}, {16, "general"}, {32, "pong"}},
	).encode()

	// loop.wasm: rh_on_event never returns (stopped by the call deadline).
	out["loop.wasm"] = guest(nil, nil,
		iconst(0),
		cat([]byte{opLoop, blockVoid, opBr, 0x00, opEnd}, iconst(0)),
		memMin(1), nil,
	).encode()

	// trap.wasm: rh_on_event executes `unreachable` (a guest panic).
	out["trap.wasm"] = guest(nil, nil,
		iconst(0),
		[]byte{opUnreachable},
		memMin(1), nil,
	).encode()

	// bigmem.wasm: declares 2048 pages (128 MiB) of initial memory.
	out["bigmem.wasm"] = guest(nil, nil, iconst(0), iconst(0), memMin(2048), nil).encode()

	// grow.wasm: rh_on_event tries memory.grow(4096 pages = 256 MiB) and logs
	// "grow-denied" when the host cap makes it fail (-1).
	out["grow.wasm"] = guest(
		[]functype{tLog},
		[]imp{{"rushhush", "log", 0}},
		iconst(0),
		cat(
			iconst(4096), []byte{opMemoryGrow, 0x00}, iconst(-1), []byte{opI32Eq},
			[]byte{opIf, blockVoid}, iconst(2), iconst(0), iconst(11), call(0), []byte{opEnd},
			iconst(0),
		),
		memMin(1),
		[]data{{0, "grow-denied"}},
	).encode()

	// wasi.wasm: imports wasi_snapshot_preview1.fd_write (must be denied: no WASI/FS).
	out["wasi.wasm"] = guest(
		[]functype{tFour},
		[]imp{{"wasi_snapshot_preview1", "fd_write", 0}},
		iconst(0), iconst(0), memMin(1), nil,
	).encode()

	// initfail.wasm: rh_init returns 1 (enable must fail cleanly).
	out["initfail.wasm"] = guest(nil, nil, iconst(1), iconst(0), memMin(1), nil).encode()

	return out
}

func main() {
	dir := filepath.Join("testdata", "wasm")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		panic(err)
	}
	for n, b := range modules() {
		if err := os.WriteFile(filepath.Join(dir, n), b, 0o644); err != nil {
			panic(err)
		}
		fmt.Printf("%-14s %4d bytes\n", n, len(b))
	}
}
