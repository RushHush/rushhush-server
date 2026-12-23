package pluginhost

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// ulebEncode encodes v as unsigned LEB128 for minimal inline wasm test modules.
func ulebEncode(v uint32) []byte {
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

func slebEncode(v int32) []byte {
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

func wasmSection(id byte, payload []byte) []byte {
	return append(append([]byte{id}, ulebEncode(uint32(len(payload)))...), payload...)
}

func wasmName(s string) []byte {
	return append(ulebEncode(uint32(len(s))), s...)
}

func wasmVec(items ...[]byte) []byte {
	out := ulebEncode(uint32(len(items)))
	for _, it := range items {
		out = append(out, it...)
	}
	return out
}

func wasmI32Const(v int32) []byte {
	return append([]byte{0x41}, slebEncode(v)...)
}

func wasmCall(idx uint32) []byte {
	return append([]byte{0x10}, ulebEncode(idx)...)
}

func wasmCat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// assertI32Eq emits code returning errCode if the i32 on top of the stack != want.
func assertI32Eq(want, errCode int32) []byte {
	// i32.ne; if (void) { return errCode; }
	return wasmCat(
		wasmI32Const(want), []byte{0x47}, // i32.ne
		[]byte{0x04, 0x40}, // if void
		wasmI32Const(errCode), []byte{0x0f}, // return errCode
		[]byte{0x0b}, // end
	)
}

// declarativeTestWasm builds a minimal cross-platform wasm module importing
// rushhush.ui_publish, rushhush.ui_clear and rushhush.message_send.
// rh_init exercises valid, empty, oversized, invalid-UTF-8 and OOB calls and
// returns non-zero on any unexpected return code.
// rh_on_event calls ui_publish, ui_clear and message_send("general", "decl-ok").
func declarativeTestWasm() []byte {
	const (
		i32 = 0x7f

		fnUIPublish   = 0
		fnUIClear     = 1
		fnMessageSend = 2
		fnAlloc       = 3
		fnInit        = 4
		fnOnEvent     = 5
	)
	const (
		slotStr    = "SettingsPluginPanel"
		nodesStr   = `[{"type":"text","text":"hi"}]`
		channelStr = "general"
		msgStr     = "decl-ok"

		slotOff    = 0
		nodesOff   = 64
		channelOff = 128
		msgOff     = 160
		badUTF8Off = 192

		oobPtr = -65536 // 0xFFFF0000 as uint32
	)
	types := wasmVec(
		// 0: (i32, i32, i32, i32) -> i32 (ui_publish, message_send)
		[]byte{0x60, 0x04, i32, i32, i32, i32, 0x01, i32},
		// 1: (i32, i32) -> i32 (ui_clear)
		[]byte{0x60, 0x02, i32, i32, 0x01, i32},
		// 2: (i32) -> i32 (rh_alloc)
		[]byte{0x60, 0x01, i32, 0x01, i32},
		// 3: () -> i32 (rh_init)
		[]byte{0x60, 0x00, 0x01, i32},
		// 4: (i32, i32, i32) -> i32 (rh_on_event)
		[]byte{0x60, 0x03, i32, i32, i32, 0x01, i32},
	)
	imports := wasmVec(
		wasmCat(wasmName("rushhush"), wasmName("ui_publish"), []byte{0x00, 0x00}),
		wasmCat(wasmName("rushhush"), wasmName("ui_clear"), []byte{0x00, 0x01}),
		wasmCat(wasmName("rushhush"), wasmName("message_send"), []byte{0x00, 0x00}),
	)
	funcs := wasmVec([]byte{0x02}, []byte{0x03}, []byte{0x04})
	memory := wasmVec([]byte{0x00, 0x01}) // min 1 page (64 KiB)
	exports := wasmVec(
		wasmCat(wasmName("memory"), []byte{0x02, 0x00}),
		wasmCat(wasmName("rh_alloc"), []byte{0x00}, ulebEncode(fnAlloc)),
		wasmCat(wasmName("rh_init"), []byte{0x00}, ulebEncode(fnInit)),
		wasmCat(wasmName("rh_on_event"), []byte{0x00}, ulebEncode(fnOnEvent)),
	)
	initBody := wasmCat(
		// 1: valid ui_publish -> 0
		wasmI32Const(slotOff), wasmI32Const(int32(len(slotStr))), wasmI32Const(nodesOff), wasmI32Const(int32(len(nodesStr))), wasmCall(fnUIPublish),
		assertI32Eq(0, 1),
		// 2: ui_publish OOB slot ptr -> -2
		wasmI32Const(oobPtr), wasmI32Const(4), wasmI32Const(nodesOff), wasmI32Const(int32(len(nodesStr))), wasmCall(fnUIPublish),
		assertI32Eq(-2, 2),
		// 3: ui_publish OOB nodes ptr -> -2
		wasmI32Const(slotOff), wasmI32Const(int32(len(slotStr))), wasmI32Const(oobPtr), wasmI32Const(4), wasmCall(fnUIPublish),
		assertI32Eq(-2, 3),
		// 4: ui_publish empty slot -> -2
		wasmI32Const(slotOff), wasmI32Const(0), wasmI32Const(nodesOff), wasmI32Const(int32(len(nodesStr))), wasmCall(fnUIPublish),
		assertI32Eq(-2, 4),
		// 5: ui_publish empty nodes -> -2
		wasmI32Const(slotOff), wasmI32Const(int32(len(slotStr))), wasmI32Const(nodesOff), wasmI32Const(0), wasmCall(fnUIPublish),
		assertI32Eq(-2, 5),
		// 6: ui_publish oversized slot (>64) -> -2
		wasmI32Const(slotOff), wasmI32Const(65), wasmI32Const(nodesOff), wasmI32Const(int32(len(nodesStr))), wasmCall(fnUIPublish),
		assertI32Eq(-2, 6),
		// 7: ui_publish oversized nodes (>256 KiB) -> -2
		wasmI32Const(slotOff), wasmI32Const(int32(len(slotStr))), wasmI32Const(nodesOff), wasmI32Const(256<<10+1), wasmCall(fnUIPublish),
		assertI32Eq(-2, 7),
		// 8: ui_publish invalid UTF-8 slot -> -2
		wasmI32Const(badUTF8Off), wasmI32Const(2), wasmI32Const(nodesOff), wasmI32Const(int32(len(nodesStr))), wasmCall(fnUIPublish),
		assertI32Eq(-2, 8),
		// 9: ui_publish invalid UTF-8 nodes -> -2
		wasmI32Const(slotOff), wasmI32Const(int32(len(slotStr))), wasmI32Const(badUTF8Off), wasmI32Const(2), wasmCall(fnUIPublish),
		assertI32Eq(-2, 9),
		// 10: valid ui_clear(slot) -> 0
		wasmI32Const(slotOff), wasmI32Const(int32(len(slotStr))), wasmCall(fnUIClear),
		assertI32Eq(0, 10),
		// 11: valid ui_clear(clear-all, slen=0) -> 0
		wasmI32Const(0), wasmI32Const(0), wasmCall(fnUIClear),
		assertI32Eq(0, 11),
		// 12: ui_clear OOB slot ptr -> -2
		wasmI32Const(oobPtr), wasmI32Const(4), wasmCall(fnUIClear),
		assertI32Eq(-2, 12),
		// 13: ui_clear oversized slot (>64) -> -2
		wasmI32Const(slotOff), wasmI32Const(65), wasmCall(fnUIClear),
		assertI32Eq(-2, 13),
		// 14: ui_clear invalid UTF-8 slot -> -2
		wasmI32Const(badUTF8Off), wasmI32Const(2), wasmCall(fnUIClear),
		assertI32Eq(-2, 14),
		wasmI32Const(0),
	)
	eventBody := wasmCat(
		wasmI32Const(slotOff), wasmI32Const(int32(len(slotStr))), wasmI32Const(nodesOff), wasmI32Const(int32(len(nodesStr))), wasmCall(fnUIPublish),
		assertI32Eq(0, 20),
		wasmI32Const(slotOff), wasmI32Const(int32(len(slotStr))), wasmCall(fnUIClear),
		assertI32Eq(0, 21),
		wasmI32Const(channelOff), wasmI32Const(int32(len(channelStr))), wasmI32Const(msgOff), wasmI32Const(int32(len(msgStr))), wasmCall(fnMessageSend),
		assertI32Eq(0, 22),
		wasmI32Const(0),
	)
	wrapBody := func(body []byte) []byte {
		b := wasmCat([]byte{0x00}, body, []byte{0x0b}) // 0 locals + body + end
		return append(ulebEncode(uint32(len(b))), b...)
	}
	code := wasmVec(
		wrapBody(wasmI32Const(1024)), // rh_alloc returns fixed buffer at offset 1024
		wrapBody(initBody),
		wrapBody(eventBody),
	)
	dataSeg := func(off int32, b []byte) []byte {
		return wasmCat([]byte{0x00}, wasmI32Const(off), []byte{0x0b}, ulebEncode(uint32(len(b))), b)
	}
	data := wasmVec(
		dataSeg(slotOff, []byte(slotStr)),
		dataSeg(nodesOff, []byte(nodesStr)),
		dataSeg(channelOff, []byte(channelStr)),
		dataSeg(msgOff, []byte(msgStr)),
		dataSeg(badUTF8Off, []byte{0xff, 0xfe}),
	)
	return wasmCat(
		[]byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00},
		wasmSection(1, types),
		wasmSection(2, imports),
		wasmSection(3, funcs),
		wasmSection(5, memory),
		wasmSection(7, exports),
		wasmSection(10, code),
		wasmSection(11, data),
	)
}

func TestHostDeclarativeUIStubsAllowedAndRoundtrip(t *testing.T) {
	th := newTestHost(t, nil)
	ctx := context.Background()
	pkg := signedPackage(t, th.priv, map[string][]byte{
		"manifest.json": wasmManifest("test.decl", "1.0.0", []string{"message.read", "message.send", "ui.slots"}, map[string]any{
			"platforms": []string{"server", "desktop"},
			"ui": map[string]any{
				"mode":  "declarative",
				"slots": []string{"SettingsPluginPanel"},
			},
		}),
		"plugin.wasm": declarativeTestWasm(),
	}, true)
	if _, err := th.Install(ctx, pkg); err != nil {
		t.Fatalf("install declarative plugin: %v", err)
	}
	if err := th.Enable(ctx, "test.decl"); err != nil {
		t.Fatalf("enable declarative plugin (rh_init checks stub return codes): %v", err)
	}
	th.OnMessageCreated(MessageEvent{ChannelID: "general", MessageID: "m1", AuthorID: "u1", AuthorName: "Ann", Content: "!status", CreatedAt: "2026-12-23T12:00:00Z"})
	waitFor(t, "declarative plugin message", func() bool { return th.msgr.count() == 1 })
	m := th.msgr.msgs[0]
	if m.pluginID != "test.decl" || m.channelID != "general" || m.content != "decl-ok" {
		t.Fatalf("unexpected message: %+v", m)
	}
	if info, _ := th.Get("test.decl"); info.State != StateEnabled {
		t.Fatalf("unexpected state after event: %+v", info)
	}
}

func TestHostDeclarativeUIImportPolicy(t *testing.T) {
	th := newTestHost(t, nil)
	ctx := context.Background()
	wasm := declarativeTestWasm()

	deniedCases := []struct {
		name  string
		perms []string
		extra map[string]any
	}{
		{
			name:  "missing ui.slots permission",
			perms: []string{"message.read", "message.send"},
			extra: map[string]any{"ui": map[string]any{"mode": "declarative", "slots": []string{"SettingsPluginPanel"}}},
		},
		{
			name:  "ui.mode none",
			perms: []string{"message.read", "message.send", "ui.slots"},
			extra: map[string]any{"ui": map[string]any{"mode": "none"}},
		},
		{
			name:  "ui.mode canvas",
			perms: []string{"message.read", "message.send", "ui.slots"},
			extra: map[string]any{"ui": map[string]any{"mode": "canvas", "slots": []string{"SettingsPluginPanel"}}},
		},
		{
			name:  "ui omitted",
			perms: []string{"message.read", "message.send", "ui.slots"},
			extra: nil,
		},
	}

	for i, tc := range deniedCases {
		t.Run(tc.name, func(t *testing.T) {
			id := fmt.Sprintf("test.decldeny%d", i)
			pkg := signedPackage(t, th.priv, map[string][]byte{
				"manifest.json": wasmManifest(id, "1.0.0", tc.perms, tc.extra),
				"plugin.wasm":   wasm,
			}, true)
			_, err := th.Install(ctx, pkg)
			if !errors.Is(err, ErrImportDenied) {
				t.Fatalf("%s: expected ErrImportDenied, got %v", tc.name, err)
			}
			if !strings.Contains(err.Error(), "ui_publish") || !strings.Contains(err.Error(), "ui_clear") {
				t.Fatalf("%s: error should name denied imports, got %v", tc.name, err)
			}
		})
	}

	// Wrong signature on ui_publish must be rejected as ErrModuleInvalid even when allowed.
	badSig := wasmCat(
		[]byte{0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00},
		wasmSection(1, wasmVec([]byte{0x60, 0x00, 0x00})), // () -> ()
		wasmSection(2, wasmVec(wasmCat(wasmName("rushhush"), wasmName("ui_publish"), []byte{0x00, 0x00}))),
	)
	badSigPkg := signedPackage(t, th.priv, map[string][]byte{
		"manifest.json": wasmManifest("test.declbadsig", "1.0.0", []string{"ui.slots"}, map[string]any{
			"ui": map[string]any{"mode": "declarative", "slots": []string{"SettingsPluginPanel"}},
		}),
		"plugin.wasm": badSig,
	}, true)
	if _, err := th.Install(ctx, badSigPkg); !errors.Is(err, ErrModuleInvalid) {
		t.Fatalf("bad ui_publish signature: expected ErrModuleInvalid, got %v", err)
	}
}

type recordedMessage struct{ pluginID, pluginName, channelID, content string }

type fakeMessenger struct {
	mu    sync.Mutex
	msgs  []recordedMessage
	panic bool
}

func (f *fakeMessenger) SendPluginMessage(_ context.Context, id, name, ch, content string) error {
	if f.panic {
		panic("messenger exploded")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.msgs = append(f.msgs, recordedMessage{id, name, ch, content})
	return nil
}

func (f *fakeMessenger) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.msgs)
}

type logSink struct {
	mu    sync.Mutex
	lines []string
}

func (l *logSink) logf(format string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, fmt.Sprintf(format, args...))
}

func (l *logSink) contains(s string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, line := range l.lines {
		if strings.Contains(line, s) {
			return true
		}
	}
	return false
}

type testHost struct {
	*Host
	priv ed25519.PrivateKey
	msgr *fakeMessenger
	logs *logSink
	dir  string
}

func newTestHost(t *testing.T, mutate func(*Options)) *testHost {
	t.Helper()
	priv, pub, kid := testKey(t)
	th := &testHost{priv: priv, msgr: &fakeMessenger{}, logs: &logSink{}, dir: t.TempDir()}
	opts := Options{
		Dir:         th.dir,
		HostVersion: "0.2.0",
		TrustedKeys: map[string]ed25519.PublicKey{kid: pub},
		CallTimeout: 200 * time.Millisecond,
		Messenger:   th.msgr,
		Logf:        th.logs.logf,
	}
	if mutate != nil {
		mutate(&opts)
	}
	h, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	th.Host = h
	t.Cleanup(func() { _ = h.Close(context.Background()) })
	return th
}

func (th *testHost) pkg(t *testing.T, id, version, wasm string, perms []string, sign bool) []byte {
	t.Helper()
	return signedPackage(t, th.priv, map[string][]byte{
		"manifest.json": wasmManifest(id, version, perms, nil),
		"plugin.wasm":   wasmFixture(t, wasm),
	}, sign)
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

var allPerms = []string{"message.read", "message.send", "storage.kv"}

func TestHostDocsSamplePackage(t *testing.T) {
	th := newTestHost(t, nil)
	ctx := context.Background()
	info, err := th.Install(ctx, readFixture(t, "community.room-bot-0.1.0.rhplugin"))
	if err != nil {
		t.Fatal(err)
	}
	if info.ID != "community.room-bot" || info.SignatureStatus != SignatureVerified || info.State != StateDisabled || info.MemoryLimitMiB != 64 {
		t.Fatalf("unexpected info %+v", info)
	}
	if err := th.Enable(ctx, info.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := th.Get(info.ID); got.State != StateEnabled {
		t.Fatalf("state = %s", got.State)
	}
	// installed layout per spec §4.5 #15
	for _, f := range []string{"state.json", "0.1.0/manifest.json", "0.1.0/hashes.json", "0.1.0/signature.json", "0.1.0/plugin.wasm"} {
		if _, err := os.Stat(filepath.Join(th.dir, info.ID, filepath.FromSlash(f))); err != nil {
			t.Errorf("missing %s: %v", f, err)
		}
	}
	// server version too old for minServerVersion 0.2.0
	old := newTestHost(t, func(o *Options) { o.HostVersion = "0.1.0-dev" })
	if _, err := old.Install(ctx, readFixture(t, "community.room-bot-0.1.0.rhplugin")); CodeOf(err) != CodeVersionIncompatible {
		t.Fatalf("old host: %v", err)
	}
}

func TestHostEventsKVAndMessages(t *testing.T) {
	th := newTestHost(t, nil)
	ctx := context.Background()
	if _, err := th.Install(ctx, th.pkg(t, "test.events", "1.0.0", "events.wasm", allPerms, true)); err != nil {
		t.Fatal(err)
	}
	if err := th.Enable(ctx, "test.events"); err != nil {
		t.Fatal(err)
	}
	if !th.logs.contains("[plugin:test.events] info: pong") {
		t.Error("rh_init log line missing")
	}
	th.OnMessageCreated(MessageEvent{ChannelID: "c1", MessageID: "m1", AuthorID: "u1", AuthorName: "Ann", Content: "!roll", CreatedAt: "2026-12-23T12:00:00Z"})
	waitFor(t, "plugin message", func() bool { return th.msgr.count() == 1 })
	v, ok := th.KV("test.events", "last")
	if !ok || !strings.Contains(string(v), `"content":"!roll"`) || !strings.Contains(string(v), `"type":"message.created"`) {
		t.Fatalf("kv last = %q, %v", v, ok)
	}
	m := th.msgr.msgs[0]
	if m.pluginID != "test.events" || m.channelID != "general" || m.content != "pong" || m.pluginName != "Test test.events" {
		t.Fatalf("message = %+v", m)
	}
	// kv persisted to disk
	waitFor(t, "kv.json", func() bool {
		b, err := os.ReadFile(filepath.Join(th.dir, "test.events", "kv.json"))
		return err == nil && strings.Contains(string(b), "last")
	})
	// channel events need channel.read: not delivered
	th.OnChannelEvent(ChannelEvent{Action: "created", ChannelID: "c2"})
	time.Sleep(50 * time.Millisecond)
	if th.msgr.count() != 1 {
		t.Fatal("channel event delivered without channel.read")
	}
}

func TestHostEventsRequireMessageRead(t *testing.T) {
	th := newTestHost(t, nil)
	ctx := context.Background()
	if _, err := th.Install(ctx, th.pkg(t, "test.deaf", "1.0.0", "events.wasm", []string{"message.send", "storage.kv"}, true)); err != nil {
		t.Fatal(err)
	}
	if err := th.Enable(ctx, "test.deaf"); err != nil {
		t.Fatal(err)
	}
	th.OnMessageCreated(MessageEvent{ChannelID: "c1", Content: "hi"})
	time.Sleep(100 * time.Millisecond)
	if th.msgr.count() != 0 {
		t.Fatal("message event delivered without message.read")
	}
}

func TestHostInfiniteLoopIsStopped(t *testing.T) {
	th := newTestHost(t, nil)
	ctx := context.Background()
	for _, id := range []string{"test.loop", "test.good"} {
		wasm := "loop.wasm"
		if id == "test.good" {
			wasm = "events.wasm"
		}
		if _, err := th.Install(ctx, th.pkg(t, id, "1.0.0", wasm, allPerms, true)); err != nil {
			t.Fatal(err)
		}
		if err := th.Enable(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now()
	th.OnMessageCreated(MessageEvent{ChannelID: "c1", Content: "spin"})
	waitFor(t, "loop plugin crashed", func() bool {
		i, _ := th.Get("test.loop")
		return i.State == StateCrashed
	})
	if el := time.Since(start); el > 3*time.Second {
		t.Fatalf("loop stopped after %v", el)
	}
	i, _ := th.Get("test.loop")
	if !strings.Contains(i.LastError, "deadline") {
		t.Errorf("lastError = %q", i.LastError)
	}
	// the other plugin keeps working
	waitFor(t, "good plugin message", func() bool { return th.msgr.count() == 1 })
	th.OnMessageCreated(MessageEvent{ChannelID: "c1", Content: "again"})
	waitFor(t, "second message", func() bool { return th.msgr.count() == 2 })
	// a crashed plugin can be restarted with a fresh sandbox
	if err := th.Enable(ctx, "test.loop"); err != nil {
		t.Fatal(err)
	}
	if i, _ := th.Get("test.loop"); i.State != StateEnabled {
		t.Fatalf("restart state = %s", i.State)
	}
}

func TestHostTrapDoesNotCrashHost(t *testing.T) {
	th := newTestHost(t, nil)
	ctx := context.Background()
	if _, err := th.Install(ctx, th.pkg(t, "test.trap", "1.0.0", "trap.wasm", []string{"message.read"}, true)); err != nil {
		t.Fatal(err)
	}
	if err := th.Enable(ctx, "test.trap"); err != nil {
		t.Fatal(err)
	}
	th.OnMessageCreated(MessageEvent{ChannelID: "c1", Content: "boom"})
	waitFor(t, "trap plugin crashed", func() bool {
		i, _ := th.Get("test.trap")
		return i.State == StateCrashed
	})
	// further events are ignored without panicking
	th.OnMessageCreated(MessageEvent{ChannelID: "c1", Content: "boom"})
	if err := th.Disable(ctx, "test.trap"); err != nil {
		t.Fatal(err)
	}
	if i, _ := th.Get("test.trap"); i.State != StateDisabled || i.Enabled {
		t.Fatalf("after disable: %+v", i)
	}
}

func TestHostMessengerPanicIsContained(t *testing.T) {
	th := newTestHost(t, nil)
	th.msgr.panic = true
	ctx := context.Background()
	if _, err := th.Install(ctx, th.pkg(t, "test.events", "1.0.0", "events.wasm", allPerms, true)); err != nil {
		t.Fatal(err)
	}
	if err := th.Enable(ctx, "test.events"); err != nil {
		t.Fatal(err)
	}
	th.OnMessageCreated(MessageEvent{ChannelID: "c1", Content: "x"})
	waitFor(t, "panic logged", func() bool { return th.logs.contains("messenger panic") })
	if i, _ := th.Get("test.events"); i.State != StateEnabled {
		t.Fatalf("state = %s", i.State)
	}
}

func TestHostMemoryLimits(t *testing.T) {
	th := newTestHost(t, nil)
	ctx := context.Background()
	if _, err := th.Install(ctx, th.pkg(t, "test.bigmem", "1.0.0", "bigmem.wasm", nil, true)); !errors.Is(err, ErrMemoryLimit) {
		t.Fatalf("bigmem install: %v", err)
	}
	if _, err := os.Stat(filepath.Join(th.dir, "test.bigmem", "1.0.0")); !os.IsNotExist(err) {
		t.Fatal("rejected plugin left files behind")
	}
	// the module is accepted when the host cap allows 128 MiB
	big := newTestHost(t, func(o *Options) { o.MaxMemoryMiB = 256 })
	if _, err := big.Install(ctx, big.pkg(t, "test.bigmem", "1.0.0", "bigmem.wasm", nil, true)); err != nil {
		t.Fatalf("bigmem under 256 MiB cap: %v", err)
	}
	// ...but not when the manifest itself requests less
	req := signedPackage(t, th.priv, map[string][]byte{
		"manifest.json": wasmManifest("test.bigmem2", "1.0.0", nil, map[string]any{"limits": map[string]any{"maxMemoryMiB": 32}}),
		"plugin.wasm":   wasmFixture(t, "bigmem.wasm"),
	}, true)
	if _, err := big.Install(ctx, req); !errors.Is(err, ErrMemoryLimit) {
		t.Fatalf("manifest limit: %v", err)
	}
	// runtime memory.grow beyond the cap fails inside the guest
	if _, err := th.Install(ctx, th.pkg(t, "test.grow", "1.0.0", "grow.wasm", []string{"message.read"}, true)); err != nil {
		t.Fatal(err)
	}
	if err := th.Enable(ctx, "test.grow"); err != nil {
		t.Fatal(err)
	}
	th.OnMessageCreated(MessageEvent{ChannelID: "c1"})
	waitFor(t, "grow denied", func() bool { return th.logs.contains("grow-denied") })
}

func TestHostImportPolicy(t *testing.T) {
	th := newTestHost(t, nil)
	ctx := context.Background()
	// events.wasm imports kv_set and message_send without the permissions
	if _, err := th.Install(ctx, th.pkg(t, "test.sneaky", "1.0.0", "events.wasm", []string{"message.read"}, true)); !errors.Is(err, ErrImportDenied) {
		t.Fatalf("unauthorized import: %v", err)
	} else if !strings.Contains(err.Error(), "storage.kv") || !strings.Contains(err.Error(), "message.send") {
		t.Errorf("error does not name the missing permissions: %v", err)
	}
	// WASI (filesystem / clocks / stdio) is never linkable
	if _, err := th.Install(ctx, th.pkg(t, "test.wasi", "1.0.0", "wasi.wasm", permissionEnum, true)); !errors.Is(err, ErrImportDenied) {
		t.Fatalf("wasi import: %v", err)
	}
	// not wasm at all
	if _, err := th.Install(ctx, th.pkg(t, "test.junk", "1.0.0", "../../testdata/plugin-v2/test-key.json", nil, true)); !errors.Is(err, ErrModuleInvalid) {
		t.Fatalf("junk module: %v", err)
	}
	// bad ABI export signature rejected at Install pre-flight (no files left behind):
	// minimal wasm exporting rh_on_event() -> () (wrong signature)
	badABI := []byte{
		0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
		0x01, 0x04, 0x01, 0x60, 0x00, 0x00, // type 0: () -> ()
		0x03, 0x02, 0x01, 0x00, // func 0: type 0
		0x07, 0x0f, 0x01, 0x0b, 'r', 'h', '_', 'o', 'n', '_', 'e', 'v', 'e', 'n', 't', 0x00, 0x00,
		0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b, // code: end
	}
	badPkg := signedPackage(t, th.priv, map[string][]byte{
		"manifest.json": wasmManifest("test.badabi", "1.0.0", nil, nil),
		"plugin.wasm":   badABI,
	}, true)
	if _, err := th.Install(ctx, badPkg); !errors.Is(err, ErrModuleInvalid) {
		t.Fatalf("bad ABI module: %v", err)
	}
	if _, err := os.Stat(filepath.Join(th.dir, "test.badabi", "1.0.0")); !os.IsNotExist(err) {
		t.Fatal("bad ABI module left files on disk")
	}
	if len(th.List()) != 0 {
		t.Fatalf("rejected plugins listed: %+v", th.List())
	}
}

func TestHostInitFailure(t *testing.T) {
	th := newTestHost(t, nil)
	ctx := context.Background()
	if _, err := th.Install(ctx, th.pkg(t, "test.initfail", "1.0.0", "initfail.wasm", nil, true)); err != nil {
		t.Fatal(err)
	}
	if err := th.Enable(ctx, "test.initfail"); err == nil {
		t.Fatal("enable succeeded")
	}
	i, _ := th.Get("test.initfail")
	if i.Enabled || i.State == StateEnabled || i.LastError == "" {
		t.Fatalf("info = %+v", i)
	}
}

func TestHostSignaturePolicy(t *testing.T) {
	ctx := context.Background()
	th := newTestHost(t, nil)
	if _, err := th.Install(ctx, th.pkg(t, "test.unsigned", "1.0.0", "events.wasm", allPerms, false)); CodeOf(err) != CodeSignatureMissing {
		t.Fatalf("unsigned: %v", err)
	}
	untrusted := newTestHost(t, func(o *Options) { o.TrustedKeys = nil })
	if _, err := untrusted.Install(ctx, untrusted.pkg(t, "test.x", "1.0.0", "events.wasm", allPerms, true)); CodeOf(err) != CodeSignatureUntrusted {
		t.Fatalf("untrusted: %v", err)
	}
	dev := newTestHost(t, func(o *Options) { o.TrustedKeys = nil; o.DevMode = true })
	info, err := dev.Install(ctx, dev.pkg(t, "test.unsigned", "1.0.0", "events.wasm", allPerms, false))
	if err != nil || info.SignatureStatus != SignatureUnsigned {
		t.Fatalf("dev unsigned: %+v %v", info, err)
	}
	info, err = dev.Install(ctx, dev.pkg(t, "test.untrusted", "1.0.0", "events.wasm", allPerms, true))
	if err != nil || info.SignatureStatus != SignatureUntrusted {
		t.Fatalf("dev untrusted: %+v %v", info, err)
	}
	_, _, kid := testKey(t)
	revoked := newTestHost(t, func(o *Options) { o.DevMode = true; o.RevokedKeys = map[string]bool{kid: true} })
	if _, err := revoked.Install(ctx, revoked.pkg(t, "test.r", "1.0.0", "events.wasm", allPerms, true)); CodeOf(err) != CodeSignatureKeyRevoked {
		t.Fatalf("revoked in dev: %v", err)
	}
	// non-wasm kinds are not run by the server host
	sidecar := signedPackage(t, th.priv, map[string][]byte{
		"manifest.json": []byte(`{"id":"test.side","name":"S","version":"1.0.0","apiVersion":2,"kind":"sidecar","platforms":["server"],"entrypoints":{"linux-x86_64":"bin/s"}}`),
		"bin/s":         []byte("ELF"),
	}, true)
	if _, err := th.Install(ctx, sidecar); CodeOf(err) != CodePlatformUnsupported {
		t.Fatalf("sidecar: %v", err)
	}
	desktopOnly := signedPackage(t, th.priv, map[string][]byte{
		"manifest.json": []byte(`{"id":"test.d","name":"D","version":"1.0.0","apiVersion":2,"kind":"wasm","platforms":["desktop"],"entrypoint":"plugin.wasm"}`),
		"plugin.wasm":   wasmFixture(t, "events.wasm"),
	}, true)
	if _, err := th.Install(ctx, desktopOnly); CodeOf(err) != CodePlatformUnsupported {
		t.Fatalf("desktop-only: %v", err)
	}
}

func TestHostZipSlipWritesNothing(t *testing.T) {
	th := newTestHost(t, nil)
	files := map[string][]byte{
		"manifest.json":     wasmManifest("test.slip", "1.0.0", nil, nil),
		"plugin.wasm":       wasmFixture(t, "events.wasm"),
		"../../escaped.txt": []byte("pwned"),
	}
	if _, err := th.Install(context.Background(), signedPackage(t, th.priv, files, true)); CodeOf(err) != CodePackageUnsafePath {
		t.Fatalf("zip slip: %v", err)
	}
	entries, _ := os.ReadDir(th.dir)
	if len(entries) != 0 {
		t.Fatalf("plugin dir not empty: %v", entries)
	}
	if _, err := os.Stat(filepath.Join(th.dir, "..", "escaped.txt")); !os.IsNotExist(err) {
		t.Fatal("file escaped the plugin directory")
	}
}

func TestHostPersistenceReloadAndTamper(t *testing.T) {
	ctx := context.Background()
	th := newTestHost(t, nil)
	if _, err := th.Install(ctx, th.pkg(t, "test.events", "1.0.0", "events.wasm", allPerms, true)); err != nil {
		t.Fatal(err)
	}
	if err := th.Enable(ctx, "test.events"); err != nil {
		t.Fatal(err)
	}
	if _, err := th.Install(ctx, th.pkg(t, "test.off", "1.0.0", "events.wasm", allPerms, true)); err != nil {
		t.Fatal(err)
	}
	if err := th.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := th.Install(ctx, nil); !errors.Is(err, ErrClosed) && CodeOf(err) == "" {
		t.Fatalf("install after close: %v", err)
	}

	// restart: enabled plugin comes back, disabled one stays off
	reopen := func(mutate func(*Options)) *Host {
		opts := th.opts
		opts.Logf = th.logs.logf
		if mutate != nil {
			mutate(&opts)
		}
		h, err := New(opts)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = h.Close(ctx) })
		if err := h.LoadInstalled(ctx); err != nil {
			t.Fatal(err)
		}
		return h
	}
	h2 := reopen(nil)
	if i, _ := h2.Get("test.events"); i.State != StateEnabled || i.SignatureStatus != SignatureVerified {
		t.Fatalf("reloaded: %+v", i)
	}
	if i, _ := h2.Get("test.off"); i.State != StateDisabled {
		t.Fatalf("disabled plugin: %+v", i)
	}
	_ = h2.Close(ctx)

	// key revoked after install: refused at load time
	_, _, kid := testKey(t)
	h3 := reopen(func(o *Options) { o.RevokedKeys = map[string]bool{kid: true} })
	if i, _ := h3.Get("test.events"); i.State == StateEnabled || !strings.Contains(i.LastError, CodeSignatureKeyRevoked) {
		t.Fatalf("revoked at load: %+v", i)
	}
	_ = h3.Close(ctx)

	// tampered installed payload: refused at load time
	if err := os.WriteFile(filepath.Join(th.dir, "test.events", "1.0.0", "plugin.wasm"), wasmFixture(t, "loop.wasm"), 0o644); err != nil {
		t.Fatal(err)
	}
	h4 := reopen(nil)
	if i, _ := h4.Get("test.events"); i.State == StateEnabled || !strings.Contains(i.LastError, CodeHashMismatch) {
		t.Fatalf("tampered at load: %+v", i)
	}
	if err := h4.Enable(ctx, "test.events"); CodeOf(err) != CodeHashMismatch {
		t.Fatalf("enable tampered: %v", err)
	}
	// an extra file dropped into the install dir is refused too
	if err := os.WriteFile(filepath.Join(th.dir, "test.off", "1.0.0", "extra.bin"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := h4.Enable(ctx, "test.off"); CodeOf(err) != CodeFileSetMismatch {
		t.Fatalf("enable with extra file: %v", err)
	}
}

func TestHostUpgradeUnloadUninstall(t *testing.T) {
	ctx := context.Background()
	th := newTestHost(t, nil)
	if _, err := th.Install(ctx, th.pkg(t, "test.events", "1.0.0", "events.wasm", allPerms, true)); err != nil {
		t.Fatal(err)
	}
	if err := th.Enable(ctx, "test.events"); err != nil {
		t.Fatal(err)
	}
	// hot upgrade keeps the plugin running and removes the old version
	info, err := th.Install(ctx, th.pkg(t, "test.events", "1.1.0", "events.wasm", allPerms, true))
	if err != nil {
		t.Fatal(err)
	}
	if info.Version != "1.1.0" || info.State != StateEnabled {
		t.Fatalf("upgrade: %+v", info)
	}
	if _, err := os.Stat(filepath.Join(th.dir, "test.events", "1.0.0")); !os.IsNotExist(err) {
		t.Fatal("old version left behind")
	}
	th.OnMessageCreated(MessageEvent{ChannelID: "c", Content: "after upgrade"})
	waitFor(t, "message after upgrade", func() bool { return th.msgr.count() == 1 })

	if err := th.Unload(ctx, "test.events"); err != nil {
		t.Fatal(err)
	}
	if len(th.List()) != 0 {
		t.Fatal("unloaded plugin still listed")
	}
	if err := th.LoadInstalled(ctx); err != nil {
		t.Fatal(err)
	}
	if i, err := th.Get("test.events"); err != nil || i.State != StateEnabled {
		t.Fatalf("after reload: %+v %v", i, err)
	}
	// calling LoadInstalled a second time is idempotent and leaves running plugins alone
	if err := th.LoadInstalled(ctx); err != nil {
		t.Fatal(err)
	}
	if i, err := th.Get("test.events"); err != nil || i.State != StateEnabled {
		t.Fatalf("after second LoadInstalled: %+v %v", i, err)
	}
	if err := th.Uninstall(ctx, "test.events"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(th.dir, "test.events")); !os.IsNotExist(err) {
		t.Fatal("uninstall left files")
	}
	if err := th.Enable(ctx, "test.events"); CodeOf(err) != CodeNotFound {
		t.Fatalf("enable after uninstall: %v", err)
	}
}

// TestHostConcurrentLifecycle exercises lifecycle operations racing with event
// dispatch (run with -race).
func TestHostConcurrentLifecycle(t *testing.T) {
	ctx := context.Background()
	th := newTestHost(t, nil)
	pkgs := map[string][]byte{}
	for _, id := range []string{"test.a", "test.b"} {
		pkgs[id] = th.pkg(t, id, "1.0.0", "events.wasm", allPerms, true)
		if _, err := th.Install(ctx, pkgs[id]); err != nil {
			t.Fatal(err)
		}
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				th.OnMessageCreated(MessageEvent{ChannelID: "c", Content: "x"})
				_ = th.List()
				_, _ = th.KV("test.a", "last")
			}
		}
	}()
	for i := 0; i < 10; i++ {
		var lw sync.WaitGroup
		for _, id := range []string{"test.a", "test.b"} {
			lw.Add(1)
			go func(id string) {
				defer lw.Done()
				_ = th.Enable(ctx, id)
				if i%3 == 0 {
					_, _ = th.Install(ctx, pkgs[id])
				}
				_ = th.Disable(ctx, id)
			}(id)
		}
		lw.Wait()
	}
	close(stop)
	wg.Wait()
	for _, i := range th.List() {
		if i.State != StateDisabled {
			t.Errorf("%s: state %s", i.ID, i.State)
		}
	}
}
