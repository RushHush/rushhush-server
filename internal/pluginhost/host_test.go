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
