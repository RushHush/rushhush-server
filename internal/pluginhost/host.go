package pluginhost

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// State is the lifecycle state of an installed plugin.
type State string

const (
	StateDisabled State = "disabled"
	StateEnabled  State = "enabled"
	StateCrashed  State = "crashed"
)

// Defaults and hard caps for Options.
const (
	DefaultMaxMemoryMiB = 64
	HardMaxMemoryMiB    = 512
	DefaultCallTimeout  = 250 * time.Millisecond
	DefaultQueueSize    = 64
)

// Messenger posts messages on behalf of plugins holding the message.send permission.
type Messenger interface {
	SendPluginMessage(ctx context.Context, pluginID, pluginName, channelID, content string) error
}

// Options configures a Host.
type Options struct {
	// Dir is the plugin storage root (normally <data_dir>/plugins).
	Dir string
	// HostVersion is the server version used for minServerVersion checks.
	HostVersion string
	// DevMode relaxes unsigned / untrusted-key packages only (spec §4.5).
	DevMode bool
	// TrustedKeys maps keyId -> Ed25519 public key.
	TrustedKeys map[string]ed25519.PublicKey
	// RevokedKeys is the set of revoked keyIds (enforced in DevMode too).
	RevokedKeys map[string]bool
	// MaxMemoryMiB is the host linear-memory cap per plugin (default 64, max 512).
	MaxMemoryMiB int
	// CallTimeout is the per guest call deadline (default 250ms).
	CallTimeout time.Duration
	// QueueSize is the per plugin event queue length (default 64).
	QueueSize int
	// Interpreter forces the wazero interpreter instead of the (pure Go) compiler.
	Interpreter bool
	// Messenger backs message_send; nil makes message_send return -4.
	Messenger Messenger
	// Logf receives host and plugin log lines (default log.Printf).
	Logf func(format string, args ...any)
}

// Info is a snapshot of an installed plugin.
type Info struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Version         string   `json:"version"`
	Kind            string   `json:"kind"`
	Permissions     []string `json:"permissions"`
	SignatureStatus string   `json:"signatureStatus"`
	KeyID           string   `json:"keyId,omitempty"`
	State           State    `json:"state"`
	Enabled         bool     `json:"enabled"`
	MemoryLimitMiB  int      `json:"memoryLimitMiB"`
	LastError       string   `json:"lastError,omitempty"`
	DroppedEvents   uint64   `json:"droppedEvents,omitempty"`
}

type plugin struct {
	id string

	mu      sync.Mutex
	version string
	dir     string // installed version directory
	res     *Result
	enabled bool // persisted desired state
	state   State
	lastErr string
	inst    *instance
	kv      *kvStore
	dropped uint64
}

type persistedState struct {
	Version string `json:"version"`
	Enabled bool   `json:"enabled"`
}

// Host manages installed server plugins and their wasm sandboxes.
type Host struct {
	opts Options

	opMu    sync.Mutex // serializes lifecycle operations
	mu      sync.RWMutex
	plugins map[string]*plugin
	closed  bool
}

// New creates a host rooted at opts.Dir. It does not load anything; call
// LoadInstalled to start previously enabled plugins.
func New(opts Options) (*Host, error) {
	if opts.Dir == "" {
		return nil, errors.New("pluginhost: Options.Dir is required")
	}
	if opts.MaxMemoryMiB <= 0 {
		opts.MaxMemoryMiB = DefaultMaxMemoryMiB
	}
	if opts.MaxMemoryMiB > HardMaxMemoryMiB {
		opts.MaxMemoryMiB = HardMaxMemoryMiB
	}
	if opts.CallTimeout <= 0 {
		opts.CallTimeout = DefaultCallTimeout
	}
	if opts.QueueSize <= 0 {
		opts.QueueSize = DefaultQueueSize
	}
	if opts.Logf == nil {
		opts.Logf = log.Printf
	}
	if err := os.MkdirAll(opts.Dir, 0o755); err != nil {
		return nil, fmt.Errorf("pluginhost: create %s: %w", opts.Dir, err)
	}
	return &Host{opts: opts, plugins: map[string]*plugin{}}, nil
}

func (h *Host) logf(format string, args ...any) { h.opts.Logf(format, args...) }

func (h *Host) verifyOptions() VerifyOptions {
	return VerifyOptions{
		Host:        HostServer,
		HostVersion: h.opts.HostVersion,
		TrustedKeys: h.opts.TrustedKeys,
		RevokedKeys: h.opts.RevokedKeys,
		DevMode:     h.opts.DevMode,
	}
}

// requireServerWasm rejects kinds this host cannot run.
func requireServerWasm(res *Result) error {
	if res.Manifest.Kind != "wasm" {
		return newErr(CodePlatformUnsupported, "kind %q is not run by the server wasm host", res.Manifest.Kind)
	}
	return nil
}

func (h *Host) isClosed() bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.closed
}

func (h *Host) get(id string) (*plugin, error) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.closed {
		return nil, ErrClosed
	}
	p, ok := h.plugins[id]
	if !ok {
		return nil, newErr(CodeNotFound, "plugin %q is not installed", id)
	}
	return p, nil
}

// InstallFile installs (or upgrades) a plugin from a .rhplugin file.
func (h *Host) InstallFile(ctx context.Context, path string) (Info, error) {
	f, err := os.Open(path)
	if err != nil {
		return Info{}, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return Info{}, err
	}
	if st.Size() > maxPackageBytes {
		return Info{}, newErr(CodePackageTooLarge, "package is %d bytes (limit 128 MiB)", st.Size())
	}
	data, err := io.ReadAll(io.LimitReader(f, maxPackageBytes+1))
	if err != nil {
		return Info{}, err
	}
	return h.Install(ctx, data)
}

// Install verifies a .rhplugin (spec §4.5), validates its wasm module against the
// sandbox policy and atomically installs it. Installing a new version of a running
// plugin hot-swaps it; a fresh install starts disabled.
func (h *Host) Install(ctx context.Context, data []byte) (Info, error) {
	return h.install(ctx, data, nil)
}

// InstallFromRegistry is Install with the registry index entry cross-checks (#1, #14).
func (h *Host) InstallFromRegistry(ctx context.Context, data []byte, entry IndexEntry) (Info, error) {
	return h.install(ctx, data, &entry)
}

func (h *Host) install(ctx context.Context, data []byte, entry *IndexEntry) (Info, error) {
	vo := h.verifyOptions()
	vo.IndexEntry = entry
	res, src, err := verifyArchive(bytes.NewReader(data), int64(len(data)), vo)
	if err != nil {
		return Info{}, err
	}
	if err := requireServerWasm(res); err != nil {
		return Info{}, err
	}
	m := res.Manifest

	h.opMu.Lock()
	defer h.opMu.Unlock()
	if h.isClosed() {
		return Info{}, ErrClosed
	}

	idDir := filepath.Join(h.opts.Dir, m.ID)
	if err := os.MkdirAll(idDir, 0o755); err != nil {
		return Info{}, err
	}
	tmp := filepath.Join(idDir, ".tmp-"+randHex())
	if err := extractSource(src, res.Files, tmp); err != nil {
		_ = os.RemoveAll(tmp)
		return Info{}, err
	}
	// Pre-flight the module (imports, memory, signatures) before touching the live plugin.
	wasm, err := readVerifiedFile(tmp, m.Entrypoint, res.Files[m.Entrypoint])
	if err == nil {
		rt, _, cerr := h.compileChecked(ctx, wasm, &m)
		if cerr == nil {
			_ = rt.Close(ctx)
		}
		err = cerr
	}
	if err != nil {
		_ = os.RemoveAll(tmp)
		return Info{}, err
	}

	h.mu.RLock()
	p, existed := h.plugins[m.ID]
	h.mu.RUnlock()
	if existed {
		h.stopPlugin(p, StateDisabled, "")
	}

	final := filepath.Join(idDir, m.Version)
	var old string
	if _, err := os.Stat(final); err == nil {
		old = filepath.Join(idDir, ".old-"+randHex())
		if err := os.Rename(final, old); err != nil {
			_ = os.RemoveAll(tmp)
			return Info{}, err
		}
	}
	if err := os.Rename(tmp, final); err != nil {
		if old != "" {
			_ = os.Rename(old, final)
		}
		_ = os.RemoveAll(tmp)
		return Info{}, err
	}
	cleanupVersions(idDir, m.Version)

	var enabled bool
	if existed {
		p.mu.Lock()
		p.version, p.dir, p.res, p.lastErr = m.Version, final, res, ""
		enabled = p.enabled
		p.mu.Unlock()
	} else {
		if prev, err := readState(idDir); err == nil {
			enabled = prev.Enabled // reinstall over an on-disk plugin unknown to this process
		}
		p = &plugin{
			id:      m.ID,
			version: m.Version,
			dir:     final,
			res:     res,
			enabled: enabled,
			state:   StateDisabled,
		}
		h.mu.Lock()
		h.plugins[m.ID] = p
		h.mu.Unlock()
	}
	if err := writeState(idDir, persistedState{Version: m.Version, Enabled: enabled}); err != nil {
		return h.info(p), err
	}
	h.logf("[plugins] installed %s@%s (signature=%s)", m.ID, m.Version, res.SignatureStatus)
	if enabled {
		if err := h.startPlugin(ctx, p); err != nil {
			return h.info(p), err
		}
	}
	return h.info(p), nil
}

// LoadInstalled scans the storage root, re-verifies every installed plugin and starts
// the ones persisted as enabled. Failures are logged and recorded per plugin; they
// never abort server start-up.
func (h *Host) LoadInstalled(ctx context.Context) error {
	h.opMu.Lock()
	defer h.opMu.Unlock()
	entries, err := os.ReadDir(h.opts.Dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if !e.IsDir() || !isPluginID(e.Name()) {
			continue
		}
		id := e.Name()
		idDir := filepath.Join(h.opts.Dir, id)
		st, err := readState(idDir)
		if err != nil {
			continue
		}
		h.mu.Lock()
		if h.closed {
			h.mu.Unlock()
			return ErrClosed
		}
		if _, already := h.plugins[id]; already {
			h.mu.Unlock()
			continue
		}
		p := &plugin{
			id:      id,
			version: st.Version,
			dir:     filepath.Join(idDir, st.Version),
			enabled: st.Enabled,
			state:   StateDisabled,
		}
		h.plugins[id] = p
		h.mu.Unlock()
		if !st.Enabled {
			if _, err := h.verifyInstalled(p); err != nil {
				h.setError(p, err)
				h.logf("[plugins] %s@%s failed verification: %v", id, st.Version, err)
			}
			continue
		}
		if err := h.startPlugin(ctx, p); err != nil {
			h.logf("[plugins] %s@%s failed to start: %v", id, st.Version, err)
		}
	}
	return nil
}

// Enable starts a plugin and persists it as enabled. Enabling a crashed plugin
// restarts it with a fresh sandbox.
func (h *Host) Enable(ctx context.Context, id string) error {
	h.opMu.Lock()
	defer h.opMu.Unlock()
	p, err := h.get(id)
	if err != nil {
		return err
	}
	if err := h.startPlugin(ctx, p); err != nil {
		return err
	}
	return h.persist(p, true)
}

// Disable stops a plugin and persists it as disabled.
func (h *Host) Disable(ctx context.Context, id string) error {
	h.opMu.Lock()
	defer h.opMu.Unlock()
	p, err := h.get(id)
	if err != nil {
		return err
	}
	h.stopPlugin(p, StateDisabled, "")
	return h.persist(p, false)
}

// Unload stops a plugin and forgets it in memory without changing its files or its
// persisted enabled flag (it comes back on the next LoadInstalled).
func (h *Host) Unload(ctx context.Context, id string) error {
	h.opMu.Lock()
	defer h.opMu.Unlock()
	p, err := h.get(id)
	if err != nil {
		return err
	}
	h.stopPlugin(p, StateDisabled, "")
	h.mu.Lock()
	delete(h.plugins, id)
	h.mu.Unlock()
	return nil
}

// Uninstall stops a plugin and deletes its files and storage.
func (h *Host) Uninstall(ctx context.Context, id string) error {
	h.opMu.Lock()
	defer h.opMu.Unlock()
	p, err := h.get(id)
	if err != nil {
		return err
	}
	h.stopPlugin(p, StateDisabled, "")
	h.mu.Lock()
	delete(h.plugins, id)
	h.mu.Unlock()
	h.logf("[plugins] uninstalled %s", id)
	return os.RemoveAll(filepath.Join(h.opts.Dir, id))
}

// List returns all known plugins sorted by id.
func (h *Host) List() []Info {
	h.mu.RLock()
	ps := make([]*plugin, 0, len(h.plugins))
	for _, p := range h.plugins {
		ps = append(ps, p)
	}
	h.mu.RUnlock()
	out := make([]Info, 0, len(ps))
	for _, p := range ps {
		out = append(out, h.info(p))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Get returns one plugin snapshot.
func (h *Host) Get(id string) (Info, error) {
	p, err := h.get(id)
	if err != nil {
		return Info{}, err
	}
	return h.info(p), nil
}

// Close stops every running plugin. Persisted enabled flags are kept.
func (h *Host) Close(ctx context.Context) error {
	h.opMu.Lock()
	defer h.opMu.Unlock()
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil
	}
	h.closed = true
	ps := make([]*plugin, 0, len(h.plugins))
	for _, p := range h.plugins {
		ps = append(ps, p)
	}
	h.mu.Unlock()
	for _, p := range ps {
		h.stopPlugin(p, StateDisabled, "")
	}
	return nil
}

// ---- events ----------------------------------------------------------------

// MessageEvent is delivered to plugins with message.read as EventMessageCreated.
type MessageEvent struct {
	ChannelID  string `json:"channelId"`
	MessageID  string `json:"messageId"`
	AuthorID   string `json:"authorId"`
	AuthorName string `json:"authorName"`
	Content    string `json:"content"`
	CreatedAt  string `json:"createdAt"`
}

// ChannelEvent is delivered to plugins with channel.read as EventChannel.
type ChannelEvent struct {
	Action    string         `json:"-"`
	ChannelID string         `json:"channelId"`
	Data      map[string]any `json:"data,omitempty"`
}

// OnMessageCreated fans a created message out to subscribed plugins. It never blocks.
func (h *Host) OnMessageCreated(ev MessageEvent) {
	payload, err := json.Marshal(struct {
		Type string `json:"type"`
		MessageEvent
	}{"message.created", ev})
	if err != nil {
		return
	}
	h.dispatch(EventMessageCreated, "message.read", payload)
}

// OnChannelEvent fans a channel event ("channel.<action>") out to subscribed plugins.
// It never blocks.
func (h *Host) OnChannelEvent(ev ChannelEvent) {
	payload, err := json.Marshal(struct {
		Type string `json:"type"`
		ChannelEvent
	}{"channel." + ev.Action, ev})
	if err != nil {
		return
	}
	h.dispatch(EventChannel, "channel.read", payload)
}

func (h *Host) dispatch(kind uint32, perm string, payload []byte) {
	if len(payload) > maxEventBytes {
		return
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.closed {
		return
	}
	for _, p := range h.plugins {
		p.mu.Lock()
		in := p.inst
		ok := in != nil && in.onEvent != nil && p.res.Manifest.HasPermission(perm)
		p.mu.Unlock()
		if !ok {
			continue
		}
		if !in.enqueue(pendingEvent{kind: kind, payload: payload}) {
			var dropped uint64
			p.mu.Lock()
			if p.inst == in {
				p.dropped++
				dropped = p.dropped
			}
			p.mu.Unlock()
			if dropped == 1 || (dropped > 0 && dropped%100 == 0) {
				h.logf("[plugins] %s event queue full, dropped %d event(s)", p.id, dropped)
			}
		}
	}
}

// ---- internals -------------------------------------------------------------

func (h *Host) verifyInstalled(p *plugin) (*Result, error) {
	p.mu.Lock()
	dir, id, version := p.dir, p.id, p.version
	p.mu.Unlock()
	src, err := openDirSource(dir)
	if err != nil {
		return nil, err
	}
	res, err := verifySource(src, h.verifyOptions())
	if err != nil {
		return nil, err
	}
	if err := requireServerWasm(res); err != nil {
		return nil, err
	}
	if res.Manifest.ID != id || res.Manifest.Version != version {
		return nil, newErr(CodeManifestInvalid, "installed manifest %s@%s does not match %s@%s", res.Manifest.ID, res.Manifest.Version, id, version)
	}
	p.mu.Lock()
	p.res = res
	p.mu.Unlock()
	return res, nil
}

// startPlugin (re)starts p with a fresh sandbox. Caller holds opMu.
func (h *Host) startPlugin(ctx context.Context, p *plugin) error {
	h.stopPlugin(p, StateDisabled, "")
	res, err := h.verifyInstalled(p)
	if err != nil {
		h.setError(p, err)
		return err
	}
	p.mu.Lock()
	dir := p.dir
	p.mu.Unlock()
	wasm, err := readVerifiedFile(dir, res.Manifest.Entrypoint, res.Files[res.Manifest.Entrypoint])
	if err != nil {
		h.setError(p, err)
		return err
	}
	p.mu.Lock()
	kv := p.kv
	p.mu.Unlock()
	if kv == nil && res.Manifest.HasPermission("storage.kv") {
		var kerr error
		kv, kerr = openKV(filepath.Join(h.opts.Dir, p.id, "kv.json"))
		if kerr != nil {
			err = fmt.Errorf("open kv store: %w", kerr)
			h.setError(p, err)
			return err
		}
		p.mu.Lock()
		p.kv = kv
		p.mu.Unlock()
	}
	in, err := h.newInstance(ctx, p, &res.Manifest, kv, wasm)
	if err != nil {
		state := StateDisabled
		if errors.Is(err, ErrCrashed) {
			state = StateCrashed
		}
		p.mu.Lock()
		p.state, p.lastErr = state, err.Error()
		p.mu.Unlock()
		return err
	}
	p.mu.Lock()
	p.inst, p.state, p.lastErr, p.dropped = in, StateEnabled, "", 0
	p.mu.Unlock()
	in.start()
	h.logf("[plugins] started %s@%s (memory<=%dMiB, call timeout %v)", p.id, res.Manifest.Version, h.memoryLimitMiB(&res.Manifest), h.opts.CallTimeout)
	return nil
}

// stopPlugin tears down the running instance, if any.
func (h *Host) stopPlugin(p *plugin, state State, lastErr string) {
	p.mu.Lock()
	in := p.inst
	p.inst = nil
	p.state = state
	if lastErr != "" {
		p.lastErr = lastErr
	}
	p.mu.Unlock()
	if in != nil {
		in.shutdown()
	}
}

// crashed is called by an instance worker when a guest call failed.
func (h *Host) crashed(in *instance, cause error) {
	p := in.p
	p.mu.Lock()
	current := p.inst == in
	if current {
		p.inst = nil
		p.state = StateCrashed
		p.lastErr = fmt.Sprintf("%v: %v", ErrCrashed, cause)
	}
	p.mu.Unlock()
	in.closeRuntime()
	if current {
		h.logf("[plugins] %s crashed and was stopped: %v", p.id, cause)
	}
}

func (h *Host) setError(p *plugin, err error) {
	p.mu.Lock()
	p.lastErr = err.Error()
	p.mu.Unlock()
}

func (h *Host) persist(p *plugin, enabled bool) error {
	p.mu.Lock()
	p.enabled = enabled
	st := persistedState{Version: p.version, Enabled: enabled}
	p.mu.Unlock()
	return writeState(filepath.Join(h.opts.Dir, p.id), st)
}

func (h *Host) info(p *plugin) Info {
	p.mu.Lock()
	defer p.mu.Unlock()
	inf := Info{
		ID:            p.id,
		Version:       p.version,
		State:         p.state,
		Enabled:       p.enabled,
		LastError:     p.lastErr,
		DroppedEvents: p.dropped,
	}
	if p.res != nil {
		m := p.res.Manifest
		inf.Name, inf.Kind = m.Name, m.Kind
		inf.Permissions = append([]string(nil), m.Permissions...)
		inf.SignatureStatus, inf.KeyID = p.res.SignatureStatus, p.res.KeyID
		inf.MemoryLimitMiB = h.memoryLimitMiB(&m)
	}
	return inf
}

// KV returns a copy of a plugin's storage.kv value (for tests / admin tooling).
func (h *Host) KV(id, key string) ([]byte, bool) {
	p, err := h.get(id)
	if err != nil {
		return nil, false
	}
	p.mu.Lock()
	kv := p.kv
	p.mu.Unlock()
	if kv == nil {
		return nil, false
	}
	return kv.get(key)
}

func readVerifiedFile(dir, name string, want FileDigest) ([]byte, error) {
	f, err := os.Open(filepath.Join(dir, filepath.FromSlash(name)))
	if err != nil {
		return nil, newErr(CodeHashMismatch, "open %s: %v", name, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, want.Size+1))
	if err != nil {
		return nil, newErr(CodeHashMismatch, "read %s: %v", name, err)
	}
	sum := sha256.Sum256(data)
	if int64(len(data)) != want.Size || hex.EncodeToString(sum[:]) != want.SHA256 {
		return nil, newErr(CodeHashMismatch, "%s", name)
	}
	return data, nil
}

func readState(idDir string) (persistedState, error) {
	var st persistedState
	raw, err := os.ReadFile(filepath.Join(idDir, "state.json"))
	if err != nil {
		return st, err
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return st, err
	}
	if !isSemver(st.Version) {
		return st, fmt.Errorf("invalid version %q in state.json", st.Version)
	}
	return st, nil
}

func writeState(idDir string, st persistedState) error {
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(idDir, "state.json.tmp")
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(idDir, "state.json"))
}

// cleanupVersions removes every version directory and temp leftover except keep.
func cleanupVersions(idDir, keep string) {
	entries, err := os.ReadDir(idDir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() || e.Name() == keep {
			continue
		}
		if strings.HasPrefix(e.Name(), ".old-") || strings.HasPrefix(e.Name(), ".tmp-") || isSemver(e.Name()) {
			_ = os.RemoveAll(filepath.Join(idDir, e.Name()))
		}
	}
}

func randHex() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
