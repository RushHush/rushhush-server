package pluginhost

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
)

// Host import module name and ABI version (see package doc).
const (
	HostModule = "rushhush"
	ABIVersion = 1
)

// Event kinds delivered to rh_on_event.
const (
	EventMessageCreated = 1
	EventChannel        = 2
)

const (
	maxLogBytes       = 4 << 10
	maxLogsPerCall    = 32
	maxSendsPerCall   = 5
	maxMessageBytes   = 4000
	maxChannelIDBytes = 128
	maxSlotBytes      = 64
	maxUIJSONBytes    = 256 << 10
	maxEventBytes     = 64 << 10
	pageSize          = 64 << 10
)

// importPermission maps each permission-only linkable host import to the
// permission it requires ("" = always available). ui_publish and ui_clear
// additionally require ui.mode == "declarative" and are checked separately.
var importPermission = map[string]string{
	"log":          "",
	"kv_get":       "storage.kv",
	"kv_set":       "storage.kv",
	"kv_delete":    "storage.kv",
	"message_send": "message.send",
}

func allowsDeclarativeUI(m *Manifest) bool {
	return m != nil && m.UI != nil && m.UI.Mode == "declarative" && m.HasPermission("ui.slots")
}

type outgoingMessage struct {
	channelID string
	content   string
}

type pendingEvent struct {
	kind    uint32
	payload []byte
}

// instance is one running wasm module with its own wazero runtime.
type instance struct {
	p          *plugin
	pluginName string
	kv         *kvStore // nil unless storage.kv was granted
	host       *Host
	rt         wazero.Runtime
	mod        api.Module
	alloc      api.Function
	onEvent    api.Function
	initFn     api.Function
	timeout    time.Duration

	baseCtx context.Context
	cancel  context.CancelFunc
	queue   chan pendingEvent
	stopCh  chan struct{}
	wg      sync.WaitGroup
	once    sync.Once

	// per-call state, only touched while callMu is held (host functions run on the
	// goroutine that holds it)
	callMu     sync.Mutex
	logBudget  int
	sendBudget int
	outbox     []outgoingMessage
}

func (h *Host) runtimeConfig(memPages uint32) wazero.RuntimeConfig {
	var cfg wazero.RuntimeConfig
	if h.opts.Interpreter {
		cfg = wazero.NewRuntimeConfigInterpreter()
	} else {
		cfg = wazero.NewRuntimeConfig()
	}
	return cfg.WithMemoryLimitPages(memPages).WithCloseOnContextDone(true)
}

// memoryLimitMiB returns the effective memory cap for a manifest.
func (h *Host) memoryLimitMiB(m *Manifest) int {
	limit := h.opts.MaxMemoryMiB
	if m.Limits != nil && m.Limits.MaxMemoryMiB > 0 && m.Limits.MaxMemoryMiB < limit {
		limit = m.Limits.MaxMemoryMiB
	}
	return limit
}

// compileChecked compiles wasm under the memory cap and enforces the import policy.
// The caller owns the returned runtime.
func (h *Host) compileChecked(ctx context.Context, wasm []byte, m *Manifest) (wazero.Runtime, wazero.CompiledModule, error) {
	memPages := uint32(h.memoryLimitMiB(m)) * (1 << 20 / pageSize)
	rt := wazero.NewRuntimeWithConfig(ctx, h.runtimeConfig(memPages))
	compiled, err := rt.CompileModule(ctx, wasm)
	if err != nil {
		_ = rt.Close(ctx)
		return nil, nil, h.classifyCompileError(ctx, wasm, memPages, err)
	}
	fail := func(err error) (wazero.Runtime, wazero.CompiledModule, error) {
		_ = rt.Close(ctx)
		return nil, nil, err
	}
	if len(compiled.ImportedMemories()) > 0 {
		return fail(fmt.Errorf("%w: memory imports are not allowed", ErrImportDenied))
	}
	var denied []string
	i32 := api.ValueTypeI32
	for _, def := range compiled.ImportedFunctions() {
		modName, name, _ := def.Import()
		if modName != HostModule {
			denied = append(denied, modName+"."+name+" (unknown import)")
			continue
		}
		switch name {
		case "ui_publish":
			if !allowsDeclarativeUI(m) {
				denied = append(denied, modName+"."+name+" (requires ui.mode=declarative and permission ui.slots)")
			} else if !sameTypes(def.ParamTypes(), []api.ValueType{i32, i32, i32, i32}) || !sameTypes(def.ResultTypes(), []api.ValueType{i32}) {
				return fail(fmt.Errorf("%w: import %s.%s has the wrong signature", ErrModuleInvalid, modName, name))
			}
		case "ui_clear":
			if !allowsDeclarativeUI(m) {
				denied = append(denied, modName+"."+name+" (requires ui.mode=declarative and permission ui.slots)")
			} else if !sameTypes(def.ParamTypes(), []api.ValueType{i32, i32}) || !sameTypes(def.ResultTypes(), []api.ValueType{i32}) {
				return fail(fmt.Errorf("%w: import %s.%s has the wrong signature", ErrModuleInvalid, modName, name))
			}
		default:
			perm, known := importPermission[name]
			switch {
			case !known:
				denied = append(denied, modName+"."+name+" (unknown import)")
			case perm != "" && !m.HasPermission(perm):
				denied = append(denied, modName+"."+name+" (requires permission "+perm+")")
			}
		}
	}
	if len(denied) > 0 {
		return fail(fmt.Errorf("%w: %s", ErrImportDenied, strings.Join(denied, ", ")))
	}
	for name, mem := range compiled.ExportedMemories() {
		if max, ok := mem.Max(); (ok && max > memPages) || mem.Min() > memPages {
			return fail(fmt.Errorf("%w: memory %q", ErrMemoryLimit, name))
		}
	}
	if err := checkCompiledABI(compiled); err != nil {
		return fail(err)
	}
	return rt, compiled, nil
}

func checkCompiledABI(compiled wazero.CompiledModule) error {
	fns := compiled.ExportedFunctions()
	i32 := api.ValueTypeI32
	for _, chk := range []error{
		checkDefSignature(fns["rh_alloc"], "rh_alloc", []api.ValueType{i32}, []api.ValueType{i32}),
		checkDefSignature(fns["rh_on_event"], "rh_on_event", []api.ValueType{i32, i32, i32}, []api.ValueType{i32}),
		checkDefSignature(fns["rh_init"], "rh_init", nil, []api.ValueType{i32}),
	} {
		if chk != nil {
			return chk
		}
	}
	if fns["rh_on_event"] != nil {
		if fns["rh_alloc"] == nil || compiled.ExportedMemories()["memory"] == nil {
			return fmt.Errorf("%w: rh_on_event requires exported memory and rh_alloc", ErrModuleInvalid)
		}
	}
	return nil
}

// classifyCompileError distinguishes "declares too much memory" from other invalid modules.
func (h *Host) classifyCompileError(ctx context.Context, wasm []byte, memPages uint32, cause error) error {
	probe := wazero.NewRuntimeWithConfig(ctx, wazero.NewRuntimeConfigInterpreter())
	defer probe.Close(ctx)
	if c, err := probe.CompileModule(ctx, wasm); err == nil {
		mems := map[string]api.MemoryDefinition{}
		for name, def := range c.ExportedMemories() {
			mems[name] = def
		}
		for i, def := range c.ImportedMemories() {
			mems[fmt.Sprintf("import#%d", i)] = def
		}
		for name, mem := range mems {
			if max, ok := mem.Max(); (ok && max > memPages) || mem.Min() > memPages {
				return fmt.Errorf("%w: memory %q declares more than %d pages", ErrMemoryLimit, name, memPages)
			}
		}
		// module definitions without exported memories
		if strings.Contains(cause.Error(), "over limit of") || (strings.Contains(cause.Error(), "memory") && strings.Contains(cause.Error(), "limit")) {
			return fmt.Errorf("%w: %v", ErrMemoryLimit, cause)
		}
	}
	return fmt.Errorf("%w: %v", ErrModuleInvalid, cause)
}

func checkDefSignature(d api.FunctionDefinition, name string, params, results []api.ValueType) error {
	if d == nil {
		return nil
	}
	if !sameTypes(d.ParamTypes(), params) || !sameTypes(d.ResultTypes(), results) {
		return fmt.Errorf("%w: export %s has the wrong signature", ErrModuleInvalid, name)
	}
	return nil
}

func checkSignature(fn api.Function, name string, params, results []api.ValueType) error {
	if fn == nil {
		return nil
	}
	return checkDefSignature(fn.Definition(), name, params, results)
}

func sameTypes(a, b []api.ValueType) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// newInstance compiles, links and instantiates the plugin module and runs rh_init.
func (h *Host) newInstance(ctx context.Context, p *plugin, m *Manifest, kv *kvStore, wasm []byte) (*instance, error) {
	rt, compiled, err := h.compileChecked(ctx, wasm, m)
	if err != nil {
		return nil, err
	}
	baseCtx, cancel := context.WithCancel(context.Background())
	var instKV *kvStore
	if m.HasPermission("storage.kv") {
		instKV = kv
	}
	in := &instance{
		p:          p,
		pluginName: m.Name,
		kv:         instKV,
		host:       h,
		rt:         rt,
		timeout:    h.opts.CallTimeout,
		baseCtx:    baseCtx,
		cancel:     cancel,
		queue:      make(chan pendingEvent, h.opts.QueueSize),
		stopCh:     make(chan struct{}),
	}
	fail := func(err error) (*instance, error) {
		in.closeRuntime()
		return nil, err
	}
	if err := in.linkHostModule(ctx, m); err != nil {
		return fail(fmt.Errorf("%w: link host module: %v", ErrModuleInvalid, err))
	}
	// Instantiate under invokeWithTimeout: a wasm start section is guest code too,
	// so it gets bounded host-call budgets, a wall-clock deadline, and panic recovery.
	initTimeout := h.opts.CallTimeout
	if initTimeout < time.Second {
		initTimeout = time.Second
	}
	var mod api.Module
	instErr := in.invokeWithTimeout(initTimeout, func(ictx context.Context) error {
		var err error
		mod, err = rt.InstantiateModule(ictx, compiled, wazero.NewModuleConfig().WithName("guest").WithStartFunctions())
		return err
	})
	if instErr != nil {
		if strings.Contains(instErr.Error(), "deadline") || strings.Contains(instErr.Error(), "panic:") {
			return fail(fmt.Errorf("%w: start section: %v", ErrCrashed, instErr))
		}
		return fail(fmt.Errorf("%w: instantiate: %v", ErrModuleInvalid, instErr))
	}
	in.afterCall()
	in.mod = mod
	in.alloc = mod.ExportedFunction("rh_alloc")
	in.onEvent = mod.ExportedFunction("rh_on_event")
	in.initFn = mod.ExportedFunction("rh_init")
	i32 := api.ValueTypeI32
	for _, chk := range []error{
		checkSignature(in.alloc, "rh_alloc", []api.ValueType{i32}, []api.ValueType{i32}),
		checkSignature(in.onEvent, "rh_on_event", []api.ValueType{i32, i32, i32}, []api.ValueType{i32}),
		checkSignature(in.initFn, "rh_init", nil, []api.ValueType{i32}),
	} {
		if chk != nil {
			return fail(chk)
		}
	}
	if in.onEvent != nil && (in.alloc == nil || mod.Memory() == nil) {
		return fail(fmt.Errorf("%w: rh_on_event requires exported memory and rh_alloc", ErrModuleInvalid))
	}
	if in.initFn != nil {
		err := in.invokeWithTimeout(initTimeout, func(ctx context.Context) error {
			res, err := in.initFn.Call(ctx)
			if err != nil {
				return err
			}
			if int32(res[0]) != 0 {
				return fmt.Errorf("rh_init returned %d", int32(res[0]))
			}
			return nil
		})
		if err != nil {
			return fail(fmt.Errorf("%w: rh_init: %v", ErrCrashed, err))
		}
		in.afterCall()
	}
	return in, nil
}

// linkHostModule instantiates the "rushhush" host module exposing only the imports
// granted by the manifest permissions.
func (in *instance) linkHostModule(ctx context.Context, m *Manifest) error {
	b := in.rt.NewHostModuleBuilder(HostModule)
	b.NewFunctionBuilder().WithFunc(in.hostLog).Export("log")
	if m.HasPermission("storage.kv") {
		b.NewFunctionBuilder().WithFunc(in.hostKVGet).Export("kv_get")
		b.NewFunctionBuilder().WithFunc(in.hostKVSet).Export("kv_set")
		b.NewFunctionBuilder().WithFunc(in.hostKVDelete).Export("kv_delete")
	}
	if m.HasPermission("message.send") {
		b.NewFunctionBuilder().WithFunc(in.hostMessageSend).Export("message_send")
	}
	if allowsDeclarativeUI(m) {
		b.NewFunctionBuilder().WithFunc(in.hostUIPublish).Export("ui_publish")
		b.NewFunctionBuilder().WithFunc(in.hostUIClear).Export("ui_clear")
	}
	_, err := b.Instantiate(ctx)
	return err
}

func (in *instance) invoke(f func(ctx context.Context) error) error {
	return in.invokeWithTimeout(in.timeout, f)
}

// invokeWithTimeout runs guest code under the call mutex and a deadline, converting
// panics into errors. Any error means the module can no longer be trusted.
func (in *instance) invokeWithTimeout(timeout time.Duration, f func(ctx context.Context) error) (err error) {
	in.callMu.Lock()
	defer in.callMu.Unlock()
	in.logBudget = maxLogsPerCall
	in.sendBudget = maxSendsPerCall
	in.outbox = in.outbox[:0]
	ctx, cancel := context.WithTimeout(in.baseCtx, timeout)
	defer cancel()
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	err = f(ctx)
	if err != nil && ctx.Err() == context.DeadlineExceeded {
		err = fmt.Errorf("call exceeded %v deadline: %w", timeout, err)
	}
	return err
}

// afterCall flushes side effects produced by a successful guest call (outside of
// guest execution).
func (in *instance) afterCall() {
	in.callMu.Lock()
	out := append([]outgoingMessage(nil), in.outbox...)
	in.outbox = in.outbox[:0]
	in.callMu.Unlock()
	if in.kv != nil {
		if err := in.kv.flush(); err != nil {
			in.host.logf("[plugin:%s] kv flush failed: %v", in.p.id, err)
		}
	}
	if len(out) == 0 {
		return
	}
	msgr := in.host.opts.Messenger
	if msgr == nil {
		return
	}
	for _, msg := range out {
		ctx, cancel := context.WithTimeout(in.baseCtx, 5*time.Second)
		err := safeSend(ctx, msgr, in.p.id, in.pluginName, msg)
		cancel()
		if err != nil {
			in.host.logf("[plugin:%s] message_send to %s failed: %v", in.p.id, msg.channelID, err)
		}
	}
}

func safeSend(ctx context.Context, m Messenger, id, name string, msg outgoingMessage) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("messenger panic: %v", r)
		}
	}()
	return m.SendPluginMessage(ctx, id, name, msg.channelID, msg.content)
}

func (in *instance) deliver(ev pendingEvent) error {
	err := in.invoke(func(ctx context.Context) error {
		res, err := in.alloc.Call(ctx, uint64(len(ev.payload)))
		if err != nil {
			return err
		}
		ptr := uint32(res[0])
		if !in.mod.Memory().Write(ptr, ev.payload) {
			return fmt.Errorf("rh_alloc returned out-of-bounds buffer %d (+%d)", ptr, len(ev.payload))
		}
		if _, err := in.onEvent.Call(ctx, uint64(ev.kind), uint64(ptr), uint64(len(ev.payload))); err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	in.afterCall()
	return nil
}

func (in *instance) start() {
	in.wg.Add(1)
	go in.loop()
}

func (in *instance) loop() {
	defer in.wg.Done()
	for {
		select {
		case <-in.stopCh:
			return
		case ev := <-in.queue:
			if err := in.deliver(ev); err != nil {
				in.host.crashed(in, err)
				return
			}
		}
	}
}

// enqueue never blocks; it reports false when the queue is full or stopped.
func (in *instance) enqueue(ev pendingEvent) bool {
	select {
	case <-in.stopCh:
		return false
	default:
	}
	select {
	case in.queue <- ev:
		return true
	default:
		return false
	}
}

// closeRuntime aborts any in-flight call and releases the wazero runtime. Safe to call
// from any goroutine, any number of times.
func (in *instance) closeRuntime() {
	in.once.Do(func() {
		close(in.stopCh)
		in.cancel()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = in.rt.Close(ctx)
	})
}

// shutdown stops the worker and closes the runtime. Must not be called from the
// worker goroutine.
func (in *instance) shutdown() {
	in.closeRuntime()
	in.wg.Wait()
	if in.kv != nil {
		_ = in.kv.flush()
	}
}

// ---- host imports ----------------------------------------------------------

func readGuest(m api.Module, ptr, n, max uint32) ([]byte, bool) {
	if n > max {
		return nil, false
	}
	mem := m.Memory()
	if mem == nil {
		return nil, false
	}
	view, ok := mem.Read(ptr, n)
	if !ok {
		return nil, false
	}
	return append([]byte(nil), view...), true
}

func (in *instance) hostLog(_ context.Context, m api.Module, level, ptr, n uint32) {
	if in.logBudget <= 0 {
		return
	}
	in.logBudget--
	if n > maxLogBytes {
		n = maxLogBytes
	}
	b, ok := readGuest(m, ptr, n, maxLogBytes)
	if !ok {
		return
	}
	lv := "info"
	switch level {
	case 0:
		lv = "debug"
	case 2:
		lv = "warn"
	case 3:
		lv = "error"
	}
	in.host.logf("[plugin:%s] %s: %s", in.p.id, lv, strings.ToValidUTF8(string(b), "\uFFFD"))
}

func (in *instance) hostKVGet(_ context.Context, m api.Module, kptr, klen, vptr, vcap uint32) int32 {
	if in.kv == nil {
		return -2
	}
	key, ok := readGuest(m, kptr, klen, kvMaxKeyBytes)
	if !ok || len(key) == 0 {
		return -2
	}
	v, found := in.kv.get(string(key))
	if !found {
		return -1
	}
	if uint32(len(v)) <= vcap && len(v) > 0 {
		if !m.Memory().Write(vptr, v) {
			return -2
		}
	}
	return int32(len(v))
}

func (in *instance) hostKVSet(_ context.Context, m api.Module, kptr, klen, vptr, vlen uint32) int32 {
	if in.kv == nil {
		return -2
	}
	key, ok := readGuest(m, kptr, klen, kvMaxKeyBytes)
	if !ok || len(key) == 0 {
		return -2
	}
	if vlen > kvMaxValueBytes {
		return -3
	}
	val, ok := readGuest(m, vptr, vlen, kvMaxValueBytes)
	if !ok {
		return -2
	}
	if err := in.kv.set(string(key), val); err != nil {
		return -3
	}
	return 0
}

func (in *instance) hostKVDelete(_ context.Context, m api.Module, kptr, klen uint32) int32 {
	if in.kv == nil {
		return -2
	}
	key, ok := readGuest(m, kptr, klen, kvMaxKeyBytes)
	if !ok || len(key) == 0 {
		return -2
	}
	if !in.kv.delete(string(key)) {
		return -1
	}
	return 0
}

func (in *instance) hostMessageSend(_ context.Context, m api.Module, cptr, clen, tptr, tlen uint32) int32 {
	ch, ok := readGuest(m, cptr, clen, maxChannelIDBytes)
	if !ok || len(ch) == 0 || !utf8.Valid(ch) {
		return -2
	}
	text, ok := readGuest(m, tptr, tlen, maxMessageBytes)
	if !ok || len(text) == 0 || !utf8.Valid(text) {
		return -2
	}
	if in.sendBudget <= 0 {
		return -3
	}
	if in.host.opts.Messenger == nil {
		return -4
	}
	in.sendBudget--
	in.outbox = append(in.outbox, outgoingMessage{channelID: string(ch), content: string(text)})
	return 0
}

// hostUIPublish is a server-side no-op stub for cross-platform declarative UI
// plugins. It validates guest memory bounds and UTF-8 without rendering.
func (in *instance) hostUIPublish(_ context.Context, m api.Module, sptr, slen, nptr, nlen uint32) int32 {
	slot, ok := readGuest(m, sptr, slen, maxSlotBytes)
	if !ok || len(slot) == 0 || !utf8.Valid(slot) {
		return -2
	}
	nodes, ok := readGuest(m, nptr, nlen, maxUIJSONBytes)
	if !ok || len(nodes) == 0 || !utf8.Valid(nodes) {
		return -2
	}
	return 0
}

// hostUIClear is a server-side no-op stub for cross-platform declarative UI
// plugins. slen == 0 clears all slots and succeeds; non-zero ranges are
// bounds- and UTF-8-checked.
func (in *instance) hostUIClear(_ context.Context, m api.Module, sptr, slen uint32) int32 {
	if slen == 0 {
		return 0
	}
	slot, ok := readGuest(m, sptr, slen, maxSlotBytes)
	if !ok || !utf8.Valid(slot) {
		return -2
	}
	return 0
}
