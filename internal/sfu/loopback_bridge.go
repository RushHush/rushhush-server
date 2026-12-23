package sfu

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/rtp"
)

const (
	// LoopbackMagic identifies RushHush loopback media frames on the UDP injection socket.
	LoopbackMagic = "RHLP"
	// LoopbackVersion is the wire format version for loopback media frames.
	LoopbackVersion byte = 1
	// LoopbackSessionIDBytes is the raw length of a session ID in the UDP frame header.
	LoopbackSessionIDBytes = 16
	// LoopbackSessionTokenBytes is the raw length of a per-session secret token in the UDP frame header.
	LoopbackSessionTokenBytes = 32
	// LoopbackHeaderBytes is the total fixed prefix before the RFC 3550 RTP bytes:
	//   [0..4)   magic "RHLP"
	//   [4]      version (0x01)
	//   [5]      flags (0x00)
	//   [6..22)  sessionId (16 raw bytes)
	//   [22..54) sessionToken (32 raw bytes)
	LoopbackHeaderBytes = 4 + 1 + 1 + LoopbackSessionIDBytes + LoopbackSessionTokenBytes
	// MinRTPHeaderBytes is the minimum size of an RFC 3550 RTP packet header.
	MinRTPHeaderBytes = 12

	// DefaultLoopbackMaxPacketBytes caps accepted UDP loopback datagrams.
	DefaultLoopbackMaxPacketBytes = 1500
	// DefaultLoopbackSessionTTL tears down idle sessions that stop sending media or heartbeats.
	DefaultLoopbackSessionTTL = 30 * time.Second
	// DefaultLoopbackMaxSessions caps concurrent virtual sources attached through one bridge.
	DefaultLoopbackMaxSessions = 32
	// DefaultControlMaxBodyBytes caps JSON control request body size.
	DefaultControlMaxBodyBytes = 4096

	loopbackControlBindAddr = "127.0.0.1:0"
	loopbackMediaBindAddr   = "127.0.0.1:0"
)

var (
	botSourceIDPattern = regexp.MustCompile(`^bot:[a-z0-9][a-z0-9_-]{0,63}$`)
	channelIDPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	loopbackIPv4       = net.IPv4(127, 0, 0, 1)
)

// LoopbackBridgeConfig configures a LoopbackMediaBridge.
// Both HTTP control and UDP media listeners are hardcoded to 127.0.0.1:0 so the bridge
// can never be bound to a non-loopback interface.
type LoopbackBridgeConfig struct {
	// Token is the bearer token required for HTTP control endpoints.
	// If empty, a cryptographically random 256-bit (32-byte, 64-hex-char) token is generated.
	Token string
	// SessionTTL controls automatic teardown when a session receives neither valid RTP nor heartbeat.
	SessionTTL time.Duration
	// SweepInterval controls how often expired sessions are reaped.
	SweepInterval time.Duration
	// MaxSessions caps concurrent attached virtual sources.
	MaxSessions int
	// MaxPacketBytes caps accepted UDP datagram length (header + RTP).
	MaxPacketBytes int
	// OnAttach is invoked (without bridge locks held) after a virtual source is registered.
	OnAttach func(channelID, sourceUserID string)
	// OnDetach is invoked (without bridge locks held) after a session is torn down.
	// reason is one of "detached", "expired", "source_closed", or "bridge_closed".
	OnDetach func(channelID, sourceUserID, reason string)
}

// LoopbackSessionInfo is a read-only summary of an active loopback session (never exposes sessionToken).
type LoopbackSessionInfo struct {
	SessionID        string `json:"sessionId"`
	ChannelID        string `json:"channelId"`
	SourceUserID     string `json:"sourceUserId"`
	CreatedAtMs      int64  `json:"createdAtMs"`
	LastSeenMs       int64  `json:"lastSeenMs"`
	PacketsForwarded uint64 `json:"packetsForwarded"`
	BytesForwarded   uint64 `json:"bytesForwarded"`
}

// LoopbackBridgeStats reports counters useful for diagnostics and security verification.
type LoopbackBridgeStats struct {
	RejectedNonLoopback  uint64
	RejectedUnauthorized uint64
	RejectedOversized    uint64
	RejectedMalformed    uint64
	PacketsForwarded     uint64
	BytesForwarded       uint64
}

type loopbackSession struct {
	id        [LoopbackSessionIDBytes]byte
	idHex     string
	token     [LoopbackSessionTokenBytes]byte
	channelID string
	sourceID  string
	track     *VirtualAudioTrack
	createdAt time.Time

	lastSeenNano     atomic.Int64
	packetsForwarded atomic.Uint64
	bytesForwarded   atomic.Uint64
	closed           atomic.Bool
}

func (s *loopbackSession) info() LoopbackSessionInfo {
	return LoopbackSessionInfo{
		SessionID:        s.idHex,
		ChannelID:        s.channelID,
		SourceUserID:     s.sourceID,
		CreatedAtMs:      s.createdAt.UnixMilli(),
		LastSeenMs:       time.Unix(0, s.lastSeenNano.Load()).UnixMilli(),
		PacketsForwarded: s.packetsForwarded.Load(),
		BytesForwarded:   s.bytesForwarded.Load(),
	}
}

// LoopbackMediaBridge exposes a strictly loopback-only (127.0.0.1) authenticated HTTP/JSON
// control server and UDP RTP injection socket for server sidecar plugins (e.g. rushhush.music-bot).
type LoopbackMediaBridge struct {
	sfu            *SFU
	cfg            LoopbackBridgeConfig
	token          string
	tokenBytes     []byte
	httpListener   net.Listener
	httpServer     *http.Server
	udpConn        *net.UDPConn
	controlAddr    string
	mediaAddr      string
	mediaUDPAddr   *net.UDPAddr

	mu       sync.RWMutex
	sessions map[[LoopbackSessionIDBytes]byte]*loopbackSession
	byHex    map[string]*loopbackSession
	bySource map[string]*loopbackSession // channelID + "\x00" + sourceUserID

	rejectedNonLoopback  atomic.Uint64
	rejectedUnauthorized atomic.Uint64
	rejectedOversized    atomic.Uint64
	rejectedMalformed    atomic.Uint64
	packetsForwarded     atomic.Uint64
	bytesForwarded       atomic.Uint64

	stopCh    chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
}

// ValidateBotSourceID checks that sourceUserID matches "bot:<id>" where <id> is 1..64 chars
// of lowercase ASCII letters, digits, '-' or '_', starting with a letter or digit.
func ValidateBotSourceID(sourceUserID string) error {
	if !botSourceIDPattern.MatchString(sourceUserID) {
		return fmt.Errorf("invalid bot sourceUserId %q: expected bot:<id> matching %s", sourceUserID, botSourceIDPattern.String())
	}
	return nil
}

// ValidateChannelID checks that channelID is non-empty and safe for signaling/map keys.
func ValidateChannelID(channelID string) error {
	if !channelIDPattern.MatchString(channelID) {
		return fmt.Errorf("invalid channelId %q", channelID)
	}
	return nil
}

// EncodeLoopbackRTPFrame builds an authenticated UDP datagram accepted by LoopbackMediaBridge.
func EncodeLoopbackRTPFrame(sessionID [LoopbackSessionIDBytes]byte, sessionToken [LoopbackSessionTokenBytes]byte, rtpBytes []byte) []byte {
	frame := make([]byte, LoopbackHeaderBytes+len(rtpBytes))
	copy(frame[0:4], LoopbackMagic)
	frame[4] = LoopbackVersion
	frame[5] = 0
	copy(frame[6:22], sessionID[:])
	copy(frame[22:54], sessionToken[:])
	copy(frame[54:], rtpBytes)
	return frame
}

// NewLoopbackMediaBridge starts a loopback-only HTTP/JSON control endpoint and UDP RTP
// injection socket bound strictly to 127.0.0.1:0.
func NewLoopbackMediaBridge(engine *SFU, cfg LoopbackBridgeConfig) (*LoopbackMediaBridge, error) {
	if engine == nil {
		return nil, errors.New("sfu: engine is required")
	}

	if cfg.Token == "" {
		var raw [32]byte
		if _, err := rand.Read(raw[:]); err != nil {
			return nil, fmt.Errorf("sfu: generate loopback bearer token: %w", err)
		}
		cfg.Token = hex.EncodeToString(raw[:])
	} else if len(cfg.Token) < 32 {
		return nil, errors.New("sfu: loopback bearer token must be at least 32 characters")
	}
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = DefaultLoopbackSessionTTL
	}
	if cfg.SweepInterval <= 0 {
		cfg.SweepInterval = cfg.SessionTTL / 4
		if cfg.SweepInterval > 5*time.Second {
			cfg.SweepInterval = 5 * time.Second
		}
		if cfg.SweepInterval < 25*time.Millisecond {
			cfg.SweepInterval = 25 * time.Millisecond
		}
	}
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = DefaultLoopbackMaxSessions
	}
	if cfg.MaxPacketBytes <= 0 {
		cfg.MaxPacketBytes = DefaultLoopbackMaxPacketBytes
	}
	if cfg.MaxPacketBytes < LoopbackHeaderBytes+MinRTPHeaderBytes {
		return nil, fmt.Errorf("sfu: MaxPacketBytes must be >= %d", LoopbackHeaderBytes+MinRTPHeaderBytes)
	}

	tcpLn, err := net.Listen("tcp4", loopbackControlBindAddr)
	if err != nil {
		return nil, fmt.Errorf("sfu: bind loopback control listener: %w", err)
	}
	if !isStrictLoopbackIPv4(tcpLn.Addr().(*net.TCPAddr).IP) {
		_ = tcpLn.Close()
		return nil, fmt.Errorf("sfu: control listener bound to non-loopback addr %s", tcpLn.Addr())
	}

	udpAddr, err := net.ResolveUDPAddr("udp4", loopbackMediaBindAddr)
	if err != nil {
		_ = tcpLn.Close()
		return nil, fmt.Errorf("sfu: resolve loopback udp addr: %w", err)
	}
	udpConn, err := net.ListenUDP("udp4", udpAddr)
	if err != nil {
		_ = tcpLn.Close()
		return nil, fmt.Errorf("sfu: bind loopback udp socket: %w", err)
	}
	localUDP := udpConn.LocalAddr().(*net.UDPAddr)
	if !isStrictLoopbackIPv4(localUDP.IP) {
		_ = tcpLn.Close()
		_ = udpConn.Close()
		return nil, fmt.Errorf("sfu: udp socket bound to non-loopback addr %s", localUDP)
	}

	b := &LoopbackMediaBridge{
		sfu:            engine,
		cfg:            cfg,
		token:          cfg.Token,
		tokenBytes:     []byte(cfg.Token),
		httpListener:   tcpLn,
		udpConn:        udpConn,
		controlAddr:    tcpLn.Addr().String(),
		mediaAddr:      localUDP.String(),
		mediaUDPAddr:   localUDP,
		sessions:       make(map[[LoopbackSessionIDBytes]byte]*loopbackSession),
		byHex:          make(map[string]*loopbackSession),
		bySource:       make(map[string]*loopbackSession),
		stopCh:         make(chan struct{}),
	}

	b.httpServer = &http.Server{
		Handler:           b.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8192,
	}

	b.wg.Add(3)
	go func() {
		defer b.wg.Done()
		_ = b.httpServer.Serve(tcpLn)
	}()
	go func() {
		defer b.wg.Done()
		b.udpLoop()
	}()
	go func() {
		defer b.wg.Done()
		b.sweepLoop()
	}()

	return b, nil
}

// ControlAddr returns the bound TCP address (always 127.0.0.1:<port>).
func (b *LoopbackMediaBridge) ControlAddr() string { return b.controlAddr }

// ControlURL returns the base HTTP URL (always http://127.0.0.1:<port>).
func (b *LoopbackMediaBridge) ControlURL() string { return "http://" + b.controlAddr }

// MediaAddr returns the bound UDP address (always 127.0.0.1:<port>).
func (b *LoopbackMediaBridge) MediaAddr() string { return b.mediaAddr }

// MediaUDPAddr returns a copy of the bound UDP address.
func (b *LoopbackMediaBridge) MediaUDPAddr() *net.UDPAddr {
	cp := *b.mediaUDPAddr
	cp.IP = append(net.IP(nil), b.mediaUDPAddr.IP...)
	return &cp
}

// Token returns the bearer token required by the HTTP control endpoints.
func (b *LoopbackMediaBridge) Token() string { return b.token }

// Stats returns a snapshot of bridge counters.
func (b *LoopbackMediaBridge) Stats() LoopbackBridgeStats {
	return LoopbackBridgeStats{
		RejectedNonLoopback:  b.rejectedNonLoopback.Load(),
		RejectedUnauthorized: b.rejectedUnauthorized.Load(),
		RejectedOversized:    b.rejectedOversized.Load(),
		RejectedMalformed:    b.rejectedMalformed.Load(),
		PacketsForwarded:     b.packetsForwarded.Load(),
		BytesForwarded:       b.bytesForwarded.Load(),
	}
}

// ActiveSessions returns a sorted snapshot of active loopback sessions.
func (b *LoopbackMediaBridge) ActiveSessions() []LoopbackSessionInfo {
	b.mu.RLock()
	out := make([]LoopbackSessionInfo, 0, len(b.sessions))
	for _, s := range b.sessions {
		if !s.closed.Load() {
			out = append(out, s.info())
		}
	}
	b.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool { return out[i].SessionID < out[j].SessionID })
	return out
}

// Handler returns the HTTP handler with strict loopback, host, and constant-time bearer auth guards.
func (b *LoopbackMediaBridge) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/health", b.handleHealth)
	mux.HandleFunc("GET /v1/sessions", b.handleListSessions)
	mux.HandleFunc("POST /v1/sessions", b.handleAttachSession)
	mux.HandleFunc("POST /v1/sessions/{sessionId}/heartbeat", b.handleHeartbeat)
	mux.HandleFunc("DELETE /v1/sessions/{sessionId}", b.handleDetachSession)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !b.checkLoopbackHTTP(r) {
			b.rejectedNonLoopback.Add(1)
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "loopback_only"})
			return
		}
		if !b.checkBearerAuth(r) {
			b.rejectedUnauthorized.Add(1)
			w.Header().Set("WWW-Authenticate", `Bearer realm="rushhush-loopback"`)
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized"})
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// Close shuts down the HTTP control server, UDP media socket, sweep loop, and tears down
// every active virtual source session. It is idempotent.
func (b *LoopbackMediaBridge) Close() error {
	var closeErr error
	b.closeOnce.Do(func() {
		close(b.stopCh)

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		if err := b.httpServer.Shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
			closeErr = err
		}
		cancel()

		if err := b.udpConn.Close(); err != nil && !errors.Is(err, net.ErrClosed) && closeErr == nil {
			closeErr = err
		}

		b.mu.Lock()
		all := make([]*loopbackSession, 0, len(b.sessions))
		for _, s := range b.sessions {
			all = append(all, s)
		}
		b.sessions = make(map[[LoopbackSessionIDBytes]byte]*loopbackSession)
		b.byHex = make(map[string]*loopbackSession)
		b.bySource = make(map[string]*loopbackSession)
		b.mu.Unlock()

		for _, s := range all {
			b.teardownSessionLockedRemoved(s, "bridge_closed")
		}

		b.wg.Wait()
	})
	return closeErr
}

func (b *LoopbackMediaBridge) checkLoopbackHTTP(r *http.Request) bool {
	ip := parseRemoteIP(r.RemoteAddr)
	if !isStrictLoopbackIPv4(ip) {
		return false
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return host == "127.0.0.1"
}

func (b *LoopbackMediaBridge) checkBearerAuth(r *http.Request) bool {
	auth := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if len(auth) <= len(prefix) || !strings.EqualFold(auth[:len(prefix)], prefix) {
		return false
	}
	provided := []byte(auth[len(prefix):])
	if len(provided) != len(b.tokenBytes) {
		return false
	}
	return subtle.ConstantTimeCompare(provided, b.tokenBytes) == 1
}

func (b *LoopbackMediaBridge) handleHealth(w http.ResponseWriter, _ *http.Request) {
	b.mu.RLock()
	count := len(b.sessions)
	b.mu.RUnlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"mediaAddr":      b.mediaAddr,
		"sessions":       count,
		"maxSessions":    b.cfg.MaxSessions,
		"maxPacketBytes": b.cfg.MaxPacketBytes,
		"headerMagic":    LoopbackMagic,
		"headerVersion":  LoopbackVersion,
		"headerBytes":    LoopbackHeaderBytes,
		"ttlMs":          b.cfg.SessionTTL.Milliseconds(),
	})
}

func (b *LoopbackMediaBridge) handleListSessions(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"sessions": b.ActiveSessions()})
}

func (b *LoopbackMediaBridge) handleAttachSession(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, DefaultControlMaxBodyBytes)
	var req struct {
		ChannelID    string `json:"channelId"`
		SourceUserID string `json:"sourceUserId"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_json", "message": err.Error()})
		return
	}
	if err := ValidateChannelID(req.ChannelID); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_channel_id", "message": err.Error()})
		return
	}
	if err := ValidateBotSourceID(req.SourceUserID); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_source_user_id", "message": err.Error()})
		return
	}

	sourceKey := req.ChannelID + "\x00" + req.SourceUserID
	b.mu.Lock()
	if len(b.sessions) >= b.cfg.MaxSessions {
		b.mu.Unlock()
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "max_sessions_reached"})
		return
	}
	if _, exists := b.bySource[sourceKey]; exists {
		b.mu.Unlock()
		writeJSON(w, http.StatusConflict, map[string]any{"error": "session_already_exists"})
		return
	}
	b.mu.Unlock()

	track, err := b.sfu.RegisterVirtualAudioSource(req.ChannelID, req.SourceUserID)
	if err != nil {
		status := http.StatusInternalServerError
		code := "register_failed"
		if errors.Is(err, ErrVirtualSourceExists) {
			status = http.StatusConflict
			code = "virtual_source_exists"
		}
		writeJSON(w, status, map[string]any{"error": code, "message": err.Error()})
		return
	}

	var sid [LoopbackSessionIDBytes]byte
	var tok [LoopbackSessionTokenBytes]byte
	if _, err := rand.Read(sid[:]); err != nil {
		b.sfu.UnregisterVirtualAudioSource(req.ChannelID, req.SourceUserID)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "rand_failed"})
		return
	}
	if _, err := rand.Read(tok[:]); err != nil {
		b.sfu.UnregisterVirtualAudioSource(req.ChannelID, req.SourceUserID)
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "rand_failed"})
		return
	}

	now := time.Now()
	sess := &loopbackSession{
		id:        sid,
		idHex:     hex.EncodeToString(sid[:]),
		token:     tok,
		channelID: req.ChannelID,
		sourceID:  req.SourceUserID,
		track:     track,
		createdAt: now,
	}
	sess.lastSeenNano.Store(now.UnixNano())

	b.mu.Lock()
	select {
	case <-b.stopCh:
		b.mu.Unlock()
		track.Close()
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "bridge_closing"})
		return
	default:
	}
	if len(b.sessions) >= b.cfg.MaxSessions {
		b.mu.Unlock()
		track.Close()
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "max_sessions_reached"})
		return
	}
	if _, exists := b.bySource[sourceKey]; exists {
		b.mu.Unlock()
		track.Close()
		writeJSON(w, http.StatusConflict, map[string]any{"error": "session_already_exists"})
		return
	}
	b.sessions[sid] = sess
	b.byHex[sess.idHex] = sess
	b.bySource[sourceKey] = sess
	b.mu.Unlock()

	if b.cfg.OnAttach != nil {
		b.cfg.OnAttach(sess.channelID, sess.sourceID)
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"sessionId":      sess.idHex,
		"sessionToken":   hex.EncodeToString(tok[:]),
		"channelId":      sess.channelID,
		"sourceUserId":   sess.sourceID,
		"mediaAddr":      b.mediaAddr,
		"headerMagic":    LoopbackMagic,
		"headerVersion":  LoopbackVersion,
		"headerBytes":    LoopbackHeaderBytes,
		"maxPacketBytes": b.cfg.MaxPacketBytes,
		"ttlMs":          b.cfg.SessionTTL.Milliseconds(),
	})
}

func (b *LoopbackMediaBridge) handleHeartbeat(w http.ResponseWriter, r *http.Request) {
	sidHex := r.PathValue("sessionId")
	b.mu.RLock()
	sess := b.byHex[sidHex]
	b.mu.RUnlock()
	if sess == nil || sess.closed.Load() {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "session_not_found"})
		return
	}
	if sess.track.Closed() {
		b.removeAndTeardown(sess, "source_closed")
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "session_not_found"})
		return
	}
	sess.lastSeenNano.Store(time.Now().UnixNano())
	writeJSON(w, http.StatusOK, map[string]any{
		"sessionId":   sess.idHex,
		"expiresInMs": b.cfg.SessionTTL.Milliseconds(),
	})
}

func (b *LoopbackMediaBridge) handleDetachSession(w http.ResponseWriter, r *http.Request) {
	sidHex := r.PathValue("sessionId")
	b.mu.RLock()
	sess := b.byHex[sidHex]
	b.mu.RUnlock()
	if sess == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "session_not_found"})
		return
	}
	if !b.removeAndTeardown(sess, "detached") {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "session_not_found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"detached":  true,
		"sessionId": sidHex,
	})
}

func (b *LoopbackMediaBridge) udpLoop() {
	// Size the read buffer to the maximum IPv4 UDP datagram size (65536) rather than
	// MaxPacketBytes+1 so Windows Winsock does not discard oversized datagrams with
	// WSAEMSGSIZE before we can count and drop them explicitly.
	bufSize := b.cfg.MaxPacketBytes + 1
	if bufSize < 65536 {
		bufSize = 65536
	}
	buf := make([]byte, bufSize)
	for {
		n, src, err := b.udpConn.ReadFromUDP(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if n >= len(buf) {
				b.rejectedOversized.Add(1)
				continue
			}
			select {
			case <-b.stopCh:
				return
			default:
				continue
			}
		}
		var srcIP net.IP
		if src != nil {
			srcIP = src.IP
		}
		b.processUDPFrame(srcIP, buf[:n])
	}
}

func (b *LoopbackMediaBridge) processUDPFrame(srcIP net.IP, raw []byte) bool {
	if !isStrictLoopbackIPv4(srcIP) {
		b.rejectedNonLoopback.Add(1)
		return false
	}
	if len(raw) > b.cfg.MaxPacketBytes {
		b.rejectedOversized.Add(1)
		return false
	}
	if len(raw) < LoopbackHeaderBytes+MinRTPHeaderBytes {
		b.rejectedMalformed.Add(1)
		return false
	}
	if string(raw[0:4]) != LoopbackMagic || raw[4] != LoopbackVersion || raw[5] != 0 {
		b.rejectedMalformed.Add(1)
		return false
	}

	var sid [LoopbackSessionIDBytes]byte
	copy(sid[:], raw[6:22])
	tok := raw[22:54]

	b.mu.RLock()
	sess := b.sessions[sid]
	b.mu.RUnlock()
	if sess == nil || sess.closed.Load() {
		b.rejectedUnauthorized.Add(1)
		return false
	}
	if subtle.ConstantTimeCompare(tok, sess.token[:]) != 1 {
		b.rejectedUnauthorized.Add(1)
		return false
	}

	rtpBytes := raw[LoopbackHeaderBytes:]
	var pkt rtp.Packet
	if err := pkt.Unmarshal(rtpBytes); err != nil {
		b.rejectedMalformed.Add(1)
		return false
	}
	if pkt.Header.Version != 2 || len(pkt.Payload) == 0 || len(pkt.Payload) > MaxVirtualAudioPayloadBytes {
		b.rejectedMalformed.Add(1)
		return false
	}
	if pkt.Header.PayloadType < 96 || pkt.Header.PayloadType > 127 {
		b.rejectedMalformed.Add(1)
		return false
	}

	// Copy payload so the reusable UDP read buffer is never retained by downstream writers.
	payloadCopy := make([]byte, len(pkt.Payload))
	copy(payloadCopy, pkt.Payload)
	pkt.Payload = payloadCopy

	if err := sess.track.WriteOpusRTP(&pkt); err != nil {
		if errors.Is(err, ErrVirtualSourceClosed) {
			b.removeAndTeardown(sess, "source_closed")
		} else {
			b.rejectedMalformed.Add(1)
		}
		return false
	}

	sess.lastSeenNano.Store(time.Now().UnixNano())
	sess.packetsForwarded.Add(1)
	sess.bytesForwarded.Add(uint64(len(payloadCopy)))
	b.packetsForwarded.Add(1)
	b.bytesForwarded.Add(uint64(len(payloadCopy)))
	return true
}

func (b *LoopbackMediaBridge) sweepLoop() {
	ticker := time.NewTicker(b.cfg.SweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-b.stopCh:
			return
		case now := <-ticker.C:
			cutoff := now.Add(-b.cfg.SessionTTL).UnixNano()
			var expired []*loopbackSession
			var closedTracks []*loopbackSession
			b.mu.RLock()
			for _, s := range b.sessions {
				if s.track.Closed() {
					closedTracks = append(closedTracks, s)
				} else if s.lastSeenNano.Load() < cutoff {
					expired = append(expired, s)
				}
			}
			b.mu.RUnlock()
			for _, s := range closedTracks {
				b.removeAndTeardown(s, "source_closed")
			}
			for _, s := range expired {
				b.removeAndTeardown(s, "expired")
			}
		}
	}
}

func (b *LoopbackMediaBridge) removeAndTeardown(sess *loopbackSession, reason string) bool {
	b.mu.Lock()
	cur, ok := b.sessions[sess.id]
	if !ok || cur != sess {
		b.mu.Unlock()
		return false
	}
	delete(b.sessions, sess.id)
	delete(b.byHex, sess.idHex)
	delete(b.bySource, sess.channelID+"\x00"+sess.sourceID)
	b.mu.Unlock()

	b.teardownSessionLockedRemoved(sess, reason)
	return true
}

func (b *LoopbackMediaBridge) teardownSessionLockedRemoved(sess *loopbackSession, reason string) {
	if !sess.closed.CompareAndSwap(false, true) {
		return
	}
	sess.track.Close()
	if b.cfg.OnDetach != nil {
		b.cfg.OnDetach(sess.channelID, sess.sourceID, reason)
	}
}

func parseRemoteIP(remoteAddr string) net.IP {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	return net.ParseIP(host)
}

func isStrictLoopbackIPv4(ip net.IP) bool {
	if ip == nil {
		return false
	}
	v4 := ip.To4()
	return v4 != nil && v4.Equal(loopbackIPv4)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
