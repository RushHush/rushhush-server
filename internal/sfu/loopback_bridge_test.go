package sfu

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/rtp"
	"github.com/pion/webrtc/v4"
)

type testSubscriber struct {
	pc        *webrtc.PeerConnection
	engine    *SFU
	channelID string
	userID    string

	mu        sync.Mutex
	counts    map[string]*atomic.Int64
	streamIDs map[string]string
}

func newTestSFUWithSubscriber(t *testing.T, channelID, userID string) (*SFU, *testSubscriber, func() []string) {
	t.Helper()

	type sigMsg struct {
		userID    string
		eventType string
		payload   map[string]any
	}

	var (
		sub       *testSubscriber
		msgs      = make(chan sigMsg, 256)
		spkMu     sync.Mutex
		spkEvents [][]string
	)

	engine, err := New(
		Config{UDPPort: 0},
		func(uid, eventType string, payload any) {
			msgs <- sigMsg{userID: uid, eventType: eventType, payload: payload.(map[string]any)}
		},
		func(chID, eventType string, payload any) {
			if eventType == "sfu.speakers" && chID == channelID {
				m := payload.(map[string]any)
				if raw, ok := m["speakerIds"].([]string); ok {
					cp := append([]string(nil), raw...)
					spkMu.Lock()
					spkEvents = append(spkEvents, cp)
					spkMu.Unlock()
				}
			}
		},
	)
	if err != nil {
		t.Fatalf("new sfu: %v", err)
	}

	pc, err := webrtc.NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		_ = engine.Close()
		t.Fatalf("new client pc: %v", err)
	}
	if _, err := pc.AddTransceiverFromKind(webrtc.RTPCodecTypeAudio, webrtc.RTPTransceiverInit{
		Direction: webrtc.RTPTransceiverDirectionRecvonly,
	}); err != nil {
		_ = pc.Close()
		_ = engine.Close()
		t.Fatalf("add audio transceiver: %v", err)
	}

	sub = &testSubscriber{
		pc:        pc,
		engine:    engine,
		channelID: channelID,
		userID:    userID,
		counts:    make(map[string]*atomic.Int64),
		streamIDs: make(map[string]string),
	}

	pc.OnTrack(func(remote *webrtc.TrackRemote, _ *webrtc.RTPReceiver) {
		trackID := remote.ID()
		streamID := remote.StreamID()
		sub.mu.Lock()
		sub.streamIDs[trackID] = streamID
		cnt := sub.counts[trackID]
		if cnt == nil {
			cnt = &atomic.Int64{}
			sub.counts[trackID] = cnt
		}
		sub.mu.Unlock()
		go func() {
			for {
				if _, _, rErr := remote.ReadRTP(); rErr != nil {
					return
				}
				cnt.Add(1)
			}
		}()
	})
	pc.OnICECandidate(func(c *webrtc.ICECandidate) {
		if c != nil {
			_ = engine.HandleCandidate(channelID, userID, c.ToJSON())
		}
	})

	stopRelay := make(chan struct{})
	go func() {
		for {
			select {
			case <-stopRelay:
				return
			case m := <-msgs:
				if m.userID != userID {
					continue
				}
				switch m.eventType {
				case "sfu.answer":
					_ = pc.SetRemoteDescription(webrtc.SessionDescription{
						Type: webrtc.SDPTypeAnswer,
						SDP:  m.payload["sdp"].(string),
					})
				case "sfu.offer":
					if err := pc.SetRemoteDescription(webrtc.SessionDescription{
						Type: webrtc.SDPTypeOffer,
						SDP:  m.payload["sdp"].(string),
					}); err != nil {
						continue
					}
					ans, err := pc.CreateAnswer(nil)
					if err != nil {
						continue
					}
					if err := pc.SetLocalDescription(ans); err != nil {
						continue
					}
					_ = engine.HandleAnswer(channelID, userID, ans.SDP)
				case "sfu.candidate":
					cand := m.payload["candidate"].(webrtc.ICECandidateInit)
					_ = pc.AddICECandidate(cand)
				}
			}
		}
	}()

	t.Cleanup(func() {
		close(stopRelay)
		_ = pc.Close()
		_ = engine.Close()
	})

	lastSpeakers := func() []string {
		spkMu.Lock()
		defer spkMu.Unlock()
		if len(spkEvents) == 0 {
			return nil
		}
		return append([]string(nil), spkEvents[len(spkEvents)-1]...)
	}

	return engine, sub, lastSpeakers
}

func (s *testSubscriber) connect(t *testing.T) {
	t.Helper()
	offer, err := s.pc.CreateOffer(nil)
	if err != nil {
		t.Fatalf("create offer: %v", err)
	}
	if err := s.pc.SetLocalDescription(offer); err != nil {
		t.Fatalf("set local offer: %v", err)
	}
	if err := s.engine.HandleOffer(s.channelID, s.userID, offer.SDP); err != nil {
		t.Fatalf("handle offer: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if s.pc.ConnectionState() == webrtc.PeerConnectionStateConnected {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("subscriber %s did not connect, state=%s", s.userID, s.pc.ConnectionState())
}

func (s *testSubscriber) packetCount(trackID string) int64 {
	s.mu.Lock()
	cnt := s.counts[trackID]
	s.mu.Unlock()
	if cnt == nil {
		return 0
	}
	return cnt.Load()
}

func (s *testSubscriber) streamID(trackID string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	id, ok := s.streamIDs[trackID]
	return id, ok
}

func waitForCondition(t *testing.T, timeout time.Duration, desc string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func mustBuildOpusRTP(t *testing.T, seq uint16, ts uint32, payload []byte) []byte {
	t.Helper()
	pkt := &rtp.Packet{
		Header: rtp.Header{
			Version:        2,
			PayloadType:    111,
			SequenceNumber: seq,
			Timestamp:      ts,
			SSRC:           0x12345678,
		},
		Payload: payload,
	}
	raw, err := pkt.Marshal()
	if err != nil {
		t.Fatalf("marshal rtp: %v", err)
	}
	return raw
}

func TestVirtualAudioSourceFanoutToRealSubscriber(t *testing.T) {
	const ch = "ch_virt"
	engine, alice, lastSpeakers := newTestSFUWithSubscriber(t, ch, "alice")

	// Register bot:music BEFORE alice joins.
	bot1, err := engine.RegisterVirtualAudioSource(ch, "bot:music")
	if err != nil {
		t.Fatalf("register bot:music: %v", err)
	}
	if bot1.Key() != (TrackKey{SourceUserID: "bot:music", StreamKind: StreamKindAudio}) {
		t.Fatalf("unexpected key: %+v", bot1.Key())
	}
	if !engine.HasVirtualSource(ch, "bot:music") || engine.VirtualSourceCount(ch) != 1 {
		t.Fatalf("expected virtual source registered")
	}

	// Duplicate registration fails cleanly.
	if _, err := engine.RegisterVirtualAudioSource(ch, "bot:music"); !errors.Is(err, ErrVirtualSourceExists) {
		t.Fatalf("expected ErrVirtualSourceExists, got %v", err)
	}

	// Real peer cannot hijack an active virtual source ID.
	if err := engine.HandleOffer(ch, "bot:music", "v=0"); err == nil {
		t.Fatalf("expected HandleOffer collision with virtual source to fail")
	}

	alice.connect(t)

	// Virtual source cannot hijack an active real peer ID.
	if _, err := engine.RegisterVirtualAudioSource(ch, "alice"); err == nil {
		t.Fatalf("expected RegisterVirtualAudioSource collision with real peer to fail")
	}

	// Inject audio via WriteOpusSample.
	stop1 := make(chan struct{})
	go func() {
		ticker := time.NewTicker(20 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-stop1:
				return
			case <-ticker.C:
				_ = bot1.WriteOpusSample([]byte{0xf8, 0xff, 0xfe, 0x11, 0x22, 0x33}, 0)
			}
		}
	}()
	defer close(stop1)

	waitForCondition(t, 5*time.Second, "alice receives bot:music RTP", func() bool {
		return alice.packetCount("audio-bot:music") >= 3
	})
	if sid, ok := alice.streamID("audio-bot:music"); !ok || sid != "bot:music" {
		t.Fatalf("expected streamID bot:music, got %q (ok=%v)", sid, ok)
	}

	// Active speaker loop should report bot:music.
	waitForCondition(t, 2*time.Second, "sfu.speakers includes bot:music", func() bool {
		for _, id := range lastSpeakers() {
			if id == "bot:music" {
				return true
			}
		}
		return false
	})

	// Server mute stops forwarding for virtual source.
	engine.SetServerMuted(ch, "bot:music", true)
	time.Sleep(80 * time.Millisecond)
	mutedCount := alice.packetCount("audio-bot:music")
	time.Sleep(180 * time.Millisecond)
	if alice.packetCount("audio-bot:music") > mutedCount {
		t.Fatalf("expected no RTP while server-muted (before=%d after=%d)", mutedCount, alice.packetCount("audio-bot:music"))
	}
	engine.SetServerMuted(ch, "bot:music", false)
	waitForCondition(t, 3*time.Second, "alice resumes receiving after unmute", func() bool {
		return alice.packetCount("audio-bot:music") >= mutedCount+3
	})

	// Register bot:music2 AFTER alice is already connected (renegotiation path) and use WriteOpusRTP with extension.
	bot2, err := engine.RegisterVirtualAudioSource(ch, "bot:music2")
	if err != nil {
		t.Fatalf("register bot:music2: %v", err)
	}
	pkt := &rtp.Packet{
		Header: rtp.Header{
			Version:          2,
			PayloadType:      111,
			SequenceNumber:   1,
			Timestamp:        960,
			SSRC:             0xabcdef01,
			ExtensionProfile: 0xbede,
		},
		Payload: []byte{0xf8, 0xff, 0xfe, 0xaa, 0xbb, 0xcc},
	}
	if err := pkt.SetExtension(1, []byte{0x10}); err != nil {
		t.Fatalf("set rtp extension: %v", err)
	}
	stop2 := make(chan struct{})
	go func() {
		ticker := time.NewTicker(20 * time.Millisecond)
		defer ticker.Stop()
		var seq uint16 = 1
		var ts uint32 = 960
		for {
			select {
			case <-stop2:
				return
			case <-ticker.C:
				in := *pkt
				in.Header.SequenceNumber = seq
				in.Header.Timestamp = ts
				seq++
				ts += 960
				_ = bot2.WriteOpusRTP(&in)
				if !in.Header.Extension || len(in.Header.Extensions) != 1 {
					t.Errorf("WriteOpusRTP mutated caller packet header extensions")
					return
				}
			}
		}
	}()
	defer close(stop2)

	waitForCondition(t, 5*time.Second, "alice receives bot:music2 RTP", func() bool {
		return alice.packetCount("audio-bot:music2") >= 3
	})
	if sid, ok := alice.streamID("audio-bot:music2"); !ok || sid != "bot:music2" {
		t.Fatalf("expected streamID bot:music2, got %q (ok=%v)", sid, ok)
	}

	// Unregister bot:music (idempotent) and verify writes return ErrVirtualSourceClosed.
	engine.UnregisterVirtualAudioSource(ch, "bot:music")
	engine.UnregisterVirtualAudioSource(ch, "bot:music")
	bot1.Close()
	if engine.HasVirtualSource(ch, "bot:music") {
		t.Fatalf("expected bot:music removed")
	}
	if err := bot1.WriteOpusSample([]byte{0xf8, 0xff, 0xfe, 0x01}, 960); !errors.Is(err, ErrVirtualSourceClosed) {
		t.Fatalf("expected ErrVirtualSourceClosed after unregister, got %v", err)
	}
	if err := bot1.WriteOpusRTP(pkt); !errors.Is(err, ErrVirtualSourceClosed) {
		t.Fatalf("expected ErrVirtualSourceClosed after unregister, got %v", err)
	}

	// Remove alice while bot:music2 is still active; room retains virtual source until unregistered.
	engine.RemovePeer(ch, "alice")
	if engine.RoomPeerCount(ch) != 0 || engine.VirtualSourceCount(ch) != 1 {
		t.Fatalf("expected 0 peers and 1 virtual source, got peers=%d virt=%d",
			engine.RoomPeerCount(ch), engine.VirtualSourceCount(ch))
	}
	engine.UnregisterVirtualAudioSource(ch, "bot:music2")
	if engine.VirtualSourceCount(ch) != 0 {
		t.Fatalf("expected 0 virtual sources after final unregister")
	}
}

func TestLoopbackBridgeAuthAndNonLoopbackGuards(t *testing.T) {
	engine, err := New(Config{UDPPort: 0}, func(string, string, any) {}, func(string, string, any) {})
	if err != nil {
		t.Fatalf("new sfu: %v", err)
	}
	defer func() { _ = engine.Close() }()

	bridge, err := NewLoopbackMediaBridge(engine, LoopbackBridgeConfig{})
	if err != nil {
		t.Fatalf("new bridge: %v", err)
	}
	defer func() { _ = bridge.Close() }()

	if !strings.HasPrefix(bridge.ControlAddr(), "127.0.0.1:") {
		t.Fatalf("control listener must bind 127.0.0.1, got %s", bridge.ControlAddr())
	}
	if !strings.HasPrefix(bridge.MediaAddr(), "127.0.0.1:") {
		t.Fatalf("udp listener must bind 127.0.0.1, got %s", bridge.MediaAddr())
	}
	if len(bridge.Token()) != 64 {
		t.Fatalf("expected 256-bit (64 hex char) token, got len=%d", len(bridge.Token()))
	}

	// Validate source & channel ID validators.
	for _, good := range []string{"bot:music", "bot:music-1", "bot:radio_01", "bot:0"} {
		if err := ValidateBotSourceID(good); err != nil {
			t.Fatalf("expected %q valid, got %v", good, err)
		}
	}
	for _, bad := range []string{"", "alice", "usr_123", "bot:", "bot:UPPER", "bot:-bad", "bot:a/b", "bot:a b"} {
		if err := ValidateBotSourceID(bad); err == nil {
			t.Fatalf("expected %q invalid", bad)
		}
	}
	for _, badCh := range []string{"", "ch with space", "../etc", "ch/1"} {
		if err := ValidateChannelID(badCh); err == nil {
			t.Fatalf("expected channel %q invalid", badCh)
		}
	}

	handler := bridge.Handler()

	// Unauthorized HTTP requests rejected with 401.
	for _, tc := range []struct {
		name string
		auth string
	}{
		{"missing", ""},
		{"wrong_scheme", "Basic " + bridge.Token()},
		{"wrong_token", "Bearer " + strings.Repeat("0", 64)},
		{"short_token", "Bearer deadbeef"},
	} {
		req := httptest.NewRequest(http.MethodGet, bridge.ControlURL()+"/v1/health", nil)
		req.RemoteAddr = "127.0.0.1:50000"
		if tc.auth != "" {
			req.Header.Set("Authorization", tc.auth)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s: expected 401, got %d", tc.name, rec.Code)
		}
	}

	// Non-loopback remote addr and forged Host rejected with 403.
	for _, tc := range []struct {
		name       string
		remoteAddr string
		host       string
	}{
		{"lan_ip", "192.168.1.50:12345", bridge.ControlAddr()},
		{"ipv6_loopback", "[::1]:12345", bridge.ControlAddr()},
		{"other_127", "127.0.0.2:12345", bridge.ControlAddr()},
		{"evil_host", "127.0.0.1:12345", "evil.example.com:8080"},
	} {
		req := httptest.NewRequest(http.MethodGet, bridge.ControlURL()+"/v1/health", nil)
		req.RemoteAddr = tc.remoteAddr
		req.Host = tc.host
		req.Header.Set("Authorization", "Bearer "+bridge.Token())
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s: expected 403, got %d", tc.name, rec.Code)
		}
	}

	// Invalid attach payloads rejected with 400.
	for _, body := range []string{
		`{"channelId":"ch_1","sourceUserId":"usr_notbot"}`,
		`{"channelId":"bad channel","sourceUserId":"bot:music"}`,
		`{"channelId":"ch_1","sourceUserId":"bot:music","extra":true}`,
	} {
		req, _ := http.NewRequest(http.MethodPost, bridge.ControlURL()+"/v1/sessions", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+bridge.Token())
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("http post: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("body=%s expected 400, got %d", body, resp.StatusCode)
		}
	}

	// Attach one valid session for UDP guard tests.
	sess := attachSession(t, bridge, "ch_guard", "bot:guard")
	sidBytes := mustDecodeHex16(t, sess.SessionID)
	tokBytes := mustDecodeHex32(t, sess.SessionToken)
	goodRTP := mustBuildOpusRTP(t, 1, 960, []byte{0xf8, 0xff, 0xfe, 0x01, 0x02})

	// Non-loopback UDP frames rejected.
	validFrame := EncodeLoopbackRTPFrame(sidBytes, tokBytes, goodRTP)
	for _, ip := range []net.IP{net.ParseIP("10.0.0.5"), net.ParseIP("::1"), net.ParseIP("127.0.0.2")} {
		if bridge.processUDPFrame(ip, validFrame) {
			t.Fatalf("expected non-loopback IP %s rejected", ip)
		}
	}

	// Oversized UDP frame rejected.
	oversized := make([]byte, DefaultLoopbackMaxPacketBytes+1)
	copy(oversized, validFrame)
	if bridge.processUDPFrame(net.IPv4(127, 0, 0, 1), oversized) {
		t.Fatalf("expected oversized frame rejected")
	}

	// Unauthorized UDP frames (bad session ID, wrong token) rejected.
	var badSID [16]byte
	badSID[0] = 0x99
	if bridge.processUDPFrame(net.IPv4(127, 0, 0, 1), EncodeLoopbackRTPFrame(badSID, tokBytes, goodRTP)) {
		t.Fatalf("expected unknown sessionId rejected")
	}
	var badTok [32]byte
	if bridge.processUDPFrame(net.IPv4(127, 0, 0, 1), EncodeLoopbackRTPFrame(sidBytes, badTok, goodRTP)) {
		t.Fatalf("expected bad sessionToken rejected")
	}

	// Malformed frames (short, bad magic, bad version, bad flags, PT=0, empty payload) rejected.
	if bridge.processUDPFrame(net.IPv4(127, 0, 0, 1), validFrame[:20]) {
		t.Fatalf("expected short frame rejected")
	}
	badMagic := append([]byte(nil), validFrame...)
	badMagic[0] = 'X'
	if bridge.processUDPFrame(net.IPv4(127, 0, 0, 1), badMagic) {
		t.Fatalf("expected bad magic rejected")
	}
	badVer := append([]byte(nil), validFrame...)
	badVer[4] = 99
	if bridge.processUDPFrame(net.IPv4(127, 0, 0, 1), badVer) {
		t.Fatalf("expected bad version rejected")
	}
	badFlags := append([]byte(nil), validFrame...)
	badFlags[5] = 1
	if bridge.processUDPFrame(net.IPv4(127, 0, 0, 1), badFlags) {
		t.Fatalf("expected bad flags rejected")
	}
	pcmuRTP, _ := (&rtp.Packet{
		Header:  rtp.Header{Version: 2, PayloadType: 0, SequenceNumber: 1, Timestamp: 160, SSRC: 1},
		Payload: []byte{0x01, 0x02},
	}).Marshal()
	if bridge.processUDPFrame(net.IPv4(127, 0, 0, 1), EncodeLoopbackRTPFrame(sidBytes, tokBytes, pcmuRTP)) {
		t.Fatalf("expected non-dynamic PT rejected")
	}
	emptyPayloadRTP, _ := (&rtp.Packet{
		Header: rtp.Header{Version: 2, PayloadType: 111, SequenceNumber: 1, Timestamp: 960, SSRC: 1},
	}).Marshal()
	if bridge.processUDPFrame(net.IPv4(127, 0, 0, 1), EncodeLoopbackRTPFrame(sidBytes, tokBytes, emptyPayloadRTP)) {
		t.Fatalf("expected empty RTP payload rejected")
	}

	stats := bridge.Stats()
	if stats.RejectedNonLoopback < 3 || stats.RejectedUnauthorized < 2 || stats.RejectedOversized < 1 || stats.RejectedMalformed < 6 {
		t.Fatalf("unexpected rejection counters: %+v", stats)
	}
}

func TestLoopbackBridgeEndToEndRealSFUFanout(t *testing.T) {
	const ch = "ch_lb"
	engine, listener, _ := newTestSFUWithSubscriber(t, ch, "listener")

	var (
		evMu     sync.Mutex
		attached []string
		detached []string
	)
	bridge, err := NewLoopbackMediaBridge(engine, LoopbackBridgeConfig{
		OnAttach: func(channelID, sourceUserID string) {
			evMu.Lock()
			attached = append(attached, channelID+"/"+sourceUserID)
			evMu.Unlock()
		},
		OnDetach: func(channelID, sourceUserID, reason string) {
			evMu.Lock()
			detached = append(detached, channelID+"/"+sourceUserID+":"+reason)
			evMu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("new bridge: %v", err)
	}
	defer func() { _ = bridge.Close() }()

	listener.connect(t)

	// Attach bot:music via HTTP control API.
	sess := attachSession(t, bridge, ch, "bot:music")
	if sess.MediaAddr != bridge.MediaAddr() || sess.HeaderMagic != LoopbackMagic || sess.HeaderBytes != LoopbackHeaderBytes {
		t.Fatalf("unexpected attach response: %+v", sess)
	}

	// Duplicate attach returns 409.
	dupBody := `{"channelId":"ch_lb","sourceUserId":"bot:music"}`
	dupReq, _ := http.NewRequest(http.MethodPost, bridge.ControlURL()+"/v1/sessions", strings.NewReader(dupBody))
	dupReq.Header.Set("Authorization", "Bearer "+bridge.Token())
	dupResp, err := http.DefaultClient.Do(dupReq)
	if err != nil {
		t.Fatalf("dup attach: %v", err)
	}
	_ = dupResp.Body.Close()
	if dupResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate attach, got %d", dupResp.StatusCode)
	}

	// Send real UDP frames from 127.0.0.1.
	sidBytes := mustDecodeHex16(t, sess.SessionID)
	tokBytes := mustDecodeHex32(t, sess.SessionToken)
	udpClient, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, bridge.MediaUDPAddr())
	if err != nil {
		t.Fatalf("dial udp: %v", err)
	}
	defer func() { _ = udpClient.Close() }()

	stopSend := make(chan struct{})
	go func() {
		ticker := time.NewTicker(20 * time.Millisecond)
		defer ticker.Stop()
		var seq uint16 = 1
		var ts uint32 = 960
		for {
			select {
			case <-stopSend:
				return
			case <-ticker.C:
				rawRTP := mustBuildOpusRTP(t, seq, ts, []byte{0xf8, 0xff, 0xfe, 0xde, 0xad, 0xbe, 0xef})
				frame := EncodeLoopbackRTPFrame(sidBytes, tokBytes, rawRTP)
				_, _ = udpClient.Write(frame)
				seq++
				ts += 960
			}
		}
	}()
	defer close(stopSend)

	waitForCondition(t, 5*time.Second, "listener receives bot:music via UDP loopback", func() bool {
		return listener.packetCount("audio-bot:music") >= 3
	})
	if sid, ok := listener.streamID("audio-bot:music"); !ok || sid != "bot:music" {
		t.Fatalf("expected streamID bot:music, got %q (ok=%v)", sid, ok)
	}

	// Verify real oversized UDP datagram is rejected.
	big := make([]byte, DefaultLoopbackMaxPacketBytes+32)
	_, _ = udpClient.Write(big)
	waitForCondition(t, 2*time.Second, "oversized UDP counter incremented", func() bool {
		return bridge.Stats().RejectedOversized >= 1
	})

	// List sessions must not leak sessionToken.
	listReq, _ := http.NewRequest(http.MethodGet, bridge.ControlURL()+"/v1/sessions", nil)
	listReq.Header.Set("Authorization", "Bearer "+bridge.Token())
	listResp, err := http.DefaultClient.Do(listReq)
	if err != nil {
		t.Fatalf("list sessions: %v", err)
	}
	rawList, _ := io.ReadAll(listResp.Body)
	_ = listResp.Body.Close()
	if listResp.StatusCode != http.StatusOK {
		t.Fatalf("list sessions status=%d", listResp.StatusCode)
	}
	if strings.Contains(string(rawList), sess.SessionToken) {
		t.Fatalf("GET /v1/sessions leaked sessionToken")
	}

	// Heartbeat succeeds.
	hbReq, _ := http.NewRequest(http.MethodPost, bridge.ControlURL()+"/v1/sessions/"+sess.SessionID+"/heartbeat", nil)
	hbReq.Header.Set("Authorization", "Bearer "+bridge.Token())
	hbResp, err := http.DefaultClient.Do(hbReq)
	if err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	_ = hbResp.Body.Close()
	if hbResp.StatusCode != http.StatusOK {
		t.Fatalf("heartbeat status=%d", hbResp.StatusCode)
	}

	// Detach via DELETE.
	delReq, _ := http.NewRequest(http.MethodDelete, bridge.ControlURL()+"/v1/sessions/"+sess.SessionID, nil)
	delReq.Header.Set("Authorization", "Bearer "+bridge.Token())
	delResp, err := http.DefaultClient.Do(delReq)
	if err != nil {
		t.Fatalf("detach: %v", err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusOK {
		t.Fatalf("detach status=%d", delResp.StatusCode)
	}
	if engine.HasVirtualSource(ch, "bot:music") {
		t.Fatalf("expected bot:music unregistered after DELETE")
	}

	// Second DELETE returns 404.
	delReq2, _ := http.NewRequest(http.MethodDelete, bridge.ControlURL()+"/v1/sessions/"+sess.SessionID, nil)
	delReq2.Header.Set("Authorization", "Bearer "+bridge.Token())
	delResp2, err := http.DefaultClient.Do(delReq2)
	if err != nil {
		t.Fatalf("detach 2: %v", err)
	}
	_ = delResp2.Body.Close()
	if delResp2.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 on second DELETE, got %d", delResp2.StatusCode)
	}

	evMu.Lock()
	defer evMu.Unlock()
	if len(attached) != 1 || attached[0] != ch+"/bot:music" {
		t.Fatalf("unexpected OnAttach events: %v", attached)
	}
	if len(detached) != 1 || detached[0] != ch+"/bot:music:detached" {
		t.Fatalf("unexpected OnDetach events: %v", detached)
	}
}

func TestLoopbackBridgeTTLExpiryAndCloseCleanup(t *testing.T) {
	engine, err := New(Config{UDPPort: 0}, func(string, string, any) {}, func(string, string, any) {})
	if err != nil {
		t.Fatalf("new sfu: %v", err)
	}
	defer func() { _ = engine.Close() }()

	var (
		mu       sync.Mutex
		detached []string
	)
	bridge, err := NewLoopbackMediaBridge(engine, LoopbackBridgeConfig{
		SessionTTL:    120 * time.Millisecond,
		SweepInterval: 25 * time.Millisecond,
		OnDetach: func(channelID, sourceUserID, reason string) {
			mu.Lock()
			detached = append(detached, channelID+"/"+sourceUserID+":"+reason)
			mu.Unlock()
		},
	})
	if err != nil {
		t.Fatalf("new bridge: %v", err)
	}

	sess := attachSession(t, bridge, "ch_ttl", "bot:ttl")

	// Heartbeat keeps session alive beyond initial TTL.
	for i := 0; i < 3; i++ {
		time.Sleep(60 * time.Millisecond)
		req, _ := http.NewRequest(http.MethodPost, bridge.ControlURL()+"/v1/sessions/"+sess.SessionID+"/heartbeat", nil)
		req.Header.Set("Authorization", "Bearer "+bridge.Token())
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("heartbeat %d: %v", i, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("expected heartbeat %d to keep session alive, got %d", i, resp.StatusCode)
		}
	}

	// Stop heartbeats; session expires automatically.
	waitForCondition(t, 2*time.Second, "TTL expiry tears down bot:ttl", func() bool {
		return !engine.HasVirtualSource("ch_ttl", "bot:ttl") && len(bridge.ActiveSessions()) == 0
	})

	// External SFU unregister tears down session on next frame or sweep.
	sessExt := attachSession(t, bridge, "ch_ext", "bot:ext")
	engine.UnregisterVirtualAudioSource("ch_ext", "bot:ext")
	waitForCondition(t, 2*time.Second, "external unregister tears down bot:ext", func() bool {
		return len(bridge.ActiveSessions()) == 0 && sessExt.SessionID != ""
	})

	// Bridge Close tears down active sessions cleanly and is idempotent.
	_ = attachSession(t, bridge, "ch_close", "bot:close")
	if err := bridge.Close(); err != nil {
		t.Fatalf("close bridge: %v", err)
	}
	if err := bridge.Close(); err != nil {
		t.Fatalf("second close bridge: %v", err)
	}
	if engine.VirtualSourceCount("ch_close") != 0 {
		t.Fatalf("expected virtual source cleaned on bridge close")
	}

	mu.Lock()
	defer mu.Unlock()
	joined := strings.Join(detached, ",")
	for _, want := range []string{"ch_ttl/bot:ttl:expired", "ch_ext/bot:ext:source_closed", "ch_close/bot:close:bridge_closed"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected %q in OnDetach events %v", want, detached)
		}
	}
}

type attachResp struct {
	SessionID      string `json:"sessionId"`
	SessionToken   string `json:"sessionToken"`
	ChannelID      string `json:"channelId"`
	SourceUserID   string `json:"sourceUserId"`
	MediaAddr      string `json:"mediaAddr"`
	HeaderMagic    string `json:"headerMagic"`
	HeaderVersion  byte   `json:"headerVersion"`
	HeaderBytes    int    `json:"headerBytes"`
	MaxPacketBytes int    `json:"maxPacketBytes"`
	TTLMs          int64  `json:"ttlMs"`
}

func attachSession(t *testing.T, bridge *LoopbackMediaBridge, channelID, sourceUserID string) attachResp {
	t.Helper()
	payload, _ := json.Marshal(map[string]string{
		"channelId":    channelID,
		"sourceUserId": sourceUserID,
	})
	req, _ := http.NewRequest(http.MethodPost, bridge.ControlURL()+"/v1/sessions", bytes.NewReader(payload))
	req.Header.Set("Authorization", "Bearer "+bridge.Token())
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("attach %s/%s: %v", channelID, sourceUserID, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("attach %s/%s status=%d body=%s", channelID, sourceUserID, resp.StatusCode, string(b))
	}
	var out attachResp
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode attach resp: %v", err)
	}
	return out
}

func mustDecodeHex16(t *testing.T, s string) [16]byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 16 {
		t.Fatalf("invalid 16-byte hex %q: err=%v len=%d", s, err, len(b))
	}
	var out [16]byte
	copy(out[:], b)
	return out
}

func mustDecodeHex32(t *testing.T, s string) [32]byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		t.Fatalf("invalid 32-byte hex %q: err=%v len=%d", s, err, len(b))
	}
	var out [32]byte
	copy(out[:], b)
	return out
}
