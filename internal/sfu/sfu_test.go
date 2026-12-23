package sfu

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pion/webrtc/v4"
	"github.com/pion/webrtc/v4/pkg/media"
)

func TestTwoPeersNegotiateAndForwardAudio(t *testing.T) {
	type sigMsg struct {
		userID    string
		eventType string
		payload   map[string]any
	}

	var (
		mu      sync.RWMutex
		clients = map[string]*webrtc.PeerConnection{}
		msgs    = make(chan sigMsg, 128)
	)
	engine, err := New(
		Config{UDPPort: 0},
		func(userID, eventType string, payload any) {
			msgs <- sigMsg{userID: userID, eventType: eventType, payload: payload.(map[string]any)}
		},
		func(channelID, eventType string, payload any) {},
	)
	if err != nil {
		t.Fatalf("new sfu: %v", err)
	}
	defer func() { _ = engine.Close() }()

	makeClient := func(uid string) (*webrtc.PeerConnection, *webrtc.TrackLocalStaticSample, *atomic.Int64) {
		pc, err := webrtc.NewPeerConnection(webrtc.Configuration{})
		if err != nil {
			t.Fatalf("client pc %s: %v", uid, err)
		}
		track, err := webrtc.NewTrackLocalStaticSample(
			webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeOpus, ClockRate: 48000, Channels: 2},
			"mic-"+uid,
			"stream-"+uid,
		)
		if err != nil {
			t.Fatalf("client track %s: %v", uid, err)
		}
		if _, err := pc.AddTrack(track); err != nil {
			t.Fatalf("client addtrack %s: %v", uid, err)
		}
		var recvCount atomic.Int64
		pc.OnTrack(func(remote *webrtc.TrackRemote, _ *webrtc.RTPReceiver) {
			if remote.Kind() != webrtc.RTPCodecTypeAudio {
				return
			}
			go func() {
				for {
					if _, _, rErr := remote.ReadRTP(); rErr != nil {
						return
					}
					recvCount.Add(1)
				}
			}()
		})
		pc.OnICECandidate(func(c *webrtc.ICECandidate) {
			if c != nil {
				_ = engine.HandleCandidate("ch_test", uid, c.ToJSON())
			}
		})
		mu.Lock()
		clients[uid] = pc
		mu.Unlock()
		return pc, track, &recvCount
	}

	stopRelay := make(chan struct{})
	defer close(stopRelay)
	go func() {
		for {
			select {
			case <-stopRelay:
				return
			case m := <-msgs:
				mu.RLock()
				pc := clients[m.userID]
				mu.RUnlock()
				if pc == nil {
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
					if err == nil {
						if err := pc.SetLocalDescription(ans); err == nil {
							_ = engine.HandleAnswer("ch_test", m.userID, ans.SDP)
						}
					}
				case "sfu.candidate":
					cand := m.payload["candidate"].(webrtc.ICECandidateInit)
					_ = pc.AddICECandidate(cand)
				}
			}
		}
	}()

	join := func(uid string, pc *webrtc.PeerConnection) {
		offer, err := pc.CreateOffer(nil)
		if err != nil {
			t.Fatalf("offer %s: %v", uid, err)
		}
		if err := pc.SetLocalDescription(offer); err != nil {
			t.Fatalf("set local %s: %v", uid, err)
		}
		if err := engine.HandleOffer("ch_test", uid, offer.SDP); err != nil {
			t.Fatalf("handle offer %s: %v", uid, err)
		}
	}

	waitConnected := func(uid string, pc *webrtc.PeerConnection) {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if pc.ConnectionState() == webrtc.PeerConnectionStateConnected {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("%s did not connect, state=%s", uid, pc.ConnectionState())
	}

	startSending := func(stop <-chan struct{}, track *webrtc.TrackLocalStaticSample) {
		go func() {
			ticker := time.NewTicker(20 * time.Millisecond)
			defer ticker.Stop()
			for {
				select {
				case <-stop:
					return
				case <-ticker.C:
					_ = track.WriteSample(media.Sample{
						Data:     []byte{0xf8, 0xff, 0xfe, 0x01, 0x02, 0x03},
						Duration: 20 * time.Millisecond,
					})
				}
			}
		}()
	}

	waitPackets := func(label string, count *atomic.Int64, min int64) {
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if count.Load() >= min {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("%s expected >= %d RTP packets, got %d", label, min, count.Load())
	}

	// 1. Alice joins FIRST and actively sends Opus RTP before Bob joins.
	stopAlice := make(chan struct{})
	defer close(stopAlice)
	pcA, trackA, recvA := makeClient("alice")
	defer func() { _ = pcA.Close() }()
	join("alice", pcA)
	waitConnected("alice", pcA)
	startSending(stopAlice, trackA)
	time.Sleep(150 * time.Millisecond)

	// 2. Bob joins SECOND and sends Opus RTP; verify BOTH directions receive forwarded packets.
	stopBob1 := make(chan struct{})
	pcB1, trackB1, recvB1 := makeClient("bob")
	join("bob", pcB1)
	waitConnected("bob", pcB1)
	startSending(stopBob1, trackB1)

	waitPackets("alice<-bob1", recvA, 3)
	waitPackets("bob1<-alice", recvB1, 3)

	if engine.RoomPeerCount("ch_test") != 2 {
		t.Fatalf("expected 2 peers, got %d", engine.RoomPeerCount("ch_test"))
	}

	// 3. Bob reconnects with a brand-new PeerConnection WITHOUT calling RemovePeer first.
	close(stopBob1)
	_ = pcB1.Close()
	stopBob2 := make(chan struct{})
	defer close(stopBob2)
	prevAliceCount := recvA.Load()
	pcB2, trackB2, recvB2 := makeClient("bob")
	defer func() { _ = pcB2.Close() }()
	join("bob", pcB2)
	waitConnected("bob-reconnect", pcB2)
	startSending(stopBob2, trackB2)

	waitPackets("alice<-bob2", recvA, prevAliceCount+3)
	waitPackets("bob2<-alice", recvB2, 3)

	// 4. Verify peer removal cleans up room cleanly.
	engine.RemovePeer("ch_test", "bob")
	if engine.RoomPeerCount("ch_test") != 1 {
		t.Fatalf("expected 1 peer after removal, got %d", engine.RoomPeerCount("ch_test"))
	}
}
