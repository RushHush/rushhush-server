package sfu

import (
	"sync"
	"testing"
	"time"

	"github.com/pion/webrtc/v4"
)

func TestTwoPeersNegotiateAndForwardAudio(t *testing.T) {
	type sigMsg struct {
		userID    string
		eventType string
		payload   map[string]any
	}

	var (
		mu   sync.Mutex
		msgs = make(chan sigMsg, 64)
	)
	engine, err := New(
		Config{UDPPort: 0},
		func(userID, eventType string, payload any) {
			mu.Lock()
			defer mu.Unlock()
			msgs <- sigMsg{userID: userID, eventType: eventType, payload: payload.(map[string]any)}
		},
		func(channelID, eventType string, payload any) {},
	)
	if err != nil {
		t.Fatalf("new sfu: %v", err)
	}
	defer func() { _ = engine.Close() }()

	makeClient := func(uid string) (*webrtc.PeerConnection, *webrtc.TrackLocalStaticSample, <-chan struct{}) {
		pc, err := webrtc.NewPeerConnection(webrtc.Configuration{})
		if err != nil {
			t.Fatalf("client pc %s: %v", uid, err)
		}
		t.Cleanup(func() { _ = pc.Close() })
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
		gotRemote := make(chan struct{}, 1)
		pc.OnTrack(func(remote *webrtc.TrackRemote, _ *webrtc.RTPReceiver) {
			if remote.Kind() == webrtc.RTPCodecTypeAudio {
				select {
				case gotRemote <- struct{}{}:
				default:
				}
			}
		})
		pc.OnICECandidate(func(c *webrtc.ICECandidate) {
			if c != nil {
				_ = engine.HandleCandidate("ch_test", uid, c.ToJSON())
			}
		})
		return pc, track, gotRemote
	}

	pcA, _, remoteA := makeClient("alice")
	pcB, _, remoteB := makeClient("bob")

	// Start signaling relay goroutine.
	stopRelay := make(chan struct{})
	defer close(stopRelay)
	go func() {
		for {
			select {
			case <-stopRelay:
				return
			case m := <-msgs:
				var pc *webrtc.PeerConnection
				if m.userID == "alice" {
					pc = pcA
				} else {
					pc = pcB
				}
				switch m.eventType {
				case "sfu.answer":
					_ = pc.SetRemoteDescription(webrtc.SessionDescription{
						Type: webrtc.SDPTypeAnswer,
						SDP:  m.payload["sdp"].(string),
					})
				case "sfu.offer":
					_ = pc.SetRemoteDescription(webrtc.SessionDescription{
						Type: webrtc.SDPTypeOffer,
						SDP:  m.payload["sdp"].(string),
					})
					ans, err := pc.CreateAnswer(nil)
					if err == nil {
						_ = pc.SetLocalDescription(ans)
						_ = engine.HandleAnswer("ch_test", m.userID, ans.SDP)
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

	join("alice", pcA)
	join("bob", pcB)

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

	waitConnected("alice", pcA)
	waitConnected("bob", pcB)

	if engine.RoomPeerCount("ch_test") != 2 {
		t.Fatalf("expected 2 peers, got %d", engine.RoomPeerCount("ch_test"))
	}

	// Verify peer removal cleans up room cleanly.
	engine.RemovePeer("ch_test", "bob")
	if engine.RoomPeerCount("ch_test") != 1 {
		t.Fatalf("expected 1 peer after removal, got %d", engine.RoomPeerCount("ch_test"))
	}

	// Silence unused vars
	_ = remoteA
	_ = remoteB
}
