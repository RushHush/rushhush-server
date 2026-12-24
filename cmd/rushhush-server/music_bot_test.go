package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rushhush/rushhush-server/internal/config"
	"github.com/rushhush/rushhush-server/internal/protocol"
	"github.com/rushhush/rushhush-server/internal/sfu"
	"github.com/rushhush/rushhush-server/internal/store"
	"gopkg.in/yaml.v3"
)

func newTestSFU(t *testing.T) *sfu.SFU {
	t.Helper()
	engine, err := sfu.New(
		sfu.Config{UDPPort: 0},
		func(_, _ string, _ any) {},
		func(_, _ string, _ any) {},
	)
	if err != nil {
		t.Fatalf("sfu.New: %v", err)
	}
	t.Cleanup(func() { _ = engine.Close() })
	return engine
}

func TestMusicBotConfigDefaultsAndYAML(t *testing.T) {
	cfg := config.Default()
	if cfg.MusicBot.Enabled {
		t.Fatal("music_bot must be disabled by default")
	}
	if cfg.MusicBot.SourceUserID != "bot:music" {
		t.Fatalf("unexpected default source_user_id: %q", cfg.MusicBot.SourceUserID)
	}
	if cfg.MusicBot.MaxSessions != 8 {
		t.Fatalf("unexpected default max_sessions: %d", cfg.MusicBot.MaxSessions)
	}
	if cfg.MusicBot.MaxFileBytes != 64<<20 {
		t.Fatalf("unexpected default max_file_bytes: %d", cfg.MusicBot.MaxFileBytes)
	}

	raw := `
music_bot:
  enabled: true
  binary_path: /opt/bin/rushhush-plugin-music-bot
  source_user_id: bot:dj
  max_sessions: 4
  max_file_bytes: 1048576
  allow_local_dirs:
    - /srv/music
  ffmpeg_path: /usr/bin/ffmpeg
`
	var parsed config.Config
	parsed = config.Default()
	if err := yaml.Unmarshal([]byte(raw), &parsed); err != nil {
		t.Fatalf("yaml.Unmarshal: %v", err)
	}
	if !parsed.MusicBot.Enabled || parsed.MusicBot.SourceUserID != "bot:dj" || parsed.MusicBot.MaxSessions != 4 {
		t.Fatalf("unexpected parsed music_bot config: %+v", parsed.MusicBot)
	}
	if len(parsed.MusicBot.AllowLocalDirs) != 1 || parsed.MusicBot.AllowLocalDirs[0] != "/srv/music" {
		t.Fatalf("unexpected allow_local_dirs: %+v", parsed.MusicBot.AllowLocalDirs)
	}
	if parsed.MusicBot.FFmpegPath != "/usr/bin/ffmpeg" {
		t.Fatalf("unexpected ffmpeg_path: %q", parsed.MusicBot.FFmpegPath)
	}
}

func TestInitMusicBotDisabledAndValidation(t *testing.T) {
	cfg := config.Default()
	cfg.Server.DataDir = t.TempDir()
	cfg.Auth.JWTSecret = "test-jwt-secret-key-0123456789abcdef"
	cfg.EasyTier.ServerID = "stest1234567"

	srv, _, _ := newWiringTestServer(t, cfg)
	rt, err := initMusicBot(context.Background(), cfg, srv, nil)
	if err != nil {
		t.Fatalf("disabled initMusicBot error: %v", err)
	}
	if rt != nil {
		_ = rt.Close()
		t.Fatal("expected nil runtime when music_bot.enabled is false")
	}

	cfg.MusicBot.Enabled = true
	if _, err := initMusicBot(context.Background(), cfg, srv, nil); err == nil {
		t.Fatal("expected error when sfuEngine is nil")
	}

	sfuEngine := newTestSFU(t)
	cfg.MusicBot.SourceUserID = "not-a-bot"
	if _, err := initMusicBot(context.Background(), cfg, srv, sfuEngine); err == nil {
		t.Fatal("expected error for invalid source_user_id")
	}
}

func TestIsMusicBotCommand(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"/play https://example.com/a.opus", true},
		{"  /PLAY https://example.com/a.opus  ", true},
		{"/skip", true},
		{"/pause", true},
		{"/resume", true},
		{"/queue", true},
		{"/stop", true},
		{"/loop one", true},
		{"/playing", false},
		{"/stopped", false},
		{"/help", false},
		{"hello /play", false},
		{"", false},
	}
	for _, tc := range cases {
		if got := isMusicBotCommand(tc.in); got != tc.want {
			t.Errorf("isMusicBotCommand(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestMultiMessageHookFanoutAndBackwardsCompat(t *testing.T) {
	cfg := config.Default()
	cfg.Server.DataDir = t.TempDir()
	cfg.Auth.JWTSecret = "test-jwt-secret-key-0123456789abcdef"
	cfg.EasyTier.ServerID = "stest1234567"

	srv, st, tok := newWiringTestServer(t, cfg)
	ch, err := st.CreateChannel(store.ChannelRecord{Channel: protocol.Channel{Name: "hook-room", Kind: "text"}})
	if err != nil {
		t.Fatalf("CreateChannel: %v", err)
	}

	var mu sync.Mutex
	var legacy, sub1, sub2 []string
	srv.SetMessageHook(func(m protocol.Message) {
		mu.Lock()
		legacy = append(legacy, m.Content)
		mu.Unlock()
	})
	srv.AddMessageHook(func(m protocol.Message) {
		mu.Lock()
		sub1 = append(sub1, m.Content)
		mu.Unlock()
	})
	srv.AddMessageHook(func(m protocol.Message) {
		mu.Lock()
		sub2 = append(sub2, m.Content)
		mu.Unlock()
	})
	srv.AddMessageHook(nil) // no-op

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	postMsg := func(content string) {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"content": content})
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/channels/"+ch.ID+"/messages", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("post message: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("post message status=%d", resp.StatusCode)
		}
	}

	postMsg("first")
	// Clearing legacy SetMessageHook must NOT remove AddMessageHook subscribers.
	srv.SetMessageHook(nil)
	postMsg("second")

	mu.Lock()
	defer mu.Unlock()
	if len(legacy) != 1 || legacy[0] != "first" {
		t.Fatalf("unexpected legacy hook messages: %+v", legacy)
	}
	if len(sub1) != 2 || sub1[0] != "first" || sub1[1] != "second" {
		t.Fatalf("unexpected sub1 hook messages: %+v", sub1)
	}
	if len(sub2) != 2 || sub2[0] != "first" || sub2[1] != "second" {
		t.Fatalf("unexpected sub2 hook messages: %+v", sub2)
	}
}

func TestMusicBotEndToEndSubprocess(t *testing.T) {
	cfg := config.Default()
	cfg.Server.DataDir = t.TempDir()
	cfg.Auth.JWTSecret = "test-jwt-secret-key-0123456789abcdef"
	cfg.EasyTier.ServerID = "stest1234567"
	cfg.MusicBot = config.MusicBotConfig{
		Enabled:        true,
		SourceUserID:   "bot:music",
		MaxSessions:    4,
		MaxFileBytes:   12345678,
		AllowLocalDirs: []string{"/music/a", " /music/b "},
		FFmpegPath:     "/custom/ffmpeg",
	}

	srv, st, tok := newWiringTestServer(t, cfg)
	ch, err := st.CreateChannel(store.ChannelRecord{Channel: protocol.Channel{Name: "music-room", Kind: "text"}})
	if err != nil {
		t.Fatalf("CreateChannel: %v", err)
	}
	sfuEngine := newTestSFU(t)

	// Coexisting hook (like wasmHost) must still receive every message.
	var otherMu sync.Mutex
	var otherSeen []string
	srv.AddMessageHook(func(m protocol.Message) {
		otherMu.Lock()
		otherSeen = append(otherSeen, m.Content)
		otherMu.Unlock()
	})

	bridge, err := sfu.NewLoopbackMediaBridge(sfuEngine, sfu.LoopbackBridgeConfig{MaxSessions: 4})
	if err != nil {
		t.Fatalf("NewLoopbackMediaBridge: %v", err)
	}
	if !strings.HasPrefix(bridge.ControlURL(), "http://127.0.0.1:") {
		t.Fatalf("bridge control URL must be 127.0.0.1, got %q", bridge.ControlURL())
	}
	if len(bridge.Token()) != 64 {
		t.Fatalf("expected 64-hex (256-bit) token, got len=%d", len(bridge.Token()))
	}

	t.Setenv("GO_WANT_MUSIC_BOT_HELPER", "1")
	rt := startMusicBotRuntime(
		context.Background(),
		cfg.MusicBot,
		os.Args[0],
		[]string{"-test.run=TestMusicBotHelperProcess"},
		cfg.MusicBot.SourceUserID,
		cfg.MusicBot.MaxSessions,
		bridge,
		srv,
	)

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	postMsg := func(content string) {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"content": content})
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/channels/"+ch.ID+"/messages", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("post message: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("post message status=%d", resp.StatusCode)
		}
	}

	// Send non-command, plugin-authored, and slash command messages.
	postMsg("hello everyone")
	if err := srv.SendPluginMessage(context.Background(), "other.bot", "Other", ch.ID, "/play https://example.com/loop.opus"); err != nil {
		t.Fatalf("SendPluginMessage: %v", err)
	}
	rt.onMessageCreated(protocol.Message{
		ChannelID: ch.ID,
		AuthorID:  "plugin:other.bot",
		Content:   "/play https://example.com/should-ignore.opus",
	})
	rt.onMessageCreated(protocol.Message{
		ChannelID: ch.ID,
		AuthorID:  "bot:music",
		Content:   "/skip",
	})

	postMsg("/play https://example.com/song.opus")
	postMsg("/queue")
	postMsg("/loop one")

	// Wait for replies to land in the channel.
	waitFor := func(desc string, cond func() bool) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if cond() {
				return
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %s", desc)
	}

	waitFor("music-bot replies", func() bool {
		msgs, err := st.ListMessages(ch.ID, 50)
		if err != nil {
			return false
		}
		count := 0
		for _, m := range msgs {
			if m.AuthorID == "plugin:"+musicBotPluginID {
				count++
			}
		}
		return count >= 3
	})

	msgs, err := st.ListMessages(ch.ID, 50)
	if err != nil {
		t.Fatalf("ListMessages: %v", err)
	}
	var botReplies []string
	for _, m := range msgs {
		if m.AuthorID == "plugin:"+musicBotPluginID {
			botReplies = append(botReplies, m.Content)
		}
	}
	joined := strings.Join(botReplies, "\n")
	for _, want := range []string{
		"env_ok=true",
		"cmd=/play https://example.com/song.opus",
		"cmd=/queue",
		"cmd=/loop one",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected %q in bot replies:\n%s", want, joined)
		}
	}
	for _, forbidden := range []string{"should-ignore", "loop.opus", "hello everyone"} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("unexpected forbidden text %q in bot replies:\n%s", forbidden, joined)
		}
	}

	// Verify coexisting message hook received the human messages too.
	otherMu.Lock()
	gotOther := strings.Join(otherSeen, ",")
	otherMu.Unlock()
	if !strings.Contains(gotOther, "hello everyone") || !strings.Contains(gotOther, "/play https://example.com/song.opus") {
		t.Fatalf("coexisting message hook missed messages: %q", gotOther)
	}

	// Simulate an attached session owned by bot:music and verify crash cleanup removes it.
	attachBody := `{"channelId":"` + ch.ID + `","sourceUserId":"bot:music"}`
	req, _ := http.NewRequest(http.MethodPost, bridge.ControlURL()+"/v1/sessions", strings.NewReader(attachBody))
	req.Header.Set("Authorization", "Bearer "+bridge.Token())
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("attach session: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("attach status=%d", resp.StatusCode)
	}
	if len(bridge.ActiveSessions()) != 1 {
		t.Fatalf("expected 1 active session before crash")
	}

	// Trigger helper crash; runLoop must clean up the orphaned session automatically.
	postMsg("/stop crash")
	waitFor("crash cleanup of virtual session", func() bool {
		return len(bridge.ActiveSessions()) == 0
	})

	// Graceful Close must stop subprocess and close the loopback bridge.
	if err := rt.Close(); err != nil {
		t.Fatalf("rt.Close: %v", err)
	}
	// Idempotent Close.
	if err := rt.Close(); err != nil {
		t.Fatalf("second rt.Close: %v", err)
	}

	healthReq, _ := http.NewRequest(http.MethodGet, bridge.ControlURL()+"/v1/health", nil)
	healthReq.Header.Set("Authorization", "Bearer "+bridge.Token())
	if _, err := http.DefaultClient.Do(healthReq); err == nil {
		t.Fatal("expected bridge control endpoint to be unreachable after Close")
	}
}

// TestMusicBotHelperProcess acts as a mock rushhush-plugin-music-bot JSONL sidecar
// subprocess when GO_WANT_MUSIC_BOT_HELPER=1.
func TestMusicBotHelperProcess(t *testing.T) {
	if os.Getenv("GO_WANT_MUSIC_BOT_HELPER") != "1" {
		return
	}

	url := os.Getenv("RUSHHUSH_LOOPBACK_URL")
	tok := os.Getenv("RUSHHUSH_LOOPBACK_TOKEN")
	envOK := strings.HasPrefix(url, "http://127.0.0.1:") &&
		len(tok) == 64 &&
		os.Getenv("RUSHHUSH_SOURCE_USER_ID") == "bot:music" &&
		os.Getenv("RUSHHUSH_MAX_SESSIONS") == "4" &&
		os.Getenv("RUSHHUSH_MAX_FILE_BYTES") == "12345678" &&
		os.Getenv("RUSHHUSH_ALLOW_LOCAL_DIRS") == "/music/a,/music/b" &&
		os.Getenv("RUSHHUSH_FFMPEG_PATH") == "/custom/ffmpeg"

	enc := json.NewEncoder(os.Stdout)
	_ = enc.Encode(musicBotIPCMessage{
		Type: "event",
		Kind: "ready",
		OK:   true,
		Text: "mock ready",
	})

	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var cmd musicBotIPCCommand
		if err := json.Unmarshal([]byte(line), &cmd); err != nil {
			_ = enc.Encode(musicBotIPCMessage{Type: "reply", OK: false, Error: err.Error()})
			continue
		}
		if cmd.Text == "/stop crash" {
			os.Exit(2)
		}
		_ = enc.Encode(musicBotIPCMessage{
			Type:      "reply",
			ID:        cmd.ID,
			ChannelID: cmd.ChannelID,
			OK:        true,
			Text:      fmt.Sprintf("env_ok=%v cmd=%s", envOK, cmd.Text),
		})
	}
	os.Exit(0)
}
