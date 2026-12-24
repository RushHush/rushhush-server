package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/rushhush/rushhush-server/internal/api"
	"github.com/rushhush/rushhush-server/internal/config"
	"github.com/rushhush/rushhush-server/internal/protocol"
	"github.com/rushhush/rushhush-server/internal/sfu"
)

const (
	musicBotPluginID        = "rushhush.music-bot"
	musicBotPluginName      = "Music Bot"
	musicBotDefaultSourceID = "bot:music"
	musicBotDefaultMaxSess  = 8
	musicBotCommandQueueCap = 64
	musicBotGraceTimeout    = 2 * time.Second
	musicBotMaxLineBytes    = 256 * 1024
)

var musicBotCommands = map[string]struct{}{
	"/play":   {},
	"/skip":   {},
	"/pause":  {},
	"/resume": {},
	"/queue":  {},
	"/stop":   {},
	"/loop":   {},
}

type musicBotIPCCommand struct {
	Type      string `json:"type"`
	ID        string `json:"id,omitempty"`
	ChannelID string `json:"channelId"`
	Sender    string `json:"sender,omitempty"`
	Text      string `json:"text"`
}

type musicBotIPCMessage struct {
	Type      string `json:"type"`
	ID        string `json:"id,omitempty"`
	ChannelID string `json:"channelId,omitempty"`
	Kind      string `json:"kind,omitempty"`
	OK        bool   `json:"ok"`
	Text      string `json:"text,omitempty"`
	Error     string `json:"error,omitempty"`
}

// musicBotRuntime owns the LoopbackMediaBridge and managed rushhush-plugin-music-bot
// sidecar process, forwarding text-channel slash commands over JSONL stdio.
type musicBotRuntime struct {
	cfg          config.MusicBotConfig
	binary       string
	binaryArgs   []string
	sourceUserID string
	maxSessions  int
	bridge       *sfu.LoopbackMediaBridge
	srv          *api.Server

	ctx    context.Context
	cancel context.CancelFunc
	cmdCh  chan musicBotIPCCommand
	cmdSeq atomic.Uint64

	stdinMu     sync.Mutex
	activeStdin io.WriteCloser

	closeOnce sync.Once
	wg        sync.WaitGroup
}

// initMusicBot starts the loopback bridge and rushhush-plugin-music-bot sidecar
// when cfg.MusicBot.Enabled is true. When disabled, it returns (nil, nil).
func initMusicBot(parentCtx context.Context, cfg config.Config, srv *api.Server, sfuEngine *sfu.SFU) (*musicBotRuntime, error) {
	if !cfg.MusicBot.Enabled {
		return nil, nil
	}
	if sfuEngine == nil {
		return nil, errors.New("music_bot requires sfu.enabled=true")
	}

	sourceUserID := strings.TrimSpace(cfg.MusicBot.SourceUserID)
	if sourceUserID == "" {
		sourceUserID = musicBotDefaultSourceID
	}
	if err := sfu.ValidateBotSourceID(sourceUserID); err != nil {
		return nil, fmt.Errorf("invalid music_bot.source_user_id: %w", err)
	}

	maxSessions := cfg.MusicBot.MaxSessions
	if maxSessions <= 0 {
		maxSessions = musicBotDefaultMaxSess
	}

	bridge, err := sfu.NewLoopbackMediaBridge(sfuEngine, sfu.LoopbackBridgeConfig{
		MaxSessions: maxSessions,
		OnAttach: func(channelID, sourceID string) {
			log.Printf("[music-bot] attached virtual source %s in channel %s", sourceID, channelID)
		},
		OnDetach: func(channelID, sourceID, reason string) {
			log.Printf("[music-bot] detached virtual source %s in channel %s (reason=%s)", sourceID, channelID, reason)
		},
	})
	if err != nil {
		return nil, fmt.Errorf("start loopback media bridge: %w", err)
	}

	binary := config.ResolveBinary(cfg.MusicBot.BinaryPath, "rushhush-plugin-music-bot")
	return startMusicBotRuntime(parentCtx, cfg.MusicBot, binary, nil, sourceUserID, maxSessions, bridge, srv), nil
}

func startMusicBotRuntime(
	parentCtx context.Context,
	cfg config.MusicBotConfig,
	binary string,
	binaryArgs []string,
	sourceUserID string,
	maxSessions int,
	bridge *sfu.LoopbackMediaBridge,
	srv *api.Server,
) *musicBotRuntime {
	ctx, cancel := context.WithCancel(parentCtx)
	rt := &musicBotRuntime{
		cfg:          cfg,
		binary:       binary,
		binaryArgs:   append([]string(nil), binaryArgs...),
		sourceUserID: sourceUserID,
		maxSessions:  maxSessions,
		bridge:       bridge,
		srv:          srv,
		ctx:          ctx,
		cancel:       cancel,
		cmdCh:        make(chan musicBotIPCCommand, musicBotCommandQueueCap),
	}

	srv.AddMessageHook(rt.onMessageCreated)

	rt.wg.Add(1)
	go func() {
		defer rt.wg.Done()
		rt.runLoop()
	}()

	log.Printf("[music-bot] runtime ready (bridge=%s, media=%s, source=%s, max_sessions=%d, binary=%s)",
		bridge.ControlURL(), bridge.MediaAddr(), sourceUserID, maxSessions, binary)
	return rt
}

// Bridge returns the underlying LoopbackMediaBridge.
func (r *musicBotRuntime) Bridge() *sfu.LoopbackMediaBridge {
	return r.bridge
}

// Close stops the managed sidecar process gracefully and shuts down the loopback bridge.
// It is safe to call multiple times.
func (r *musicBotRuntime) Close() error {
	var bridgeErr error
	r.closeOnce.Do(func() {
		r.cancel()
		r.closeActiveStdin()
		r.wg.Wait()
		if r.bridge != nil {
			bridgeErr = r.bridge.Close()
		}
	})
	return bridgeErr
}

func (r *musicBotRuntime) buildEnv() []string {
	env := []string{
		"RUSHHUSH_LOOPBACK_URL=" + r.bridge.ControlURL(),
		"RUSHHUSH_LOOPBACK_TOKEN=" + r.bridge.Token(),
		"RUSHHUSH_SOURCE_USER_ID=" + r.sourceUserID,
		"RUSHHUSH_MAX_SESSIONS=" + strconv.Itoa(r.maxSessions),
	}
	if r.cfg.MaxFileBytes > 0 {
		env = append(env, "RUSHHUSH_MAX_FILE_BYTES="+strconv.FormatInt(r.cfg.MaxFileBytes, 10))
	}
	var dirs []string
	for _, d := range r.cfg.AllowLocalDirs {
		if t := strings.TrimSpace(d); t != "" {
			dirs = append(dirs, t)
		}
	}
	if len(dirs) > 0 {
		env = append(env, "RUSHHUSH_ALLOW_LOCAL_DIRS="+strings.Join(dirs, ","))
	}
	if ff := strings.TrimSpace(r.cfg.FFmpegPath); ff != "" {
		env = append(env, "RUSHHUSH_FFMPEG_PATH="+ff)
	}
	return env
}

func (r *musicBotRuntime) onMessageCreated(msg protocol.Message) {
	// Prevent bot/plugin self-loops.
	if strings.HasPrefix(msg.AuthorID, "plugin:") || strings.HasPrefix(msg.AuthorID, "bot:") {
		return
	}
	if !isMusicBotCommand(msg.Content) {
		return
	}
	if r.ctx.Err() != nil {
		return
	}
	sender := strings.TrimSpace(msg.AuthorDisplayName)
	if sender == "" {
		sender = msg.AuthorID
	}
	cmd := musicBotIPCCommand{
		Type:      "command",
		ID:        strconv.FormatUint(r.cmdSeq.Add(1), 10),
		ChannelID: msg.ChannelID,
		Sender:    sender,
		Text:      strings.TrimSpace(msg.Content),
	}
	select {
	case r.cmdCh <- cmd:
	default:
		log.Printf("[music-bot] command queue full; dropping %q in channel %s", cmd.Text, cmd.ChannelID)
	}
}

func isMusicBotCommand(content string) bool {
	trimmed := strings.TrimSpace(content)
	if !strings.HasPrefix(trimmed, "/") {
		return false
	}
	token := trimmed
	if idx := strings.IndexAny(trimmed, " \t\r\n"); idx >= 0 {
		token = trimmed[:idx]
	}
	_, ok := musicBotCommands[strings.ToLower(token)]
	return ok
}

func (r *musicBotRuntime) setActiveStdin(w io.WriteCloser) {
	r.stdinMu.Lock()
	r.activeStdin = w
	r.stdinMu.Unlock()
}

func (r *musicBotRuntime) closeActiveStdin() {
	r.stdinMu.Lock()
	w := r.activeStdin
	r.activeStdin = nil
	r.stdinMu.Unlock()
	if w != nil {
		_ = w.Close()
	}
}

func (r *musicBotRuntime) runLoop() {
	backoff := time.Second
	for {
		if r.ctx.Err() != nil {
			return
		}

		if _, err := os.Stat(r.binary); err != nil {
			log.Printf("[music-bot] binary not found: %s (retrying in 10s)", r.binary)
			select {
			case <-r.ctx.Done():
				return
			case <-time.After(10 * time.Second):
				continue
			}
		}

		startedAt := time.Now()
		err := r.runOnce()
		r.cleanupSourceSessions()

		if r.ctx.Err() != nil {
			log.Printf("[music-bot] stopped cleanly")
			return
		}
		if time.Since(startedAt) > 30*time.Second {
			backoff = time.Second
		}
		log.Printf("[music-bot] exited unexpectedly: %v (restarting in %s)", err, backoff)
		select {
		case <-r.ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 30*time.Second)
	}
}

func (r *musicBotRuntime) runOnce() error {
	cmd := exec.Command(r.binary, r.binaryArgs...)
	cmd.Env = append(os.Environ(), r.buildEnv()...)

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return fmt.Errorf("stdout pipe: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		_ = stdin.Close()
		return fmt.Errorf("stderr pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		return fmt.Errorf("start %s: %w", r.binary, err)
	}
	log.Printf("[music-bot] started (pid=%d)", cmd.Process.Pid)
	r.setActiveStdin(stdin)

	procDone := make(chan struct{})
	var ioWG sync.WaitGroup
	ioWG.Add(3)
	go func() {
		defer ioWG.Done()
		r.writeLoop(stdin, procDone)
	}()
	go func() {
		defer ioWG.Done()
		r.readStdout(stdout)
	}()
	go func() {
		defer ioWG.Done()
		r.readStderr(stderr)
	}()

	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	var waitErr error
	select {
	case waitErr = <-waitCh:
	case <-r.ctx.Done():
		// Ask the sidecar to exit gracefully via stdin EOF and best-effort SIGTERM.
		r.closeActiveStdin()
		_ = cmd.Process.Signal(syscall.SIGTERM)
		timer := time.NewTimer(musicBotGraceTimeout)
		select {
		case waitErr = <-waitCh:
			timer.Stop()
		case <-timer.C:
			_ = cmd.Process.Kill()
			waitErr = <-waitCh
		}
	}

	close(procDone)
	r.closeActiveStdin()
	ioWG.Wait()
	return waitErr
}

func (r *musicBotRuntime) writeLoop(stdin io.WriteCloser, procDone <-chan struct{}) {
	for {
		select {
		case <-procDone:
			return
		case <-r.ctx.Done():
			return
		case cmd := <-r.cmdCh:
			line, err := json.Marshal(cmd)
			if err != nil {
				continue
			}
			line = append(line, '\n')
			r.stdinMu.Lock()
			if r.activeStdin != stdin {
				r.stdinMu.Unlock()
				return
			}
			_, err = stdin.Write(line)
			r.stdinMu.Unlock()
			if err != nil {
				log.Printf("[music-bot] write stdin failed: %v", err)
				return
			}
		}
	}
}

func (r *musicBotRuntime) readStdout(stdout io.Reader) {
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 4096), musicBotMaxLineBytes)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var msg musicBotIPCMessage
		if err := json.Unmarshal([]byte(line), &msg); err != nil {
			log.Printf("[music-bot] %s", line)
			continue
		}
		r.handleIPCMessage(msg)
	}
	if err := sc.Err(); err != nil {
		log.Printf("[music-bot] stdout scan error: %v", err)
	}
}

func (r *musicBotRuntime) readStderr(stderr io.Reader) {
	sc := bufio.NewScanner(stderr)
	sc.Buffer(make([]byte, 4096), musicBotMaxLineBytes)
	for sc.Scan() {
		log.Printf("[music-bot] %s", sc.Text())
	}
	if err := sc.Err(); err != nil {
		log.Printf("[music-bot] stderr scan error: %v", err)
	}
}

func (r *musicBotRuntime) handleIPCMessage(msg musicBotIPCMessage) {
	switch msg.Type {
	case "reply":
		text := strings.TrimSpace(msg.Text)
		if !msg.OK {
			if errText := strings.TrimSpace(msg.Error); errText != "" {
				text = "Error: " + errText
			}
		}
		if msg.ChannelID == "" || text == "" {
			log.Printf("[music-bot] reply (ok=%v, channel=%q): %s", msg.OK, msg.ChannelID, text)
			return
		}
		r.sendReply(msg.ChannelID, text)
	case "event":
		switch msg.Kind {
		case "track_start":
			if msg.ChannelID != "" && strings.TrimSpace(msg.Text) != "" {
				r.sendReply(msg.ChannelID, "Now playing: "+strings.TrimSpace(msg.Text))
			}
		case "error":
			errText := strings.TrimSpace(msg.Error)
			if errText == "" {
				errText = strings.TrimSpace(msg.Text)
			}
			if msg.ChannelID != "" && errText != "" {
				r.sendReply(msg.ChannelID, "Error: "+errText)
			} else if errText != "" {
				log.Printf("[music-bot] event error: %s", errText)
			}
		default:
			log.Printf("[music-bot] event %s (channel=%q): %s", msg.Kind, msg.ChannelID, strings.TrimSpace(msg.Text))
		}
	default:
		log.Printf("[music-bot] unknown ipc message type=%q", msg.Type)
	}
}

func (r *musicBotRuntime) sendReply(channelID, text string) {
	if len(text) > 4000 {
		const maxBytes = 3997
		cut := maxBytes
		for cut > 0 && (text[cut]&0xC0) == 0x80 {
			cut--
		}
		text = text[:cut] + "..."
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := r.srv.SendPluginMessage(ctx, musicBotPluginID, musicBotPluginName, channelID, text); err != nil {
		log.Printf("[music-bot] failed to post message to channel %s: %v", channelID, err)
	}
}

func (r *musicBotRuntime) cleanupSourceSessions() {
	if r.bridge == nil {
		return
	}
	sessions := r.bridge.ActiveSessions()
	client := &http.Client{Timeout: 2 * time.Second}
	for _, s := range sessions {
		if s.SourceUserID != r.sourceUserID {
			continue
		}
		req, err := http.NewRequest(http.MethodDelete, r.bridge.ControlURL()+"/v1/sessions/"+s.SessionID, nil)
		if err != nil {
			continue
		}
		req.Header.Set("Authorization", "Bearer "+r.bridge.Token())
		resp, err := client.Do(req)
		if err != nil {
			log.Printf("[music-bot] cleanup session %s failed: %v", s.SessionID, err)
			continue
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
}
