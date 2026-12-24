package api

import (
	"context"
	"fmt"
	"strings"

	"github.com/rushhush/rushhush-server/internal/protocol"
)

// SetMessageHook registers the legacy single-slot observer for newly created
// user messages. Passing nil clears only this slot without removing subscribers
// registered via AddMessageHook.
func (s *Server) SetMessageHook(fn func(protocol.Message)) {
	s.hookMu.Lock()
	s.messageHook = fn
	s.hookMu.Unlock()
}

// AddMessageHook appends a non-blocking observer for newly created user messages.
// Multiple subscribers (e.g. wasm plugins and sidecar bots) can coexist without
// overwriting one another. Passing nil is a no-op.
func (s *Server) AddMessageHook(fn func(protocol.Message)) {
	if fn == nil {
		return
	}
	s.hookMu.Lock()
	s.messageHooks = append(s.messageHooks, fn)
	s.hookMu.Unlock()
}

func (s *Server) dispatchMessageHooks(msg protocol.Message) {
	s.hookMu.RLock()
	legacy := s.messageHook
	var extra []func(protocol.Message)
	if len(s.messageHooks) > 0 {
		extra = make([]func(protocol.Message), len(s.messageHooks))
		copy(extra, s.messageHooks)
	}
	s.hookMu.RUnlock()

	if legacy != nil {
		legacy(msg)
	}
	for _, fn := range extra {
		fn(msg)
	}
}

// SetChannelHook registers an optional, non-blocking observer for channel lifecycle
// events (created/updated/deleted). Passing nil disables it.
func (s *Server) SetChannelHook(fn func(action, channelID string, data map[string]any)) {
	s.channelHook = fn
}

// SendPluginMessage persists and broadcasts a text message authored by a wasm
// plugin. It satisfies pluginhost.Messenger without importing pluginhost, and
// deliberately does not re-trigger messageHook (preventing bot self-loops).
func (s *Server) SendPluginMessage(_ context.Context, pluginID, pluginName, channelID, content string) error {
	content = strings.TrimSpace(content)
	if content == "" || len(content) > 4000 {
		return fmt.Errorf("invalid plugin message length")
	}
	if _, err := s.store.GetChannel(channelID); err != nil {
		return fmt.Errorf("channel %q: %w", channelID, err)
	}
	name := strings.TrimSpace(pluginName)
	if name == "" {
		name = pluginID
	}
	msg, err := s.store.CreateMessage(channelID, "plugin:"+pluginID, name, content)
	if err != nil {
		return err
	}
	s.hub.Broadcast("message.created", map[string]any{"message": msg})
	return nil
}
