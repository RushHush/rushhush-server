package main

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/rushhush/rushhush-server/internal/api"
	"github.com/rushhush/rushhush-server/internal/config"
	"github.com/rushhush/rushhush-server/internal/pluginhost"
	"github.com/rushhush/rushhush-server/internal/protocol"
)

// initWasmPluginHost initializes the optional pure-Go wazero plugin host and
// attaches event hooks to srv. When cfg.WasmPlugins.Enabled is false (default),
// it returns (nil, nil) with zero side effects.
func initWasmPluginHost(ctx context.Context, cfg config.Config, srv *api.Server) (*pluginhost.Host, error) {
	if !cfg.WasmPlugins.Enabled {
		return nil, nil
	}

	trusted := map[string]ed25519.PublicKey{}
	for _, raw := range append(append([]string(nil), cfg.Plugins.TrustedPublicKeys...), cfg.WasmPlugins.TrustedPublicKeys...) {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		kid, pub, err := pluginhost.ParseTrustedKey(raw)
		if err != nil {
			return nil, fmt.Errorf("parse trusted key: %w", err)
		}
		trusted[kid] = pub
	}

	revoked := map[string]bool{}
	for _, raw := range cfg.WasmPlugins.RevokedKeyIDs {
		kid := strings.TrimSpace(raw)
		if kid == "" {
			continue
		}
		if !isValidKeyID(kid) {
			return nil, fmt.Errorf("invalid revoked keyId %q (expected sha256:<64 lowercase hex>)", kid)
		}
		revoked[kid] = true
	}

	var callTimeout time.Duration
	if cfg.WasmPlugins.CallTimeoutMS > 0 {
		callTimeout = time.Duration(cfg.WasmPlugins.CallTimeoutMS) * time.Millisecond
	}

	host, err := pluginhost.New(pluginhost.Options{
		Dir:          cfg.PluginsDir(),
		HostVersion:  version,
		DevMode:      cfg.WasmPlugins.DevMode,
		TrustedKeys:  trusted,
		RevokedKeys:  revoked,
		MaxMemoryMiB: cfg.WasmPlugins.MaxMemoryMiB,
		CallTimeout:  callTimeout,
		Interpreter:  cfg.WasmPlugins.Interpreter,
		Messenger:    srv,
	})
	if err != nil {
		return nil, err
	}

	if err := host.LoadInstalled(ctx); err != nil {
		_ = host.Close(ctx)
		return nil, fmt.Errorf("load installed plugins: %w", err)
	}

	srv.SetMessageHook(func(msg protocol.Message) {
		host.OnMessageCreated(pluginhost.MessageEvent{
			ChannelID:  msg.ChannelID,
			MessageID:  msg.ID,
			AuthorID:   msg.AuthorID,
			AuthorName: msg.AuthorDisplayName,
			Content:    msg.Content,
			CreatedAt:  msg.CreatedAt.UTC().Format(time.RFC3339),
		})
	})
	srv.SetChannelHook(func(action, channelID string, data map[string]any) {
		host.OnChannelEvent(pluginhost.ChannelEvent{
			Action:    action,
			ChannelID: channelID,
			Data:      data,
		})
	})

	log.Printf("[plugins] wazero host ready (dir=%s, dev_mode=%v, loaded=%d)",
		cfg.PluginsDir(), cfg.WasmPlugins.DevMode, len(host.List()))
	return host, nil
}

func isValidKeyID(s string) bool {
	if !strings.HasPrefix(s, "sha256:") || len(s) != len("sha256:")+64 {
		return false
	}
	for _, c := range s[len("sha256:"):] {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}
