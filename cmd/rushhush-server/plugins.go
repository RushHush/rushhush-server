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

// pluginAdminAdapter bridges *pluginhost.Host to api.PluginAdmin without
// coupling internal/api to wazero.
type pluginAdminAdapter struct {
	host *pluginhost.Host
}

func toAdminPluginInfo(in pluginhost.Info) api.AdminPluginInfo {
	perms := make([]string, len(in.Permissions))
	copy(perms, in.Permissions)
	return api.AdminPluginInfo{
		ID:              in.ID,
		Name:            in.Name,
		Version:         in.Version,
		Kind:            in.Kind,
		Permissions:     perms,
		SignatureStatus: in.SignatureStatus,
		KeyID:           in.KeyID,
		State:           string(in.State),
		Enabled:         in.Enabled,
		Running:         in.State == pluginhost.StateEnabled,
		MemoryLimitMiB:  in.MemoryLimitMiB,
		LastError:       in.LastError,
		DroppedEvents:   in.DroppedEvents,
	}
}

func (a *pluginAdminAdapter) List() []api.AdminPluginInfo {
	src := a.host.List()
	out := make([]api.AdminPluginInfo, 0, len(src))
	for _, in := range src {
		out = append(out, toAdminPluginInfo(in))
	}
	return out
}

func (a *pluginAdminAdapter) Get(id string) (api.AdminPluginInfo, error) {
	in, err := a.host.Get(id)
	if err != nil {
		return api.AdminPluginInfo{}, err
	}
	return toAdminPluginInfo(in), nil
}

func (a *pluginAdminAdapter) Install(ctx context.Context, data []byte) (api.AdminPluginInfo, error) {
	in, err := a.host.Install(ctx, data)
	if err != nil {
		return api.AdminPluginInfo{}, err
	}
	return toAdminPluginInfo(in), nil
}

func (a *pluginAdminAdapter) InstallFromRegistry(ctx context.Context, data []byte, entry api.PluginIndexEntry) (api.AdminPluginInfo, error) {
	var perms []string
	if entry.Permissions != nil {
		perms = append([]string(nil), entry.Permissions...)
	}
	in, err := a.host.InstallFromRegistry(ctx, data, pluginhost.IndexEntry{
		ID:          entry.ID,
		Version:     entry.Version,
		APIVersion:  entry.APIVersion,
		Kind:        entry.Kind,
		Platforms:   append([]string(nil), entry.Platforms...),
		Permissions: perms,
		KeyID:       entry.KeyID,
		SHA256:      entry.SHA256,
		Size:        entry.Size,
	})
	if err != nil {
		return api.AdminPluginInfo{}, err
	}
	return toAdminPluginInfo(in), nil
}

func (a *pluginAdminAdapter) Enable(ctx context.Context, id string) error {
	return a.host.Enable(ctx, id)
}

func (a *pluginAdminAdapter) Disable(ctx context.Context, id string) error {
	return a.host.Disable(ctx, id)
}

func (a *pluginAdminAdapter) Uninstall(ctx context.Context, id string) error {
	return a.host.Uninstall(ctx, id)
}

// resolvePluginTrust merges official keys with config-supplied trusted and revoked keys.
func resolvePluginTrust(cfg config.Config) (map[string]ed25519.PublicKey, map[string]bool, error) {
	trusted := pluginhost.OfficialTrustedKeys()
	for _, raw := range append(append([]string(nil), cfg.Plugins.TrustedPublicKeys...), cfg.WasmPlugins.TrustedPublicKeys...) {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		kid, pub, err := pluginhost.ParseTrustedKey(raw)
		if err != nil {
			return nil, nil, fmt.Errorf("parse trusted key: %w", err)
		}
		trusted[kid] = pub
	}

	revoked := pluginhost.OfficialRevokedKeys()
	for _, raw := range cfg.WasmPlugins.RevokedKeyIDs {
		kid := strings.TrimSpace(raw)
		if kid == "" {
			continue
		}
		if !isValidKeyID(kid) {
			return nil, nil, fmt.Errorf("invalid revoked keyId %q (expected sha256:<64 lowercase hex>)", kid)
		}
		revoked[kid] = true
	}
	return trusted, revoked, nil
}

// buildPluginHost constructs a *pluginhost.Host configured from cfg.
func buildPluginHost(cfg config.Config, messenger pluginhost.Messenger) (*pluginhost.Host, map[string]bool, error) {
	trusted, revoked, err := resolvePluginTrust(cfg)
	if err != nil {
		return nil, nil, err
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
		Messenger:    messenger,
	})
	if err != nil {
		return nil, nil, err
	}
	return host, revoked, nil
}

// initWasmPluginHost initializes the optional pure-Go wazero plugin host and
// attaches event hooks and the admin API adapter to srv. When
// cfg.WasmPlugins.Enabled is false (default), it returns (nil, nil) with zero
// side effects.
func initWasmPluginHost(ctx context.Context, cfg config.Config, srv *api.Server) (*pluginhost.Host, error) {
	if !cfg.WasmPlugins.Enabled {
		return nil, nil
	}

	host, _, err := buildPluginHost(cfg, srv)
	if err != nil {
		return nil, err
	}

	if err := host.LoadInstalled(ctx); err != nil {
		_ = host.Close(ctx)
		return nil, fmt.Errorf("load installed plugins: %w", err)
	}

	srv.SetPluginAdmin(&pluginAdminAdapter{host: host})
	srv.AddMessageHook(func(msg protocol.Message) {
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
