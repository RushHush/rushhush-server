package store

import (
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/rushhush/rushhush-server/internal/config"
)

// TestPluginOverridesMigrateLegacyDB opens a database created by an older
// release (server_settings without storage_json/plugins_json) and checks the
// forward-compatible migration plus override persistence across reopen.
func TestPluginOverridesMigrateLegacyDB(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	legacy, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.Exec(`CREATE TABLE server_settings (
		id INTEGER PRIMARY KEY CHECK (id = 1),
		name TEXT NOT NULL,
		registration_mode TEXT NOT NULL,
		allow_guest INTEGER NOT NULL,
		max_users INTEGER NOT NULL DEFAULT 100,
		default_transport_mode TEXT NOT NULL,
		default_p2p_max_peers INTEGER NOT NULL DEFAULT 6,
		extra_bootstrap_peers_json TEXT NOT NULL DEFAULT '[]',
		game_lan_json TEXT NOT NULL DEFAULT '{}'
	);
	INSERT INTO server_settings (id, name, registration_mode, allow_guest, default_transport_mode)
	VALUES (1, 'Legacy Server', 'open', 0, 'p2p');`); err != nil {
		t.Fatal(err)
	}
	_ = legacy.Close()

	cfg := config.Default()
	st, err := Open(path, cfg)
	if err != nil {
		t.Fatalf("open legacy db: %v", err)
	}
	settings, err := st.GetSettings()
	if err != nil {
		t.Fatal(err)
	}
	if settings.Name != "Legacy Server" || settings.RegistrationMode != "open" || settings.DefaultTransportMode != "p2p" {
		t.Fatalf("legacy settings not preserved: %#v", settings)
	}
	ov, err := st.GetPluginOverrides()
	if err != nil {
		t.Fatalf("GetPluginOverrides after migration: %v", err)
	}
	if ov.RegistryURL != nil || ov.TrustedPublicKeys != nil {
		t.Fatalf("expected no overrides on migrated db, got %#v", ov)
	}
	if got := config.ResolvePlugins(cfg.Plugins, ov); got.RegistryURL != config.DefaultPluginRegistryURL {
		t.Fatalf("expected official default, got %q", got.RegistryURL)
	}

	u := "https://plugins.example.com/index.json"
	keys := []string{"qB2YlhBo9XWWCqgIEwtG6uYdi8IYpquwwC8nh+i/lH0="}
	if err := st.UpdatePluginOverrides(config.PluginOverrides{RegistryURL: &u, TrustedPublicKeys: &keys}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	// Reopen: migration is idempotent and the override persists.
	st, err = Open(path, cfg)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer st.Close()
	ov, err = st.GetPluginOverrides()
	if err != nil {
		t.Fatal(err)
	}
	if ov.RegistryURL == nil || *ov.RegistryURL != u || ov.TrustedPublicKeys == nil || len(*ov.TrustedPublicKeys) != 1 {
		t.Fatalf("override not persisted: %#v", ov)
	}
	// Precedence: DB override beats config.yaml.
	yamlCfg := cfg.Plugins
	yamlCfg.RegistryURL = "https://yaml.example.com/index.json"
	if got := config.ResolvePlugins(yamlCfg, ov); got.RegistryURL != u || len(got.TrustedPublicKeys) != 1 {
		t.Fatalf("db override should win over yaml: %#v", got)
	}

	// Corrupt JSON degrades to "no override" instead of failing.
	if _, err := st.db.Exec(`UPDATE server_settings SET plugins_json = 'not json' WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	if ov, err = st.GetPluginOverrides(); err != nil || ov.RegistryURL != nil {
		t.Fatalf("corrupt plugins_json should yield empty overrides: %#v, %v", ov, err)
	}
}
