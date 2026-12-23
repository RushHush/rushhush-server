package store

import (
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/rushhush/rushhush-server/internal/config"
	"github.com/rushhush/rushhush-server/internal/protocol"
)

// TestRoomPluginsMigrateLegacyDB verifies that opening a SQLite database
// created prior to Phase 2B (channels table without room_plugins_json)
// automatically migrates forward without losing any legacy channel or message
// data, defaults roomPlugins to [], persists updates across reopen, and
// tolerates/filters corrupt or out-of-band tampered DB rows.
func TestRoomPluginsMigrateLegacyDB(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy-channels.db")
	legacy, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.Exec(`
	CREATE TABLE channels (
		id TEXT PRIMARY KEY,
		parent_id TEXT,
		name TEXT NOT NULL,
		kind TEXT NOT NULL,
		user_limit INTEGER NOT NULL DEFAULT 0,
		password_hash TEXT NOT NULL DEFAULT '',
		position INTEGER NOT NULL DEFAULT 0,
		transport_mode TEXT NOT NULL DEFAULT 'auto',
		p2p_max_peers INTEGER NOT NULL DEFAULT 6,
		audio_profile TEXT NOT NULL DEFAULT 'voice',
		is_temporary INTEGER NOT NULL DEFAULT 0
	);
	CREATE TABLE messages (
		id TEXT PRIMARY KEY,
		channel_id TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
		author_id TEXT NOT NULL,
		author_display_name TEXT NOT NULL,
		content TEXT NOT NULL,
		created_at TEXT NOT NULL,
		edited_at TEXT
	);
	INSERT INTO channels (id, parent_id, name, kind, user_limit, password_hash, position, transport_mode, p2p_max_peers, audio_profile, is_temporary)
	VALUES
		('ch_cat', NULL, 'Legacy Category', 'category', 0, '', 0, 'server', 6, 'voice', 0),
		('ch_legacy_voice', 'ch_cat', 'Legacy Raid', 'voice', 12, 'hashed-secret', 1, 'p2p', 4, 'music', 0),
		('ch_legacy_text', 'ch_cat', 'Legacy Chat', 'text', 0, '', 2, 'server', 6, 'voice', 0);
	INSERT INTO messages (id, channel_id, author_id, author_display_name, content, created_at)
	VALUES ('msg_1', 'ch_legacy_text', 'u_1', 'Alice', 'hello from legacy db', '2026-01-01T00:00:00Z');
	`); err != nil {
		t.Fatal(err)
	}
	_ = legacy.Close()

	cfg := config.Default()
	st, err := Open(path, cfg)
	if err != nil {
		t.Fatalf("open legacy db: %v", err)
	}

	// All 3 legacy channels and their messages must survive intact with RoomPlugins == [].
	channels, err := st.ListChannels()
	if err != nil {
		t.Fatalf("ListChannels after migration: %v", err)
	}
	if len(channels) != 3 {
		t.Fatalf("expected 3 legacy channels preserved, got %d", len(channels))
	}
	for _, ch := range channels {
		if ch.RoomPlugins == nil || len(ch.RoomPlugins) != 0 {
			t.Fatalf("channel %s: expected non-nil empty RoomPlugins, got %#v", ch.ID, ch.RoomPlugins)
		}
	}
	voiceRec, err := st.GetChannel("ch_legacy_voice")
	if err != nil {
		t.Fatal(err)
	}
	if voiceRec.Name != "Legacy Raid" || voiceRec.PasswordHash != "hashed-secret" || !voiceRec.HasPassword || voiceRec.UserLimit != 12 || voiceRec.TransportMode != protocol.TransportP2P || voiceRec.AudioProfile != "music" {
		t.Fatalf("legacy voice channel fields altered: %#v", voiceRec)
	}
	if voiceRec.ParentID == nil || *voiceRec.ParentID != "ch_cat" {
		t.Fatalf("legacy parent_id lost: %#v", voiceRec.ParentID)
	}
	msgs, err := st.ListMessages("ch_legacy_text", 10)
	if err != nil || len(msgs) != 1 || msgs[0].Content != "hello from legacy db" {
		t.Fatalf("legacy message lost: %#v %v", msgs, err)
	}

	// Persist roomPlugins (including explicit empty permissions vs omitted permissions) and reopen.
	voiceRec.RoomPlugins = []protocol.RoomPlugin{
		{
			ID:          "community.soundboard",
			Kind:        protocol.RoomPluginKindWebExtension,
			Version:     "0.1.0",
			Permissions: []string{"voice.state", "ui.slots"},
			KeyID:       "sha256:b8fb78af3ff9f41a5e9cf6c4ade3f2ea4bb5ec7e1d8df3cd59571c6781a13227",
			Note:        "Raid soundboard",
		},
		{
			ID:          "community.scoreboard",
			Kind:        protocol.RoomPluginKindWebExtension,
			Version:     "2.0.0",
			Permissions: []string{}, // explicitly empty
			DownloadURL: "/plugins/community.scoreboard-2.0.0.rhplugin",
			SHA256:      "3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f3f",
			Size:        2048,
		},
		{
			ID:      "community.minimal",
			Kind:    protocol.RoomPluginKindWebExtension,
			Version: "1.0.0",
			// Permissions intentionally nil (omitted)
		},
	}
	if _, err := st.UpdateChannel(voiceRec); err != nil {
		t.Fatalf("UpdateChannel with roomPlugins: %v", err)
	}
	_ = st.Close()

	// Reopen: migration is idempotent and roomPlugins round-trip in exact order.
	st, err = Open(path, cfg)
	if err != nil {
		t.Fatalf("reopen migrated db: %v", err)
	}
	defer st.Close()

	reloaded, err := st.GetChannel("ch_legacy_voice")
	if err != nil {
		t.Fatal(err)
	}
	if len(reloaded.RoomPlugins) != 3 {
		t.Fatalf("expected 3 roomPlugins after reopen, got %#v", reloaded.RoomPlugins)
	}
	if reloaded.RoomPlugins[0].ID != "community.soundboard" || reloaded.RoomPlugins[1].ID != "community.scoreboard" || reloaded.RoomPlugins[2].ID != "community.minimal" {
		t.Fatalf("roomPlugins order not preserved: %#v", reloaded.RoomPlugins)
	}
	if reloaded.RoomPlugins[1].Permissions == nil || len(reloaded.RoomPlugins[1].Permissions) != 0 {
		t.Fatalf("explicit empty permissions should remain non-nil empty slice, got %#v", reloaded.RoomPlugins[1].Permissions)
	}
	if reloaded.RoomPlugins[2].Permissions != nil {
		t.Fatalf("omitted permissions should remain nil, got %#v", reloaded.RoomPlugins[2].Permissions)
	}

	// Defense-in-depth: out-of-band tampered non-web-extension or incomplete
	// rows are filtered out, and corrupt JSON degrades cleanly to [].
	if _, err := st.db.Exec(`UPDATE channels SET room_plugins_json = ? WHERE id = 'ch_legacy_voice'`,
		`[{"id":"evil.sidecar","kind":"sidecar","version":"1.0.0"},{"id":"","kind":"web-extension","version":"1.0.0"},{"id":"community.ok","kind":"web-extension","version":"1.0.0"}]`); err != nil {
		t.Fatal(err)
	}
	filtered, err := st.GetChannel("ch_legacy_voice")
	if err != nil {
		t.Fatal(err)
	}
	if len(filtered.RoomPlugins) != 1 || filtered.RoomPlugins[0].ID != "community.ok" {
		t.Fatalf("non-web-extension DB row should be filtered out, got %#v", filtered.RoomPlugins)
	}

	if _, err := st.db.Exec(`UPDATE channels SET room_plugins_json = 'not-json' WHERE id = 'ch_legacy_voice'`); err != nil {
		t.Fatal(err)
	}
	corrupt, err := st.GetChannel("ch_legacy_voice")
	if err != nil {
		t.Fatal(err)
	}
	if corrupt.RoomPlugins == nil || len(corrupt.RoomPlugins) != 0 {
		t.Fatalf("corrupt room_plugins_json should degrade to [], got %#v", corrupt.RoomPlugins)
	}
}
