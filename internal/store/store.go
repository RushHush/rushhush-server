package store

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/rushhush/rushhush-server/internal/blobstore"
	"github.com/rushhush/rushhush-server/internal/config"
	"github.com/rushhush/rushhush-server/internal/id"
	"github.com/rushhush/rushhush-server/internal/protocol"
	_ "modernc.org/sqlite"
)

var (
	ErrNotFound               = errors.New("not found")
	ErrConflict               = errors.New("conflict")
	ErrAttachmentNotReady     = errors.New("attachment not ready")
	ErrAttachmentAlreadyBound = errors.New("attachment already bound")
)

type Store struct {
	db *sql.DB
}

type UserRecord struct {
	protocol.User
	PasswordHash string
}

type ChannelRecord struct {
	protocol.Channel
	PasswordHash string
}

type SessionRecord struct {
	ID               string
	UserID           string
	RefreshTokenHash string
	DeviceName       string
	Platform         string
	ExpiresAt        time.Time
	RevokedAt        *time.Time
}

func Open(path string, cfg config.Config) (*Store, error) {
	dsn := path
	if dsn == "" {
		dsn = ":memory:"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;`); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("sqlite pragma: %w", err)
	}
	s := &Store{db: db}
	if err := s.migrate(cfg); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) Ping(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

func (s *Store) migrate(cfg config.Config) error {
	const schema = `
CREATE TABLE IF NOT EXISTS server_settings (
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

CREATE TABLE IF NOT EXISTS users (
	id TEXT PRIMARY KEY,
	username TEXT UNIQUE NOT NULL,
	display_name TEXT NOT NULL,
	password_hash TEXT NOT NULL,
	avatar_url TEXT NOT NULL DEFAULT '',
	role TEXT NOT NULL,
	is_guest INTEGER NOT NULL DEFAULT 0,
	banned INTEGER NOT NULL DEFAULT 0,
	created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
	id TEXT PRIMARY KEY,
	user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
	refresh_token_hash TEXT UNIQUE NOT NULL,
	device_name TEXT NOT NULL DEFAULT '',
	platform TEXT NOT NULL DEFAULT 'web',
	expires_at TEXT NOT NULL,
	revoked_at TEXT
);

CREATE TABLE IF NOT EXISTS invites (
	code TEXT PRIMARY KEY,
	created_by TEXT NOT NULL,
	max_uses INTEGER NOT NULL DEFAULT 1,
	used_count INTEGER NOT NULL DEFAULT 0,
	expires_at TEXT,
	created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS channels (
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
	is_temporary INTEGER NOT NULL DEFAULT 0,
	room_plugins_json TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS messages (
	id TEXT PRIMARY KEY,
	channel_id TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
	author_id TEXT NOT NULL,
	author_display_name TEXT NOT NULL,
	content TEXT NOT NULL,
	pinned INTEGER NOT NULL DEFAULT 0,
	attachments_json TEXT NOT NULL DEFAULT '[]',
	created_at TEXT NOT NULL,
	edited_at TEXT
);

CREATE TABLE IF NOT EXISTS attachments (
	id TEXT PRIMARY KEY,
	channel_id TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
	uploader_id TEXT NOT NULL,
	filename TEXT NOT NULL,
	storage_name TEXT NOT NULL,
	content_type TEXT NOT NULL,
	size INTEGER NOT NULL,
	is_image INTEGER NOT NULL DEFAULT 0,
	created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
	id TEXT PRIMARY KEY,
	actor_id TEXT NOT NULL,
	action TEXT NOT NULL,
	target_type TEXT NOT NULL,
	target_id TEXT NOT NULL,
	meta_json TEXT NOT NULL DEFAULT '{}',
	created_at TEXT NOT NULL
);
`
	if _, err := s.db.Exec(schema); err != nil {
		return fmt.Errorf("migrate schema: %w", err)
	}
	// Forward-compatible column migrations for existing databases.
	if err := s.ensureColumn("messages", "pinned", "INTEGER NOT NULL DEFAULT 0"); err != nil {
		return err
	}
	if err := s.ensureColumn("messages", "attachments_json", "TEXT NOT NULL DEFAULT '[]'"); err != nil {
		return err
	}
	if err := s.ensureColumn("server_settings", "storage_json", "TEXT NOT NULL DEFAULT '{}'"); err != nil {
		return err
	}
	if err := s.ensureColumn("server_settings", "plugins_json", "TEXT NOT NULL DEFAULT '{}'"); err != nil {
		return err
	}
	if err := s.ensureColumn("channels", "room_plugins_json", "TEXT NOT NULL DEFAULT '[]'"); err != nil {
		return err
	}
	if err := s.ensureColumn("attachments", "storage_backend", "TEXT NOT NULL DEFAULT 'local'"); err != nil {
		return err
	}
	if err := s.ensureColumn("attachments", "status", "TEXT NOT NULL DEFAULT 'ready'"); err != nil {
		return err
	}
	if err := s.ensureColumn("attachments", "message_id", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if err := s.ensureColumn("attachments", "sha256", "TEXT NOT NULL DEFAULT ''"); err != nil {
		return err
	}
	if _, err := s.db.Exec(`
		CREATE INDEX IF NOT EXISTS idx_attachments_status_created ON attachments(status, created_at);
		CREATE INDEX IF NOT EXISTS idx_attachments_message_id ON attachments(message_id);
	`); err != nil {
		return fmt.Errorf("create attachment indexes: %w", err)
	}

	var count int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM server_settings`).Scan(&count); err != nil {
		return err
	}
	if count == 0 {
		peersJSON, _ := json.Marshal(cfg.EasyTier.ExtraBootstrapPeers)
		gl := protocol.GameLanSettings{
			Enabled:          cfg.GameLAN.Enabled,
			AllowGuests:      cfg.GameLAN.AllowGuests,
			IsolateByChannel: cfg.GameLAN.IsolateByChannel,
			WhitelistMode:    cfg.EasyTier.RelayNetworkWhitelistMode,
			CIDR:             cfg.GameLAN.CIDR,
			MTU:              cfg.GameLAN.MTU,
			DHCP:             cfg.GameLAN.DHCP,
			KCPProxy:         cfg.GameLAN.KCPProxy,
			LatencyFirst:     cfg.GameLAN.LatencyFirst,
			EnableRelay:      cfg.EasyTier.EnableRelay,
			SubnetProxies:    cfg.GameLAN.SubnetProxies,
		}
		if gl.SubnetProxies == nil {
			gl.SubnetProxies = []string{}
		}
		glJSON, _ := json.Marshal(gl)
		_, err := s.db.Exec(`INSERT INTO server_settings (id, name, registration_mode, allow_guest, max_users, default_transport_mode, default_p2p_max_peers, extra_bootstrap_peers_json, game_lan_json)
			VALUES (1, ?, ?, ?, 100, ?, ?, ?, ?)`,
			cfg.Server.Name, cfg.Auth.RegistrationMode, boolInt(cfg.Auth.AllowGuest),
			cfg.Voice.DefaultTransportMode, cfg.Voice.DefaultP2PMaxPeers,
			string(peersJSON), string(glJSON))
		if err != nil {
			return fmt.Errorf("seed settings: %w", err)
		}
	}

	var chCount int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM channels`).Scan(&chCount); err != nil {
		return err
	}
	if chCount == 0 {
		defaults := []struct {
			id, name, kind, mode, profile string
			limit, pos, p2pMax            int
		}{
			{"ch_lobby", "语音大厅", "voice", "auto", "voice", 20, 1, 6},
			{"ch_squad", "开黑小队", "voice", "auto", "voice", 6, 2, 6},
			{"ch_duo", "双排私房", "voice", "p2p", "voice", 2, 3, 2},
			{"ch_announce", "公告与规则", "text", "server", "voice", 0, 4, 6},
			{"ch_lan", "联机房间号", "text", "server", "voice", 0, 5, 6},
		}
		for _, c := range defaults {
			_, err := s.db.Exec(`INSERT INTO channels (id, name, kind, user_limit, position, transport_mode, p2p_max_peers, audio_profile)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
				c.id, c.name, c.kind, c.limit, c.pos, c.mode, c.p2pMax, c.profile)
			if err != nil {
				return fmt.Errorf("seed channel %s: %w", c.id, err)
			}
		}
	}
	return nil
}

func (s *Store) GetSettings() (protocol.ServerSettings, error) {
	var st protocol.ServerSettings
	var allowGuest int
	var peersJSON string
	err := s.db.QueryRow(`SELECT name, registration_mode, allow_guest, max_users, default_transport_mode, default_p2p_max_peers, extra_bootstrap_peers_json FROM server_settings WHERE id = 1`).
		Scan(&st.Name, &st.RegistrationMode, &allowGuest, &st.MaxUsers, &st.DefaultTransportMode, &st.DefaultP2PMaxPeers, &peersJSON)
	if err != nil {
		return st, err
	}
	st.AllowGuest = allowGuest != 0
	_ = json.Unmarshal([]byte(peersJSON), &st.ExtraBootstrapPeers)
	if st.ExtraBootstrapPeers == nil {
		st.ExtraBootstrapPeers = []string{}
	}
	return st, nil
}

func (s *Store) UpdateSettings(st protocol.ServerSettings) error {
	if st.ExtraBootstrapPeers == nil {
		st.ExtraBootstrapPeers = []string{}
	}
	peersJSON, _ := json.Marshal(st.ExtraBootstrapPeers)
	_, err := s.db.Exec(`UPDATE server_settings SET name=?, registration_mode=?, allow_guest=?, max_users=?, default_transport_mode=?, default_p2p_max_peers=?, extra_bootstrap_peers_json=? WHERE id = 1`,
		st.Name, st.RegistrationMode, boolInt(st.AllowGuest), st.MaxUsers, st.DefaultTransportMode, st.DefaultP2PMaxPeers, string(peersJSON))
	return err
}

func (s *Store) GetGameLanSettings() (protocol.GameLanSettings, error) {
	var raw string
	var gl protocol.GameLanSettings
	if err := s.db.QueryRow(`SELECT game_lan_json FROM server_settings WHERE id = 1`).Scan(&raw); err != nil {
		return gl, err
	}
	_ = json.Unmarshal([]byte(raw), &gl)
	if gl.SubnetProxies == nil {
		gl.SubnetProxies = []string{}
	}
	if gl.MTU == 0 {
		gl.MTU = 1380
	}
	if gl.CIDR == "" {
		gl.CIDR = "10.144.20.0/24"
	}
	if gl.WhitelistMode == "" {
		gl.WhitelistMode = "prefix"
	}
	return gl, nil
}

func (s *Store) UpdateGameLanSettings(gl protocol.GameLanSettings) error {
	if gl.SubnetProxies == nil {
		gl.SubnetProxies = []string{}
	}
	raw, _ := json.Marshal(gl)
	_, err := s.db.Exec(`UPDATE server_settings SET game_lan_json = ? WHERE id = 1`, string(raw))
	return err
}

func (s *Store) GetStorageSettingsJSON() (string, error) {
	var raw string
	if err := s.db.QueryRow(`SELECT storage_json FROM server_settings WHERE id = 1`).Scan(&raw); err != nil {
		return "", err
	}
	if strings.TrimSpace(raw) == "" {
		return "{}", nil
	}
	return raw, nil
}

func (s *Store) UpdateStorageSettingsJSON(raw string) error {
	if strings.TrimSpace(raw) == "" {
		raw = "{}"
	}
	_, err := s.db.Exec(`UPDATE server_settings SET storage_json = ? WHERE id = 1`, raw)
	return err
}

// GetPluginOverrides returns runtime plugin registry overrides persisted in
// server_settings.plugins_json. Unset fields stay nil (use config.yaml).
func (s *Store) GetPluginOverrides() (config.PluginOverrides, error) {
	var raw string
	var ov config.PluginOverrides
	if err := s.db.QueryRow(`SELECT plugins_json FROM server_settings WHERE id = 1`).Scan(&raw); err != nil {
		return ov, err
	}
	if strings.TrimSpace(raw) == "" {
		return ov, nil
	}
	if err := json.Unmarshal([]byte(raw), &ov); err != nil {
		// Corrupt value: behave as "no override" rather than failing requests.
		return config.PluginOverrides{}, nil
	}
	return ov, nil
}

// UpdatePluginOverrides persists runtime plugin registry overrides.
func (s *Store) UpdatePluginOverrides(ov config.PluginOverrides) error {
	raw, err := json.Marshal(ov)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`UPDATE server_settings SET plugins_json = ? WHERE id = 1`, string(raw))
	return err
}

func (s *Store) CountUsersByRole(role protocol.Role) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM users WHERE role = ?`, role).Scan(&n)
	return n, err
}

func (s *Store) CreateUser(username, displayName, passwordHash string, role protocol.Role, isGuest bool) (protocol.User, error) {
	u := protocol.User{
		ID:          id.New("u"),
		Username:    username,
		DisplayName: displayName,
		Role:        role,
		IsGuest:     isGuest,
		CreatedAt:   time.Now().UTC(),
	}
	_, err := s.db.Exec(`INSERT INTO users (id, username, display_name, password_hash, role, is_guest, banned, created_at)
		VALUES (?, ?, ?, ?, ?, ?, 0, ?)`,
		u.ID, u.Username, u.DisplayName, passwordHash, u.Role, boolInt(u.IsGuest), u.CreatedAt.Format(time.RFC3339Nano))
	if err != nil {
		if isUniqueErr(err) {
			return u, ErrConflict
		}
		return u, err
	}
	return u, nil
}

func (s *Store) GetUserByUsername(username string) (UserRecord, error) {
	return s.scanUser(s.db.QueryRow(`SELECT id, username, display_name, password_hash, avatar_url, role, is_guest, banned, created_at FROM users WHERE username = ?`, username))
}

func (s *Store) GetUserByID(userID string) (UserRecord, error) {
	return s.scanUser(s.db.QueryRow(`SELECT id, username, display_name, password_hash, avatar_url, role, is_guest, banned, created_at FROM users WHERE id = ?`, userID))
}

func (s *Store) ListUsers() ([]protocol.User, error) {
	rows, err := s.db.Query(`SELECT id, username, display_name, avatar_url, role, is_guest, banned, created_at FROM users ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]protocol.User, 0)
	for rows.Next() {
		var u protocol.User
		var gst, banned int
		var created string
		if err := rows.Scan(&u.ID, &u.Username, &u.DisplayName, &u.AvatarURL, &u.Role, &gst, &banned, &created); err != nil {
			return nil, err
		}
		u.IsGuest = gst != 0
		u.Banned = banned != 0
		u.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		out = append(out, u)
	}
	return out, rows.Err()
}

func (s *Store) UpdateUserPassword(userID, passwordHash string) error {
	res, err := s.db.Exec(`UPDATE users SET password_hash = ? WHERE id = ?`, passwordHash, userID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *Store) UpdateUser(userID string, role *protocol.Role, displayName *string, banned *bool) (protocol.User, error) {
	cur, err := s.GetUserByID(userID)
	if err != nil {
		return protocol.User{}, err
	}
	if role != nil {
		cur.Role = *role
	}
	if displayName != nil {
		cur.DisplayName = *displayName
	}
	if banned != nil {
		cur.Banned = *banned
	}
	_, err = s.db.Exec(`UPDATE users SET role = ?, display_name = ?, banned = ? WHERE id = ?`,
		cur.Role, cur.DisplayName, boolInt(cur.Banned), userID)
	return cur.User, err
}

func (s *Store) scanUser(row *sql.Row) (UserRecord, error) {
	var ur UserRecord
	var gst, banned int
	var created string
	err := row.Scan(&ur.ID, &ur.Username, &ur.DisplayName, &ur.PasswordHash, &ur.AvatarURL, &ur.Role, &gst, &banned, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return ur, ErrNotFound
	}
	if err != nil {
		return ur, err
	}
	ur.IsGuest = gst != 0
	ur.Banned = banned != 0
	ur.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	return ur, nil
}

func (s *Store) CreateSession(userID, refreshHash, deviceName, platform string, ttl time.Duration) (string, error) {
	sessID := id.New("sess")
	exp := time.Now().UTC().Add(ttl).Format(time.RFC3339Nano)
	_, err := s.db.Exec(`INSERT INTO sessions (id, user_id, refresh_token_hash, device_name, platform, expires_at)
		VALUES (?, ?, ?, ?, ?, ?)`,
		sessID, userID, refreshHash, deviceName, platform, exp)
	return sessID, err
}

func (s *Store) GetSessionByHash(refreshHash string) (SessionRecord, error) {
	var sr SessionRecord
	var exp string
	var rev sql.NullString
	err := s.db.QueryRow(`SELECT id, user_id, refresh_token_hash, device_name, platform, expires_at, revoked_at FROM sessions WHERE refresh_token_hash = ?`, refreshHash).
		Scan(&sr.ID, &sr.UserID, &sr.RefreshTokenHash, &sr.DeviceName, &sr.Platform, &exp, &rev)
	if errors.Is(err, sql.ErrNoRows) {
		return sr, ErrNotFound
	}
	if err != nil {
		return sr, err
	}
	sr.ExpiresAt, _ = time.Parse(time.RFC3339Nano, exp)
	if rev.Valid {
		t, _ := time.Parse(time.RFC3339Nano, rev.String)
		sr.RevokedAt = &t
	}
	return sr, nil
}

func (s *Store) RotateSession(sessID, newHash string, ttl time.Duration) error {
	exp := time.Now().UTC().Add(ttl).Format(time.RFC3339Nano)
	_, err := s.db.Exec(`UPDATE sessions SET refresh_token_hash = ?, expires_at = ? WHERE id = ?`, newHash, exp, sessID)
	return err
}

func (s *Store) RevokeSessionByHash(refreshHash string) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.Exec(`UPDATE sessions SET revoked_at = ? WHERE refresh_token_hash = ? AND revoked_at IS NULL`, now, refreshHash)
	return err
}

func (s *Store) RevokeAllUserSessions(userID string) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := s.db.Exec(`UPDATE sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL`, now, userID)
	return err
}

func (s *Store) CreateInvite(createdBy string, maxUses, expiresInHours int) (protocol.Invite, error) {
	inv := protocol.Invite{
		Code:      id.InviteCode(),
		CreatedBy: createdBy,
		MaxUses:   maxUses,
		CreatedAt: time.Now().UTC(),
	}
	var exp any
	if expiresInHours > 0 {
		t := inv.CreatedAt.Add(time.Duration(expiresInHours) * time.Hour)
		inv.ExpiresAt = &t
		exp = t.Format(time.RFC3339Nano)
	}
	_, err := s.db.Exec(`INSERT INTO invites (code, created_by, max_uses, used_count, expires_at, created_at)
		VALUES (?, ?, ?, 0, ?, ?)`, inv.Code, inv.CreatedBy, inv.MaxUses, exp, inv.CreatedAt.Format(time.RFC3339Nano))
	return inv, err
}

func (s *Store) ListInvites() ([]protocol.Invite, error) {
	rows, err := s.db.Query(`SELECT code, created_by, max_uses, used_count, expires_at, created_at FROM invites ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]protocol.Invite, 0)
	for rows.Next() {
		var inv protocol.Invite
		var exp sql.NullString
		var created string
		if err := rows.Scan(&inv.Code, &inv.CreatedBy, &inv.MaxUses, &inv.UsedCount, &exp, &created); err != nil {
			return nil, err
		}
		if exp.Valid {
			t, _ := time.Parse(time.RFC3339Nano, exp.String)
			inv.ExpiresAt = &t
		}
		inv.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		out = append(out, inv)
	}
	return out, rows.Err()
}

func (s *Store) ConsumeInvite(code string) error {
	var maxUses, used int
	var exp sql.NullString
	err := s.db.QueryRow(`SELECT max_uses, used_count, expires_at FROM invites WHERE code = ?`, code).
		Scan(&maxUses, &used, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	if exp.Valid {
		t, _ := time.Parse(time.RFC3339Nano, exp.String)
		if time.Now().UTC().After(t) {
			return ErrConflict
		}
	}
	if maxUses > 0 && used >= maxUses {
		return ErrConflict
	}
	_, err = s.db.Exec(`UPDATE invites SET used_count = used_count + 1 WHERE code = ?`, code)
	return err
}

func (s *Store) ListChannels() ([]protocol.Channel, error) {
	rows, err := s.db.Query(`SELECT id, parent_id, name, kind, user_limit, password_hash, position, transport_mode, p2p_max_peers, audio_profile, is_temporary, room_plugins_json FROM channels ORDER BY position ASC, id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]protocol.Channel, 0)
	for rows.Next() {
		var c protocol.Channel
		var parent sql.NullString
		var pwHash string
		var isTemp int
		var roomPluginsJSON sql.NullString
		if err := rows.Scan(&c.ID, &parent, &c.Name, &c.Kind, &c.UserLimit, &pwHash, &c.Position, &c.TransportMode, &c.P2PMaxPeers, &c.AudioProfile, &isTemp, &roomPluginsJSON); err != nil {
			return nil, err
		}
		if parent.Valid {
			p := parent.String
			c.ParentID = &p
		}
		c.HasPassword = pwHash != ""
		c.IsTemporary = isTemp != 0
		c.RoomPlugins = decodeRoomPlugins(roomPluginsJSON.String)
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) GetChannel(channelID string) (ChannelRecord, error) {
	var cr ChannelRecord
	var parent sql.NullString
	var isTemp int
	var roomPluginsJSON sql.NullString
	err := s.db.QueryRow(`SELECT id, parent_id, name, kind, user_limit, password_hash, position, transport_mode, p2p_max_peers, audio_profile, is_temporary, room_plugins_json FROM channels WHERE id = ?`, channelID).
		Scan(&cr.ID, &parent, &cr.Name, &cr.Kind, &cr.UserLimit, &cr.PasswordHash, &cr.Position, &cr.TransportMode, &cr.P2PMaxPeers, &cr.AudioProfile, &isTemp, &roomPluginsJSON)
	if errors.Is(err, sql.ErrNoRows) {
		return cr, ErrNotFound
	}
	if err != nil {
		return cr, err
	}
	if parent.Valid {
		p := parent.String
		cr.ParentID = &p
	}
	cr.HasPassword = cr.PasswordHash != ""
	cr.IsTemporary = isTemp != 0
	cr.RoomPlugins = decodeRoomPlugins(roomPluginsJSON.String)
	return cr, nil
}

func (s *Store) CreateChannel(c ChannelRecord) (protocol.Channel, error) {
	if c.ID == "" {
		c.ID = id.New("ch")
	}
	if c.TransportMode == "" {
		c.TransportMode = protocol.TransportAuto
	}
	if c.P2PMaxPeers < 2 {
		c.P2PMaxPeers = 6
	}
	if c.AudioProfile == "" {
		c.AudioProfile = "voice"
	}
	if c.RoomPlugins == nil {
		c.RoomPlugins = []protocol.RoomPlugin{}
	}
	roomPluginsJSON, err := encodeRoomPlugins(c.RoomPlugins)
	if err != nil {
		return c.Channel, err
	}
	var parent any
	if c.ParentID != nil {
		parent = *c.ParentID
	}
	_, err = s.db.Exec(`INSERT INTO channels (id, parent_id, name, kind, user_limit, password_hash, position, transport_mode, p2p_max_peers, audio_profile, is_temporary, room_plugins_json)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.ID, parent, c.Name, c.Kind, c.UserLimit, c.PasswordHash, c.Position, c.TransportMode, c.P2PMaxPeers, c.AudioProfile, boolInt(c.IsTemporary), roomPluginsJSON)
	c.HasPassword = c.PasswordHash != ""
	return c.Channel, err
}

func (s *Store) UpdateChannel(c ChannelRecord) (protocol.Channel, error) {
	if c.RoomPlugins == nil {
		c.RoomPlugins = []protocol.RoomPlugin{}
	}
	roomPluginsJSON, err := encodeRoomPlugins(c.RoomPlugins)
	if err != nil {
		return c.Channel, err
	}
	var parent any
	if c.ParentID != nil {
		parent = *c.ParentID
	}
	_, err = s.db.Exec(`UPDATE channels SET parent_id=?, name=?, user_limit=?, password_hash=?, position=?, transport_mode=?, p2p_max_peers=?, audio_profile=?, room_plugins_json=? WHERE id=?`,
		parent, c.Name, c.UserLimit, c.PasswordHash, c.Position, c.TransportMode, c.P2PMaxPeers, c.AudioProfile, roomPluginsJSON, c.ID)
	c.HasPassword = c.PasswordHash != ""
	return c.Channel, err
}

func (s *Store) DeleteChannel(channelID string) error {
	res, err := s.db.Exec(`DELETE FROM channels WHERE id = ?`, channelID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

type AttachmentRecord struct {
	protocol.Attachment
	StorageName    string
	StorageBackend string
	Status         string
	MessageID      string
	SHA256         string
}

func (s *Store) CreateAttachment(att AttachmentRecord) (protocol.Attachment, error) {
	if att.ID == "" {
		att.ID = id.New("att")
	}
	if att.CreatedAt.IsZero() {
		att.CreatedAt = time.Now().UTC()
	}
	if att.StorageBackend == "" {
		att.StorageBackend = blobstore.DriverLocal
	}
	if att.Status == "" {
		att.Status = "ready"
	}
	att.URL = "/api/v1/attachments/" + att.ID
	_, err := s.db.Exec(`INSERT INTO attachments (id, channel_id, uploader_id, filename, storage_name, storage_backend, status, message_id, sha256, content_type, size, is_image, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		att.ID, att.ChannelID, att.UploaderID, att.Filename, att.StorageName, att.StorageBackend, att.Status, att.MessageID, att.SHA256, att.ContentType, att.Size, boolInt(att.IsImage), att.CreatedAt.Format(time.RFC3339Nano))
	return att.Attachment, err
}

func (s *Store) CompleteAttachment(attachmentID, contentType string, size int64, isImage bool) (protocol.Attachment, error) {
	res, err := s.db.Exec(`UPDATE attachments SET status = 'ready', content_type = ?, size = ?, is_image = ? WHERE id = ? AND status = 'pending'`,
		contentType, size, boolInt(isImage), attachmentID)
	if err != nil {
		return protocol.Attachment{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return protocol.Attachment{}, ErrNotFound
	}
	rec, err := s.GetAttachment(attachmentID)
	if err != nil {
		return protocol.Attachment{}, err
	}
	return rec.Attachment, nil
}

func (s *Store) DeleteAttachment(attachmentID string) error {
	_, err := s.db.Exec(`DELETE FROM attachments WHERE id = ?`, attachmentID)
	return err
}

func (s *Store) GetAttachment(attachmentID string) (AttachmentRecord, error) {
	var rec AttachmentRecord
	var isImg int
	var created string
	err := s.db.QueryRow(`SELECT id, channel_id, uploader_id, filename, storage_name, storage_backend, status, message_id, sha256, content_type, size, is_image, created_at FROM attachments WHERE id = ?`, attachmentID).
		Scan(&rec.ID, &rec.ChannelID, &rec.UploaderID, &rec.Filename, &rec.StorageName, &rec.StorageBackend, &rec.Status, &rec.MessageID, &rec.SHA256, &rec.ContentType, &rec.Size, &isImg, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return rec, ErrNotFound
	}
	if err != nil {
		return rec, err
	}
	if rec.StorageBackend == "" {
		rec.StorageBackend = blobstore.DriverLocal
	}
	if rec.Status == "" {
		rec.Status = "ready"
	}
	rec.IsImage = isImg != 0
	rec.URL = "/api/v1/attachments/" + rec.ID
	rec.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	return rec, nil
}

func (s *Store) GetAttachmentsByIDs(channelID string, ids []string) ([]protocol.Attachment, error) {
	if len(ids) == 0 {
		return []protocol.Attachment{}, nil
	}
	out := make([]protocol.Attachment, 0, len(ids))
	seen := make(map[string]bool, len(ids))
	for _, aid := range ids {
		aid = strings.TrimSpace(aid)
		if aid == "" || seen[aid] {
			continue
		}
		seen[aid] = true
		rec, err := s.GetAttachment(aid)
		if err != nil {
			return nil, err
		}
		if rec.ChannelID != channelID {
			return nil, ErrNotFound
		}
		out = append(out, rec.Attachment)
	}
	return out, nil
}

func (s *Store) BindAttachmentsToMessage(channelID, uploaderID, messageID string, ids []string) ([]protocol.Attachment, error) {
	if len(ids) == 0 {
		return []protocol.Attachment{}, nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	out, err := bindAttachmentsTx(tx, channelID, uploaderID, messageID, ids)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

func bindAttachmentsTx(tx *sql.Tx, channelID, uploaderID, messageID string, ids []string) ([]protocol.Attachment, error) {
	out := make([]protocol.Attachment, 0, len(ids))
	seen := make(map[string]bool, len(ids))
	for _, aid := range ids {
		aid = strings.TrimSpace(aid)
		if aid == "" || seen[aid] {
			continue
		}
		seen[aid] = true
		var rec AttachmentRecord
		var isImg int
		var created string
		err := tx.QueryRow(`SELECT id, channel_id, uploader_id, filename, storage_name, storage_backend, status, message_id, sha256, content_type, size, is_image, created_at FROM attachments WHERE id = ?`, aid).
			Scan(&rec.ID, &rec.ChannelID, &rec.UploaderID, &rec.Filename, &rec.StorageName, &rec.StorageBackend, &rec.Status, &rec.MessageID, &rec.SHA256, &rec.ContentType, &rec.Size, &isImg, &created)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNotFound
		}
		if err != nil {
			return nil, err
		}
		if rec.ChannelID != channelID {
			return nil, ErrNotFound
		}
		if uploaderID != "" && rec.UploaderID != uploaderID {
			return nil, ErrNotFound
		}
		if rec.Status != "ready" {
			return nil, ErrAttachmentNotReady
		}
		if rec.MessageID != "" {
			return nil, ErrAttachmentAlreadyBound
		}
		rec.IsImage = isImg != 0
		rec.URL = "/api/v1/attachments/" + rec.ID
		rec.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		if messageID != "" {
			if _, err := tx.Exec(`UPDATE attachments SET message_id = ? WHERE id = ?`, messageID, rec.ID); err != nil {
				return nil, err
			}
		}
		out = append(out, rec.Attachment)
	}
	return out, nil
}

func (s *Store) CreateMessageWithAttachments(channelID, authorID, authorName, content string, attachmentIDs []string) (protocol.Message, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return protocol.Message{}, err
	}
	defer func() { _ = tx.Rollback() }()

	msgID := id.New("msg")
	attachments, err := bindAttachmentsTx(tx, channelID, authorID, msgID, attachmentIDs)
	if err != nil {
		return protocol.Message{}, err
	}
	if content == "" && len(attachments) == 0 {
		return protocol.Message{}, errors.New("empty message")
	}
	attJSON, _ := json.Marshal(attachments)
	m := protocol.Message{
		ID:                msgID,
		ChannelID:         channelID,
		AuthorID:          authorID,
		AuthorDisplayName: authorName,
		Content:           content,
		Pinned:            false,
		Attachments:       attachments,
		CreatedAt:         time.Now().UTC(),
	}
	if _, err := tx.Exec(`INSERT INTO messages (id, channel_id, author_id, author_display_name, content, pinned, attachments_json, created_at)
		VALUES (?, ?, ?, ?, ?, 0, ?, ?)`,
		m.ID, m.ChannelID, m.AuthorID, m.AuthorDisplayName, m.Content, string(attJSON), m.CreatedAt.Format(time.RFC3339Nano)); err != nil {
		return protocol.Message{}, err
	}
	if err := tx.Commit(); err != nil {
		return protocol.Message{}, err
	}
	return m, nil
}

func (s *Store) ListOrphanAttachments(cutoff time.Time, limit int) ([]AttachmentRecord, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := s.db.Query(`SELECT id, channel_id, uploader_id, filename, storage_name, storage_backend, status, message_id, sha256, content_type, size, is_image, created_at
		FROM attachments
		WHERE status = 'pending' OR (status = 'ready' AND message_id = '')
		ORDER BY created_at ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]AttachmentRecord, 0)
	for rows.Next() {
		var rec AttachmentRecord
		var isImg int
		var created string
		if err := rows.Scan(&rec.ID, &rec.ChannelID, &rec.UploaderID, &rec.Filename, &rec.StorageName, &rec.StorageBackend, &rec.Status, &rec.MessageID, &rec.SHA256, &rec.ContentType, &rec.Size, &isImg, &created); err != nil {
			return nil, err
		}
		rec.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		if !rec.CreatedAt.Before(cutoff) {
			continue
		}
		if rec.StorageBackend == "" {
			rec.StorageBackend = blobstore.DriverLocal
		}
		rec.IsImage = isImg != 0
		rec.URL = "/api/v1/attachments/" + rec.ID
		out = append(out, rec)
		if len(out) >= limit {
			break
		}
	}
	return out, rows.Err()
}

func (s *Store) StorageStats() (map[string]blobstore.BackendStats, error) {
	stats := map[string]blobstore.BackendStats{
		blobstore.DriverLocal:     {},
		blobstore.DriverAliyunOSS: {},
		blobstore.DriverS3:        {},
	}
	rows, err := s.db.Query(`SELECT storage_backend, COUNT(*), COALESCE(SUM(size), 0) FROM attachments GROUP BY storage_backend`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var backend string
		var bs blobstore.BackendStats
		if err := rows.Scan(&backend, &bs.Count, &bs.Bytes); err != nil {
			return nil, err
		}
		if backend == "" {
			backend = blobstore.DriverLocal
		}
		stats[backend] = bs
	}
	return stats, rows.Err()
}

func (s *Store) CreateMessage(channelID, authorID, authorName, content string, attachments ...protocol.Attachment) (protocol.Message, error) {
	if attachments == nil {
		attachments = []protocol.Attachment{}
	}
	attJSON, _ := json.Marshal(attachments)
	m := protocol.Message{
		ID:                id.New("msg"),
		ChannelID:         channelID,
		AuthorID:          authorID,
		AuthorDisplayName: authorName,
		Content:           content,
		Pinned:            false,
		Attachments:       attachments,
		CreatedAt:         time.Now().UTC(),
	}
	_, err := s.db.Exec(`INSERT INTO messages (id, channel_id, author_id, author_display_name, content, pinned, attachments_json, created_at)
		VALUES (?, ?, ?, ?, ?, 0, ?, ?)`,
		m.ID, m.ChannelID, m.AuthorID, m.AuthorDisplayName, m.Content, string(attJSON), m.CreatedAt.Format(time.RFC3339Nano))
	return m, err
}

func (s *Store) GetMessage(channelID, messageID string) (protocol.Message, error) {
	var m protocol.Message
	var pinned int
	var attJSON, created string
	var edited sql.NullString
	err := s.db.QueryRow(`SELECT id, channel_id, author_id, author_display_name, content, pinned, attachments_json, created_at, edited_at FROM messages WHERE channel_id = ? AND id = ?`, channelID, messageID).
		Scan(&m.ID, &m.ChannelID, &m.AuthorID, &m.AuthorDisplayName, &m.Content, &pinned, &attJSON, &created, &edited)
	if errors.Is(err, sql.ErrNoRows) {
		return m, ErrNotFound
	}
	if err != nil {
		return m, err
	}
	m.Pinned = pinned != 0
	m.Attachments = decodeAttachments(attJSON)
	m.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	if edited.Valid {
		t, _ := time.Parse(time.RFC3339Nano, edited.String)
		m.EditedAt = &t
	}
	return m, nil
}

func (s *Store) SetMessagePinned(channelID, messageID string, pinned bool) (protocol.Message, error) {
	res, err := s.db.Exec(`UPDATE messages SET pinned = ? WHERE channel_id = ? AND id = ?`, boolInt(pinned), channelID, messageID)
	if err != nil {
		return protocol.Message{}, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return protocol.Message{}, ErrNotFound
	}
	return s.GetMessage(channelID, messageID)
}

func (s *Store) ListMessages(channelID string, limit int) ([]protocol.Message, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	rows, err := s.db.Query(`SELECT id, channel_id, author_id, author_display_name, content, pinned, attachments_json, created_at, edited_at FROM messages WHERE channel_id = ? ORDER BY created_at DESC LIMIT ?`, channelID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	rev := make([]protocol.Message, 0)
	for rows.Next() {
		var m protocol.Message
		var pinned int
		var attJSON, created string
		var edited sql.NullString
		if err := rows.Scan(&m.ID, &m.ChannelID, &m.AuthorID, &m.AuthorDisplayName, &m.Content, &pinned, &attJSON, &created, &edited); err != nil {
			return nil, err
		}
		m.Pinned = pinned != 0
		m.Attachments = decodeAttachments(attJSON)
		m.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		if edited.Valid {
			t, _ := time.Parse(time.RFC3339Nano, edited.String)
			m.EditedAt = &t
		}
		rev = append(rev, m)
	}
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	return rev, rows.Err()
}

func decodeAttachments(raw string) []protocol.Attachment {
	var out []protocol.Attachment
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &out)
	}
	if out == nil {
		out = []protocol.Attachment{}
	}
	return out
}

func encodeRoomPlugins(plugins []protocol.RoomPlugin) (string, error) {
	if plugins == nil {
		plugins = []protocol.RoomPlugin{}
	}
	b, err := json.Marshal(plugins)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func decodeRoomPlugins(raw string) []protocol.RoomPlugin {
	if strings.TrimSpace(raw) == "" {
		return []protocol.RoomPlugin{}
	}
	var parsed []protocol.RoomPlugin
	if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
		return []protocol.RoomPlugin{}
	}
	out := make([]protocol.RoomPlugin, 0, len(parsed))
	for _, p := range parsed {
		// Defense-in-depth: never emit non-web-extension or incomplete
		// declarations even if the SQLite database was modified out-of-band.
		if p.Kind != protocol.RoomPluginKindWebExtension || p.ID == "" || p.Version == "" {
			continue
		}
		out = append(out, p)
	}
	return out
}

func (s *Store) ensureColumn(table, column, colDef string) error {
	rows, err := s.db.Query(fmt.Sprintf(`PRAGMA table_info(%s)`, table))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull int
		var dflt sql.NullString
		var pk int
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return err
		}
		if name == column {
			return nil
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	_, err = s.db.Exec(fmt.Sprintf(`ALTER TABLE %s ADD COLUMN %s %s`, table, column, colDef))
	return err
}

// BackupToWriter writes a consistent tar.gz backup containing a SQLite VACUUM INTO snapshot
// and config.yaml (using configBytes fallback if configPath does not exist).
func (s *Store) BackupToWriter(w io.Writer, configPath string, configFallback []byte) error {
	tmpDir, err := os.MkdirTemp("", "rushhush-backup-*")
	if err != nil {
		return fmt.Errorf("create temp backup dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	snapPath := filepath.Join(tmpDir, "rushhush.db")
	escaped := strings.ReplaceAll(snapPath, `'`, `''`)
	if _, err := s.db.Exec(fmt.Sprintf(`VACUUM INTO '%s'`, escaped)); err != nil {
		return fmt.Errorf("sqlite vacuum into snapshot: %w", err)
	}

	gw := gzip.NewWriter(w)
	defer gw.Close()
	tw := tar.NewWriter(gw)
	defer tw.Close()

	if err := addFileToTar(tw, snapPath, "rushhush.db"); err != nil {
		return err
	}

	if configPath != "" {
		if data, err := os.ReadFile(configPath); err == nil {
			return addBytesToTar(tw, data, "config.yaml")
		}
	}
	if len(configFallback) > 0 {
		return addBytesToTar(tw, configFallback, "config.yaml")
	}
	return nil
}

// CreateBackupFile writes a backup tar.gz archive to outPath (creating parent directories if needed).
func (s *Store) CreateBackupFile(outPath, configPath string, configFallback []byte) error {
	if err := os.MkdirAll(filepath.Dir(outPath), 0o700); err != nil {
		return err
	}
	tmpPath := outPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := s.BackupToWriter(f, configPath, configFallback); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}
	return os.Rename(tmpPath, outPath)
}

func addFileToTar(tw *tar.Writer, path, name string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	hdr := &tar.Header{
		Name:    name,
		Mode:    0o600,
		Size:    info.Size(),
		ModTime: time.Now().UTC(),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	_, err = io.Copy(tw, f)
	return err
}

func addBytesToTar(tw *tar.Writer, data []byte, name string) error {
	hdr := &tar.Header{
		Name:    name,
		Mode:    0o600,
		Size:    int64(len(data)),
		ModTime: time.Now().UTC(),
	}
	if err := tw.WriteHeader(hdr); err != nil {
		return err
	}
	_, err := tw.Write(data)
	return err
}

func (s *Store) AddAuditLog(actorID, action, targetType, targetID string, meta map[string]any) {
	if meta == nil {
		meta = map[string]any{}
	}
	raw, _ := json.Marshal(meta)
	_, _ = s.db.Exec(`INSERT INTO audit_logs (id, actor_id, action, target_type, target_id, meta_json, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)`,
		id.New("aud"), actorID, action, targetType, targetID, string(raw), time.Now().UTC().Format(time.RFC3339Nano))
}

func (s *Store) ListAuditLogs(limit int) ([]protocol.AuditLog, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.Query(`SELECT id, actor_id, action, target_type, target_id, meta_json, created_at FROM audit_logs ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]protocol.AuditLog, 0)
	for rows.Next() {
		var al protocol.AuditLog
		var metaRaw, created string
		if err := rows.Scan(&al.ID, &al.ActorID, &al.Action, &al.TargetType, &al.TargetID, &metaRaw, &created); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(metaRaw), &al.Meta)
		al.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		out = append(out, al)
	}
	return out, rows.Err()
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func isUniqueErr(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return contains(msg, "UNIQUE constraint failed")
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 || indexStr(s, sub) >= 0)
}

func indexStr(s, sub string) int {
	for i := 0; i <= len(s)-len(sub); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
