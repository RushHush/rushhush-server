package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/rushhush/rushhush-server/internal/config"
	"github.com/rushhush/rushhush-server/internal/id"
	"github.com/rushhush/rushhush-server/internal/protocol"
	_ "modernc.org/sqlite"
)

var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("conflict")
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
	is_temporary INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS messages (
	id TEXT PRIMARY KEY,
	channel_id TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
	author_id TEXT NOT NULL,
	author_display_name TEXT NOT NULL,
	content TEXT NOT NULL,
	created_at TEXT NOT NULL,
	edited_at TEXT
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
	rows, err := s.db.Query(`SELECT id, parent_id, name, kind, user_limit, password_hash, position, transport_mode, p2p_max_peers, audio_profile, is_temporary FROM channels ORDER BY position ASC, id ASC`)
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
		if err := rows.Scan(&c.ID, &parent, &c.Name, &c.Kind, &c.UserLimit, &pwHash, &c.Position, &c.TransportMode, &c.P2PMaxPeers, &c.AudioProfile, &isTemp); err != nil {
			return nil, err
		}
		if parent.Valid {
			p := parent.String
			c.ParentID = &p
		}
		c.HasPassword = pwHash != ""
		c.IsTemporary = isTemp != 0
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Store) GetChannel(channelID string) (ChannelRecord, error) {
	var cr ChannelRecord
	var parent sql.NullString
	var isTemp int
	err := s.db.QueryRow(`SELECT id, parent_id, name, kind, user_limit, password_hash, position, transport_mode, p2p_max_peers, audio_profile, is_temporary FROM channels WHERE id = ?`, channelID).
		Scan(&cr.ID, &parent, &cr.Name, &cr.Kind, &cr.UserLimit, &cr.PasswordHash, &cr.Position, &cr.TransportMode, &cr.P2PMaxPeers, &cr.AudioProfile, &isTemp)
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
	var parent any
	if c.ParentID != nil {
		parent = *c.ParentID
	}
	_, err := s.db.Exec(`INSERT INTO channels (id, parent_id, name, kind, user_limit, password_hash, position, transport_mode, p2p_max_peers, audio_profile, is_temporary)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.ID, parent, c.Name, c.Kind, c.UserLimit, c.PasswordHash, c.Position, c.TransportMode, c.P2PMaxPeers, c.AudioProfile, boolInt(c.IsTemporary))
	c.HasPassword = c.PasswordHash != ""
	return c.Channel, err
}

func (s *Store) UpdateChannel(c ChannelRecord) (protocol.Channel, error) {
	var parent any
	if c.ParentID != nil {
		parent = *c.ParentID
	}
	_, err := s.db.Exec(`UPDATE channels SET parent_id=?, name=?, user_limit=?, password_hash=?, position=?, transport_mode=?, p2p_max_peers=?, audio_profile=? WHERE id=?`,
		parent, c.Name, c.UserLimit, c.PasswordHash, c.Position, c.TransportMode, c.P2PMaxPeers, c.AudioProfile, c.ID)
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

func (s *Store) CreateMessage(channelID, authorID, authorName, content string) (protocol.Message, error) {
	m := protocol.Message{
		ID:                id.New("msg"),
		ChannelID:         channelID,
		AuthorID:          authorID,
		AuthorDisplayName: authorName,
		Content:           content,
		CreatedAt:         time.Now().UTC(),
	}
	_, err := s.db.Exec(`INSERT INTO messages (id, channel_id, author_id, author_display_name, content, created_at)
		VALUES (?, ?, ?, ?, ?, ?)`,
		m.ID, m.ChannelID, m.AuthorID, m.AuthorDisplayName, m.Content, m.CreatedAt.Format(time.RFC3339Nano))
	return m, err
}

func (s *Store) ListMessages(channelID string, limit int) ([]protocol.Message, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}
	rows, err := s.db.Query(`SELECT id, channel_id, author_id, author_display_name, content, created_at, edited_at FROM messages WHERE channel_id = ? ORDER BY created_at DESC LIMIT ?`, channelID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	rev := make([]protocol.Message, 0)
	for rows.Next() {
		var m protocol.Message
		var created string
		var edited sql.NullString
		if err := rows.Scan(&m.ID, &m.ChannelID, &m.AuthorID, &m.AuthorDisplayName, &m.Content, &created, &edited); err != nil {
			return nil, err
		}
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
