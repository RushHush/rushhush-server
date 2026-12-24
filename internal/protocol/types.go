package protocol

import (
	"encoding/json"
	"strings"
	"time"
)

// TransportMode defines a channel's routing policy.
type TransportMode string

const (
	TransportAuto   TransportMode = "auto"
	TransportServer TransportMode = "server"
	TransportP2P    TransportMode = "p2p"
)

// ActiveTransport describes how a client is currently exchanging voice media.
type ActiveTransport string

const (
	ActiveSFU        ActiveTransport = "sfu"
	ActiveP2PDirect  ActiveTransport = "p2p_direct"
	ActiveP2PRelayed ActiveTransport = "p2p_relayed"
)

// Role defines RBAC authorization levels.
type Role string

const (
	RoleOwner     Role = "owner"
	RoleAdmin     Role = "admin"
	RoleModerator Role = "moderator"
	RoleMember    Role = "member"
	RoleGuest     Role = "guest"
)

// APIError matches specs/error-codes.md.
type APIError struct {
	Code    string         `json:"code"`
	Message string         `json:"message"`
	Details map[string]any `json:"details,omitempty"`
}

// ServerInfo matches GET /api/v1/server/info.
type ServerInfo struct {
	Name                 string        `json:"name"`
	Version              string        `json:"version"`
	LogoURL              string        `json:"logoUrl,omitempty"`
	RegistrationMode     string        `json:"registrationMode"`
	AllowGuest           bool          `json:"allowGuest"`
	DefaultTransportMode TransportMode `json:"defaultTransportMode"`
	P2PEnabled           bool          `json:"p2pEnabled"`
	SFUEnabled           bool          `json:"sfuEnabled"`
	GameLanEnabled       bool          `json:"gameLanEnabled"`
	Capabilities         []string      `json:"capabilities,omitempty"`
	// PluginRegistryURL is the effective plugin registry index URL (official
	// default when not customized).
	PluginRegistryURL string `json:"pluginRegistryUrl,omitempty"`
	// PluginTrustedKeys are server-declared custom registry Ed25519 public
	// keys (standard Base64). Clients must confirm before trusting them.
	PluginTrustedKeys []string `json:"pluginTrustedKeys,omitempty"`
}

// ReadinessResponse matches GET /api/v1/readyz.
type ReadinessResponse struct {
	Status     string            `json:"status"`
	Components map[string]string `json:"components"`
}

type User struct {
	ID          string    `json:"id"`
	Username    string    `json:"username"`
	DisplayName string    `json:"displayName"`
	AvatarURL   string    `json:"avatarUrl,omitempty"`
	Role        Role      `json:"role"`
	IsGuest     bool      `json:"isGuest"`
	Banned      bool      `json:"banned,omitempty"`
	CreatedAt   time.Time `json:"createdAt"`
}

type TokenPair struct {
	AccessToken  string `json:"accessToken"`
	RefreshToken string `json:"refreshToken,omitempty"`
	ExpiresInSec int    `json:"expiresInSec"`
}

type AuthResponse struct {
	User   User      `json:"user"`
	Tokens TokenPair `json:"tokens"`
}

// RoomPluginKindWebExtension is the only plugin kind permitted in Channel.RoomPlugins.
const RoomPluginKindWebExtension = "web-extension"

// RoomPlugin declares a sandboxed web-extension plugin attached to a channel
// (specs/plugin-bridge-sdk.md §8, specs/schemas/plugin-room-plugins.schema.json).
type RoomPlugin struct {
	ID          string   `json:"id"`
	Kind        string   `json:"kind"`
	Version     string   `json:"version"`
	Permissions []string `json:"permissions,omitempty"`
	KeyID       string   `json:"keyId,omitempty"`
	DownloadURL string   `json:"downloadUrl,omitempty"`
	SHA256      string   `json:"sha256,omitempty"`
	Size        int64    `json:"size,omitempty"`
	Note        string   `json:"note,omitempty"`
}

// MarshalJSON preserves the distinction between omitted Permissions (nil) and
// an explicitly declared empty permission list ([]string{}), which desktop
// clients treat differently during declaration-mismatch checks.
func (p RoomPlugin) MarshalJSON() ([]byte, error) {
	type wire struct {
		ID          string    `json:"id"`
		Kind        string    `json:"kind"`
		Version     string    `json:"version"`
		Permissions *[]string `json:"permissions,omitempty"`
		KeyID       string    `json:"keyId,omitempty"`
		DownloadURL string    `json:"downloadUrl,omitempty"`
		SHA256      string    `json:"sha256,omitempty"`
		Size        int64     `json:"size,omitempty"`
		Note        string    `json:"note,omitempty"`
	}
	w := wire{
		ID:          p.ID,
		Kind:        p.Kind,
		Version:     p.Version,
		KeyID:       p.KeyID,
		DownloadURL: p.DownloadURL,
		SHA256:      p.SHA256,
		Size:        p.Size,
		Note:        p.Note,
	}
	if p.Permissions != nil {
		perms := p.Permissions
		w.Permissions = &perms
	}
	return json.Marshal(w)
}

type Channel struct {
	ID            string        `json:"id"`
	ParentID      *string       `json:"parentId"`
	Name          string        `json:"name"`
	Kind          string        `json:"kind"` // category | voice | text
	UserLimit     int           `json:"userLimit"`
	Position      int           `json:"position"`
	TransportMode TransportMode `json:"transportMode"`
	P2PMaxPeers   int           `json:"p2pMaxPeers"`
	AudioProfile  string        `json:"audioProfile"` // low | voice | high | music
	IsTemporary   bool          `json:"isTemporary"`
	HasPassword   bool          `json:"hasPassword"`
	RoomPlugins   []RoomPlugin  `json:"roomPlugins"`
}

// MarshalJSON guarantees RoomPlugins is always serialized as a JSON array ([]
// when empty, never null) to match OpenAPI Channel.roomPlugins.
func (c Channel) MarshalJSON() ([]byte, error) {
	type channelAlias Channel
	out := channelAlias(c)
	if out.RoomPlugins == nil {
		out.RoomPlugins = []RoomPlugin{}
	}
	return json.Marshal(out)
}

type Attachment struct {
	ID          string    `json:"id"`
	ChannelID   string    `json:"channelId"`
	UploaderID  string    `json:"uploaderId"`
	Filename    string    `json:"filename"`
	ContentType string    `json:"contentType"`
	Size        int64     `json:"size"`
	IsImage     bool      `json:"isImage"`
	URL         string    `json:"url"`
	CreatedAt   time.Time `json:"createdAt"`
}

type Message struct {
	ID                string       `json:"id"`
	ChannelID         string       `json:"channelId"`
	AuthorID          string       `json:"authorId"`
	AuthorDisplayName string       `json:"authorDisplayName"`
	Content           string       `json:"content"`
	Pinned            bool         `json:"pinned"`
	Attachments       []Attachment `json:"attachments"`
	CreatedAt         time.Time    `json:"createdAt"`
	EditedAt          *time.Time   `json:"editedAt"`
}

type LogLine struct {
	TS      time.Time `json:"ts"`
	Source  string    `json:"source"`
	Level   string    `json:"level"`
	Message string    `json:"message"`
}

type Invite struct {
	Code      string     `json:"code"`
	CreatedBy string     `json:"createdBy"`
	MaxUses   int        `json:"maxUses"`
	UsedCount int        `json:"usedCount"`
	ExpiresAt *time.Time `json:"expiresAt"`
	CreatedAt time.Time  `json:"createdAt"`
}

type AuditLog struct {
	ID         string         `json:"id"`
	ActorID    string         `json:"actorId"`
	Action     string         `json:"action"`
	TargetType string         `json:"targetType"`
	TargetID   string         `json:"targetId"`
	Meta       map[string]any `json:"meta,omitempty"`
	CreatedAt  time.Time      `json:"createdAt"`
}

type ICEServer struct {
	URLs []string `json:"urls"`
}

type RtcCredentials struct {
	URL        string      `json:"url"`
	Token      string      `json:"token,omitempty"`
	RoomName   string      `json:"roomName"`
	ICEServers []ICEServer `json:"iceServers,omitempty"`
	ExpiresAt  time.Time   `json:"expiresAt"`
}

type MeshTicket struct {
	Version        int       `json:"version"`
	NetworkName    string    `json:"networkName"`
	NetworkSecret  string    `json:"networkSecret"`
	KeyRevision    int       `json:"keyRevision"`
	BootstrapPeers []string  `json:"bootstrapPeers"`
	VirtualIPv4    string    `json:"virtualIpv4"`
	AudioPort      int       `json:"audioPort"`
	RelayOnly      bool      `json:"relayOnly"`
	PrivateMode    bool      `json:"privateMode"`
	KCPProxy       bool      `json:"kcpProxy,omitempty"`
	LatencyFirst   bool      `json:"latencyFirst,omitempty"`
	MTU            int       `json:"mtu,omitempty"`
	SubnetProxies  []string  `json:"subnetProxies,omitempty"`
	ExpiresAt      time.Time `json:"expiresAt"`
}

type JoinChannelResponse struct {
	ChannelID        string          `json:"channelId"`
	InitialTransport ActiveTransport `json:"initialTransport"`
	Reason           string          `json:"reason,omitempty"`
	RTC              RtcCredentials  `json:"rtc"`
	MeshTicket       *MeshTicket     `json:"meshTicket,omitempty"`
}

type VoiceMemberState struct {
	UserID           string          `json:"userId"`
	DisplayName      string          `json:"displayName"`
	Platform         string          `json:"platform"`
	SupportsP2P      bool            `json:"supportsEasyTierP2p"`
	PrivacyRelay     bool            `json:"privacyRelayOnly"`
	Muted            bool            `json:"muted"`
	Deafened         bool            `json:"deafened"`
	ServerMuted      bool            `json:"serverMuted"`
	ActiveTransport  ActiveTransport `json:"activeTransport"`
	RTTMs            int             `json:"rttMs,omitempty"`
	AudioTier        string          `json:"audioTier,omitempty"`
	AudioBitrateKbps int             `json:"audioBitrateKbps,omitempty"`
	VirtualIPv4      string          `json:"virtualIpv4,omitempty"`
	AudioPort        int             `json:"audioPort,omitempty"`
	GameLanActive    bool            `json:"gameLanActive,omitempty"`
	GameLanChannelID string          `json:"gameLanChannelId,omitempty"`
	Capabilities     []string        `json:"capabilities,omitempty"`
}

// StreamKind identifies one logical media stream a voice member publishes
// through the embedded SFU. Forwarded tracks are keyed by
// (sourceUserID, StreamKind). Legacy single-track voice clients only ever
// publish StreamKindAudio, which is also the default whenever nothing else can
// be inferred from a track.
type StreamKind string

const (
	// StreamKindAudio is the member's microphone Opus track (legacy default).
	StreamKindAudio StreamKind = "audio"
	// StreamKindScreenVideo is a screen-share video track (VP8/H264 passthrough).
	StreamKindScreenVideo StreamKind = "screen_video"
	// StreamKindScreenAudio is the system/application audio captured alongside a screen share.
	StreamKindScreenAudio StreamKind = "screen_audio"
)

// CapabilityMediaScreen is advertised by the server when its SFU can forward
// screen_video/screen_audio streams, and by clients (auth.hello /
// session.capabilities_update) that want to RECEIVE those streams. Clients that
// do not advertise it are never offered screen tracks, so legacy audio-only
// SDP stays unchanged.
const CapabilityMediaScreen = "media.screen"

// ParseStreamKind validates and normalizes a wire streamKind value.
func ParseStreamKind(raw string) (StreamKind, bool) {
	switch k := StreamKind(strings.ToLower(strings.TrimSpace(raw))); k {
	case StreamKindAudio, StreamKindScreenVideo, StreamKindScreenAudio:
		return k, true
	default:
		return "", false
	}
}

// IsScreen reports whether k belongs to a screen share (screen_video or screen_audio).
func (k StreamKind) IsScreen() bool {
	return k == StreamKindScreenVideo || k == StreamKindScreenAudio
}

// IsAudio reports whether k carries audio (audio or screen_audio).
func (k StreamKind) IsAudio() bool {
	return k == StreamKindAudio || k == StreamKindScreenAudio
}

// MediaStreamState describes one published stream in a voice room, as carried
// by the `media.state` WebSocket event.
type MediaStreamState struct {
	UserID     string     `json:"userId"`
	StreamKind StreamKind `json:"streamKind"`
	// TrackID / StreamID are the identifiers subscribers see on the SFU-forwarded
	// track (MediaStreamTrack.id / msid stream id), e.g. "screen_video-<userId>"
	// and "screen-<userId>".
	TrackID  string `json:"trackId"`
	StreamID string `json:"streamId"`
	// SourceTrackID is the publisher's local track id as announced in media.publish.
	SourceTrackID string `json:"sourceTrackId,omitempty"`
	// Codec is the negotiated MIME type once RTP is flowing (e.g. "video/VP8").
	Codec string `json:"codec,omitempty"`
	// Forwarding is true once the SFU receives live RTP for this stream.
	Forwarding bool  `json:"forwarding"`
	StartedAt  int64 `json:"startedAt"`
}

// NormalizeCapabilities trims, lowercases, drops empties, and deduplicates
// capability identifiers while preserving first-seen order.
func NormalizeCapabilities(caps []string) []string {
	if len(caps) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(caps))
	out := make([]string, 0, len(caps))
	for _, raw := range caps {
		c := strings.ToLower(strings.TrimSpace(raw))
		if c == "" {
			continue
		}
		if _, exists := seen[c]; exists {
			continue
		}
		seen[c] = struct{}{}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// HasCapability reports whether target is present in caps (case-insensitive, trimmed).
func HasCapability(caps []string, target string) bool {
	want := strings.ToLower(strings.TrimSpace(target))
	if want == "" || len(caps) == 0 {
		return false
	}
	for _, raw := range caps {
		if strings.ToLower(strings.TrimSpace(raw)) == want {
			return true
		}
	}
	return false
}

// NormalizeAudioProfile validates and normalizes a 4-tier Opus profile string.
// Accepts "low", "voice", "standard" (alias -> "voice"), "high", and "music".
// Empty string defaults to "voice".
func NormalizeAudioProfile(raw string) (string, bool) {
	switch raw {
	case "", "voice", "standard":
		return "voice", true
	case "low":
		return "low", true
	case "high":
		return "high", true
	case "music":
		return "music", true
	default:
		return "", false
	}
}

// AudioProfileRank returns the ascending quality/bitrate rank (0=low .. 3=music).
func AudioProfileRank(profile string) int {
	norm, ok := NormalizeAudioProfile(profile)
	if !ok {
		return 1
	}
	switch norm {
	case "low":
		return 0
	case "voice":
		return 1
	case "high":
		return 2
	case "music":
		return 3
	default:
		return 1
	}
}

// AudioProfileBitrateKbps returns the canonical target Opus bitrate in kbps for a tier.
func AudioProfileBitrateKbps(profile string) int {
	norm, ok := NormalizeAudioProfile(profile)
	if !ok {
		return 64
	}
	switch norm {
	case "low":
		return 32
	case "voice":
		return 64
	case "high":
		return 96
	case "music":
		return 128
	default:
		return 64
	}
}

type ServerSettings struct {
	Name                 string        `json:"name"`
	RegistrationMode     string        `json:"registrationMode"`
	AllowGuest           bool          `json:"allowGuest"`
	MaxUsers             int           `json:"maxUsers"`
	DefaultTransportMode TransportMode `json:"defaultTransportMode"`
	DefaultP2PMaxPeers   int           `json:"defaultP2pMaxPeers"`
	ExtraBootstrapPeers  []string      `json:"extraBootstrapPeers"`
	PluginRegistryURL    string        `json:"pluginRegistryUrl"`
	PluginTrustedKeys    []string      `json:"pluginTrustedKeys"`
}

type GameLanSettings struct {
	Enabled          bool     `json:"enabled"`
	AllowGuests      bool     `json:"allowGuests"`
	IsolateByChannel bool     `json:"isolateByChannel"`
	WhitelistMode    string   `json:"whitelistMode"` // prefix | exact
	CIDR             string   `json:"cidr"`
	MTU              int      `json:"mtu"`
	DHCP             bool     `json:"dhcp"`
	KCPProxy         bool     `json:"kcpProxy"`
	LatencyFirst     bool     `json:"latencyFirst"`
	EnableRelay      bool     `json:"enableRelay"`
	SubnetProxies    []string `json:"subnetProxies"`
}

type WsEnvelope struct {
	ID      string `json:"id"`
	Type    string `json:"type"`
	TS      int64  `json:"ts"`
	Seq     uint64 `json:"seq,omitempty"`
	Payload any    `json:"payload"`
}
