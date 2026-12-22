package protocol

import "time"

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

type Channel struct {
	ID            string        `json:"id"`
	ParentID      *string       `json:"parentId"`
	Name          string        `json:"name"`
	Kind          string        `json:"kind"` // category | voice | text
	UserLimit     int           `json:"userLimit"`
	Position      int           `json:"position"`
	TransportMode TransportMode `json:"transportMode"`
	P2PMaxPeers   int           `json:"p2pMaxPeers"`
	AudioProfile  string        `json:"audioProfile"` // voice | music
	IsTemporary   bool          `json:"isTemporary"`
	HasPassword   bool          `json:"hasPassword"`
}

type Message struct {
	ID                string     `json:"id"`
	ChannelID         string     `json:"channelId"`
	AuthorID          string     `json:"authorId"`
	AuthorDisplayName string     `json:"authorDisplayName"`
	Content           string     `json:"content"`
	CreatedAt         time.Time  `json:"createdAt"`
	EditedAt          *time.Time `json:"editedAt"`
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

type RtcCredentials struct {
	URL       string    `json:"url"`
	Token     string    `json:"token"`
	RoomName  string    `json:"roomName"`
	ExpiresAt time.Time `json:"expiresAt"`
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
	UserID          string          `json:"userId"`
	DisplayName     string          `json:"displayName"`
	Platform        string          `json:"platform"`
	SupportsP2P     bool            `json:"supportsEasyTierP2p"`
	PrivacyRelay    bool            `json:"privacyRelayOnly"`
	Muted           bool            `json:"muted"`
	Deafened        bool            `json:"deafened"`
	ServerMuted     bool            `json:"serverMuted"`
	ActiveTransport ActiveTransport `json:"activeTransport"`
	RTTMs           int             `json:"rttMs,omitempty"`
	VirtualIPv4     string          `json:"virtualIpv4,omitempty"`
	AudioPort       int             `json:"audioPort,omitempty"`
}

type ServerSettings struct {
	Name                 string        `json:"name"`
	RegistrationMode     string        `json:"registrationMode"`
	AllowGuest           bool          `json:"allowGuest"`
	MaxUsers             int           `json:"maxUsers"`
	DefaultTransportMode TransportMode `json:"defaultTransportMode"`
	DefaultP2PMaxPeers   int           `json:"defaultP2pMaxPeers"`
	ExtraBootstrapPeers  []string      `json:"extraBootstrapPeers"`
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
