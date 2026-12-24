package mesh

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"sync"
	"time"

	"github.com/rushhush/rushhush-server/internal/protocol"
)

type channelState struct {
	networkName string
	secret      string
	revision    int
	nextHost    int
	subnetOctet int
	userIPs     map[string]string
	updatedAt   time.Time
}

// Manager issues and rotates room-scoped EasyTier MeshTickets without modifying EasyTier source.
type Manager struct {
	mu             sync.Mutex
	serverID       string
	bootstrapPeers []string
	nextSubnet     int
	voiceChannels  map[string]*channelState
	gameChannels   map[string]*channelState
}

func NewManager(serverID string, bootstrapPeers []string) *Manager {
	return &Manager{
		serverID:       serverID,
		bootstrapPeers: append([]string{}, bootstrapPeers...),
		nextSubnet:     1,
		voiceChannels:  make(map[string]*channelState),
		gameChannels:   make(map[string]*channelState),
	}
}

func (m *Manager) SetBootstrapPeers(peers []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.bootstrapPeers = append([]string{}, peers...)
}

func (m *Manager) GenerateSecret() (string, error) {
	return GenerateSecret()
}

// GenerateSecret creates a 256-bit CSPRNG secret encoded as base64url.
func GenerateSecret() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate mesh secret: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// NetworkName builds a channel-isolated EasyTier network name.
func NetworkName(serverShortID, channelID string) string {
	return fmt.Sprintf("rh-%s-%s", serverShortID, channelID)
}

func GameNetworkName(serverShortID, channelID string) string {
	return fmt.Sprintf("rhg-%s-%s", serverShortID, channelID)
}

func (m *Manager) getOrCreateLocked(store map[string]*channelState, name, baseIP string) (*channelState, error) {
	st, ok := store[name]
	if ok {
		return st, nil
	}
	sec, err := GenerateSecret()
	if err != nil {
		return nil, err
	}
	octet := m.nextSubnet
	m.nextSubnet++
	if m.nextSubnet > 250 {
		m.nextSubnet = 1
	}
	st = &channelState{
		networkName: name,
		secret:      sec,
		revision:    1,
		nextHost:    2,
		subnetOctet: octet,
		userIPs:     make(map[string]string),
		updatedAt:   time.Now(),
	}
	_ = baseIP
	store[name] = st
	return st, nil
}

func (m *Manager) IssueVoiceTicket(channelID, userID string, relayOnly bool) (protocol.MeshTicket, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	netName := NetworkName(m.serverID, channelID)
	st, err := m.getOrCreateLocked(m.voiceChannels, netName, "10.144")
	if err != nil {
		return protocol.MeshTicket{}, err
	}
	ip := m.assignIPLocked(st, "10.144", userID)
	return protocol.MeshTicket{
		Version:        1,
		NetworkName:    st.networkName,
		NetworkSecret:  st.secret,
		KeyRevision:    st.revision,
		BootstrapPeers: append([]string{}, m.bootstrapPeers...),
		VirtualIPv4:    ip + "/24",
		AudioPort:      19100,
		RelayOnly:      relayOnly,
		PrivateMode:    true,
		LatencyFirst:   true,
		MTU:            1380,
		ExpiresAt:      time.Now().Add(time.Hour),
	}, nil
}

func (m *Manager) IssueGameLanTicket(channelID, userID string, cfg protocol.GameLanSettings, relayOnly bool) (protocol.MeshTicket, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	scope := channelID
	if !cfg.IsolateByChannel {
		scope = "shared"
	}
	netName := GameNetworkName(m.serverID, scope)
	st, err := m.getOrCreateLocked(m.gameChannels, netName, "10.144")
	if err != nil {
		return protocol.MeshTicket{}, err
	}
	ip := m.assignGameIPLocked(st, userID)
	return protocol.MeshTicket{
		Version:        1,
		NetworkName:    st.networkName,
		NetworkSecret:  st.secret,
		KeyRevision:    st.revision,
		BootstrapPeers: append([]string{}, m.bootstrapPeers...),
		VirtualIPv4:    ip + "/24",
		AudioPort:      19100,
		RelayOnly:      relayOnly,
		PrivateMode:    true,
		KCPProxy:       cfg.KCPProxy,
		LatencyFirst:   cfg.LatencyFirst,
		MTU:            cfg.MTU,
		SubnetProxies:  append([]string{}, cfg.SubnetProxies...),
		ExpiresAt:      time.Now().Add(2 * time.Hour),
	}, nil
}

// RotateVoice rotates the channel secret (used after kicks/bans/manual rotation).
func (m *Manager) RotateVoice(channelID string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	netName := NetworkName(m.serverID, channelID)
	st, err := m.getOrCreateLocked(m.voiceChannels, netName, "10.144")
	if err != nil {
		return 0, err
	}
	sec, err := GenerateSecret()
	if err != nil {
		return 0, err
	}
	st.secret = sec
	st.revision++
	st.updatedAt = time.Now()
	return st.revision, nil
}

// ActiveNetworkNames returns exact active network names for strict whitelist mode.
func (m *Manager) ActiveNetworkNames() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.voiceChannels)+len(m.gameChannels))
	for k := range m.voiceChannels {
		out = append(out, k)
	}
	for k := range m.gameChannels {
		out = append(out, k)
	}
	return out
}

func (m *Manager) assignIPLocked(st *channelState, prefix, userID string) string {
	if ip, ok := st.userIPs[userID]; ok {
		return ip
	}
	host := st.nextHost
	st.nextHost++
	if st.nextHost > 250 {
		st.nextHost = 2
	}
	ip := fmt.Sprintf("%s.%d.%d", prefix, st.subnetOctet, host)
	st.userIPs[userID] = ip
	return ip
}

func (m *Manager) assignGameIPLocked(st *channelState, userID string) string {
	if ip, ok := st.userIPs[userID]; ok {
		return ip
	}
	host := st.nextHost
	st.nextHost++
	if st.nextHost > 250 {
		st.nextHost = 2
	}
	ip := fmt.Sprintf("10.144.20.%d", host)
	st.userIPs[userID] = ip
	return ip
}
