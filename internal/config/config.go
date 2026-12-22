package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/rushhush/rushhush-server/internal/id"
	"gopkg.in/yaml.v3"
)

// Config mirrors rushhush-docs/deploy/config.example.yaml.
type Config struct {
	Server   ServerConfig   `json:"server" yaml:"server"`
	TLS      TLSConfig      `json:"tls" yaml:"tls"`
	Database DatabaseConfig `json:"database" yaml:"database"`
	Auth     AuthConfig     `json:"auth" yaml:"auth"`
	Voice    VoiceConfig    `json:"voice" yaml:"voice"`
	LiveKit  LiveKitConfig  `json:"livekit" yaml:"livekit"`
	EasyTier EasyTierConfig `json:"easytier" yaml:"easytier"`
	GameLAN  GameLANConfig  `json:"game_lan" yaml:"game_lan"`
	Logging  LoggingConfig  `json:"logging" yaml:"logging"`
}

type ServerConfig struct {
	Name      string `json:"name" yaml:"name"`
	DataDir   string `json:"data_dir" yaml:"data_dir"`
	Listen    string `json:"listen" yaml:"listen"`
	PublicURL string `json:"public_url" yaml:"public_url"`
	PublicIP  string `json:"public_ip" yaml:"public_ip"`
}

type TLSConfig struct {
	Mode     string `json:"mode" yaml:"mode"` // domain | manual | off
	Domain   string `json:"domain" yaml:"domain"`
	Email    string `json:"email" yaml:"email"`
	CertFile string `json:"cert_file" yaml:"cert_file"`
	KeyFile  string `json:"key_file" yaml:"key_file"`
}

type DatabaseConfig struct {
	Driver string `json:"driver" yaml:"driver"` // sqlite | postgres
	DSN    string `json:"dsn" yaml:"dsn"`
}

type AuthConfig struct {
	RegistrationMode string `json:"registration_mode" yaml:"registration_mode"` // open | invite | closed
	AllowGuest       bool   `json:"allow_guest" yaml:"allow_guest"`
	AccessTokenTTL   string `json:"access_token_ttl" yaml:"access_token_ttl"`
	RefreshTokenTTL  string `json:"refresh_token_ttl" yaml:"refresh_token_ttl"`
	JWTSecret        string `json:"jwt_secret" yaml:"jwt_secret"`
}

type VoiceConfig struct {
	DefaultTransportMode string `json:"default_transport_mode" yaml:"default_transport_mode"` // auto | server | p2p
	DefaultP2PMaxPeers   int    `json:"default_p2p_max_peers" yaml:"default_p2p_max_peers"`
}

type LiveKitConfig struct {
	Enabled       bool   `json:"enabled" yaml:"enabled"`
	BinaryPath    string `json:"binary_path" yaml:"binary_path"`
	APIListen     string `json:"api_listen" yaml:"api_listen"`
	RTCTCPPort    int    `json:"rtc_tcp_port" yaml:"rtc_tcp_port"`
	RTCUDPMuxPort int    `json:"rtc_udp_mux_port" yaml:"rtc_udp_mux_port"`
	TurnUDPPort   int    `json:"turn_udp_port" yaml:"turn_udp_port"`
	TurnTLSPort   int    `json:"turn_tls_port" yaml:"turn_tls_port"`
	APIKey        string `json:"api_key" yaml:"api_key"`
	APISecret     string `json:"api_secret" yaml:"api_secret"`
}

type EasyTierConfig struct {
	Enabled                   bool     `json:"enabled" yaml:"enabled"`
	BinaryPath                string   `json:"binary_path" yaml:"binary_path"`
	ServerID                  string   `json:"server_id" yaml:"server_id"`
	ListenPort                int      `json:"listen_port" yaml:"listen_port"`
	WSPort                    int      `json:"ws_port" yaml:"ws_port"`
	RPCListen                 string   `json:"rpc_listen" yaml:"rpc_listen"`
	RelayNetworkWhitelistMode string   `json:"relay_network_whitelist_mode" yaml:"relay_network_whitelist_mode"` // prefix | exact
	RelayAllPeerRPC           bool     `json:"relay_all_peer_rpc" yaml:"relay_all_peer_rpc"`
	PrivateMode               bool     `json:"private_mode" yaml:"private_mode"`
	EnableRelay               bool     `json:"enable_relay" yaml:"enable_relay"`
	ExtraBootstrapPeers       []string `json:"extra_bootstrap_peers" yaml:"extra_bootstrap_peers"`
}

type GameLANConfig struct {
	Enabled          bool     `json:"enabled" yaml:"enabled"`
	AllowGuests      bool     `json:"allow_guests" yaml:"allow_guests"`
	IsolateByChannel bool     `json:"isolate_by_channel" yaml:"isolate_by_channel"`
	CIDR             string   `json:"cidr" yaml:"cidr"`
	MTU              int      `json:"mtu" yaml:"mtu"`
	DHCP             bool     `json:"dhcp" yaml:"dhcp"`
	KCPProxy         bool     `json:"kcp_proxy" yaml:"kcp_proxy"`
	LatencyFirst     bool     `json:"latency_first" yaml:"latency_first"`
	SubnetProxies    []string `json:"subnet_proxies" yaml:"subnet_proxies"`
}

type LoggingConfig struct {
	Level  string `json:"level" yaml:"level"`
	Format string `json:"format" yaml:"format"`
}

// Secrets stores auto-generated instance secrets persisted under data_dir/secrets.json.
type Secrets struct {
	JWTSecret        string `json:"jwt_secret"`
	LiveKitAPIKey    string `json:"livekit_api_key"`
	LiveKitAPISecret string `json:"livekit_api_secret"`
	EasyTierServerID string `json:"easytier_server_id"`
}

func Default() Config {
	return Config{
		Server: ServerConfig{
			Name:      "My RushHush Server",
			DataDir:   "./data",
			Listen:    "0.0.0.0:8080",
			PublicURL: "http://127.0.0.1:8080",
		},
		TLS: TLSConfig{Mode: "off"},
		Database: DatabaseConfig{
			Driver: "sqlite",
		},
		Auth: AuthConfig{
			RegistrationMode: "invite",
			AllowGuest:       true,
			AccessTokenTTL:   "15m",
			RefreshTokenTTL:  "720h",
		},
		Voice: VoiceConfig{
			DefaultTransportMode: "auto",
			DefaultP2PMaxPeers:   6,
		},
		LiveKit: LiveKitConfig{
			Enabled:       true,
			APIListen:     "127.0.0.1:7880",
			RTCTCPPort:    7881,
			RTCUDPMuxPort: 7882,
			TurnUDPPort:   3478,
			TurnTLSPort:   5349,
		},
		EasyTier: EasyTierConfig{
			Enabled:                   true,
			ListenPort:                11010,
			WSPort:                    11011,
			RPCListen:                 "127.0.0.1:15888",
			RelayNetworkWhitelistMode: "prefix",
			RelayAllPeerRPC:           true,
			PrivateMode:               true,
			EnableRelay:               true,
			ExtraBootstrapPeers:       []string{},
		},
		GameLAN: GameLANConfig{
			Enabled:          true,
			AllowGuests:      false,
			IsolateByChannel: true,
			CIDR:             "10.144.20.0/24",
			MTU:              1380,
			DHCP:             true,
			KCPProxy:         true,
			LatencyFirst:     true,
			SubnetProxies:    []string{},
		},
		Logging: LoggingConfig{
			Level:  "info",
			Format: "text",
		},
	}
}

func (c Config) AccessTTL() time.Duration {
	if d, err := time.ParseDuration(c.Auth.AccessTokenTTL); err == nil && d > 0 {
		return d
	}
	return 15 * time.Minute
}

func (c Config) RefreshTTL() time.Duration {
	if d, err := time.ParseDuration(c.Auth.RefreshTokenTTL); err == nil && d > 0 {
		return d
	}
	return 30 * 24 * time.Hour
}

func (c Config) DBPath() string {
	if c.Database.DSN != "" {
		return c.Database.DSN
	}
	return filepath.Join(c.Server.DataDir, "rushhush.db")
}

// LoadOrInit loads YAML config (creating default if missing) and ensures secrets.json exists.
func LoadOrInit(path string) (Config, Secrets, error) {
	cfg := Default()
	if data, err := os.ReadFile(path); err == nil {
		if err := yaml.Unmarshal(data, &cfg); err != nil {
			return cfg, Secrets{}, fmt.Errorf("parse config %s: %w", path, err)
		}
	} else if errors.Is(err, os.ErrNotExist) {
		if raw, mErr := yaml.Marshal(&cfg); mErr == nil {
			_ = os.WriteFile(path, raw, 0o600)
		}
	} else {
		return cfg, Secrets{}, fmt.Errorf("read config %s: %w", path, err)
	}

	if err := os.MkdirAll(filepath.Join(cfg.Server.DataDir, "runtime"), 0o700); err != nil {
		return cfg, Secrets{}, fmt.Errorf("create data dir: %w", err)
	}

	secretsPath := filepath.Join(cfg.Server.DataDir, "secrets.json")
	var sec Secrets
	if data, err := os.ReadFile(secretsPath); err == nil {
		_ = json.Unmarshal(data, &sec)
	}
	dirty := false
	if sec.JWTSecret == "" {
		sec.JWTSecret = id.RandomToken(48)
		dirty = true
	}
	if sec.LiveKitAPIKey == "" {
		sec.LiveKitAPIKey = "rh_" + id.RandomToken(16)
		dirty = true
	}
	if sec.LiveKitAPISecret == "" {
		sec.LiveKitAPISecret = id.RandomToken(48)
		dirty = true
	}
	if sec.EasyTierServerID == "" {
		sec.EasyTierServerID = id.ServerID()
		dirty = true
	}
	if dirty {
		raw, err := json.MarshalIndent(sec, "", "  ")
		if err != nil {
			return cfg, sec, err
		}
		if err := os.WriteFile(secretsPath, raw, 0o600); err != nil {
			return cfg, sec, fmt.Errorf("persist secrets: %w", err)
		}
	}

	if cfg.Auth.JWTSecret == "" {
		cfg.Auth.JWTSecret = sec.JWTSecret
	}
	if cfg.LiveKit.APIKey == "" {
		cfg.LiveKit.APIKey = sec.LiveKitAPIKey
	}
	if cfg.LiveKit.APISecret == "" {
		cfg.LiveKit.APISecret = sec.LiveKitAPISecret
	}
	if cfg.EasyTier.ServerID == "" {
		cfg.EasyTier.ServerID = sec.EasyTierServerID
	}
	if cfg.Voice.DefaultP2PMaxPeers < 2 {
		cfg.Voice.DefaultP2PMaxPeers = 6
	}
	return cfg, sec, nil
}

// ResolveBinary checks configured path, cwd, and executable directory.
func ResolveBinary(configured, name string) string {
	if configured != "" {
		return configured
	}
	if runtime.GOOS == "windows" && !strings.HasSuffix(strings.ToLower(name), ".exe") {
		name += ".exe"
	}
	if _, err := os.Stat(name); err == nil {
		if abs, aErr := filepath.Abs(name); aErr == nil {
			return abs
		}
		return name
	}
	if exe, err := os.Executable(); err == nil {
		candidate := filepath.Join(filepath.Dir(exe), name)
		if _, sErr := os.Stat(candidate); sErr == nil {
			return candidate
		}
	}
	return filepath.Join(".", name)
}

// WriteLiveKitRuntimeConfig renders data/runtime/livekit.yaml for the managed LiveKit child process.
func WriteLiveKitRuntimeConfig(cfg Config) (string, error) {
	path := filepath.Join(cfg.Server.DataDir, "runtime", "livekit.yaml")
	port := "7880"
	if parts := strings.Split(cfg.LiveKit.APIListen, ":"); len(parts) == 2 {
		port = parts[1]
	}
	useExtIP := "false"
	nodeIPLine := ""
	if cfg.Server.PublicIP != "" {
		useExtIP = "true"
		nodeIPLine = fmt.Sprintf("  node_ip: %s\n", cfg.Server.PublicIP)
	}
	content := fmt.Sprintf(`port: %s
bind_addresses:
  - 127.0.0.1
rtc:
  tcp_port: %d
  udp_port: %d
  use_external_ip: %s
%skeys:
  %s: %s
turn:
  enabled: true
  udp_port: %d
logging:
  level: info
`, port, cfg.LiveKit.RTCTCPPort, cfg.LiveKit.RTCUDPMuxPort, useExtIP, nodeIPLine, cfg.LiveKit.APIKey, cfg.LiveKit.APISecret, cfg.LiveKit.TurnUDPPort)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		return "", err
	}
	return path, nil
}

// EasyTierServerArgs builds room-isolated, no-TUN CLI arguments for the bundled easytier-core node.
func EasyTierServerArgs(cfg Config, exactWhitelist []string) []string {
	args := []string{
		"--no-tun",
		"-l", fmt.Sprintf("tcp://0.0.0.0:%d", cfg.EasyTier.ListenPort),
		"-l", fmt.Sprintf("udp://0.0.0.0:%d", cfg.EasyTier.ListenPort),
	}
	if cfg.EasyTier.RPCListen != "" {
		args = append(args, "--rpc-portal", cfg.EasyTier.RPCListen)
	}
	if cfg.EasyTier.RelayAllPeerRPC {
		args = append(args, "--relay-all-peer-rpc")
	}
	if cfg.EasyTier.EnableRelay {
		if cfg.EasyTier.RelayNetworkWhitelistMode == "exact" && len(exactWhitelist) > 0 {
			args = append(args, "--relay-network-whitelist", strings.Join(exactWhitelist, " "))
		} else {
			pattern := fmt.Sprintf("rh-%s-* rhg-%s-*", cfg.EasyTier.ServerID, cfg.EasyTier.ServerID)
			args = append(args, "--relay-network-whitelist", pattern)
		}
	} else {
		args = append(args, "--relay-network-whitelist")
	}
	return args
}
