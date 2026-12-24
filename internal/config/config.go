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
	SFU      SFUConfig      `json:"sfu" yaml:"sfu"`
	EasyTier EasyTierConfig `json:"easytier" yaml:"easytier"`
	GameLAN  GameLANConfig  `json:"game_lan" yaml:"game_lan"`
	Plugins  PluginsConfig  `json:"plugins" yaml:"plugins"`
	Storage  StorageConfig  `json:"storage" yaml:"storage"`
	Logging  LoggingConfig  `json:"logging" yaml:"logging"`
	// WasmPlugins configures the server-side wazero plugin host (Plugin V2 Phase 2A).
	// Disabled by default: no plugin is loaded and nothing changes at runtime.
	WasmPlugins WasmPluginsConfig `json:"wasm_plugins" yaml:"wasm_plugins"`
	// MusicBot configures the optional rushhush-plugin-music-bot sidecar runtime
	// attached to the embedded SFU via a strictly loopback-only bridge.
	// Disabled by default.
	MusicBot MusicBotConfig `json:"music_bot" yaml:"music_bot"`
}

// MusicBotConfig configures the optional rushhush-plugin-music-bot sidecar process.
type MusicBotConfig struct {
	Enabled        bool     `json:"enabled" yaml:"enabled"`
	BinaryPath     string   `json:"binary_path" yaml:"binary_path"`
	SourceUserID   string   `json:"source_user_id" yaml:"source_user_id"`
	MaxSessions    int      `json:"max_sessions" yaml:"max_sessions"`
	MaxFileBytes   int64    `json:"max_file_bytes" yaml:"max_file_bytes"`
	AllowLocalDirs []string `json:"allow_local_dirs" yaml:"allow_local_dirs"`
	FFmpegPath     string   `json:"ffmpeg_path" yaml:"ffmpeg_path"`
}

// WasmPluginsConfig configures internal/pluginhost.
type WasmPluginsConfig struct {
	Enabled bool `json:"enabled" yaml:"enabled"`
	// Dir defaults to <data_dir>/plugins.
	Dir string `json:"dir" yaml:"dir"`
	// DevMode accepts unsigned packages and untrusted-but-valid signatures (never
	// invalid signatures, digest mismatches, revoked keys or unsafe archives).
	DevMode bool `json:"dev_mode" yaml:"dev_mode"`
	// TrustedPublicKeys: bare std-base64 Ed25519 keys or "sha256:<hex>=<base64>".
	TrustedPublicKeys []string `json:"trusted_public_keys" yaml:"trusted_public_keys"`
	// RevokedKeyIDs: "sha256:<hex>" fingerprints refused even in dev mode.
	RevokedKeyIDs []string `json:"revoked_key_ids" yaml:"revoked_key_ids"`
	// MaxMemoryMiB is the per plugin linear memory cap (default 64, max 512).
	MaxMemoryMiB int `json:"max_memory_mib" yaml:"max_memory_mib"`
	// CallTimeoutMS is the per guest call deadline (default 250).
	CallTimeoutMS int `json:"call_timeout_ms" yaml:"call_timeout_ms"`
	// Interpreter forces the wazero interpreter instead of its pure-Go compiler.
	Interpreter bool `json:"interpreter" yaml:"interpreter"`
}

// PluginsDir returns the wasm plugin storage root.
func (c Config) PluginsDir() string {
	if c.WasmPlugins.Dir != "" {
		return c.WasmPlugins.Dir
	}
	return filepath.Join(c.Server.DataDir, "plugins")
}

type StorageConfig struct {
	Driver                string             `json:"driver" yaml:"driver"`
	DirectUpload          bool               `json:"direct_upload" yaml:"direct_upload"`
	MaxUploadMB           int                `json:"max_upload_mb" yaml:"max_upload_mb"`
	AllowedExtensions     []string           `json:"allowed_extensions" yaml:"allowed_extensions"`
	PresignUploadTTLSec   int                `json:"presign_upload_ttl_sec" yaml:"presign_upload_ttl_sec"`
	PresignDownloadTTLSec int                `json:"presign_download_ttl_sec" yaml:"presign_download_ttl_sec"`
	RequireAuthDownload   bool               `json:"require_auth_download" yaml:"require_auth_download"`
	OrphanCleanupHours    int                `json:"orphan_cleanup_hours" yaml:"orphan_cleanup_hours"`
	Locked                bool               `json:"locked" yaml:"-"`
	Local                 LocalStorageConfig `json:"local" yaml:"local"`
	AliyunOSS             AliyunOSSConfig    `json:"aliyun_oss" yaml:"aliyun_oss"`
	S3                    S3StorageConfig    `json:"s3" yaml:"s3"`
}

type LocalStorageConfig struct {
	Dir string `json:"dir" yaml:"dir"`
}

type AliyunOSSConfig struct {
	Region            string `json:"region" yaml:"region"`
	Endpoint          string `json:"endpoint" yaml:"endpoint"`
	Bucket            string `json:"bucket" yaml:"bucket"`
	AccessKeyID       string `json:"access_key_id" yaml:"access_key_id"`
	AccessKeySecret   string `json:"access_key_secret" yaml:"access_key_secret"`
	UploadMode        string `json:"upload_mode" yaml:"upload_mode"`
	KeyPrefix         string `json:"key_prefix" yaml:"key_prefix"`
	PublicBaseURL     string `json:"public_base_url" yaml:"public_base_url"`
	ImageProcessStyle string `json:"image_process_style" yaml:"image_process_style"`
}

type S3StorageConfig struct {
	Endpoint          string `json:"endpoint" yaml:"endpoint"`
	Region            string `json:"region" yaml:"region"`
	Bucket            string `json:"bucket" yaml:"bucket"`
	AccessKeyID       string `json:"access_key_id" yaml:"access_key_id"`
	SecretAccessKey   string `json:"secret_access_key" yaml:"secret_access_key"`
	ForcePathStyle    bool   `json:"force_path_style" yaml:"force_path_style"`
	KeyPrefix         string `json:"key_prefix" yaml:"key_prefix"`
	PublicBaseURL     string `json:"public_base_url" yaml:"public_base_url"`
	ImageProcessStyle string `json:"image_process_style" yaml:"image_process_style"`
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

type SFUConfig struct {
	Enabled     bool     `json:"enabled" yaml:"enabled"`
	UDPPort     int      `json:"udp_port" yaml:"udp_port"`
	STUNServers []string `json:"stun_servers" yaml:"stun_servers"`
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
		SFU: SFUConfig{
			Enabled:     true,
			UDPPort:     7882,
			STUNServers: []string{"stun:stun.l.google.com:19302"},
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
		Plugins: PluginsConfig{
			RegistryURL:           DefaultPluginRegistryURL,
			TrustedPublicKeys:     []string{},
			AllowOfficialFallback: false,
		},
		Storage: StorageConfig{
			Driver:                "local",
			DirectUpload:          true,
			MaxUploadMB:           25,
			AllowedExtensions:     []string{"png", "jpg", "jpeg", "gif", "webp", "txt", "pdf", "zip"},
			PresignUploadTTLSec:   300,
			PresignDownloadTTLSec: 300,
			RequireAuthDownload:   true,
			OrphanCleanupHours:    24,
			Local: LocalStorageConfig{
				Dir: "data/uploads",
			},
			AliyunOSS: AliyunOSSConfig{
				Region:            "oss-cn-hangzhou",
				UploadMode:        "put",
				KeyPrefix:         "rushhush/",
				ImageProcessStyle: "x-oss-process=image/resize,w_480,m_lfit",
			},
			S3: S3StorageConfig{
				Region:    "auto",
				KeyPrefix: "rushhush/",
			},
		},
		Logging: LoggingConfig{
			Level:  "info",
			Format: "text",
		},
		MusicBot: MusicBotConfig{
			Enabled:        false,
			SourceUserID:   "bot:music",
			MaxSessions:    8,
			MaxFileBytes:   64 << 20, // 64 MiB
			AllowLocalDirs: []string{},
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
	if cfg.EasyTier.ServerID == "" {
		cfg.EasyTier.ServerID = sec.EasyTierServerID
	}
	if cfg.Voice.DefaultP2PMaxPeers < 2 {
		cfg.Voice.DefaultP2PMaxPeers = 6
	}
	plugins, err := cfg.Plugins.Normalize()
	if err != nil {
		return cfg, sec, fmt.Errorf("config %s: plugins: %w", path, err)
	}
	cfg.Plugins = plugins
	applyStorageEnvOverrides(&cfg.Storage)
	return cfg, sec, nil
}

func applyStorageEnvOverrides(s *StorageConfig) {
	if v, ok := lookupEnvBool("RUSHHUSH_STORAGE_LOCKED"); ok {
		s.Locked = v
	}
	if v, ok := os.LookupEnv("RUSHHUSH_STORAGE_DRIVER"); ok && strings.TrimSpace(v) != "" {
		s.Driver = strings.ToLower(strings.TrimSpace(v))
	}
	if v, ok := lookupEnvBool("RUSHHUSH_STORAGE_DIRECT_UPLOAD"); ok {
		s.DirectUpload = v
	}
	if v, ok := os.LookupEnv("RUSHHUSH_STORAGE_ALIYUN_OSS_REGION"); ok && strings.TrimSpace(v) != "" {
		s.AliyunOSS.Region = strings.TrimSpace(v)
	}
	if v, ok := os.LookupEnv("RUSHHUSH_STORAGE_ALIYUN_OSS_ENDPOINT"); ok && strings.TrimSpace(v) != "" {
		s.AliyunOSS.Endpoint = strings.TrimSpace(v)
	}
	if v, ok := os.LookupEnv("RUSHHUSH_STORAGE_ALIYUN_OSS_BUCKET"); ok && strings.TrimSpace(v) != "" {
		s.AliyunOSS.Bucket = strings.TrimSpace(v)
	}
	if v, ok := os.LookupEnv("RUSHHUSH_STORAGE_ALIYUN_OSS_ACCESS_KEY_ID"); ok && strings.TrimSpace(v) != "" {
		s.AliyunOSS.AccessKeyID = strings.TrimSpace(v)
	}
	if v, ok := os.LookupEnv("RUSHHUSH_STORAGE_ALIYUN_OSS_ACCESS_KEY_SECRET"); ok && strings.TrimSpace(v) != "" {
		s.AliyunOSS.AccessKeySecret = strings.TrimSpace(v)
	}
	if v, ok := os.LookupEnv("RUSHHUSH_STORAGE_S3_ENDPOINT"); ok && strings.TrimSpace(v) != "" {
		s.S3.Endpoint = strings.TrimSpace(v)
	}
	if v, ok := os.LookupEnv("RUSHHUSH_STORAGE_S3_REGION"); ok && strings.TrimSpace(v) != "" {
		s.S3.Region = strings.TrimSpace(v)
	}
	if v, ok := os.LookupEnv("RUSHHUSH_STORAGE_S3_BUCKET"); ok && strings.TrimSpace(v) != "" {
		s.S3.Bucket = strings.TrimSpace(v)
	}
	if v, ok := os.LookupEnv("RUSHHUSH_STORAGE_S3_ACCESS_KEY_ID"); ok && strings.TrimSpace(v) != "" {
		s.S3.AccessKeyID = strings.TrimSpace(v)
	}
	if v, ok := os.LookupEnv("RUSHHUSH_STORAGE_S3_SECRET_ACCESS_KEY"); ok && strings.TrimSpace(v) != "" {
		s.S3.SecretAccessKey = strings.TrimSpace(v)
	}
	if v, ok := lookupEnvBool("RUSHHUSH_STORAGE_S3_FORCE_PATH_STYLE"); ok {
		s.S3.ForcePathStyle = v
	}
}

func lookupEnvBool(key string) (bool, bool) {
	v, ok := os.LookupEnv(key)
	if !ok {
		return false, false
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true, true
	case "0", "false", "no", "off":
		return false, true
	default:
		return false, false
	}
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
