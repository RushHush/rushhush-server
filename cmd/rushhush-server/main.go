package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/rushhush/rushhush-server/internal/api"
	"github.com/rushhush/rushhush-server/internal/auth"
	"github.com/rushhush/rushhush-server/internal/config"
	"github.com/rushhush/rushhush-server/internal/id"
	"github.com/rushhush/rushhush-server/internal/logbuf"
	"github.com/rushhush/rushhush-server/internal/mesh"
	"github.com/rushhush/rushhush-server/internal/protocol"
	"github.com/rushhush/rushhush-server/internal/service"
	"github.com/rushhush/rushhush-server/internal/sfu"
	"github.com/rushhush/rushhush-server/internal/store"
	"github.com/rushhush/rushhush-server/internal/supervisor"
	"github.com/rushhush/rushhush-server/internal/updater"
	"github.com/rushhush/rushhush-server/internal/ws"
	"gopkg.in/yaml.v3"
)

const version = "0.1.0-dev"

func main() {
	cmd := "serve"
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}

	switch cmd {
	case "serve":
		if err := runServe("config.yaml"); err != nil {
			log.Fatalf("server error: %v", err)
		}
	case "doctor":
		runDoctor("config.yaml")
	case "version":
		fmt.Printf("rushhush-server %s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
	case "admin":
		if len(os.Args) >= 3 && os.Args[2] == "reset-password" {
			if err := runResetAdmin("config.yaml"); err != nil {
				log.Fatalf("reset password failed: %v", err)
			}
			return
		}
		fmt.Fprintln(os.Stderr, "usage: rushhush-server admin reset-password")
		os.Exit(1)
	case "service":
		out, err := service.WriteServiceFile()
		if err != nil {
			log.Fatalf("service template failed: %v", err)
		}
		fmt.Printf("Generated service definition: %s\n", out)
	case "update":
		if err := runUpdate("config.yaml", os.Args[2:]); err != nil {
			log.Fatalf("update failed: %v", err)
		}
	case "backup":
		if err := runBackup("config.yaml", os.Args[2:]); err != nil {
			log.Fatalf("backup failed: %v", err)
		}
	case "plugins":
		if err := runPluginsCLI("config.yaml", os.Args[2:]); err != nil {
			log.Fatalf("plugins command failed: %v", err)
		}
	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s (usage: rushhush-server [serve|doctor|backup|update|plugins|admin|service|version])\n", cmd)
		os.Exit(1)
	}
}

func runServe(cfgPath string) error {
	ring := logbuf.New(1000)
	log.SetOutput(io.MultiWriter(os.Stderr, ring))

	cfg, sec, err := config.LoadOrInit(cfgPath)
	if err != nil {
		return err
	}
	st, err := store.Open(cfg.DBPath(), cfg)
	if err != nil {
		return err
	}
	defer st.Close()

	ensureBootstrapAdmin(st)

	am := auth.NewManager(cfg.Auth.JWTSecret, cfg.AccessTTL())
	host := extractHost(cfg.Server.PublicURL)
	bootstrap := []string{
		fmt.Sprintf("udp://%s:%d", host, cfg.EasyTier.ListenPort),
		fmt.Sprintf("tcp://%s:%d", host, cfg.EasyTier.ListenPort),
	}
	bootstrap = append(bootstrap, cfg.EasyTier.ExtraBootstrapPeers...)
	mm := mesh.NewManager(cfg.EasyTier.ServerID, bootstrap)

	var specs []supervisor.ProcessSpec
	if cfg.EasyTier.Enabled {
		specs = append(specs, supervisor.ProcessSpec{
			Name:   "easytier",
			Binary: config.ResolveBinary(cfg.EasyTier.BinaryPath, "easytier-core"),
			Args:   config.EasyTierServerArgs(cfg, nil),
		})
	}
	sup := supervisor.New(specs...)
	sup.SetLogSink(ring.Add)

	var srv *api.Server
	hub := ws.NewHub(st, am, func() protocol.ServerInfo {
		if srv != nil {
			return srv.ServerInfo()
		}
		return protocol.ServerInfo{Name: cfg.Server.Name, Version: version}
	})
	var sfuEngine *sfu.SFU
	if cfg.SFU.Enabled {
		sfuEngine, err = sfu.New(
			sfu.Config{
				UDPPort:     cfg.SFU.UDPPort,
				PublicIP:    cfg.Server.PublicIP,
				STUNServers: cfg.SFU.STUNServers,
			},
			hub.SendToUser,
			hub.BroadcastToRoom,
		)
		if err != nil {
			return fmt.Errorf("init embedded sfu: %w", err)
		}
		defer sfuEngine.Close()
		hub.AttachSFU(sfuEngine)
		log.Printf("[sfu] embedded Pion WebRTC audio SFU ready (udp_mux=:%d)", cfg.SFU.UDPPort)
	}
	srv = api.New(cfg, version, st, am, mm, hub, sup, sfuEngine)
	srv.SetConfigPath(cfgPath)
	srv.SetLogBuffer(ring)
	srv.SetStorageSecret(sec.JWTSecret)

	httpSrv := &http.Server{
		Addr:              cfg.Server.Listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	wasmHost, err := initWasmPluginHost(ctx, cfg, srv)
	if err != nil {
		return fmt.Errorf("init wasm plugin host: %w", err)
	}
	if wasmHost != nil {
		defer func() {
			closeCtx, closeCancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer closeCancel()
			_ = wasmHost.Close(closeCtx)
		}()
	}

	musicBot, err := initMusicBot(ctx, cfg, srv, sfuEngine)
	if err != nil {
		return fmt.Errorf("init music bot: %w", err)
	}
	if musicBot != nil {
		defer func() { _ = musicBot.Close() }()
	}

	go func() { _ = sup.Run(ctx) }()
	go srv.StartStorageCleanup(ctx)

	go func() {
		log.Printf("[server] RushHush %s listening on %s (tls=%s, public=%s, easytier_sid=%s)",
			version, cfg.Server.Listen, cfg.TLS.Mode, cfg.Server.PublicURL, cfg.EasyTier.ServerID)
		var serveErr error
		switch cfg.TLS.Mode {
		case "domain":
			if cfg.TLS.Domain == "" {
				serveErr = fmt.Errorf("tls.mode=domain requires tls.domain")
				break
			}
			certmagic.DefaultACME.Agreed = true
			certmagic.DefaultACME.Email = cfg.TLS.Email
			certmagic.Default.Storage = &certmagic.FileStorage{Path: filepath.Join(cfg.Server.DataDir, "certs")}
			serveErr = certmagic.HTTPS([]string{cfg.TLS.Domain}, srv.Handler())
		case "manual":
			serveErr = httpSrv.ListenAndServeTLS(cfg.TLS.CertFile, cfg.TLS.KeyFile)
		default:
			serveErr = httpSrv.ListenAndServe()
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			log.Printf("[server] listen error: %v", serveErr)
			stop()
		}
	}()

	<-ctx.Done()
	log.Println("[server] shutting down gracefully...")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return httpSrv.Shutdown(shutdownCtx)
}

func ensureBootstrapAdmin(st *store.Store) {
	n, err := st.CountUsersByRole(protocol.RoleOwner)
	if err != nil || n > 0 {
		return
	}
	pw := id.RandomToken(14)
	hash, err := auth.HashPassword(pw)
	if err != nil {
		return
	}
	if _, err := st.CreateUser("admin", "Administrator", hash, protocol.RoleOwner, false); err != nil {
		return
	}
	inv, _ := st.CreateInvite("admin", 10, 168)
	log.Printf("[server] ====================================================")
	log.Printf("[server] First boot detected! Created default owner account:")
	log.Printf("[server]   username: admin")
	log.Printf("[server]   password: %s", pw)
	if inv.Code != "" {
		log.Printf("[server]   sample invite code: %s (10 uses / 7d)", inv.Code)
	}
	log.Printf("[server] ====================================================")
}

func runResetAdmin(cfgPath string) error {
	cfg, _, err := config.LoadOrInit(cfgPath)
	if err != nil {
		return err
	}
	st, err := store.Open(cfg.DBPath(), cfg)
	if err != nil {
		return err
	}
	defer st.Close()
	rec, err := st.GetUserByUsername("admin")
	if err != nil {
		return err
	}
	pw := id.RandomToken(14)
	hash, err := auth.HashPassword(pw)
	if err != nil {
		return err
	}
	if err := st.UpdateUserPassword(rec.ID, hash); err != nil {
		return err
	}
	_ = st.RevokeAllUserSessions(rec.ID)
	fmt.Printf("New password for admin: %s (all previous sessions revoked)\n", pw)
	return nil
}

func runUpdate(cfgPath string, args []string) error {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	checkOnly := fs.Bool("check", false, "only check latest versions without downloading")
	only := fs.String("only", "all", "component to update: all | easytier")
	tag := fs.String("version", "latest", "specific release tag (e.g. v2.2.4)")
	destDir := fs.String("dest", ".", "destination directory for downloaded binaries")
	targetOS := fs.String("os", runtime.GOOS, "target GOOS")
	targetArch := fs.String("arch", runtime.GOARCH, "target GOARCH")
	mirror := fs.String("mirror", "", "optional download mirror prefix URL")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, _, err := config.LoadOrInit(cfgPath)
	if err != nil {
		return err
	}
	opts := updater.Options{
		DataDir:    cfg.Server.DataDir,
		DestDir:    *destDir,
		GOOS:       *targetOS,
		GOARCH:     *targetArch,
		MirrorBase: *mirror,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()

	var results []updater.ComponentStatus
	if *checkOnly {
		results = updater.Check(ctx, opts, *only, *tag)
	} else {
		results, err = updater.Update(ctx, opts, *only, *tag)
	}
	for _, r := range results {
		if r.Error != "" {
			fmt.Printf("  [!] %-10s installed=%-10s latest=%-10s error=%s\n", r.Name, dash(r.InstalledVersion), dash(r.LatestVersion), r.Error)
		} else {
			fmt.Printf("  [ok] %-9s installed=%-10s latest=%-10s update=%v path=%s\n", r.Name, dash(r.InstalledVersion), dash(r.LatestVersion), r.UpdateAvailable, r.BinaryPath)
		}
	}
	return err
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func runBackup(cfgPath string, args []string) error {
	fs := flag.NewFlagSet("backup", flag.ContinueOnError)
	outFlag := fs.String("o", "", "output archive path (.tar.gz)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, _, err := config.LoadOrInit(cfgPath)
	if err != nil {
		return err
	}
	outPath := *outFlag
	if outPath == "" && fs.NArg() > 0 {
		outPath = fs.Arg(0)
	}
	if outPath == "" {
		filename := fmt.Sprintf("rushhush-backup-%s.tar.gz", time.Now().UTC().Format("20060102-150405"))
		outPath = filepath.Join(cfg.Server.DataDir, "backups", filename)
	}
	st, err := store.Open(cfg.DBPath(), cfg)
	if err != nil {
		return err
	}
	defer st.Close()
	cfgFallback, _ := yaml.Marshal(&cfg)
	if err := st.CreateBackupFile(outPath, cfgPath, cfgFallback); err != nil {
		return err
	}
	fmt.Printf("Backup created: %s\n", outPath)
	return nil
}

func runDoctor(cfgPath string) {
	cfg, _, err := config.LoadOrInit(cfgPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "config error: %v\n", err)
		os.Exit(1)
	}
	etPath := config.ResolveBinary(cfg.EasyTier.BinaryPath, "easytier-core")
	fmt.Printf("RushHush Doctor (%s %s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
	fmt.Printf("  listen:            %s (public=%s)\n", cfg.Server.Listen, cfg.Server.PublicURL)
	fmt.Printf("  database:          %s\n", cfg.DBPath())
	fmt.Printf("  sfu engine:        embedded pion/webrtc v4 (enabled=%v, udp_mux=%d)\n", cfg.SFU.Enabled, cfg.SFU.UDPPort)
	fmt.Printf("  easytier serverId: %s (whitelist_mode=%s)\n", cfg.EasyTier.ServerID, cfg.EasyTier.RelayNetworkWhitelistMode)
	fmt.Printf("  easytier binary:   %s (%s)\n", etPath, existsLabel(etPath))
	fmt.Printf("  tls mode:          %s (domain=%s)\n", cfg.TLS.Mode, cfg.TLS.Domain)
	fmt.Printf("  port probes:\n")
	fmt.Printf("    TCP %-6d (http):     %s\n", extractPort(cfg.Server.Listen, 8080), tcpPortCheck(extractPort(cfg.Server.Listen, 8080)))
	fmt.Printf("    UDP %-6d (sfu mux):  %s\n", cfg.SFU.UDPPort, udpPortCheck(cfg.SFU.UDPPort))
	fmt.Printf("    TCP %-6d (easytier): %s\n", cfg.EasyTier.ListenPort, tcpPortCheck(cfg.EasyTier.ListenPort))
	fmt.Printf("    UDP %-6d (easytier): %s\n", cfg.EasyTier.ListenPort, udpPortCheck(cfg.EasyTier.ListenPort))
}

func extractPort(addr string, fallback int) int {
	if _, p, err := net.SplitHostPort(addr); err == nil {
		var n int
		if _, err := fmt.Sscanf(p, "%d", &n); err == nil && n > 0 {
			return n
		}
	}
	return fallback
}

func tcpPortCheck(port int) string {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return "in use / blocked (" + err.Error() + ")"
	}
	_ = ln.Close()
	return "available"
}

func udpPortCheck(port int) string {
	pc, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return "in use / blocked (" + err.Error() + ")"
	}
	_ = pc.Close()
	return "available"
}

func existsLabel(path string) string {
	if _, err := os.Stat(path); err == nil {
		return "found"
	}
	return "missing (place binary beside rushhush-server)"
}

func extractHost(rawURL string) string {
	u := strings.TrimPrefix(strings.TrimPrefix(rawURL, "https://"), "http://")
	if i := strings.IndexByte(u, '/'); i >= 0 {
		u = u[:i]
	}
	if i := strings.IndexByte(u, ':'); i >= 0 {
		u = u[:i]
	}
	if u == "" {
		return "127.0.0.1"
	}
	return u
}
