package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/rushhush/rushhush-server/internal/config"
)

const (
	maxAdminPluginPackageBytes = 128 << 20 // 128 MiB
	maxPluginRegistryIndexBytes = 8 << 20  // 8 MiB
	maxPluginRegistryRedirects  = 3
	pluginRegistryTimeout       = 60 * time.Second

	ErrCodePluginHostDisabled       = "PLUGIN_HOST_DISABLED"
	ErrCodePluginNotFound           = "PLUGIN_NOT_FOUND"
	ErrCodePluginPackageTooLarge    = "PLUGIN_PACKAGE_TOO_LARGE"
	ErrCodePluginIndexInvalid       = "PLUGIN_INDEX_INVALID"
	ErrCodePluginIndexMismatch      = "PLUGIN_INDEX_MISMATCH"
	ErrCodePluginHashMismatch       = "PLUGIN_HASH_MISMATCH"
	ErrCodePluginSignatureKeyRevoked = "PLUGIN_SIGNATURE_KEY_REVOKED"
	ErrCodePluginRegistryFetchFailed = "PLUGIN_REGISTRY_FETCH_FAILED"
	ErrCodePluginVersionYanked      = "PLUGIN_VERSION_YANKED"
)

var (
	adminPluginIDRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	adminPluginVerRe   = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)
	adminPluginSHA256  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	adminPluginKeyIDRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// AdminPluginInfo is the JSON snapshot of an installed server Wasm plugin.
// It mirrors pluginhost.Info while keeping internal/api free of wazero imports.
type AdminPluginInfo struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Version         string   `json:"version"`
	Kind            string   `json:"kind"`
	Permissions     []string `json:"permissions"`
	SignatureStatus string   `json:"signatureStatus"`
	KeyID           string   `json:"keyId,omitempty"`
	State           string   `json:"state"`
	Enabled         bool     `json:"enabled"`
	Running         bool     `json:"running"`
	MemoryLimitMiB  int      `json:"memoryLimitMiB"`
	LastError       string   `json:"lastError,omitempty"`
	DroppedEvents   uint64   `json:"droppedEvents,omitempty"`
}

// PluginIndexEntry is the subset of a registry index.json entry cross-checked
// by pluginhost.Host.InstallFromRegistry.
type PluginIndexEntry struct {
	ID          string
	Version     string
	APIVersion  int
	Kind        string
	Platforms   []string
	Permissions []string
	KeyID       string
	SHA256      string
	Size        int64
}

// PluginAdmin is implemented by a thin adapter around *pluginhost.Host so
// internal/api remains decoupled from wazero.
type PluginAdmin interface {
	List() []AdminPluginInfo
	Get(id string) (AdminPluginInfo, error)
	Install(ctx context.Context, data []byte) (AdminPluginInfo, error)
	InstallFromRegistry(ctx context.Context, data []byte, entry PluginIndexEntry) (AdminPluginInfo, error)
	Enable(ctx context.Context, id string) error
	Disable(ctx context.Context, id string) error
	Uninstall(ctx context.Context, id string) error
}

// PluginAdminError carries a stable HTTP status and error code for admin plugin operations.
type PluginAdminError struct {
	Status  int
	Code    string
	Message string
}

func (e *PluginAdminError) Error() string {
	if e.Message == "" {
		return e.Code
	}
	return e.Code + ": " + e.Message
}

// SetPluginAdmin attaches (or clears with nil) the server Wasm plugin host adapter.
func (s *Server) SetPluginAdmin(pa PluginAdmin) {
	s.pluginAdmin = pa
}

// PluginRegistrySigningKey is an informational signingKeys[] entry in index.json.
// Only status == "revoked" entries are honored; active entries are NEVER auto-trusted.
type PluginRegistrySigningKey struct {
	KeyID     string `json:"keyId"`
	PublicKey string `json:"publicKey"`
	Name      string `json:"name,omitempty"`
	Status    string `json:"status"`
}

// PluginRegistryFullEntry represents a plugins[] item in index.json.
type PluginRegistryFullEntry struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Version     string   `json:"version"`
	APIVersion  int      `json:"apiVersion"`
	Kind        string   `json:"kind"`
	Platforms   []string `json:"platforms"`
	Permissions []string `json:"permissions,omitempty"`
	DownloadURL string   `json:"downloadUrl"`
	SHA256      string   `json:"sha256"`
	Size        int64    `json:"size"`
	KeyID       string   `json:"keyId"`
	Yanked      bool     `json:"yanked,omitempty"`
}

// PluginRegistryFullIndex represents a plugin registry index.json document.
type PluginRegistryFullIndex struct {
	SchemaVersion int                        `json:"schemaVersion"`
	RegistryName  string                     `json:"registryName"`
	UpdatedAt     string                     `json:"updatedAt"`
	SigningKeys   []PluginRegistrySigningKey `json:"signingKeys,omitempty"`
	Plugins       []PluginRegistryFullEntry  `json:"plugins"`
}

// PluginRegistryDownload holds verified package bytes fetched from a registry.
type PluginRegistryDownload struct {
	Data        []byte
	Entry       PluginIndexEntry
	IndexURL    string
	DownloadURL string
}

func isValidAdminPluginID(id string) bool {
	return adminPluginIDRe.MatchString(id) && !strings.Contains(id, "..")
}

func isValidAdminPluginVersion(v string) bool {
	return len(v) <= 64 && adminPluginVerRe.MatchString(v)
}

func hasPlatform(platforms []string, want string) bool {
	for _, p := range platforms {
		if p == want {
			return true
		}
	}
	return false
}

func newRegistryHTTPClient() *http.Client {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			if len(ips) == 0 {
				return nil, fmt.Errorf("no IP addresses resolved for %q", host)
			}
			for _, ipAddr := range ips {
				ip := ipAddr.IP
				if ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() {
					return nil, &PluginAdminError{
						Status:  http.StatusBadRequest,
						Code:    "PLUGIN_REGISTRY_URL_INVALID",
						Message: fmt.Sprintf("resolved address %s is not allowed", ip.String()),
					}
				}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ips[0].IP.String(), port))
		},
		TLSHandshakeTimeout: 10 * time.Second,
	}
	return &http.Client{
		Timeout:   pluginRegistryTimeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxPluginRegistryRedirects {
				return &PluginAdminError{
					Status:  http.StatusBadGateway,
					Code:    ErrCodePluginRegistryFetchFailed,
					Message: fmt.Sprintf("too many redirects (max %d)", maxPluginRegistryRedirects),
				}
			}
			for _, prev := range via {
				if strings.EqualFold(prev.URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
					return &PluginAdminError{
						Status:  http.StatusBadRequest,
						Code:    "PLUGIN_REGISTRY_URL_INVALID",
						Message: "HTTPS to HTTP redirect downgrade is not allowed",
					}
				}
			}
			if _, err := config.NormalizePluginRegistryURL(req.URL.String()); err != nil {
				return &PluginAdminError{
					Status:  http.StatusBadRequest,
					Code:    "PLUGIN_REGISTRY_URL_INVALID",
					Message: err.Error(),
				}
			}
			req.Header.Del("Authorization")
			req.Header.Del("Cookie")
			return nil
		},
	}
}

func fetchBounded(ctx context.Context, client *http.Client, targetURL string, maxBytes int64) ([]byte, *url.URL, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, nil, &PluginAdminError{
			Status:  http.StatusBadRequest,
			Code:    "PLUGIN_REGISTRY_URL_INVALID",
			Message: err.Error(),
		}
	}
	req.Header.Set("Accept", "application/json, application/octet-stream, application/zip")

	resp, err := client.Do(req)
	if err != nil {
		var paErr *PluginAdminError
		if errors.As(err, &paErr) {
			return nil, nil, paErr
		}
		return nil, nil, &PluginAdminError{
			Status:  http.StatusBadGateway,
			Code:    ErrCodePluginRegistryFetchFailed,
			Message: fmt.Sprintf("failed to fetch %s: %v", targetURL, err),
		}
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, nil, &PluginAdminError{
			Status:  http.StatusBadGateway,
			Code:    ErrCodePluginRegistryFetchFailed,
			Message: fmt.Sprintf("registry returned HTTP %d for %s", resp.StatusCode, targetURL),
		}
	}
	if resp.ContentLength > maxBytes {
		return nil, nil, &PluginAdminError{
			Status:  http.StatusRequestEntityTooLarge,
			Code:    ErrCodePluginPackageTooLarge,
			Message: fmt.Sprintf("response exceeds limit of %d bytes", maxBytes),
		}
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, nil, &PluginAdminError{
			Status:  http.StatusBadGateway,
			Code:    ErrCodePluginRegistryFetchFailed,
			Message: fmt.Sprintf("failed to read response from %s: %v", targetURL, err),
		}
	}
	if int64(len(data)) > maxBytes {
		return nil, nil, &PluginAdminError{
			Status:  http.StatusRequestEntityTooLarge,
			Code:    ErrCodePluginPackageTooLarge,
			Message: fmt.Sprintf("response exceeds limit of %d bytes", maxBytes),
		}
	}
	return data, resp.Request.URL, nil
}

// DownloadPluginFromRegistry fetches a plugin registry index.json, selects the
// requested server wasm release, downloads the .rhplugin package, enforces SSRF,
// redirect, HTTPS-downgrade, size, revocation, and SHA-256 checks, and returns
// the verified bytes plus the PluginIndexEntry to pass to InstallFromRegistry.
func DownloadPluginFromRegistry(ctx context.Context, registryURL, pluginID, version string, revokedKeys map[string]bool) (*PluginRegistryDownload, error) {
	if !isValidAdminPluginID(pluginID) {
		return nil, &PluginAdminError{
			Status:  http.StatusBadRequest,
			Code:    "BAD_REQUEST",
			Message: "invalid plugin id",
		}
	}
	if version != "" && !isValidAdminPluginVersion(version) {
		return nil, &PluginAdminError{
			Status:  http.StatusBadRequest,
			Code:    "BAD_REQUEST",
			Message: "invalid plugin version",
		}
	}
	normIndexURL, err := config.NormalizePluginRegistryURL(registryURL)
	if err != nil {
		return nil, &PluginAdminError{
			Status:  http.StatusBadRequest,
			Code:    "PLUGIN_REGISTRY_URL_INVALID",
			Message: err.Error(),
		}
	}

	client := newRegistryHTTPClient()
	indexBytes, finalIndexURL, err := fetchBounded(ctx, client, normIndexURL, maxPluginRegistryIndexBytes)
	if err != nil {
		return nil, err
	}

	var idx PluginRegistryFullIndex
	if err := json.Unmarshal(indexBytes, &idx); err != nil {
		return nil, &PluginAdminError{
			Status:  http.StatusBadGateway,
			Code:    ErrCodePluginIndexInvalid,
			Message: fmt.Sprintf("invalid index.json: %v", err),
		}
	}
	if idx.SchemaVersion != 1 {
		return nil, &PluginAdminError{
			Status:  http.StatusBadGateway,
			Code:    ErrCodePluginIndexInvalid,
			Message: fmt.Sprintf("unsupported registry index schemaVersion %d", idx.SchemaVersion),
		}
	}

	// Merge revocations from index.json signingKeys[] (revocation can only reduce trust).
	revoked := make(map[string]bool, len(revokedKeys)+len(idx.SigningKeys))
	for kid, v := range revokedKeys {
		if v {
			revoked[kid] = true
		}
	}
	for _, sk := range idx.SigningKeys {
		if sk.Status == "revoked" && adminPluginKeyIDRe.MatchString(sk.KeyID) {
			revoked[sk.KeyID] = true
		}
	}

	chosen, selErr := selectRegistryEntry(idx.Plugins, pluginID, version)
	if selErr != nil {
		return nil, selErr
	}
	if !adminPluginSHA256.MatchString(chosen.SHA256) {
		return nil, &PluginAdminError{
			Status:  http.StatusBadGateway,
			Code:    ErrCodePluginIndexInvalid,
			Message: "registry entry has invalid sha256",
		}
	}
	if chosen.Size < 1 || chosen.Size > maxAdminPluginPackageBytes {
		return nil, &PluginAdminError{
			Status:  http.StatusRequestEntityTooLarge,
			Code:    ErrCodePluginPackageTooLarge,
			Message: fmt.Sprintf("registry entry size %d is out of bounds (1..%d)", chosen.Size, maxAdminPluginPackageBytes),
		}
	}
	if !adminPluginKeyIDRe.MatchString(chosen.KeyID) {
		return nil, &PluginAdminError{
			Status:  http.StatusBadGateway,
			Code:    ErrCodePluginIndexInvalid,
			Message: "registry entry has invalid keyId",
		}
	}
	if revoked[chosen.KeyID] {
		return nil, &PluginAdminError{
			Status:  http.StatusBadRequest,
			Code:    ErrCodePluginSignatureKeyRevoked,
			Message: chosen.KeyID,
		}
	}

	dlURL, err := resolvePluginDownloadURL(finalIndexURL, chosen.DownloadURL)
	if err != nil {
		return nil, err
	}

	pkgBytes, finalDLURL, err := fetchBounded(ctx, client, dlURL, maxAdminPluginPackageBytes)
	if err != nil {
		return nil, err
	}

	sum := sha256.Sum256(pkgBytes)
	gotSHA := hex.EncodeToString(sum[:])
	if int64(len(pkgBytes)) != chosen.Size || gotSHA != chosen.SHA256 {
		return nil, &PluginAdminError{
			Status:  http.StatusBadRequest,
			Code:    ErrCodePluginHashMismatch,
			Message: "downloaded package size or SHA-256 does not match index.json",
		}
	}

	var permsCopy []string
	if chosen.Permissions != nil {
		permsCopy = append([]string(nil), chosen.Permissions...)
	}
	return &PluginRegistryDownload{
		Data: pkgBytes,
		Entry: PluginIndexEntry{
			ID:          chosen.ID,
			Version:     chosen.Version,
			APIVersion:  chosen.APIVersion,
			Kind:        chosen.Kind,
			Platforms:   append([]string(nil), chosen.Platforms...),
			Permissions: permsCopy,
			KeyID:       chosen.KeyID,
			SHA256:      chosen.SHA256,
			Size:        chosen.Size,
		},
		IndexURL:    finalIndexURL.String(),
		DownloadURL: finalDLURL.String(),
	}, nil
}

func resolvePluginDownloadURL(indexURL *url.URL, rawDL string) (string, error) {
	rawDL = strings.TrimSpace(rawDL)
	if rawDL == "" || strings.Contains(rawDL, "\\") || strings.Contains(rawDL, "#") {
		return "", &PluginAdminError{
			Status:  http.StatusBadRequest,
			Code:    "PLUGIN_REGISTRY_URL_INVALID",
			Message: "invalid downloadUrl in index.json",
		}
	}
	ref, err := url.Parse(rawDL)
	if err != nil {
		return "", &PluginAdminError{
			Status:  http.StatusBadRequest,
			Code:    "PLUGIN_REGISTRY_URL_INVALID",
			Message: fmt.Sprintf("malformed downloadUrl: %v", err),
		}
	}
	resolved := indexURL.ResolveReference(ref)
	if strings.EqualFold(indexURL.Scheme, "https") && !strings.EqualFold(resolved.Scheme, "https") {
		return "", &PluginAdminError{
			Status:  http.StatusBadRequest,
			Code:    "PLUGIN_REGISTRY_URL_INVALID",
			Message: "HTTPS registry cannot reference HTTP package downloadUrl",
		}
	}
	norm, err := config.NormalizePluginRegistryURL(resolved.String())
	if err != nil {
		return "", &PluginAdminError{
			Status:  http.StatusBadRequest,
			Code:    "PLUGIN_REGISTRY_URL_INVALID",
			Message: err.Error(),
		}
	}
	return norm, nil
}

func selectRegistryEntry(entries []PluginRegistryFullEntry, id, wantVersion string) (PluginRegistryFullEntry, error) {
	var best *PluginRegistryFullEntry
	sawID := false
	for i := range entries {
		e := &entries[i]
		if e.ID != id {
			continue
		}
		if e.Kind != "wasm" || !hasPlatform(e.Platforms, "server") {
			continue
		}
		sawID = true
		if wantVersion != "" {
			if e.Version != wantVersion {
				continue
			}
			if e.Yanked {
				return PluginRegistryFullEntry{}, &PluginAdminError{
					Status:  http.StatusBadRequest,
					Code:    ErrCodePluginVersionYanked,
					Message: fmt.Sprintf("plugin %s@%s has been yanked", id, wantVersion),
				}
			}
			return *e, nil
		}
		if e.Yanked {
			continue
		}
		if !isValidAdminPluginVersion(e.Version) {
			continue
		}
		if best == nil || compareAdminSemver(e.Version, best.Version) > 0 {
			best = e
		}
	}
	if best != nil {
		return *best, nil
	}
	if wantVersion != "" && sawID {
		return PluginRegistryFullEntry{}, &PluginAdminError{
			Status:  http.StatusNotFound,
			Code:    ErrCodePluginNotFound,
			Message: fmt.Sprintf("server wasm plugin %s@%s not found in registry", id, wantVersion),
		}
	}
	return PluginRegistryFullEntry{}, &PluginAdminError{
		Status:  http.StatusNotFound,
		Code:    ErrCodePluginNotFound,
		Message: fmt.Sprintf("server wasm plugin %s not found in registry", id),
	}
}

// compareAdminSemver compares two valid SemVer 2.0.0 strings (ignoring build metadata).
func compareAdminSemver(a, b string) int {
	aBase, _, _ := strings.Cut(a, "+")
	bBase, _, _ := strings.Cut(b, "+")
	aCore, aPre, aHasPre := strings.Cut(aBase, "-")
	bCore, bPre, bHasPre := strings.Cut(bBase, "-")

	aParts := strings.Split(aCore, ".")
	bParts := strings.Split(bCore, ".")
	for i := 0; i < 3; i++ {
		an, _ := strconv.Atoi(aParts[i])
		bn, _ := strconv.Atoi(bParts[i])
		if an != bn {
			if an < bn {
				return -1
			}
			return 1
		}
	}
	if !aHasPre && !bHasPre {
		return 0
	}
	if !aHasPre {
		return 1
	}
	if !bHasPre {
		return -1
	}
	aIDs := strings.Split(aPre, ".")
	bIDs := strings.Split(bPre, ".")
	for i := 0; i < len(aIDs) && i < len(bIDs); i++ {
		if aIDs[i] == bIDs[i] {
			continue
		}
		ai, aErr := strconv.Atoi(aIDs[i])
		bi, bErr := strconv.Atoi(bIDs[i])
		if aErr == nil && bErr == nil {
			if ai < bi {
				return -1
			}
			return 1
		}
		if aErr == nil {
			return -1
		}
		if bErr == nil {
			return 1
		}
		if aIDs[i] < bIDs[i] {
			return -1
		}
		return 1
	}
	if len(aIDs) < len(bIDs) {
		return -1
	}
	if len(aIDs) > len(bIDs) {
		return 1
	}
	return 0
}

func (s *Server) handleAdminListPlugins(w http.ResponseWriter, _ *http.Request) {
	if s.pluginAdmin == nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"enabled": false,
			"plugins": []AdminPluginInfo{},
		})
		return
	}
	list := s.pluginAdmin.List()
	if list == nil {
		list = []AdminPluginInfo{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled": true,
		"plugins": list,
	})
}

func (s *Server) handleAdminInstallPlugin(w http.ResponseWriter, r *http.Request) {
	if s.pluginAdmin == nil {
		writeErr(w, http.StatusServiceUnavailable, ErrCodePluginHostDisabled, "Server Wasm plugin host is disabled.")
		return
	}
	actor := currentUser(r)

	ct := r.Header.Get("Content-Type")
	mediaType, _, err := mime.ParseMediaType(ct)
	if err != nil {
		if strings.TrimSpace(ct) == "" {
			mediaType = "application/json"
		} else {
			writeErr(w, http.StatusUnsupportedMediaType, "UNSUPPORTED_MEDIA_TYPE", "Expected application/octet-stream, application/zip, or application/json.")
			return
		}
	}

	var info AdminPluginInfo
	switch mediaType {
	case "application/octet-stream", "application/zip":
		data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxAdminPluginPackageBytes))
		if err != nil {
			var maxErr *http.MaxBytesError
			if errors.As(err, &maxErr) {
				writeErr(w, http.StatusRequestEntityTooLarge, ErrCodePluginPackageTooLarge, "package exceeds 128 MiB limit")
				return
			}
			writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "Failed to read package upload.")
			return
		}
		if len(data) == 0 {
			writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "Empty package upload.")
			return
		}
		info, err = s.pluginAdmin.Install(r.Context(), data)
		if err != nil {
			writePluginAdminErr(w, err)
			return
		}
		s.store.AddAuditLog(actor.ID, "plugin.installed", "plugin", info.ID, map[string]any{
			"version":         info.Version,
			"source":          "upload",
			"size":            len(data),
			"signatureStatus": info.SignatureStatus,
			"keyId":           info.KeyID,
		})

	case "application/json":
		var req struct {
			ID          string `json:"id"`
			Version     string `json:"version"`
			RegistryURL string `json:"registryUrl"`
		}
		if !decodeJSON(w, r, &req) {
			return
		}
		req.ID = strings.TrimSpace(req.ID)
		req.Version = strings.TrimSpace(req.Version)
		req.RegistryURL = strings.TrimSpace(req.RegistryURL)

		registryURL := req.RegistryURL
		if registryURL == "" {
			registryURL = s.PluginSettings().RegistryURL
		}
		dl, err := DownloadPluginFromRegistry(r.Context(), registryURL, req.ID, req.Version, nil)
		if err != nil {
			writePluginAdminErr(w, err)
			return
		}
		info, err = s.pluginAdmin.InstallFromRegistry(r.Context(), dl.Data, dl.Entry)
		if err != nil {
			writePluginAdminErr(w, err)
			return
		}
		s.store.AddAuditLog(actor.ID, "plugin.installed", "plugin", info.ID, map[string]any{
			"version":         info.Version,
			"source":          "registry",
			"registryUrl":     dl.IndexURL,
			"downloadUrl":     dl.DownloadURL,
			"sha256":          dl.Entry.SHA256,
			"size":            dl.Entry.Size,
			"signatureStatus": info.SignatureStatus,
			"keyId":           info.KeyID,
		})

	default:
		writeErr(w, http.StatusUnsupportedMediaType, "UNSUPPORTED_MEDIA_TYPE", "Expected application/octet-stream, application/zip, or application/json.")
		return
	}

	writeJSON(w, http.StatusCreated, info)
}

func (s *Server) handleAdminEnablePlugin(w http.ResponseWriter, r *http.Request) {
	if s.pluginAdmin == nil {
		writeErr(w, http.StatusServiceUnavailable, ErrCodePluginHostDisabled, "Server Wasm plugin host is disabled.")
		return
	}
	id := r.PathValue("id")
	if !isValidAdminPluginID(id) {
		writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid plugin id.")
		return
	}
	if err := s.pluginAdmin.Enable(r.Context(), id); err != nil {
		writePluginAdminErr(w, err)
		return
	}
	actor := currentUser(r)
	s.store.AddAuditLog(actor.ID, "plugin.enabled", "plugin", id, nil)
	info, err := s.pluginAdmin.Get(id)
	if err != nil {
		writePluginAdminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) handleAdminDisablePlugin(w http.ResponseWriter, r *http.Request) {
	if s.pluginAdmin == nil {
		writeErr(w, http.StatusServiceUnavailable, ErrCodePluginHostDisabled, "Server Wasm plugin host is disabled.")
		return
	}
	id := r.PathValue("id")
	if !isValidAdminPluginID(id) {
		writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid plugin id.")
		return
	}
	if err := s.pluginAdmin.Disable(r.Context(), id); err != nil {
		writePluginAdminErr(w, err)
		return
	}
	actor := currentUser(r)
	s.store.AddAuditLog(actor.ID, "plugin.disabled", "plugin", id, nil)
	info, err := s.pluginAdmin.Get(id)
	if err != nil {
		writePluginAdminErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) handleAdminRemovePlugin(w http.ResponseWriter, r *http.Request) {
	if s.pluginAdmin == nil {
		writeErr(w, http.StatusServiceUnavailable, ErrCodePluginHostDisabled, "Server Wasm plugin host is disabled.")
		return
	}
	id := r.PathValue("id")
	if !isValidAdminPluginID(id) {
		writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "Invalid plugin id.")
		return
	}
	if err := s.pluginAdmin.Uninstall(r.Context(), id); err != nil {
		writePluginAdminErr(w, err)
		return
	}
	actor := currentUser(r)
	s.store.AddAuditLog(actor.ID, "plugin.removed", "plugin", id, nil)
	w.WriteHeader(http.StatusNoContent)
}

func writePluginAdminErr(w http.ResponseWriter, err error) {
	var paErr *PluginAdminError
	if errors.As(err, &paErr) {
		writeErr(w, paErr.Status, paErr.Code, paErr.Message)
		return
	}
	code, detail := splitPluginErrCode(err.Error())
	switch code {
	case ErrCodePluginNotFound:
		writeErr(w, http.StatusNotFound, code, detail)
	case ErrCodePluginPackageTooLarge:
		writeErr(w, http.StatusRequestEntityTooLarge, code, detail)
	case "PLUGIN_PACKAGE_INVALID",
		"PLUGIN_PACKAGE_UNSAFE_PATH",
		"PLUGIN_MANIFEST_INVALID",
		"PLUGIN_API_VERSION_UNSUPPORTED",
		"PLUGIN_HASHES_INVALID",
		"PLUGIN_FILE_SET_MISMATCH",
		"PLUGIN_HASH_MISMATCH",
		"PLUGIN_SIGNATURE_MISSING",
		"PLUGIN_SIGNATURE_INVALID",
		"PLUGIN_SIGNATURE_UNTRUSTED_KEY",
		"PLUGIN_SIGNATURE_KEY_REVOKED",
		"PLUGIN_PLATFORM_UNSUPPORTED",
		"PLUGIN_VERSION_INCOMPATIBLE",
		"PLUGIN_INDEX_MISMATCH":
		writeErr(w, http.StatusBadRequest, code, detail)
	default:
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
	}
}

func splitPluginErrCode(msg string) (code, detail string) {
	if c, d, ok := strings.Cut(msg, ": "); ok && strings.HasPrefix(c, "PLUGIN_") {
		return c, d
	}
	if strings.HasPrefix(msg, "PLUGIN_") {
		return msg, msg
	}
	return "", msg
}
