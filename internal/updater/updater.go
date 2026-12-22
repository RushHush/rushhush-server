package updater

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

type ComponentSpec struct {
	Name       string `json:"name"`
	Repo       string `json:"repo"`
	BinaryName string `json:"binaryName"`
	License    string `json:"license"`
}

var DefaultComponents = []ComponentSpec{
	{Name: "livekit", Repo: "livekit/livekit", BinaryName: "livekit-server", License: "Apache-2.0"},
	{Name: "easytier", Repo: "EasyTier/EasyTier", BinaryName: "easytier-core", License: "LGPL-3.0"},
}

type InstalledRecord struct {
	Version   string    `json:"version"`
	AssetName string    `json:"assetName"`
	SHA256    string    `json:"sha256"`
	UpdatedAt time.Time `json:"updatedAt"`
}

type ReleaseAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Digest             string `json:"digest"` // GitHub API sometimes provides "sha256:<hex>"
	Size               int64  `json:"size"`
}

type GitHubRelease struct {
	TagName string         `json:"tag_name"`
	HTMLURL string         `json:"html_url"`
	Assets  []ReleaseAsset `json:"assets"`
}

type ComponentStatus struct {
	Name             string `json:"name"`
	Repo             string `json:"repo"`
	License          string `json:"license"`
	BinaryPath       string `json:"binaryPath"`
	Present          bool   `json:"present"`
	InstalledVersion string `json:"installedVersion"`
	LatestVersion    string `json:"latestVersion,omitempty"`
	MatchedAsset     string `json:"matchedAsset,omitempty"`
	DownloadURL      string `json:"downloadUrl,omitempty"`
	UpdateAvailable  bool   `json:"updateAvailable"`
	Error            string `json:"error,omitempty"`
}

type Options struct {
	APIBaseURL string // default https://api.github.com
	MirrorBase string // optional prefix prepended to download URLs (e.g. proxy mirror)
	HTTPClient *http.Client
	DataDir    string
	DestDir    string
	GOOS       string
	GOARCH     string
}

func (o *Options) normalize() {
	if o.APIBaseURL == "" {
		o.APIBaseURL = "https://api.github.com"
	}
	o.APIBaseURL = strings.TrimRight(o.APIBaseURL, "/")
	if o.HTTPClient == nil {
		o.HTTPClient = &http.Client{Timeout: 2 * time.Minute}
	}
	if o.GOOS == "" {
		o.GOOS = runtime.GOOS
	}
	if o.GOARCH == "" {
		o.GOARCH = runtime.GOARCH
	}
	if o.DataDir == "" {
		o.DataDir = "./data"
	}
	if o.DestDir == "" {
		o.DestDir = "."
	}
}

func ManifestPath(dataDir string) string {
	return filepath.Join(dataDir, "runtime", "upstream-versions.json")
}

func LoadManifest(dataDir string) map[string]InstalledRecord {
	out := map[string]InstalledRecord{}
	raw, err := os.ReadFile(ManifestPath(dataDir))
	if err != nil {
		return out
	}
	_ = json.Unmarshal(raw, &out)
	return out
}

func SaveManifest(dataDir string, m map[string]InstalledRecord) error {
	path := ManifestPath(dataDir)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o600)
}

func TargetBinaryName(baseName, goos string) string {
	if goos == "windows" && !strings.HasSuffix(strings.ToLower(baseName), ".exe") {
		return baseName + ".exe"
	}
	return baseName
}

// MatchAsset picks the correct upstream archive asset for the target OS/arch.
func MatchAsset(component string, assets []ReleaseAsset, goos, goarch string) (ReleaseAsset, error) {
	archAliases := map[string][]string{
		"amd64": {"amd64", "x86_64", "x64"},
		"arm64": {"arm64", "aarch64"},
	}
	osAliases := map[string][]string{
		"windows": {"windows", "win"},
		"linux":   {"linux"},
		"darwin":  {"darwin", "macos", "osx"},
	}
	wantOS := osAliases[goos]
	wantArch := archAliases[goarch]

	for _, a := range assets {
		lower := strings.ToLower(a.Name)
		if !strings.HasSuffix(lower, ".zip") && !strings.HasSuffix(lower, ".tar.gz") && !strings.HasSuffix(lower, ".tgz") {
			continue
		}
		if strings.Contains(lower, "gui") || strings.Contains(lower, "web") || strings.Contains(lower, "android") || strings.Contains(lower, "magisk") {
			continue
		}
		if component == "easytier" && !strings.Contains(lower, "easytier-"+goos) && !matchesAny(lower, wantOS) {
			continue
		}
		if component == "livekit" && !strings.HasPrefix(lower, "livekit_") {
			continue
		}
		if matchesAny(lower, wantOS) && matchesAny(lower, wantArch) {
			return a, nil
		}
	}
	return ReleaseAsset{}, fmt.Errorf("no matching release asset for %s (%s/%s)", component, goos, goarch)
}

func matchesAny(s string, needles []string) bool {
	for _, n := range needles {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}

func FetchRelease(ctx context.Context, opts Options, repo, tag string) (GitHubRelease, error) {
	opts.normalize()
	endpoint := fmt.Sprintf("%s/repos/%s/releases/latest", opts.APIBaseURL, repo)
	if tag != "" && tag != "latest" {
		endpoint = fmt.Sprintf("%s/repos/%s/releases/tags/%s", opts.APIBaseURL, repo, tag)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return GitHubRelease{}, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "rushhush-server-updater")
	resp, err := opts.HTTPClient.Do(req)
	if err != nil {
		return GitHubRelease{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return GitHubRelease{}, fmt.Errorf("github api %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var rel GitHubRelease
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return GitHubRelease{}, err
	}
	return rel, nil
}

// Check inspects installed vs latest upstream versions without modifying disk.
func Check(ctx context.Context, opts Options, only string, tag string) []ComponentStatus {
	opts.normalize()
	manifest := LoadManifest(opts.DataDir)
	results := make([]ComponentStatus, 0, len(DefaultComponents))
	for _, spec := range DefaultComponents {
		if only != "" && only != "all" && only != spec.Name {
			continue
		}
		binName := TargetBinaryName(spec.BinaryName, opts.GOOS)
		binPath := filepath.Join(opts.DestDir, binName)
		_, statErr := os.Stat(binPath)
		rec := manifest[spec.Name]
		st := ComponentStatus{
			Name:             spec.Name,
			Repo:             spec.Repo,
			License:          spec.License,
			BinaryPath:       binPath,
			Present:          statErr == nil,
			InstalledVersion: rec.Version,
		}
		rel, err := FetchRelease(ctx, opts, spec.Repo, tag)
		if err != nil {
			st.Error = err.Error()
			results = append(results, st)
			continue
		}
		st.LatestVersion = rel.TagName
		asset, aErr := MatchAsset(spec.Name, rel.Assets, opts.GOOS, opts.GOARCH)
		if aErr != nil {
			st.Error = aErr.Error()
			results = append(results, st)
			continue
		}
		st.MatchedAsset = asset.Name
		st.DownloadURL = applyMirror(opts.MirrorBase, asset.BrowserDownloadURL)
		st.UpdateAvailable = !st.Present || (st.InstalledVersion != "" && st.InstalledVersion != rel.TagName) || (st.InstalledVersion == "")
		results = append(results, st)
	}
	return results
}

// Update downloads, verifies (when digest present), extracts, and atomically installs upstream binaries.
func Update(ctx context.Context, opts Options, only string, tag string) ([]ComponentStatus, error) {
	opts.normalize()
	manifest := LoadManifest(opts.DataDir)
	if err := os.MkdirAll(opts.DestDir, 0o755); err != nil {
		return nil, err
	}

	var results []ComponentStatus
	var firstErr error
	for _, spec := range DefaultComponents {
		if only != "" && only != "all" && only != spec.Name {
			continue
		}
		binName := TargetBinaryName(spec.BinaryName, opts.GOOS)
		binPath := filepath.Join(opts.DestDir, binName)
		st := ComponentStatus{
			Name:             spec.Name,
			Repo:             spec.Repo,
			License:          spec.License,
			BinaryPath:       binPath,
			InstalledVersion: manifest[spec.Name].Version,
		}

		rel, err := FetchRelease(ctx, opts, spec.Repo, tag)
		if err != nil {
			st.Error = err.Error()
			if firstErr == nil {
				firstErr = err
			}
			results = append(results, st)
			continue
		}
		st.LatestVersion = rel.TagName

		asset, err := MatchAsset(spec.Name, rel.Assets, opts.GOOS, opts.GOARCH)
		if err != nil {
			st.Error = err.Error()
			if firstErr == nil {
				firstErr = err
			}
			results = append(results, st)
			continue
		}
		st.MatchedAsset = asset.Name
		dlURL := applyMirror(opts.MirrorBase, asset.BrowserDownloadURL)
		st.DownloadURL = dlURL

		tmpDir, err := os.MkdirTemp("", "rushhush-upd-*")
		if err != nil {
			return results, err
		}
		archivePath := filepath.Join(tmpDir, asset.Name)
		digest, err := downloadFile(ctx, opts.HTTPClient, dlURL, archivePath)
		if err != nil {
			_ = os.RemoveAll(tmpDir)
			st.Error = err.Error()
			if firstErr == nil {
				firstErr = err
			}
			results = append(results, st)
			continue
		}

		if want := strings.TrimPrefix(strings.ToLower(asset.Digest), "sha256:"); want != "" && want != digest {
			_ = os.RemoveAll(tmpDir)
			err = fmt.Errorf("sha256 mismatch for %s: want %s got %s", asset.Name, want, digest)
			st.Error = err.Error()
			if firstErr == nil {
				firstErr = err
			}
			results = append(results, st)
			continue
		}

		extractedPath := filepath.Join(tmpDir, binName)
		if err := extractBinary(archivePath, binName, extractedPath); err != nil {
			_ = os.RemoveAll(tmpDir)
			st.Error = err.Error()
			if firstErr == nil {
				firstErr = err
			}
			results = append(results, st)
			continue
		}

		if err := installAtomic(extractedPath, binPath); err != nil {
			_ = os.RemoveAll(tmpDir)
			st.Error = err.Error()
			if firstErr == nil {
				firstErr = err
			}
			results = append(results, st)
			continue
		}
		_ = os.RemoveAll(tmpDir)

		manifest[spec.Name] = InstalledRecord{
			Version:   rel.TagName,
			AssetName: asset.Name,
			SHA256:    digest,
			UpdatedAt: time.Now().UTC(),
		}
		st.Present = true
		st.InstalledVersion = rel.TagName
		st.UpdateAvailable = false
		results = append(results, st)
	}

	_ = SaveManifest(opts.DataDir, manifest)
	return results, firstErr
}

func applyMirror(mirror, raw string) string {
	if mirror == "" {
		return raw
	}
	return strings.TrimRight(mirror, "/") + "/" + raw
}

func downloadFile(ctx context.Context, client *http.Client, url, dest string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "rushhush-server-updater")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download failed HTTP %d for %s", resp.StatusCode, url)
	}
	f, err := os.Create(dest)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(io.MultiWriter(f, h), resp.Body); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func extractBinary(archivePath, targetBase, destPath string) error {
	lower := strings.ToLower(archivePath)
	if strings.HasSuffix(lower, ".zip") {
		return extractFromZip(archivePath, targetBase, destPath)
	}
	if strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz") {
		return extractFromTarGz(archivePath, targetBase, destPath)
	}
	return fmt.Errorf("unsupported archive format: %s", archivePath)
}

func extractFromZip(archivePath, targetBase, destPath string) error {
	r, err := zip.OpenReader(archivePath)
	if err != nil {
		return err
	}
	defer r.Close()
	for _, f := range r.File {
		if strings.EqualFold(filepath.Base(f.Name), targetBase) && !f.FileInfo().IsDir() {
			rc, err := f.Open()
			if err != nil {
				return err
			}
			defer rc.Close()
			return writeExecutable(rc, destPath)
		}
	}
	return fmt.Errorf("binary %s not found in zip %s", targetBase, filepath.Base(archivePath))
}

func extractFromTarGz(archivePath, targetBase, destPath string) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()
	gzr, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gzr.Close()
	tr := tar.NewReader(gzr)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag == tar.TypeReg && strings.EqualFold(filepath.Base(hdr.Name), targetBase) {
			return writeExecutable(tr, destPath)
		}
	}
	return fmt.Errorf("binary %s not found in archive %s", targetBase, filepath.Base(archivePath))
}

func writeExecutable(r io.Reader, dest string) error {
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, r)
	return err
}

func installAtomic(src, dst string) error {
	tmp := dst + ".new"
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	if err := writeExecutable(in, tmp); err != nil {
		return err
	}
	if _, err := os.Stat(dst); err == nil {
		_ = os.Remove(dst + ".bak")
		_ = os.Rename(dst, dst+".bak")
	}
	return os.Rename(tmp, dst)
}
