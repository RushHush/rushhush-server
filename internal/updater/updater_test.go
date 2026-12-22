package updater_test

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/rushhush/rushhush-server/internal/updater"
)

func TestMatchAsset(t *testing.T) {
	lkAssets := []updater.ReleaseAsset{
		{Name: "livekit_1.8.0_linux_amd64.tar.gz"},
		{Name: "livekit_1.8.0_windows_amd64.zip"},
		{Name: "livekit_1.8.0_linux_arm64.tar.gz"},
	}
	a, err := updater.MatchAsset("livekit", lkAssets, "windows", "amd64")
	if err != nil || a.Name != "livekit_1.8.0_windows_amd64.zip" {
		t.Fatalf("unexpected livekit asset: %+v err=%v", a, err)
	}
	a, err = updater.MatchAsset("livekit", lkAssets, "linux", "arm64")
	if err != nil || a.Name != "livekit_1.8.0_linux_arm64.tar.gz" {
		t.Fatalf("unexpected livekit arm64 asset: %+v err=%v", a, err)
	}

	etAssets := []updater.ReleaseAsset{
		{Name: "easytier-gui-windows-x86_64-v2.2.4.zip"},
		{Name: "easytier-windows-x86_64-v2.2.4.zip"},
		{Name: "easytier-linux-aarch64-v2.2.4.zip"},
	}
	a, err = updater.MatchAsset("easytier", etAssets, "windows", "amd64")
	if err != nil || a.Name != "easytier-windows-x86_64-v2.2.4.zip" {
		t.Fatalf("unexpected easytier asset (should skip gui): %+v err=%v", a, err)
	}
}

func TestUpdateDownloadsVerifiesAndExtracts(t *testing.T) {
	tmp := t.TempDir()
	zipPath := filepath.Join(tmp, "easytier-windows-x86_64-v2.2.4.zip")
	zf, err := os.Create(zipPath)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(zf)
	w, _ := zw.Create("easytier-windows-x86_64/easytier-core.exe")
	_, _ = w.Write([]byte("fake-easytier-binary"))
	_ = zw.Close()
	_ = zf.Close()

	zipBytes, _ := os.ReadFile(zipPath)
	sum := sha256.Sum256(zipBytes)
	digest := "sha256:" + hex.EncodeToString(sum[:])

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/EasyTier/EasyTier/releases/latest":
			_ = json.NewEncoder(w).Encode(updater.GitHubRelease{
				TagName: "v2.2.4",
				Assets: []updater.ReleaseAsset{
					{
						Name:               "easytier-windows-x86_64-v2.2.4.zip",
						BrowserDownloadURL: srv.URL + "/dl/easytier.zip",
						Digest:             digest,
					},
				},
			})
		case "/dl/easytier.zip":
			_, _ = w.Write(zipBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	destDir := filepath.Join(tmp, "out")
	dataDir := filepath.Join(tmp, "data")
	res, err := updater.Update(context.Background(), updater.Options{
		APIBaseURL: srv.URL,
		DataDir:    dataDir,
		DestDir:    destDir,
		GOOS:       "windows",
		GOARCH:     "amd64",
	}, "easytier", "latest")
	if err != nil {
		t.Fatalf("update failed: %v (%+v)", err, res)
	}
	got, err := os.ReadFile(filepath.Join(destDir, "easytier-core.exe"))
	if err != nil || string(got) != "fake-easytier-binary" {
		t.Fatalf("unexpected extracted binary: %q err=%v", got, err)
	}
	manifest := updater.LoadManifest(dataDir)
	if manifest["easytier"].Version != "v2.2.4" {
		t.Fatalf("expected manifest version v2.2.4, got %+v", manifest)
	}
}
