package blobstore_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rushhush/rushhush-server/internal/blobstore"
)

type mockObject struct {
	data        []byte
	contentType string
	modTime     time.Time
}

func newMockObjectServer(t *testing.T) (*httptest.Server, map[string]mockObject, *sync.Mutex) {
	t.Helper()
	var mu sync.Mutex
	objs := make(map[string]mockObject)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimPrefix(r.URL.Path, "/")
		switch r.Method {
		case http.MethodPut:
			data, _ := io.ReadAll(r.Body)
			mu.Lock()
			objs[key] = mockObject{
				data:        data,
				contentType: r.Header.Get("Content-Type"),
				modTime:     time.Now().UTC(),
			}
			mu.Unlock()
			w.Header().Set("ETag", `"mock-etag"`)
			w.WriteHeader(http.StatusOK)
		case http.MethodHead:
			mu.Lock()
			obj, ok := objs[key]
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(obj.data)))
			if obj.contentType != "" {
				w.Header().Set("Content-Type", obj.contentType)
			}
			w.Header().Set("ETag", `"mock-etag"`)
			w.Header().Set("Last-Modified", obj.modTime.Format(http.TimeFormat))
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			mu.Lock()
			obj, ok := objs[key]
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if rng := r.Header.Get("Range"); strings.HasPrefix(rng, "bytes=") {
				spec := strings.TrimPrefix(rng, "bytes=")
				parts := strings.SplitN(spec, "-", 2)
				start, _ := strconv.Atoi(parts[0])
				end := len(obj.data) - 1
				if len(parts) == 2 && parts[1] != "" {
					if parsed, err := strconv.Atoi(parts[1]); err == nil && parsed < end {
						end = parsed
					}
				}
				if start > len(obj.data) {
					w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
					return
				}
				slice := obj.data[start : end+1]
				w.Header().Set("Content-Length", strconv.Itoa(len(slice)))
				w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(obj.data)))
				w.WriteHeader(http.StatusPartialContent)
				_, _ = w.Write(slice)
				return
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(obj.data)))
			if obj.contentType != "" {
				w.Header().Set("Content-Type", obj.contentType)
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(obj.data)
		case http.MethodDelete:
			mu.Lock()
			delete(objs, key)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, objs, &mu
}

func TestCryptoEncryptDecryptAndMask(t *testing.T) {
	master := "instance-master-secret-0123456789"
	plain := "sk-super-secret-9f2a"

	enc, err := blobstore.EncryptSecret(plain, master)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if !strings.HasPrefix(enc, blobstore.EncPrefix) || strings.Contains(enc, plain) {
		t.Fatalf("unexpected encrypted value: %q", enc)
	}
	enc2, err := blobstore.EncryptSecret(enc, master)
	if err != nil || enc2 != enc {
		t.Fatalf("double encrypt should be idempotent: %q vs %q (%v)", enc2, enc, err)
	}
	dec, err := blobstore.DecryptSecret(enc, master)
	if err != nil || dec != plain {
		t.Fatalf("decrypt mismatch: got %q err=%v", dec, err)
	}
	if _, err := blobstore.DecryptSecret(enc, "wrong-secret"); err == nil {
		t.Fatalf("expected decrypt error with wrong key")
	}
	// Transparent legacy plaintext read.
	legacy, err := blobstore.DecryptSecret("legacy-plain", master)
	if err != nil || legacy != "legacy-plain" {
		t.Fatalf("expected legacy plaintext passthrough, got %q (%v)", legacy, err)
	}
	if got := blobstore.MaskSecret(plain); got != "****9f2a" {
		t.Fatalf("unexpected mask: %q", got)
	}
	if got := blobstore.MaskSecret("ab"); got != "****" {
		t.Fatalf("unexpected short mask: %q", got)
	}
	if got := blobstore.MaskSecret(""); got != "" {
		t.Fatalf("unexpected empty mask: %q", got)
	}
}

func TestBuildObjectKey(t *testing.T) {
	now := time.Date(2026, 12, 23, 1, 2, 3, 0, time.UTC)
	key := blobstore.BuildObjectKey("/rushhush/../media", "ch_1", "att_abc", ".PNG", now)
	want := "rushhush/media/channels/ch_1/2026/12/att_abc.png"
	if key != want {
		t.Fatalf("got key %q, want %q", key, want)
	}
	keyNoPrefix := blobstore.BuildObjectKey("", "ch_1", "att_xyz", "txt", now)
	wantNoPrefix := "channels/ch_1/2026/12/att_xyz.txt"
	if keyNoPrefix != wantNoPrefix {
		t.Fatalf("got key %q, want %q", keyNoPrefix, wantNoPrefix)
	}
}

func TestLocalStoreCRUDAndTraversal(t *testing.T) {
	ls, err := blobstore.NewLocalStore(blobstore.LocalStorageConfig{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	payload := []byte("0123456789abcdef")

	for _, key := range []string{"att_legacy.txt", "channels/ch_1/2026/12/att_layered.txt"} {
		if err := ls.Put(ctx, key, bytes.NewReader(payload), int64(len(payload)), "text/plain"); err != nil {
			t.Fatalf("put %s: %v", key, err)
		}
		info, err := ls.Stat(ctx, key)
		if err != nil || info.Size != int64(len(payload)) {
			t.Fatalf("stat %s: %+v err=%v", key, info, err)
		}
		rc, err := ls.OpenRange(ctx, key, 4, 6)
		if err != nil {
			t.Fatalf("open range %s: %v", key, err)
		}
		part, _ := io.ReadAll(rc)
		_ = rc.Close()
		if string(part) != "456789" {
			t.Fatalf("unexpected range bytes: %q", string(part))
		}
		if err := ls.Delete(ctx, key); err != nil {
			t.Fatalf("delete %s: %v", key, err)
		}
		if _, err := ls.Stat(ctx, key); !errors.Is(err, blobstore.ErrNotFound) {
			t.Fatalf("expected ErrNotFound after delete, got %v", err)
		}
	}

	for _, bad := range []string{"../escape.txt", "/etc/passwd", "a/../b.txt", "a\\..\\b.txt"} {
		if err := ls.Put(ctx, bad, bytes.NewReader(payload), int64(len(payload)), "text/plain"); !errors.Is(err, blobstore.ErrInvalidConfig) {
			t.Fatalf("expected invalid config for traversal key %q, got %v", bad, err)
		}
	}
	if _, err := ls.PresignUpload(ctx, blobstore.PresignUploadReq{Key: "a.txt"}); !errors.Is(err, blobstore.ErrUnsupportedDirectUpload) {
		t.Fatalf("expected ErrUnsupportedDirectUpload, got %v", err)
	}
}

func TestAliyunOSSStoreAndPresign(t *testing.T) {
	if got := blobstore.ResolveAliyunOSSEndpoint("oss-cn-hangzhou", ""); got != "https://oss-cn-hangzhou.aliyuncs.com" {
		t.Fatalf("unexpected derived endpoint: %q", got)
	}
	if got := blobstore.ResolveAliyunOSSEndpoint("cn-shanghai", ""); got != "https://oss-cn-shanghai.aliyuncs.com" {
		t.Fatalf("unexpected derived endpoint: %q", got)
	}

	mockSrv, _, _ := newMockObjectServer(t)
	cfg := blobstore.AliyunOSSConfig{
		Region:            "oss-cn-hangzhou",
		Endpoint:          mockSrv.URL,
		Bucket:            "test-bucket",
		AccessKeyID:       "ak-oss-test",
		AccessKeySecret:   "sk-oss-secret-1234",
		UploadMode:        "put",
		KeyPrefix:         "rushhush/",
		ImageProcessStyle: "x-oss-process=image/resize,w_480,m_lfit",
	}
	ossStore, err := blobstore.NewAliyunOSSStore(cfg)
	if err != nil {
		t.Fatal(err)
	}

	probe := blobstore.Probe(context.Background(), ossStore, cfg.KeyPrefix)
	if !probe.OK || !probe.Checks["write"] || !probe.Checks["stat"] || !probe.Checks["presign"] || !probe.Checks["delete"] {
		t.Fatalf("expected OSS probe OK, got %+v", probe)
	}

	// Presign PUT check.
	putResp, err := ossStore.PresignUpload(context.Background(), blobstore.PresignUploadReq{
		Key:         "rushhush/channels/ch_1/2026/12/att_1.png",
		ContentType: "image/png",
		Size:        128,
		TTL:         5 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	if putResp.Method != http.MethodPut || putResp.Headers["Content-Type"] != "image/png" || !strings.Contains(putResp.UploadURL, "Signature=") {
		t.Fatalf("unexpected OSS presign PUT: %+v", putResp)
	}

	// Presign download with thumb & attachment disposition.
	dlURL, err := ossStore.PresignDownload(context.Background(), "rushhush/channels/ch_1/2026/12/att_1.png", blobstore.DownloadOpts{
		Filename:    "shot.png",
		Thumb:       true,
		ContentType: "image/png",
		TTL:         5 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(dlURL)
	if u.Query().Get("x-oss-process") != "image/resize,w_480,m_lfit" || u.Query().Get("response-content-type") != "image/png" {
		t.Fatalf("unexpected OSS download URL query: %s", dlURL)
	}

	// PostObject policy mode.
	cfg.UploadMode = "post"
	postStore, err := blobstore.NewAliyunOSSStore(cfg)
	if err != nil {
		t.Fatal(err)
	}
	postResp, err := postStore.PresignUpload(context.Background(), blobstore.PresignUploadReq{
		Key:         "rushhush/channels/ch_1/2026/12/att_2.png",
		ContentType: "image/png",
		Size:        4096,
		TTL:         5 * time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	if postResp.Method != http.MethodPost || postResp.FormFields["policy"] == "" || postResp.FormFields["signature"] == "" || postResp.FormFields["OSSAccessKeyId"] != "ak-oss-test" {
		t.Fatalf("unexpected OSS PostObject response: %+v", postResp)
	}
	policyBytes, err := base64.StdEncoding.DecodeString(postResp.FormFields["policy"])
	if err != nil {
		t.Fatalf("decode policy: %v", err)
	}
	var policyDoc map[string]any
	if err := json.Unmarshal(policyBytes, &policyDoc); err != nil {
		t.Fatalf("unmarshal policy: %v", err)
	}
	if !strings.Contains(string(policyBytes), "content-length-range") {
		t.Fatalf("policy missing content-length-range: %s", policyBytes)
	}
}

func TestS3StoreProbeAndRegistryCoexistence(t *testing.T) {
	mockSrv, _, _ := newMockObjectServer(t)
	settings := blobstore.DefaultSettings()
	settings.Driver = blobstore.DriverLocal
	settings.Local.Dir = t.TempDir()
	settings.S3 = blobstore.S3StorageConfig{
		Endpoint:        mockSrv.URL,
		Region:          "us-east-1",
		Bucket:          "rh-test",
		AccessKeyID:     "minioadmin",
		SecretAccessKey: "miniosecret1234",
		ForcePathStyle:  true,
		KeyPrefix:       "rushhush/",
	}

	reg, err := blobstore.NewRegistry(settings, false)
	if err != nil {
		t.Fatal(err)
	}
	if reg.ActiveName() != blobstore.DriverLocal {
		t.Fatalf("expected active local, got %s", reg.ActiveName())
	}
	// Historical/configured S3 driver is also registered even when local is active.
	s3Drv, err := reg.Get(blobstore.DriverS3)
	if err != nil {
		t.Fatalf("expected s3 driver registered: %v", err)
	}

	probe := blobstore.Probe(context.Background(), s3Drv, settings.S3.KeyPrefix, settings)
	if !probe.OK || !probe.Checks["write"] || !probe.Checks["stat"] || !probe.Checks["presign"] || !probe.Checks["delete"] {
		t.Fatalf("expected S3 probe OK, got %+v", probe)
	}

	// Reload with invalid active driver must fail and NOT replace live registry.
	bad := blobstore.CloneSettings(settings)
	bad.Driver = blobstore.DriverAliyunOSS
	if err := reg.Reload(bad); err == nil {
		t.Fatalf("expected reload error for incomplete aliyun_oss")
	}
	if reg.ActiveName() != blobstore.DriverLocal {
		t.Fatalf("expected live registry to remain local after failed reload, got %s", reg.ActiveName())
	}

	// Reload switching to S3 keeps local accessible for historical objects.
	switched := blobstore.CloneSettings(settings)
	switched.Driver = blobstore.DriverS3
	if err := reg.Reload(switched); err != nil {
		t.Fatalf("switch to s3 failed: %v", err)
	}
	if reg.ActiveName() != blobstore.DriverS3 {
		t.Fatalf("expected active s3, got %s", reg.ActiveName())
	}
	if _, err := reg.Get(blobstore.DriverLocal); err != nil {
		t.Fatalf("expected local driver to remain registered after switch: %v", err)
	}
}
