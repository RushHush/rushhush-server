package api_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rushhush/rushhush-server/internal/api"
	"github.com/rushhush/rushhush-server/internal/auth"
	"github.com/rushhush/rushhush-server/internal/blobstore"
	"github.com/rushhush/rushhush-server/internal/config"
	"github.com/rushhush/rushhush-server/internal/logbuf"
	"github.com/rushhush/rushhush-server/internal/mesh"
	"github.com/rushhush/rushhush-server/internal/protocol"
	"github.com/rushhush/rushhush-server/internal/sfu"
	"github.com/rushhush/rushhush-server/internal/store"
	"github.com/rushhush/rushhush-server/internal/supervisor"
	"github.com/rushhush/rushhush-server/internal/ws"
)

func newTestBlobServer(t *testing.T) (*httptest.Server, map[string][]byte, *sync.Mutex) {
	t.Helper()
	var mu sync.Mutex
	objs := make(map[string][]byte)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimPrefix(r.URL.Path, "/")
		switch r.Method {
		case http.MethodPut:
			data, _ := io.ReadAll(r.Body)
			mu.Lock()
			objs[key] = data
			mu.Unlock()
			w.Header().Set("ETag", `"mock-etag"`)
			w.WriteHeader(http.StatusOK)
		case http.MethodHead:
			mu.Lock()
			data, ok := objs[key]
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(data)))
			w.Header().Set("ETag", `"mock-etag"`)
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			mu.Lock()
			data, ok := objs[key]
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if rng := r.Header.Get("Range"); strings.HasPrefix(rng, "bytes=") {
				parts := strings.SplitN(strings.TrimPrefix(rng, "bytes="), "-", 2)
				start, _ := strconv.Atoi(parts[0])
				end := len(data) - 1
				if len(parts) == 2 && parts[1] != "" {
					if parsed, err := strconv.Atoi(parts[1]); err == nil && parsed < end {
						end = parsed
					}
				}
				slice := data[start : end+1]
				w.Header().Set("Content-Length", strconv.Itoa(len(slice)))
				w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, len(data)))
				w.WriteHeader(http.StatusPartialContent)
				_, _ = w.Write(slice)
				return
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(data)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(data)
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

func setupTestServerWithConfig(t *testing.T, mutate func(*config.Config)) (*httptest.Server, *store.Store, config.Config) {
	t.Helper()
	cfg := config.Default()
	cfg.Server.DataDir = t.TempDir()
	cfg.Auth.JWTSecret = "test-jwt-secret-key-0123456789abcdef"
	cfg.SFU.UDPPort = 0
	cfg.EasyTier.ServerID = "stest1234567"
	if mutate != nil {
		mutate(&cfg)
	}

	st, err := store.Open(":memory:", cfg)
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	am := auth.NewManager(cfg.Auth.JWTSecret, 15*time.Minute)
	mm := mesh.NewManager(cfg.EasyTier.ServerID, []string{"udp://127.0.0.1:11010"})
	ring := logbuf.New(100)
	sup := supervisor.New(supervisor.ProcessSpec{Name: "easytier", Binary: filepath.Join(cfg.Server.DataDir, "nonexistent")})
	var srv *api.Server
	hub := ws.NewHub(st, am, func() protocol.ServerInfo { return srv.ServerInfo() })
	engine, err := sfu.New(sfu.Config{UDPPort: 0}, hub.SendToUser, hub.BroadcastToRoom)
	if err != nil {
		t.Fatalf("new sfu: %v", err)
	}
	t.Cleanup(func() { _ = engine.Close() })
	hub.AttachSFU(engine)
	srv = api.New(cfg, "test", st, am, mm, hub, sup, engine)
	srv.SetLogBuffer(ring)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, st, cfg
}

func seedAdminToken(t *testing.T, ts *httptest.Server, st *store.Store) (protocol.User, string) {
	t.Helper()
	hash, _ := auth.HashPassword("AdminPass123!")
	u, err := st.CreateUser("admin", "Admin", hash, protocol.RoleOwner, false)
	if err != nil {
		t.Fatal(err)
	}
	_, raw := doJSON(t, "POST", ts.URL+"/api/v1/auth/login", "", map[string]any{
		"username": "admin", "password": "AdminPass123!",
	})
	var ar protocol.AuthResponse
	_ = json.Unmarshal(raw, &ar)
	return u, ar.Tokens.AccessToken
}

func TestStorageAdminEncryptMaskHotSwitchAndCoexistence(t *testing.T) {
	ts, st, _ := setupTestServerWithConfig(t, nil)
	adminUser, token := seedAdminToken(t, ts, st)
	blobSrv, objs, mu := newTestBlobServer(t)

	pngBytes, _ := base64.StdEncoding.DecodeString("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=")

	// 1. Default local mode: presign returns mode=proxy; svg rejected.
	resp, raw := doJSON(t, "POST", ts.URL+"/api/v1/channels/ch_announce/attachments/presign", token, map[string]any{
		"filename": "shot.png", "contentType": "image/png", "size": len(pngBytes),
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"mode":"proxy"`) {
		t.Fatalf("expected proxy presign in local mode, got %d: %s", resp.StatusCode, raw)
	}
	resp, raw = doJSON(t, "POST", ts.URL+"/api/v1/channels/ch_announce/attachments/presign", token, map[string]any{
		"filename": "xss.svg", "contentType": "image/svg+xml", "size": 100,
	})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(raw), "UNSUPPORTED_MEDIA_TYPE") {
		t.Fatalf("expected 400 UNSUPPORTED_MEDIA_TYPE for svg, got %d: %s", resp.StatusCode, raw)
	}

	// Upload a historical attachment while on local backend.
	resp, raw = uploadMultipart(t, ts.URL+"/api/v1/channels/ch_announce/attachments", token, "file", "old-local.png", pngBytes)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("local upload failed: %d %s", resp.StatusCode, raw)
	}
	var localAtt protocol.Attachment
	_ = json.Unmarshal(raw, &localAtt)

	// 2. Test draft S3 connection before switching.
	resp, raw = doJSON(t, "POST", ts.URL+"/api/v1/admin/storage/test", token, map[string]any{
		"targetDriver": "s3",
		"s3": map[string]any{
			"endpoint":        blobSrv.URL,
			"region":          "us-east-1",
			"bucket":          "test-s3",
			"accessKeyId":     "ak-s3-1234",
			"secretAccessKey": "sk-s3-secret-9f2a",
			"forcePathStyle":  true,
		},
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"ok":true`) {
		t.Fatalf("expected S3 probe ok, got %d: %s", resp.StatusCode, raw)
	}

	// 3. Invalid PATCH rejected with 400 STORAGE_CONFIG_INVALID.
	resp, raw = doJSON(t, "PATCH", ts.URL+"/api/v1/admin/storage", token, map[string]any{
		"driver": "aliyun_oss",
	})
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(raw), "STORAGE_CONFIG_INVALID") {
		t.Fatalf("expected 400 STORAGE_CONFIG_INVALID, got %d: %s", resp.StatusCode, raw)
	}

	// 4. Hot-switch to S3; check response masking, DB encryption, and audit log sanitization.
	resp, raw = doJSON(t, "PATCH", ts.URL+"/api/v1/admin/storage", token, map[string]any{
		"driver": "s3",
		"s3": map[string]any{
			"endpoint":        blobSrv.URL,
			"region":          "us-east-1",
			"bucket":          "test-s3",
			"accessKeyId":     "ak-s3-1234",
			"secretAccessKey": "sk-s3-secret-9f2a",
			"forcePathStyle":  true,
		},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("patch s3 failed: %d %s", resp.StatusCode, raw)
	}
	if strings.Contains(string(raw), "sk-s3-secret-9f2a") || !strings.Contains(string(raw), `"secretAccessKeyMasked":"****9f2a"`) {
		t.Fatalf("secret not properly masked in response: %s", raw)
	}
	storedJSON, err := st.GetStorageSettingsJSON()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(storedJSON, "sk-s3-secret-9f2a") || !strings.Contains(storedJSON, blobstore.EncPrefix) {
		t.Fatalf("expected enc:v1 encrypted secret in DB, got %s", storedJSON)
	}
	logs, _ := st.ListAuditLogs(20)
	foundAudit := false
	for _, l := range logs {
		if l.Action == "storage.updated" {
			foundAudit = true
			metaRaw, _ := json.Marshal(l.Meta)
			if strings.Contains(string(metaRaw), "sk-s3-secret-9f2a") || strings.Contains(string(metaRaw), "ak-s3-1234") {
				t.Fatalf("audit log leaked credentials: %s", metaRaw)
			}
		}
	}
	if !foundAudit {
		t.Fatalf("expected storage.updated audit log")
	}

	// Secret-preserve semantics: saving empty secret keeps existing secret intact.
	resp, raw = doJSON(t, "PATCH", ts.URL+"/api/v1/admin/storage", token, map[string]any{
		"maxUploadMb": 30,
		"s3":          map[string]any{"secretAccessKey": ""},
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"secretAccessKeyMasked":"****9f2a"`) {
		t.Fatalf("expected secret preserved on empty patch, got %d: %s", resp.StatusCode, raw)
	}

	// 5. Historical local attachment still readable after hot-switch!
	localReq, _ := http.NewRequest("GET", ts.URL+localAtt.URL, nil)
	localReq.Header.Set("Authorization", "Bearer "+token)
	localResp, err := http.DefaultClient.Do(localReq)
	if err != nil {
		t.Fatal(err)
	}
	localBody, _ := io.ReadAll(localResp.Body)
	_ = localResp.Body.Close()
	if localResp.StatusCode != http.StatusOK || !bytes.Equal(localBody, pngBytes) {
		t.Fatalf("historical local attachment failed after switch: status=%d len=%d", localResp.StatusCode, len(localBody))
	}

	// 6. Direct upload flow via S3 presign -> pending 409 check -> PUT -> complete -> message bind -> 302 download.
	resp, raw = doJSON(t, "POST", ts.URL+"/api/v1/channels/ch_announce/attachments/presign", token, map[string]any{
		"filename": "direct.png", "contentType": "image/png", "size": len(pngBytes),
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("s3 presign failed: %d %s", resp.StatusCode, raw)
	}
	var presign struct {
		Mode         string            `json:"mode"`
		AttachmentID string            `json:"attachmentId"`
		Method       string            `json:"method"`
		UploadURL    string            `json:"uploadUrl"`
		Headers      map[string]string `json:"headers"`
	}
	_ = json.Unmarshal(raw, &presign)
	if presign.Mode != "direct" || presign.Method != "PUT" || presign.AttachmentID == "" {
		t.Fatalf("unexpected direct presign response: %+v", presign)
	}

	// Sending message with pending attachment must return 409 ATTACHMENT_NOT_READY.
	resp, raw = doJSON(t, "POST", ts.URL+"/api/v1/channels/ch_announce/messages", token, map[string]any{
		"content": "too early", "attachmentIds": []string{presign.AttachmentID},
	})
	if resp.StatusCode != http.StatusConflict || !strings.Contains(string(raw), "ATTACHMENT_NOT_READY") {
		t.Fatalf("expected 409 ATTACHMENT_NOT_READY for pending attachment, got %d: %s", resp.StatusCode, raw)
	}

	// Upload bytes directly to presigned URL.
	putReq, _ := http.NewRequest(presign.Method, presign.UploadURL, bytes.NewReader(pngBytes))
	for k, v := range presign.Headers {
		if !strings.EqualFold(k, "Content-Length") {
			putReq.Header.Set(k, v)
		}
	}
	putResp, err := http.DefaultClient.Do(putReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = putResp.Body.Close()
	if putResp.StatusCode != http.StatusOK {
		t.Fatalf("direct PUT failed: %d", putResp.StatusCode)
	}

	// Complete attachment.
	resp, raw = doJSON(t, "POST", ts.URL+"/api/v1/channels/ch_announce/attachments/"+presign.AttachmentID+"/complete", token, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("complete failed: %d %s", resp.StatusCode, raw)
	}
	var readyAtt protocol.Attachment
	_ = json.Unmarshal(raw, &readyAtt)

	// Bind ready attachment to message.
	resp, raw = doJSON(t, "POST", ts.URL+"/api/v1/channels/ch_announce/messages", token, map[string]any{
		"content": "direct upload works", "attachmentIds": []string{readyAtt.ID},
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("bind ready attachment failed: %d %s", resp.StatusCode, raw)
	}

	// Download returns 302 Found + Cache-Control: private, no-store.
	noRedirClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	dlReq, _ := http.NewRequest("GET", ts.URL+readyAtt.URL, nil)
	dlReq.Header.Set("Authorization", "Bearer "+token)
	dlResp, err := noRedirClient.Do(dlReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = dlResp.Body.Close()
	if dlResp.StatusCode != http.StatusFound || dlResp.Header.Get("Cache-Control") != "private, no-store" || dlResp.Header.Get("Location") == "" {
		t.Fatalf("expected 302 with private, no-store, got status=%d cc=%q loc=%q", dlResp.StatusCode, dlResp.Header.Get("Cache-Control"), dlResp.Header.Get("Location"))
	}

	// 7. Spoofed .png upload rejected on complete & cleaned up from object storage + DB.
	fakeBytes := []byte("<html><script>alert(1)</script></html>")
	resp, raw = doJSON(t, "POST", ts.URL+"/api/v1/channels/ch_announce/attachments/presign", token, map[string]any{
		"filename": "spoof.png", "contentType": "image/png", "size": len(fakeBytes),
	})
	var spoofPresign struct {
		AttachmentID string `json:"attachmentId"`
		UploadURL    string `json:"uploadUrl"`
		Headers      map[string]string `json:"headers"`
	}
	_ = json.Unmarshal(raw, &spoofPresign)
	putReq, _ = http.NewRequest(http.MethodPut, spoofPresign.UploadURL, bytes.NewReader(fakeBytes))
	for k, v := range spoofPresign.Headers {
		if !strings.EqualFold(k, "Content-Length") {
			putReq.Header.Set(k, v)
		}
	}
	putResp, _ = http.DefaultClient.Do(putReq)
	_ = putResp.Body.Close()
	mu.Lock()
	countBeforeReject := len(objs)
	mu.Unlock()

	resp, raw = doJSON(t, "POST", ts.URL+"/api/v1/channels/ch_announce/attachments/"+spoofPresign.AttachmentID+"/complete", token, nil)
	if resp.StatusCode != http.StatusBadRequest || !strings.Contains(string(raw), "UNSUPPORTED_MEDIA_TYPE") {
		t.Fatalf("expected 400 UNSUPPORTED_MEDIA_TYPE on spoofed png, got %d: %s", resp.StatusCode, raw)
	}
	mu.Lock()
	countAfterReject := len(objs)
	mu.Unlock()
	if countAfterReject != countBeforeReject-1 {
		t.Fatalf("expected spoofed object to be deleted from storage (%d -> %d)", countBeforeReject, countAfterReject)
	}
	if _, err := st.GetAttachment(spoofPresign.AttachmentID); err != store.ErrNotFound {
		t.Fatalf("expected spoofed DB record to be deleted, got err=%v", err)
	}

	// 8. Hot-switch to Aliyun OSS (post mode) and verify PostObject presign + ?thumb=1 redirect.
	resp, raw = doJSON(t, "PATCH", ts.URL+"/api/v1/admin/storage", token, map[string]any{
		"driver": "aliyun_oss",
		"aliyunOss": map[string]any{
			"region":            "oss-cn-hangzhou",
			"endpoint":          blobSrv.URL,
			"bucket":            "oss-test",
			"accessKeyId":       "ak-oss-test",
			"accessKeySecret":   "sk-oss-secret-7788",
			"uploadMode":        "post",
			"imageProcessStyle": "x-oss-process=image/resize,w_480,m_lfit",
		},
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("switch to aliyun_oss failed: %d %s", resp.StatusCode, raw)
	}
	resp, raw = doJSON(t, "POST", ts.URL+"/api/v1/channels/ch_announce/attachments/presign", token, map[string]any{
		"filename": "oss.png", "contentType": "image/png", "size": len(pngBytes),
	})
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"method":"POST"`) || !strings.Contains(string(raw), `"policy"`) {
		t.Fatalf("expected OSS POST presign with policy, got %d: %s", resp.StatusCode, raw)
	}

	// 9. Orphan cleanup removes old pending/unbound attachments while preserving bound ones.
	oldTime := time.Now().UTC().Add(-48 * time.Hour)
	orphanRec := store.AttachmentRecord{
		Attachment: protocol.Attachment{
			ID:          "att_orphan_old",
			ChannelID:   "ch_announce",
			UploaderID:  adminUser.ID,
			Filename:    "old.txt",
			ContentType: "text/plain",
			Size:        123,
			CreatedAt:   oldTime,
		},
		StorageName:    "channels/ch_announce/2026/01/att_orphan_old.txt",
		StorageBackend: blobstore.DriverLocal,
		Status:         "pending",
	}
	if _, err := st.CreateAttachment(orphanRec); err != nil {
		t.Fatal(err)
	}
	resp, raw = doJSON(t, "POST", ts.URL+"/api/v1/admin/storage/cleanup", token, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("cleanup failed: %d %s", resp.StatusCode, raw)
	}
	var cleanResp struct {
		DeletedCount int   `json:"deletedCount"`
		FreedBytes   int64 `json:"freedBytes"`
	}
	_ = json.Unmarshal(raw, &cleanResp)
	if cleanResp.DeletedCount < 1 || cleanResp.FreedBytes < 123 {
		t.Fatalf("expected at least 1 orphan deleted, got %+v", cleanResp)
	}
	if _, err := st.GetAttachment("att_orphan_old"); err != store.ErrNotFound {
		t.Fatalf("expected orphan row deleted, got err=%v", err)
	}
	if _, err := st.GetAttachment(readyAtt.ID); err != nil {
		t.Fatalf("expected bound attachment preserved, got err=%v", err)
	}
}

func TestStorageLockedRejectsPatch(t *testing.T) {
	ts, st, _ := setupTestServerWithConfig(t, func(cfg *config.Config) {
		cfg.Storage.Locked = true
	})
	_, token := seedAdminToken(t, ts, st)

	resp, raw := doJSON(t, "GET", ts.URL+"/api/v1/admin/storage", token, nil)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(raw), `"locked":true`) {
		t.Fatalf("expected locked=true, got %d: %s", resp.StatusCode, raw)
	}
	resp, _ = doJSON(t, "PATCH", ts.URL+"/api/v1/admin/storage", token, map[string]any{
		"maxUploadMb": 99,
	})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 FORBIDDEN when storage is locked, got %d", resp.StatusCode)
	}
}
