package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"mime"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"github.com/rushhush/rushhush-server/internal/blobstore"
	"github.com/rushhush/rushhush-server/internal/config"
	"github.com/rushhush/rushhush-server/internal/id"
	"github.com/rushhush/rushhush-server/internal/protocol"
	"github.com/rushhush/rushhush-server/internal/store"
)

func storageConfigToSettings(cfg config.Config) blobstore.StorageSettings {
	sc := cfg.Storage
	s := blobstore.StorageSettings{
		Driver:                sc.Driver,
		DirectUpload:          sc.DirectUpload,
		MaxUploadMB:           sc.MaxUploadMB,
		AllowedExtensions:     append([]string(nil), sc.AllowedExtensions...),
		PresignUploadTTLSec:   sc.PresignUploadTTLSec,
		PresignDownloadTTLSec: sc.PresignDownloadTTLSec,
		RequireAuthDownload:   sc.RequireAuthDownload,
		OrphanCleanupHours:    sc.OrphanCleanupHours,
		Local: blobstore.LocalStorageConfig{
			Dir: sc.Local.Dir,
		},
		AliyunOSS: blobstore.AliyunOSSConfig{
			Region:            sc.AliyunOSS.Region,
			Endpoint:          sc.AliyunOSS.Endpoint,
			Bucket:            sc.AliyunOSS.Bucket,
			AccessKeyID:       sc.AliyunOSS.AccessKeyID,
			AccessKeySecret:   sc.AliyunOSS.AccessKeySecret,
			UploadMode:        sc.AliyunOSS.UploadMode,
			KeyPrefix:         sc.AliyunOSS.KeyPrefix,
			PublicBaseURL:     sc.AliyunOSS.PublicBaseURL,
			ImageProcessStyle: sc.AliyunOSS.ImageProcessStyle,
		},
		S3: blobstore.S3StorageConfig{
			Endpoint:          sc.S3.Endpoint,
			Region:            sc.S3.Region,
			Bucket:            sc.S3.Bucket,
			AccessKeyID:       sc.S3.AccessKeyID,
			SecretAccessKey:   sc.S3.SecretAccessKey,
			ForcePathStyle:    sc.S3.ForcePathStyle,
			KeyPrefix:         sc.S3.KeyPrefix,
			PublicBaseURL:     sc.S3.PublicBaseURL,
			ImageProcessStyle: sc.S3.ImageProcessStyle,
		},
	}
	s = blobstore.NormalizeSettings(s)
	return resolveDefaultLocalDir(cfg, s)
}

func resolveDefaultLocalDir(cfg config.Config, s blobstore.StorageSettings) blobstore.StorageSettings {
	if s.Local.Dir == "" || (s.Local.Dir == "data/uploads" && filepath.Clean(cfg.Server.DataDir) != "data") {
		s.Local.Dir = filepath.Join(cfg.Server.DataDir, "uploads")
	}
	return s
}

func (s *Server) initStorageRegistry() {
	secret := s.storageSecret
	if secret == "" {
		secret = s.cfg.Auth.JWTSecret
	}
	seed := storageConfigToSettings(s.cfg)
	locked := s.cfg.Storage.Locked

	var initial blobstore.StorageSettings
	if locked {
		initial = seed
	} else {
		raw, err := s.store.GetStorageSettingsJSON()
		if err == nil && strings.TrimSpace(raw) != "" && strings.TrimSpace(raw) != "{}" {
			var parsed blobstore.StorageSettings
			if jErr := json.Unmarshal([]byte(raw), &parsed); jErr == nil {
				dec, dErr := blobstore.DecryptSettings(parsed, secret)
				if dErr != nil {
					log.Printf("[storage] failed to decrypt stored settings, falling back to config seed: %v", dErr)
					initial = seed
				} else {
					initial = resolveDefaultLocalDir(s.cfg, blobstore.NormalizeSettings(dec))
				}
			} else {
				log.Printf("[storage] failed to parse stored settings JSON, falling back to config seed: %v", jErr)
				initial = seed
			}
		} else {
			initial = seed
			if enc, eErr := blobstore.EncryptSettings(seed, secret); eErr == nil {
				if data, mErr := json.Marshal(enc); mErr == nil {
					_ = s.store.UpdateStorageSettingsJSON(string(data))
				}
			}
		}
	}

	reg, err := blobstore.NewRegistry(initial, locked)
	if err != nil {
		log.Printf("[storage] active driver %q failed to initialize (%v), falling back to local", initial.Driver, err)
		fallback := blobstore.CloneSettings(initial)
		fallback.Driver = blobstore.DriverLocal
		reg, _ = blobstore.NewRegistry(fallback, locked)
	}
	s.storage = reg
}

func (s *Server) SetStorageSecret(secret string) {
	if secret != "" && secret != s.storageSecret {
		s.storageSecret = secret
		s.initStorageRegistry()
	}
}

func (s *Server) withUploadRateLimit(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		key := clientIP(r)
		if u := currentUser(r); u.ID != "" {
			key = u.ID + ":" + key
		}
		if !s.uploadLimiter.Allow(key) {
			writeErr(w, http.StatusTooManyRequests, "RATE_LIMITED", "Too many upload requests.")
			return
		}
		next(w, r)
	}
}

func (s *Server) allowedExtSpec(settings blobstore.StorageSettings, ext string) (allowedFileSpec, bool) {
	clean := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(ext), "."))
	if clean == "" || clean == "svg" {
		return allowedFileSpec{}, false
	}
	allowed := false
	for _, e := range settings.AllowedExtensions {
		if strings.ToLower(strings.TrimPrefix(strings.TrimSpace(e), ".")) == clean {
			allowed = true
			break
		}
	}
	if !allowed {
		return allowedFileSpec{}, false
	}
	if spec, ok := allowedExtensions["."+clean]; ok {
		return spec, true
	}
	ct := mime.TypeByExtension("." + clean)
	if ct == "" {
		ct = "application/octet-stream"
	}
	return allowedFileSpec{contentType: ct, isImage: strings.HasPrefix(ct, "image/")}, true
}

func (s *Server) handlePresignAttachment(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	chID := r.PathValue("channelId")
	if _, err := s.store.GetChannel(chID); errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "CHANNEL_NOT_FOUND", "Channel not found.")
		return
	}

	var req struct {
		Filename    string `json:"filename"`
		ContentType string `json:"contentType"`
		Size        int64  `json:"size"`
		SHA256      string `json:"sha256"`
	}
	if !decodeJSON(w, r, &req) {
		return
	}

	origName := sanitizeFilename(req.Filename)
	ext := strings.ToLower(filepath.Ext(origName))
	settings := s.storage.Settings()
	spec, ok := s.allowedExtSpec(settings, ext)
	if !ok {
		writeErr(w, http.StatusBadRequest, "UNSUPPORTED_MEDIA_TYPE", "File extension is not allowed.")
		return
	}
	maxBytes := int64(settings.MaxUploadMB) << 20
	if req.Size <= 0 {
		writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "File size must be positive.")
		return
	}
	if req.Size > maxBytes {
		writeErr(w, http.StatusRequestEntityTooLarge, "FILE_TOO_LARGE", "File exceeds maximum allowed upload size.")
		return
	}

	active := s.storage.Active()
	if active == nil {
		writeErr(w, http.StatusServiceUnavailable, "STORAGE_UNAVAILABLE", "Storage backend is unavailable.")
		return
	}
	if !settings.DirectUpload || !active.SupportsDirectUpload() {
		writeJSON(w, http.StatusOK, map[string]any{
			"mode":      "proxy",
			"uploadUrl": "/api/v1/channels/" + chID + "/attachments",
		})
		return
	}

	attID := id.New("att")
	prefix := blobstore.KeyPrefixForDriver(settings, active.Name())
	key := blobstore.BuildObjectKey(prefix, chID, attID, ext, time.Now().UTC())
	ttl := time.Duration(settings.PresignUploadTTLSec) * time.Second

	presigned, err := active.PresignUpload(r.Context(), blobstore.PresignUploadReq{
		Key:         key,
		ContentType: spec.contentType,
		Size:        req.Size,
		TTL:         ttl,
	})
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "STORAGE_UNAVAILABLE", err.Error())
		return
	}

	_, err = s.store.CreateAttachment(store.AttachmentRecord{
		Attachment: protocol.Attachment{
			ID:          attID,
			ChannelID:   chID,
			UploaderID:  u.ID,
			Filename:    origName,
			ContentType: spec.contentType,
			Size:        req.Size,
			IsImage:     spec.isImage,
		},
		StorageName:    key,
		StorageBackend: active.Name(),
		Status:         "pending",
		SHA256:         strings.TrimSpace(req.SHA256),
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}

	formFields := presigned.FormFields
	if formFields == nil {
		formFields = map[string]string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"mode":         "direct",
		"attachmentId": attID,
		"method":       presigned.Method,
		"uploadUrl":    presigned.UploadURL,
		"headers":      presigned.Headers,
		"formFields":   formFields,
		"expiresAt":    presigned.ExpiresAt,
	})
}

func (s *Server) handleCompleteAttachment(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	chID := r.PathValue("channelId")
	attID := r.PathValue("attachmentId")

	rec, err := s.store.GetAttachment(attID)
	if errors.Is(err, store.ErrNotFound) || rec.ChannelID != chID || rec.UploaderID != u.ID {
		writeErr(w, http.StatusNotFound, "ATTACHMENT_NOT_FOUND", "Attachment not found.")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	if rec.Status != "pending" {
		writeErr(w, http.StatusConflict, "ATTACHMENT_NOT_READY", "Attachment is not pending completion.")
		return
	}

	drv, err := s.storage.Get(rec.StorageBackend)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "STORAGE_UNAVAILABLE", err.Error())
		return
	}

	info, err := drv.Stat(r.Context(), rec.StorageName)
	if errors.Is(err, blobstore.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "ATTACHMENT_NOT_FOUND", "Uploaded object not found in storage.")
		return
	}
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "STORAGE_UNAVAILABLE", err.Error())
		return
	}

	settings := s.storage.Settings()
	maxBytes := int64(settings.MaxUploadMB) << 20
	if info.Size <= 0 || info.Size > maxBytes {
		_ = drv.Delete(r.Context(), rec.StorageName)
		_ = s.store.DeleteAttachment(rec.ID)
		writeErr(w, http.StatusRequestEntityTooLarge, "FILE_TOO_LARGE", "Uploaded file exceeds maximum allowed size.")
		return
	}
	if rec.Size > 0 && info.Size != rec.Size {
		_ = drv.Delete(r.Context(), rec.StorageName)
		_ = s.store.DeleteAttachment(rec.ID)
		writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "Uploaded file size does not match presigned size.")
		return
	}

	rc, err := drv.OpenRange(r.Context(), rec.StorageName, 0, 512)
	if errors.Is(err, blobstore.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "ATTACHMENT_NOT_FOUND", "Uploaded object not found in storage.")
		return
	}
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "STORAGE_UNAVAILABLE", err.Error())
		return
	}
	head, readErr := io.ReadAll(io.LimitReader(rc, 512))
	_ = rc.Close()
	if readErr != nil {
		writeErr(w, http.StatusServiceUnavailable, "STORAGE_UNAVAILABLE", readErr.Error())
		return
	}

	ext := strings.ToLower(filepath.Ext(rec.Filename))
	spec, ok := s.allowedExtSpec(settings, ext)
	if !ok || !validateFileContent(ext, head) {
		_ = drv.Delete(r.Context(), rec.StorageName)
		_ = s.store.DeleteAttachment(rec.ID)
		writeErr(w, http.StatusBadRequest, "UNSUPPORTED_MEDIA_TYPE", "File content does not match allowed MIME type.")
		return
	}

	att, err := s.store.CompleteAttachment(rec.ID, spec.contentType, info.Size, spec.isImage)
	if err != nil {
		writeErr(w, http.StatusConflict, "ATTACHMENT_NOT_READY", "Failed to finalize attachment.")
		return
	}
	writeJSON(w, http.StatusOK, att)
}

func (s *Server) handleUploadAttachment(w http.ResponseWriter, r *http.Request) {
	u := currentUser(r)
	chID := r.PathValue("channelId")
	if _, err := s.store.GetChannel(chID); errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "CHANNEL_NOT_FOUND", "Channel not found.")
		return
	}
	settings := s.storage.Settings()
	maxBytes := int64(settings.MaxUploadMB) << 20

	r.Body = http.MaxBytesReader(w, r.Body, maxBytes+(1<<20))
	if err := r.ParseMultipartForm(maxBytes + (1 << 20)); err != nil {
		writeErr(w, http.StatusRequestEntityTooLarge, "FILE_TOO_LARGE", "Upload exceeds maximum size.")
		return
	}
	defer func() {
		if r.MultipartForm != nil {
			_ = r.MultipartForm.RemoveAll()
		}
	}()
	file, header, err := r.FormFile("file")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "Multipart field 'file' is required.")
		return
	}
	defer file.Close()
	if header.Size > maxBytes {
		writeErr(w, http.StatusRequestEntityTooLarge, "FILE_TOO_LARGE", "Upload exceeds maximum allowed size.")
		return
	}

	origName := sanitizeFilename(header.Filename)
	ext := strings.ToLower(filepath.Ext(origName))
	spec, ok := s.allowedExtSpec(settings, ext)
	if !ok {
		writeErr(w, http.StatusBadRequest, "UNSUPPORTED_MEDIA_TYPE", "Allowed file types: png, jpg, jpeg, gif, webp, txt, pdf, zip.")
		return
	}

	data, err := io.ReadAll(io.LimitReader(file, maxBytes+1))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "BAD_REQUEST", "Failed to read uploaded file.")
		return
	}
	if int64(len(data)) > maxBytes {
		writeErr(w, http.StatusRequestEntityTooLarge, "FILE_TOO_LARGE", "Upload exceeds maximum allowed size.")
		return
	}
	if !validateFileContent(ext, data) {
		writeErr(w, http.StatusBadRequest, "UNSUPPORTED_MEDIA_TYPE", "File content does not match allowed MIME type.")
		return
	}

	active := s.storage.Active()
	if active == nil {
		writeErr(w, http.StatusServiceUnavailable, "STORAGE_UNAVAILABLE", "Storage backend is unavailable.")
		return
	}
	attID := id.New("att")
	prefix := blobstore.KeyPrefixForDriver(settings, active.Name())
	key := blobstore.BuildObjectKey(prefix, chID, attID, ext, time.Now().UTC())

	if err := active.Put(r.Context(), key, bytes.NewReader(data), int64(len(data)), spec.contentType); err != nil {
		writeErr(w, http.StatusServiceUnavailable, "STORAGE_UNAVAILABLE", err.Error())
		return
	}

	att, err := s.store.CreateAttachment(store.AttachmentRecord{
		Attachment: protocol.Attachment{
			ID:          attID,
			ChannelID:   chID,
			UploaderID:  u.ID,
			Filename:    origName,
			ContentType: spec.contentType,
			Size:        int64(len(data)),
			IsImage:     spec.isImage,
		},
		StorageName:    key,
		StorageBackend: active.Name(),
		Status:         "ready",
	})
	if err != nil {
		_ = active.Delete(r.Context(), key)
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, att)
}

func (s *Server) handleGetAttachment(w http.ResponseWriter, r *http.Request) {
	settings := s.storage.Settings()
	var token string
	if hdr := r.Header.Get("Authorization"); hdr != "" {
		if !strings.HasPrefix(hdr, "Bearer ") {
			writeErr(w, http.StatusUnauthorized, "UNAUTHORIZED", "Invalid authorization header.")
			return
		}
		token = strings.TrimPrefix(hdr, "Bearer ")
	} else if tok := r.URL.Query().Get("token"); tok != "" {
		token = tok
	}
	if settings.RequireAuthDownload && token == "" {
		writeErr(w, http.StatusUnauthorized, "UNAUTHORIZED", "Authentication required to download attachments.")
		return
	}
	if token != "" {
		if _, err := s.auth.ParseAccessToken(token); err != nil {
			writeErr(w, http.StatusUnauthorized, "UNAUTHORIZED", "Invalid access token.")
			return
		}
	}

	attID := r.PathValue("attachmentId")
	rec, err := s.store.GetAttachment(attID)
	if errors.Is(err, store.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "ATTACHMENT_NOT_FOUND", "Attachment not found.")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	if rec.Status != "ready" {
		writeErr(w, http.StatusConflict, "ATTACHMENT_NOT_READY", "Attachment upload is not complete.")
		return
	}

	drv, err := s.storage.Get(rec.StorageBackend)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "STORAGE_UNAVAILABLE", err.Error())
		return
	}

	if rec.StorageBackend == blobstore.DriverLocal {
		rc, info, err := drv.Open(r.Context(), rec.StorageName)
		if errors.Is(err, blobstore.ErrNotFound) {
			writeErr(w, http.StatusNotFound, "ATTACHMENT_NOT_FOUND", "Attachment file missing.")
			return
		}
		if err != nil {
			writeErr(w, http.StatusServiceUnavailable, "STORAGE_UNAVAILABLE", err.Error())
			return
		}
		defer rc.Close()

		w.Header().Set("Content-Type", rec.ContentType)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
		if disp := blobstore.ContentDisposition(rec.Filename, !rec.IsImage); disp != "" {
			w.Header().Set("Content-Disposition", disp)
		}
		if rs, ok := rc.(io.ReadSeeker); ok {
			http.ServeContent(w, r, rec.Filename, info.ModTime, rs)
			return
		}
		_, _ = io.Copy(w, rc)
		return
	}

	thumb := r.URL.Query().Get("thumb") == "1" && rec.IsImage
	presignedURL, err := drv.PresignDownload(r.Context(), rec.StorageName, blobstore.DownloadOpts{
		Filename:    rec.Filename,
		AsAttach:    !rec.IsImage,
		Thumb:       thumb,
		TTL:         time.Duration(settings.PresignDownloadTTLSec) * time.Second,
		ContentType: rec.ContentType,
	})
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, "STORAGE_UNAVAILABLE", err.Error())
		return
	}
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Location", presignedURL)
	w.WriteHeader(http.StatusFound)
}

// --- Admin storage API ---

type maskedAliyunOSS struct {
	Region                string `json:"region"`
	Endpoint              string `json:"endpoint"`
	Bucket                string `json:"bucket"`
	AccessKeyID           string `json:"accessKeyId"`
	HasAccessKeySecret    bool   `json:"hasAccessKeySecret"`
	AccessKeySecretMasked string `json:"accessKeySecretMasked"`
	UploadMode            string `json:"uploadMode"`
	KeyPrefix             string `json:"keyPrefix"`
	PublicBaseURL         string `json:"publicBaseUrl"`
	ImageProcessStyle     string `json:"imageProcessStyle"`
}

type maskedS3 struct {
	Endpoint              string `json:"endpoint"`
	Region                string `json:"region"`
	Bucket                string `json:"bucket"`
	AccessKeyID           string `json:"accessKeyId"`
	HasSecretAccessKey    bool   `json:"hasSecretAccessKey"`
	SecretAccessKeyMasked string `json:"secretAccessKeyMasked"`
	ForcePathStyle        bool   `json:"forcePathStyle"`
	KeyPrefix             string `json:"keyPrefix"`
	PublicBaseURL         string `json:"publicBaseUrl"`
	ImageProcessStyle     string `json:"imageProcessStyle"`
}

type maskedStorageSettings struct {
	Driver                string                       `json:"driver"`
	DirectUpload          bool                         `json:"directUpload"`
	MaxUploadMB           int                          `json:"maxUploadMb"`
	AllowedExtensions     []string                     `json:"allowedExtensions"`
	PresignUploadTTLSec   int                          `json:"presignUploadTtlSec"`
	PresignDownloadTTLSec int                          `json:"presignDownloadTtlSec"`
	RequireAuthDownload   bool                         `json:"requireAuthDownload"`
	OrphanCleanupHours    int                          `json:"orphanCleanupHours"`
	Local                 blobstore.LocalStorageConfig `json:"local"`
	AliyunOSS             maskedAliyunOSS              `json:"aliyunOss"`
	S3                    maskedS3                     `json:"s3"`
}

func maskStorageSettings(s blobstore.StorageSettings) maskedStorageSettings {
	return maskedStorageSettings{
		Driver:                s.Driver,
		DirectUpload:          s.DirectUpload,
		MaxUploadMB:           s.MaxUploadMB,
		AllowedExtensions:     append([]string(nil), s.AllowedExtensions...),
		PresignUploadTTLSec:   s.PresignUploadTTLSec,
		PresignDownloadTTLSec: s.PresignDownloadTTLSec,
		RequireAuthDownload:   s.RequireAuthDownload,
		OrphanCleanupHours:    s.OrphanCleanupHours,
		Local:                 s.Local,
		AliyunOSS: maskedAliyunOSS{
			Region:                s.AliyunOSS.Region,
			Endpoint:              s.AliyunOSS.Endpoint,
			Bucket:                s.AliyunOSS.Bucket,
			AccessKeyID:           s.AliyunOSS.AccessKeyID,
			HasAccessKeySecret:    s.AliyunOSS.AccessKeySecret != "",
			AccessKeySecretMasked: blobstore.MaskSecret(s.AliyunOSS.AccessKeySecret),
			UploadMode:            s.AliyunOSS.UploadMode,
			KeyPrefix:             s.AliyunOSS.KeyPrefix,
			PublicBaseURL:         s.AliyunOSS.PublicBaseURL,
			ImageProcessStyle:     s.AliyunOSS.ImageProcessStyle,
		},
		S3: maskedS3{
			Endpoint:              s.S3.Endpoint,
			Region:                s.S3.Region,
			Bucket:                s.S3.Bucket,
			AccessKeyID:           s.S3.AccessKeyID,
			HasSecretAccessKey:    s.S3.SecretAccessKey != "",
			SecretAccessKeyMasked: blobstore.MaskSecret(s.S3.SecretAccessKey),
			ForcePathStyle:        s.S3.ForcePathStyle,
			KeyPrefix:             s.S3.KeyPrefix,
			PublicBaseURL:         s.S3.PublicBaseURL,
			ImageProcessStyle:     s.S3.ImageProcessStyle,
		},
	}
}

type storagePatchRequest struct {
	Driver                *string   `json:"driver"`
	DirectUpload          *bool     `json:"directUpload"`
	MaxUploadMB           *int      `json:"maxUploadMb"`
	AllowedExtensions     *[]string `json:"allowedExtensions"`
	PresignUploadTTLSec   *int      `json:"presignUploadTtlSec"`
	PresignDownloadTTLSec *int      `json:"presignDownloadTtlSec"`
	RequireAuthDownload   *bool     `json:"requireAuthDownload"`
	OrphanCleanupHours    *int      `json:"orphanCleanupHours"`
	Local                 *struct {
		Dir *string `json:"dir"`
	} `json:"local"`
	AliyunOSS *struct {
		Region               *string `json:"region"`
		Endpoint             *string `json:"endpoint"`
		Bucket               *string `json:"bucket"`
		AccessKeyID          *string `json:"accessKeyId"`
		AccessKeySecret      *string `json:"accessKeySecret"`
		ClearAccessKeySecret bool    `json:"clearAccessKeySecret"`
		UploadMode           *string `json:"uploadMode"`
		KeyPrefix            *string `json:"keyPrefix"`
		PublicBaseURL        *string `json:"publicBaseUrl"`
		ImageProcessStyle    *string `json:"imageProcessStyle"`
	} `json:"aliyunOss"`
	S3 *struct {
		Endpoint             *string `json:"endpoint"`
		Region               *string `json:"region"`
		Bucket               *string `json:"bucket"`
		AccessKeyID          *string `json:"accessKeyId"`
		SecretAccessKey      *string `json:"secretAccessKey"`
		ClearSecretAccessKey bool    `json:"clearSecretAccessKey"`
		ForcePathStyle       *bool   `json:"forcePathStyle"`
		KeyPrefix            *string `json:"keyPrefix"`
		PublicBaseURL        *string `json:"publicBaseUrl"`
		ImageProcessStyle    *string `json:"imageProcessStyle"`
	} `json:"s3"`
	TargetDriver string `json:"targetDriver,omitempty"`
}

func mergeStoragePatch(cur blobstore.StorageSettings, req storagePatchRequest) blobstore.StorageSettings {
	next := blobstore.CloneSettings(cur)
	if req.Driver != nil {
		next.Driver = strings.ToLower(strings.TrimSpace(*req.Driver))
	}
	if req.DirectUpload != nil {
		next.DirectUpload = *req.DirectUpload
	}
	if req.MaxUploadMB != nil {
		next.MaxUploadMB = *req.MaxUploadMB
	}
	if req.AllowedExtensions != nil {
		next.AllowedExtensions = append([]string(nil), (*req.AllowedExtensions)...)
	}
	if req.PresignUploadTTLSec != nil {
		next.PresignUploadTTLSec = *req.PresignUploadTTLSec
	}
	if req.PresignDownloadTTLSec != nil {
		next.PresignDownloadTTLSec = *req.PresignDownloadTTLSec
	}
	if req.RequireAuthDownload != nil {
		next.RequireAuthDownload = *req.RequireAuthDownload
	}
	if req.OrphanCleanupHours != nil {
		next.OrphanCleanupHours = *req.OrphanCleanupHours
	}
	if req.Local != nil && req.Local.Dir != nil {
		next.Local.Dir = *req.Local.Dir
	}
	if req.AliyunOSS != nil {
		a := req.AliyunOSS
		if a.Region != nil {
			next.AliyunOSS.Region = *a.Region
		}
		if a.Endpoint != nil {
			next.AliyunOSS.Endpoint = *a.Endpoint
		}
		if a.Bucket != nil {
			next.AliyunOSS.Bucket = *a.Bucket
		}
		if a.AccessKeyID != nil {
			next.AliyunOSS.AccessKeyID = *a.AccessKeyID
		}
		if a.ClearAccessKeySecret {
			next.AliyunOSS.AccessKeySecret = ""
		} else if a.AccessKeySecret != nil && *a.AccessKeySecret != "" {
			next.AliyunOSS.AccessKeySecret = *a.AccessKeySecret
		}
		if a.UploadMode != nil {
			next.AliyunOSS.UploadMode = *a.UploadMode
		}
		if a.KeyPrefix != nil {
			next.AliyunOSS.KeyPrefix = *a.KeyPrefix
		}
		if a.PublicBaseURL != nil {
			next.AliyunOSS.PublicBaseURL = *a.PublicBaseURL
		}
		if a.ImageProcessStyle != nil {
			next.AliyunOSS.ImageProcessStyle = *a.ImageProcessStyle
		}
	}
	if req.S3 != nil {
		s3r := req.S3
		if s3r.Endpoint != nil {
			next.S3.Endpoint = *s3r.Endpoint
		}
		if s3r.Region != nil {
			next.S3.Region = *s3r.Region
		}
		if s3r.Bucket != nil {
			next.S3.Bucket = *s3r.Bucket
		}
		if s3r.AccessKeyID != nil {
			next.S3.AccessKeyID = *s3r.AccessKeyID
		}
		if s3r.ClearSecretAccessKey {
			next.S3.SecretAccessKey = ""
		} else if s3r.SecretAccessKey != nil && *s3r.SecretAccessKey != "" {
			next.S3.SecretAccessKey = *s3r.SecretAccessKey
		}
		if s3r.ForcePathStyle != nil {
			next.S3.ForcePathStyle = *s3r.ForcePathStyle
		}
		if s3r.KeyPrefix != nil {
			next.S3.KeyPrefix = *s3r.KeyPrefix
		}
		if s3r.PublicBaseURL != nil {
			next.S3.PublicBaseURL = *s3r.PublicBaseURL
		}
		if s3r.ImageProcessStyle != nil {
			next.S3.ImageProcessStyle = *s3r.ImageProcessStyle
		}
	}
	return blobstore.NormalizeSettings(next)
}

func (s *Server) adminStoragePayload() (map[string]any, error) {
	stats, err := s.store.StorageStats()
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"availableDrivers": s.storage.AvailableDrivers(),
		"locked":           s.storage.Locked(),
		"settings":         maskStorageSettings(s.storage.Settings()),
		"stats":            stats,
	}, nil
}

func (s *Server) handleAdminGetStorage(w http.ResponseWriter, _ *http.Request) {
	payload, err := s.adminStoragePayload()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, payload)
}

func (s *Server) handleAdminUpdateStorage(w http.ResponseWriter, r *http.Request) {
	if s.storage.Locked() {
		writeErr(w, http.StatusForbidden, "FORBIDDEN", "Storage settings are locked by RUSHHUSH_STORAGE_LOCKED.")
		return
	}
	u := currentUser(r)
	var req storagePatchRequest
	if !decodeJSON(w, r, &req) {
		return
	}

	merged := mergeStoragePatch(s.storage.Settings(), req)
	merged = resolveDefaultLocalDir(s.cfg, merged)

	// Validate & construct candidate registry before persisting or swapping live registry.
	if _, err := blobstore.NewRegistry(merged, false); err != nil {
		writeErr(w, http.StatusBadRequest, "STORAGE_CONFIG_INVALID", err.Error())
		return
	}

	secret := s.storageSecret
	if secret == "" {
		secret = s.cfg.Auth.JWTSecret
	}
	encrypted, err := blobstore.EncryptSettings(merged, secret)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	raw, err := json.Marshal(encrypted)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	if err := s.store.UpdateStorageSettingsJSON(string(raw)); err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	if err := s.storage.Reload(merged); err != nil {
		writeErr(w, http.StatusBadRequest, "STORAGE_CONFIG_INVALID", err.Error())
		return
	}

	// Never log AK/SK in audit logs.
	s.store.AddAuditLog(u.ID, "storage.updated", "server_settings", "1", map[string]any{
		"driver":              merged.Driver,
		"directUpload":        merged.DirectUpload,
		"maxUploadMb":         merged.MaxUploadMB,
		"requireAuthDownload": merged.RequireAuthDownload,
		"orphanCleanupHours":  merged.OrphanCleanupHours,
	})

	payload, err := s.adminStoragePayload()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "INTERNAL_ERROR", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, payload)
}

func (s *Server) handleAdminTestStorage(w http.ResponseWriter, r *http.Request) {
	var req storagePatchRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	merged := mergeStoragePatch(s.storage.Settings(), req)
	merged = resolveDefaultLocalDir(s.cfg, merged)

	target := strings.ToLower(strings.TrimSpace(req.TargetDriver))
	if target == "" {
		target = merged.Driver
	}
	if !blobstore.IsValidDriver(target) {
		writeErr(w, http.StatusBadRequest, "STORAGE_CONFIG_INVALID", "Invalid targetDriver.")
		return
	}

	drv, err := blobstore.BuildDriver(target, merged)
	if err != nil {
		writeJSON(w, http.StatusOK, blobstore.ProbeResult{
			OK:     false,
			Driver: target,
			Checks: map[string]bool{
				"write":   false,
				"stat":    false,
				"presign": false,
				"delete":  false,
			},
			Error: err.Error(),
		})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	prefix := blobstore.KeyPrefixForDriver(merged, target)
	res := blobstore.Probe(ctx, drv, prefix, merged)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) CleanupOrphanAttachments(ctx context.Context) (int, int64) {
	settings := s.storage.Settings()
	hours := settings.OrphanCleanupHours
	if hours <= 0 {
		hours = 24
	}
	cutoff := time.Now().UTC().Add(-time.Duration(hours) * time.Hour)
	orphans, err := s.store.ListOrphanAttachments(cutoff, 500)
	if err != nil {
		log.Printf("[storage] orphan cleanup scan failed: %v", err)
		return 0, 0
	}
	deleted := 0
	var freed int64
	for _, rec := range orphans {
		drv, err := s.storage.Get(rec.StorageBackend)
		if err != nil {
			log.Printf("[storage] orphan %s skipped: backend %s unavailable", rec.ID, rec.StorageBackend)
			continue
		}
		if err := drv.Delete(ctx, rec.StorageName); err != nil && !errors.Is(err, blobstore.ErrNotFound) {
			log.Printf("[storage] orphan %s delete failed (%s): %v", rec.ID, rec.StorageBackend, err)
			continue
		}
		if err := s.store.DeleteAttachment(rec.ID); err != nil {
			log.Printf("[storage] orphan %s db delete failed: %v", rec.ID, err)
			continue
		}
		deleted++
		freed += rec.Size
	}
	return deleted, freed
}

func (s *Server) handleAdminCleanupStorage(w http.ResponseWriter, r *http.Request) {
	deleted, freed := s.CleanupOrphanAttachments(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{
		"deletedCount": deleted,
		"freedBytes":   freed,
	})
}

func (s *Server) StartStorageCleanup(ctx context.Context) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			deleted, freed := s.CleanupOrphanAttachments(ctx)
			if deleted > 0 {
				log.Printf("[storage] cleaned up %d orphan attachment(s) (%d bytes)", deleted, freed)
			}
		}
	}
}
