package blobstore

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/url"
	"path"
	"strings"
	"time"
)

const (
	DriverLocal     = "local"
	DriverAliyunOSS = "aliyun_oss"
	DriverS3        = "s3"
)

var (
	ErrNotFound                = errors.New("blob not found")
	ErrStorageUnavailable      = errors.New("storage backend unavailable")
	ErrInvalidConfig           = errors.New("invalid storage configuration")
	ErrUnsupportedDirectUpload = errors.New("direct upload not supported by backend")
)

type ObjectInfo struct {
	Key         string
	Size        int64
	ContentType string
	ETag        string
	ModTime     time.Time
}

type PresignUploadReq struct {
	Key         string
	ContentType string
	Size        int64
	TTL         time.Duration
}

type PresignUploadResp struct {
	Method     string            `json:"method"`               // "PUT" or "POST"
	UploadURL  string            `json:"uploadUrl"`
	Headers    map[string]string `json:"headers,omitempty"`    // Required headers for PUT mode
	FormFields map[string]string `json:"formFields,omitempty"` // Form fields for POST (PostObject) mode
	ExpiresAt  time.Time         `json:"expiresAt"`
}

type DownloadOpts struct {
	Filename    string
	AsAttach    bool // Force Content-Disposition: attachment when true
	Thumb       bool // Attempt to attach image thumbnail process params when supported
	TTL         time.Duration
	ContentType string
}

type ProbeResult struct {
	OK        bool            `json:"ok"`
	Driver    string          `json:"driver"`
	LatencyMs int64           `json:"latencyMs"`
	Checks    map[string]bool `json:"checks"` // write, stat, presign, delete
	Error     string          `json:"error,omitempty"`
	Warnings  []string        `json:"warnings,omitempty"`
}

type BlobStore interface {
	Name() string
	SupportsDirectUpload() bool

	Put(ctx context.Context, key string, r io.Reader, size int64, contentType string) error
	Open(ctx context.Context, key string) (io.ReadCloser, ObjectInfo, error)
	OpenRange(ctx context.Context, key string, offset, length int64) (io.ReadCloser, error)
	Stat(ctx context.Context, key string) (ObjectInfo, error)
	Delete(ctx context.Context, key string) error

	PresignUpload(ctx context.Context, req PresignUploadReq) (*PresignUploadResp, error)
	PresignDownload(ctx context.Context, key string, opts DownloadOpts) (string, error)
}

type StorageSettings struct {
	Driver                string             `json:"driver"`
	DirectUpload          bool               `json:"directUpload"`
	MaxUploadMB           int                `json:"maxUploadMb"`
	AllowedExtensions     []string           `json:"allowedExtensions"`
	PresignUploadTTLSec   int                `json:"presignUploadTtlSec"`
	PresignDownloadTTLSec int                `json:"presignDownloadTtlSec"`
	RequireAuthDownload   bool               `json:"requireAuthDownload"`
	OrphanCleanupHours    int                `json:"orphanCleanupHours"`
	Local                 LocalStorageConfig `json:"local"`
	AliyunOSS             AliyunOSSConfig    `json:"aliyunOss"`
	S3                    S3StorageConfig    `json:"s3"`
}

type LocalStorageConfig struct {
	Dir string `json:"dir"`
}

type AliyunOSSConfig struct {
	Region            string `json:"region"`
	Endpoint          string `json:"endpoint"`
	Bucket            string `json:"bucket"`
	AccessKeyID       string `json:"accessKeyId"`
	AccessKeySecret   string `json:"accessKeySecret,omitempty"`
	UploadMode        string `json:"uploadMode"` // put | post
	KeyPrefix         string `json:"keyPrefix"`
	PublicBaseURL     string `json:"publicBaseUrl"`
	ImageProcessStyle string `json:"imageProcessStyle"`
}

type S3StorageConfig struct {
	Endpoint          string `json:"endpoint"`
	Region            string `json:"region"`
	Bucket            string `json:"bucket"`
	AccessKeyID       string `json:"accessKeyId"`
	SecretAccessKey   string `json:"secretAccessKey,omitempty"`
	ForcePathStyle    bool   `json:"forcePathStyle"`
	KeyPrefix         string `json:"keyPrefix"`
	PublicBaseURL     string `json:"publicBaseUrl"`
	ImageProcessStyle string `json:"imageProcessStyle"`
}

type BackendStats struct {
	Count int64 `json:"count"`
	Bytes int64 `json:"bytes"`
}

func DefaultAllowedExtensions() []string {
	return []string{"png", "jpg", "jpeg", "gif", "webp", "txt", "pdf", "zip"}
}

func DefaultSettings() StorageSettings {
	return StorageSettings{
		Driver:                DriverLocal,
		DirectUpload:          true,
		MaxUploadMB:           25,
		AllowedExtensions:     DefaultAllowedExtensions(),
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
	}
}

func NormalizeSettings(s StorageSettings) StorageSettings {
	def := DefaultSettings()
	s.Driver = strings.ToLower(strings.TrimSpace(s.Driver))
	if s.Driver == "" {
		s.Driver = def.Driver
	}
	if s.MaxUploadMB <= 0 {
		s.MaxUploadMB = def.MaxUploadMB
	}
	if s.PresignUploadTTLSec <= 0 {
		s.PresignUploadTTLSec = def.PresignUploadTTLSec
	}
	if s.PresignDownloadTTLSec <= 0 {
		s.PresignDownloadTTLSec = def.PresignDownloadTTLSec
	}
	if s.OrphanCleanupHours <= 0 {
		s.OrphanCleanupHours = def.OrphanCleanupHours
	}
	if len(s.AllowedExtensions) == 0 {
		s.AllowedExtensions = DefaultAllowedExtensions()
	} else {
		cleaned := make([]string, 0, len(s.AllowedExtensions))
		seen := make(map[string]bool, len(s.AllowedExtensions))
		for _, ext := range s.AllowedExtensions {
			e := strings.ToLower(strings.TrimSpace(ext))
			e = strings.TrimPrefix(e, ".")
			// Disallow svg to prevent stored XSS.
			if e == "" || e == "svg" || seen[e] {
				continue
			}
			seen[e] = true
			cleaned = append(cleaned, e)
		}
		s.AllowedExtensions = cleaned
	}
	s.Local.Dir = strings.TrimSpace(s.Local.Dir)
	if s.Local.Dir == "" {
		s.Local.Dir = def.Local.Dir
	}
	s.AliyunOSS.Region = strings.TrimSpace(s.AliyunOSS.Region)
	s.AliyunOSS.Endpoint = strings.TrimRight(strings.TrimSpace(s.AliyunOSS.Endpoint), "/")
	s.AliyunOSS.Bucket = strings.TrimSpace(s.AliyunOSS.Bucket)
	s.AliyunOSS.AccessKeyID = strings.TrimSpace(s.AliyunOSS.AccessKeyID)
	s.AliyunOSS.UploadMode = strings.ToLower(strings.TrimSpace(s.AliyunOSS.UploadMode))
	if s.AliyunOSS.UploadMode != "post" {
		s.AliyunOSS.UploadMode = "put"
	}
	s.AliyunOSS.KeyPrefix = NormalizeKeyPrefix(s.AliyunOSS.KeyPrefix)
	s.AliyunOSS.PublicBaseURL = strings.TrimRight(strings.TrimSpace(s.AliyunOSS.PublicBaseURL), "/")
	s.AliyunOSS.ImageProcessStyle = strings.TrimSpace(s.AliyunOSS.ImageProcessStyle)

	s.S3.Endpoint = strings.TrimRight(strings.TrimSpace(s.S3.Endpoint), "/")
	s.S3.Region = strings.TrimSpace(s.S3.Region)
	if s.S3.Region == "" {
		s.S3.Region = def.S3.Region
	}
	s.S3.Bucket = strings.TrimSpace(s.S3.Bucket)
	s.S3.AccessKeyID = strings.TrimSpace(s.S3.AccessKeyID)
	s.S3.KeyPrefix = NormalizeKeyPrefix(s.S3.KeyPrefix)
	s.S3.PublicBaseURL = strings.TrimRight(strings.TrimSpace(s.S3.PublicBaseURL), "/")
	s.S3.ImageProcessStyle = strings.TrimSpace(s.S3.ImageProcessStyle)
	return s
}

func CloneSettings(s StorageSettings) StorageSettings {
	if s.AllowedExtensions != nil {
		cp := make([]string, len(s.AllowedExtensions))
		copy(cp, s.AllowedExtensions)
		s.AllowedExtensions = cp
	}
	return s
}

func NormalizeKeyPrefix(prefix string) string {
	p := strings.ReplaceAll(strings.TrimSpace(prefix), "\\", "/")
	p = strings.TrimPrefix(p, "/")
	if p == "" {
		return ""
	}
	parts := strings.Split(p, "/")
	safe := make([]string, 0, len(parts))
	for _, seg := range parts {
		seg = strings.TrimSpace(seg)
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		safe = append(safe, seg)
	}
	if len(safe) == 0 {
		return ""
	}
	return strings.Join(safe, "/") + "/"
}

// BuildObjectKey produces a layered key: {prefix}channels/{channelId}/{YYYY}/{MM}/{attachmentId}{ext}.
// It never incorporates the user's raw filename.
func BuildObjectKey(prefix, channelID, attachmentID, ext string, now time.Time) string {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	p := NormalizeKeyPrefix(prefix)
	ch := sanitizeKeySegment(channelID)
	if ch == "" {
		ch = "unknown"
	}
	aid := sanitizeKeySegment(attachmentID)
	cleanExt := strings.ToLower(strings.TrimSpace(ext))
	if cleanExt != "" && !strings.HasPrefix(cleanExt, ".") {
		cleanExt = "." + cleanExt
	}
	cleanExt = sanitizeKeySegment(cleanExt)
	return p + "channels/" + ch + "/" + now.Format("2006") + "/" + now.Format("01") + "/" + aid + cleanExt
}

func sanitizeKeySegment(seg string) string {
	seg = strings.TrimSpace(seg)
	var b strings.Builder
	for _, r := range seg {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.' {
			b.WriteRune(r)
		}
	}
	out := b.String()
	if out == "." || out == ".." {
		return ""
	}
	return out
}

func validateObjectKey(key string) (string, error) {
	if key == "" || strings.ContainsRune(key, 0) {
		return "", ErrInvalidConfig
	}
	k := strings.ReplaceAll(key, "\\", "/")
	if strings.HasPrefix(k, "/") {
		return "", ErrInvalidConfig
	}
	parts := strings.Split(k, "/")
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return "", ErrInvalidConfig
		}
	}
	return path.Clean(k), nil
}

func ContentDisposition(filename string, asAttach bool) string {
	dispType := "inline"
	if asAttach {
		dispType = "attachment"
	}
	if filename == "" {
		return dispType
	}
	if disp := mime.FormatMediaType(dispType, map[string]string{"filename": filename}); disp != "" {
		return disp
	}
	return dispType
}

func escapeObjectPath(key string) string {
	parts := strings.Split(key, "/")
	for i, seg := range parts {
		parts[i] = url.PathEscape(seg)
	}
	return "/" + strings.Join(parts, "/")
}

func BuildPublicURL(baseURL, key, rawQuery string) string {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		return ""
	}
	out := base + escapeObjectPath(key)
	if rawQuery != "" {
		out += "?" + strings.TrimPrefix(rawQuery, "?")
	}
	return out
}

func KeyPrefixForDriver(s StorageSettings, driver string) string {
	switch driver {
	case DriverAliyunOSS:
		return NormalizeKeyPrefix(s.AliyunOSS.KeyPrefix)
	case DriverS3:
		return NormalizeKeyPrefix(s.S3.KeyPrefix)
	default:
		return ""
	}
}

func IsValidDriver(driver string) bool {
	switch driver {
	case DriverLocal, DriverAliyunOSS, DriverS3:
		return true
	default:
		return false
	}
}
