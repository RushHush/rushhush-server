package blobstore

import (
	"bytes"
	"context"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/rushhush/rushhush-server/internal/id"
)

type Registry struct {
	mu       sync.RWMutex
	drivers  map[string]BlobStore
	active   string
	settings StorageSettings
	locked   bool
}

func NewRegistry(cfg StorageSettings, locked bool) (*Registry, error) {
	r := &Registry{
		drivers: make(map[string]BlobStore),
		locked:  locked,
	}
	if err := r.Reload(cfg); err != nil {
		return nil, err
	}
	return r, nil
}

// Reload validates and builds all configured drivers before atomically swapping the active set.
// Historical drivers are registered whenever their required fields are present, even if not active.
func (r *Registry) Reload(cfg StorageSettings) error {
	norm := NormalizeSettings(cfg)
	if !IsValidDriver(norm.Driver) {
		return fmt.Errorf("%w: unsupported driver %q", ErrInvalidConfig, norm.Driver)
	}

	next := make(map[string]BlobStore, 3)

	localDriver, err := NewLocalStore(norm.Local)
	if err != nil {
		return err
	}
	next[DriverLocal] = localDriver

	if HasAliyunOSSConfig(norm.AliyunOSS) {
		ossDriver, err := NewAliyunOSSStore(norm.AliyunOSS)
		if err != nil {
			if norm.Driver == DriverAliyunOSS {
				return err
			}
		} else {
			next[DriverAliyunOSS] = ossDriver
		}
	} else if norm.Driver == DriverAliyunOSS {
		return fmt.Errorf("%w: aliyun_oss requires region/endpoint, bucket, accessKeyId, and accessKeySecret", ErrInvalidConfig)
	}

	if HasS3Config(norm.S3) {
		s3Driver, err := NewS3Store(norm.S3)
		if err != nil {
			if norm.Driver == DriverS3 {
				return err
			}
		} else {
			next[DriverS3] = s3Driver
		}
	} else if norm.Driver == DriverS3 {
		return fmt.Errorf("%w: s3 requires region/endpoint, bucket, accessKeyId, and secretAccessKey", ErrInvalidConfig)
	}

	if _, ok := next[norm.Driver]; !ok {
		return fmt.Errorf("%w: active driver %q could not be initialized", ErrInvalidConfig, norm.Driver)
	}

	r.mu.Lock()
	r.drivers = next
	r.active = norm.Driver
	r.settings = CloneSettings(norm)
	r.mu.Unlock()
	return nil
}

func (r *Registry) Active() BlobStore {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.drivers[r.active]
}

func (r *Registry) ActiveName() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.active
}

func (r *Registry) Get(name string) (BlobStore, error) {
	if name == "" {
		name = DriverLocal
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	d, ok := r.drivers[name]
	if !ok {
		return nil, fmt.Errorf("%w: driver %q is not configured", ErrStorageUnavailable, name)
	}
	return d, nil
}

func (r *Registry) Settings() StorageSettings {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return CloneSettings(r.settings)
}

func (r *Registry) Locked() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.locked
}

func (r *Registry) AvailableDrivers() []string {
	return []string{DriverLocal, DriverAliyunOSS, DriverS3}
}

func BuildDriver(name string, cfg StorageSettings) (BlobStore, error) {
	norm := NormalizeSettings(cfg)
	switch name {
	case DriverLocal:
		return NewLocalStore(norm.Local)
	case DriverAliyunOSS:
		return NewAliyunOSSStore(norm.AliyunOSS)
	case DriverS3:
		return NewS3Store(norm.S3)
	default:
		return nil, fmt.Errorf("%w: unsupported driver %q", ErrInvalidConfig, name)
	}
}

// Probe executes write -> stat -> presign -> delete against store without mutating the live Registry.
func Probe(ctx context.Context, store BlobStore, keyPrefix string, cfgOpt ...StorageSettings) ProbeResult {
	start := time.Now()
	res := ProbeResult{
		Driver: store.Name(),
		Checks: map[string]bool{
			"write":   false,
			"stat":    false,
			"presign": false,
			"delete":  false,
		},
	}

	if store.Name() == DriverAliyunOSS {
		res.Warnings = append(res.Warnings, "Web 客户端直传前请确认 Bucket 已配置允许当前站点的 CORS 规则")
	} else if store.Name() == DriverS3 {
		res.Warnings = append(res.Warnings, "Web 客户端直传前请确认 Bucket 已配置允许当前站点的 CORS 规则")
		if len(cfgOpt) > 0 {
			s3cfg := cfgOpt[0].S3
			if strings.TrimSpace(s3cfg.Region) == "" {
				res.Warnings = append(res.Warnings, "未填写 region，默认使用 us-east-1 签名")
			}
			if !s3cfg.ForcePathStyle && s3cfg.Endpoint != "" {
				if u, err := url.Parse(s3cfg.Endpoint); err == nil {
					host := u.Hostname()
					if host == "localhost" || strings.HasPrefix(host, "127.") || strings.HasPrefix(host, "10.") || strings.HasPrefix(host, "192.168.") {
						res.Warnings = append(res.Warnings, "检测到自建/MinIO 风格 Endpoint，建议开启 forcePathStyle")
					}
				}
			}
		}
	}

	prefix := NormalizeKeyPrefix(keyPrefix)
	probeKey := prefix + ".rushhush-probe/" + id.New("probe") + ".txt"
	payload := []byte("rushhush-storage-probe")

	// 1. Write
	if err := store.Put(ctx, probeKey, bytes.NewReader(payload), int64(len(payload)), "text/plain; charset=utf-8"); err != nil {
		res.Error = fmt.Sprintf("write failed: %v", err)
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	res.Checks["write"] = true

	// Always attempt cleanup of probe object
	defer func() {
		if !res.Checks["delete"] {
			if err := store.Delete(ctx, probeKey); err == nil {
				res.Checks["delete"] = true
			}
		}
	}()

	// 2. Stat
	info, err := store.Stat(ctx, probeKey)
	if err != nil {
		res.Error = fmt.Sprintf("stat failed: %v", err)
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	if info.Size != int64(len(payload)) {
		res.Error = fmt.Sprintf("stat size mismatch: got %d, want %d", info.Size, len(payload))
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	res.Checks["stat"] = true

	// 3. Presign (skip/pass for local)
	if !store.SupportsDirectUpload() {
		res.Checks["presign"] = true
	} else {
		_, errUp := store.PresignUpload(ctx, PresignUploadReq{
			Key:         probeKey,
			ContentType: "text/plain; charset=utf-8",
			Size:        int64(len(payload)),
			TTL:         time.Minute,
		})
		_, errDown := store.PresignDownload(ctx, probeKey, DownloadOpts{
			Filename:    "probe.txt",
			ContentType: "text/plain; charset=utf-8",
			TTL:         time.Minute,
		})
		if errUp != nil {
			res.Error = fmt.Sprintf("presign upload failed: %v", errUp)
			res.LatencyMs = time.Since(start).Milliseconds()
			return res
		}
		if errDown != nil {
			res.Error = fmt.Sprintf("presign download failed: %v", errDown)
			res.LatencyMs = time.Since(start).Milliseconds()
			return res
		}
		res.Checks["presign"] = true
	}

	// 4. Delete
	if err := store.Delete(ctx, probeKey); err != nil {
		res.Error = fmt.Sprintf("delete failed: %v", err)
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	res.Checks["delete"] = true
	res.OK = true
	res.LatencyMs = time.Since(start).Milliseconds()
	return res
}
