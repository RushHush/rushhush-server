package blobstore

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

type AliyunOSSStore struct {
	cfg        AliyunOSSConfig
	endpoint   *url.URL
	pathStyle  bool
	httpClient *http.Client
}

func HasAliyunOSSConfig(cfg AliyunOSSConfig) bool {
	hasRegionOrEndpoint := strings.TrimSpace(cfg.Region) != "" || strings.TrimSpace(cfg.Endpoint) != ""
	return hasRegionOrEndpoint &&
		strings.TrimSpace(cfg.Bucket) != "" &&
		strings.TrimSpace(cfg.AccessKeyID) != "" &&
		cfg.AccessKeySecret != ""
}

func ResolveAliyunOSSEndpoint(region, endpoint string) string {
	ep := strings.TrimRight(strings.TrimSpace(endpoint), "/")
	if ep != "" {
		if !strings.Contains(ep, "://") {
			ep = "https://" + ep
		}
		return ep
	}
	r := strings.TrimSpace(region)
	if r == "" {
		return ""
	}
	if !strings.HasPrefix(r, "oss-") {
		r = "oss-" + r
	}
	return "https://" + r + ".aliyuncs.com"
}

func NewAliyunOSSStore(cfg AliyunOSSConfig) (*AliyunOSSStore, error) {
	cfg.Region = strings.TrimSpace(cfg.Region)
	cfg.Endpoint = strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/")
	cfg.Bucket = strings.TrimSpace(cfg.Bucket)
	cfg.AccessKeyID = strings.TrimSpace(cfg.AccessKeyID)
	cfg.UploadMode = strings.ToLower(strings.TrimSpace(cfg.UploadMode))
	if cfg.UploadMode != "post" {
		cfg.UploadMode = "put"
	}
	cfg.KeyPrefix = NormalizeKeyPrefix(cfg.KeyPrefix)
	cfg.PublicBaseURL = strings.TrimRight(strings.TrimSpace(cfg.PublicBaseURL), "/")
	cfg.ImageProcessStyle = strings.TrimSpace(cfg.ImageProcessStyle)

	if cfg.Bucket == "" || cfg.AccessKeyID == "" || cfg.AccessKeySecret == "" {
		return nil, fmt.Errorf("%w: aliyun_oss requires bucket, accessKeyId, and accessKeySecret", ErrInvalidConfig)
	}
	rawEP := ResolveAliyunOSSEndpoint(cfg.Region, cfg.Endpoint)
	if rawEP == "" {
		return nil, fmt.Errorf("%w: aliyun_oss requires region or endpoint", ErrInvalidConfig)
	}
	u, err := url.Parse(rawEP)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("%w: invalid aliyun_oss endpoint %q", ErrInvalidConfig, rawEP)
	}
	hostOnly := u.Hostname()
	pathStyle := u.Scheme == "http" || hostOnly == "localhost" || net.ParseIP(hostOnly) != nil
	return &AliyunOSSStore{
		cfg:        cfg,
		endpoint:   u,
		pathStyle:  pathStyle,
		httpClient: &http.Client{Timeout: 60 * time.Second},
	}, nil
}

func (a *AliyunOSSStore) Name() string { return DriverAliyunOSS }

func (a *AliyunOSSStore) SupportsDirectUpload() bool { return true }

func (a *AliyunOSSStore) objectURL(key string) string {
	ep := a.endpoint
	if a.pathStyle {
		return fmt.Sprintf("%s://%s/%s%s", ep.Scheme, ep.Host, url.PathEscape(a.cfg.Bucket), escapeObjectPath(key))
	}
	return fmt.Sprintf("%s://%s.%s%s", ep.Scheme, a.cfg.Bucket, ep.Host, escapeObjectPath(key))
}

func (a *AliyunOSSStore) bucketPostURL() string {
	ep := a.endpoint
	if a.pathStyle {
		return fmt.Sprintf("%s://%s/%s", ep.Scheme, ep.Host, url.PathEscape(a.cfg.Bucket))
	}
	return fmt.Sprintf("%s://%s.%s", ep.Scheme, a.cfg.Bucket, ep.Host)
}

func (a *AliyunOSSStore) canonicalResource(key string, subResources map[string]string) string {
	res := "/" + a.cfg.Bucket
	if key != "" {
		res += "/" + key
	}
	if len(subResources) == 0 {
		return res
	}
	keys := make([]string, 0, len(subResources))
	for k := range subResources {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		if v := subResources[k]; v != "" {
			parts = append(parts, k+"="+v)
		} else {
			parts = append(parts, k)
		}
	}
	return res + "?" + strings.Join(parts, "&")
}

func (a *AliyunOSSStore) signString(stringToSign string) string {
	mac := hmac.New(sha1.New, []byte(a.cfg.AccessKeySecret))
	_, _ = mac.Write([]byte(stringToSign))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func (a *AliyunOSSStore) signRequest(req *http.Request, key, contentType string) {
	date := time.Now().UTC().Format(http.TimeFormat)
	req.Header.Set("Date", date)
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	canonical := a.canonicalResource(key, nil)
	sts := req.Method + "\n\n" + contentType + "\n" + date + "\n" + canonical
	req.Header.Set("Authorization", "OSS "+a.cfg.AccessKeyID+":"+a.signString(sts))
}

func (a *AliyunOSSStore) Put(ctx context.Context, key string, r io.Reader, size int64, contentType string) error {
	cleanKey, err := validateObjectKey(key)
	if err != nil {
		return err
	}
	var body io.Reader = r
	if size < 0 {
		data, err := io.ReadAll(r)
		if err != nil {
			return err
		}
		size = int64(len(data))
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, a.objectURL(cleanKey), body)
	if err != nil {
		return err
	}
	req.ContentLength = size
	a.signRequest(req, cleanKey, contentType)
	resp, err := a.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("%w: aliyun_oss put: %v", ErrStorageUnavailable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	}
	snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	return fmt.Errorf("%w: aliyun_oss put status %d: %s", ErrStorageUnavailable, resp.StatusCode, strings.TrimSpace(string(snippet)))
}

func (a *AliyunOSSStore) Open(ctx context.Context, key string) (io.ReadCloser, ObjectInfo, error) {
	cleanKey, err := validateObjectKey(key)
	if err != nil {
		return nil, ObjectInfo{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.objectURL(cleanKey), nil)
	if err != nil {
		return nil, ObjectInfo{}, err
	}
	a.signRequest(req, cleanKey, "")
	resp, err := a.httpClient.Do(req)
	if err != nil {
		return nil, ObjectInfo{}, fmt.Errorf("%w: aliyun_oss get: %v", ErrStorageUnavailable, err)
	}
	if resp.StatusCode == http.StatusNotFound {
		resp.Body.Close()
		return nil, ObjectInfo{}, ErrNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		resp.Body.Close()
		return nil, ObjectInfo{}, fmt.Errorf("%w: aliyun_oss get status %d: %s", ErrStorageUnavailable, resp.StatusCode, strings.TrimSpace(string(snippet)))
	}
	info := parseHTTPObjectInfo(cleanKey, resp.Header)
	return resp.Body, info, nil
}

func (a *AliyunOSSStore) OpenRange(ctx context.Context, key string, offset, length int64) (io.ReadCloser, error) {
	cleanKey, err := validateObjectKey(key)
	if err != nil {
		return nil, err
	}
	if offset < 0 {
		offset = 0
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.objectURL(cleanKey), nil)
	if err != nil {
		return nil, err
	}
	if length > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-%d", offset, offset+length-1))
	} else if offset > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
	}
	a.signRequest(req, cleanKey, "")
	resp, err := a.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: aliyun_oss range get: %v", ErrStorageUnavailable, err)
	}
	if resp.StatusCode == http.StatusNotFound {
		resp.Body.Close()
		return nil, ErrNotFound
	}
	if resp.StatusCode != http.StatusPartialContent && resp.StatusCode != http.StatusOK {
		snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		resp.Body.Close()
		return nil, fmt.Errorf("%w: aliyun_oss range get status %d: %s", ErrStorageUnavailable, resp.StatusCode, strings.TrimSpace(string(snippet)))
	}
	if resp.StatusCode == http.StatusOK && (offset > 0 || length > 0) {
		if offset > 0 {
			if _, err := io.CopyN(io.Discard, resp.Body, offset); err != nil && err != io.EOF {
				resp.Body.Close()
				return nil, err
			}
		}
		if length > 0 {
			return &limitedFileCloser{r: io.LimitReader(resp.Body, length), c: resp.Body}, nil
		}
	}
	return resp.Body, nil
}

func (a *AliyunOSSStore) Stat(ctx context.Context, key string) (ObjectInfo, error) {
	cleanKey, err := validateObjectKey(key)
	if err != nil {
		return ObjectInfo{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, a.objectURL(cleanKey), nil)
	if err != nil {
		return ObjectInfo{}, err
	}
	a.signRequest(req, cleanKey, "")
	resp, err := a.httpClient.Do(req)
	if err != nil {
		return ObjectInfo{}, fmt.Errorf("%w: aliyun_oss head: %v", ErrStorageUnavailable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return ObjectInfo{}, ErrNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ObjectInfo{}, fmt.Errorf("%w: aliyun_oss head status %d", ErrStorageUnavailable, resp.StatusCode)
	}
	return parseHTTPObjectInfo(cleanKey, resp.Header), nil
}

func (a *AliyunOSSStore) Delete(ctx context.Context, key string) error {
	cleanKey, err := validateObjectKey(key)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, a.objectURL(cleanKey), nil)
	if err != nil {
		return err
	}
	a.signRequest(req, cleanKey, "")
	resp, err := a.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("%w: aliyun_oss delete: %v", ErrStorageUnavailable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || (resp.StatusCode >= 200 && resp.StatusCode < 300) {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	}
	snippet, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	return fmt.Errorf("%w: aliyun_oss delete status %d: %s", ErrStorageUnavailable, resp.StatusCode, strings.TrimSpace(string(snippet)))
}

func (a *AliyunOSSStore) PresignUpload(_ context.Context, req PresignUploadReq) (*PresignUploadResp, error) {
	cleanKey, err := validateObjectKey(req.Key)
	if err != nil {
		return nil, err
	}
	ttl := req.TTL
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	expiresAt := time.Now().UTC().Add(ttl)

	if a.cfg.UploadMode == "post" {
		maxLen := req.Size
		if maxLen <= 0 {
			maxLen = 100 << 20
		}
		conditions := []any{
			map[string]string{"bucket": a.cfg.Bucket},
			map[string]string{"key": cleanKey},
			[]any{"content-length-range", 1, maxLen},
		}
		if req.ContentType != "" {
			conditions = append(conditions, map[string]string{"Content-Type": req.ContentType})
		}
		policyDoc := map[string]any{
			"expiration": expiresAt.Format("2006-01-02T15:04:05.000Z"),
			"conditions": conditions,
		}
		policyJSON, err := json.Marshal(policyDoc)
		if err != nil {
			return nil, err
		}
		policyB64 := base64.StdEncoding.EncodeToString(policyJSON)
		sig := a.signString(policyB64)
		fields := map[string]string{
			"key":                   cleanKey,
			"OSSAccessKeyId":        a.cfg.AccessKeyID,
			"policy":                policyB64,
			"signature":             sig,
			"success_action_status": "204",
		}
		if req.ContentType != "" {
			fields["Content-Type"] = req.ContentType
		}
		return &PresignUploadResp{
			Method:     http.MethodPost,
			UploadURL:  a.bucketPostURL(),
			FormFields: fields,
			ExpiresAt:  expiresAt,
		}, nil
	}

	expiresUnix := strconv.FormatInt(expiresAt.Unix(), 10)
	sts := http.MethodPut + "\n\n" + req.ContentType + "\n" + expiresUnix + "\n" + a.canonicalResource(cleanKey, nil)
	sig := a.signString(sts)
	q := url.Values{}
	q.Set("OSSAccessKeyId", a.cfg.AccessKeyID)
	q.Set("Expires", expiresUnix)
	q.Set("Signature", sig)

	headers := map[string]string{}
	if req.ContentType != "" {
		headers["Content-Type"] = req.ContentType
	}
	if req.Size > 0 {
		headers["Content-Length"] = strconv.FormatInt(req.Size, 10)
	}
	return &PresignUploadResp{
		Method:    http.MethodPut,
		UploadURL: a.objectURL(cleanKey) + "?" + q.Encode(),
		Headers:   headers,
		ExpiresAt: expiresAt,
	}, nil
}

func (a *AliyunOSSStore) PresignDownload(_ context.Context, key string, opts DownloadOpts) (string, error) {
	cleanKey, err := validateObjectKey(key)
	if err != nil {
		return "", err
	}
	ttl := opts.TTL
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	expiresAt := time.Now().UTC().Add(ttl)
	expiresUnix := strconv.FormatInt(expiresAt.Unix(), 10)

	sub := map[string]string{}
	if opts.AsAttach || opts.Filename != "" {
		sub["response-content-disposition"] = ContentDisposition(opts.Filename, opts.AsAttach)
	}
	if opts.ContentType != "" {
		sub["response-content-type"] = opts.ContentType
	}
	if opts.Thumb && a.cfg.ImageProcessStyle != "" {
		styleVal := strings.TrimPrefix(a.cfg.ImageProcessStyle, "x-oss-process=")
		styleVal = strings.TrimPrefix(styleVal, "?")
		if styleVal != "" {
			sub["x-oss-process"] = styleVal
		}
	}

	sts := http.MethodGet + "\n\n\n" + expiresUnix + "\n" + a.canonicalResource(cleanKey, sub)
	sig := a.signString(sts)

	q := url.Values{}
	q.Set("OSSAccessKeyId", a.cfg.AccessKeyID)
	q.Set("Expires", expiresUnix)
	q.Set("Signature", sig)
	for k, v := range sub {
		q.Set(k, v)
	}
	if a.cfg.PublicBaseURL != "" {
		return BuildPublicURL(a.cfg.PublicBaseURL, cleanKey, q.Encode()), nil
	}
	return a.objectURL(cleanKey) + "?" + q.Encode(), nil
}

func parseHTTPObjectInfo(key string, h http.Header) ObjectInfo {
	size, _ := strconv.ParseInt(h.Get("Content-Length"), 10, 64)
	var modTime time.Time
	if lm := h.Get("Last-Modified"); lm != "" {
		modTime, _ = http.ParseTime(lm)
	}
	return ObjectInfo{
		Key:         key,
		Size:        size,
		ContentType: h.Get("Content-Type"),
		ETag:        strings.Trim(h.Get("ETag"), `"`),
		ModTime:     modTime,
	}
}
