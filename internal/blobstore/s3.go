package blobstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	s3types "github.com/aws/aws-sdk-go-v2/service/s3/types"
	smithyhttp "github.com/aws/smithy-go/transport/http"
)

type S3Store struct {
	cfg           S3StorageConfig
	client        *s3.Client
	presignClient *s3.PresignClient
}

func HasS3Config(cfg S3StorageConfig) bool {
	hasRegionOrEndpoint := strings.TrimSpace(cfg.Region) != "" || strings.TrimSpace(cfg.Endpoint) != ""
	return hasRegionOrEndpoint &&
		strings.TrimSpace(cfg.Bucket) != "" &&
		strings.TrimSpace(cfg.AccessKeyID) != "" &&
		cfg.SecretAccessKey != ""
}

func NewS3Store(cfg S3StorageConfig) (*S3Store, error) {
	cfg.Endpoint = strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/")
	cfg.Region = strings.TrimSpace(cfg.Region)
	cfg.Bucket = strings.TrimSpace(cfg.Bucket)
	cfg.AccessKeyID = strings.TrimSpace(cfg.AccessKeyID)
	cfg.KeyPrefix = NormalizeKeyPrefix(cfg.KeyPrefix)
	cfg.PublicBaseURL = strings.TrimRight(strings.TrimSpace(cfg.PublicBaseURL), "/")
	cfg.ImageProcessStyle = strings.TrimSpace(cfg.ImageProcessStyle)

	if cfg.Bucket == "" || cfg.AccessKeyID == "" || cfg.SecretAccessKey == "" {
		return nil, fmt.Errorf("%w: s3 requires bucket, accessKeyId, and secretAccessKey", ErrInvalidConfig)
	}
	if cfg.Region == "" && cfg.Endpoint == "" {
		return nil, fmt.Errorf("%w: s3 requires region or endpoint", ErrInvalidConfig)
	}
	region := cfg.Region
	if region == "" {
		region = "us-east-1"
	}
	endpoint := cfg.Endpoint
	if endpoint != "" && !strings.Contains(endpoint, "://") {
		endpoint = "https://" + endpoint
	}

	awsCfg := aws.Config{
		Region:      region,
		Credentials: credentials.NewStaticCredentialsProvider(cfg.AccessKeyID, cfg.SecretAccessKey, ""),
		HTTPClient:  &http.Client{Timeout: 60 * time.Second},
	}
	client := s3.NewFromConfig(awsCfg, func(o *s3.Options) {
		o.UsePathStyle = cfg.ForcePathStyle
		if endpoint != "" {
			o.BaseEndpoint = aws.String(endpoint)
		}
	})
	return &S3Store{
		cfg:           cfg,
		client:        client,
		presignClient: s3.NewPresignClient(client),
	}, nil
}

func (s *S3Store) Name() string { return DriverS3 }

func (s *S3Store) SupportsDirectUpload() bool { return true }

func (s *S3Store) Put(ctx context.Context, key string, r io.Reader, size int64, contentType string) error {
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
	input := &s3.PutObjectInput{
		Bucket:        aws.String(s.cfg.Bucket),
		Key:           aws.String(cleanKey),
		Body:          body,
		ContentLength: aws.Int64(size),
	}
	if contentType != "" {
		input.ContentType = aws.String(contentType)
	}
	_, err = s.client.PutObject(ctx, input)
	if err != nil {
		return fmt.Errorf("%w: s3 put: %v", ErrStorageUnavailable, err)
	}
	return nil
}

func (s *S3Store) Open(ctx context.Context, key string) (io.ReadCloser, ObjectInfo, error) {
	cleanKey, err := validateObjectKey(key)
	if err != nil {
		return nil, ObjectInfo{}, err
	}
	out, err := s.client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(s.cfg.Bucket),
		Key:    aws.String(cleanKey),
	})
	if err != nil {
		if isS3NotFound(err) {
			return nil, ObjectInfo{}, ErrNotFound
		}
		return nil, ObjectInfo{}, fmt.Errorf("%w: s3 get: %v", ErrStorageUnavailable, err)
	}
	var info ObjectInfo
	info.Key = cleanKey
	if out.ContentLength != nil {
		info.Size = *out.ContentLength
	}
	if out.ContentType != nil {
		info.ContentType = *out.ContentType
	}
	if out.ETag != nil {
		info.ETag = strings.Trim(*out.ETag, `"`)
	}
	if out.LastModified != nil {
		info.ModTime = *out.LastModified
	}
	return out.Body, info, nil
}

func (s *S3Store) OpenRange(ctx context.Context, key string, offset, length int64) (io.ReadCloser, error) {
	cleanKey, err := validateObjectKey(key)
	if err != nil {
		return nil, err
	}
	if offset < 0 {
		offset = 0
	}
	var rangeHdr string
	if length > 0 {
		rangeHdr = fmt.Sprintf("bytes=%d-%d", offset, offset+length-1)
	} else if offset > 0 {
		rangeHdr = fmt.Sprintf("bytes=%d-", offset)
	}
	input := &s3.GetObjectInput{
		Bucket: aws.String(s.cfg.Bucket),
		Key:    aws.String(cleanKey),
	}
	if rangeHdr != "" {
		input.Range = aws.String(rangeHdr)
	}
	out, err := s.client.GetObject(ctx, input)
	if err != nil {
		if isS3NotFound(err) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("%w: s3 range get: %v", ErrStorageUnavailable, err)
	}
	if length > 0 {
		return &limitedFileCloser{r: io.LimitReader(out.Body, length), c: out.Body}, nil
	}
	return out.Body, nil
}

func (s *S3Store) Stat(ctx context.Context, key string) (ObjectInfo, error) {
	cleanKey, err := validateObjectKey(key)
	if err != nil {
		return ObjectInfo{}, err
	}
	out, err := s.client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String(s.cfg.Bucket),
		Key:    aws.String(cleanKey),
	})
	if err != nil {
		if isS3NotFound(err) {
			return ObjectInfo{}, ErrNotFound
		}
		return ObjectInfo{}, fmt.Errorf("%w: s3 head: %v", ErrStorageUnavailable, err)
	}
	info := ObjectInfo{Key: cleanKey}
	if out.ContentLength != nil {
		info.Size = *out.ContentLength
	}
	if out.ContentType != nil {
		info.ContentType = *out.ContentType
	}
	if out.ETag != nil {
		info.ETag = strings.Trim(*out.ETag, `"`)
	}
	if out.LastModified != nil {
		info.ModTime = *out.LastModified
	}
	return info, nil
}

func (s *S3Store) Delete(ctx context.Context, key string) error {
	cleanKey, err := validateObjectKey(key)
	if err != nil {
		return err
	}
	_, err = s.client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String(s.cfg.Bucket),
		Key:    aws.String(cleanKey),
	})
	if err != nil && !isS3NotFound(err) {
		return fmt.Errorf("%w: s3 delete: %v", ErrStorageUnavailable, err)
	}
	return nil
}

func (s *S3Store) PresignUpload(ctx context.Context, req PresignUploadReq) (*PresignUploadResp, error) {
	cleanKey, err := validateObjectKey(req.Key)
	if err != nil {
		return nil, err
	}
	ttl := req.TTL
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	input := &s3.PutObjectInput{
		Bucket: aws.String(s.cfg.Bucket),
		Key:    aws.String(cleanKey),
	}
	headers := map[string]string{}
	if req.ContentType != "" {
		input.ContentType = aws.String(req.ContentType)
		headers["Content-Type"] = req.ContentType
	}
	if req.Size > 0 {
		input.ContentLength = aws.Int64(req.Size)
		headers["Content-Length"] = strconv.FormatInt(req.Size, 10)
	}
	res, err := s.presignClient.PresignPutObject(ctx, input, s3.WithPresignExpires(ttl))
	if err != nil {
		return nil, fmt.Errorf("%w: s3 presign put: %v", ErrStorageUnavailable, err)
	}
	return &PresignUploadResp{
		Method:    res.Method,
		UploadURL: res.URL,
		Headers:   headers,
		ExpiresAt: time.Now().UTC().Add(ttl),
	}, nil
}

func (s *S3Store) PresignDownload(ctx context.Context, key string, opts DownloadOpts) (string, error) {
	cleanKey, err := validateObjectKey(key)
	if err != nil {
		return "", err
	}
	if opts.Thumb && s.cfg.PublicBaseURL != "" && s.cfg.ImageProcessStyle != "" {
		return BuildPublicURL(s.cfg.PublicBaseURL, cleanKey, s.cfg.ImageProcessStyle), nil
	}
	ttl := opts.TTL
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	input := &s3.GetObjectInput{
		Bucket: aws.String(s.cfg.Bucket),
		Key:    aws.String(cleanKey),
	}
	if opts.AsAttach || opts.Filename != "" {
		input.ResponseContentDisposition = aws.String(ContentDisposition(opts.Filename, opts.AsAttach))
	}
	if opts.ContentType != "" {
		input.ResponseContentType = aws.String(opts.ContentType)
	}
	res, err := s.presignClient.PresignGetObject(ctx, input, s3.WithPresignExpires(ttl))
	if err != nil {
		return "", fmt.Errorf("%w: s3 presign get: %v", ErrStorageUnavailable, err)
	}
	return res.URL, nil
}

func isS3NotFound(err error) bool {
	if err == nil {
		return false
	}
	var nsk *s3types.NoSuchKey
	if errors.As(err, &nsk) {
		return true
	}
	var nf *s3types.NotFound
	if errors.As(err, &nf) {
		return true
	}
	var respErr *smithyhttp.ResponseError
	if errors.As(err, &respErr) && respErr.HTTPStatusCode() == http.StatusNotFound {
		return true
	}
	return false
}
