// Package s3src implements a source.Source over S3-compatible object storage
// (AWS S3, Cloudflare R2, MinIO) with conditional GETs (If-None-Match).
//
// Credentials always come from the AWS SDK default chain: environment
// variables, the shared config/credentials files (optionally a named
// profile), web identity tokens (EKS IRSA), the ECS task role and the EC2
// instance role via IMDSv2. nfsync never stores credentials itself.
package s3src

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"

	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/source"
	"github.com/shadowdao/nfsync/internal/source/file"
)

// DefaultMaxBytes caps a single object, as for the other sources.
const DefaultMaxBytes = 256 << 20

// defaultEndpointRegion is used for S3-compatible endpoints when no region
// resolves (MinIO ignores it; signing still needs one).
const defaultEndpointRegion = "us-east-1"

// Options configures a Source.
type Options struct {
	// Region of the bucket. Empty: resolved by the SDK (AWS_REGION, shared
	// config, EC2 instance metadata), or "us-east-1" when Endpoint is set.
	Region string
	// Endpoint overrides the S3 endpoint (R2, MinIO), e.g. "http://minio:9000".
	Endpoint string
	// PathStyle selects path-style addressing (endpoint/bucket/key).
	PathStyle bool
	// Profile selects a named profile from the shared AWS config files.
	Profile string
	// Timeout bounds one Fetch, including retries and reading the body.
	// Default 30s.
	Timeout time.Duration
	// MaxBytes caps a single object. Default 256 MiB.
	MaxBytes int64
	// AppID is added to the SDK User-Agent (default "nfsync").
	AppID string
	// HTTPClient optionally replaces the SDK's HTTP client (tests).
	HTTPClient *http.Client
}

// Source fetches objects from bucket under prefix.
type Source struct {
	client   *s3.Client
	bucket   string
	prefix   string // "" or ends in "/"
	timeout  time.Duration
	maxBytes int64
}

// New returns a Source for rawURL ("s3://bucket/prefix/"). It resolves the
// SDK configuration (region, profile) but does not contact S3 or fetch
// credentials; that happens on the first Fetch.
func New(ctx context.Context, rawURL string, o Options) (*Source, error) {
	bucket, prefix, err := config.ParseS3URL(rawURL)
	if err != nil {
		return nil, fmt.Errorf("source: %w", err)
	}
	if o.Timeout <= 0 {
		o.Timeout = 30 * time.Second
	}
	if o.MaxBytes <= 0 {
		o.MaxBytes = DefaultMaxBytes
	}
	if o.AppID == "" {
		o.AppID = "nfsync"
	}
	if o.Endpoint != "" {
		if err := config.ValidateHTTPBaseURL(o.Endpoint); err != nil {
			return nil, fmt.Errorf("source: endpoint: %w", err)
		}
	}

	loadOpts := []func(*awsconfig.LoadOptions) error{awsconfig.WithAppID(o.AppID)}
	if o.Region != "" {
		loadOpts = append(loadOpts, awsconfig.WithRegion(o.Region))
	} else if o.Endpoint == "" {
		// On EC2 without AWS_REGION, ask IMDS for the region.
		loadOpts = append(loadOpts, awsconfig.WithEC2IMDSRegion())
	}
	if o.Profile != "" {
		loadOpts = append(loadOpts, awsconfig.WithSharedConfigProfile(o.Profile))
	}
	if o.HTTPClient != nil {
		loadOpts = append(loadOpts, awsconfig.WithHTTPClient(o.HTTPClient))
	} else {
		loadOpts = append(loadOpts, awsconfig.WithHTTPClient(awshttp.NewBuildableClient()))
	}
	lctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	cfg, err := awsconfig.LoadDefaultConfig(lctx, loadOpts...)
	if err != nil {
		if o.Region == "" && o.Endpoint == "" {
			return nil, fmt.Errorf("source: s3 config (no region configured; set source.region or AWS_REGION when not on EC2): %w", err)
		}
		return nil, fmt.Errorf("source: s3 config: %w", err)
	}
	if cfg.Region == "" {
		if o.Endpoint == "" {
			return nil, fmt.Errorf("source: s3 region not set (set source.region or AWS_REGION)")
		}
		cfg.Region = defaultEndpointRegion
	}
	client := s3.NewFromConfig(cfg, func(so *s3.Options) {
		if o.Endpoint != "" {
			so.BaseEndpoint = aws.String(o.Endpoint)
		}
		so.UsePathStyle = o.PathStyle
		// Objects are verified by signature / sha256 anyway; do not warn when
		// an S3-compatible service sends no checksum headers.
		so.DisableLogOutputChecksumValidationSkipped = true
	})
	return &Source{client: client, bucket: bucket, prefix: prefix, timeout: o.Timeout, maxBytes: o.MaxBytes}, nil
}

// Bucket returns the bucket name.
func (s *Source) Bucket() string { return s.bucket }

// Prefix returns the key prefix ("" or ending in "/").
func (s *Source) Prefix() string { return s.prefix }

// Client returns the configured S3 client (same region, endpoint,
// addressing style and credentials as Fetch uses). `nfsync publish` uses it
// to upload with the agent's settings.
func (s *Source) Client() *s3.Client { return s.client }

// Fetch implements source.Source.
func (s *Source) Fetch(ctx context.Context, p, lastETag string) ([]byte, string, bool, error) {
	return s.FetchLimit(ctx, p, lastETag, 0)
}

// FetchLimit implements source.LimitedFetcher.
func (s *Source) FetchLimit(ctx context.Context, p, lastETag string, maxBytes int64) ([]byte, string, bool, error) {
	max := source.EffectiveLimit(s.maxBytes, maxBytes)
	rel, err := file.CleanRel(p)
	if err != nil {
		return nil, "", false, err
	}
	key := s.prefix + rel
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()

	in := &s3.GetObjectInput{Bucket: aws.String(s.bucket), Key: aws.String(key)}
	if lastETag != "" {
		in.IfNoneMatch = aws.String(lastETag)
	}
	out, err := s.client.GetObject(ctx, in)
	if err != nil {
		return s.fetchErr(key, rel, lastETag, err)
	}
	defer out.Body.Close()
	if n := aws.ToInt64(out.ContentLength); n > max {
		return nil, "", false, fmt.Errorf("source: %s is %d bytes, over the %d byte limit", rel, n, max)
	}
	data, err := io.ReadAll(io.LimitReader(out.Body, max+1))
	if err != nil {
		return nil, "", false, fmt.Errorf("source: GET s3://%s/%s: %w", s.bucket, key, err)
	}
	if int64(len(data)) > max {
		return nil, "", false, fmt.Errorf("source: %s exceeds %d bytes", rel, max)
	}
	return data, aws.ToString(out.ETag), true, nil
}

func (s *Source) fetchErr(key, rel, lastETag string, err error) ([]byte, string, bool, error) {
	var re *awshttp.ResponseError
	status := 0
	if errors.As(err, &re) {
		status = re.HTTPStatusCode()
	}
	var nsk *types.NoSuchKey
	var nsb *types.NoSuchBucket
	var api smithy.APIError
	switch {
	case status == http.StatusNotModified:
		return nil, lastETag, false, nil
	case errors.As(err, &nsb):
		return nil, "", false, fmt.Errorf("source: s3 bucket %q does not exist: %w", s.bucket, err)
	case errors.As(err, &nsk):
		return nil, "", false, fmt.Errorf("%w: %s", source.ErrNotFound, rel)
	case status == http.StatusNotFound:
		if errors.As(err, &api) && api.ErrorCode() == "NoSuchBucket" {
			return nil, "", false, fmt.Errorf("source: s3 bucket %q does not exist: %w", s.bucket, err)
		}
		return nil, "", false, fmt.Errorf("%w: %s", source.ErrNotFound, rel)
	}
	return nil, "", false, fmt.Errorf("source: GET s3://%s/%s: %w", s.bucket, key, err)
}
