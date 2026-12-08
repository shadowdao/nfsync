//go:build s3integration

// Integration tests against a real S3-compatible server (MinIO). Run via
// test/s3/run.sh (`make s3-integration`), or directly with:
//
//	NFSYNC_S3_ENDPOINT=http://127.0.0.1:9000 \
//	AWS_ACCESS_KEY_ID=... AWS_SECRET_ACCESS_KEY=... \
//	go test -tags s3integration ./internal/source/s3src/...
//
// Credentials come from the SDK default chain (here: the environment), as
// in production. The tests create buckets named nfsync-it-*.
package s3src_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/source"
	"github.com/shadowdao/nfsync/internal/source/open"
	"github.com/shadowdao/nfsync/internal/source/s3src"
)

func itEndpoint(t *testing.T) string {
	ep := os.Getenv("NFSYNC_S3_ENDPOINT")
	if ep == "" {
		t.Skip("NFSYNC_S3_ENDPOINT not set")
	}
	return ep
}

// adminClient is a plain SDK client used to set up fixtures.
func adminClient(t *testing.T, endpoint string) *s3.Client {
	t.Helper()
	cfg, err := awsconfig.LoadDefaultConfig(context.Background(), awsconfig.WithRegion("us-east-1"))
	if err != nil {
		t.Fatal(err)
	}
	return s3.NewFromConfig(cfg, func(o *s3.Options) {
		o.BaseEndpoint = aws.String(endpoint)
		o.UsePathStyle = true
	})
}

func mkBucket(t *testing.T, c *s3.Client, name string) {
	t.Helper()
	ctx := context.Background()
	if _, err := c.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: aws.String(name)}); err != nil {
		t.Fatalf("create bucket %s: %v", name, err)
	}
	t.Cleanup(func() {
		out, _ := c.ListObjectsV2(ctx, &s3.ListObjectsV2Input{Bucket: aws.String(name)})
		if out != nil {
			for _, o := range out.Contents {
				c.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(name), Key: o.Key})
			}
		}
		c.DeleteBucket(ctx, &s3.DeleteBucketInput{Bucket: aws.String(name)})
	})
}

func put(t *testing.T, c *s3.Client, bucket, key string, body []byte) {
	t.Helper()
	_, err := c.PutObject(context.Background(), &s3.PutObjectInput{
		Bucket: aws.String(bucket), Key: aws.String(key), Body: bytes.NewReader(body)})
	if err != nil {
		t.Fatalf("put %s/%s: %v", bucket, key, err)
	}
}

func uniq(prefix string) string { return fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano()) }

func TestMinIOFetch(t *testing.T) {
	ep := itEndpoint(t)
	admin := adminClient(t, ep)
	bucket := uniq("nfsync-it")
	mkBucket(t, admin, bucket)
	put(t, admin, bucket, "prod/config.json", []byte(`{"v":1}`))
	put(t, admin, bucket, "prod/lists/x.abc.txt", []byte("10.0.0.0/8\n"))
	put(t, admin, bucket, "prod/big", bytes.Repeat([]byte("z"), 4096))

	ctx := context.Background()
	// No region configured: the endpoint default (us-east-1) applies.
	s, err := s3src.New(ctx, "s3://"+bucket+"/prod/", s3src.Options{Endpoint: ep, PathStyle: true, MaxBytes: 1024})
	if err != nil {
		t.Fatal(err)
	}
	data, etag, changed, err := s.Fetch(ctx, "config.json", "")
	if err != nil || !changed || string(data) != `{"v":1}` || etag == "" {
		t.Fatalf("first fetch: %q %q %v %v", data, etag, changed, err)
	}
	data, etag2, changed, err := s.Fetch(ctx, "config.json", etag)
	if err != nil || changed || data != nil || etag2 != etag {
		t.Fatalf("conditional fetch (304): %q %q %v %v", data, etag2, changed, err)
	}

	put(t, admin, bucket, "prod/config.json", []byte(`{"v":2}`))
	data, etag3, changed, err := s.Fetch(ctx, "config.json", etag)
	if err != nil || !changed || string(data) != `{"v":2}` || etag3 == etag {
		t.Fatalf("after update: %q %q %v %v", data, etag3, changed, err)
	}

	if data, _, _, err := s.Fetch(ctx, "lists/x.abc.txt", ""); err != nil || string(data) != "10.0.0.0/8\n" {
		t.Fatalf("list: %q %v", data, err)
	}
	if _, _, _, err := s.Fetch(ctx, "missing.json", ""); !errors.Is(err, source.ErrNotFound) {
		t.Fatalf("missing object: %v", err)
	}
	if _, _, _, err := s.Fetch(ctx, "big", ""); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("oversize: %v", err)
	}

	nb, err := s3src.New(ctx, "s3://"+uniq("nfsync-it-none")+"/", s3src.Options{Endpoint: ep, PathStyle: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := nb.Fetch(ctx, "config.json", ""); err == nil || errors.Is(err, source.ErrNotFound) {
		t.Fatalf("missing bucket must be a hard error, got %v", err)
	}
}

func TestMinIOBadCredentials(t *testing.T) {
	ep := itEndpoint(t)
	admin := adminClient(t, ep)
	bucket := uniq("nfsync-it")
	mkBucket(t, admin, bucket)
	put(t, admin, bucket, "config.json", []byte("{}"))

	t.Setenv("AWS_SECRET_ACCESS_KEY", "wrong-secret")
	ctx := context.Background()
	s, err := s3src.New(ctx, "s3://"+bucket, s3src.Options{Endpoint: ep, PathStyle: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := s.Fetch(ctx, "config.json", ""); err == nil || errors.Is(err, source.ErrNotFound) {
		t.Fatalf("bad credentials: %v", err)
	}
}

func TestMinIOListOverride(t *testing.T) {
	ep := itEndpoint(t)
	admin := adminClient(t, ep)
	main, lists := uniq("nfsync-it-main"), uniq("nfsync-it-lists")
	mkBucket(t, admin, main)
	mkBucket(t, admin, lists)
	put(t, admin, main, "config.json", []byte("{}"))
	put(t, admin, lists, "big/l.txt", []byte("192.0.2.0/24\n"))

	ctx := context.Background()
	c, err := open.NewCache(ctx, config.SourceConfig{Type: "s3", URL: "s3://" + main, Endpoint: ep, PathStyle: true},
		open.Options{UserAgent: "nfsync/it"})
	if err != nil {
		t.Fatal(err)
	}
	if data, _, _, err := c.Main().Fetch(ctx, "config.json", ""); err != nil || string(data) != "{}" {
		t.Fatalf("main: %q %v", data, err)
	}
	ls, err := c.For(ctx, "s3://"+lists+"/big/")
	if err != nil {
		t.Fatal(err)
	}
	if data, _, _, err := ls.Fetch(ctx, "l.txt", ""); err != nil || string(data) != "192.0.2.0/24\n" {
		t.Fatalf("override: %q %v", data, err)
	}
}
