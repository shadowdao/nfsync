//go:build s3integration

// Publishes a built release to a real S3-compatible server (MinIO) and reads
// it back through the agent's s3 source. Run via test/s3/run.sh
// (`make s3-integration`); needs NFSYNC_S3_ENDPOINT and credentials in the
// environment.
package build

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/lists"
	"github.com/shadowdao/nfsync/internal/sign"
	"github.com/shadowdao/nfsync/internal/source/open"
)

func s3Admin(t *testing.T, endpoint string) *s3.Client {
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

func s3Bucket(t *testing.T, c *s3.Client, name string) {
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

func TestMinIOPublish(t *testing.T) {
	ep := os.Getenv("NFSYNC_S3_ENDPOINT")
	if ep == "" {
		t.Skip("NFSYNC_S3_ENDPOINT not set")
	}
	ctx := context.Background()
	admin := s3Admin(t, ep)
	stamp := time.Now().UnixNano()
	mainBucket, feedBucket := fmt.Sprintf("nfsync-it-pub-%d", stamp), fmt.Sprintf("nfsync-it-feeds-%d", stamp)
	s3Bucket(t, admin, mainBucket)
	s3Bucket(t, admin, feedBucket)

	// Build and sign a release whose "abuse" list lives in the feeds bucket.
	proj := `{"environment":"prod","policies":[
	  {"name":"web","ports":{"tcp":[443]},"mode":"deny_listed","deny":["abuse"]},
	  {"name":"admin","ports":{"tcp":[8443]},"mode":"allow_listed","allow":["office-vpn"]}],
	  "lists":{"office-vpn":{"file":"vpn.txt"},"abuse":{"file":"abuse.txt","source":"s3://` + feedBucket + `/nfsync/"}}}`
	dir := writeProject(t, proj, map[string]string{"vpn.txt": "203.0.113.0/24\n2001:db8::/32\n", "abuse.txt": "192.0.2.0/24\n"})
	pub, priv, _ := sign.GenerateKey()
	res := mustBuild(t, dir, Options{Version: 77, Now: time.Now()})
	if err := res.Sign(priv, "it"); err != nil {
		t.Fatal(err)
	}
	relDir := t.TempDir()
	if err := res.Write(relDir); err != nil {
		t.Fatal(err)
	}
	key := sign.Key{KeyID: "it", Public: pub}
	rel, err := VerifyLocalRelease(relDir, VerifyOptions{Keys: []sign.Key{key}, Environment: "prod"})
	if err != nil {
		t.Fatal(err)
	}

	so := SourceOptions{Endpoint: ep, PathStyle: true, Timeout: 30 * time.Second}
	dest := "s3://" + mainBucket + "/prod/"
	up, err := OpenUploader(ctx, dest, so)
	if err != nil {
		t.Fatal(err)
	}
	listUp := func(ctx context.Context, src string) (Uploader, error) { return OpenUploader(ctx, src, so) }
	steps, err := Publish(ctx, rel, up, PublishOptions{ListUploader: listUp})
	if err != nil {
		t.Fatal(err)
	}
	if len(steps) != 4 || steps[0].Location != "s3://"+feedBucket+"/nfsync/" || steps[3].Path != ManifestName {
		t.Fatalf("steps %+v", steps)
	}
	for _, st := range steps {
		if st.Skipped {
			t.Fatalf("first publish skipped %s", st.Path)
		}
	}

	// Headers per object kind.
	head := func(bucket, key string) *s3.HeadObjectOutput {
		out, err := admin.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(bucket), Key: aws.String(key)})
		if err != nil {
			t.Fatalf("head %s/%s: %v", bucket, key, err)
		}
		return out
	}
	vpnRef := res.Manifest.Filter.Lists["office-vpn"].Ref
	if h := head(mainBucket, "prod/"+vpnRef); aws.ToString(h.CacheControl) != KindList.CacheControl() {
		t.Errorf("list Cache-Control %q", aws.ToString(h.CacheControl))
	}
	if h := head(mainBucket, "prod/config.json"); aws.ToString(h.CacheControl) != "no-cache" || aws.ToString(h.ContentType) != "application/json" {
		t.Errorf("manifest headers %q %q", aws.ToString(h.CacheControl), aws.ToString(h.ContentType))
	}

	// Read it back the way the agent does: s3 source, signature, list hashes.
	cache, err := open.NewCache(ctx, config.SourceConfig{Type: "s3", URL: dest, Endpoint: ep, PathStyle: true}, open.Options{UserAgent: "nfsync/it"})
	if err != nil {
		t.Fatal(err)
	}
	raw, _, _, err := cache.Main().Fetch(ctx, ManifestName, "")
	if err != nil {
		t.Fatal(err)
	}
	sig, _, _, err := cache.Main().Fetch(ctx, SignatureName, "")
	if err != nil {
		t.Fatal(err)
	}
	v, _ := sign.NewVerifier([]sign.Key{key})
	if id, err := v.Verify(raw, sig); err != nil || id != "it" {
		t.Fatalf("signature: %q %v", id, err)
	}
	m, err := config.ParseManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	for name, ref := range m.Filter.Lists {
		src, err := cache.For(ctx, ref.Source)
		if err != nil {
			t.Fatal(err)
		}
		data, _, _, err := src.Fetch(ctx, ref.Ref, "")
		if err != nil {
			t.Fatalf("list %s: %v", name, err)
		}
		if lists.SHA256Hex(data) != ref.SHA256 {
			t.Fatalf("list %s: hash mismatch", name)
		}
	}

	// Republishing is a no-op (HeadObject ETag == MD5).
	steps, err = Publish(ctx, rel, up, PublishOptions{ListUploader: listUp})
	if err != nil {
		t.Fatal(err)
	}
	for _, st := range steps {
		if !st.Skipped {
			t.Errorf("republish uploaded %s%s", st.Location, st.Path)
		}
	}

	// LoadRelease (build --previous, diff) reads the published release.
	prev, err := LoadRelease(ctx, dest, so)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(prev.Raw, res.ManifestJSON) || prev.Lists["abuse"].Len() != 1 {
		t.Fatalf("loaded release differs")
	}
	if d := Diff(prev, &Release{Location: relDir, Manifest: res.Manifest, Lists: prev.Lists}); d.HasChanges() {
		t.Fatalf("diff after publish: %+v", d)
	}
}
