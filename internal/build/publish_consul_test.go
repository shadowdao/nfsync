package build

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shadowdao/nfsync/internal/sign"
	"github.com/shadowdao/nfsync/internal/source/consulsrc/consultest"
)

func consulDest(t *testing.T, srv *consultest.Server, token string) (string, SourceOptions) {
	t.Helper()
	t.Setenv("CONSUL_HTTP_TOKEN", "")
	t.Setenv("CONSUL_HTTP_TOKEN_FILE", "")
	t.Setenv("CONSUL_CACERT", "")
	dest := "consul://" + srv.Addr() + "/nfsync/prod/"
	if token == "" {
		return dest, SourceOptions{}
	}
	tf := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tf, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dest, SourceOptions{ConsulTokenFile: tf}
}

func TestPublishConsul(t *testing.T) {
	dir, key := signedRelease(t)
	rel, err := VerifyLocalRelease(dir, VerifyOptions{Keys: []sign.Key{key}})
	if err != nil {
		t.Fatal(err)
	}
	srv := consultest.New()
	srv.ReadToken, srv.WriteToken = "agent", "ci"
	defer srv.Close()
	ctx := context.Background()

	dest, o := consulDest(t, srv, "agent")
	up, err := OpenUploader(ctx, dest, o)
	if err != nil {
		t.Fatal(err)
	}
	if up.Location() != dest {
		t.Errorf("location %s", up.Location())
	}
	// A read-only token cannot publish.
	if _, err := Publish(ctx, rel, up, PublishOptions{}); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("publish with a read token: %v", err)
	}

	dest, o = consulDest(t, srv, "ci")
	up, err = OpenUploader(ctx, dest, o)
	if err != nil {
		t.Fatal(err)
	}
	steps, err := Publish(ctx, rel, up, PublishOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if v, _, ok := srv.Get("nfsync/prod/config.json"); !ok || !bytes.Equal(v, rel.Raw) {
		t.Fatal("manifest not published")
	}
	if v, _, ok := srv.Get("nfsync/prod/config.json.sig"); !ok || !bytes.Equal(v, rel.Signature) {
		t.Fatal("signature not published")
	}
	for _, l := range rel.Lists {
		v, _, ok := srv.Get("nfsync/prod/" + l.Ref)
		if l.Source != "" {
			if ok {
				t.Errorf("override list %s published to consul", l.Name)
			}
			continue
		}
		if !ok || !bytes.Equal(v, l.Data) {
			t.Errorf("list %s not published", l.Name)
		}
	}
	if steps[len(steps)-1].Path != ManifestName || steps[len(steps)-2].Path != SignatureName {
		t.Errorf("steps %+v", steps)
	}
	// The signature and manifest went in one transaction, after the lists.
	var order []string
	for _, r := range srv.Requests() {
		if strings.HasPrefix(r, "PUT ") {
			order = append(order, r)
		}
	}
	if last := order[len(order)-1]; !strings.HasPrefix(last, "PUT /v1/txn") {
		t.Errorf("last write %s, want the txn", last)
	}
	for _, r := range order[:len(order)-1] {
		if !strings.Contains(r, "/lists/") {
			t.Errorf("unexpected write before the txn: %s", r)
		}
	}

	// Republish: reads only.
	n := len(srv.Requests())
	if _, err := Publish(ctx, rel, up, PublishOptions{}); err != nil {
		t.Fatal(err)
	}
	for _, r := range srv.Requests()[n:] {
		if !strings.HasPrefix(r, "GET ") {
			t.Errorf("republish wrote: %s", r)
		}
	}

	// nfsync diff reads consul locations through the consul source.
	cfg := SourceOptions{ConsulDatacenter: "dc1", ConsulTokenFile: "/t"}.sourceConfig(dest)
	if cfg.Type != "consul" || cfg.Consul.Datacenter != "dc1" || cfg.Consul.TokenFile != "/t" {
		t.Errorf("sourceConfig = %+v", cfg)
	}
}

// TestPublishConsulConcurrent: a manifest written by someone else between
// this publish's check and its write is not overwritten, and the
// signature is left as it was (same transaction).
func TestPublishConsulConcurrent(t *testing.T) {
	dir, _ := signedRelease(t)
	rel, err := VerifyLocalRelease(dir, VerifyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	srv := consultest.New()
	defer srv.Close()
	ctx := context.Background()
	dest, o := consulDest(t, srv, "")
	up, err := NewConsulUploader(dest, o)
	if err != nil {
		t.Fatal(err)
	}
	srv.Set("nfsync/prod/config.json", []byte("old"))
	srv.Set("nfsync/prod/config.json.sig", []byte("old-sig"))
	if same, err := up.Same(ctx, ManifestName, rel.Raw); err != nil || same {
		t.Fatalf("Same = %v %v", same, err)
	}
	srv.Set("nfsync/prod/config.json", []byte("other publisher"))

	err = up.PutPair(ctx, SignatureName, rel.Signature, ManifestName, rel.Raw)
	if !errors.Is(err, errConcurrentPublish) {
		t.Fatalf("PutPair after a concurrent write: %v", err)
	}
	if v, _, _ := srv.Get("nfsync/prod/config.json"); string(v) != "other publisher" {
		t.Errorf("manifest overwritten: %q", v)
	}
	if v, _, _ := srv.Get("nfsync/prod/config.json.sig"); string(v) != "old-sig" {
		t.Errorf("signature changed although the transaction failed: %q", v)
	}
	// Plain PUT with ?cas= behaves the same.
	if err := up.Put(ctx, ManifestName, rel.Raw, KindManifest); !errors.Is(err, errConcurrentPublish) {
		t.Fatalf("Put with cas: %v", err)
	}
	// After a fresh check both succeed.
	if _, err := up.Same(ctx, ManifestName, rel.Raw); err != nil {
		t.Fatal(err)
	}
	if err := up.Put(ctx, ManifestName, rel.Raw, KindManifest); err != nil {
		t.Fatalf("Put with a fresh cas index: %v", err)
	}
	if !strings.Contains(strings.Join(srv.Requests(), "\n"), "cas=") {
		t.Error("manifest PUT without cas")
	}
	// A first publish (key missing) uses cas=0: create only.
	srv2 := consultest.New()
	defer srv2.Close()
	dest2, o2 := consulDest(t, srv2, "")
	up2, _ := NewConsulUploader(dest2, o2)
	if _, err := Publish(ctx, rel, up2, PublishOptions{}); err != nil {
		t.Fatalf("first publish: %v", err)
	}
}

func TestPublishConsulOversize(t *testing.T) {
	dir, _ := signedRelease(t)
	rel, err := VerifyLocalRelease(dir, VerifyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	srv := consultest.New()
	srv.MaxValueSize = 16 // every list is "too large"
	defer srv.Close()
	dest, o := consulDest(t, srv, "")
	up, _ := OpenUploader(context.Background(), dest, o)
	_, err = Publish(context.Background(), rel, up, PublishOptions{})
	if err == nil || !strings.Contains(err.Error(), "HTTP 413") || !strings.Contains(err.Error(), `per-list "source" override`) {
		t.Fatalf("oversize: %v", err)
	}
	if srv.Keys() != 0 {
		t.Error("something was written")
	}
}

func TestPublishConsulDryRun(t *testing.T) {
	dir, _ := signedRelease(t)
	rel, _ := VerifyLocalRelease(dir, VerifyOptions{})
	srv := consultest.New()
	defer srv.Close()
	dest, o := consulDest(t, srv, "")
	up, _ := OpenUploader(context.Background(), dest, o)
	if _, err := Publish(context.Background(), rel, up, PublishOptions{DryRun: true}); err != nil {
		t.Fatal(err)
	}
	if srv.Keys() != 0 {
		t.Error("dry run wrote keys")
	}
}
