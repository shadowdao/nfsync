//go:build consulintegration

// Publishes a built release to a real Consul agent with the nfsync binary
// (`nfsync publish --dest consul://...`) and reads it back through the
// agent's consul source with a read-only ACL token, verifying the
// signature and list hashes. Run via test/consul/run.sh
// (`make consul-integration`); needs NFSYNC_CONSUL_ADDR (and
// NFSYNC_CONSUL_MGMT_TOKEN when ACLs are enabled).
package build

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/lists"
	"github.com/shadowdao/nfsync/internal/sign"
	"github.com/shadowdao/nfsync/internal/source/consulsrc/consultest"
	"github.com/shadowdao/nfsync/internal/source/open"
)

func TestConsulPublishAndAgentFetch(t *testing.T) {
	addr, mgmt := consultest.RealAddr(t)
	prefix := fmt.Sprintf("nfsync-it/publish-%d/", time.Now().UnixNano())
	var writeTok, readTok string
	if mgmt != "" {
		writeTok = consultest.CreateToken(t, addr, mgmt, "nfsync-it-ci", fmt.Sprintf(`key_prefix %q { policy = "write" }`, prefix))
		readTok = consultest.CreateToken(t, addr, mgmt, "nfsync-it-agent", fmt.Sprintf(`key_prefix %q { policy = "read" }`, prefix))
	}
	dest := "consul://" + addr + "/" + prefix
	dir, key := signedRelease(t)

	bin := filepath.Join(t.TempDir(), "nfsync")
	if out, err := exec.Command("go", "build", "-buildvcs=false", "-o", bin, "github.com/shadowdao/nfsync/cmd/nfsync").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	publish := func(token string) (string, error) {
		args := []string{"publish", dir, "--dest", dest, "--skip-override-lists",
			"--public-key", key.KeyID + ":" + sign.EncodePublicKey(key.Public)}
		if token != "" {
			args = append(args, "--consul-token-file", consultest.WriteTokenFile(t, token))
		}
		cmd := exec.Command(bin, args...)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir()}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if readTok != "" {
		if out, err := publish(readTok); err == nil || !strings.Contains(out, "permission denied") {
			t.Fatalf("publish with a read-only token: %v\n%s", err, out)
		}
	}
	out, err := publish(writeTok)
	if err != nil {
		t.Fatalf("publish: %v\n%s", err, out)
	}
	t.Logf("publish:\n%s", out)
	// Republish: everything unchanged.
	out, err = publish(writeTok)
	if err != nil || strings.Contains(out, "upload ") {
		t.Fatalf("republish: %v\n%s", err, out)
	}

	// Agent side: the consul source with a read-only token file.
	ctx := context.Background()
	cfg := config.SourceConfig{URL: dest, Consul: config.ConsulSourceConfig{}}
	if readTok != "" {
		cfg.Consul.TokenFile = consultest.WriteTokenFile(t, readTok)
	}
	agentCfg := &config.AgentConfig{Source: cfg}
	config.ApplyAgentDefaults(agentCfg)
	if agentCfg.Source.Type != config.SourceConsul {
		t.Fatalf("type %q", agentCfg.Source.Type)
	}
	src, err := open.Source(ctx, agentCfg.Source, open.Options{Getenv: func(string) string { return "" }})
	if err != nil {
		t.Fatal(err)
	}
	raw, etag, _, err := src.Fetch(ctx, ManifestName, "")
	if err != nil {
		t.Fatal(err)
	}
	sig, _, _, err := src.Fetch(ctx, SignatureName, "")
	if err != nil {
		t.Fatal(err)
	}
	v, err := sign.NewVerifier([]sign.Key{key})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(raw, sig); err != nil {
		t.Fatalf("signature: %v", err)
	}
	m, err := config.ParseManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for name, ref := range m.Filter.Lists {
		if ref.Source != "" {
			continue
		}
		data, _, _, err := src.Fetch(ctx, ref.Ref, "")
		if err != nil {
			t.Fatalf("list %s: %v", name, err)
		}
		if lists.SHA256Hex(data) != ref.SHA256 {
			t.Fatalf("list %s: sha256 mismatch", name)
		}
		n++
	}
	if n == 0 {
		t.Fatal("no list fetched")
	}
	if _, _, changed, err := src.Fetch(ctx, ManifestName, etag); err != nil || changed {
		t.Fatalf("conditional fetch after republish: changed=%v err=%v", changed, err)
	}

	// Concurrent publishers: a manifest written after our check is not
	// overwritten, and the signature stays consistent with it.
	co := SourceOptions{Timeout: 10 * time.Second}
	if writeTok != "" {
		co.ConsulTokenFile = consultest.WriteTokenFile(t, writeTok)
	}
	up, err := NewConsulUploader(dest, co)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := up.Same(ctx, ManifestName, []byte("new")); err != nil {
		t.Fatal(err)
	}
	// The "other" publisher. (Consul keeps the ModifyIndex when a write
	// does not change the value, so it must write different bytes.)
	if err := up.Put(ctx, ManifestName, []byte("other publisher"), KindManifest); err != nil {
		t.Fatal(err)
	}
	err = up.PutPair(ctx, SignatureName, []byte("sig-x"), ManifestName, []byte("manifest-x"))
	if !errors.Is(err, errConcurrentPublish) {
		t.Fatalf("PutPair with a stale index: %v", err)
	}
	if got, _, _, _ := src.Fetch(ctx, SignatureName, ""); !bytes.Equal(got, sig) {
		t.Fatal("signature changed although the transaction failed")
	}

	// Values over kv_max_value_size (512 KiB) are refused with a hint.
	err = up.Put(ctx, "lists/huge.txt", bytes.Repeat([]byte("10.0.0.0/8\n"), 60000), KindList)
	if err == nil || !strings.Contains(err.Error(), "413") || !strings.Contains(err.Error(), `per-list "source" override`) {
		t.Fatalf("oversize put: %v", err)
	}
}
