package consultest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"testing"
	"time"
)

// RealAddr returns host:port of a real Consul agent for integration tests
// (NFSYNC_CONSUL_ADDR) and its ACL management token
// (NFSYNC_CONSUL_MGMT_TOKEN, may be empty when ACLs are off), or skips.
func RealAddr(t testing.TB) (addr, mgmt string) {
	t.Helper()
	addr = os.Getenv("NFSYNC_CONSUL_ADDR")
	if addr == "" {
		t.Skip("NFSYNC_CONSUL_ADDR not set")
	}
	return addr, os.Getenv("NFSYNC_CONSUL_MGMT_TOKEN")
}

// CreateToken creates an ACL policy with rules and a token holding it, and
// returns the token's SecretID.
func CreateToken(t testing.TB, addr, mgmt, name, rules string) string {
	t.Helper()
	call := func(path string, body any) map[string]any {
		b, _ := json.Marshal(body)
		req, _ := http.NewRequest(http.MethodPut, "http://"+addr+path, bytes.NewReader(b))
		req.Header.Set("X-Consul-Token", mgmt)
		c := &http.Client{Timeout: 10 * time.Second}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("consul %s: %v", path, err)
		}
		defer resp.Body.Close()
		data, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("consul %s: %s: %s", path, resp.Status, data)
		}
		var out map[string]any
		if err := json.Unmarshal(data, &out); err != nil {
			t.Fatalf("consul %s: %v", path, err)
		}
		return out
	}
	name = fmt.Sprintf("%s-%d", name, time.Now().UnixNano())
	call("/v1/acl/policy", map[string]any{"Name": name, "Rules": rules})
	tok := call("/v1/acl/token", map[string]any{"Description": name, "Policies": []map[string]string{{"Name": name}}})
	secret, _ := tok["SecretID"].(string)
	if secret == "" {
		t.Fatalf("consul token without SecretID: %v", tok)
	}
	return secret
}

// WriteTokenFile writes token to a 0600 file in a temp dir and returns its path.
func WriteTokenFile(t testing.TB, token string) string {
	t.Helper()
	p := t.TempDir() + "/token"
	if err := os.WriteFile(p, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
