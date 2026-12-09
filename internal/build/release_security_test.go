package build

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/shadowdao/nfsync/internal/lists"
)

// LoadRelease does not check signatures, so a remote release (diff,
// build --previous) must not be able to make CI read local files through a
// list's source override: the same rule as the agent's (D12).
func TestLoadReleaseRemoteRefusesLocalOverride(t *testing.T) {
	local := t.TempDir()
	content := []byte("10.0.0.0/8\n")
	sha := lists.SHA256Hex(content)
	if err := os.WriteFile(filepath.Join(local, "secret.txt"), content, 0o600); err != nil {
		t.Fatal(err)
	}
	manifest := func(src string) string {
		return `{"schema_version":1,"version":1,"environment":"prod","expires":"2030-01-01T00:00:00Z",
"filter":{"policies":[{"name":"p","ports":{"tcp":[22]},"mode":"deny_listed","deny":["l"]}],
"lists":{"l":{"ref":"secret.txt","sha256":"` + sha + `","source":"` + src + `"}}}}`
	}
	for _, src := range []string{local, "file://" + local} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/r/"+ManifestName {
				w.Write([]byte(manifest(src)))
				return
			}
			http.NotFound(w, r)
		}))
		_, err := LoadRelease(context.Background(), srv.URL+"/r/", SourceOptions{})
		srv.Close()
		if err == nil || !strings.Contains(err.Error(), "local paths are only allowed") {
			t.Errorf("source %q: err = %v, want local override refused", src, err)
		}
	}

	// A local release may still use a local override.
	rel := t.TempDir()
	os.WriteFile(filepath.Join(rel, ManifestName), []byte(manifest(local)), 0o644)
	r, err := LoadRelease(context.Background(), rel, SourceOptions{})
	if err != nil || r.Lists["l"].Len() != 1 {
		t.Fatalf("local release: %v", err)
	}
}
