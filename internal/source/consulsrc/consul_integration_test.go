//go:build consulintegration

// Integration tests against a real Consul agent (dev mode, ACLs enabled).
// Run via test/consul/run.sh (`make consul-integration`), or directly with:
//
//	NFSYNC_CONSUL_ADDR=127.0.0.1:8500 NFSYNC_CONSUL_MGMT_TOKEN=... \
//	go test -tags consulintegration ./internal/source/consulsrc/... ./internal/build/...
//
// The tests use keys under nfsync-it/<test>-<time>/.
package consulsrc_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/source"
	"github.com/shadowdao/nfsync/internal/source/consulsrc"
	"github.com/shadowdao/nfsync/internal/source/consulsrc/consultest"
	"github.com/shadowdao/nfsync/internal/trigger"
)

type realKV struct {
	t      *testing.T
	addr   string
	prefix string
	write  string // token with write on prefix
	read   string // token with read on prefix
}

func newRealKV(t *testing.T) *realKV {
	addr, mgmt := consultest.RealAddr(t)
	prefix := fmt.Sprintf("nfsync-it/%s-%d/", strings.ToLower(t.Name()), time.Now().UnixNano())
	kv := &realKV{t: t, addr: addr, prefix: prefix}
	if mgmt != "" {
		kv.write = consultest.CreateToken(t, addr, mgmt, "nfsync-it-ci", fmt.Sprintf(`key_prefix %q { policy = "write" }`, prefix))
		kv.read = consultest.CreateToken(t, addr, mgmt, "nfsync-it-agent", fmt.Sprintf(`key_prefix %q { policy = "read" }`, prefix))
	}
	return kv
}

func (kv *realKV) put(rel string, value []byte) uint64 {
	kv.t.Helper()
	req, _ := http.NewRequest(http.MethodPut, "http://"+kv.addr+"/v1/kv/"+kv.prefix+rel, strings.NewReader(string(value)))
	req.Header.Set("X-Consul-Token", kv.write)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		kv.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || strings.TrimSpace(string(b)) != "true" {
		kv.t.Fatalf("PUT %s: %s %s", rel, resp.Status, b)
	}
	return kv.modifyIndex(rel)
}

// modifyIndex reads the key's ModifyIndex from the JSON (non-raw) API.
func (kv *realKV) modifyIndex(rel string) uint64 {
	kv.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, "http://"+kv.addr+"/v1/kv/"+kv.prefix+rel, nil)
	req.Header.Set("X-Consul-Token", kv.write)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		kv.t.Fatal(err)
	}
	defer resp.Body.Close()
	var ents []struct{ ModifyIndex uint64 }
	if err := json.NewDecoder(resp.Body).Decode(&ents); err != nil || len(ents) != 1 {
		kv.t.Fatalf("GET %s: %v %v", rel, ents, err)
	}
	return ents[0].ModifyIndex
}

func (kv *realKV) source(token string) *consulsrc.Source {
	kv.t.Helper()
	s, err := consulsrc.New("consul://"+kv.addr+"/"+kv.prefix, consulsrc.Options{Token: token, Timeout: 10 * time.Second})
	if err != nil {
		kv.t.Fatal(err)
	}
	return s
}

func TestRealFetch(t *testing.T) {
	kv := newRealKV(t)
	ctx := context.Background()
	mi := kv.put("config.json", []byte(`{"v":1}`))
	s := kv.source(kv.read)

	data, etag, changed, err := s.Fetch(ctx, "config.json", "")
	if err != nil || !changed || string(data) != `{"v":1}` {
		t.Fatalf("Fetch = %q %v %v", data, changed, err)
	}
	// X-Consul-Index of a single-key read is the key's ModifyIndex.
	if etag != strconv.FormatUint(mi, 10) {
		t.Fatalf("etag %s, ModifyIndex %d", etag, mi)
	}
	kv.put("other", []byte("x"))
	if _, _, changed, err := s.Fetch(ctx, "config.json", etag); err != nil || changed {
		t.Fatalf("unchanged key reported changed=%v err=%v", changed, err)
	}
	if _, _, _, err := s.Fetch(ctx, "missing", ""); !errors.Is(err, source.ErrNotFound) {
		t.Fatalf("missing key: %v", err)
	}
	if kv.read != "" {
		// Anonymous (default deny) and other prefixes are refused.
		if _, _, _, err := kv.source("").Fetch(ctx, "config.json", ""); err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Fatalf("anonymous read: %v", err)
		}
	}
}

func TestRealWatch(t *testing.T) {
	kv := newRealKV(t)
	ctx := context.Background()
	mi := kv.put("config.json", []byte(`{"v":1}`))
	s := kv.source(kv.read)

	idx, err := s.Watch(ctx, "config.json", "")
	if err != nil || idx != strconv.FormatUint(mi, 10) {
		t.Fatalf("Watch(\"\") = %s %v, want %d", idx, err, mi)
	}
	// Another key under the prefix changing does not wake the query
	// (within the 3s deadline -> ~1.8s wait it returns the same index).
	go func() { time.Sleep(300 * time.Millisecond); kv.put("unrelated", []byte("x")) }()
	wctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	got, err := s.Watch(wctx, "config.json", idx)
	cancel()
	if err != nil || got != idx {
		t.Fatalf("watch with no change = %s %v, want %s", got, err, idx)
	}
	// A change wakes it promptly with the new ModifyIndex.
	go func() { time.Sleep(300 * time.Millisecond); kv.put("config.json", []byte(`{"v":2}`)) }()
	start := time.Now()
	wctx, cancel = context.WithTimeout(ctx, 30*time.Second)
	got, err = s.Watch(wctx, "config.json", idx)
	cancel()
	if err != nil || time.Since(start) > 3*time.Second {
		t.Fatalf("watch after change: %s %v after %v", got, err, time.Since(start))
	}
	if mi2 := kv.modifyIndex("config.json"); got != strconv.FormatUint(mi2, 10) {
		t.Fatalf("index %s, want %d", got, mi2)
	}
}

// TestRealWatchTriggerWakes: the watch trigger reconciles within about a
// second of a manifest update, and counts quiet waits as contact.
func TestRealWatchTriggerWakes(t *testing.T) {
	kv := newRealKV(t)
	kv.put("config.json", []byte(`{"v":1}`))
	s := kv.source(kv.read)

	var mu sync.Mutex
	var runs []time.Time
	var seen []string
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		trigger.Watch(ctx, s, "config.json", time.Minute, func(ctx context.Context) {
			data, _, _, err := s.Fetch(ctx, "config.json", "")
			mu.Lock()
			defer mu.Unlock()
			runs = append(runs, time.Now())
			if err == nil {
				seen = append(seen, string(data))
			}
		}, trigger.WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))))
	}()
	count := func() int { mu.Lock(); defer mu.Unlock(); return len(runs) }
	waitUntil(t, 5*time.Second, func() bool { return count() == 1 })
	time.Sleep(500 * time.Millisecond)

	for v := 2; v <= 3; v++ {
		before := count()
		updated := time.Now()
		kv.put("config.json", []byte(fmt.Sprintf(`{"v":%d}`, v)))
		waitUntil(t, 5*time.Second, func() bool { return count() > before })
		mu.Lock()
		lag := runs[len(runs)-1].Sub(updated)
		last := seen[len(seen)-1]
		mu.Unlock()
		t.Logf("update %d: reconcile %v after the write", v, lag)
		if lag > 1500*time.Millisecond {
			t.Errorf("update %d: reconcile %v after the write, want ~1s at most", v, lag)
		}
		if last != fmt.Sprintf(`{"v":%d}`, v) {
			t.Errorf("reconcile saw %s", last)
		}
		time.Sleep(1200 * time.Millisecond) // past the 1s rate limit
	}
	cancel()
	<-done
}

func waitUntil(t *testing.T, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("timed out")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
