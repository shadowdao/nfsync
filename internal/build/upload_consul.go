package build

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"

	"github.com/shadowdao/nfsync/internal/source/consulsrc"
)

// PairUploader is implemented by uploaders that can write the signature and
// the manifest in one atomic step, so an agent never reads one without the
// other. Publish uses it instead of two Puts when the destination has it.
type PairUploader interface {
	// PutPair writes both objects atomically.
	PutPair(ctx context.Context, sigPath string, sig []byte, manifestPath string, manifest []byte) error
}

// ConsulUploader writes objects as Consul KV values under a key prefix:
// lists with PUT /v1/kv/<key>, and the signature and manifest together in
// one transaction (PUT /v1/txn) with check-and-set on the manifest key.
// The CAS index is the manifest's ModifyIndex seen by Same, so a manifest
// written by a concurrent publisher in between makes the publish fail
// instead of being overwritten. Values are limited by the server's
// kv_max_value_size (512 KiB by default).
type ConsulUploader struct {
	c *consulsrc.Client

	mu sync.Mutex
	// seen records the ModifyIndex (0: missing) of keys checked by Same.
	seen map[string]uint64
}

// NewConsulUploader returns an uploader for "consul://host:port/prefix/" or
// "consul+https://...". The ACL token (needs write on the prefix) comes from
// o.ConsulTokenFile, CONSUL_HTTP_TOKEN_FILE or CONSUL_HTTP_TOKEN.
func NewConsulUploader(dest string, o SourceOptions) (*ConsulUploader, error) {
	co := consulsrc.Options{TokenFile: o.ConsulTokenFile, CAFile: o.ConsulCAFile, Datacenter: o.ConsulDatacenter,
		Timeout: o.Timeout, UserAgent: o.UserAgent}
	co.FromEnv(os.Getenv)
	c, err := consulsrc.NewClient(dest, co)
	if err != nil {
		return nil, err
	}
	return &ConsulUploader{c: c, seen: map[string]uint64{}}, nil
}

// Location implements Uploader.
func (u *ConsulUploader) Location() string { return u.c.Location() }

func (u *ConsulUploader) ctx(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, u.c.Timeout())
}

// Same implements Uploader by reading the value and comparing bytes.
func (u *ConsulUploader) Same(ctx context.Context, p string, data []byte) (bool, error) {
	key, err := u.c.Key(p)
	if err != nil {
		return false, err
	}
	ctx, cancel := u.ctx(ctx)
	defer cancel()
	r, err := u.c.Do(ctx, http.MethodGet, "/v1/kv/"+key, url.Values{"raw": {""}}, nil, int64(len(data))+consulsrc.DefaultKVMaxValueSize)
	if err != nil {
		return false, err
	}
	switch r.Status {
	case http.StatusNotFound:
		u.remember(key, 0)
		return false, nil
	case http.StatusOK:
		u.remember(key, r.Index)
		return bytes.Equal(r.Body, data), nil
	}
	return false, consulsrc.StatusError("GET", key, r)
}

func (u *ConsulUploader) remember(key string, idx uint64) {
	u.mu.Lock()
	u.seen[key] = idx
	u.mu.Unlock()
}

func (u *ConsulUploader) casIndex(key string) (uint64, bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	idx, ok := u.seen[key]
	return idx, ok
}

// Put implements Uploader with PUT /v1/kv/<key>. The manifest is written
// with ?cas= when Same has seen it.
func (u *ConsulUploader) Put(ctx context.Context, p string, data []byte, kind ObjectKind) error {
	key, err := u.c.Key(p)
	if err != nil {
		return err
	}
	q := url.Values{}
	if kind == KindManifest {
		if idx, ok := u.casIndex(key); ok {
			q.Set("cas", fmt.Sprint(idx))
		}
	}
	ctx, cancel := u.ctx(ctx)
	defer cancel()
	r, err := u.c.Do(ctx, http.MethodPut, "/v1/kv/"+key, q, data, 4096)
	if err != nil {
		return err
	}
	if r.Status != http.StatusOK {
		return consulsrc.StatusError("PUT", key, r)
	}
	switch strings.TrimSpace(string(r.Body)) {
	case "true":
		return nil
	case "false":
		if q.Has("cas") {
			return fmt.Errorf("consul PUT %s: %w", key, errConcurrentPublish)
		}
	}
	return fmt.Errorf("consul PUT %s: unexpected answer %q", key, r.Body)
}

var errConcurrentPublish = fmt.Errorf("the manifest changed since this publish read it (another publisher?); nothing was overwritten, re-run publish")

type txnKV struct {
	Verb  string
	Key   string
	Value string
	Index uint64 `json:",omitempty"`
}

// PutPair implements PairUploader with one transaction: set the signature,
// cas the manifest (plain set when Same was not called for it).
func (u *ConsulUploader) PutPair(ctx context.Context, sigPath string, sig []byte, manifestPath string, manifest []byte) error {
	sigKey, err := u.c.Key(sigPath)
	if err != nil {
		return err
	}
	manKey, err := u.c.Key(manifestPath)
	if err != nil {
		return err
	}
	man := txnKV{Verb: "set", Key: manKey, Value: base64.StdEncoding.EncodeToString(manifest)}
	if idx, ok := u.casIndex(manKey); ok {
		man.Verb, man.Index = "cas", idx
	}
	ops := []map[string]txnKV{
		{"KV": {Verb: "set", Key: sigKey, Value: base64.StdEncoding.EncodeToString(sig)}},
		{"KV": man},
	}
	body, err := json.Marshal(ops)
	if err != nil {
		return err
	}
	ctx, cancel := u.ctx(ctx)
	defer cancel()
	r, err := u.c.Do(ctx, http.MethodPut, "/v1/txn", nil, body, 1<<20)
	if err != nil {
		return err
	}
	switch r.Status {
	case http.StatusOK:
		return nil
	case http.StatusConflict:
		var resp struct {
			Errors []struct {
				OpIndex int
				What    string
			}
		}
		_ = json.Unmarshal(r.Body, &resp)
		for _, e := range resp.Errors {
			if e.OpIndex == 1 && man.Verb == "cas" {
				return fmt.Errorf("consul txn %s + %s: %w", sigKey, manKey, errConcurrentPublish)
			}
		}
		return fmt.Errorf("consul txn %s + %s: rolled back: %s", sigKey, manKey, strings.TrimSpace(string(r.Body)))
	}
	return consulsrc.StatusError("txn", sigKey+" + "+manKey, r)
}

var (
	_ Uploader     = (*ConsulUploader)(nil)
	_ PairUploader = (*ConsulUploader)(nil)
)
