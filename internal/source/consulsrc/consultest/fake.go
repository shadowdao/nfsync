// Package consultest is an in-memory emulation of the parts of the Consul
// HTTP API nfsync uses (KV get/put with raw, blocking queries, cas, txn,
// ACL tokens, the value size limit), for tests without a Consul server.
package consultest

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"time"
)

type entry struct {
	value       []byte
	createIndex uint64
	modifyIndex uint64
}

// Server is a fake Consul agent. Configure the exported fields before the
// first request; use the methods afterwards.
type Server struct {
	*httptest.Server

	// ReadToken and WriteToken, when set, are required (X-Consul-Token) for
	// reads and writes; a write token also allows reads.
	ReadToken, WriteToken string
	// MaxValueSize is kv_max_value_size. Default 512 KiB.
	MaxValueSize int
	// Datacenter, when set, is the only accepted ?dc= value besides "".
	Datacenter string

	mu      sync.Mutex
	kv      map[string]*entry
	index   uint64 // raft index
	changed chan struct{}
	// indexOverride, when non-nil, replaces X-Consul-Index on GETs.
	indexOverride *uint64
	spurious      bool
	noLeader      bool
	requests      []string
}

// NoLeader makes KV reads without ?stale fail like a cluster that has lost
// its leader (HTTP 500 "No cluster leader"); stale reads still answer.
func (s *Server) NoLeader(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.noLeader = on
}

// New starts a fake Consul server (http).
func New() *Server {
	s := &Server{MaxValueSize: 512 << 10, kv: map[string]*entry{}, index: 100, changed: make(chan struct{})}
	s.Server = httptest.NewServer(http.HandlerFunc(s.handle))
	return s
}

// NewTLS starts a fake Consul server over https (s.Certificate() is the CA).
func NewTLS() *Server {
	s := &Server{MaxValueSize: 512 << 10, kv: map[string]*entry{}, index: 100, changed: make(chan struct{})}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(s.handle))
	return s
}

// Addr is host:port of the server.
func (s *Server) Addr() string {
	return strings.TrimPrefix(strings.TrimPrefix(s.URL, "http://"), "https://")
}

// Set writes key directly (as another client would) and wakes blocking
// queries. It returns the new ModifyIndex.
func (s *Server) Set(key string, value []byte) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.setLocked(key, value)
}

func (s *Server) setLocked(key string, value []byte) uint64 {
	s.index++
	e := s.kv[key]
	if e == nil {
		e = &entry{createIndex: s.index}
		s.kv[key] = e
	}
	e.value = append([]byte(nil), value...)
	e.modifyIndex = s.index
	close(s.changed)
	s.changed = make(chan struct{})
	return s.index
}

// Get returns a key's value and ModifyIndex.
func (s *Server) Get(key string) ([]byte, uint64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e := s.kv[key]
	if e == nil {
		return nil, 0, false
	}
	return append([]byte(nil), e.value...), e.modifyIndex, true
}

// Keys returns the number of keys.
func (s *Server) Keys() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.kv)
}

// OverrideIndex makes GETs report idx as X-Consul-Index (nil restores).
// It wakes blocking queries.
func (s *Server) OverrideIndex(idx *uint64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.indexOverride = idx
	close(s.changed)
	s.changed = make(chan struct{})
}

// Spurious makes blocking queries return at once without a change.
func (s *Server) Spurious(on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.spurious = on
}

// Requests returns "METHOD /path?query" of every request so far.
func (s *Server) Requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.requests...)
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.requests = append(s.requests, r.Method+" "+r.URL.RequestURI())
	s.mu.Unlock()
	q := r.URL.Query()
	if dc := q.Get("dc"); dc != "" && dc != s.Datacenter {
		http.Error(w, "No path to datacenter", http.StatusInternalServerError)
		return
	}
	write := r.Method != http.MethodGet
	if !s.allowed(r.Header.Get("X-Consul-Token"), write) {
		http.Error(w, "Permission denied: token lacks permission", http.StatusForbidden)
		return
	}
	switch {
	case r.URL.Path == "/v1/txn" && r.Method == http.MethodPut:
		s.txn(w, r)
	case strings.HasPrefix(r.URL.Path, "/v1/kv/") && r.Method == http.MethodGet:
		s.mu.Lock()
		noLeader := s.noLeader
		s.mu.Unlock()
		if _, stale := q["stale"]; noLeader && !stale {
			http.Error(w, "No cluster leader", http.StatusInternalServerError)
			return
		}
		s.get(w, r, strings.TrimPrefix(r.URL.Path, "/v1/kv/"))
	case strings.HasPrefix(r.URL.Path, "/v1/kv/") && r.Method == http.MethodPut:
		s.put(w, r, strings.TrimPrefix(r.URL.Path, "/v1/kv/"))
	default:
		http.Error(w, "not emulated", http.StatusMethodNotAllowed)
	}
}

func (s *Server) allowed(tok string, write bool) bool {
	if s.ReadToken == "" && s.WriteToken == "" {
		return true
	}
	if s.WriteToken != "" && tok == s.WriteToken {
		return true
	}
	return !write && s.ReadToken != "" && tok == s.ReadToken
}

// indexLocked is the index a GET of key reports: the key's ModifyIndex, or
// the raft index for a missing key (Consul reports the KV table index).
func (s *Server) indexLocked(key string) uint64 {
	if s.indexOverride != nil {
		return *s.indexOverride
	}
	if e := s.kv[key]; e != nil {
		return e.modifyIndex
	}
	return s.index
}

func (s *Server) get(w http.ResponseWriter, r *http.Request, key string) {
	q := r.URL.Query()
	if v := q.Get("index"); v != "" {
		min, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			http.Error(w, "Invalid index", http.StatusBadRequest)
			return
		}
		wait := 5 * time.Minute
		if ws := q.Get("wait"); ws != "" {
			if wait, err = time.ParseDuration(ws); err != nil {
				http.Error(w, "Invalid wait time", http.StatusBadRequest)
				return
			}
		}
		timeout := time.NewTimer(wait)
		defer timeout.Stop()
		for {
			s.mu.Lock()
			idx, ch, spurious := s.indexLocked(key), s.changed, s.spurious
			s.mu.Unlock()
			if min == 0 || idx > min || spurious {
				break
			}
			select {
			case <-ch:
				continue
			case <-timeout.C:
			case <-r.Context().Done():
				return
			}
			break
		}
	}
	s.mu.Lock()
	idx := s.indexLocked(key)
	e := s.kv[key]
	var val []byte
	var ci, mi uint64
	if e != nil {
		val, ci, mi = append([]byte(nil), e.value...), e.createIndex, e.modifyIndex
	}
	s.mu.Unlock()
	w.Header().Set("X-Consul-Index", strconv.FormatUint(idx, 10))
	if e == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if _, raw := q["raw"]; raw {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(val)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode([]map[string]any{{
		"Key": key, "Value": base64.StdEncoding.EncodeToString(val), "Flags": 0,
		"CreateIndex": ci, "ModifyIndex": mi, "LockIndex": 0,
	}})
}

func (s *Server) put(w http.ResponseWriter, r *http.Request, key string) {
	body, err := io.ReadAll(io.LimitReader(r.Body, int64(s.MaxValueSize)+1))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if len(body) > s.MaxValueSize {
		http.Error(w, fmt.Sprintf("Value exceeds %d byte limit", s.MaxValueSize), http.StatusRequestEntityTooLarge)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := r.URL.Query()["cas"]; ok {
		want, err := strconv.ParseUint(v[0], 10, 64)
		if err != nil {
			http.Error(w, "Invalid cas index", http.StatusBadRequest)
			return
		}
		if !s.casOKLocked(key, want) {
			io.WriteString(w, "false")
			return
		}
	}
	s.setLocked(key, body)
	io.WriteString(w, "true")
}

func (s *Server) casOKLocked(key string, want uint64) bool {
	e := s.kv[key]
	if want == 0 {
		return e == nil
	}
	return e != nil && e.modifyIndex == want
}

type txnOp struct {
	KV *struct {
		Verb  string
		Key   string
		Value string
		Index uint64
	}
}

func (s *Server) txn(w http.ResponseWriter, r *http.Request) {
	var ops []txnOp
	if err := json.NewDecoder(io.LimitReader(r.Body, int64(s.MaxValueSize)*2)).Decode(&ops); err != nil {
		http.Error(w, "Failed to parse body: "+err.Error(), http.StatusBadRequest)
		return
	}
	type txnErr struct {
		OpIndex int
		What    string
	}
	var errs []txnErr
	vals := make([][]byte, len(ops))
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, op := range ops {
		if op.KV == nil {
			errs = append(errs, txnErr{i, "only KV operations are emulated"})
			continue
		}
		v, err := base64.StdEncoding.DecodeString(op.KV.Value)
		if err != nil {
			errs = append(errs, txnErr{i, "bad base64 value"})
			continue
		}
		if len(v) > s.MaxValueSize {
			w.Header().Set("Content-Type", "text/plain")
			http.Error(w, fmt.Sprintf("Value for key %q is too large (%d > %d bytes)", op.KV.Key, len(v), s.MaxValueSize), http.StatusRequestEntityTooLarge)
			return
		}
		vals[i] = v
		switch op.KV.Verb {
		case "set":
		case "cas":
			if !s.casOKLocked(op.KV.Key, op.KV.Index) {
				errs = append(errs, txnErr{i, fmt.Sprintf("failed to set key %q, index is stale", op.KV.Key)})
			}
		default:
			errs = append(errs, txnErr{i, "verb not emulated: " + op.KV.Verb})
		}
	}
	w.Header().Set("Content-Type", "application/json")
	if len(errs) > 0 {
		w.WriteHeader(http.StatusConflict)
		json.NewEncoder(w).Encode(map[string]any{"Results": nil, "Errors": errs})
		return
	}
	var results []map[string]any
	for i, op := range ops {
		idx := s.setLocked(op.KV.Key, vals[i])
		results = append(results, map[string]any{"KV": map[string]any{"Key": op.KV.Key, "ModifyIndex": idx}})
	}
	json.NewEncoder(w).Encode(map[string]any{"Results": results, "Errors": nil})
}
