package build

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/shadowdao/nfsync/internal/config"
)

// Proxy diff kinds.
const (
	ProxyKindListener = "listener"
	ProxyKindBackend  = "backend"
	ProxyKindTimeouts = "timeouts"
	// ProxyKindSettings covers the stanza's own scalar fields
	// (resolve_interval).
	ProxyKindSettings = "settings"
)

// ProxyDiff is the change of one proxy listener or backend (matched by
// name), of the proxy timeouts, or of the stanza settings. Field values are
// compact JSON.
type ProxyDiff struct {
	Kind    string        `json:"kind"`
	Name    string        `json:"name,omitempty"`
	Status  string        `json:"status"`
	Changes []FieldChange `json:"changes,omitempty"`
}

// diffProxy compares the proxy stanzas of old and new (either may be nil),
// listeners first, then backends, then timeouts and settings; each sorted
// by name.
func diffProxy(old, new *Release) []ProxyDiff {
	op, np := proxyOf(old), proxyOf(new)
	var out []ProxyDiff
	out = append(out, diffNamed(ProxyKindListener, listenersByName(op), listenersByName(np))...)
	out = append(out, diffNamed(ProxyKindBackend, backendsByName(op), backendsByName(np))...)
	var ot, nt *config.ProxyTimeouts
	if op != nil {
		ot = op.Timeouts
	}
	if np != nil {
		nt = np.Timeouts
	}
	if ch := objectFields(ot, nt); len(ch) > 0 {
		out = append(out, ProxyDiff{Kind: ProxyKindTimeouts, Status: StatusChanged, Changes: ch})
	}
	if ch := objectFields(settingsOf(op), settingsOf(np)); len(ch) > 0 {
		out = append(out, ProxyDiff{Kind: ProxyKindSettings, Status: StatusChanged, Changes: ch})
	}
	return out
}

// proxySettings are the proxy stanza's fields that are neither lists of
// named items nor timeouts.
type proxySettings struct {
	ResolveInterval *config.Duration `json:"resolve_interval,omitempty"`
}

func settingsOf(p *config.Proxy) proxySettings {
	if p == nil {
		return proxySettings{}
	}
	return proxySettings{ResolveInterval: p.ResolveInterval}
}

func proxyOf(r *Release) *config.Proxy {
	if r == nil {
		return nil
	}
	return r.Manifest.Proxy
}

func listenersByName(p *config.Proxy) map[string]any {
	out := map[string]any{}
	if p != nil {
		for _, l := range p.Listeners {
			out[l.Name] = l
		}
	}
	return out
}

func backendsByName(p *config.Proxy) map[string]any {
	out := map[string]any{}
	if p != nil {
		for _, b := range p.Backends {
			out[b.Name] = b
		}
	}
	return out
}

func diffNamed(kind string, old, new map[string]any) []ProxyDiff {
	names := map[string]bool{}
	for n := range old {
		names[n] = true
	}
	for n := range new {
		names[n] = true
	}
	var out []ProxyDiff
	for _, name := range sortedKeys(names) {
		o, inOld := old[name]
		n, inNew := new[name]
		d := ProxyDiff{Kind: kind, Name: name}
		switch {
		case !inOld:
			d.Status, d.Changes = StatusAdded, objectFields(nil, n)
		case !inNew:
			d.Status, d.Changes = StatusRemoved, objectFields(o, nil)
		default:
			d.Status, d.Changes = StatusChanged, objectFields(o, n)
			if len(d.Changes) == 0 {
				continue
			}
		}
		out = append(out, d)
	}
	return out
}

// objectFields compares the JSON fields of two objects (either may be nil),
// except "name", in sorted order.
func objectFields(a, b any) []FieldChange {
	af, bf := jsonFields(a), jsonFields(b)
	keys := map[string]bool{}
	for k := range af {
		keys[k] = true
	}
	for k := range bf {
		keys[k] = true
	}
	delete(keys, "name")
	var out []FieldChange
	for _, k := range sortedKeys(keys) {
		if af[k] != bf[k] {
			out = append(out, FieldChange{Field: k, Old: af[k], New: bf[k]})
		}
	}
	return out
}

func jsonFields(v any) map[string]string {
	out := map[string]string{}
	if v == nil {
		return out
	}
	if p, ok := v.(*config.ProxyTimeouts); ok && p == nil {
		return out
	}
	b, err := json.Marshal(v)
	if err != nil {
		return out
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		return out
	}
	for k, raw := range m {
		out[k] = string(raw)
	}
	return out
}

func (p ProxyDiff) label() string {
	if p.Name == "" {
		return p.Kind
	}
	return p.Kind + " " + p.Name
}

func writeProxyText(b *strings.Builder, ds []ProxyDiff) {
	if len(ds) == 0 {
		return
	}
	b.WriteString("\nProxy:\n")
	for _, d := range ds {
		fmt.Fprintf(b, "  %s %s\n", d.Status, d.label())
		for _, c := range d.Changes {
			fmt.Fprintf(b, "      %s: %s\n", c.Field, fieldChangeText(c))
		}
	}
}

func writeProxyMarkdown(b *strings.Builder, ds []ProxyDiff) {
	if len(ds) == 0 {
		return
	}
	b.WriteString("\n#### Proxy\n\n| Item | Change | Field | Old | New |\n|---|---|---|---|---|\n")
	for _, d := range ds {
		for i, c := range d.Changes {
			item, status := mdCode(d.label()), d.Status
			if i > 0 {
				item, status = "", ""
			}
			fmt.Fprintf(b, "| %s | %s | %s | %s | %s |\n", item, status, c.Field, mdCode(c.Old), mdCode(c.New))
		}
	}
}
