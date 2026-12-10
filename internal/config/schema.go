package config

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strconv"

	"github.com/invopop/jsonschema"
)

// Schema IDs. The manifest schema is published at ManifestSchemaID; editors
// pick it up from the manifest's "$schema" field.
const (
	ManifestSchemaID    = "https://github.com/shadowdao/nfsync/schema/v1.json"
	AgentConfigSchemaID = "https://github.com/shadowdao/nfsync/schema/agent-v1.json"
)

// durationPattern matches Go duration strings ("90s", "1h30m", "250ms").
const durationPattern = `^(0|([0-9]+(\.[0-9]+)?(ns|us|µs|ms|s|m|h))+)$`

// portStringPattern matches "443" or "8000-8100". Range limits and order
// are checked by the parser.
const portStringPattern = `^[0-9]{1,5}(-[0-9]{1,5})?$`

// ManifestSchema returns the JSON Schema (draft 2020-12) of the remote
// manifest, generated from the Go structs (spec 4.2). It is committed as
// schema/v1.json.
//
// The schema covers structure (types, required fields, no additional
// properties) and simple value constraints (enums, name patterns, sha256).
// Cross-field rules (referenced lists exist, ports do not overlap, ...) are
// enforced by ValidateManifest only.
func ManifestSchema() ([]byte, error) {
	s := reflectSchema(&Manifest{}, ManifestSchemaID)
	s.Title = "nfsync manifest"
	s.Description = "Remote, signed nfsync configuration (config.json)."

	setProp(s, "schema_version", func(p *jsonschema.Schema) {
		p.Minimum = "1"
		p.Maximum = json.Number(strconv.Itoa(SchemaVersion))
	})
	setProp(s, "version", func(p *jsonschema.Schema) { p.Minimum = "0" })
	setProp(s, "environment", func(p *jsonschema.Schema) { p.MinLength = new(uint64(1)) })

	defs := s.Definitions
	nameSchema := func(p *jsonschema.Schema) { p.Pattern = NamePattern }
	setProp(defs["Filter"], "lists", func(p *jsonschema.Schema) {
		p.PropertyNames = &jsonschema.Schema{Pattern: NamePattern}
	})
	pol := defs["Policy"]
	setProp(pol, "name", nameSchema)
	setProp(pol, "mode", enum(PolicyAllowListed, PolicyDenyListed))
	setProp(pol, "on_failure", enum(FailClosed, FailClosedNew, FailOpen))
	for _, f := range []string{"allow", "deny"} {
		setProp(pol, f, func(p *jsonschema.Schema) { p.Items.Pattern = NamePattern; p.UniqueItems = true })
	}
	rv := defs["Revocation"]
	setProp(rv, "methods", func(p *jsonschema.Schema) {
		enum(RevokeRules, RevokeConntrack, RevokeSockets)(p.Items)
		p.UniqueItems = true
	})
	setProp(rv, "max_kills", func(p *jsonschema.Schema) { p.Minimum = "0" })
	lr := defs["ListRef"]
	setProp(lr, "sha256", func(p *jsonschema.Schema) { p.Pattern = sha256Pattern })
	setProp(lr, "ref", func(p *jsonschema.Schema) { p.MinLength = new(uint64(1)) })

	// Proxy stanza (D18). "http" and "udp" are left out of the listener
	// mode enum: they are rejected (with an explanation) by validation.
	li := defs["Listener"]
	setProp(li, "name", nameSchema)
	setProp(li, "backend", nameSchema)
	setProp(li, "port", func(p *jsonschema.Schema) { p.Minimum = "1"; p.Maximum = "65535" })
	setProp(li, "mode", enum(ProxyModeTCP))
	setProp(li, "on_failure", enum(FailClosed, FailClosedNew, FailOpen))
	setProp(li, "max_connections", func(p *jsonschema.Schema) { p.Minimum = "0" })
	for _, f := range []string{"allow", "deny"} {
		setProp(li, f, func(p *jsonschema.Schema) { p.Items.Pattern = NamePattern; p.UniqueItems = true })
	}
	be := defs["Backend"]
	setProp(be, "name", nameSchema)
	setProp(be, "balance", enum(BalanceRoundRobin, BalanceLeastConn, BalanceSource))
	setProp(be, "servers", func(p *jsonschema.Schema) { p.MinItems = new(uint64(1)) })
	setProp(defs["Server"], "name", nameSchema)
	setProp(defs["Server"], "address", func(p *jsonschema.Schema) { p.MinLength = new(uint64(1)) })
	hc := defs["HealthCheck"]
	for _, f := range []string{"fall", "rise"} {
		setProp(hc, f, func(p *jsonschema.Schema) {
			p.Minimum = "0"
			p.Maximum = json.Number(strconv.Itoa(MaxHealthCheckCount))
		})
	}
	return marshalSchema(s)
}

// AgentConfigSchema returns the JSON Schema of the local agent config file,
// committed as schema/agent-v1.json. Because the file is only one layer of
// the config (flags and environment variables can complete it), top-level
// environment/source/signing and the fields of source are not required by
// the schema; LoadAgentConfig checks them after merging.
func AgentConfigSchema() ([]byte, error) {
	s := reflectSchema(&AgentConfig{}, AgentConfigSchemaID)
	s.Title = "nfsync agent config"
	s.Description = "Local, trusted nfsync agent configuration (/etc/nfsync/agent.json)."
	s.Required = nil
	defs := s.Definitions
	defs["SourceConfig"].Required = nil
	defs["SigningConfig"].Required = nil

	setProp(s, "mode", enum(ModeFilter, ModeProxy))
	setProp(s, "backend", enum(BackendNftables, BackendIptables))
	setProp(s, "default_inbound", enum(InboundDrop, InboundAccept))
	setProp(s, "table_name", func(p *jsonschema.Schema) { p.Pattern = NamePattern })
	setProp(s, "allowlist_shrink_percent", percent)
	setProp(defs["RevocationConfig"], "max_conntrack_percent", percent)
	setProp(defs["RevocationConfig"], "methods", func(p *jsonschema.Schema) {
		enum(RevokeRules, RevokeConntrack, RevokeSockets, RevokeProxy)(p.Items)
		p.UniqueItems = true
	})
	setProp(defs["SourceConfig"], "type", enum(SourceFile, SourceHTTP, SourceS3, SourceConsul))
	setProp(defs["TriggerConfig"], "type", enum(TriggerStatic, TriggerPull, TriggerWatch))
	setProp(defs["TriggerConfig"], "jitter_percent", percent)
	setProp(defs["SafeEntry"], "name", func(p *jsonschema.Schema) { p.Pattern = NamePattern })
	setProp(defs["SafeEntry"], "proto", enum("", "tcp", "udp"))
	setProp(defs["SafeEntry"], "sources", func(p *jsonschema.Schema) { p.MinItems = new(uint64(1)) })
	setProp(defs["PublicKey"], "key_id", func(p *jsonschema.Schema) { p.MinLength = new(uint64(1)) })
	pc := defs["ProxyConfig"]
	for _, f := range []string{"handoff_dir", "status_dir"} {
		setProp(pc, f, func(p *jsonschema.Schema) { p.Pattern = "^/" })
	}
	setProp(pc, "max_connections", func(p *jsonschema.Schema) { p.Minimum = "0" })
	setProp(pc, "log_connections", enum(ProxyLogAll, ProxyLogDenied, ProxyLogNone))
	setProp(pc, "log_rate", func(p *jsonschema.Schema) { p.Minimum = "1" })
	return marshalSchema(s)
}

func reflectSchema(v any, id string) *jsonschema.Schema {
	r := &jsonschema.Reflector{
		ExpandedStruct: true,
		Mapper:         mapType,
	}
	s := r.Reflect(v)
	s.ID = jsonschema.ID(id)
	return s
}

// mapType supplies schemas for the types with custom JSON encodings.
func mapType(t reflect.Type) *jsonschema.Schema {
	switch t {
	case durationType:
		return &jsonschema.Schema{
			Type:        "string",
			Pattern:     durationPattern,
			Description: `Go duration, e.g. "30s", "24h".`,
		}
	case portRangeType:
		return &jsonschema.Schema{
			Description: `Port (1-65535) or inclusive range "from-to".`,
			OneOf: []*jsonschema.Schema{
				{Type: "integer", Minimum: "1", Maximum: "65535"},
				{Type: "string", Pattern: portStringPattern},
			},
		}
	}
	return nil
}

func setProp(s *jsonschema.Schema, name string, f func(*jsonschema.Schema)) {
	p, ok := s.Properties.Get(name)
	if !ok {
		panic(fmt.Sprintf("schema: no property %q", name))
	}
	f(p)
}

func enum(vals ...string) func(*jsonschema.Schema) {
	return func(p *jsonschema.Schema) {
		p.Enum = nil
		for _, v := range vals {
			p.Enum = append(p.Enum, v)
		}
	}
}

func percent(p *jsonschema.Schema) {
	p.Minimum = "0"
	p.Maximum = "100"
}

func marshalSchema(s *jsonschema.Schema) ([]byte, error) {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}
