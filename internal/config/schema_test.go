package config

import (
	"bytes"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

var update = flag.Bool("update", false, "regenerate golden files (schema/*.json)")

// TestSchemaFilesUpToDate fails when the committed schema files differ from
// what the Go structs generate. Regenerate with: go test ./internal/config -update
func TestSchemaFilesUpToDate(t *testing.T) {
	for _, tc := range []struct {
		file string
		gen  func() ([]byte, error)
	}{
		{"v1.json", ManifestSchema},
		{"agent-v1.json", AgentConfigSchema},
	} {
		t.Run(tc.file, func(t *testing.T) {
			got, err := tc.gen()
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join("..", "..", "schema", tc.file)
			if *update {
				if err := os.WriteFile(path, got, 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("%v (run: go test ./internal/config -update)", err)
			}
			if !bytes.Equal(got, want) {
				t.Errorf("%s is stale; run: go test ./internal/config -update", path)
			}
		})
	}
}

func compileSchema(t *testing.T, id string, gen func() ([]byte, error)) *jsonschema.Schema {
	t.Helper()
	b, err := gen()
	if err != nil {
		t.Fatal(err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	if err := c.AddResource(id, doc); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile(id)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestSchemaAgreesWithParser checks the generated schemas against the
// testdata documents: what the strict parser accepts the schema accepts,
// and documents with unknown fields are rejected by both.
func TestSchemaAgreesWithParser(t *testing.T) {
	ms := compileSchema(t, ManifestSchemaID, ManifestSchema)
	as := compileSchema(t, AgentConfigSchemaID, AgentConfigSchema)
	for _, tc := range []struct {
		file  string
		s     *jsonschema.Schema
		valid bool
	}{
		{"manifest_valid.json", ms, true},
		{"manifest_proxy.json", ms, true},
		{"manifest_unknown_fields.json", ms, false},
		{"manifest_safe_list.json", ms, false},
		{"manifest_newer_schema.json", ms, false},
		{"agent_valid.json", as, true},
		{"agent_partial.json", as, true},
		{"agent_unknown.json", as, false},
	} {
		t.Run(tc.file, func(t *testing.T) {
			inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(readTestdata(t, tc.file)))
			if err != nil {
				t.Fatal(err)
			}
			err = tc.s.Validate(inst)
			if tc.valid && err != nil {
				t.Errorf("schema rejects valid document: %v", err)
			}
			if !tc.valid && err == nil {
				t.Error("schema accepts invalid document")
			}
		})
	}
}
