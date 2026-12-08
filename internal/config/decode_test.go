package config

import (
	"errors"
	"strings"
	"testing"
)

func TestDecodeStrictJSONC(t *testing.T) {
	type doc struct {
		Name     string   `json:"name"`
		Policies []Policy `json:"policies,omitempty"`
	}
	var d doc
	err := DecodeStrictJSONC([]byte(`{
	  // comment
	  "name": "x",
	  "policies": [{"name": "a", "ports": {"tcp": [22]}, "mode": "deny_listed",},],
	}`), &d)
	if err != nil || d.Name != "x" || len(d.Policies) != 1 || d.Policies[0].Ports.TCP[0].From != 22 {
		t.Fatalf("%+v %v", d, err)
	}
	err = DecodeStrictJSONC([]byte(`{"policies":[{"name":"a","ports":{"tcp":[0]},"mode":"x","extra":1}]}`), &d)
	for _, want := range []string{"name: required field missing", "policies[0].ports.tcp[0]: invalid port", "policies[0].extra: unknown field"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error %v does not contain %q", err, want)
		}
	}
	if !errors.Is(err, ErrUnknownField) {
		t.Error("ErrUnknownField not wrapped")
	}
	if err := DecodeStrictJSONC([]byte(`{}`), d); err == nil {
		t.Error("non-pointer accepted")
	}
}
