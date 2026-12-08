package config

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestStripJSONC(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    any // decoded result after stripping
		wantErr string
	}{
		{name: "plain", in: `{"a":1}`, want: map[string]any{"a": 1.0}},
		{name: "line comment", in: "{\"a\":1 // one\n}", want: map[string]any{"a": 1.0}},
		{name: "block comment", in: `{/* x */"a":/* y */1}`, want: map[string]any{"a": 1.0}},
		{name: "comment markers inside strings kept", in: `{"u":"http://x/*y*/","c":"// not a comment"}`,
			want: map[string]any{"u": "http://x/*y*/", "c": "// not a comment"}},
		{name: "escaped quote in string", in: `{"q":"a\"//b", "r":"\\"} // c`, want: map[string]any{"q": `a"//b`, "r": `\`}},
		{name: "trailing commas", in: `{"a":[1,2,],"b":{"c":1,},}`, want: map[string]any{"a": []any{1.0, 2.0}, "b": map[string]any{"c": 1.0}}},
		{name: "trailing comma before comment", in: "{\"a\":[1, // c\n /* d */ ]}", want: map[string]any{"a": []any{1.0}}},
		{name: "comma inside string not removed", in: `{"a":",]"}`, want: map[string]any{"a": ",]"}},
		{name: "comment at EOF without newline", in: `{"a":1}// end`, want: map[string]any{"a": 1.0}},
		{name: "unterminated block", in: `{"a":1} /* oops`, wantErr: "line 1, column 9: unterminated /* comment"},
		{name: "unterminated string", in: "{\"a\n\":1}", wantErr: "unterminated string"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out, err := StripJSONC([]byte(tc.in))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(out) != len(tc.in) || strings.Count(string(out), "\n") != strings.Count(tc.in, "\n") {
				t.Errorf("offsets not preserved: %q", out)
			}
			var got any
			if err := json.Unmarshal(out, &got); err != nil {
				t.Fatalf("stripped output is not JSON: %v\n%s", err, out)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %#v, want %#v", got, tc.want)
			}
		})
	}
}
