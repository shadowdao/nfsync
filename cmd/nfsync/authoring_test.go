package main

import (
	"flag"
	"fmt"
	"testing"
)

func TestParseInterspersed(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	out := fs.String("out", "", "")
	dry := fs.Bool("dry-run", false, "")
	pos := parseInterspersed(fs, []string{"proj", "--out", "rel", "other", "--dry-run", "--", "--literal"})
	if *out != "rel" || !*dry || fmt.Sprint(pos) != "[proj other --literal]" {
		t.Fatalf("out=%q dry=%v pos=%q", *out, *dry, pos)
	}
}
