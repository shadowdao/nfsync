package cmdenv

import (
	"slices"
	"testing"
)

func TestFilterDropsSourceCredentials(t *testing.T) {
	in := []string{"PATH=/usr/bin", "CONSUL_HTTP_TOKEN=s3cr3t", "AWS_SECRET_ACCESS_KEY=x", "AWS_SESSION_TOKEN=y",
		"AWS_REGION=eu-west-1", "CONSUL_HTTP_AUTH=u:p", "HOME=/root"}
	got := filter(in, "NFSYNC_X=1")
	want := []string{"PATH=/usr/bin", "AWS_REGION=eu-west-1", "HOME=/root", "NFSYNC_X=1"}
	if !slices.Equal(got, want) {
		t.Fatalf("filter = %v, want %v", got, want)
	}
}

func TestEnvAppendsExtra(t *testing.T) {
	t.Setenv("CONSUL_HTTP_TOKEN", "s3cr3t")
	env := Env("A=b")
	if slices.Contains(env, "CONSUL_HTTP_TOKEN=s3cr3t") {
		t.Fatal("Env kept CONSUL_HTTP_TOKEN")
	}
	if env[len(env)-1] != "A=b" {
		t.Fatalf("extra not appended: %v", env[len(env)-1])
	}
}
