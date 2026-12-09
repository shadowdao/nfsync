// Package cmdenv builds the environment for commands the agent runs
// (`haproxy -c`, the HAProxy reload command, the rollback self-check
// command). They inherit the agent's environment, minus the credentials the
// agent itself uses to fetch the manifest: those commands are local tools
// that have no use for them, and a credential in a child's environment is
// one more place it can leak from (/proc/<pid>/environ of a long-lived
// child, crash reports, debug output of a script).
package cmdenv

import (
	"os"
	"strings"
)

// secret reports whether an environment variable carries a source
// credential.
func secret(name string) bool {
	switch name {
	case "CONSUL_HTTP_TOKEN", "CONSUL_HTTP_AUTH",
		"AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_SECURITY_TOKEN",
		"AWS_CONTAINER_AUTHORIZATION_TOKEN":
		return true
	}
	return false
}

// Env returns the agent's environment without source credentials, plus
// extra ("NAME=value" entries).
func Env(extra ...string) []string {
	return filter(os.Environ(), extra...)
}

func filter(env []string, extra ...string) []string {
	out := make([]string, 0, len(env)+len(extra))
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		if secret(name) {
			continue
		}
		out = append(out, kv)
	}
	return append(out, extra...)
}
