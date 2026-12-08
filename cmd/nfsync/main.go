// Command nfsync keeps nftables IP allow/deny rulesets in sync across hosts
// from a signed, version-controlled source.
package main

import (
	"fmt"
	"os"
)

var version = "dev"

const usage = `nfsync - sync nftables IP filtering from a signed source

Usage:
  nfsync run [--once] [--config /etc/nfsync/agent.json]
  nfsync apply-baseline [--config /etc/nfsync/agent.json]
  nfsync validate <config.json>
  nfsync render [--config ...] <config.json> <lists-dir>
  nfsync status
  nfsync schema
  nfsync version
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	switch os.Args[1] {
	case "version":
		fmt.Println(version)
	case "-h", "--help", "help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "nfsync: unknown or not yet implemented command %q\n\n%s", os.Args[1], usage)
		os.Exit(2)
	}
}
