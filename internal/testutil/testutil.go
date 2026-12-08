// Package testutil holds helpers shared by tests.
package testutil

import (
	"bufio"
	"os"
	"strconv"
	"strings"
	"testing"

	nft "github.com/google/nftables"
)

// capNetAdmin is CAP_NET_ADMIN's bit number in the capability sets.
const capNetAdmin = 12

// HasNetAdmin reports whether this process has CAP_NET_ADMIN in its
// effective capability set (from /proc/self/status, CapEff).
func HasNetAdmin() bool {
	f, err := os.Open("/proc/self/status")
	if err != nil {
		return false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		v, ok := strings.CutPrefix(sc.Text(), "CapEff:")
		if !ok {
			continue
		}
		caps, err := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
		return err == nil && caps&(1<<capNetAdmin) != 0
	}
	return false
}

// NFTablesUsable reports whether nf_tables answers over netlink (the
// module is available and this process may talk to it).
func NFTablesUsable() error {
	c, err := nft.New()
	if err != nil {
		return err
	}
	_, err = c.ListTablesOfFamily(nft.TableFamilyINet)
	return err
}

// RequireNetAdmin skips t unless the process has CAP_NET_ADMIN and
// nf_tables is usable. Integration tests run in a disposable container
// started by test/integration/run.sh, which grants the capability.
func RequireNetAdmin(t testing.TB) {
	t.Helper()
	if !HasNetAdmin() {
		t.Skip("needs CAP_NET_ADMIN (run via `make integration`)")
	}
	if err := NFTablesUsable(); err != nil {
		t.Skipf("nf_tables not usable: %v", err)
	}
}
