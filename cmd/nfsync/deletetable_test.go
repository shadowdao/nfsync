package main

import (
	"strings"
	"testing"

	gnft "github.com/google/nftables"

	"github.com/shadowdao/nfsync/internal/apply/nftables"
)

type fakeTables struct {
	tables  []*gnft.Table
	chains  []*gnft.Chain
	deleted []string
	flushed int
}

func (f *fakeTables) ListTablesOfFamily(fam gnft.TableFamily) ([]*gnft.Table, error) {
	var out []*gnft.Table
	for _, t := range f.tables {
		if t.Family == fam {
			out = append(out, t)
		}
	}
	return out, nil
}
func (f *fakeTables) ListChainsOfTableFamily(fam gnft.TableFamily) ([]*gnft.Chain, error) {
	var out []*gnft.Chain
	for _, c := range f.chains {
		if c.Table.Family == fam {
			out = append(out, c)
		}
	}
	return out, nil
}
func (f *fakeTables) DelTable(t *gnft.Table) { f.deleted = append(f.deleted, t.Name) }
func (f *fakeTables) Flush() error           { f.flushed++; return nil }

func TestDeleteTable(t *testing.T) {
	ours := &gnft.Table{Name: "nfsync", Family: gnft.TableFamilyINet}
	f := &fakeTables{tables: []*gnft.Table{
		{Name: "nfsync", Family: gnft.TableFamilyIPv4}, // same name, other family: not ours
		{Name: "kube-proxy", Family: gnft.TableFamilyINet},
		ours,
	}, chains: []*gnft.Chain{{Name: nftables.MetaChain, Table: ours}}}
	ok, err := deleteTable(f, "nfsync", false)
	if err != nil || !ok || len(f.deleted) != 1 || f.deleted[0] != "nfsync" || f.flushed != 1 {
		t.Fatalf("got ok=%v err=%v deleted=%v flushed=%d", ok, err, f.deleted, f.flushed)
	}

	f = &fakeTables{tables: []*gnft.Table{{Name: "kube-proxy", Family: gnft.TableFamilyINet}}}
	ok, err = deleteTable(f, "nfsync", false)
	if err != nil || ok || len(f.deleted) != 0 || f.flushed != 0 {
		t.Fatalf("missing table: ok=%v err=%v deleted=%v", ok, err, f.deleted)
	}

	for _, bad := range []string{"", "nf sync", "1abc", "a;b", "Filter", strings.Repeat("a", 33)} {
		if _, err := deleteTable(f, bad, true); err == nil {
			t.Errorf("name %q: want error", bad)
		}
	}
	// Names the agent config accepts are accepted.
	if _, err := deleteTable(f, "nf-sync_2", false); err != nil {
		t.Errorf("valid name: %v", err)
	}
}

// A table nfsync did not create (no marker chain; another table's marker
// chain does not count) is refused unless forced.
func TestDeleteTableRefusesForeignTable(t *testing.T) {
	fw := &gnft.Table{Name: "firewalld", Family: gnft.TableFamilyINet}
	other := &gnft.Table{Name: "nfsync", Family: gnft.TableFamilyINet}
	f := &fakeTables{
		tables: []*gnft.Table{fw, other},
		chains: []*gnft.Chain{{Name: "filter_INPUT", Table: fw}, {Name: nftables.MetaChain, Table: other}},
	}
	ok, err := deleteTable(f, "firewalld", false)
	if err == nil || ok || len(f.deleted) != 0 || f.flushed != 0 || !strings.Contains(err.Error(), "--force") {
		t.Fatalf("foreign table: ok=%v err=%v deleted=%v", ok, err, f.deleted)
	}
	ok, err = deleteTable(f, "firewalld", true)
	if err != nil || !ok || len(f.deleted) != 1 || f.deleted[0] != "firewalld" {
		t.Fatalf("forced: ok=%v err=%v deleted=%v", ok, err, f.deleted)
	}
}
