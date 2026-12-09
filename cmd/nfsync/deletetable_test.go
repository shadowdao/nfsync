package main

import (
	"testing"

	gnft "github.com/google/nftables"
)

type fakeTables struct {
	tables  []*gnft.Table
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
func (f *fakeTables) DelTable(t *gnft.Table) { f.deleted = append(f.deleted, t.Name) }
func (f *fakeTables) Flush() error           { f.flushed++; return nil }

func TestDeleteTable(t *testing.T) {
	f := &fakeTables{tables: []*gnft.Table{
		{Name: "nfsync", Family: gnft.TableFamilyIPv4}, // same name, other family: not ours
		{Name: "kube-proxy", Family: gnft.TableFamilyINet},
		{Name: "nfsync", Family: gnft.TableFamilyINet},
	}}
	ok, err := deleteTable(f, "nfsync")
	if err != nil || !ok || len(f.deleted) != 1 || f.deleted[0] != "nfsync" || f.flushed != 1 {
		t.Fatalf("got ok=%v err=%v deleted=%v flushed=%d", ok, err, f.deleted, f.flushed)
	}

	f = &fakeTables{tables: []*gnft.Table{{Name: "kube-proxy", Family: gnft.TableFamilyINet}}}
	ok, err = deleteTable(f, "nfsync")
	if err != nil || ok || len(f.deleted) != 0 || f.flushed != 0 {
		t.Fatalf("missing table: ok=%v err=%v deleted=%v", ok, err, f.deleted)
	}

	for _, bad := range []string{"", "nf sync", "1abc", "a;b"} {
		if _, err := deleteTable(f, bad); err == nil {
			t.Errorf("name %q: want error", bad)
		}
	}
}
