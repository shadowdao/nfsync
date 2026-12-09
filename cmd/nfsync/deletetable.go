package main

import (
	"flag"
	"fmt"
	"regexp"

	gnft "github.com/google/nftables"

	"github.com/shadowdao/nfsync/internal/apply/nftables"
	"github.com/shadowdao/nfsync/internal/config"
)

// tableNameRe matches the table names the agent config accepts
// (table_name, validated with config.NamePattern).
var tableNameRe = regexp.MustCompile(config.NamePattern)

// tableConn is the part of *nftables.Conn delete-table uses.
type tableConn interface {
	ListTablesOfFamily(gnft.TableFamily) ([]*gnft.Table, error)
	ListChainsOfTableFamily(gnft.TableFamily) ([]*gnft.Chain, error)
	DelTable(*gnft.Table)
	Flush() error
}

// cmdDeleteTable removes `table inet <name>` and nothing else: the uninstall
// step for hosts and containers without the nft tool (the container image).
// Stop the agent first, or its drift check re-creates the table. Deleting a
// table that does not exist succeeds. A table without the agent's marker
// chain (nftables.MetaChain) is not one nfsync wrote and is refused unless
// --force is given, so a mistyped --table-name cannot remove another
// tool's firewall (firewalld, kube-proxy, ...).
func cmdDeleteTable(args []string) error {
	fs := flag.NewFlagSet("delete-table", flag.ExitOnError)
	name := fs.String("table-name", config.DefaultTableName, "the agent's nftables table (inet family)")
	force := fs.Bool("force", false, "delete the table even if it has no nfsync marker chain")
	fs.Parse(args)
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected arguments %q", fs.Args())
	}
	c, err := gnft.New()
	if err != nil {
		return err
	}
	deleted, err := deleteTable(c, *name, *force)
	if err != nil {
		return err
	}
	if deleted {
		fmt.Printf("deleted table inet %s\n", *name)
	} else {
		fmt.Printf("table inet %s does not exist\n", *name)
	}
	return nil
}

func deleteTable(c tableConn, name string, force bool) (bool, error) {
	if !tableNameRe.MatchString(name) {
		return false, fmt.Errorf("invalid table name %q: must match %s", name, config.NamePattern)
	}
	tables, err := c.ListTablesOfFamily(gnft.TableFamilyINet)
	if err != nil {
		return false, fmt.Errorf("list tables: %w", err)
	}
	for _, t := range tables {
		if t.Name == name {
			if !force {
				owned, err := hasMarkerChain(c, name)
				if err != nil {
					return false, err
				}
				if !owned {
					return false, fmt.Errorf("table inet %s has no %s chain, so nfsync did not create it; not deleting (use --force to override)",
						name, nftables.MetaChain)
				}
			}
			c.DelTable(&gnft.Table{Name: name, Family: gnft.TableFamilyINet})
			if err := c.Flush(); err != nil {
				return false, fmt.Errorf("delete table inet %s: %w", name, err)
			}
			return true, nil
		}
	}
	return false, nil
}

// hasMarkerChain reports whether table inet <name> has the generation
// marker chain every ruleset nfsync applies contains.
func hasMarkerChain(c tableConn, name string) (bool, error) {
	chains, err := c.ListChainsOfTableFamily(gnft.TableFamilyINet)
	if err != nil {
		return false, fmt.Errorf("list chains: %w", err)
	}
	for _, ch := range chains {
		if ch.Table != nil && ch.Table.Name == name && ch.Name == nftables.MetaChain {
			return true, nil
		}
	}
	return false, nil
}
