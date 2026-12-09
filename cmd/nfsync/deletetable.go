package main

import (
	"flag"
	"fmt"
	"regexp"

	gnft "github.com/google/nftables"

	"github.com/shadowdao/nfsync/internal/config"
)

// tableNameRe matches the table names the renderer accepts.
var tableNameRe = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]{0,63}$`)

// tableConn is the part of *nftables.Conn delete-table uses.
type tableConn interface {
	ListTablesOfFamily(gnft.TableFamily) ([]*gnft.Table, error)
	DelTable(*gnft.Table)
	Flush() error
}

// cmdDeleteTable removes `table inet <name>` and nothing else: the uninstall
// step for hosts and containers without the nft tool (the container image).
// Stop the agent first, or its drift check re-creates the table. Deleting a
// table that does not exist succeeds.
func cmdDeleteTable(args []string) error {
	fs := flag.NewFlagSet("delete-table", flag.ExitOnError)
	name := fs.String("table-name", config.DefaultTableName, "the agent's nftables table (inet family)")
	fs.Parse(args)
	c, err := gnft.New()
	if err != nil {
		return err
	}
	deleted, err := deleteTable(c, *name)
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

func deleteTable(c tableConn, name string) (bool, error) {
	if !tableNameRe.MatchString(name) {
		return false, fmt.Errorf("invalid table name %q", name)
	}
	tables, err := c.ListTablesOfFamily(gnft.TableFamilyINet)
	if err != nil {
		return false, fmt.Errorf("list tables: %w", err)
	}
	for _, t := range tables {
		if t.Name == name {
			c.DelTable(&gnft.Table{Name: name, Family: gnft.TableFamilyINet})
			if err := c.Flush(); err != nil {
				return false, fmt.Errorf("delete table inet %s: %w", name, err)
			}
			return true, nil
		}
	}
	return false, nil
}
