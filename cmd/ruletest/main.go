// Command ruletest enforces the review gates on every rule and runs every
// fixture. It exits non-zero if anything fails, which blocks the merge in CI.
// Run it with `make rules`.
//
// Each fixture runs on a fresh in-memory SQLite database. If
// MIMAMORI_TEST_PG_DSN is set, each fixture also runs on PostgreSQL in its own
// throwaway schema, which proves the rule's SQL is portable.
package main

import (
	"context"
	"database/sql"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Karthik0000007/mimamori/internal/rules"
	"github.com/Karthik0000007/mimamori/internal/store"
)

func main() {
	rulesDir := flag.String("rules", "rules", "directory containing rule directories")
	root := flag.String("root", ".", "repository root, for runbook and config paths")
	flag.Parse()

	ctx := context.Background()
	owners, err := rules.LoadTrustedOwners(filepath.Join(*root, "config", "trusted_action_owners.txt"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "trusted owners: %v\n", err)
		os.Exit(1)
	}

	var pg *sql.DB
	if dsn := os.Getenv("MIMAMORI_TEST_PG_DSN"); dsn != "" {
		st, err := store.Open(dsn)
		if err == nil {
			err = st.DB.PingContext(ctx)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "postgres: %v\n", err)
			os.Exit(1)
		}
		defer st.DB.Close()
		pg = st.DB
	}

	t := &tester{ctx: ctx, owners: owners, pg: pg}
	t.run(*rulesDir, *root)
	fmt.Printf("\n%d fixtures, %d failures\n", t.fixtures, t.failures)
	if t.failures > 0 {
		os.Exit(1)
	}
}

type tester struct {
	ctx      context.Context
	owners   []string
	pg       *sql.DB
	fixtures int
	failures int
}

func (t *tester) fail(format string, args ...any) {
	t.failures++
	fmt.Printf("  FAIL "+format+"\n", args...)
}

func (t *tester) run(rulesDir, root string) {
	all, loadErrs := rules.LoadAll(rulesDir)
	for dir, err := range loadErrs {
		fmt.Println(dir)
		t.fail("load: %v", err)
	}
	if len(all) == 0 && len(loadErrs) == 0 {
		t.fail("no rules found in %s", rulesDir)
	}

	backends := "sqlite"
	if t.pg != nil {
		backends = "sqlite+postgres"
	}
	for _, r := range all {
		fmt.Printf("%s  %s  (%s)\n", r.ID, r.Title, backends)
		for _, err := range r.Validate(root) {
			t.fail("%v", err)
		}
		for i, fx := range r.Fixtures {
			t.fixtures++
			if err := t.onSQLite(r, fx); err != nil {
				t.fail("%s [sqlite]: %v", fx.Name, err)
			} else {
				fmt.Printf("  ok   %s [sqlite] expect %s\n", fx.Name, fx.Expect)
			}
			if t.pg == nil {
				continue
			}
			schema := fmt.Sprintf("ruletest_%s_%d", strings.ReplaceAll(strings.ToLower(r.ID), "-", "_"), i)
			if err := t.onPostgres(schema, r, fx); err != nil {
				t.fail("%s [postgres]: %v", fx.Name, err)
			} else {
				fmt.Printf("  ok   %s [postgres] expect %s\n", fx.Name, fx.Expect)
			}
		}
	}
}

func verdict(ok bool, ids []string, fx rules.Fixture) error {
	if ok {
		return nil
	}
	if fx.Expect == rules.ExpectAlert {
		return fmt.Errorf("expected an alert, got none")
	}
	return fmt.Errorf("expected no alert, got alerts for %v", ids)
}

func (t *tester) onSQLite(r *rules.Rule, fx rules.Fixture) error {
	st, err := store.OpenMemory(t.ctx) // brand-new database per fixture
	if err != nil {
		return err
	}
	defer st.DB.Close()
	if err := rules.PrepareDB(t.ctx, st.DB, st.Dialect, t.owners); err != nil {
		return err
	}
	ok, ids, err := r.RunFixture(t.ctx, st.DB, st.Dialect, fx)
	if err != nil {
		return err
	}
	return verdict(ok, ids, fx)
}

func (t *tester) onPostgres(schema string, r *rules.Rule, fx rules.Fixture) error {
	ctx := t.ctx
	// SET search_path only affects one connection, but *sql.DB is a pool that
	// may hand out a different connection per query. db.Conn pins a single
	// connection for every statement below.
	conn, err := t.pg.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()

	// schema is built from the rule id and an index only, never user input.
	quoted := `"` + schema + `"`
	if _, err := conn.ExecContext(ctx, "DROP SCHEMA IF EXISTS "+quoted+" CASCADE"); err != nil {
		return err
	}
	if _, err := conn.ExecContext(ctx, "CREATE SCHEMA "+quoted); err != nil {
		return err
	}
	// Clean up even if the fixture fails. context.Background is used because
	// ctx may already be cancelled at that point.
	defer conn.ExecContext(context.Background(), "DROP SCHEMA IF EXISTS "+quoted+" CASCADE")

	if _, err := conn.ExecContext(ctx, "SET search_path TO "+quoted); err != nil {
		return err
	}
	if err := rules.PrepareDB(ctx, conn, store.Postgres, t.owners); err != nil {
		return err
	}
	ok, ids, err := r.RunFixture(ctx, conn, store.Postgres, fx)
	if err != nil {
		return err
	}
	return verdict(ok, ids, fx)
}
