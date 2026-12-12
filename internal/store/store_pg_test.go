package store

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestCreateSchemaConcurrentPostgres starts several "programs" at once on an
// empty database, like `make collector` and `make runner` started together.
// Without the advisory lock in CreateSchema, PostgreSQL fails one of them with
// a duplicate key error on pg_type.
func TestCreateSchemaConcurrentPostgres(t *testing.T) {
	dsn := os.Getenv("MIMAMORI_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("MIMAMORI_TEST_PG_DSN not set")
	}
	ctx := context.Background()
	admin, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.DB.Close()

	// A throwaway schema keeps this test away from real tables.
	schema := fmt.Sprintf("race_%d", time.Now().UnixNano())
	if _, err := admin.DB.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer admin.DB.ExecContext(ctx, "DROP SCHEMA "+schema+" CASCADE")

	// pgx sends search_path from the DSN on every new connection, so all
	// unqualified table names land in the throwaway schema.
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	const programs = 8
	var wg sync.WaitGroup
	errs := make(chan error, programs)
	for i := 0; i < programs; i++ {
		wg.Add(1)
		go func() { // each goroutine is one program with its own pool
			defer wg.Done()
			s, err := Open(dsn + sep + "search_path=" + schema)
			if err != nil {
				errs <- err
				return
			}
			defer s.DB.Close()
			errs <- CreateSchema(ctx, s.DB, s.Dialect)
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("concurrent CreateSchema: %v", err)
		}
	}
}
