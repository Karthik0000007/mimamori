// Package store owns the events schema and the small amount of SQL that is
// shared by the collector, the rule tests and (later) the rule runner.
package store

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"strings"
	"time"

	// Blank imports register database drivers with database/sql by name:
	// "pgx" for PostgreSQL and "sqlite" for the pure-Go SQLite (no cgo needed).
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"

	"github.com/Karthik0000007/mimamori/db"
)

// TimeFormat is the only timestamp format stored. Fixed width and always UTC,
// so string comparison in SQL gives the same order as time comparison.
const TimeFormat = "2006-01-02T15:04:05Z"

// FormatTime converts t to UTC and formats it with TimeFormat.
func FormatTime(t time.Time) string { return t.UTC().Format(TimeFormat) }

// Dialect says which database we talk to. The SQL is the same; only the
// parameter placeholders differ (? for SQLite, $1, $2 ... for PostgreSQL).
type Dialect int

const (
	SQLite Dialect = iota
	Postgres
)

func (d Dialect) String() string {
	if d == Postgres {
		return "postgres"
	}
	return "sqlite"
}

// Querier is the part of *sql.DB that we use. *sql.Conn and *sql.Tx have the
// same methods, so functions taking a Querier work with all three. That is how
// ruletest pins one Postgres connection while the collector uses a pool.
type Querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// Store is an open database plus its dialect.
type Store struct {
	DB      *sql.DB
	Dialect Dialect
}

// Open connects to PostgreSQL when dsn starts with postgres:// or
// postgresql://, and otherwise treats dsn as an SQLite file path.
func Open(dsn string) (*Store, error) {
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		db, err := sql.Open("pgx", dsn)
		if err != nil {
			return nil, err
		}
		return &Store{DB: db, Dialect: Postgres}, nil
	}
	// busy_timeout makes concurrent writers wait instead of failing at once.
	db, err := sql.Open("sqlite", dsn+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, err
	}
	// SQLite allows one writer at a time; one connection avoids "database is locked".
	db.SetMaxOpenConns(1)
	return &Store{DB: db, Dialect: SQLite}, nil
}

// OpenMemory returns a fresh, empty in-memory SQLite database with the schema.
func OpenMemory(ctx context.Context) (*Store, error) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		return nil, err
	}
	// Every new connection to ":memory:" is a separate, empty database, so the
	// pool must never open a second one.
	db.SetMaxOpenConns(1)
	s := &Store{DB: db, Dialect: SQLite}
	if err := CreateSchema(ctx, db, SQLite); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// schemaLockID names the PostgreSQL advisory lock taken around schema setup.
// Any fixed number works; every Mimamori program must use the same one.
const schemaLockID = 4242001

// txStarter is implemented by *sql.DB and *sql.Conn (not by *sql.Tx).
type txStarter interface {
	BeginTx(ctx context.Context, opts *sql.TxOptions) (*sql.Tx, error)
}

// CreateSchema runs db/schema.sql. Statements are sent one at a time because
// not every driver accepts several statements in one Exec call.
//
// On PostgreSQL, two programs starting together (collector and runner) can
// both run CREATE TABLE IF NOT EXISTS at the same moment, and one fails with
// a duplicate key error. So the script runs inside a transaction that first
// takes an advisory lock: the second program waits until the first commits,
// then finds the tables already there.
func CreateSchema(ctx context.Context, q Querier, d Dialect) error {
	b, ok := q.(txStarter)
	if d != Postgres || !ok {
		return ExecScript(ctx, q, db.Schema)
	}
	tx, err := b.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() // does nothing after a successful Commit
	// The _xact_ lock is released automatically when the transaction ends.
	if _, err := tx.ExecContext(ctx, "SELECT pg_advisory_xact_lock($1)", schemaLockID); err != nil {
		return err
	}
	if err := ExecScript(ctx, tx, db.Schema); err != nil {
		return err
	}
	return tx.Commit()
}

// ExecScript runs each ;-separated statement in script. It is only used for
// our own trusted DDL files, which contain no ; inside strings. Comments are
// removed first, so a ; inside a -- comment does not split a statement.
func ExecScript(ctx context.Context, q Querier, script string) error {
	for _, stmt := range strings.Split(stripComments(script), ";") {
		if strings.TrimSpace(stmt) == "" {
			continue
		}
		if _, err := q.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("schema statement %q: %w", firstLine(stmt), err)
		}
	}
	return nil
}

func stripComments(s string) string {
	var b strings.Builder
	for _, line := range strings.Split(s, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "--") {
			b.WriteString(line)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func firstLine(s string) string {
	s = strings.TrimSpace(stripComments(s))
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// Rebind rewrites ? placeholders to $1, $2 ... for PostgreSQL. Our queries
// never contain a literal ? (ruletest enforces this for rules), so a plain
// character scan is enough.
func Rebind(d Dialect, query string) string {
	if d != Postgres {
		return query
	}
	var b strings.Builder
	n := 0
	for _, r := range query {
		if r == '?' {
			n++
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(n))
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
