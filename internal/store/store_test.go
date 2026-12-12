package store

import (
	"context"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestRebind(t *testing.T) {
	q := "SELECT a FROM t WHERE b = ? AND c = ?"
	if got := Rebind(SQLite, q); got != q {
		t.Errorf("sqlite: got %q", got)
	}
	want := "SELECT a FROM t WHERE b = $1 AND c = $2"
	if got := Rebind(Postgres, q); got != want {
		t.Errorf("postgres: got %q, want %q", got, want)
	}
}

func TestInsertEventsIsIdempotent(t *testing.T) {
	ctx := context.Background()
	s, err := OpenMemory(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer s.DB.Close() // defer runs when the test function returns

	ev := []Event{{
		EventID: "d1#0", TS: "2026-12-14T09:00:00Z", IngestedAt: "2026-12-14T09:00:01Z",
		Source: "github", EventType: "workflow.uses_added", Target: "tj-actions/changed-files",
	}}
	for i, want := range []int64{1, 0} { // second insert is a replay
		n, err := InsertEvents(ctx, s.DB, s.Dialect, ev)
		if err != nil {
			t.Fatal(err)
		}
		if n != want {
			t.Errorf("insert %d: got %d new rows, want %d", i, n, want)
		}
	}

	var action any
	if err := s.DB.QueryRowContext(ctx, "SELECT action FROM events").Scan(&action); err != nil {
		t.Fatal(err)
	}
	if action != nil {
		t.Errorf("empty string should be stored as NULL, got %v", action)
	}
}

func TestInsertEventsRequiresCoreFields(t *testing.T) {
	ctx := context.Background()
	s, err := OpenMemory(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer s.DB.Close()
	if _, err := InsertEvents(ctx, s.DB, s.Dialect, []Event{{EventID: "x"}}); err == nil {
		t.Fatal("expected an error for an event without ts/source/event_type")
	}
}

func TestExecScriptIgnoresSemicolonsInComments(t *testing.T) {
	ctx := context.Background()
	s, err := OpenMemory(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer s.DB.Close()
	script := "-- a comment; with a semicolon\nCREATE TABLE t (a TEXT);\n-- trailing; comment\n"
	if err := ExecScript(ctx, s.DB, script); err != nil {
		t.Fatal(err)
	}
}

func TestCleanRemovesNULAndInvalidUTF8(t *testing.T) {
	got := Clean("curl\x00 \xff$x")
	if !utf8.ValidString(got) || strings.ContainsRune(got, 0) {
		t.Errorf("Clean left unsafe bytes: %q", got)
	}
}

func TestTruncateKeepsValidUTF8(t *testing.T) {
	s := "ab見守り" // multi-byte characters
	for n := 0; n <= len(s); n++ {
		got := Truncate(s, n)
		if len(got) > n || !utf8.ValidString(got) {
			t.Errorf("Truncate(%d) = %q", n, got)
		}
	}
}
