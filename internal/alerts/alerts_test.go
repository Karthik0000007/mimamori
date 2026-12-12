package alerts

import (
	"context"
	"testing"
	"time"

	"github.com/Karthik0000007/mimamori/internal/store"
)

func setup(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.OpenMemory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.DB.Close() }) // runs after the test finishes
	_, err = s.InsertEvents(context.Background(), []store.Event{{
		EventID: "e1", TS: "2026-12-14T09:00:00Z", IngestedAt: "2026-12-14T09:00:01Z",
		Source: "github", EventType: "workflow.uses_added", Repo: "mimamori-sandbox/web",
		Ref: "refs/heads/attack/s1-1", Actor: "mallory", Target: "mimamori-attacker/evil-action",
	}})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

var now = time.Date(2026, 12, 14, 9, 0, 10, 0, time.UTC)

func TestInsertIsIdempotent(t *testing.T) {
	ctx := context.Background()
	s := setup(t)
	for i, want := range []bool{true, false, false} {
		isNew, err := Insert(ctx, s.DB, s.Dialect, "MIM-001", "medium", "e1", now)
		if err != nil {
			t.Fatal(err)
		}
		if isNew != want {
			t.Errorf("insert %d: new = %v, want %v", i, isNew, want)
		}
	}
	// A different rule on the same event is a different alert.
	if isNew, _ := Insert(ctx, s.DB, s.Dialect, "MIM-002", "high", "e1", now); !isNew {
		t.Error("second rule on the same event should create its own alert")
	}
	var status string
	s.DB.QueryRow("SELECT status FROM alerts WHERE rule_id = 'MIM-001'").Scan(&status)
	if status != "open" {
		t.Errorf("status = %q, want the default 'open'", status)
	}
}

func TestInsertUnknownEventDoesNothing(t *testing.T) {
	s := setup(t)
	isNew, err := Insert(context.Background(), s.DB, s.Dialect, "MIM-001", "medium", "missing", now)
	if err != nil || isNew {
		t.Fatalf("got new=%v err=%v", isNew, err)
	}
}

func TestPendingAndMarkNotified(t *testing.T) {
	ctx := context.Background()
	s := setup(t)
	if _, err := Insert(ctx, s.DB, s.Dialect, "MIM-001", "medium", "e1", now); err != nil {
		t.Fatal(err)
	}
	list, err := Pending(ctx, s.DB, s.Dialect, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 {
		t.Fatalf("want 1 pending alert, got %d", len(list))
	}
	a := list[0]
	if a.Repo != "mimamori-sandbox/web" || a.Actor != "mallory" || a.Ref != "refs/heads/attack/s1-1" ||
		a.Target != "mimamori-attacker/evil-action" || a.EventTime != "2026-12-14T09:00:00Z" {
		t.Errorf("joined fields: %+v", a)
	}
	if err := MarkNotified(ctx, s.DB, s.Dialect, "MIM-001", "e1", now); err != nil {
		t.Fatal(err)
	}
	if list, _ := Pending(ctx, s.DB, s.Dialect, 10); len(list) != 0 {
		t.Errorf("want no pending alerts after MarkNotified, got %d", len(list))
	}
}
