package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Karthik0000007/mimamori/internal/notify"
	"github.com/Karthik0000007/mimamori/internal/respond"
	"github.com/Karthik0000007/mimamori/internal/rules"
	"github.com/Karthik0000007/mimamori/internal/store"
)

// fakeNotifier records alerts and can be told to fail.
type fakeNotifier struct {
	sent []notify.Alert
	fail bool
}

func (f *fakeNotifier) Notify(_ context.Context, a notify.Alert) (notify.Posted, error) {
	if f.fail {
		return notify.Posted{}, errors.New("slack down")
	}
	f.sent = append(f.sent, a)
	return notify.Posted{}, nil
}

// clock is a settable time source for Runner.Now.
type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func setup(t *testing.T, s *store.Store) (*Runner, *fakeNotifier, *clock) {
	t.Helper()
	root := filepath.Join("..", "..")
	all, errs := rules.LoadAll(filepath.Join(root, "rules"))
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	owners, err := rules.LoadTrustedOwners(filepath.Join(root, "config", "trusted_action_owners.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if err := rules.PrepareDB(context.Background(), s.DB, s.Dialect, owners); err != nil {
		t.Fatal(err)
	}
	fn := &fakeNotifier{}
	c := &clock{t: time.Date(2026, 12, 14, 9, 1, 0, 0, time.UTC)}
	return &Runner{
		Store:       s,
		Rules:       all,
		Notifier:    fn,
		RunbookBase: "https://github.com/Karthik0000007/mimamori/blob/main/",
		Log:         slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:         c.now,
	}, fn, c
}

func memStore(t *testing.T) *store.Store {
	t.Helper()
	s, err := store.OpenMemory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.DB.Close() })
	return s
}

func insert(t *testing.T, s *store.Store, evs ...store.Event) {
	t.Helper()
	if _, err := s.InsertEvents(context.Background(), evs); err != nil {
		t.Fatal(err)
	}
}

// unpinned is an S1-style event: an attacker-org action added by tag.
func unpinned(id, ingested string) store.Event {
	return store.Event{
		EventID: id, TS: ingested, IngestedAt: ingested, Source: "github",
		EventType: "workflow.uses_added", Repo: "mimamori-sandbox/web", Ref: "refs/heads/attack/s1-1",
		Target: "mimamori-attacker/evil-action", TargetOwner: "mimamori-attacker", TargetRef: "v1", TargetRefType: "mutable",
	}
}

func TestCycleCreatesEachAlertOnce(t *testing.T) {
	ctx := context.Background()
	s := memStore(t)
	r, fn, c := setup(t, s)
	insert(t, s, unpinned("e1", "2026-12-14T09:00:00Z"))

	for i := 0; i < 3; i++ {
		res, err := r.Cycle(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if want := map[int]int{0: 1, 1: 0, 2: 0}[i]; res.NewAlerts != want {
			t.Errorf("cycle %d: %d new alerts, want %d", i, res.NewAlerts, want)
		}
		c.t = c.t.Add(15 * time.Second)
	}
	if len(fn.sent) != 1 {
		t.Fatalf("want 1 notification, got %d", len(fn.sent))
	}
	a := fn.sent[0]
	if a.RuleID != "MIM-001" || a.Title == "" || a.Repo != "mimamori-sandbox/web" || a.EventTime != "2026-12-14T09:00:00Z" {
		t.Errorf("alert fields: %+v", a)
	}
	if a.RunbookURL != "https://github.com/Karthik0000007/mimamori/blob/main/runbooks/MIM-001.md" {
		t.Errorf("runbook url = %q", a.RunbookURL)
	}
}

func TestSandboxOwnActionsAreTrusted(t *testing.T) {
	s := memStore(t)
	r, fn, _ := setup(t, s)
	e := unpinned("own", "2026-12-14T09:00:00Z")
	e.Target, e.TargetOwner = "mimamori-sandbox/shared", "mimamori-sandbox"
	insert(t, s, e)
	if _, err := r.Cycle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(fn.sent) != 0 {
		t.Errorf("owner listed in config/trusted_action_owners.txt should not alert, got %+v", fn.sent)
	}
}

func TestWindowAndOverlap(t *testing.T) {
	ctx := context.Background()
	s := memStore(t)
	r, _, c := setup(t, s)
	if _, err := r.Cycle(ctx); err != nil { // first cycle at 09:01:00
		t.Fatal(err)
	}
	// Ingested 1 minute before the last cycle: inside the 2-minute overlap.
	insert(t, s, unpinned("late", "2026-12-14T09:00:00Z"))
	// Ingested 10 minutes before: outside the window, so not re-scanned.
	insert(t, s, unpinned("old", "2026-12-14T08:51:00Z"))
	c.t = c.t.Add(15 * time.Second)
	res, err := r.Cycle(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.NewAlerts != 1 {
		t.Errorf("want only the event inside the overlap, got %d new alerts", res.NewAlerts)
	}
}

func TestFailedNotifyIsRetried(t *testing.T) {
	ctx := context.Background()
	s := memStore(t)
	r, fn, c := setup(t, s)
	insert(t, s, unpinned("e1", "2026-12-14T09:00:00Z"))

	fn.fail = true // Slack is down for one cycle
	if _, err := r.Cycle(ctx); err != nil {
		t.Fatal(err)
	}
	fn.fail = false
	c.t = c.t.Add(15 * time.Second)
	res, err := r.Cycle(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Notified != 1 || len(fn.sent) != 1 {
		t.Errorf("want the alert delivered on retry, got notified=%d sent=%d", res.Notified, len(fn.sent))
	}
}

func TestBrokenRuleDoesNotStopOthers(t *testing.T) {
	ctx := context.Background()
	s := memStore(t)
	r, fn, _ := setup(t, s)
	broken := &rules.Rule{Meta: rules.Meta{ID: "MIM-999"}, Query: "SELECT nope FROM missing WHERE x >= :since"}
	r.Rules = append([]*rules.Rule{broken}, r.Rules...)
	insert(t, s, unpinned("e1", "2026-12-14T09:00:00Z"))

	res, err := r.Cycle(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.RuleErrors != 1 || res.NewAlerts != 1 || len(fn.sent) != 1 {
		t.Errorf("got %+v, sent %d", res, len(fn.sent))
	}
}

// TestCycleOnPostgres runs the same flow on PostgreSQL when a DSN is given,
// because the INSERT ... SELECT and upsert must work on both databases.
func TestCycleOnPostgres(t *testing.T) {
	dsn := os.Getenv("MIMAMORI_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("MIMAMORI_TEST_PG_DSN not set")
	}
	ctx := context.Background()
	s, err := store.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.DB.Close() })
	// Use a private schema so the test never touches real tables.
	s.DB.SetMaxOpenConns(1) // search_path is per connection; keep just one
	for _, q := range []string{
		`DROP SCHEMA IF EXISTS runner_test CASCADE`, `CREATE SCHEMA runner_test`, `SET search_path TO runner_test`,
	} {
		if _, err := s.DB.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { s.DB.Exec(`DROP SCHEMA IF EXISTS runner_test CASCADE`) })

	r, fn, c := setup(t, s)
	insert(t, s, unpinned("e1", "2026-12-14T09:00:00Z"))
	for i := 0; i < 2; i++ {
		if _, err := r.Cycle(ctx); err != nil {
			t.Fatal(err)
		}
		c.t = c.t.Add(15 * time.Second)
	}
	if len(fn.sent) != 1 {
		t.Errorf("want 1 notification on postgres, got %d", len(fn.sent))
	}
}

// TestPlaybookStartsOnlyAfterNotify checks the order: an alert that has not
// reached Slack yet gets no playbook; once it is sent, the safe step runs and
// the required step waits.
func TestPlaybookStartsOnlyAfterNotify(t *testing.T) {
	ctx := context.Background()
	s := memStore(t)
	r, fn, c := setup(t, s)

	var calls []string
	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		calls = append(calls, req.Method+" "+req.URL.Path)
		w.WriteHeader(http.StatusCreated)
		w.Write([]byte(`{"html_url":"https://github.com/mimamori-sandbox/web/issues/1"}`))
	}))
	defer gh.Close()
	pbs, err := respond.LoadPlaybooks(filepath.Join("..", "..", "playbooks"))
	if err != nil {
		t.Fatal(err)
	}
	client := respond.NewClient("t")
	client.BaseURL = gh.URL
	r.Respond = &respond.Engine{
		Store: s, Playbooks: pbs, Rules: map[string]respond.RuleInfo{}, GitHub: client,
		SandboxOrg: "mimamori-sandbox", Log: r.Log, Now: c.now,
	}
	insert(t, s, store.Event{
		EventID: "bp", TS: "2026-12-14T09:01:00Z", IngestedAt: "2026-12-14T09:01:00Z", Source: "github",
		EventType: "github.branch_protection_rule", Action: "edited", Repo: "mimamori-sandbox/web", Ref: "main",
		ChangedField: "required_approving_review_count", OldValue: "1", NewValue: "0",
	})

	fn.fail = true // Slack is down
	if _, err := r.Cycle(ctx); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 0 {
		t.Fatalf("GitHub was called before the alert was sent: %v", calls)
	}

	fn.fail = false
	c.t = c.t.Add(15 * time.Second)
	res, err := r.Cycle(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.ActionsRun != 1 || len(calls) != 1 || calls[0] != "POST /repos/mimamori-sandbox/web/issues" {
		t.Errorf("actions run %d, calls %v; want one issue", res.ActionsRun, calls)
	}
	var pending int
	s.DB.QueryRow("SELECT COUNT(*) FROM actions WHERE action = 'restore_protection' AND status = 'pending'").Scan(&pending)
	if pending != 1 {
		t.Errorf("restore_protection pending rows = %d, want 1", pending)
	}
}
