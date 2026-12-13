package respond

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Karthik0000007/mimamori/internal/alerts"
	"github.com/Karthik0000007/mimamori/internal/notify"
	"github.com/Karthik0000007/mimamori/internal/rules"
	"github.com/Karthik0000007/mimamori/internal/store"
)

// fakeGitHub is an httptest server that answers the few endpoints the engine
// uses and records every request.
type fakeGitHub struct {
	mu     sync.Mutex
	calls  []string         // "METHOD path"
	bodies []map[string]any // decoded JSON bodies, same order as calls
	prs    map[string]int   // branch -> open PR number
}

func (f *fakeGitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer test-token" {
		http.Error(w, "bad token", http.StatusUnauthorized)
		return
	}
	f.calls = append(f.calls, r.Method+" "+r.URL.Path)
	var body map[string]any
	if b, _ := io.ReadAll(r.Body); len(b) > 0 {
		json.Unmarshal(b, &body)
	}
	f.bodies = append(f.bodies, body)
	switch {
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/issues"):
		w.WriteHeader(http.StatusCreated)
		w.Write([]byte(`{"html_url":"https://github.com/mimamori-sandbox/web/issues/7"}`))
	case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/pulls"):
		_, branch, _ := strings.Cut(r.URL.Query().Get("head"), ":")
		if n, ok := f.prs[branch]; ok {
			json.NewEncoder(w).Encode([]map[string]int{{"number": n}})
			return
		}
		w.Write([]byte(`[]`))
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/comments"):
		w.WriteHeader(http.StatusCreated)
		w.Write([]byte(`{}`))
	case r.Method == http.MethodPatch && strings.HasSuffix(r.URL.Path, "/required_pull_request_reviews"):
		w.Write([]byte(`{}`))
	case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/disable"):
		w.WriteHeader(http.StatusNoContent)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeGitHub) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

var t0 = time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)

func newEngine(t *testing.T, fake *fakeGitHub) (*Engine, *store.Store) {
	t.Helper()
	s, err := store.OpenMemory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.DB.Close() })
	return engineOn(t, fake, s), s
}

func engineOn(t *testing.T, fake *fakeGitHub, s *store.Store) *Engine {
	t.Helper()
	srv := httptest.NewServer(fake)
	t.Cleanup(srv.Close)
	pbs, err := LoadPlaybooks(filepath.Join("..", "..", "playbooks"))
	if err != nil {
		t.Fatal(err)
	}
	gh := NewClient("test-token")
	gh.BaseURL = srv.URL
	return &Engine{
		Store:      s,
		Playbooks:  pbs,
		Rules:      map[string]RuleInfo{"MIM-001": {Title: "Unpinned action", RunbookURL: "https://example.test/runbooks/MIM-001.md"}, "MIM-003": {Title: "Protection weakened"}},
		GitHub:     gh,
		SandboxOrg: "mimamori-sandbox",
		Log:        slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:        func() time.Time { return t0 },
	}
}

// addAlert stores an event and a notified alert for it.
func addAlert(t *testing.T, s *store.Store, rule string, ev store.Event, firstSeen time.Time) {
	t.Helper()
	ctx := context.Background()
	ev.TS, ev.IngestedAt, ev.Source = "2026-12-14T09:00:00Z", "2026-12-14T09:00:00Z", "github"
	if _, err := s.InsertEvents(ctx, []store.Event{ev}); err != nil {
		t.Fatal(err)
	}
	if _, err := alerts.Insert(ctx, s.DB, s.Dialect, rule, "high", ev.EventID, firstSeen); err != nil {
		t.Fatal(err)
	}
	if err := alerts.MarkNotified(ctx, s.DB, s.Dialect, rule, ev.EventID, firstSeen); err != nil {
		t.Fatal(err)
	}
}

func statuses(t *testing.T, s *store.Store, event string) []string {
	t.Helper()
	rows, err := s.DB.Query(store.Rebind(s.Dialect, "SELECT action || '=' || status FROM actions WHERE event_id = ? ORDER BY step"), event)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		rows.Scan(&v)
		out = append(out, v)
	}
	return out
}

func TestEveryRuleHasAValidPlaybook(t *testing.T) {
	pbs, err := LoadPlaybooks(filepath.Join("..", "..", "playbooks"))
	if err != nil {
		t.Fatal(err)
	}
	all, errs := rules.LoadAll(filepath.Join("..", "..", "rules"))
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	for _, r := range all {
		if pbs[r.ID] == nil {
			t.Errorf("rule %s has no playbooks/%s.yaml", r.ID, r.ID)
		}
	}
}

func TestLoadPlaybooksRejectsMistakes(t *testing.T) {
	cases := map[string]string{
		"unknown key":    "rule_id: MIM-009\nsteps:\n  - action: open_issue\n    aproval: none\n",
		"unknown action": "rule_id: MIM-009\nsteps:\n  - action: delete_repo\n    approval: none\n",
		"bad approval":   "rule_id: MIM-009\nsteps:\n  - action: open_issue\n    approval: maybe\n",
		"wrong rule_id":  "rule_id: MIM-008\nsteps:\n  - action: open_issue\n    approval: none\n",
		"no steps":       "rule_id: MIM-009\nsteps: []\n",
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "MIM-009.yaml"), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := LoadPlaybooks(dir); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestSafeStepsRunAndRequiredStepsWait(t *testing.T) {
	fake := &fakeGitHub{prs: map[string]int{"attack/s1": 12}}
	e, s := newEngine(t, fake)
	addAlert(t, s, "MIM-001", store.Event{
		EventID: "d1#0", EventType: "workflow.uses_added", Repo: "mimamori-sandbox/web",
		Ref: "refs/heads/attack/s1", Target: "mimamori-attacker/evil-action",
	}, t0)

	n, err := e.Cycle(context.Background(), 50)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Errorf("ran %d steps, want 2 (open_issue, comment_pr)", n)
	}
	want := []string{"open_issue=done", "comment_pr=done", "disable_workflow=pending"}
	if got := statuses(t, s, "d1#0"); strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("statuses = %v, want %v", got, want)
	}
	wantCalls := []string{
		"POST /repos/mimamori-sandbox/web/issues",
		"GET /repos/mimamori-sandbox/web/pulls",
		"POST /repos/mimamori-sandbox/web/issues/12/comments",
	}
	if strings.Join(fake.calls, ",") != strings.Join(wantCalls, ",") {
		t.Errorf("calls = %v, want %v", fake.calls, wantCalls)
	}
	body, _ := fake.bodies[0]["body"].(string)
	for _, want := range []string{"```text\n", "target:   mimamori-attacker/evil-action", "Runbook: https://example.test/runbooks/MIM-001.md"} {
		if !strings.Contains(body, want) {
			t.Errorf("issue body lacks %q:\n%s", want, body)
		}
	}

	// A second cycle must not start the playbook again or repeat any call.
	before := fake.count()
	if _, err := e.Cycle(context.Background(), 50); err != nil {
		t.Fatal(err)
	}
	if fake.count() != before {
		t.Errorf("second cycle made %d more GitHub calls", fake.count()-before)
	}
}

func TestCommentPRSkippedWithoutOpenPR(t *testing.T) {
	fake := &fakeGitHub{}
	e, s := newEngine(t, fake)
	addAlert(t, s, "MIM-003", store.Event{
		EventID: "d2#0", EventType: "github.branch_protection_rule", Repo: "mimamori-sandbox/web", Ref: "main",
	}, t0)
	addAlert(t, s, "MIM-001", store.Event{
		EventID: "d3#0", EventType: "workflow.uses_added", Repo: "mimamori-sandbox/web", Ref: "refs/heads/feature",
	}, t0)
	if _, err := e.Cycle(context.Background(), 50); err != nil {
		t.Fatal(err)
	}
	if got := statuses(t, s, "d2#0"); strings.Join(got, " ") != "open_issue=done restore_protection=pending" {
		t.Errorf("MIM-003 statuses = %v", got)
	}
	if got := statuses(t, s, "d3#0"); got[1] != "comment_pr=skipped" {
		t.Errorf("comment_pr without an open PR = %v, want skipped", got)
	}
}

func TestRefusesReposOutsideSandbox(t *testing.T) {
	fake := &fakeGitHub{}
	e, s := newEngine(t, fake)
	addAlert(t, s, "MIM-003", store.Event{
		EventID: "d4#0", EventType: "github.branch_protection_rule", Repo: "real-company/payments", Ref: "main",
	}, t0)
	if _, err := e.Cycle(context.Background(), 50); err != nil {
		t.Fatal(err)
	}
	if got := statuses(t, s, "d4#0"); got[0] != "open_issue=refused" {
		t.Errorf("statuses = %v, want open_issue=refused", got)
	}
	if fake.count() != 0 {
		t.Errorf("made %d GitHub calls for a repo outside the sandbox", fake.count())
	}
}

func TestOldAlertsGetNoPlaybook(t *testing.T) {
	fake := &fakeGitHub{}
	e, s := newEngine(t, fake)
	// Raised an hour before response was first turned on.
	addAlert(t, s, "MIM-003", store.Event{
		EventID: "d5#0", EventType: "github.branch_protection_rule", Repo: "mimamori-sandbox/web", Ref: "main",
	}, t0.Add(-time.Hour))
	if _, err := e.Cycle(context.Background(), 50); err != nil {
		t.Fatal(err)
	}
	if got := statuses(t, s, "d5#0"); len(got) != 0 {
		t.Errorf("old alert got steps %v", got)
	}
}

func TestReportKeepsEventTextInsideTheCodeBlock(t *testing.T) {
	e := &Engine{Rules: map[string]RuleInfo{}}
	body := e.report(Item{RuleID: "MIM-001", Target: "evil```\n@everyone [click](https://evil.example)", EventID: "x"})
	fence := codeFence("evil```")
	if fence != "````" {
		t.Fatalf("fence = %q, want four backticks", fence)
	}
	start := strings.Index(body, fence+"text\n")
	end := strings.LastIndex(body, fence+"\n")
	if start < 0 || end <= start || !strings.Contains(body[start:end], "@everyone") {
		t.Errorf("event text escaped the code block:\n%s", body)
	}
}

// TestEngineOnPostgres runs the main flow on PostgreSQL in a throwaway
// schema, so the response SQL is proven portable like the rule SQL.
func TestEngineOnPostgres(t *testing.T) {
	dsn := os.Getenv("MIMAMORI_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("MIMAMORI_TEST_PG_DSN not set")
	}
	ctx := context.Background()
	admin, err := store.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.DB.Close()
	schema := fmt.Sprintf("respond_%d", time.Now().UnixNano())
	if _, err := admin.DB.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer admin.DB.ExecContext(ctx, "DROP SCHEMA "+schema+" CASCADE")
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	s, err := store.Open(dsn + sep + "search_path=" + schema)
	if err != nil {
		t.Fatal(err)
	}
	defer s.DB.Close()
	if err := store.CreateSchema(ctx, s.DB, s.Dialect); err != nil {
		t.Fatal(err)
	}

	fake := &fakeGitHub{}
	e := engineOn(t, fake, s)
	slack := &fakeSlack{}
	e.Slack = slack
	addAlert(t, s, "MIM-003", store.Event{
		EventID: "pg#0", EventType: "github.branch_protection_rule", Repo: "mimamori-sandbox/web", Ref: "main",
		ChangedField: "required_approving_review_count", OldValue: "2", NewValue: "0",
	}, t0)
	if err := SaveAlertPost(ctx, s.DB, s.Dialect, "MIM-003", "pg#0", notify.Posted{Channel: "C1", TS: "1.1"}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ { // the second cycle must change nothing
		if _, err := e.Cycle(ctx, 50); err != nil {
			t.Fatal(err)
		}
	}
	if got := statuses(t, s, "pg#0"); strings.Join(got, " ") != "open_issue=done restore_protection=pending" {
		t.Errorf("statuses = %v", got)
	}
	if fake.count() != 1 || len(slack.posts) != 1 {
		t.Errorf("GitHub calls = %d (want 1), approval posts = %d (want 1)", fake.count(), len(slack.posts))
	}
	if _, err := s.DB.Exec("UPDATE actions SET status = 'approved', decided_by = 'UAPPROVER1' WHERE step = 2"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Cycle(ctx, 50); err != nil {
		t.Fatal(err)
	}
	if got := statuses(t, s, "pg#0"); got[1] != "restore_protection=done" || len(slack.updates) != 1 {
		t.Errorf("after approval: statuses %v, updates %v", got, slack.updates)
	}
}

// fakeSlack records approval requests and message updates.
type fakeSlack struct {
	posts   []string // "thread|text"
	blocks  [][]any
	updates []string // "ts|text"
}

func (f *fakeSlack) Post(_ context.Context, thread, text string, blocks []any) (string, error) {
	f.posts = append(f.posts, thread+"|"+text)
	f.blocks = append(f.blocks, blocks)
	return fmt.Sprintf("2000.%d", len(f.posts)), nil
}

func (f *fakeSlack) Update(_ context.Context, ts, text string) error {
	f.updates = append(f.updates, ts+"|"+text)
	return nil
}

func decideStep(t *testing.T, s *store.Store, event string, step int, status string) {
	t.Helper()
	if _, err := s.DB.Exec("UPDATE actions SET status = ?, decided_by = 'UAPPROVER1' WHERE event_id = ? AND step = ?", status, event, step); err != nil {
		t.Fatal(err)
	}
}

func TestApprovalRoundTrip(t *testing.T) {
	ctx := context.Background()
	fake := &fakeGitHub{}
	e, s := newEngine(t, fake)
	slack := &fakeSlack{}
	e.Slack = slack
	addAlert(t, s, "MIM-003", store.Event{
		EventID: "bp#0", EventType: "github.branch_protection_rule", Repo: "mimamori-sandbox/web", Ref: "main",
		ChangedField: "required_approving_review_count", OldValue: "1", NewValue: "0",
	}, t0)
	if err := SaveAlertPost(ctx, s.DB, s.Dialect, "MIM-003", "bp#0", notify.Posted{Channel: "C1", TS: "1000.1"}); err != nil {
		t.Fatal(err)
	}

	// Cycle 1: issue opened, approval requested once, in the alert's thread.
	for i := 0; i < 2; i++ {
		if _, err := e.Cycle(ctx, 50); err != nil {
			t.Fatal(err)
		}
	}
	if len(slack.posts) != 1 || !strings.HasPrefix(slack.posts[0], "1000.1|Approval needed: restore_protection") {
		t.Fatalf("approval posts = %v", slack.posts)
	}
	if !strings.Contains(fmt.Sprint(slack.blocks[0]), "MIM-003|bp#0|2") {
		t.Errorf("buttons do not carry the step: %v", slack.blocks[0])
	}

	// A person approves in Slack (the collector records it); the runner acts.
	decideStep(t, s, "bp#0", 2, StatusApproved)
	calls := fake.count()
	if _, err := e.Cycle(ctx, 50); err != nil {
		t.Fatal(err)
	}
	if fake.count() != calls+1 || fake.calls[calls] != "PATCH /repos/mimamori-sandbox/web/branches/main/protection/required_pull_request_reviews" {
		t.Errorf("calls = %v", fake.calls)
	}
	if got := fake.bodies[calls]["required_approving_review_count"]; got != float64(1) {
		t.Errorf("restored count = %v, want 1", got)
	}
	if got := statuses(t, s, "bp#0"); got[1] != "restore_protection=done" {
		t.Errorf("statuses = %v", got)
	}
	if len(slack.updates) != 1 || !strings.Contains(slack.updates[0], "approved by <@UAPPROVER1>: done") {
		t.Errorf("updates = %v", slack.updates)
	}

	// Nothing more happens on later cycles.
	if _, err := e.Cycle(ctx, 50); err != nil {
		t.Fatal(err)
	}
	if len(slack.posts) != 1 || len(slack.updates) != 1 || fake.count() != calls+1 {
		t.Errorf("extra activity: posts %d, updates %d, calls %d", len(slack.posts), len(slack.updates), fake.count())
	}
}

func TestRejectedStepChangesNothing(t *testing.T) {
	ctx := context.Background()
	fake := &fakeGitHub{}
	e, s := newEngine(t, fake)
	slack := &fakeSlack{}
	e.Slack = slack
	addAlert(t, s, "MIM-001", store.Event{
		EventID: "u#0", EventType: "workflow.uses_added", Repo: "mimamori-sandbox/web",
		Ref: "refs/heads/attack/s1", WorkflowPath: ".github/workflows/mimamori-s1.yml",
	}, t0)
	SaveAlertPost(ctx, s.DB, s.Dialect, "MIM-001", "u#0", notify.Posted{Channel: "C1", TS: "1000.2"})
	if _, err := e.Cycle(ctx, 50); err != nil {
		t.Fatal(err)
	}
	decideStep(t, s, "u#0", 3, StatusRejected)
	calls := fake.count()
	if _, err := e.Cycle(ctx, 50); err != nil {
		t.Fatal(err)
	}
	if fake.count() != calls {
		t.Errorf("a rejected step called GitHub: %v", fake.calls[calls:])
	}
	if len(slack.updates) != 1 || !strings.Contains(slack.updates[0], "rejected by <@UAPPROVER1>") {
		t.Errorf("updates = %v", slack.updates)
	}
}

func TestApprovedDisableWorkflow(t *testing.T) {
	ctx := context.Background()
	fake := &fakeGitHub{}
	e, s := newEngine(t, fake)
	addAlert(t, s, "MIM-001", store.Event{
		EventID: "w#0", EventType: "workflow.uses_added", Repo: "mimamori-sandbox/web",
		Ref: "refs/heads/attack/s1", WorkflowPath: ".github/workflows/mimamori-s1.yml",
	}, t0)
	if _, err := e.Cycle(ctx, 50); err != nil {
		t.Fatal(err)
	}
	decideStep(t, s, "w#0", 3, StatusApproved)
	if _, err := e.Cycle(ctx, 50); err != nil {
		t.Fatal(err)
	}
	if last := fake.calls[len(fake.calls)-1]; last != "PUT /repos/mimamori-sandbox/web/actions/workflows/mimamori-s1.yml/disable" {
		t.Errorf("last call = %s", last)
	}
	if got := statuses(t, s, "w#0"); got[2] != "disable_workflow=done" {
		t.Errorf("statuses = %v", got)
	}
}

func TestRestoreOnlyKnownReviewCount(t *testing.T) {
	e := &Engine{GitHub: nil}
	for _, it := range []Item{
		{ChangedField: "allow_force_pushes_enforcement_level", OldValue: "off", Ref: "main"},
		{ChangedField: "required_approving_review_count", OldValue: "", Ref: "main"},
		{ChangedField: "required_approving_review_count", OldValue: "1", Ref: "release/*"},
	} {
		if status, _ := e.restoreProtection(context.Background(), it); status != StatusFailed {
			t.Errorf("%+v: status %s, want failed (and no GitHub call)", it, status)
		}
	}
}

func TestGitHubErrorsNeverContainTheToken(t *testing.T) {
	const token = "github_pat_SECRET123"
	// A server that echoes the Authorization header back in its error.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "bad credentials: "+r.Header.Get("Authorization"), http.StatusUnauthorized)
	}))
	defer srv.Close()
	c := NewClient(token)
	c.BaseURL = srv.URL
	_, err := c.CreateIssue(context.Background(), "mimamori-sandbox/web", "t", "b")
	if err == nil || strings.Contains(err.Error(), "SECRET123") {
		t.Fatalf("error leaks the token or is missing: %v", err)
	}
}
