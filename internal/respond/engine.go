package respond

import (
	"context"
	"fmt"
	"log/slog"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/Karthik0000007/mimamori/internal/store"
)

// Action statuses (see the actions table in db/schema.sql).
const (
	StatusQueued   = "queued"
	StatusPending  = "pending"
	StatusApproved = "approved" // set by the collector after a verified Slack click
	StatusRejected = "rejected" // set by the collector; final
	StatusDone     = "done"
	StatusFailed   = "failed"
	StatusSkipped  = "skipped"
	StatusRefused  = "refused"
)

// sinceKey is the runner_state row that records when response was first
// turned on. Only alerts from that moment on get a playbook, so enabling
// response does not open issues for every old alert in the database.
const sinceKey = "respond_since"

// RuleInfo is what the engine shows about a rule in issues and comments.
type RuleInfo struct {
	Title      string
	RunbookURL string
}

// Messenger posts and edits Slack messages (notify.SlackBot in production).
type Messenger interface {
	Post(ctx context.Context, threadTS, text string, blocks []any) (string, error)
	Update(ctx context.Context, ts, text string) error
}

// Engine starts playbooks, runs their safe steps, asks for approval of the
// risky ones in Slack, and runs those once a person approved them.
type Engine struct {
	Store      *store.Store
	Playbooks  map[string]*Playbook
	Rules      map[string]RuleInfo
	GitHub     GitHub
	Slack      Messenger // nil: no approval requests are posted
	SandboxOrg string    // every GitHub write must stay inside this org
	Log        *slog.Logger
	Now        func() time.Time
}

// Item is one playbook step joined with its alert and event.
type Item struct {
	RuleID, EventID    string
	Step               int
	Action             string
	Severity           string
	Repo, Actor, Ref   string
	Target, Workflow   string
	ChangedField       string
	OldValue, NewValue string
	EventTime          string
}

// Cycle starts playbooks for new notified alerts, runs queued and approved
// steps, posts approval requests and closes decided ones in Slack. It returns
// how many steps it ran.
func (e *Engine) Cycle(ctx context.Context, limit int) (int, error) {
	if err := e.start(ctx, limit); err != nil {
		return 0, err
	}
	n, err := e.run(ctx, StatusQueued, limit)
	if err != nil {
		return n, err
	}
	m, err := e.run(ctx, StatusApproved, limit)
	if err != nil || e.Slack == nil {
		return n + m, err
	}
	if err := e.askApproval(ctx, limit); err != nil {
		return n + m, err
	}
	return n + m, e.closeDecided(ctx, limit)
}

// start inserts the playbook steps of every notified alert that has none yet.
func (e *Engine) start(ctx context.Context, limit int) error {
	db, d := e.Store.DB, e.Store.Dialect
	now := store.FormatTime(e.Now())
	// Record the first time response ran; keep it on later runs.
	if _, err := db.ExecContext(ctx, store.Rebind(d,
		"INSERT INTO runner_state (key, value) VALUES (?, ?) ON CONFLICT (key) DO NOTHING"), sinceKey, now); err != nil {
		return err
	}
	rows, err := db.QueryContext(ctx, store.Rebind(d, `
		SELECT a.rule_id, a.event_id FROM alerts a
		WHERE a.notified_at IS NOT NULL
		  AND a.first_seen >= (SELECT value FROM runner_state WHERE key = ?)
		  AND NOT EXISTS (SELECT 1 FROM actions x WHERE x.rule_id = a.rule_id AND x.event_id = a.event_id)
		ORDER BY a.first_seen, a.rule_id, a.event_id
		LIMIT ?`), sinceKey, limit)
	if err != nil {
		return err
	}
	type key struct{ rule, event string }
	var todo []key
	for rows.Next() {
		var k key
		if err := rows.Scan(&k.rule, &k.event); err != nil {
			rows.Close()
			return err
		}
		todo = append(todo, k)
	}
	rows.Close() // read everything before writing: SQLite has one connection
	if err := rows.Err(); err != nil {
		return err
	}

	ins := store.Rebind(d, `INSERT INTO actions
		(rule_id, event_id, step, action, approval, status, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (rule_id, event_id, step) DO NOTHING`)
	for _, k := range todo {
		pb := e.Playbooks[k.rule]
		if pb == nil {
			continue // every rule has a playbook (a test checks this)
		}
		for i, s := range pb.Steps {
			status := StatusQueued
			if s.Approval == ApprovalRequired {
				status = StatusPending
			}
			if _, err := db.ExecContext(ctx, ins, k.rule, k.event, i+1, s.Action, s.Approval, status, now, now); err != nil {
				return err
			}
		}
		e.Log.Info("playbook started", "rule", k.rule, "event", k.event, "steps", len(pb.Steps))
	}
	return nil
}

// itemsWithStatus returns steps in the given status with their alert context.
func (e *Engine) itemsWithStatus(ctx context.Context, status string, limit int) ([]Item, error) {
	rows, err := e.Store.DB.QueryContext(ctx, store.Rebind(e.Store.Dialect, `
		SELECT x.rule_id, x.event_id, x.step, x.action, a.severity,
		       COALESCE(a.repo, ''), COALESCE(a.actor, ''), COALESCE(ev.ref, ''),
		       COALESCE(ev.target, ''), COALESCE(ev.workflow_path, ''),
		       COALESCE(ev.changed_field, ''), COALESCE(ev.old_value, ''),
		       COALESCE(ev.new_value, ''), COALESCE(ev.ts, '')
		FROM actions x
		JOIN alerts a ON a.rule_id = x.rule_id AND a.event_id = x.event_id
		LEFT JOIN events ev ON ev.event_id = x.event_id
		WHERE x.status = ?
		ORDER BY x.created_at, x.rule_id, x.event_id, x.step
		LIMIT ?`), status, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Item
	for rows.Next() {
		var it Item
		if err := rows.Scan(&it.RuleID, &it.EventID, &it.Step, &it.Action, &it.Severity,
			&it.Repo, &it.Actor, &it.Ref, &it.Target, &it.Workflow,
			&it.ChangedField, &it.OldValue, &it.NewValue, &it.EventTime); err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// run executes every step in status from: queued (automatic) or approved.
func (e *Engine) run(ctx context.Context, from string, limit int) (int, error) {
	items, err := e.itemsWithStatus(ctx, from, limit)
	if err != nil {
		return 0, err
	}
	for _, it := range items {
		status, detail := e.execute(ctx, it)
		if err := e.finish(ctx, it, from, status, detail); err != nil {
			return 0, err
		}
		e.Log.Info("action", "rule", it.RuleID, "event", it.EventID, "action", it.Action, "status", status, "detail", detail)
	}
	return len(items), nil
}

// finish records the result. "AND status = ?" makes the update a no-op if
// the step was already changed by someone else.
func (e *Engine) finish(ctx context.Context, it Item, from, status, detail string) error {
	_, err := e.Store.DB.ExecContext(ctx, store.Rebind(e.Store.Dialect, `UPDATE actions
		SET status = ?, detail = ?, updated_at = ?
		WHERE rule_id = ? AND event_id = ? AND step = ? AND status = ?`),
		status, store.Truncate(detail, 500), store.FormatTime(e.Now()),
		it.RuleID, it.EventID, it.Step, from)
	return err
}

// inSandbox reports whether repo ("owner/name") belongs to the sandbox org.
func (e *Engine) inSandbox(repo string) bool {
	owner, _, ok := strings.Cut(repo, "/")
	return ok && e.SandboxOrg != "" && strings.EqualFold(owner, e.SandboxOrg)
}

// execute runs one action and returns its status and a short detail.
func (e *Engine) execute(ctx context.Context, it Item) (string, string) {
	if it.Repo == "" {
		return StatusSkipped, "event has no repository"
	}
	if !e.inSandbox(it.Repo) {
		return StatusRefused, fmt.Sprintf("%s is outside sandbox org %s", it.Repo, e.SandboxOrg)
	}
	switch it.Action {
	case ActOpenIssue:
		url, err := e.GitHub.CreateIssue(ctx, it.Repo, e.issueTitle(it), e.report(it))
		if err != nil {
			return StatusFailed, err.Error()
		}
		return StatusDone, url
	case ActCommentPR:
		branch, ok := strings.CutPrefix(it.Ref, "refs/heads/")
		if !ok {
			return StatusSkipped, "not a branch push"
		}
		n, found, err := e.GitHub.OpenPRForBranch(ctx, it.Repo, branch)
		if err != nil {
			return StatusFailed, err.Error()
		}
		if !found {
			return StatusSkipped, "no open pull request for this branch"
		}
		if err := e.GitHub.CommentOnIssue(ctx, it.Repo, n, e.report(it)); err != nil {
			return StatusFailed, err.Error()
		}
		return StatusDone, fmt.Sprintf("commented on #%d", n)
	case ActRestoreProtection:
		return e.restoreProtection(ctx, it)
	case ActDisableWorkflow:
		file := path.Base(it.Workflow)
		if it.Workflow == "" || file == "." || file == "/" {
			return StatusSkipped, "event has no workflow file"
		}
		if err := e.GitHub.DisableWorkflow(ctx, it.Repo, file); err != nil {
			return StatusFailed, err.Error()
		}
		return StatusDone, "disabled " + file
	}
	return StatusFailed, "action " + it.Action + " cannot run automatically"
}

// restoreProtection puts the required review count back to its value before
// the event. Only that setting on a plain branch name can be restored
// automatically; anything else is reported for a human to fix.
func (e *Engine) restoreProtection(ctx context.Context, it Item) (string, string) {
	if it.ChangedField != "required_approving_review_count" {
		return StatusFailed, "only a lowered review count can be restored automatically; fix " + it.ChangedField + " by hand"
	}
	n, err := strconv.Atoi(it.OldValue)
	if err != nil || n < 0 || n > 6 { // GitHub allows 0 to 6 required reviews
		return StatusFailed, "previous review count is unknown"
	}
	if it.Ref == "" || strings.ContainsAny(it.Ref, "*?[") {
		return StatusFailed, "protection pattern " + it.Ref + " is not a single branch"
	}
	if err := e.GitHub.SetRequiredReviews(ctx, it.Repo, it.Ref, n); err != nil {
		return StatusFailed, err.Error()
	}
	return StatusDone, fmt.Sprintf("required reviews on %s restored to %d", it.Ref, n)
}

func (e *Engine) issueTitle(it Item) string {
	// The title is built only from our own rule.yaml text, never from the event.
	return fmt.Sprintf("[%s] %s", it.RuleID, e.Rules[it.RuleID].Title)
}

// report is the Markdown body of issues and PR comments. Event values are
// attacker-controlled, so they go inside one code block, where GitHub shows
// them literally: no links, no @mentions and no formatting.
func (e *Engine) report(it Item) string {
	var fields strings.Builder
	line := func(label, v string) {
		if v != "" {
			fmt.Fprintf(&fields, "%-9s %s\n", label+":", v)
		}
	}
	line("rule", it.RuleID)
	line("severity", it.Severity)
	line("repo", it.Repo)
	line("ref", it.Ref)
	line("actor", it.Actor)
	line("target", it.Target)
	line("workflow", it.Workflow)
	line("setting", it.ChangedField)
	line("old", it.OldValue)
	line("new", it.NewValue)
	line("time", it.EventTime)
	line("event", it.EventID)
	text := fields.String()

	info := e.Rules[it.RuleID]
	var b strings.Builder
	fmt.Fprintf(&b, "Mimamori raised **%s: %s**.\n\n", it.RuleID, info.Title)
	fence := codeFence(text)
	b.WriteString(fence + "text\n" + text + fence + "\n\n")
	if info.RunbookURL != "" {
		fmt.Fprintf(&b, "Runbook: %s\n\n", info.RunbookURL)
	}
	b.WriteString("Opened automatically by the Mimamori response engine. Risky steps wait for approval in Slack.\n")
	return b.String()
}

// codeFence returns a backtick fence longer than any backtick run in s, so
// text inside the block cannot close it early.
func codeFence(s string) string {
	longest, run := 0, 0
	for _, r := range s {
		if r == '`' {
			run++
			longest = max(longest, run)
		} else {
			run = 0
		}
	}
	return strings.Repeat("`", max(3, longest+1))
}
