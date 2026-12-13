package triage

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/Karthik0000007/mimamori/internal/store"
)

// Statuses of a triage row.
const (
	StatusPosted      = "posted"
	StatusInvalid     = "invalid"
	StatusUnavailable = "unavailable"
)

// sinceKey is the runner_state row that records when triage was first turned
// on, so old alerts are not triaged all at once.
const sinceKey = "triage_since"

// RuleText is the trusted text about one rule that goes into the prompt.
type RuleText struct {
	Title, Description, Severity, Runbook string
}

// Poster posts a reply in a Slack thread (notify.SlackBot in production).
type Poster interface {
	Post(ctx context.Context, threadTS, text string, blocks []any) (string, error)
}

// Worker triages alerts one at a time. It runs in its own goroutine next to
// the detection loop, so a slow model never delays detection or alerting.
type Worker struct {
	Store *store.Store
	Model Model
	Slack Poster
	Rules map[string]RuleText // by rule ID
	Log   *slog.Logger
	Now   func() time.Time
}

// Run triages until ctx is cancelled, checking for new alerts every interval.
func (w *Worker) Run(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		// Work through everything waiting, one alert per call.
		for {
			did, err := w.Step(ctx)
			if err != nil {
				if ctx.Err() == nil {
					w.Log.Error("triage failed", "err", err)
				}
				break
			}
			if !did {
				break
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Step does one unit of work: post one stored triage message, or triage one
// new alert. It reports whether there was anything to do.
//
// Storing the message before posting it means a Slack failure is retried
// later without asking the model again, and the model is never asked twice
// about the same alert.
func (w *Worker) Step(ctx context.Context) (bool, error) {
	did, err := w.postOne(ctx)
	if did || err != nil {
		return did, err
	}
	return w.triageOne(ctx)
}

// triageOne asks the model about the oldest alert that has a Slack message
// but no triage row yet.
func (w *Worker) triageOne(ctx context.Context) (bool, error) {
	db, d := w.Store.DB, w.Store.Dialect
	now := store.FormatTime(w.Now())
	if _, err := db.ExecContext(ctx, store.Rebind(d,
		"INSERT INTO runner_state (key, value) VALUES (?, ?) ON CONFLICT (key) DO NOTHING"), sinceKey, now); err != nil {
		return false, err
	}
	// slack_posts step 0 is the alert's own message: triage replies there.
	var in Input
	err := db.QueryRowContext(ctx, store.Rebind(d, `
		SELECT a.rule_id, a.event_id,
		       COALESCE(e.event_type, ''), COALESCE(e.action, ''), COALESCE(e.repo, ''),
		       COALESCE(e.ref, ''), COALESCE(e.actor, ''), COALESCE(e.target, ''),
		       COALESCE(e.workflow_path, ''), COALESCE(e.changed_field, ''),
		       COALESCE(e.old_value, ''), COALESCE(e.new_value, ''),
		       COALESCE(e.step_run, ''), COALESCE(e.namespace, '')
		FROM alerts a
		JOIN slack_posts p ON p.rule_id = a.rule_id AND p.event_id = a.event_id AND p.step = 0
		LEFT JOIN events e ON e.event_id = a.event_id
		WHERE a.first_seen >= (SELECT value FROM runner_state WHERE key = ?)
		  AND NOT EXISTS (SELECT 1 FROM triage t WHERE t.rule_id = a.rule_id AND t.event_id = a.event_id)
		ORDER BY a.first_seen, a.rule_id, a.event_id
		LIMIT 1`), sinceKey).Scan(&in.RuleID, &in.EventID,
		&in.EventType, &in.Action, &in.Repo, &in.Ref, &in.Actor, &in.Target,
		&in.WorkflowPath, &in.ChangedField, &in.OldValue, &in.NewValue, &in.StepRun, &in.Namespace)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	rt := w.Rules[in.RuleID]
	in.RuleTitle, in.RuleDescription, in.Severity, in.Runbook = rt.Title, rt.Description, rt.Severity, rt.Runbook

	status, detail, msg := Triage(ctx, w.Model, in)
	if ctx.Err() != nil {
		return false, ctx.Err() // shutting down: do not record "unavailable"
	}
	if status != StatusPosted {
		w.Log.Warn("triage not posted as a summary", "rule", in.RuleID, "event", in.EventID, "status", status, "detail", detail)
	}
	// ON CONFLICT DO NOTHING: if two runners raced, the first answer stays.
	_, err = db.ExecContext(ctx, store.Rebind(d, `
		INSERT INTO triage (rule_id, event_id, status, detail, model, message, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT (rule_id, event_id) DO NOTHING`),
		in.RuleID, in.EventID, status, detail, w.Model.Name(), msg, store.FormatTime(w.Now()))
	return true, err
}

// Triage runs the model on one alert and returns the status, a short reason
// when it failed, and the text to post.
func Triage(ctx context.Context, m Model, in Input) (status, detail, message string) {
	raw, err := m.Generate(ctx, System, Prompt(in, NewNonce()))
	if err != nil {
		return StatusUnavailable, store.Truncate(err.Error(), 300), Unavailable("the local model did not answer")
	}
	r, err := Validate(raw, in)
	if err != nil {
		return StatusInvalid, err.Error(), Unavailable("the model's answer failed a safety check: " + err.Error())
	}
	return StatusPosted, "", Message(r, m.Name())
}

// postOne posts one stored message that Slack has not accepted yet.
func (w *Worker) postOne(ctx context.Context) (bool, error) {
	db, d := w.Store.DB, w.Store.Dialect
	var rule, event, msg, thread string
	err := db.QueryRowContext(ctx, store.Rebind(d, `
		SELECT t.rule_id, t.event_id, t.message, p.ts
		FROM triage t
		JOIN slack_posts p ON p.rule_id = t.rule_id AND p.event_id = t.event_id AND p.step = 0
		WHERE t.posted_at IS NULL
		ORDER BY t.created_at, t.rule_id, t.event_id
		LIMIT 1`)).Scan(&rule, &event, &msg, &thread)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if _, err := w.Slack.Post(ctx, thread, escape(msg), nil); err != nil {
		return false, err // retried on the next tick
	}
	_, err = db.ExecContext(ctx, store.Rebind(d,
		"UPDATE triage SET posted_at = ? WHERE rule_id = ? AND event_id = ?"),
		store.FormatTime(w.Now()), rule, event)
	return true, err
}

// escape stops Slack from reading <...> as a link or mention and & as an
// entity. Validate already refused links; this is a second layer.
func escape(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;") // first, so "&lt;" is not escaped twice
	s = strings.ReplaceAll(s, "<", "&lt;")
	return strings.ReplaceAll(s, ">", "&gt;")
}
