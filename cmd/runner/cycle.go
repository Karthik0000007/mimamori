package main

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/Karthik0000007/mimamori/internal/alerts"
	"github.com/Karthik0000007/mimamori/internal/notify"
	"github.com/Karthik0000007/mimamori/internal/respond"
	"github.com/Karthik0000007/mimamori/internal/rules"
	"github.com/Karthik0000007/mimamori/internal/store"
)

// overlap is how far each cycle looks back before the previous cycle.
// Re-reading a little is free (the alerts primary key drops duplicates) and
// covers events whose insert finished just after the previous cycle started.
const overlap = 2 * time.Minute

const stateKey = "last_cycle"

// notifyBatch caps how many alerts one cycle sends, so a flood of alerts
// cannot delay the next rule run for long.
const notifyBatch = 50

// Runner holds everything a cycle needs.
type Runner struct {
	Store       *store.Store
	Rules       []*rules.Rule
	Notifier    notify.Notifier
	RunbookBase string          // prefix for runbook links, e.g. https://github.com/o/r/blob/main/
	Respond     *respond.Engine // nil when MIMAMORI_RESPONSE_TOKEN is not set
	Log         *slog.Logger
	Now         func() time.Time // replaced in tests
}

// Result reports what one cycle did.
type Result struct {
	NewAlerts  int
	Notified   int
	RuleErrors int
	ActionsRun int
}

// Cycle runs every rule once, stores new alerts, then sends pending alerts.
func (r *Runner) Cycle(ctx context.Context) (Result, error) {
	var res Result
	db, d := r.Store.DB, r.Store.Dialect

	// Take the time BEFORE querying. Events ingested while the rules run have
	// a later ingested_at and are picked up by the next cycle.
	start := r.Now().UTC()
	since, err := r.since(ctx, start)
	if err != nil {
		return res, err
	}

	for _, rule := range r.Rules {
		ids, err := rule.Execute(ctx, db, d, since)
		if err != nil {
			// One broken rule must not stop the others.
			res.RuleErrors++
			r.Log.Error("rule failed", "rule", rule.ID, "err", err)
			continue
		}
		for _, id := range ids {
			isNew, err := alerts.Insert(ctx, db, d, rule.ID, rule.Severity, id, start)
			if err != nil {
				return res, err
			}
			if isNew {
				res.NewAlerts++
				r.Log.Info("new alert", "rule", rule.ID, "event", id)
			}
		}
	}

	// "Upsert": insert the state row, or update it if it exists. Same syntax
	// on SQLite and PostgreSQL.
	if _, err := db.ExecContext(ctx, store.Rebind(d, `INSERT INTO runner_state (key, value) VALUES (?, ?)
		ON CONFLICT (key) DO UPDATE SET value = excluded.value`), stateKey, store.FormatTime(start)); err != nil {
		return res, err
	}
	res.Notified, err = r.notifyPending(ctx)
	if err != nil || r.Respond == nil {
		return res, err
	}
	// Playbooks start only after the alert reached people, so a person
	// always hears about an alert before anything changes in GitHub.
	res.ActionsRun, err = r.Respond.Cycle(ctx, notifyBatch)
	return res, err
}

// since returns the window start: the last cycle minus the overlap, or the
// epoch on the very first run (so existing events are evaluated once).
func (r *Runner) since(ctx context.Context, now time.Time) (string, error) {
	var last string
	err := r.Store.DB.QueryRowContext(ctx, store.Rebind(r.Store.Dialect,
		"SELECT value FROM runner_state WHERE key = ?"), stateKey).Scan(&last)
	if errors.Is(err, sql.ErrNoRows) {
		return rules.Epoch, nil
	}
	if err != nil {
		return "", err
	}
	t, err := time.Parse(store.TimeFormat, last)
	if err != nil || t.After(now) {
		// Bad or future state (clock moved back): rescan everything; the
		// primary key keeps alerts unique.
		return rules.Epoch, nil
	}
	return store.FormatTime(t.Add(-overlap)), nil
}

// notifyPending sends alerts whose notified_at is still NULL. A failed send
// leaves it NULL, so the next cycle retries instead of losing the alert.
func (r *Runner) notifyPending(ctx context.Context) (int, error) {
	db, d := r.Store.DB, r.Store.Dialect
	list, err := alerts.Pending(ctx, db, d, notifyBatch)
	if err != nil {
		return 0, err
	}
	byID := map[string]*rules.Rule{}
	for _, rule := range r.Rules {
		byID[rule.ID] = rule
	}

	sent := 0
	for _, a := range list {
		msg := notify.Alert{
			RuleID: a.RuleID, Severity: a.Severity, EventID: a.EventID,
			Repo: a.Repo, Ref: a.Ref, Actor: a.Actor, Target: a.Target,
			WorkflowPath: a.WorkflowPath, EventTime: a.EventTime,
		}
		if rule := byID[a.RuleID]; rule != nil {
			msg.Title = rule.Title
			if r.RunbookBase != "" {
				msg.RunbookURL = strings.TrimSuffix(r.RunbookBase, "/") + "/" + rule.Runbook
			}
		}
		posted, err := r.Notifier.Notify(ctx, msg)
		if err != nil {
			// notify errors never contain the webhook URL or token (see internal/notify).
			r.Log.Warn("notify failed, will retry next cycle", "rule", a.RuleID, "event", a.EventID, "err", err)
			continue
		}
		if err := alerts.MarkNotified(ctx, db, d, a.RuleID, a.EventID, r.Now()); err != nil {
			return sent, err
		}
		// Remember the Slack message so approvals and triage reply in its thread.
		if err := respond.SaveAlertPost(ctx, db, d, a.RuleID, a.EventID, posted); err != nil {
			return sent, err
		}
		sent++
	}
	return sent, nil
}

// Run calls Cycle every interval until ctx is cancelled.
func (r *Runner) Run(ctx context.Context, interval time.Duration) error {
	// A Ticker sends on its channel C every interval.
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		res, err := r.Cycle(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil // shutting down
			}
			r.Log.Error("cycle failed", "err", err)
		} else if res.NewAlerts > 0 || res.Notified > 0 || res.RuleErrors > 0 || res.ActionsRun > 0 {
			r.Log.Info("cycle", "new_alerts", res.NewAlerts, "notified", res.Notified,
				"rule_errors", res.RuleErrors, "actions_run", res.ActionsRun)
		}
		// select waits for whichever happens first: shutdown or the next tick.
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}
