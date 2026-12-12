// Package alerts writes and reads the alerts table. Inserts are idempotent:
// the primary key (rule_id, event_id) means running a rule twice over the same
// events never creates a second alert.
package alerts

import (
	"context"
	"time"

	"github.com/Karthik0000007/mimamori/internal/store"
)

// Insert creates an alert for eventID, copying repo and actor from the event.
// It returns true if the alert is new and false if it already existed.
//
// INSERT ... SELECT reads the event row in the same statement. SQLite needs a
// WHERE clause there to tell ON CONFLICT apart from a join's ON; we have one.
func Insert(ctx context.Context, q store.Querier, d store.Dialect, ruleID, severity, eventID string, now time.Time) (bool, error) {
	res, err := q.ExecContext(ctx, store.Rebind(d, `INSERT INTO alerts
		(rule_id, event_id, severity, repo, actor, first_seen)
		SELECT ?, e.event_id, ?, e.repo, e.actor, ?
		FROM events e WHERE e.event_id = ?
		ON CONFLICT (rule_id, event_id) DO NOTHING`),
		ruleID, severity, store.FormatTime(now), eventID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// Alert is an alert joined with the event that caused it.
type Alert struct {
	RuleID, EventID, Severity string
	Repo, Actor               string
	Ref, Target, WorkflowPath string
	EventTime                 string // events.ts
	FirstSeen                 string
}

// Pending returns up to limit alerts that have not been sent yet, oldest first.
func Pending(ctx context.Context, q store.Querier, d store.Dialect, limit int) ([]Alert, error) {
	rows, err := q.QueryContext(ctx, store.Rebind(d, `
		SELECT a.rule_id, a.event_id, a.severity,
		       COALESCE(a.repo, ''), COALESCE(a.actor, ''),
		       COALESCE(e.ref, ''), COALESCE(e.target, ''), COALESCE(e.workflow_path, ''),
		       COALESCE(e.ts, ''), a.first_seen
		FROM alerts a LEFT JOIN events e ON e.event_id = a.event_id
		WHERE a.notified_at IS NULL
		ORDER BY a.first_seen, a.rule_id, a.event_id
		LIMIT ?`), limit)
	if err != nil {
		return nil, err
	}
	// defer runs rows.Close() when this function returns. All rows are read
	// into a slice first, so the caller can run UPDATEs afterwards: with
	// SQLite there is a single connection, and open rows would block them.
	defer rows.Close()
	var out []Alert
	for rows.Next() {
		var a Alert
		if err := rows.Scan(&a.RuleID, &a.EventID, &a.Severity, &a.Repo, &a.Actor,
			&a.Ref, &a.Target, &a.WorkflowPath, &a.EventTime, &a.FirstSeen); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// MarkNotified records that the alert reached Slack.
func MarkNotified(ctx context.Context, q store.Querier, d store.Dialect, ruleID, eventID string, now time.Time) error {
	_, err := q.ExecContext(ctx, store.Rebind(d,
		`UPDATE alerts SET notified_at = ? WHERE rule_id = ? AND event_id = ?`),
		store.FormatTime(now), ruleID, eventID)
	return err
}
