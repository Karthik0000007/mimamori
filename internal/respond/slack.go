package respond

import (
	"context"
	"fmt"
	"regexp"

	"github.com/Karthik0000007/mimamori/internal/notify"
	"github.com/Karthik0000007/mimamori/internal/store"
)

// SaveAlertPost remembers the Slack message of an alert (step 0), so
// approval requests and triage can reply in its thread.
func SaveAlertPost(ctx context.Context, q store.Querier, d store.Dialect, rule, event string, p notify.Posted) error {
	if p.TS == "" {
		return nil // incoming webhooks do not return a message ID
	}
	_, err := q.ExecContext(ctx, store.Rebind(d, `INSERT INTO slack_posts (rule_id, event_id, step, channel, ts)
		VALUES (?, ?, 0, ?, ?) ON CONFLICT (rule_id, event_id, step) DO NOTHING`), rule, event, p.Channel, p.TS)
	return err
}

// ActionValue is the button value that identifies one step: "rule|event|step".
// It comes back inside the signed Slack click.
func ActionValue(rule, event string, step int) string {
	return fmt.Sprintf("%s|%s|%d", rule, event, step)
}

// askApproval posts Approve/Reject buttons for every pending step that has
// none yet, as a reply in the alert's thread.
func (e *Engine) askApproval(ctx context.Context, limit int) error {
	db, d := e.Store.DB, e.Store.Dialect
	// p0 is the alert's own message (step 0). The LEFT JOIN on p finds steps
	// that have no approval message yet (p.ts IS NULL).
	rows, err := db.QueryContext(ctx, store.Rebind(d, `
		SELECT x.rule_id, x.event_id, x.step, x.action, COALESCE(a.repo, ''), COALESCE(ev.ref, ''), p0.channel, p0.ts
		FROM actions x
		JOIN alerts a ON a.rule_id = x.rule_id AND a.event_id = x.event_id
		LEFT JOIN events ev ON ev.event_id = x.event_id
		JOIN slack_posts p0 ON p0.rule_id = x.rule_id AND p0.event_id = x.event_id AND p0.step = 0
		LEFT JOIN slack_posts p ON p.rule_id = x.rule_id AND p.event_id = x.event_id AND p.step = x.step
		WHERE x.status = ? AND p.ts IS NULL
		ORDER BY x.created_at, x.rule_id, x.event_id, x.step
		LIMIT ?`), StatusPending, limit)
	if err != nil {
		return err
	}
	type req struct {
		rule, event, action, repo, ref, channel, thread string
		step                                            int
	}
	var todo []req
	for rows.Next() {
		var r req
		if err := rows.Scan(&r.rule, &r.event, &r.step, &r.action, &r.repo, &r.ref, &r.channel, &r.thread); err != nil {
			rows.Close()
			return err
		}
		todo = append(todo, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	for _, r := range todo {
		text := fmt.Sprintf("Approval needed: %s for %s on %s (%s). Only listed approvers can decide.", r.action, r.rule, r.repo, r.ref)
		ts, err := e.Slack.Post(ctx, r.thread, notify.Sanitize(text), notify.ApprovalBlocks(text, ActionValue(r.rule, r.event, r.step)))
		if err != nil {
			e.Log.Warn("approval request failed, will retry", "rule", r.rule, "event", r.event, "step", r.step, "err", err)
			continue
		}
		if _, err := db.ExecContext(ctx, store.Rebind(d, `INSERT INTO slack_posts (rule_id, event_id, step, channel, ts)
			VALUES (?, ?, ?, ?, ?) ON CONFLICT (rule_id, event_id, step) DO NOTHING`),
			r.rule, r.event, r.step, r.channel, ts); err != nil {
			return err
		}
	}
	return nil
}

// slackUserRe matches Slack user IDs. decided_by is checked before it is put
// into a <@...> mention, so a stored value can never inject other markup.
var slackUserRe = regexp.MustCompile(`^[UW][A-Z0-9]{2,20}$`)

// closeDecided replaces the buttons of decided steps with the outcome.
func (e *Engine) closeDecided(ctx context.Context, limit int) error {
	db, d := e.Store.DB, e.Store.Dialect
	rows, err := db.QueryContext(ctx, store.Rebind(d, `
		SELECT x.rule_id, x.event_id, x.step, x.action, x.status,
		       COALESCE(x.detail, ''), COALESCE(x.decided_by, ''), p.ts
		FROM actions x
		JOIN slack_posts p ON p.rule_id = x.rule_id AND p.event_id = x.event_id AND p.step = x.step
		WHERE p.closed_at IS NULL AND x.status NOT IN (?, ?, ?)
		LIMIT ?`), StatusPending, StatusApproved, StatusQueued, limit)
	if err != nil {
		return err
	}
	type done struct {
		rule, event, action, status, detail, by, ts string
		step                                        int
	}
	var todo []done
	for rows.Next() {
		var r done
		if err := rows.Scan(&r.rule, &r.event, &r.step, &r.action, &r.status, &r.detail, &r.by, &r.ts); err != nil {
			rows.Close()
			return err
		}
		todo = append(todo, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	for _, r := range todo {
		who := "someone"
		if slackUserRe.MatchString(r.by) {
			who = "<@" + r.by + ">"
		}
		var text string
		if r.status == StatusRejected {
			text = fmt.Sprintf("%s for %s was rejected by %s. Nothing was changed.", r.action, r.rule, who)
		} else {
			text = fmt.Sprintf("%s for %s was approved by %s: %s. %s", r.action, r.rule, who, r.status, notify.Sanitize(r.detail))
		}
		if err := e.Slack.Update(ctx, r.ts, text); err != nil {
			e.Log.Warn("closing approval message failed, will retry", "rule", r.rule, "step", r.step, "err", err)
			continue
		}
		if _, err := db.ExecContext(ctx, store.Rebind(d,
			"UPDATE slack_posts SET closed_at = ? WHERE rule_id = ? AND event_id = ? AND step = ?"),
			store.FormatTime(e.Now()), r.rule, r.event, r.step); err != nil {
			return err
		}
	}
	return nil
}
