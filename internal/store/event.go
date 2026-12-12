package store

import (
	"context"
	"fmt"
	"strings"
	"unicode/utf8"
)

// RawLimit is how much of the original payload is kept in events.raw.
const RawLimit = 4 * 1024

// Event is one row of the events table. Every field is text; an empty string
// is stored as NULL. The json tags are the column names, which lets rule
// fixtures be decoded straight into Event (with unknown fields rejected).
type Event struct {
	EventID          string `json:"event_id"`
	TS               string `json:"ts"`
	IngestedAt       string `json:"ingested_at"`
	Source           string `json:"source"`
	EventType        string `json:"event_type"`
	Action           string `json:"action"`
	Actor            string `json:"actor"`
	ActorType        string `json:"actor_type"`
	Repo             string `json:"repo"`
	Ref              string `json:"ref"`
	WorkflowPath     string `json:"workflow_path"`
	WorkflowTriggers string `json:"workflow_triggers"`
	Target           string `json:"target"`
	TargetOwner      string `json:"target_owner"`
	TargetRef        string `json:"target_ref"`
	TargetRefType    string `json:"target_ref_type"`
	StepRun          string `json:"step_run"`
	ChangedField     string `json:"changed_field"`
	OldValue         string `json:"old_value"`
	NewValue         string `json:"new_value"`
	Namespace        string `json:"namespace"`
	Raw              string `json:"raw"`
}

// eventColumns must stay in the same order as the values returned by values().
var eventColumns = []string{
	"event_id", "ts", "ingested_at", "source", "event_type", "action",
	"actor", "actor_type", "repo", "ref", "workflow_path", "workflow_triggers",
	"target", "target_owner", "target_ref", "target_ref_type", "step_run",
	"changed_field", "old_value", "new_value", "namespace", "raw",
}

func (e *Event) values() []any {
	fields := []string{
		e.EventID, e.TS, e.IngestedAt, e.Source, e.EventType, e.Action,
		e.Actor, e.ActorType, e.Repo, e.Ref, e.WorkflowPath, e.WorkflowTriggers,
		e.Target, e.TargetOwner, e.TargetRef, e.TargetRefType, e.StepRun,
		e.ChangedField, e.OldValue, e.NewValue, e.Namespace, e.Raw,
	}
	out := make([]any, len(fields))
	for i, f := range fields {
		if f == "" {
			out[i] = nil // database/sql sends nil as SQL NULL
		} else {
			out[i] = Clean(f)
		}
	}
	return out
}

// Clean makes attacker-controlled text safe to store. PostgreSQL rejects NUL
// bytes and invalid UTF-8 in TEXT columns, so without this a workflow file
// containing a NUL byte would make the insert fail and the event would be lost.
func Clean(s string) string {
	s = strings.ToValidUTF8(s, "�")
	return strings.ReplaceAll(s, "\x00", "�")
}

var insertEventSQL = "INSERT INTO events (" + strings.Join(eventColumns, ", ") +
	") VALUES (" + strings.TrimSuffix(strings.Repeat("?, ", len(eventColumns)), ", ") +
	") ON CONFLICT (event_id) DO NOTHING"

// InsertEvents writes events and returns how many were new. A redelivered
// webhook keeps its event_id, so ON CONFLICT DO NOTHING makes replays harmless
// (valid syntax on both SQLite 3.24+ and PostgreSQL).
func InsertEvents(ctx context.Context, q Querier, d Dialect, events []Event) (int64, error) {
	query := Rebind(d, insertEventSQL)
	var inserted int64
	for i := range events {
		e := &events[i]
		if e.EventID == "" || e.TS == "" || e.IngestedAt == "" || e.Source == "" || e.EventType == "" {
			return inserted, fmt.Errorf("event %d: event_id, ts, ingested_at, source and event_type are required", i)
		}
		res, err := q.ExecContext(ctx, query, e.values()...)
		if err != nil {
			return inserted, fmt.Errorf("insert %s: %w", e.EventID, err)
		}
		n, _ := res.RowsAffected()
		inserted += n
	}
	return inserted, nil
}

// Truncate cuts s to at most n bytes without splitting a UTF-8 character.
func Truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	// A cut can land inside a multi-byte character (at most 3 stray bytes).
	// Drop bytes from the end until the last character is complete again.
	for i := 0; i < utf8.UTFMax-1 && !utf8.ValidString(s); i++ {
		s = s[:len(s)-1]
	}
	return s
}

// InsertEvents writes events to this store. It lets *Store satisfy the
// collector's Sink interface.
func (s *Store) InsertEvents(ctx context.Context, events []Event) (int64, error) {
	return InsertEvents(ctx, s.DB, s.Dialect, events)
}
