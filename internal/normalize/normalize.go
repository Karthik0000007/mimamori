// Package normalize turns GitHub webhook payloads into rows of the events
// table. It does no I/O of its own apart from fetching workflow files through
// the FileFetcher it is given, so it is easy to test.
package normalize

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Karthik0000007/mimamori/internal/ghapi"
	"github.com/Karthik0000007/mimamori/internal/store"
	"github.com/Karthik0000007/mimamori/internal/workflow"
)

// Delivery is one webhook as received, after its signature was checked.
type Delivery struct {
	ID         string    // X-GitHub-Delivery header, unique per delivery
	Event      string    // X-GitHub-Event header, e.g. "push"
	Body       []byte    // the JSON payload
	ReceivedAt time.Time // when the collector read it
}

// ErrBadPayload wraps errors caused by the payload itself (not by GitHub or
// the network), so the HTTP handler can answer 400 instead of 500.
var ErrBadPayload = errors.New("bad payload")

// Normalizer converts deliveries to events.
type Normalizer struct {
	Files ghapi.FileFetcher
}

// Normalize returns the events for one delivery. Unknown event types return
// no events and no error.
func (n *Normalizer) Normalize(ctx context.Context, d Delivery) ([]store.Event, error) {
	var evs []store.Event
	var err error
	switch d.Event {
	case "push":
		evs, err = n.push(ctx, d)
	case "branch_protection_rule":
		evs, err = branchProtection(d)
	case "deploy_key":
		evs, err = deployKey(d)
	default:
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	// Fields every row shares. The index suffix makes event_id unique per row
	// but stable across redeliveries of the same webhook.
	raw := store.Truncate(string(d.Body), store.RawLimit)
	for i := range evs {
		evs[i].EventID = fmt.Sprintf("%s#%d", d.ID, i)
		evs[i].Source = "github"
		evs[i].IngestedAt = store.FormatTime(d.ReceivedAt)
		if evs[i].TS == "" {
			evs[i].TS = evs[i].IngestedAt
		}
		evs[i].Raw = raw
	}
	return evs, nil
}

type sender struct {
	Login string `json:"login"`
	Type  string `json:"type"`
}

type pushPayload struct {
	Ref        string `json:"ref"`
	Before     string `json:"before"`
	After      string `json:"after"`
	Deleted    bool   `json:"deleted"`
	Repository struct {
		FullName string          `json:"full_name"`
		PushedAt json.RawMessage `json:"pushed_at"` // a Unix time number in push events
	} `json:"repository"`
	Sender  sender `json:"sender"`
	Commits []struct {
		Added    []string `json:"added"`
		Modified []string `json:"modified"`
	} `json:"commits"`
}

const zeroSHA = "0000000000000000000000000000000000000000"

func isWorkflowFile(p string) bool {
	return strings.HasPrefix(p, ".github/workflows/") &&
		(strings.HasSuffix(p, ".yml") || strings.HasSuffix(p, ".yaml"))
}

// isPackageFile matches an npm package.json anywhere in the repo, so a
// monorepo's packages are covered too.
func isPackageFile(p string) bool {
	return p == "package.json" || strings.HasSuffix(p, "/package.json")
}

func (n *Normalizer) push(ctx context.Context, d Delivery) ([]store.Event, error) {
	var p pushPayload
	if err := json.Unmarshal(d.Body, &p); err != nil {
		return nil, fmt.Errorf("%w: push: %v", ErrBadPayload, err)
	}
	if p.Deleted || p.After == zeroSHA || p.Repository.FullName == "" {
		return nil, nil // a branch deletion adds no workflow content
	}

	// Collect workflow and package.json files touched by any commit in the
	// push. A map is used as a set. GitHub caps the commits list for very
	// large pushes; the compare API would be needed to see all of them.
	touched := map[string]bool{}
	for _, c := range p.Commits {
		for _, list := range [][]string{c.Added, c.Modified} {
			for _, f := range list {
				if isWorkflowFile(f) || isPackageFile(f) {
					touched[f] = true
				}
			}
		}
	}
	paths := make([]string, 0, len(touched))
	for f := range touched {
		paths = append(paths, f)
	}
	sort.Strings(paths) // stable order means stable event_id suffixes

	ts := unixOrRFC3339(p.Repository.PushedAt)
	base := store.Event{
		Repo:      p.Repository.FullName,
		Ref:       p.Ref,
		Actor:     p.Sender.Login,
		ActorType: p.Sender.Type,
		TS:        ts,
	}

	var evs []store.Event
	for _, path := range paths {
		newB, err := n.Files.FileAt(ctx, p.Repository.FullName, path, p.After)
		if errors.Is(err, ghapi.ErrNotFound) {
			continue // modified then removed later in the same push
		}
		if err != nil {
			return nil, fmt.Errorf("fetch %s@%s: %w", path, p.After, err)
		}
		var oldB []byte
		if p.Before != "" && p.Before != zeroSHA {
			oldB, err = n.Files.FileAt(ctx, p.Repository.FullName, path, p.Before)
			if err != nil && !errors.Is(err, ghapi.ErrNotFound) {
				return nil, fmt.Errorf("fetch %s@%s: %w", path, p.Before, err)
			}
		}
		if isPackageFile(path) {
			evs = append(evs, packageEvents(base, path, oldB, newB)...)
		} else {
			evs = append(evs, workflowEvents(base, path, oldB, newB)...)
		}
	}
	return evs, nil
}

// packageEvents compares the "scripts" section of two versions of one
// package.json. It emits one package.script_changed row per script that was
// added, changed or removed: changed_field is the script name (for example
// "postinstall"), old_value and new_value are the commands.
//
// It parses the JSON instead of comparing lines, so a dependency that happens
// to be called "install", or a whole file on one line, is handled correctly.
func packageEvents(base store.Event, path string, oldB, newB []byte) []store.Event {
	newScripts, ok := packageScripts(newB)
	if !ok {
		return nil // npm cannot run scripts from a file it cannot parse
	}
	oldScripts, _ := packageScripts(oldB) // a new or broken old file counts as empty

	names := make([]string, 0, len(newScripts)+len(oldScripts))
	for name := range newScripts {
		names = append(names, name)
	}
	for name := range oldScripts {
		if _, still := newScripts[name]; !still {
			names = append(names, name)
		}
	}
	sort.Strings(names)

	var evs []store.Event
	for _, name := range names {
		oldCmd, had := oldScripts[name]
		newCmd, has := newScripts[name]
		action := ""
		switch {
		case !had:
			action = "added"
		case !has:
			action = "removed"
		case oldCmd != newCmd:
			action = "changed"
		default:
			continue // unchanged
		}
		e := base
		e.EventType = "package.script_changed"
		e.Action = action
		e.Target = path
		e.ChangedField = name
		e.OldValue = oldCmd
		e.NewValue = newCmd
		evs = append(evs, e)
	}
	return evs
}

// packageScripts returns the "scripts" object of a package.json as name ->
// command. ok is false if the file is not valid JSON.
func packageScripts(b []byte) (map[string]string, bool) {
	if len(b) == 0 {
		return nil, false
	}
	var pkg struct {
		Scripts map[string]json.RawMessage `json:"scripts"`
	}
	if err := json.Unmarshal(b, &pkg); err != nil {
		return nil, false
	}
	out := make(map[string]string, len(pkg.Scripts))
	for name, raw := range pkg.Scripts {
		out[name] = jsonText(raw)
	}
	return out, true
}

// workflowEvents compares two versions of one workflow file.
func workflowEvents(base store.Event, path string, oldB, newB []byte) []store.Event {
	var evs []store.Event
	base.WorkflowPath = path

	newWF, newErr := workflow.Parse(newB)
	if newErr == nil {
		base.WorkflowTriggers = workflow.TriggerColumn(newWF.Triggers)
		// An unparseable old version counts as empty, so everything is "added".
		oldWF, _ := workflow.Parse(oldB)
		for _, u := range workflow.AddedUses(oldWF, newWF) {
			e := base
			e.EventType = "workflow.uses_added"
			e.Target, e.TargetOwner = u.Target, u.Owner
			e.TargetRef, e.TargetRefType = u.Ref, u.RefType
			evs = append(evs, e)
		}
	}
	// Line-based event even when the YAML does not parse, so a broken file
	// cannot hide what was added.
	if added := workflow.AddedLines(string(oldB), string(newB)); len(added) > 0 {
		e := base
		e.EventType = "workflow.run_added"
		e.StepRun = strings.Join(added, "\n")
		evs = append(evs, e)
	}
	return evs
}

// unixOrRFC3339 reads GitHub's pushed_at, which is a number in push events and
// a string elsewhere. It returns "" if neither works (the caller falls back to
// the receive time).
func unixOrRFC3339(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	if n, err := strconv.ParseInt(string(raw), 10, 64); err == nil {
		return store.FormatTime(time.Unix(n, 0))
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			return store.FormatTime(t)
		}
	}
	return ""
}

type branchProtectionPayload struct {
	Action  string                     `json:"action"`
	Rule    map[string]json.RawMessage `json:"rule"`
	Changes map[string]struct {
		From json.RawMessage `json:"from"`
	} `json:"changes"`
	Repository struct {
		FullName string `json:"full_name"`
	} `json:"repository"`
	Sender sender `json:"sender"`
}

// branchProtection emits one row for created/deleted, and one row per changed
// setting for edited, so a rule can reason about a single setting at a time.
func branchProtection(d Delivery) ([]store.Event, error) {
	var p branchProtectionPayload
	if err := json.Unmarshal(d.Body, &p); err != nil {
		return nil, fmt.Errorf("%w: branch_protection_rule: %v", ErrBadPayload, err)
	}
	pattern := jsonText(p.Rule["name"]) // the branch name pattern, e.g. "main"
	base := store.Event{
		EventType: "github.branch_protection_rule",
		Action:    p.Action,
		Actor:     p.Sender.Login,
		ActorType: p.Sender.Type,
		Repo:      p.Repository.FullName,
		Ref:       pattern,
		Target:    pattern,
		TS:        rfc3339(jsonText(p.Rule["updated_at"])),
	}
	if p.Action != "edited" || len(p.Changes) == 0 {
		return []store.Event{base}, nil
	}
	fields := make([]string, 0, len(p.Changes))
	for f := range p.Changes {
		fields = append(fields, f)
	}
	sort.Strings(fields)
	evs := make([]store.Event, 0, len(fields))
	for _, f := range fields {
		e := base
		e.ChangedField = f
		e.OldValue = jsonText(p.Changes[f].From)
		e.NewValue = jsonText(p.Rule[f])
		evs = append(evs, e)
	}
	return evs, nil
}

type deployKeyPayload struct {
	Action string `json:"action"` // "created" or "deleted"
	Key    struct {
		Title     string `json:"title"`
		ReadOnly  *bool  `json:"read_only"` // pointer: tells "false" apart from "missing"
		CreatedAt string `json:"created_at"`
	} `json:"key"`
	Repository struct {
		FullName string `json:"full_name"`
	} `json:"repository"`
	Sender sender `json:"sender"`
}

// deployKey emits one row per deploy key added to or removed from a repo.
// new_value is "true" for a read-only key and "false" for a key that can push.
// The public key itself is not stored: it is not needed to triage the alert.
func deployKey(d Delivery) ([]store.Event, error) {
	var p deployKeyPayload
	if err := json.Unmarshal(d.Body, &p); err != nil {
		return nil, fmt.Errorf("%w: deploy_key: %v", ErrBadPayload, err)
	}
	readOnly := ""
	if p.Key.ReadOnly != nil {
		readOnly = strconv.FormatBool(*p.Key.ReadOnly)
	}
	return []store.Event{{
		EventType:    "github.deploy_key",
		Action:       p.Action,
		Actor:        p.Sender.Login,
		ActorType:    p.Sender.Type,
		Repo:         p.Repository.FullName,
		Target:       p.Key.Title,
		ChangedField: "read_only",
		NewValue:     readOnly,
		TS:           rfc3339(p.Key.CreatedAt),
	}}, nil
}

// jsonText renders a JSON value as column text: strings without quotes,
// null as "", and numbers, booleans and arrays as their JSON text.
func jsonText(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	return string(raw)
}

func rfc3339(s string) string {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return ""
	}
	return store.FormatTime(t)
}
