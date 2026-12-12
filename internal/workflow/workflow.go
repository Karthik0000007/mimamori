// Package workflow reads GitHub Actions workflow files: which actions they
// use, which events trigger them, and which lines a change added.
package workflow

import (
	"regexp"
	"sort"
	"strings"

	"github.com/goccy/go-yaml"
)

// Uses is one parsed `uses:` value, e.g. "tj-actions/changed-files@v45".
type Uses struct {
	Raw     string // the value exactly as written
	Job     string // job id it appears in
	Target  string // "owner/repo"
	Owner   string // "owner"
	Ref     string // text after "@", may be empty
	RefType string // "sha" or "mutable"
}

// Workflow is the subset of a workflow file we care about.
type Workflow struct {
	Triggers []string // sorted event names from `on:`
	Uses     []Uses   // remote actions and reusable workflows, in file order
}

var shaRe = regexp.MustCompile(`^[0-9a-fA-F]{40}$`)

// IsSHA reports whether ref is a full 40-character commit SHA. Anything else
// (a tag, a branch, a short SHA) can be moved to point at different code.
func IsSHA(ref string) bool { return shaRe.MatchString(ref) }

// rawWorkflow mirrors the YAML. goccy/go-yaml keeps the key `on` as the
// string "on" (some YAML 1.1 parsers read it as the boolean true). `on` can be
// a string, a list or a map, so it is decoded into `any` and inspected by type.
type rawWorkflow struct {
	On   any               `yaml:"on"`
	Jobs map[string]rawJob `yaml:"jobs"`
}

type rawJob struct {
	Uses  string    `yaml:"uses"` // reusable workflow call
	Steps []rawStep `yaml:"steps"`
}

type rawStep struct {
	Uses string `yaml:"uses"`
}

// Parse reads a workflow file. It returns an error for invalid YAML; callers
// still get line-based signals from AddedLines in that case.
func Parse(content []byte) (*Workflow, error) {
	var raw rawWorkflow
	if err := yaml.Unmarshal(content, &raw); err != nil {
		return nil, err
	}
	wf := &Workflow{Triggers: triggers(raw.On)}

	// Go randomizes map iteration order; sort job ids so output is stable.
	jobIDs := make([]string, 0, len(raw.Jobs))
	for id := range raw.Jobs {
		jobIDs = append(jobIDs, id)
	}
	sort.Strings(jobIDs)

	for _, id := range jobIDs {
		job := raw.Jobs[id]
		if u, ok := ParseUses(job.Uses); ok {
			u.Job = id
			wf.Uses = append(wf.Uses, u)
		}
		for _, st := range job.Steps {
			if u, ok := ParseUses(st.Uses); ok {
				u.Job = id
				wf.Uses = append(wf.Uses, u)
			}
		}
	}
	return wf, nil
}

// triggers lists the event names in `on:`. A type switch checks which Go
// type the YAML decoder produced for the value.
func triggers(on any) []string {
	var out []string
	switch v := on.(type) {
	case string: // on: push
		out = append(out, v)
	case []any: // on: [push, pull_request]
		for _, item := range v {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
	case map[string]any: // on: {push: ..., pull_request_target: ...}
		for name := range v {
			out = append(out, name)
		}
	}
	sort.Strings(out) // map order is random in Go; sort for stable output
	return out
}

// TriggerColumn formats triggers for the events.workflow_triggers column as
// ",a,b,", so SQL can test membership portably with LIKE '%,name,%'.
func TriggerColumn(triggers []string) string {
	if len(triggers) == 0 {
		return ""
	}
	return "," + strings.Join(triggers, ",") + ","
}

// ParseUses splits a `uses:` value. Local actions ("./path") and container
// actions ("docker://...") return ok=false: they do not pull third-party code
// from another repository by a movable reference.
func ParseUses(v string) (Uses, bool) {
	v = strings.TrimSpace(v)
	if v == "" || strings.HasPrefix(v, "./") || strings.HasPrefix(v, "docker://") {
		return Uses{}, false
	}
	u := Uses{Raw: v, RefType: "mutable"}
	path := v
	if i := strings.LastIndexByte(v, '@'); i >= 0 {
		path, u.Ref = v[:i], v[i+1:]
	}
	parts := strings.Split(path, "/")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return Uses{}, false
	}
	u.Owner = parts[0]
	u.Target = parts[0] + "/" + parts[1]
	if IsSHA(u.Ref) {
		u.RefType = "sha"
	}
	return u, true
}

// AddedUses returns the uses in newWF that were not in oldWF. It counts
// duplicates, so adding a second copy of an existing step is still reported.
func AddedUses(oldWF, newWF *Workflow) []Uses {
	seen := map[string]int{}
	if oldWF != nil {
		for _, u := range oldWF.Uses {
			seen[u.Raw]++
		}
	}
	var added []Uses
	for _, u := range newWF.Uses {
		if seen[u.Raw] > 0 {
			seen[u.Raw]--
			continue
		}
		added = append(added, u)
	}
	return added
}

// AddedLines returns the lines of newContent that are not in oldContent,
// treating both as multisets of lines (order is ignored, duplicates counted).
// This is not a full diff, but it is enough to see everything a change added,
// even when a secret is set in one step and used in a later one.
func AddedLines(oldContent, newContent string) []string {
	have := map[string]int{}
	for _, l := range splitLines(oldContent) {
		have[l]++
	}
	var added []string
	for _, l := range splitLines(newContent) {
		if have[l] > 0 {
			have[l]--
			continue
		}
		if strings.TrimSpace(l) == "" {
			continue
		}
		added = append(added, l)
	}
	return added
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(l, "\r") // tolerate Windows line endings
	}
	return lines
}
