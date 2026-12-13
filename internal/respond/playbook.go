// Package respond runs playbooks for alerts. A playbook is an ordered list of
// actions. Safe actions (approval: none) run automatically; risky ones
// (approval: required) are stored as pending and wait for a human.
package respond

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/goccy/go-yaml"
)

// Action names. Each one is implemented in engine.go.
const (
	ActOpenIssue         = "open_issue"
	ActCommentPR         = "comment_pr"
	ActRestoreProtection = "restore_protection"
	ActDisableWorkflow   = "disable_workflow"
)

// Approval values.
const (
	ApprovalNone     = "none"
	ApprovalRequired = "required"
)

var knownActions = map[string]bool{
	ActOpenIssue: true, ActCommentPR: true, ActRestoreProtection: true, ActDisableWorkflow: true,
}

// Step is one playbook step.
type Step struct {
	Action   string `yaml:"action"`
	Approval string `yaml:"approval"`
}

// Playbook is playbooks/MIM-NNN.yaml.
type Playbook struct {
	RuleID string `yaml:"rule_id"`
	Steps  []Step `yaml:"steps"`
}

// LoadPlaybooks reads every *.yaml file in dir, keyed by rule ID. Unknown
// fields, unknown actions and approvals other than none/required are errors,
// so a typo cannot silently turn a required step into an automatic one.
func LoadPlaybooks(dir string) (map[string]*Playbook, error) {
	files, err := filepath.Glob(filepath.Join(dir, "*.yaml"))
	if err != nil {
		return nil, err
	}
	out := map[string]*Playbook{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		var p Playbook
		// Strict makes unknown keys (for example "aproval") an error.
		if err := yaml.UnmarshalWithOptions(b, &p, yaml.Strict()); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
		if want := strings.TrimSuffix(filepath.Base(f), ".yaml"); p.RuleID != want {
			return nil, fmt.Errorf("%s: rule_id %q must match the file name", f, p.RuleID)
		}
		if len(p.Steps) == 0 {
			return nil, fmt.Errorf("%s: no steps", f)
		}
		for i, s := range p.Steps {
			if !knownActions[s.Action] {
				return nil, fmt.Errorf("%s: step %d: unknown action %q", f, i+1, s.Action)
			}
			if s.Approval != ApprovalNone && s.Approval != ApprovalRequired {
				return nil, fmt.Errorf("%s: step %d: approval must be none or required", f, i+1)
			}
		}
		out[p.RuleID] = &p
	}
	return out, nil
}
