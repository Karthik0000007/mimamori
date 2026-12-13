package normalize

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/Karthik0000007/mimamori/internal/store"
)

// falcoPayload is what falcosidekick's webhook output sends for one Falco
// alert. output_fields holds the values named in the Falco rule's output.
type falcoPayload struct {
	UUID         string         `json:"uuid"` // set by falcosidekick, unique per alert
	Rule         string         `json:"rule"` // e.g. "Terminal shell in container"
	Priority     string         `json:"priority"`
	Time         string         `json:"time"`
	Output       string         `json:"output"`
	OutputFields map[string]any `json:"output_fields"`
	Hostname     string         `json:"hostname"`
}

// Falco converts one falcosidekick webhook into an events row:
//
//	event_type  falco.<rule in snake_case>, e.g. falco.terminal_shell_in_container
//	action      the Falco priority, lowercased (notice, warning, ...)
//	actor       user.name inside the container
//	namespace   k8s.ns.name
//	target      k8s.pod.name
//	step_run    proc.cmdline, the command that triggered the rule
//	raw         Falco's one-line output
func Falco(body []byte, receivedAt time.Time) (store.Event, error) {
	var p falcoPayload
	if err := json.Unmarshal(body, &p); err != nil {
		return store.Event{}, fmt.Errorf("%w: falco: %v", ErrBadPayload, err)
	}
	if p.UUID == "" || p.Rule == "" {
		return store.Event{}, fmt.Errorf("%w: falco: uuid and rule are required", ErrBadPayload)
	}
	field := func(name string) string {
		v, ok := p.OutputFields[name]
		if !ok || v == nil {
			return ""
		}
		return fmt.Sprint(v) // numbers and booleans become text
	}
	return store.Event{
		EventID:    "falco-" + p.UUID,
		TS:         rfc3339(p.Time),
		IngestedAt: store.FormatTime(receivedAt),
		Source:     "falco",
		EventType:  "falco." + snake(p.Rule),
		Action:     strings.ToLower(p.Priority),
		Actor:      field("user.name"),
		Namespace:  field("k8s.ns.name"),
		Target:     field("k8s.pod.name"),
		StepRun:    field("proc.cmdline"),
		Raw:        store.Truncate(p.Output, store.RawLimit),
	}, nil
}

// snake turns "Terminal shell in container" into "terminal_shell_in_container":
// lower case, and every run of other characters becomes one underscore.
func snake(s string) string {
	var b strings.Builder
	underscore := false
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			if underscore && b.Len() > 0 {
				b.WriteByte('_')
			}
			underscore = false
			b.WriteRune(r)
		} else {
			underscore = true
		}
	}
	return b.String()
}
