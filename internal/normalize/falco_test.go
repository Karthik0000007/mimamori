package normalize

import (
	"errors"
	"testing"
)

// The samples are real Falco alerts captured from the kind cluster that
// scripts/k8s-up.sh creates, with the uuid field falcosidekick adds.
func TestFalcoTerminalShell(t *testing.T) {
	e, err := Falco(load(t, "falco/terminal_shell_prod.json"), received)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"event_id": "falco-3f0e7a52-6c1d-4b8e-9a51-0c2d6e8f1a01", "source": "falco",
		"event_type": "falco.terminal_shell_in_container", "action": "notice",
		"namespace": "prod", "target": "web-7ffdd445f4-zhvb9", "actor": "root",
		"step_run": "sh -c tty; echo winpty-done", "ts": "2026-12-13T08:19:43Z",
		"ingested_at": "2026-12-14T09:00:05Z",
	}
	got := map[string]string{
		"event_id": e.EventID, "source": e.Source, "event_type": e.EventType, "action": e.Action,
		"namespace": e.Namespace, "target": e.Target, "actor": e.Actor, "step_run": e.StepRun,
		"ts": e.TS, "ingested_at": e.IngestedAt,
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	if e.Repo != "" || len(e.Raw) == 0 {
		t.Errorf("repo should be empty and raw set: %+v", e)
	}
}

// A Falco alert from a process outside any pod has null Kubernetes fields.
func TestFalcoNullFields(t *testing.T) {
	e, err := Falco(load(t, "falco/redirect_stdout_node.json"), received)
	if err != nil {
		t.Fatal(err)
	}
	if e.EventType != "falco.redirect_stdout_stdin_to_network_connection_in_container" ||
		e.Namespace != "" || e.Target != "" || e.Actor != "root" {
		t.Errorf("event: %+v", e)
	}
}

func TestFalcoRejectsBadPayloads(t *testing.T) {
	for _, body := range []string{`{`, `{"rule":"x"}`, `{"uuid":"u"}`} {
		if _, err := Falco([]byte(body), received); !errors.Is(err, ErrBadPayload) {
			t.Errorf("%s: got %v", body, err)
		}
	}
}

func TestSnake(t *testing.T) {
	for in, want := range map[string]string{
		"Terminal shell in container":                              "terminal_shell_in_container",
		"Redirect STDOUT/STDIN to Network Connection in Container": "redirect_stdout_stdin_to_network_connection_in_container",
		"  Drop and execute new binary ":                           "drop_and_execute_new_binary",
	} {
		if got := snake(in); got != want {
			t.Errorf("snake(%q) = %q, want %q", in, got, want)
		}
	}
}
