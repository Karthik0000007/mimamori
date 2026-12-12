package rules

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Karthik0000007/mimamori/internal/store"
)

const goodMeta = `id: MIM-900
title: test rule
description: test
severity: low
owner: "@me"
attack: T1195.002
runbook: runbook.md
`

const goodQuery = "SELECT event_id FROM events WHERE event_type = 'x' AND ingested_at >= :since\n"

// writeRule creates a rule directory in a temp dir. files maps a relative
// path to its content; an empty content means "do not create this file".
func writeRule(t *testing.T, files map[string]string) (root, dir string) {
	t.Helper()
	root = t.TempDir() // deleted automatically when the test ends
	dir = filepath.Join(root, "rules", "MIM-900-test")
	base := map[string]string{
		"rule.yaml":        goodMeta,
		"query.sql":        goodQuery,
		"fixtures/tp.json": `{"expect":"alert","events":[{"event_type":"x"}]}`,
		"fixtures/tn.json": `{"expect":"no_alert","events":[{"event_type":"y"}]}`,
		"../../runbook.md": "# runbook",
	}
	for k, v := range files {
		base[k] = v
	}
	for name, content := range base {
		if content == "" {
			continue
		}
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root, dir
}

func TestGoodRulePasses(t *testing.T) {
	root, dir := writeRule(t, nil)
	r, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	if errs := r.Validate(root); len(errs) != 0 {
		t.Fatalf("unexpected gate failures: %v", errs)
	}
	for _, fx := range r.Fixtures {
		st, err := store.OpenMemory(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		ok, _, err := r.RunFixture(context.Background(), st.DB, st.Dialect, fx)
		st.DB.Close()
		if err != nil || !ok {
			t.Errorf("%s: ok=%v err=%v", fx.Name, ok, err)
		}
	}
}

func TestGatesRejectBrokenRules(t *testing.T) {
	cases := []struct {
		name  string
		files map[string]string
		want  string // substring expected in a gate error
	}{
		{"bad id", map[string]string{"rule.yaml": strings.Replace(goodMeta, "MIM-900", "MIM-9", 1)}, "gate 1"},
		{"missing owner", map[string]string{"rule.yaml": strings.Replace(goodMeta, `owner: "@me"`, `owner: ""`, 1)}, "gate 2"},
		{"bad severity", map[string]string{"rule.yaml": strings.Replace(goodMeta, "low", "urgent", 1)}, "gate 2"},
		{"bad attack", map[string]string{"rule.yaml": strings.Replace(goodMeta, "T1195.002", "supply chain", 1)}, "gate 2"},
		{"missing runbook", map[string]string{"rule.yaml": strings.Replace(goodMeta, "runbook.md", "nope.md", 1)}, "gate 3"},
		{"no no_alert fixture", map[string]string{"fixtures/tn.json": `{"expect":"alert","events":[{"event_type":"x"}]}`}, "gate 4"},
		{"no since", map[string]string{"query.sql": "SELECT event_id FROM events"}, "gate 6"},
		{"question mark", map[string]string{"query.sql": goodQuery + "-- why?"}, "gate 6"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) { // t.Run makes a named sub-test
			root, dir := writeRule(t, c.files)
			r, err := Load(dir)
			if err != nil {
				t.Fatal(err)
			}
			var msgs []string
			for _, e := range r.Validate(root) {
				msgs = append(msgs, e.Error())
			}
			if !strings.Contains(strings.Join(msgs, "\n"), c.want) {
				t.Errorf("want a %q error, got %v", c.want, msgs)
			}
		})
	}
}

func TestStrictDecodingRejectsTypos(t *testing.T) {
	cases := map[string]map[string]string{
		"misspelled fixture column": {"fixtures/tp.json": `{"expect":"alert","events":[{"event_type":"x","targt":"a/b"}]}`},
		"unknown fixture key":       {"fixtures/tp.json": `{"expect":"alert","event":[]}`},
		"unknown rule.yaml key":     {"rule.yaml": goodMeta + "severty: high\n"},
		"event without type":        {"fixtures/tp.json": `{"expect":"alert","events":[{"repo":"a/b"}]}`},
	}
	for name, files := range cases {
		t.Run(name, func(t *testing.T) {
			_, dir := writeRule(t, files)
			if _, err := Load(dir); err == nil {
				t.Error("expected Load to fail")
			}
		})
	}
}

func TestWrongVerdictFails(t *testing.T) {
	// The no_alert fixture holds an event the query matches, so it must fail.
	_, dir := writeRule(t, map[string]string{"fixtures/tn.json": `{"expect":"no_alert","events":[{"event_type":"x"}]}`})
	r, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.OpenMemory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer st.DB.Close()
	for _, fx := range r.Fixtures {
		if fx.Expect != ExpectNoAlert {
			continue
		}
		ok, ids, err := r.RunFixture(context.Background(), st.DB, st.Dialect, fx)
		if err != nil {
			t.Fatal(err)
		}
		if ok || len(ids) != 1 {
			t.Errorf("want a failed verdict with 1 alert, got ok=%v ids=%v", ok, ids)
		}
	}
}

func TestRepoRulesLoad(t *testing.T) {
	// The real rules directory must load and pass the static gates. ruletest
	// also runs the fixtures; this keeps `go test` alone meaningful.
	all, errs := LoadAll(filepath.Join("..", "..", "rules"))
	if len(errs) != 0 {
		t.Fatalf("load errors: %v", errs)
	}
	if len(all) == 0 {
		t.Fatal("no rules found")
	}
	for _, r := range all {
		for _, e := range r.Validate(filepath.Join("..", "..")) {
			t.Errorf("%s: %v", r.ID, e)
		}
	}
}
