// This test checks, offline, that each attack script really fires its rule
// and no other. It builds the webhook the script causes, runs it through the
// real normalizer and runs every rule on the result. If someone
// edits a rule or an attack workflow so they no longer match, CI fails.
package rules_test // an external test package, so it can import normalize without a cycle

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Karthik0000007/mimamori/internal/ghapi"
	"github.com/Karthik0000007/mimamori/internal/normalize"
	"github.com/Karthik0000007/mimamori/internal/rules"
	"github.com/Karthik0000007/mimamori/internal/store"
)

// oneFile is a fake GitHub Contents API holding a single file at one commit.
type oneFile struct{ path, ref, content string }

func (f oneFile) FileAt(_ context.Context, _, path, ref string) ([]byte, error) {
	if path == f.path && ref == f.ref {
		return []byte(f.content), nil
	}
	return nil, ghapi.ErrNotFound // the file did not exist before the push
}

// pushFires returns the rules fired by a push that adds one file.
func pushFires(t *testing.T, path, content string) []string {
	t.Helper()
	const after = "2222222222222222222222222222222222222222"
	payload, _ := json.Marshal(map[string]any{
		"ref":        "refs/heads/attack/test",
		"before":     "1111111111111111111111111111111111111111",
		"after":      after,
		"repository": map[string]any{"full_name": "mimamori-sandbox/web"},
		"sender":     map[string]any{"login": "attacker", "type": "User"},
		"commits":    []any{map[string]any{"added": []string{path}, "modified": []string{}}},
	})
	return firedRules(t, "push", payload, oneFile{path: path, ref: after, content: content})
}

// firedRules normalizes one webhook and returns the IDs of the rules it fires.
func firedRules(t *testing.T, event string, payload []byte, files ghapi.FileFetcher) []string {
	t.Helper()
	ctx := context.Background()
	n := &normalize.Normalizer{Files: files}
	evs, err := n.Normalize(ctx, normalize.Delivery{ID: "attack", Event: event, Body: payload, ReceivedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) == 0 {
		t.Fatal("the webhook produced no events")
	}

	root := filepath.Join("..", "..")
	owners, err := rules.LoadTrustedOwners(filepath.Join(root, "config", "trusted_action_owners.txt"))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.OpenMemory(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer st.DB.Close()
	if err := rules.PrepareDB(ctx, st.DB, st.Dialect, owners); err != nil {
		t.Fatal(err)
	}
	if _, err := st.InsertEvents(ctx, evs); err != nil {
		t.Fatal(err)
	}

	all, errs := rules.LoadAll(filepath.Join(root, "rules"))
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	var fired []string
	for _, r := range all {
		ids, err := r.Execute(ctx, st.DB, st.Dialect, rules.Epoch)
		if err != nil {
			t.Fatalf("%s: %v", r.ID, err)
		}
		if len(ids) > 0 {
			fired = append(fired, r.ID)
		}
	}
	sort.Strings(fired)
	return fired
}

func TestAttackWorkflowsFireOnlyTheirRule(t *testing.T) {
	cases := map[string]string{
		"s1_unpinned_action.yml":    "MIM-001",
		"s2_secret_exfil.yml":       "MIM-002",
		"s3_pr_target_checkout.yml": "MIM-004",
	}
	for file, want := range cases {
		t.Run(file, func(t *testing.T) {
			b, err := os.ReadFile(filepath.Join("..", "..", "attacks", "workflows", file))
			if err != nil {
				t.Fatal(err)
			}
			// attacks/s1_unpinned_action.sh fills in the attacker org the same way.
			content := strings.ReplaceAll(string(b), "__ATTACKER_ORG__", "mimamori-attacker")
			got := pushFires(t, ".github/workflows/mimamori-"+file, content)
			if !reflect.DeepEqual(got, []string{want}) {
				t.Errorf("fired %v, want only %s", got, want)
			}
		})
	}
}

// S5 adds a deploy key with read_only=false. This is the deploy_key webhook
// GitHub sends for it (key text shortened).
func TestDeployKeyAttackFiresOnlyMIM005(t *testing.T) {
	payload := []byte(`{"action":"created",
		"key":{"id":1,"key":"ssh-ed25519 AAAA","title":"mimamori-s5-20261214090000",
		       "read_only":false,"created_at":"2026-12-14T09:00:00Z"},
		"repository":{"full_name":"mimamori-sandbox/web"},
		"sender":{"login":"attacker","type":"User"}}`)
	got := firedRules(t, "deploy_key", payload, nil)
	if !reflect.DeepEqual(got, []string{"MIM-005"}) {
		t.Errorf("fired %v, want only MIM-005", got)
	}
}

// twoVersions is a fake Contents API with one file before and after a push.
type twoVersions struct{ path, before, after, oldContent, newContent string }

func (f twoVersions) FileAt(_ context.Context, _, path, ref string) ([]byte, error) {
	switch {
	case path == f.path && ref == f.before:
		return []byte(f.oldContent), nil
	case path == f.path && ref == f.after:
		return []byte(f.newContent), nil
	}
	return nil, ghapi.ErrNotFound
}

// S6 replaces the sandbox package.json (added by scripts/setup-sandbox.sh)
// with a copy that has a postinstall script.
func TestPostinstallAttackFiresOnlyMIM006(t *testing.T) {
	dir := filepath.Join("..", "..", "attacks", "files")
	oldB, err := os.ReadFile(filepath.Join(dir, "sandbox_package.json"))
	if err != nil {
		t.Fatal(err)
	}
	newB, err := os.ReadFile(filepath.Join(dir, "s6_package.json"))
	if err != nil {
		t.Fatal(err)
	}
	files := twoVersions{
		path: "package.json", before: "1111111111111111111111111111111111111111",
		after: "2222222222222222222222222222222222222222", oldContent: string(oldB), newContent: string(newB),
	}
	payload, _ := json.Marshal(map[string]any{
		"ref": "refs/heads/attack/s6-test", "before": files.before, "after": files.after,
		"repository": map[string]any{"full_name": "mimamori-sandbox/web"},
		"sender":     map[string]any{"login": "attacker", "type": "User"},
		"commits":    []any{map[string]any{"added": []string{}, "modified": []string{"package.json"}}},
	})
	got := firedRules(t, "push", payload, files)
	if !reflect.DeepEqual(got, []string{"MIM-006"}) {
		t.Errorf("fired %v, want only MIM-006", got)
	}

	// The unchanged sandbox package.json must not fire anything.
	files.newContent = string(oldB)
	files.oldContent = ""
	ctx := context.Background()
	evs, err := (&normalize.Normalizer{Files: files}).Normalize(ctx, normalize.Delivery{ID: "x", Event: "push", Body: payload, ReceivedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range evs {
		if e.ChangedField == "postinstall" || e.ChangedField == "preinstall" || e.ChangedField == "install" || e.ChangedField == "prepare" {
			t.Errorf("the sandbox package.json itself has an install script: %+v", e)
		}
	}
}
