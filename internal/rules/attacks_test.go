// This test checks, offline, that each attack script's workflow really fires
// its rule and no other. It builds the push webhook the script causes, runs it
// through the real normalizer and runs every rule on the result. If someone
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

func firedRules(t *testing.T, path, content string) []string {
	t.Helper()
	ctx := context.Background()
	const after = "2222222222222222222222222222222222222222"
	payload, _ := json.Marshal(map[string]any{
		"ref":        "refs/heads/attack/test",
		"before":     "1111111111111111111111111111111111111111",
		"after":      after,
		"repository": map[string]any{"full_name": "mimamori-sandbox/web"},
		"sender":     map[string]any{"login": "attacker", "type": "User"},
		"commits":    []any{map[string]any{"added": []string{path}, "modified": []string{}}},
	})
	n := &normalize.Normalizer{Files: oneFile{path: path, ref: after, content: content}}
	evs, err := n.Normalize(ctx, normalize.Delivery{ID: "attack", Event: "push", Body: payload, ReceivedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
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
			got := firedRules(t, ".github/workflows/mimamori-"+file, content)
			if !reflect.DeepEqual(got, []string{want}) {
				t.Errorf("fired %v, want only %s", got, want)
			}
		})
	}
}
