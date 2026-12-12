// Package rules loads detection rules from disk, checks the review gates and
// runs rule queries. ruletest (CI) and the rule runner (M2) share it, so a rule
// is run the same way in tests and in production.
package rules

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/goccy/go-yaml"

	"github.com/Karthik0000007/mimamori/internal/store"
)

// Meta is rule.yaml.
type Meta struct {
	ID             string   `yaml:"id"`
	Title          string   `yaml:"title"`
	Description    string   `yaml:"description"`
	Severity       string   `yaml:"severity"`
	Owner          string   `yaml:"owner"`
	Attack         string   `yaml:"attack"` // MITRE ATT&CK technique, e.g. T1195.002
	Runbook        string   `yaml:"runbook"`
	FalsePositives []string `yaml:"false_positives"`
}

// Fixture is one test case in fixtures/*.json.
type Fixture struct {
	Name        string        `json:"-"` // file name, filled in by the loader
	Expect      string        `json:"expect"`
	Description string        `json:"description"`
	Events      []store.Event `json:"events"`
}

// Rule is one rule directory.
type Rule struct {
	Meta
	Dir      string
	Query    string
	Fixtures []Fixture
}

const (
	ExpectAlert   = "alert"
	ExpectNoAlert = "no_alert"
	// SincePlaceholder must appear in every query, as in
	// "AND ingested_at >= :since", so the runner only scans new events.
	SincePlaceholder = ":since"
	// Epoch is what ruletest binds to :since: every fixture event is in range.
	Epoch = "1970-01-01T00:00:00Z"
)

var (
	idRe       = regexp.MustCompile(`^MIM-\d{3}$`)
	attackRe   = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)
	severities = map[string]bool{"low": true, "medium": true, "high": true, "critical": true}
)

// LoadAll loads every rule directory under root, sorted by name. A directory
// that cannot be loaded is reported as an error for that rule; the others are
// still returned.
func LoadAll(root string) ([]*Rule, map[string]error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, map[string]error{root: err}
	}
	var out []*Rule
	errs := map[string]error{}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		dir := filepath.Join(root, e.Name())
		r, err := Load(dir)
		if err != nil {
			errs[e.Name()] = err
			continue
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Dir < out[j].Dir })
	return out, errs
}

// Load reads one rule directory. Both rule.yaml and the fixtures are decoded
// strictly: an unknown or misspelled field is an error instead of being
// silently ignored (gate 5).
func Load(dir string) (*Rule, error) {
	r := &Rule{Dir: dir}

	b, err := os.ReadFile(filepath.Join(dir, "rule.yaml"))
	if err != nil {
		return nil, err
	}
	// yaml.Strict rejects keys that are not in Meta and duplicated keys.
	if err := yaml.UnmarshalWithOptions(b, &r.Meta, yaml.Strict()); err != nil {
		return nil, fmt.Errorf("rule.yaml: %w", err)
	}

	q, err := os.ReadFile(filepath.Join(dir, "query.sql"))
	if err != nil {
		return nil, err
	}
	r.Query = string(q)

	files, _ := filepath.Glob(filepath.Join(dir, "fixtures", "*.json"))
	sort.Strings(files)
	for _, f := range files {
		fx, err := loadFixture(f)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Base(f), err)
		}
		r.Fixtures = append(r.Fixtures, fx)
	}
	return r, nil
}

func loadFixture(path string) (Fixture, error) {
	var fx Fixture
	b, err := os.ReadFile(path)
	if err != nil {
		return fx, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	// Applies to nested objects too, so a misspelled column inside an event
	// fails here instead of becoming NULL.
	dec.DisallowUnknownFields()
	if err := dec.Decode(&fx); err != nil {
		return fx, err
	}
	fx.Name = filepath.Base(path)
	for i := range fx.Events {
		e := &fx.Events[i]
		if e.EventType == "" {
			return fx, fmt.Errorf("event %d: event_type is required", i)
		}
		// Defaults keep fixtures short; a fixture can still set any of these.
		if e.EventID == "" {
			e.EventID = fmt.Sprintf("fx-%d", i)
		}
		if e.TS == "" {
			e.TS = "2026-12-14T09:00:00Z"
		}
		if e.IngestedAt == "" {
			e.IngestedAt = e.TS
		}
		if e.Source == "" {
			e.Source = "github"
		}
	}
	return fx, nil
}

// Validate checks the review gates that do not need a database. repoRoot is
// where runbook paths are resolved from.
func (r *Rule) Validate(repoRoot string) []error {
	var errs []error
	fail := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	// Gate 1: id format, and the directory name starts with it.
	if !idRe.MatchString(r.ID) {
		fail("gate 1: id %q must look like MIM-NNN", r.ID)
	}
	if !strings.HasPrefix(filepath.Base(r.Dir), r.ID+"-") {
		fail("gate 1: directory %q must start with %q", filepath.Base(r.Dir), r.ID+"-")
	}
	// Gate 2: metadata.
	for name, v := range map[string]string{"title": r.Title, "owner": r.Owner, "description": r.Description} {
		if strings.TrimSpace(v) == "" {
			fail("gate 2: %s is required", name)
		}
	}
	if !severities[r.Severity] {
		fail("gate 2: severity %q must be low, medium, high or critical", r.Severity)
	}
	if !attackRe.MatchString(r.Attack) {
		fail("gate 2: attack %q must be an ATT&CK technique like T1195 or T1195.002", r.Attack)
	}
	// Gate 3: runbook exists.
	if r.Runbook == "" {
		fail("gate 3: runbook path is required")
	} else if st, err := os.Stat(filepath.Join(repoRoot, r.Runbook)); err != nil || st.IsDir() {
		fail("gate 3: runbook %q not found", r.Runbook)
	}
	// Gate 4 (part): both kinds of fixture exist. Running them is RunFixture.
	var alerts, noAlerts int
	for _, fx := range r.Fixtures {
		switch fx.Expect {
		case ExpectAlert:
			alerts++
		case ExpectNoAlert:
			noAlerts++
		default:
			fail("gate 4: %s: expect must be %q or %q, got %q", fx.Name, ExpectAlert, ExpectNoAlert, fx.Expect)
		}
	}
	if alerts == 0 || noAlerts == 0 {
		fail("gate 4: need at least one alert and one no_alert fixture (have %d / %d)", alerts, noAlerts)
	}
	// Gate 6: the query is safe to schedule and portable to bind.
	if !strings.Contains(r.Query, SincePlaceholder) {
		fail("gate 6: query.sql must filter on ingested_at >= %s", SincePlaceholder)
	}
	if strings.Contains(r.Query, "?") {
		fail("gate 6: query.sql must not contain '?' (it is reserved for placeholders)")
	}
	return errs
}

// Execute runs the rule query with :since bound and returns the event_id of
// every row. Each row is one alert.
func (r *Rule) Execute(ctx context.Context, q store.Querier, d store.Dialect, since string) ([]string, error) {
	n := strings.Count(r.Query, SincePlaceholder)
	query := store.Rebind(d, strings.ReplaceAll(r.Query, SincePlaceholder, "?"))
	args := make([]any, n)
	for i := range args {
		args[i] = since
	}
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	idx := -1
	for i, c := range cols {
		if strings.EqualFold(c, "event_id") {
			idx = i
		}
	}
	if idx < 0 {
		return nil, fmt.Errorf("gate 7: query must return an event_id column (got %v)", cols)
	}

	var ids []string
	vals := make([]any, len(cols))
	ptrs := make([]any, len(cols))
	for i := range vals {
		ptrs[i] = &vals[i] // Scan needs pointers; any accepts every column type
	}
	for rows.Next() {
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		ids = append(ids, asString(vals[idx]))
	}
	return ids, rows.Err()
}

func asString(v any) string {
	if b, ok := v.([]byte); ok {
		return string(b)
	}
	return fmt.Sprint(v)
}

// LoadTrustedOwners reads config/trusted_action_owners.txt: one owner per
// line, lines starting with # ignored, compared in lower case.
func LoadTrustedOwners(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var owners []string
	sc := bufio.NewScanner(f) // reads the file line by line
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		owners = append(owners, strings.ToLower(line))
	}
	return owners, sc.Err()
}

// PrepareDB creates the schema in q and fills trusted_action_owners, so a
// fresh database is ready for rule queries.
func PrepareDB(ctx context.Context, q store.Querier, d store.Dialect, owners []string) error {
	if err := store.CreateSchema(ctx, q, d); err != nil {
		return err
	}
	if _, err := q.ExecContext(ctx, "DELETE FROM trusted_action_owners"); err != nil {
		return err
	}
	ins := store.Rebind(d, "INSERT INTO trusted_action_owners (owner) VALUES (?) ON CONFLICT (owner) DO NOTHING")
	for _, o := range owners {
		if _, err := q.ExecContext(ctx, ins, o); err != nil {
			return err
		}
	}
	return nil
}

// RunFixture loads fx into q (which must hold an empty events table) and
// reports whether the rule's verdict matches the expectation.
func (r *Rule) RunFixture(ctx context.Context, q store.Querier, d store.Dialect, fx Fixture) (ok bool, ids []string, err error) {
	if _, err := store.InsertEvents(ctx, q, d, fx.Events); err != nil {
		return false, nil, err
	}
	ids, err = r.Execute(ctx, q, d, Epoch)
	if err != nil {
		return false, nil, err
	}
	alerted := len(ids) > 0
	return alerted == (fx.Expect == ExpectAlert), ids, nil
}
