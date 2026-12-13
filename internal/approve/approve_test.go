package approve

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Karthik0000007/mimamori/internal/store"
)

var (
	secret = []byte("test-signing-secret")
	now    = time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)
)

// sign builds a request the way Slack does.
func sign(t *testing.T, body string, ts time.Time, key []byte) *http.Request {
	t.Helper()
	stamp := strconv.FormatInt(ts.Unix(), 10)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte("v0:" + stamp + ":" + body))
	req := httptest.NewRequest(http.MethodPost, "/slack/interactions", strings.NewReader(body))
	req.Header.Set("X-Slack-Request-Timestamp", stamp)
	req.Header.Set("X-Slack-Signature", "v0="+hex.EncodeToString(mac.Sum(nil)))
	return req
}

func click(user, actionID, value string) string {
	p := `{"type":"block_actions","user":{"id":"` + user + `"},"actions":[{"action_id":"` + actionID + `","value":"` + value + `"}]}`
	return url.Values{"payload": {p}}.Encode()
}

func setup(t *testing.T) (*Handler, *store.Store) {
	t.Helper()
	s, err := store.OpenMemory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.DB.Close() })
	if _, err := s.DB.Exec(`INSERT INTO actions (rule_id, event_id, step, action, approval, status, created_at, updated_at)
		VALUES ('MIM-003', 'd1#0', 2, 'restore_protection', 'required', 'pending', 'x', 'x'),
		       ('MIM-003', 'd1#0', 1, 'open_issue', 'none', 'done', 'x', 'x')`); err != nil {
		t.Fatal(err)
	}
	return &Handler{
		SigningSecret: secret,
		Approvers:     ParseApprovers("UAPPROVER1, UAPPROVER2"),
		Store:         s,
		Log:           slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now:           func() time.Time { return now },
	}, s
}

func state(t *testing.T, s *store.Store, step int) string {
	t.Helper()
	var status, by string
	err := s.DB.QueryRow("SELECT status, COALESCE(decided_by, '') FROM actions WHERE rule_id = 'MIM-003' AND event_id = 'd1#0' AND step = ?", step).Scan(&status, &by)
	if err != nil {
		t.Fatal(err)
	}
	return status + "/" + by
}

func TestInteractions(t *testing.T) {
	const val = "MIM-003|d1#0|2"
	cases := []struct {
		name     string
		req      func(t *testing.T) *http.Request
		wantCode int
		want     string // status/decided_by of step 2 afterwards
	}{
		{"approve", func(t *testing.T) *http.Request { return sign(t, click("UAPPROVER1", "approve", val), now, secret) },
			200, "approved/UAPPROVER1"},
		{"reject", func(t *testing.T) *http.Request { return sign(t, click("UAPPROVER2", "reject", val), now, secret) },
			200, "rejected/UAPPROVER2"},
		{"bad signature", func(t *testing.T) *http.Request {
			return sign(t, click("UAPPROVER1", "approve", val), now, []byte("wrong-secret"))
		}, 401, "pending/"},
		{"old timestamp (replay)", func(t *testing.T) *http.Request {
			return sign(t, click("UAPPROVER1", "approve", val), now.Add(-6*time.Minute), secret)
		}, 401, "pending/"},
		{"user not an approver", func(t *testing.T) *http.Request { return sign(t, click("UINTRUDER9", "approve", val), now, secret) },
			200, "pending/"},
		{"automatic step cannot be approved", func(t *testing.T) *http.Request {
			return sign(t, click("UAPPROVER1", "approve", "MIM-003|d1#0|1"), now, secret)
		}, 200, "pending/"},
		{"unknown action id", func(t *testing.T) *http.Request { return sign(t, click("UAPPROVER1", "delete", val), now, secret) },
			400, "pending/"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, s := setup(t)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, tc.req(t))
			if rec.Code != tc.wantCode {
				t.Errorf("code = %d, want %d", rec.Code, tc.wantCode)
			}
			if got := state(t, s, 2); got != tc.want {
				t.Errorf("step 2 = %s, want %s", got, tc.want)
			}
		})
	}
}

func TestSecondClickChangesNothing(t *testing.T) {
	h, s := setup(t)
	const val = "MIM-003|d1#0|2"
	h.ServeHTTP(httptest.NewRecorder(), sign(t, click("UAPPROVER1", "approve", val), now, secret))
	h.ServeHTTP(httptest.NewRecorder(), sign(t, click("UAPPROVER2", "reject", val), now, secret))
	if got := state(t, s, 2); got != "approved/UAPPROVER1" {
		t.Errorf("after two clicks step 2 = %s, want the first decision", got)
	}
}

func TestParseApprovers(t *testing.T) {
	if got := ParseApprovers("U012AB, W99ZZ"); len(got) != 2 || !got["U012AB"] || !got["W99ZZ"] {
		t.Errorf("got %v", got)
	}
	for _, bad := range []string{"", " , ", "U012AB,alice", "<@U012AB>"} {
		if ParseApprovers(bad) != nil {
			t.Errorf("ParseApprovers(%q) should be nil", bad)
		}
	}
}
