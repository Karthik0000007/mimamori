// Package approve receives Approve/Reject clicks from Slack on
// POST /slack/interactions. It only records the decision; the runner (which
// holds the GitHub write token) runs approved actions on its next cycle. So
// the internet-facing collector never needs a token that can change GitHub.
package approve

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Karthik0000007/mimamori/internal/store"
)

// MaxAge is how old a signed request may be. Older ones are rejected, so a
// captured click cannot be replayed later.
const MaxAge = 5 * time.Minute

const maxBody = 64 << 10 // interaction payloads are small

// Verify checks Slack's request signature: X-Slack-Signature must be
// "v0=" + hex(HMAC-SHA256(signing secret, "v0:" + timestamp + ":" + body)),
// and the timestamp must be within MaxAge of now.
func Verify(secret []byte, timestamp, signature string, body []byte, now time.Time) bool {
	sec, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil {
		return false
	}
	age := now.Sub(time.Unix(sec, 0))
	if age > MaxAge || age < -MaxAge {
		return false
	}
	got, ok := strings.CutPrefix(signature, "v0=")
	if !ok {
		return false
	}
	gotMAC, err := hex.DecodeString(got)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("v0:" + timestamp + ":"))
	mac.Write(body)
	return hmac.Equal(gotMAC, mac.Sum(nil)) // constant-time, like the GitHub check
}

// Handler is the http.Handler for POST /slack/interactions.
type Handler struct {
	SigningSecret []byte
	Approvers     map[string]bool // Slack user IDs from SLACK_APPROVERS
	Store         *store.Store
	Log           *slog.Logger
	Now           func() time.Time
}

// ParseApprovers turns "U01,U02" into a set. It returns nil if any entry is
// not a Slack user ID, so a typo cannot silently approve nobody (or everyone).
func ParseApprovers(s string) map[string]bool {
	out := map[string]bool{}
	for _, id := range strings.Split(s, ",") {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		if !userRe.MatchString(id) {
			return nil
		}
		out[id] = true
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

var (
	userRe  = regexp.MustCompile(`^[UW][A-Z0-9]{2,20}$`)
	valueRe = regexp.MustCompile(`^(MIM-\d{3})\|([^|]{1,200})\|(\d{1,2})$`)
)

// payload is the part of Slack's block_actions payload we read.
type payload struct {
	Type string `json:"type"`
	User struct {
		ID string `json:"id"`
	} `json:"user"`
	Actions []struct {
		ActionID string `json:"action_id"`
		Value    string `json:"value"`
	} `json:"actions"`
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
		return
	}
	// Check the signature before reading anything from the body.
	if !Verify(h.SigningSecret, r.Header.Get("X-Slack-Request-Timestamp"), r.Header.Get("X-Slack-Signature"), body, h.Now()) {
		h.Log.Warn("rejected slack interaction", "reason", "bad signature or old timestamp", "remote", r.RemoteAddr)
		http.Error(w, "bad signature", http.StatusUnauthorized)
		return
	}
	form, err := url.ParseQuery(string(body))
	if err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	var p payload
	if err := json.Unmarshal([]byte(form.Get("payload")), &p); err != nil || p.Type != "block_actions" || len(p.Actions) != 1 {
		http.Error(w, "unsupported payload", http.StatusBadRequest)
		return
	}
	act := p.Actions[0]
	m := valueRe.FindStringSubmatch(act.Value)
	if m == nil || (act.ActionID != "approve" && act.ActionID != "reject") {
		http.Error(w, "unknown action", http.StatusBadRequest)
		return
	}
	if !h.Approvers[p.User.ID] {
		// Signed by Slack, so the user ID is real, but not an approver.
		h.Log.Warn("click from a user who is not an approver", "user", p.User.ID, "value", act.Value)
		w.WriteHeader(http.StatusOK) // Slack only needs a 200; nothing is recorded
		return
	}
	status := "approved"
	if act.ActionID == "reject" {
		status = "rejected"
	}
	step, _ := strconv.Atoi(m[3])
	changed, err := h.decide(r.Context(), m[1], m[2], step, status, p.User.ID)
	if err != nil {
		h.Log.Error("recording decision failed", "err", err)
		http.Error(w, "store failed", http.StatusInternalServerError)
		return
	}
	h.Log.Info("decision", "rule", m[1], "event", m[2], "step", step, "status", status, "user", p.User.ID, "recorded", changed)
	w.WriteHeader(http.StatusOK)
}

// decide moves a pending step to approved or rejected. "AND status =
// 'pending'" makes a second click (or a click on an old message) change
// nothing, so the first decision always wins.
func (h *Handler) decide(ctx context.Context, rule, event string, step int, status, user string) (bool, error) {
	now := store.FormatTime(h.Now())
	res, err := h.Store.DB.ExecContext(ctx, store.Rebind(h.Store.Dialect, `UPDATE actions
		SET status = ?, decided_by = ?, decided_at = ?, updated_at = ?
		WHERE rule_id = ? AND event_id = ? AND step = ? AND status = 'pending' AND approval = 'required'`),
		status, user, now, now, rule, event, step)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}
