package collector

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Karthik0000007/mimamori/internal/ghapi"
	"github.com/Karthik0000007/mimamori/internal/normalize"
	"github.com/Karthik0000007/mimamori/internal/store"
)

var secret = []byte("test-secret")

func sign(body []byte) string {
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// fakeSink records what the handler stores, or fails when err is set.
type fakeSink struct {
	events []store.Event
	err    error
}

func (f *fakeSink) InsertEvents(_ context.Context, evs []store.Event) (int64, error) {
	if f.err != nil {
		return 0, f.err
	}
	f.events = append(f.events, evs...)
	return int64(len(evs)), nil
}

// fakeFetcher stands in for the GitHub Contents API; these cases never need
// a file, so it always answers "not found".
type fakeFetcher struct{}

func (fakeFetcher) FileAt(context.Context, string, string, string) ([]byte, error) {
	return nil, ghapi.ErrNotFound
}

const protectionEdited = `{"action":"edited",
 "rule":{"name":"main","updated_at":"2026-12-14T09:00:00Z","required_approving_review_count":0},
 "changes":{"required_approving_review_count":{"from":1}},
 "repository":{"full_name":"mimamori-sandbox/web"},"sender":{"login":"mallory","type":"User"}}`

func TestHandler(t *testing.T) {
	body := []byte(protectionEdited)
	cases := []struct {
		name       string
		event      string
		sig        string
		sinkErr    error
		wantCode   int
		wantStored int
	}{
		{"valid signed branch_protection_rule", "branch_protection_rule", sign(body), nil, http.StatusAccepted, 1},
		{"unsigned", "branch_protection_rule", "", nil, http.StatusUnauthorized, 0},
		{"wrong signature", "branch_protection_rule", "sha256=" + hex.EncodeToString(make([]byte, 32)), nil, http.StatusUnauthorized, 0},
		{"ping", "ping", sign(body), nil, http.StatusOK, 0},
		{"unknown event type", "star", sign(body), nil, http.StatusAccepted, 0},
		{"sink error", "branch_protection_rule", sign(body), errors.New("db down"), http.StatusInternalServerError, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) { // t.Run makes a named sub-test
			sink := &fakeSink{err: c.sinkErr}
			h := New(&Handler{
				Secret:     secret,
				Normalizer: &normalize.Normalizer{Files: fakeFetcher{}},
				Sink:       sink,
				Log:        slog.New(slog.NewTextHandler(io.Discard, nil)),
				Now:        func() time.Time { return time.Date(2026, 12, 14, 9, 0, 5, 0, time.UTC) },
			})
			req := httptest.NewRequest(http.MethodPost, "/webhook/github", bytes.NewReader(body))
			req.Header.Set("X-GitHub-Event", c.event)
			req.Header.Set("X-GitHub-Delivery", "d1")
			if c.sig != "" {
				req.Header.Set("X-Hub-Signature-256", c.sig)
			}
			rec := httptest.NewRecorder() // captures the response in memory
			h.ServeHTTP(rec, req)

			if rec.Code != c.wantCode {
				t.Errorf("status = %d, want %d", rec.Code, c.wantCode)
			}
			if len(sink.events) != c.wantStored {
				t.Fatalf("stored %d events, want %d", len(sink.events), c.wantStored)
			}
			if c.wantStored > 0 {
				e := sink.events[0]
				if e.EventID != "d1#0" || e.EventType != "github.branch_protection_rule" ||
					e.ChangedField != "required_approving_review_count" || e.OldValue != "1" || e.NewValue != "0" ||
					e.Repo != "mimamori-sandbox/web" || e.IngestedAt != "2026-12-14T09:00:05Z" {
					t.Errorf("stored event: %+v", e)
				}
			}
		})
	}
}

func TestBadPayloadIs400(t *testing.T) {
	sink := &fakeSink{}
	h := New(&Handler{Secret: secret, Normalizer: &normalize.Normalizer{}, Sink: sink,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	body := []byte(`{not json`)
	req := httptest.NewRequest(http.MethodPost, "/webhook/github", bytes.NewReader(body))
	req.Header.Set("X-GitHub-Event", "push")
	req.Header.Set("X-GitHub-Delivery", "d2")
	req.Header.Set("X-Hub-Signature-256", sign(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("got %d, want 400", rec.Code)
	}
}

func TestOnlyPOST(t *testing.T) {
	h := New(&Handler{Secret: secret, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/webhook/github", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("got %d", rec.Code)
	}
}

// Redelivered webhooks keep their delivery ID, so the real store keeps one copy.
func TestRedeliveryStoredOnceInRealStore(t *testing.T) {
	st, err := store.OpenMemory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer st.DB.Close()
	h := New(&Handler{Secret: secret, Normalizer: &normalize.Normalizer{}, Sink: st,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	body := []byte(protectionEdited)
	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodPost, "/webhook/github", bytes.NewReader(body))
		req.Header.Set("X-GitHub-Event", "branch_protection_rule")
		req.Header.Set("X-GitHub-Delivery", "same-id")
		req.Header.Set("X-Hub-Signature-256", sign(body))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusAccepted {
			t.Fatalf("post %d: %d", i, rec.Code)
		}
	}
	var n int
	st.DB.QueryRow("SELECT COUNT(*) FROM events").Scan(&n)
	if n != 1 {
		t.Errorf("want 1 event after a redelivery, got %d", n)
	}
}
