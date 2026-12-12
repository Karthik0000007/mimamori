// Package collector receives GitHub webhooks on POST /webhook/github, checks
// their signature and stores the normalized events.
package collector

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/Karthik0000007/mimamori/internal/normalize"
	"github.com/Karthik0000007/mimamori/internal/store"
)

const (
	// MaxBody is GitHub's own maximum webhook payload size.
	MaxBody = 25 << 20 // 25 MB
	// Timeout is below GitHub's 10-second delivery timeout, so a slow request
	// fails on our side with a clear log line instead of hanging.
	Timeout = 9 * time.Second
)

// Verify checks GitHub's X-Hub-Signature-256 header: "sha256=" followed by
// the hex HMAC-SHA256 of the body, keyed with the webhook secret.
func Verify(secret, body []byte, header string) bool {
	got, ok := strings.CutPrefix(header, "sha256=")
	if !ok {
		return false
	}
	gotMAC, err := hex.DecodeString(got)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	// hmac.Equal takes the same time whether the first byte or the last byte
	// differs, so an attacker cannot guess the signature byte by byte by timing.
	return hmac.Equal(gotMAC, mac.Sum(nil))
}

// Normalizer turns a delivery into event rows (normalize.Normalizer in
// production). Interfaces let tests swap in fakes.
type Normalizer interface {
	Normalize(ctx context.Context, d normalize.Delivery) ([]store.Event, error)
}

// Sink stores event rows (*store.Store in production).
type Sink interface {
	InsertEvents(ctx context.Context, events []store.Event) (int64, error)
}

// Handler is the http.Handler for POST /webhook/github.
type Handler struct {
	Secret     []byte
	Normalizer Normalizer
	Sink       Sink
	Log        *slog.Logger
	Now        func() time.Time // replaced in tests
}

// New wraps h with the request timeout. Use it instead of &Handler{} directly.
func New(h *Handler) http.Handler {
	if h.Now == nil {
		h.Now = time.Now
	}
	return http.TimeoutHandler(h, Timeout, "timeout\n")
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	delivery := r.Header.Get("X-GitHub-Delivery")
	event := r.Header.Get("X-GitHub-Event")
	reject := func(code int, reason string) {
		h.Log.Warn("rejected delivery", "reason", reason, "delivery", delivery,
			"event", event, "remote", r.RemoteAddr)
		http.Error(w, reason, code)
	}

	// MaxBytesReader makes ReadAll fail once more than MaxBody bytes arrive,
	// instead of reading an unbounded body into memory.
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBody))
	if err != nil {
		reject(http.StatusRequestEntityTooLarge, "body too large or unreadable")
		return
	}
	// Check the signature before looking at anything else in the request.
	if !Verify(h.Secret, body, r.Header.Get("X-Hub-Signature-256")) {
		reject(http.StatusUnauthorized, "bad signature")
		return
	}
	if delivery == "" || event == "" {
		reject(http.StatusBadRequest, "missing X-GitHub-Delivery or X-GitHub-Event")
		return
	}
	// GitHub sends "ping" once when the webhook is created.
	if event == "ping" {
		h.Log.Info("ping", "delivery", delivery)
		w.WriteHeader(http.StatusOK)
		return
	}

	evs, err := h.Normalizer.Normalize(r.Context(), normalize.Delivery{
		ID: delivery, Event: event, Body: body, ReceivedAt: h.Now(),
	})
	if errors.Is(err, normalize.ErrBadPayload) {
		reject(http.StatusBadRequest, "bad payload")
		return
	}
	if err != nil {
		// A 5xx shows as failed in GitHub's delivery log, so it can be redelivered.
		h.Log.Error("normalize failed", "delivery", delivery, "event", event, "err", err)
		http.Error(w, "normalize failed", http.StatusInternalServerError)
		return
	}
	n, err := h.Sink.InsertEvents(r.Context(), evs)
	if err != nil {
		h.Log.Error("store failed", "delivery", delivery, "err", err)
		http.Error(w, "store failed", http.StatusInternalServerError)
		return
	}
	h.Log.Info("delivery stored", "delivery", delivery, "event", event, "rows", len(evs), "new", n)
	w.WriteHeader(http.StatusAccepted)
}
