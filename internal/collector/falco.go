package collector

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/Karthik0000007/mimamori/internal/normalize"
	"github.com/Karthik0000007/mimamori/internal/store"
)

// FalcoMaxBody caps one Falco alert. They are a few KB.
const FalcoMaxBody = 1 << 20 // 1 MB

// FalcoHandler is the http.Handler for POST /webhook/falco. falcosidekick
// cannot sign its requests, so it sends a shared token in the Authorization
// header instead ("Bearer <MIMAMORI_FALCO_TOKEN>").
type FalcoHandler struct {
	Token []byte
	Sink  Sink
	Log   *slog.Logger
	Now   func() time.Time
}

// NewFalco wraps h with the request timeout.
func NewFalco(h *FalcoHandler) http.Handler {
	if h.Now == nil {
		h.Now = time.Now
	}
	return http.TimeoutHandler(h, Timeout, "timeout\n")
}

// tokenOK compares the bearer token in constant time. Both sides are hashed
// first, so the comparison also takes the same time for any token length.
func (h *FalcoHandler) tokenOK(header string) bool {
	got, ok := strings.CutPrefix(header, "Bearer ")
	if !ok || len(h.Token) == 0 {
		return false
	}
	a, b := sha256.Sum256([]byte(got)), sha256.Sum256(h.Token)
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

func (h *FalcoHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if !h.tokenOK(r.Header.Get("Authorization")) {
		h.Log.Warn("rejected falco event", "reason", "bad token", "remote", r.RemoteAddr)
		http.Error(w, "bad token", http.StatusUnauthorized)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, FalcoMaxBody))
	if err != nil {
		http.Error(w, "body too large or unreadable", http.StatusRequestEntityTooLarge)
		return
	}
	ev, err := normalize.Falco(body, h.Now())
	if errors.Is(err, normalize.ErrBadPayload) {
		h.Log.Warn("rejected falco event", "reason", err.Error())
		http.Error(w, "bad payload", http.StatusBadRequest)
		return
	}
	if err != nil {
		http.Error(w, "normalize failed", http.StatusInternalServerError)
		return
	}
	n, err := h.Sink.InsertEvents(r.Context(), []store.Event{ev})
	if err != nil {
		h.Log.Error("store failed", "event", ev.EventID, "err", err)
		http.Error(w, "store failed", http.StatusInternalServerError)
		return
	}
	h.Log.Info("falco event stored", "event", ev.EventID, "type", ev.EventType, "namespace", ev.Namespace, "new", n)
	w.WriteHeader(http.StatusAccepted)
}
