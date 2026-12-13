package collector

import (
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

const falcoToken = "0123456789abcdef0123456789abcdef"

func TestFalcoHandler(t *testing.T) {
	sample, err := os.ReadFile("../normalize/testdata/falco/terminal_shell_prod.json")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, method, auth, body string
		sinkErr                  error
		want, stored             int
	}{
		{"valid alert", http.MethodPost, "Bearer " + falcoToken, string(sample), nil, http.StatusAccepted, 1},
		{"no token", http.MethodPost, "", string(sample), nil, http.StatusUnauthorized, 0},
		{"wrong token", http.MethodPost, "Bearer " + strings.Repeat("x", 32), string(sample), nil, http.StatusUnauthorized, 0},
		{"token without Bearer", http.MethodPost, falcoToken, string(sample), nil, http.StatusUnauthorized, 0},
		{"missing uuid", http.MethodPost, "Bearer " + falcoToken, `{"rule":"Terminal shell in container"}`, nil, http.StatusBadRequest, 0},
		{"GET", http.MethodGet, "Bearer " + falcoToken, "", nil, http.StatusMethodNotAllowed, 0},
		{"store fails", http.MethodPost, "Bearer " + falcoToken, string(sample), errors.New("db down"), http.StatusInternalServerError, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			sink := &fakeSink{err: c.sinkErr}
			h := NewFalco(&FalcoHandler{Token: []byte(falcoToken), Sink: sink,
				Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: func() time.Time { return time.Unix(0, 0) }})
			req := httptest.NewRequest(c.method, "/webhook/falco", strings.NewReader(c.body))
			if c.auth != "" {
				req.Header.Set("Authorization", c.auth)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != c.want || len(sink.events) != c.stored {
				t.Errorf("code %d stored %d, want %d and %d", rec.Code, len(sink.events), c.want, c.stored)
			}
		})
	}
}

// An empty configured token must never match an empty header.
func TestFalcoEmptyTokenRefusesAll(t *testing.T) {
	h := &FalcoHandler{}
	if h.tokenOK("Bearer ") || h.tokenOK("") {
		t.Fatal("empty token accepted")
	}
}
