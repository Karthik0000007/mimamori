package ghapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestFileAt(t *testing.T) {
	// httptest.NewServer runs a real HTTP server on localhost for the test.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("missing token header")
		}
		switch r.URL.Path {
		case "/repos/o/r/contents/.github/workflows/ci.yml":
			if r.URL.Query().Get("ref") != "abc" {
				t.Errorf("ref = %q", r.URL.Query().Get("ref"))
			}
			w.Write([]byte("on: push\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c := NewClient("tok")
	c.BaseURL = srv.URL
	b, err := c.FileAt(context.Background(), "o/r", ".github/workflows/ci.yml", "abc")
	if err != nil || string(b) != "on: push\n" {
		t.Fatalf("got %q, %v", b, err)
	}
	if _, err := c.FileAt(context.Background(), "o/r", "missing.yml", "abc"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("want ErrNotFound, got %v", err)
	}
}
