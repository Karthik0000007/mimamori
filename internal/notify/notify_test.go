package notify

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSanitizeBlocksSlackMarkup(t *testing.T) {
	cases := map[string]string{
		"<!channel> deploy now":              "&lt;!channel&gt; deploy now",
		"<https://evil.example|runbook>":     "&lt;https://evil.example|runbook&gt;",
		"a & b":                              "a &amp; b",
		"feature\nrunbook: https://phish.ex": "feature runbook: https://phish.ex",
	}
	for in, want := range cases {
		if got := Sanitize(in); got != want {
			t.Errorf("Sanitize(%q) = %q, want %q", in, got, want)
		}
	}
	if got := Sanitize(strings.Repeat("x", 500)); len([]rune(got)) != fieldLimit+1 {
		t.Errorf("long value not truncated: %d runes", len([]rune(got)))
	}
}

func TestSlackPost(t *testing.T) {
	var got slackMessage
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Error(err)
		}
		w.Write([]byte("ok"))
	}))
	defer srv.Close()

	a := Alert{
		RuleID: "MIM-002", Title: "secret sent", Severity: "high", EventID: "d1#1",
		Repo: "mimamori-sandbox/web", Ref: "refs/heads/<!here>", Actor: "mallory",
		EventTime:  "2026-12-14T09:00:00Z",
		RunbookURL: "https://github.com/Karthik0000007/mimamori/blob/main/runbooks/MIM-002.md",
	}
	if err := NewSlack(srv.URL).Notify(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got.Text, "<!here>") || !strings.Contains(got.Text, "&lt;!here&gt;") {
		t.Errorf("attacker markup not escaped: %q", got.Text)
	}
	if got.Mrkdwn || got.LinkNames || got.UnfurlLinks || got.UnfurlMedia {
		t.Errorf("formatting and unfurling must be off: %+v", got)
	}
	if !strings.Contains(got.Text, "time: 2026-12-14T09:00:00Z\n") || !strings.Contains(got.Text, "runbooks/MIM-002.md") {
		t.Errorf("event time or runbook missing: %q", got.Text)
	}
	if !strings.HasPrefix(got.Text, "[HIGH] MIM-002 secret sent\n") {
		t.Errorf("unexpected first line: %q", got.Text)
	}
}

func TestSlackErrorDoesNotLeakURL(t *testing.T) {
	url := "http://127.0.0.1:1/services/T000/B000/secret"
	err := NewSlack(url).Notify(context.Background(), Alert{RuleID: "MIM-001"})
	if err == nil {
		t.Fatal("expected an error posting to a closed port")
	}
	if strings.Contains(err.Error(), "secret") {
		t.Errorf("error leaks the webhook URL: %v", err)
	}
}

func TestSlackNon200IsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "invalid_payload", http.StatusBadRequest)
	}))
	defer srv.Close()
	if err := NewSlack(srv.URL).Notify(context.Background(), Alert{}); err == nil {
		t.Fatal("expected an error for HTTP 400")
	}
}
