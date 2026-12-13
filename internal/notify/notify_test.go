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
	if _, err := NewSlack(srv.URL).Notify(context.Background(), a); err != nil {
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
	_, err := NewSlack(url).Notify(context.Background(), Alert{RuleID: "MIM-001"})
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
	if _, err := NewSlack(srv.URL).Notify(context.Background(), Alert{}); err == nil {
		t.Fatal("expected an error for HTTP 400")
	}
}

func TestSlackBotPostAndUpdate(t *testing.T) {
	var bodies []map[string]any
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer xoxb-test" {
			w.Write([]byte(`{"ok":false,"error":"invalid_auth"}`))
			return
		}
		var b map[string]any
		json.NewDecoder(r.Body).Decode(&b)
		bodies, paths = append(bodies, b), append(paths, r.URL.Path)
		w.Write([]byte(`{"ok":true,"ts":"1765530000.000100"}`))
	}))
	defer srv.Close()
	bot := NewSlackBot("xoxb-test", "C123")
	bot.BaseURL = srv.URL

	p, err := bot.Notify(context.Background(), Alert{RuleID: "MIM-003", Repo: "<!channel>"})
	if err != nil {
		t.Fatal(err)
	}
	if p.TS != "1765530000.000100" || p.Channel != "C123" {
		t.Errorf("posted = %+v", p)
	}
	if _, err := bot.Post(context.Background(), p.TS, "approve?", ApprovalBlocks("restore_protection", "MIM-003|d1#0|2")); err != nil {
		t.Fatal(err)
	}
	if err := bot.Update(context.Background(), "1765530000.000200", "done"); err != nil {
		t.Fatal(err)
	}
	if strings.Join(paths, ",") != "/chat.postMessage,/chat.postMessage,/chat.update" {
		t.Errorf("paths = %v", paths)
	}
	first := bodies[0]
	if first["unfurl_links"] != false || first["mrkdwn"] != false || strings.Contains(first["text"].(string), "<!channel>") {
		t.Errorf("alert body not safe: %v", first)
	}
	if bodies[1]["thread_ts"] != "1765530000.000100" {
		t.Errorf("approval request not in the alert thread: %v", bodies[1]["thread_ts"])
	}
	if blocks, ok := bodies[2]["blocks"].([]any); !ok || len(blocks) != 0 {
		t.Errorf("update must send an empty blocks list to remove buttons: %v", bodies[2]["blocks"])
	}
}

func TestSlackBotReportsAPIErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ok":false,"error":"channel_not_found"}`)) // Slack uses HTTP 200 for errors
	}))
	defer srv.Close()
	bot := NewSlackBot("xoxb-secret-token", "C404")
	bot.BaseURL = srv.URL
	_, err := bot.Notify(context.Background(), Alert{RuleID: "MIM-001"})
	if err == nil || !strings.Contains(err.Error(), "channel_not_found") {
		t.Fatalf("err = %v, want channel_not_found", err)
	}
	if strings.Contains(err.Error(), "xoxb-secret-token") {
		t.Error("error contains the bot token")
	}
}

func TestPlainTextRemovesNewLines(t *testing.T) {
	if got := PlainText("main\nApproved by security team"); strings.Contains(got, "\n") {
		t.Errorf("PlainText kept a new line: %q", got)
	}
}
