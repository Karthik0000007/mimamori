// Package notify sends alerts to people: one Slack message per alert, either
// through a bot token (chat.postMessage, which allows threads and buttons) or
// through an incoming webhook (simpler, but no threads).
package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode"
)

// Alert is what a notifier needs to know about one alert.
type Alert struct {
	RuleID, Title, Severity string
	EventID                 string
	Repo, Ref, Actor        string
	Target, WorkflowPath    string
	EventTime               string // when the event happened (events.ts, UTC)
	RunbookURL              string
}

// Posted identifies a Slack message. It is empty when the notifier cannot
// tell (incoming webhooks and the log notifier do not return one).
type Posted struct {
	Channel, TS string // TS is Slack's message ID, used to reply in its thread
}

// Notifier delivers an alert. The runner only depends on this interface, so
// tests can use a fake and local runs can log instead of posting to Slack.
type Notifier interface {
	Notify(ctx context.Context, a Alert) (Posted, error)
}

// fieldLimit caps each attacker-controlled field in a message.
const fieldLimit = 200

// Sanitize makes attacker-controlled text safe to show in Slack:
//   - &, < and > are escaped, so text like "<!channel>" or
//     "<https://evil.example|runbook>" shows literally instead of pinging
//     everyone or hiding a link behind friendly text
//   - newlines and other control characters become spaces, so a branch name
//     cannot start a new line that looks like part of our message
//   - long values are cut to fieldLimit characters
func Sanitize(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	if r := []rune(s); len(r) > fieldLimit {
		s = string(r[:fieldLimit]) + "…"
	}
	// & must be replaced first, or the & in "&lt;" would be escaped again.
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	return strings.ReplaceAll(s, ">", "&gt;")
}

// Format builds the plain-text message. Every value from the event is passed
// through Sanitize; only the runbook URL (built from our own repo) is not.
func Format(a Alert) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[%s] %s %s\n", strings.ToUpper(Sanitize(a.Severity)), Sanitize(a.RuleID), Sanitize(a.Title))
	line := func(label, v string) {
		if v != "" {
			fmt.Fprintf(&b, "%s: %s\n", label, Sanitize(v))
		}
	}
	line("repo", a.Repo)
	line("ref", a.Ref)
	line("actor", a.Actor)
	line("target", a.Target)
	line("workflow", a.WorkflowPath)
	line("time", a.EventTime)
	line("event", a.EventID)
	if a.RunbookURL != "" {
		fmt.Fprintf(&b, "runbook: %s\n", a.RunbookURL)
	}
	return b.String()
}

// Slack posts to a Slack incoming webhook URL.
type Slack struct {
	WebhookURL string
	HTTP       *http.Client
}

// NewSlack returns a Slack notifier with a request timeout.
func NewSlack(url string) *Slack {
	return &Slack{WebhookURL: url, HTTP: &http.Client{Timeout: 10 * time.Second}}
}

// slackMessage is the JSON body of an incoming webhook post.
type slackMessage struct {
	Text        string `json:"text"`
	Mrkdwn      bool   `json:"mrkdwn"`       // false: no *bold*/_italic_/`code` parsing
	LinkNames   bool   `json:"link_names"`   // false: "@channel" stays plain text
	UnfurlLinks bool   `json:"unfurl_links"` // false: no link previews
	UnfurlMedia bool   `json:"unfurl_media"`
}

// Notify posts one alert. Any non-200 answer is an error, so the runner keeps
// the alert pending and retries on the next tick.
func (s *Slack) Notify(ctx context.Context, a Alert) (Posted, error) {
	return Posted{}, s.post(ctx, a)
}

func (s *Slack) post(ctx context.Context, a Alert) error {
	body, err := json.Marshal(slackMessage{Text: Format(a)})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.WebhookURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.HTTP.Do(req)
	if err != nil {
		// The error text can contain the webhook URL, which is a secret.
		return fmt.Errorf("slack post failed: %w", redact(err, s.WebhookURL))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
		return fmt.Errorf("slack: HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

func redact(err error, secret string) error {
	if secret == "" {
		return err
	}
	return fmt.Errorf("%s", strings.ReplaceAll(err.Error(), secret, "[slack webhook url]"))
}

// Log writes alerts to the log instead of Slack, for local runs.
type Log struct {
	Logger *slog.Logger
}

func (l *Log) Notify(_ context.Context, a Alert) (Posted, error) {
	l.Logger.Info("alert", "rule", a.RuleID, "severity", a.Severity, "repo", a.Repo,
		"ref", a.Ref, "actor", a.Actor, "target", a.Target, "event", a.EventID)
	return Posted{}, nil
}
