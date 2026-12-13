package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode"
)

// SlackBot posts with a bot token (xoxb-...) through chat.postMessage. Unlike
// an incoming webhook, it returns the message ts, so the runner can reply in
// the alert's thread (approval buttons, LLM triage).
type SlackBot struct {
	Token   string // SLACK_BOT_TOKEN, needs the chat:write scope
	Channel string // SLACK_CHANNEL, a channel ID such as C0123456789
	BaseURL string // https://slack.com/api unless testing
	HTTP    *http.Client
}

// NewSlackBot returns a bot client with a request timeout.
func NewSlackBot(token, channel string) *SlackBot {
	return &SlackBot{Token: token, Channel: channel, BaseURL: "https://slack.com/api", HTTP: &http.Client{Timeout: 10 * time.Second}}
}

// botMessage is the body of chat.postMessage and chat.update.
type botMessage struct {
	Channel     string `json:"channel"`
	TS          string `json:"ts,omitempty"`        // chat.update: which message
	ThreadTS    string `json:"thread_ts,omitempty"` // chat.postMessage: reply in this thread
	Text        string `json:"text"`
	Blocks      []any  `json:"blocks,omitempty"`
	Mrkdwn      bool   `json:"mrkdwn"`
	LinkNames   bool   `json:"link_names"`
	UnfurlLinks bool   `json:"unfurl_links"`
	UnfurlMedia bool   `json:"unfurl_media"`
}

// Notify posts one alert to the channel.
func (b *SlackBot) Notify(ctx context.Context, a Alert) (Posted, error) {
	ts, err := b.Post(ctx, "", Format(a), nil)
	return Posted{Channel: b.Channel, TS: ts}, err
}

// Post sends text (and optional Block Kit blocks) to the channel, in the
// thread threadTS if it is not empty, and returns the new message's ts.
func (b *SlackBot) Post(ctx context.Context, threadTS, text string, blocks []any) (string, error) {
	var out struct {
		TS string `json:"ts"`
	}
	err := b.call(ctx, "chat.postMessage", botMessage{Channel: b.Channel, ThreadTS: threadTS, Text: text, Blocks: blocks}, &out)
	return out.TS, err
}

// Update replaces the text of an earlier message and removes its buttons.
func (b *SlackBot) Update(ctx context.Context, ts, text string) error {
	// An empty blocks list (not omitted) tells Slack to drop the buttons.
	return b.call(ctx, "chat.update", map[string]any{"channel": b.Channel, "ts": ts, "text": text, "blocks": []any{}}, nil)
}

// call sends one Web API request. Slack answers HTTP 200 even for errors and
// puts {"ok": false, "error": "..."} in the body, so both are checked.
func (b *SlackBot) call(ctx context.Context, method string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.BaseURL+"/"+method, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("Authorization", "Bearer "+b.Token)
	resp, err := b.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("slack %s: %w", method, err) // the token is a header, never in the error
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if err != nil {
		return err
	}
	var status struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if resp.StatusCode != http.StatusOK || json.Unmarshal(raw, &status) != nil || !status.OK {
		return fmt.Errorf("slack %s: HTTP %d: %s", method, resp.StatusCode, status.Error)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(raw, out)
}

// PlainText makes attacker-controlled text safe for a Block Kit plain_text
// field: Slack does not parse mentions or links there, so only control
// characters (fake new lines) are removed and the length is capped.
func PlainText(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	if r := []rune(s); len(r) > fieldLimit {
		s = string(r[:fieldLimit]) + "…"
	}
	return s
}

// ApprovalBlocks builds a message with Approve and Reject buttons. value
// identifies the action ("rule|event|step") and comes back in the click. The
// Approve button asks for confirmation first.
func ApprovalBlocks(text, value string) []any {
	plain := func(s string) map[string]any { return map[string]any{"type": "plain_text", "text": s} }
	return []any{
		map[string]any{"type": "section", "text": plain(PlainText(text))},
		map[string]any{"type": "actions", "elements": []any{
			map[string]any{
				"type": "button", "action_id": "approve", "style": "primary", "value": value,
				"text": plain("Approve"),
				"confirm": map[string]any{
					"title": plain("Run this action?"), "text": plain("It changes settings in the sandbox repo."),
					"confirm": plain("Run it"), "deny": plain("Cancel"),
				},
			},
			map[string]any{"type": "button", "action_id": "reject", "style": "danger", "value": value, "text": plain("Reject")},
		}},
	}
}
