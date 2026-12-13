// Command runner runs every detection rule on a schedule, stores new alerts
// and posts them to Slack.
//
// Environment (see .env.example):
//
//	MIMAMORI_DATABASE_URL  required; postgres://...
//	RUNNER_INTERVAL        time between cycles (default 15s)
//	SLACK_BOT_TOKEN        Slack bot token (chat:write); with SLACK_CHANNEL, alerts get
//	                       threads and approval buttons
//	SLACK_CHANNEL          channel ID for the bot, e.g. C0123456789
//	SLACK_WEBHOOK_URL      Slack incoming webhook, used if there is no bot token
//	                       (no threads, no buttons); if neither is set, alerts are only logged
//	MIMAMORI_RUNBOOK_BASE  prefix for runbook links
//	                       (default https://github.com/Karthik0000007/mimamori/blob/main/)
//	MIMAMORI_RESPONSE_TOKEN  GitHub token for playbook actions; if unset, no playbooks run
//	MIMAMORI_SANDBOX_ORG   required with the response token: actions never leave this org
//	MIMAMORI_TRIAGE        "off" turns LLM triage off; it is on when there is a Slack bot
//	OLLAMA_URL             local Ollama server (default http://127.0.0.1:11434)
//	OLLAMA_MODEL           model for triage (default qwen2.5:7b)
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/Karthik0000007/mimamori/internal/notify"
	"github.com/Karthik0000007/mimamori/internal/respond"
	"github.com/Karthik0000007/mimamori/internal/rules"
	"github.com/Karthik0000007/mimamori/internal/store"
	"github.com/Karthik0000007/mimamori/internal/triage"
)

func main() {
	rulesDir := flag.String("rules", "rules", "directory containing rule directories")
	config := flag.String("trusted-owners", "config/trusted_action_owners.txt", "trusted action owners for MIM-001")
	playbooks := flag.String("playbooks", "playbooks", "directory containing playbooks/MIM-NNN.yaml")
	once := flag.Bool("once", false, "run one cycle and exit")
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log, *rulesDir, *config, *playbooks, *once); err != nil {
		log.Error("runner stopped", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger, rulesDir, config, playbookDir string, once bool) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	interval := 15 * time.Second
	if v := os.Getenv("RUNNER_INTERVAL"); v != "" {
		d, err := time.ParseDuration(v) // accepts values like "15s" or "1m"
		if err != nil || d <= 0 {
			return fmt.Errorf("RUNNER_INTERVAL %q: want a duration like 15s", v)
		}
		interval = d
	}

	// Only rules that pass the static review gates are loaded. CI already ran
	// their fixtures; refusing to start here catches a hand-edited checkout.
	all, loadErrs := rules.LoadAll(rulesDir)
	for dir, err := range loadErrs {
		return fmt.Errorf("rule %s: %w", dir, err)
	}
	for _, r := range all {
		if errs := r.Validate("."); len(errs) > 0 {
			return fmt.Errorf("rule %s fails review gates: %v", r.ID, errs)
		}
	}
	if len(all) == 0 {
		return fmt.Errorf("no rules in %s", rulesDir)
	}
	owners, err := rules.LoadTrustedOwners(config)
	if err != nil {
		return err
	}

	dsn := os.Getenv("MIMAMORI_DATABASE_URL")
	if dsn == "" {
		return errors.New("MIMAMORI_DATABASE_URL is not set (see .env.example)")
	}
	st, err := store.Open(dsn)
	if err != nil {
		return err
	}
	defer st.DB.Close()
	if err := rules.PrepareDB(ctx, st.DB, st.Dialect, owners); err != nil {
		return err
	}

	var n notify.Notifier = &notify.Log{Logger: log}
	var bot *notify.SlackBot
	token, channel := os.Getenv("SLACK_BOT_TOKEN"), os.Getenv("SLACK_CHANNEL")
	switch {
	case token != "" && channel != "":
		bot = notify.NewSlackBot(token, channel)
		n = bot
	case token != "":
		return errors.New("SLACK_BOT_TOKEN is set but SLACK_CHANNEL is not")
	case os.Getenv("SLACK_WEBHOOK_URL") != "":
		n = notify.NewSlack(os.Getenv("SLACK_WEBHOOK_URL"))
		log.Warn("using the Slack incoming webhook: no threads and no approval buttons")
	default:
		log.Warn("no Slack settings: alerts are logged only")
	}
	base := os.Getenv("MIMAMORI_RUNBOOK_BASE")
	if base == "" {
		base = "https://github.com/Karthik0000007/mimamori/blob/main/"
	}

	r := &Runner{Store: st, Rules: all, Notifier: n, RunbookBase: base, Log: log, Now: time.Now}
	if r.Respond, err = responseEngine(log, st, all, base, playbookDir); err != nil {
		return err
	}
	// A nil *SlackBot stored in an interface is not == nil, so only set it
	// when there is a bot; otherwise approval requests stay off.
	if r.Respond != nil && bot != nil {
		r.Respond.Slack = bot
	} else if r.Respond != nil {
		log.Warn("no Slack bot: approval requests are not posted; required steps stay pending")
	}
	log.Info("runner started", "rules", len(all), "interval", interval.String(), "db", st.Dialect.String())
	if once {
		res, err := r.Cycle(ctx)
		log.Info("cycle", "new_alerts", res.NewAlerts, "notified", res.Notified, "rule_errors", res.RuleErrors)
		return err
	}

	// Triage runs in its own goroutine, so a slow model never delays the
	// detection cycle. The WaitGroup lets main wait for it on shutdown.
	var wg sync.WaitGroup
	if w := triageWorker(log, st, all, bot); w != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			w.Run(ctx, 5*time.Second)
		}()
	}
	err = r.Run(ctx, interval)
	wg.Wait()
	return err
}

// triageWorker returns the LLM triage worker, or nil when triage is off or
// there is no Slack bot to post in alert threads.
func triageWorker(log *slog.Logger, st *store.Store, all []*rules.Rule, bot *notify.SlackBot) *triage.Worker {
	if os.Getenv("MIMAMORI_TRIAGE") == "off" {
		log.Info("LLM triage off (MIMAMORI_TRIAGE=off)")
		return nil
	}
	if bot == nil {
		log.Warn("LLM triage off: it needs SLACK_BOT_TOKEN to reply in alert threads")
		return nil
	}
	texts := map[string]triage.RuleText{}
	for _, r := range all {
		// The runbook is trusted text from this repo; the model uses it to
		// suggest next steps. A missing file only makes the answer vaguer.
		rb, _ := os.ReadFile(filepath.Clean(r.Runbook))
		texts[r.ID] = triage.RuleText{Title: r.Title, Description: r.Description, Severity: r.Severity, Runbook: string(rb)}
	}
	m := triage.NewOllama(os.Getenv("OLLAMA_URL"), os.Getenv("OLLAMA_MODEL"))
	log.Info("LLM triage on", "model", m.Model, "url", m.URL)
	return &triage.Worker{Store: st, Model: m, Slack: bot, Rules: texts, Log: log, Now: time.Now}
}

// responseEngine returns the playbook engine, or nil (with a warning) when no
// response token is configured.
func responseEngine(log *slog.Logger, st *store.Store, all []*rules.Rule, base, dir string) (*respond.Engine, error) {
	token := os.Getenv("MIMAMORI_RESPONSE_TOKEN")
	if token == "" {
		log.Warn("MIMAMORI_RESPONSE_TOKEN not set: playbooks are off")
		return nil, nil
	}
	org := os.Getenv("MIMAMORI_SANDBOX_ORG")
	if org == "" {
		return nil, errors.New("MIMAMORI_SANDBOX_ORG must be set when MIMAMORI_RESPONSE_TOKEN is")
	}
	pbs, err := respond.LoadPlaybooks(dir)
	if err != nil {
		return nil, err
	}
	info := map[string]respond.RuleInfo{}
	for _, r := range all {
		if pbs[r.ID] == nil {
			return nil, fmt.Errorf("rule %s has no playbook in %s", r.ID, dir)
		}
		info[r.ID] = respond.RuleInfo{Title: r.Title, RunbookURL: strings.TrimSuffix(base, "/") + "/" + r.Runbook}
	}
	log.Info("response engine on", "playbooks", len(pbs), "sandbox_org", org)
	return &respond.Engine{
		Store: st, Playbooks: pbs, Rules: info, GitHub: respond.NewClient(token),
		SandboxOrg: org, Log: log, Now: time.Now,
	}, nil
}
