// Command runner runs every detection rule on a schedule, stores new alerts
// and posts them to Slack.
//
// Environment (see .env.example):
//
//	MIMAMORI_DATABASE_URL  required; postgres://...
//	RUNNER_INTERVAL        time between cycles (default 15s)
//	SLACK_WEBHOOK_URL      Slack incoming webhook; if unset, alerts are only logged
//	MIMAMORI_RUNBOOK_BASE  prefix for runbook links
//	                       (default https://github.com/Karthik0000007/mimamori/blob/main/)
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"time"

	"github.com/Karthik0000007/mimamori/internal/notify"
	"github.com/Karthik0000007/mimamori/internal/rules"
	"github.com/Karthik0000007/mimamori/internal/store"
)

func main() {
	rulesDir := flag.String("rules", "rules", "directory containing rule directories")
	config := flag.String("trusted-owners", "config/trusted_action_owners.txt", "trusted action owners for MIM-001")
	once := flag.Bool("once", false, "run one cycle and exit")
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log, *rulesDir, *config, *once); err != nil {
		log.Error("runner stopped", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger, rulesDir, config string, once bool) error {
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
	if url := os.Getenv("SLACK_WEBHOOK_URL"); url != "" {
		n = notify.NewSlack(url)
	} else {
		log.Warn("SLACK_WEBHOOK_URL not set: alerts are logged only")
	}
	base := os.Getenv("MIMAMORI_RUNBOOK_BASE")
	if base == "" {
		base = "https://github.com/Karthik0000007/mimamori/blob/main/"
	}

	r := &Runner{Store: st, Rules: all, Notifier: n, RunbookBase: base, Log: log, Now: time.Now}
	log.Info("runner started", "rules", len(all), "interval", interval.String(), "db", st.Dialect.String())
	if once {
		res, err := r.Cycle(ctx)
		log.Info("cycle", "new_alerts", res.NewAlerts, "notified", res.Notified, "rule_errors", res.RuleErrors)
		return err
	}
	return r.Run(ctx, interval)
}
