// Command collector receives GitHub organization webhooks on
// POST /webhook/github and writes normalized rows to the events table.
// This file only wires things together; the logic is in internal/collector.
//
// Environment (see .env.example):
//
//	MIMAMORI_WEBHOOK_SECRET  required; the secret set on the org webhook
//	MIMAMORI_DATABASE_URL    required; postgres://... (or an SQLite file path for local tests)
//	GITHUB_TOKEN             fine-grained token, read-only Contents (optional for public repos)
//	MIMAMORI_ADDR            listen address (default 127.0.0.1:8080; expose it through a tunnel)
//	SLACK_SIGNING_SECRET     turns on POST /slack/interactions (approval clicks)
//	SLACK_APPROVERS          required with it: comma-separated Slack user IDs allowed to decide
//	MIMAMORI_FALCO_TOKEN     turns on POST /webhook/falco (falcosidekick sends it as a Bearer token)
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"time"

	"github.com/Karthik0000007/mimamori/internal/approve"
	"github.com/Karthik0000007/mimamori/internal/collector"
	"github.com/Karthik0000007/mimamori/internal/ghapi"
	"github.com/Karthik0000007/mimamori/internal/normalize"
	"github.com/Karthik0000007/mimamori/internal/store"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("collector stopped", "err", err)
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	secret := os.Getenv("MIMAMORI_WEBHOOK_SECRET")
	if secret == "" {
		// Without a secret anyone could post fake events, so refuse to start.
		return errors.New("MIMAMORI_WEBHOOK_SECRET is not set")
	}
	dsn := os.Getenv("MIMAMORI_DATABASE_URL")
	if dsn == "" {
		return errors.New("MIMAMORI_DATABASE_URL is not set (see .env.example)")
	}
	token := os.Getenv("GITHUB_TOKEN")
	if token == "" {
		log.Warn("GITHUB_TOKEN not set: only public repos can be read, 60 requests/hour")
	}

	// signal.NotifyContext gives a context that is cancelled on Ctrl+C, which
	// lets us shut the server down cleanly.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	st, err := store.Open(dsn)
	if err != nil {
		return err
	}
	defer st.DB.Close()
	if err := store.CreateSchema(ctx, st.DB, st.Dialect); err != nil {
		return err
	}

	mux := http.NewServeMux()
	mux.Handle("/webhook/github", collector.New(&collector.Handler{
		Secret:     []byte(secret),
		Normalizer: &normalize.Normalizer{Files: ghapi.NewClient(token)},
		Sink:       st,
		Log:        log,
	}))
	if err := slackRoute(mux, st, log); err != nil {
		return err
	}
	// Falco alerts from a local Kubernetes cluster, through falcosidekick.
	if t := os.Getenv("MIMAMORI_FALCO_TOKEN"); t != "" {
		if len(t) < 32 {
			return errors.New("MIMAMORI_FALCO_TOKEN must be at least 32 characters (openssl rand -hex 32)")
		}
		mux.Handle("/webhook/falco", collector.NewFalco(&collector.FalcoHandler{Token: []byte(t), Sink: st, Log: log}))
		log.Info("falco route on", "path", "/webhook/falco")
	}
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok\n")) })

	addr := os.Getenv("MIMAMORI_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second, // stops clients that send headers very slowly
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      15 * time.Second,
	}

	// Run the server in a goroutine (a lightweight thread) so main can wait
	// for Ctrl+C at the same time. errc carries the server's exit error back.
	errc := make(chan error, 1)
	go func() {
		log.Info("collector listening", "addr", srv.Addr, "path", "/webhook/github", "db", st.Dialect.String())
		errc <- srv.ListenAndServe()
	}()

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return srv.Shutdown(shutdownCtx)
	}
}

// slackRoute adds POST /slack/interactions when a signing secret is set. The
// handler only records decisions; it holds no GitHub token.
func slackRoute(mux *http.ServeMux, st *store.Store, log *slog.Logger) error {
	secret := os.Getenv("SLACK_SIGNING_SECRET")
	if secret == "" {
		log.Info("SLACK_SIGNING_SECRET not set: approval clicks are off")
		return nil
	}
	approvers := approve.ParseApprovers(os.Getenv("SLACK_APPROVERS"))
	if approvers == nil {
		return errors.New("SLACK_APPROVERS must list Slack user IDs (like U0123ABCD) when SLACK_SIGNING_SECRET is set")
	}
	mux.Handle("/slack/interactions", http.TimeoutHandler(&approve.Handler{
		SigningSecret: []byte(secret), Approvers: approvers, Store: st, Log: log, Now: time.Now,
	}, collector.Timeout, "timeout\n"))
	log.Info("slack interactions on", "path", "/slack/interactions", "approvers", len(approvers))
	return nil
}
