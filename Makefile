# Go recipes use only `go`, `docker` and `bash`, so they work the same from
# Git Bash, PowerShell (with Git installed) and Linux CI.
GO ?= go

# Load .env when it exists (.env is gitignored; copy .env.example to start).
# `export` passes its variables to every command below.
# .env lines must be plain KEY=value: no quotes and no $ characters.
ifneq (,$(wildcard .env))
include .env
export
endif

.PHONY: deps check fmtcheck fmt vet test shcheck rules rules-pg up down collector runner tunnel

## deps: download modules and tidy go.mod / go.sum
deps:
	$(GO) mod download
	$(GO) mod tidy

## check: everything CI runs. The last line printed is "N fixtures, M failures".
check: fmtcheck vet test shcheck rules

# $(shell ...) runs gofmt; $(if ...) fails the build when it listed any file.
fmtcheck:
	$(if $(strip $(shell gofmt -l .)),$(error gofmt needed on: $(shell gofmt -l .)),@echo gofmt ok)

fmt:
	gofmt -w .

vet:
	$(GO) vet ./...

test:
	$(GO) test ./...

## shcheck: syntax check of every shell script (bash -n parses without running).
## bash -n takes one file at a time, so $(foreach) writes one call per file.
SH_FILES := $(wildcard attacks/*.sh scripts/*.sh)
shcheck:
	$(foreach f,$(SH_FILES),bash -n $(f) &&) echo shell syntax ok

## rules: review gates and every fixture on SQLite
rules:
	$(GO) run ./cmd/ruletest -rules rules -root .

## rules-pg: the same fixtures on the docker Postgres too (after make up)
rules-pg: export MIMAMORI_TEST_PG_DSN = postgres://mimamori:mimamori@127.0.0.1:5432/mimamori?sslmode=disable
rules-pg:
	$(GO) run ./cmd/ruletest -rules rules -root .

## up / down: Postgres and Grafana in docker, bound to 127.0.0.1 only
up:
	docker compose up -d

down:
	docker compose down

## collector: receive webhooks on 127.0.0.1:8080/webhook/github
collector:
	$(GO) run ./cmd/collector

## runner: run every rule every RUNNER_INTERVAL and send alerts to Slack
runner:
	$(GO) run ./cmd/runner

## tunnel: temporary public HTTPS URL for the collector. 127.0.0.1 rather than
## localhost, because on Windows localhost can resolve to IPv6 ::1, where the
## collector does not listen.
tunnel:
	cloudflared tunnel --url http://127.0.0.1:8080
