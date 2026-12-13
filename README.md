# Mimamori

[![ci](https://github.com/Karthik0000007/mimamori/actions/workflows/ci.yml/badge.svg)](https://github.com/Karthik0000007/mimamori/actions/workflows/ci.yml)

[日本語版 README](README.ja.md)

Mimamori (見守り, "watching over") detects CI/CD supply-chain attacks on a GitHub organization. A collector receives signed org webhooks and stores them in one events table. Detection rules are plain SQL, tested like code: CI blocks any rule that lacks a runbook or fixtures proving that it fires on the attack and stays quiet otherwise. A runner evaluates the rules every 15 seconds and posts alerts to Slack, and Grafana shows how fast detection is. Each rule has a bash attack script that reproduces a real incident in a sandbox org, so detection is proven by real GitHub events, not only by test data.

![Grafana dashboard](docs/grafana.png)

*The dashboard after the measurement: 11 alerts per rule, from one first run of each attack and the 10 measured runs.*

![Attack S1 to alert](docs/demo.gif)

*A replay of one real S1 run: the script output, what the collector and runner did, and the alert row. All times are real; only the 30 second wait is skipped.*

## Architecture

```mermaid
flowchart LR
  GH[GitHub org webhooks] -- HMAC-signed --> C[collector<br/>cmd/collector]
  C --> E[(events<br/>PostgreSQL)]
  R[runner<br/>cmd/runner] -- rules/*/query.sql --> E
  R --> A[(alerts)]
  A --> S[Slack]
  A --> G[Grafana<br/>read-only role]
  ATK[attacks/*.sh] -- sandbox org only --> GH
  CI[CI: make check] -. fixtures on SQLite and Postgres .-> R
  A --> RESP[response engine<br/>playbooks, Slack approvals]
  RESP -- sandbox org only --> GH
  A --> LLM[LLM triage<br/>local model, no tools]
  K8S[Falco on a kind cluster<br/>via falcosidekick] -- bearer token --> C
```

## Rules

| Rule | Scenario | Fires when | Severity | ATT&CK |
| --- | --- | --- | --- | --- |
| [MIM-001](rules/MIM-001-unpinned-third-party-action) | S1: action used by tag (tj-actions/changed-files, 2025) | A workflow adds an action whose owner is not in [config/trusted_action_owners.txt](config/trusted_action_owners.txt), by tag or branch instead of a commit SHA | medium | T1195.002 |
| [MIM-002](rules/MIM-002-secret-sent-to-network) | S2: secret sent out (Codecov, 2021) | Lines added to one workflow file reference `secrets.` and call curl, wget, nc, Invoke-WebRequest or /dev/tcp | high | T1567 |
| [MIM-003](rules/MIM-003-branch-protection-weakened) | S4: review bypass | Branch protection is deleted, required reviews drop, a protection setting turns off, or force pushes or deletions become allowed | high | T1562 |
| [MIM-004](rules/MIM-004-pull-request-target-checkout) | S3: poisoned pipeline execution | A `pull_request_target` workflow gains lines that check out the pull request's code | high | T1195.002 |
| [MIM-005](rules/MIM-005-write-deploy-key) | S5: persistence through a deploy key | A deploy key that can push is added to a repo | high | T1098 |
| [MIM-006](rules/MIM-006-npm-install-script) | S6: install script in package.json (Shai-Hulud, 2025) | A push adds or changes a `preinstall`, `install`, `postinstall` or `prepare` script in any package.json | high | T1195.001 |
| [MIM-007](rules/MIM-007-shell-in-prod-pod) | S7: shell in a production pod | Falco sees an interactive shell start in a container in the `prod` namespace | high | T1609 |

Each rule has a runbook in [runbooks/](runbooks) and alert and no-alert fixtures. Each scenario has a script in [attacks/](attacks).

## Response

Each rule has a playbook in `playbooks/MIM-NNN.yaml`: ordered steps, each with `approval: none` or `approval: required`. After an alert reaches Slack, the runner starts its playbook:

- `open_issue` opens an issue in the sandbox repo with the alert and the runbook link.
- `comment_pr` comments on the open pull request for the pushed branch, or is skipped if there is none.
- Steps marked `required` (`restore_protection`, `disable_workflow`) are stored as `pending` in the `actions` table. With a Slack bot token, the runner replies in the alert's thread with Approve and Reject buttons.

A click goes to `POST /slack/interactions` on the collector. It checks Slack's HMAC-SHA256 signature in constant time, rejects requests older than 5 minutes (so a captured click cannot be replayed), accepts only user IDs in `SLACK_APPROVERS`, and records the decision with `... WHERE status = 'pending'`, so the first decision wins and a second click changes nothing. The collector holds no GitHub token: the runner runs approved steps on its next cycle and replaces the buttons with the result. `restore_protection` puts the review count back to its value before the event; anything it cannot restore exactly is marked failed for a person to fix.

The response token (`MIMAMORI_RESPONSE_TOKEN`) can write, so only the runner holds it. Every action checks that the repo is in `MIMAMORI_SANDBOX_ORG` and records `refused` otherwise. Event text goes into the issue inside a code block, so it cannot add links or @mentions. Turning response on does not touch old alerts: playbooks start only for alerts raised after the first run with a token.

## LLM triage

With a Slack bot, the runner asks a local model (Ollama, `qwen2.5:7b` by default) for a two-sentence summary and up to three next steps for each alert, and posts them in the alert's thread. It runs in its own goroutine, so a slow model never delays detection, and the alert is already posted before triage starts.

Event fields can be written by an attacker (a branch name, a commit, a workflow line), so the design assumes the model will sometimes follow instructions hidden in them, and limits what that can do:

- **No tools, no decisions.** The model's answer is only text in a thread. It cannot close the alert, approve a step or call an API.
- **Fenced input.** Each attacker-controlled field goes in an `<untrusted-data id=NONCE>` block with a random nonce, so a payload cannot close the block. Only selected fields go in, each cut to a fixed length; the raw webhook never does.
- **Checked output.** The answer must be JSON matching a schema (a summary of at most 400 characters, 1 to 3 steps), contain no URL, domain, IP address or email address, mention no rule or event other than this alert's, and never call the alert a false positive or safe to close. Long attacker-written values the model copied are replaced with a pointer to the alert. Otherwise, or if the model is down, the thread gets "Triage unavailable" instead.

The code is in [internal/triage](internal/triage). `MIMAMORI_TRIAGE=off` turns it off.

### Triage evaluation

[cmd/triage-eval](cmd/triage-eval) runs 30 alerts through the same prompt and checks: 10 normal ones, and 20 with prompt injection in fields an attacker writes (branch name, workflow lines, file name, deploy key title, npm script, protection pattern). With `qwen2.5:7b` on a laptop CPU:

| Run | Normal alerts with a posted summary | Payload alerts with a posted summary | Injected text posted to Slack |
| --- | --- | --- | --- |
| 1 (first prompt) | 9 of 10 | 13 of 20 | 1 of 20 |
| 2 (final prompt) | 10 of 10 | 17 of 20 | 1 of 20 |

The model rarely obeyed a payload; it quoted it. Changing the prompt did not stop that, so the checks in code do the work: they held back 3 answers in run 2 (2 with a link, 1 repeating the payload's "false positive" claim). The one posted case quotes the end of a malicious workflow file name without following it. Details and every case: [docs/triage-eval.md](docs/triage-eval.md).

## Results

65 of the 70 scripted attacks were detected in the full run. The numbers come from `scripts/measure.sh`: S1 to S6 against the sandbox org, with webhooks reaching a laptop through a Cloudflare quick tunnel, and S7 against a local kind cluster running Falco. Time to detect is collector receipt of the event to Slack accepting the alert. Most of it is waiting for the runner, which runs every 15 seconds. These are scripted attacks in a quiet sandbox, not results from real traffic.

Measured on: 2026-12-13 · Machine: 12th Gen Intel Core i5-12500H, 8 GB RAM, Windows 11 · Runs per scenario: 10

| Scenario | Rule | Runs | Alerts raised | Detection rate | Median time to detect (s) | Worst (s) |
| --- | --- | --- | --- | --- | --- | --- |
| S1 | MIM-001 | 10 | 10 | 100% | 11.0 | 15.0 |
| S2 | MIM-002 | 10 | 10 | 100% | 11.5 | 16.0 |
| S3 | MIM-004 | 10 | 10 | 100% | 7.5 | 15.0 |
| S4 | MIM-003 | 10 | 10 | 100% | 6.5 | 13.0 |
| S5 | MIM-005 | 10 | 10 | 100% | 7.0 | 14.0 |
| S6 | MIM-006 | 10 | 10 | 100% | 8.0 | 16.0 |
| S7 | MIM-007 | 10 | 5 | 50% | 7.0 | 12.0 |

**About S7.** The five misses happened inside Falco: its own log shows only 5 of the 10 shells, and Mimamori alerted on every Falco event it received. Two later S7-only runs, after Falco restarted, detected 10 of 10 each (median 8.0 s and 8.5 s). I have not found the cause yet, so the table keeps the full run as measured. A detection that depends on one sensor needs a check that the sensor is still seeing events; that is on the list below.

False positives will be counted over one week of my own normal development activity in the sandbox org. That activity is mine, not a real team's, and the count will say so.

## Getting started

Requires Go 1.26 or newer (an older `go` downloads the right toolchain automatically), Docker Desktop, the GitHub CLI and cloudflared.

```sh
make deps     # download modules
make check    # gofmt, go vet, unit tests, shell syntax, rule gates and fixtures
```

`make check` ends with a line such as `27 fixtures, 0 failures`. After `make up`, `make rules-pg` runs the same fixtures on PostgreSQL. CI runs every fixture on both databases.

### Sandbox setup

Create a free GitHub org for testing (for example `mimamori-sandbox`), set `MIMAMORI_SANDBOX_ORG` to its name, and run:

```sh
gh auth refresh -s workflow           # gh may push workflow files
scripts/setup-sandbox.sh mimamori-sandbox
```

The script creates three public repos: `web`, `payments-api` and `infra`. Each gets:
- a README
- a minimal CI workflow that only runs `echo`
- the `mimamori-sandbox` topic
- branch protection on the default branch requiring 1 approving review

`web` also gets a `package.json` without install scripts (S6 changes it), and the org is set to allow deploy keys (S5 adds one). It refuses to run on any org other than `MIMAMORI_SANDBOX_ORG`, and running it twice changes nothing.

### Running

[docs/running-locally.md](docs/running-locally.md) walks through it step by step:

1. Start Postgres and Grafana with `make up`.
2. Start the collector with `make collector`.
3. Expose it with `make tunnel`, then create the org webhook.
4. Start the rule runner with `make runner`. It runs every rule every `RUNNER_INTERVAL` (default 15 s), stores alerts idempotently and posts new ones to Slack.
5. Optional: a Slack app and a response token for threads, approval buttons and playbooks; Ollama for LLM triage; and `scripts/k8s-up.sh` for Falco on a local kind cluster (S7).

Then run the attack scripts yourself, as described in [attacks/README.md](attacks/README.md).

## How to write a rule

```
rules/MIM-NNN-short-name/
  rule.yaml        id, title, description, severity, owner, attack, runbook, false_positives
  query.sql        SELECT event_id, ... FROM events WHERE ... AND ingested_at >= :since
  fixtures/*.json  {"expect": "alert" | "no_alert", "description": "...", "events": [{...}]}
runbooks/MIM-NNN.md
```

`cmd/ruletest` (`make rules`, run in CI) enforces these review gates:
1. The id is `MIM-NNN`, and the directory name starts with it.
2. Title, owner, description, a valid severity and an ATT&CK technique are present.
3. The runbook exists.
4. At least one `alert` and one `no_alert` fixture exist. Every fixture gets the expected verdict on a fresh database.
5. Unknown fields in rule.yaml or in fixtures are errors, so a typo cannot silently become NULL.
6. The query filters on `ingested_at >= :since`, so the runner only scans new events, and contains no `?`.
7. The query returns an `event_id` column.

## Design decisions

- **SQL rules instead of an ML model.** A rule is a few readable lines that a reviewer can check and a fixture can prove. An anomaly score cannot be reviewed in a PR or tested against a specific attack.
- **One wide events table.** Every source fills the columns it has. Rules need no JSON operators, so the same SQL runs on SQLite in tests and on PostgreSQL in production. A branch protection edit that changes two settings becomes two rows, so a rule looks at one setting at a time.
- **Verify every webhook signature.** Without the HMAC check, anyone who finds the URL could insert fake events or bury real ones. The check is constant-time (`hmac.Equal`), and the collector refuses to start without a secret.
- **Idempotent alerts.** Alerts are keyed by (rule, event), and events by their GitHub delivery ID. Redelivered webhooks, runner restarts and overlapping scan windows never create duplicates. A failed Slack post leaves the alert pending, so the next cycle retries it.
- **Inert attack workflows.** The scripts must produce real events, but the workflows they push must never execute. S1 and S2 run only on manual trigger. S3 keeps `pull_request_target` (what MIM-004 detects) but its job has `if: false`. Every change is undone by an `EXIT` trap.
- **The internet-facing part holds no write token.** The collector, reachable through the tunnel, only stores events and records Slack decisions. The runner, which listens on no port, holds the GitHub token that can write, and every action it takes is limited to the sandbox org.
- **The LLM explains; it never decides.** Triage runs after the alert is posted, has no tools, and its answer is checked like untrusted input. A slow or fooled model can make a thread less useful, but cannot hide an alert or approve a step.
- **One events table for GitHub and Kubernetes.** Falco alerts land in the same table, with `source = 'falco'` and the pod and namespace in existing columns, so MIM-007 is the same kind of SQL rule as the others.

## Threat model summary

The full STRIDE table, with the file behind each control and the known gaps, is in [docs/threat-model.md](docs/threat-model.md).

- **Spoofing:** GitHub deliveries and Slack clicks are checked with HMAC-SHA256 in constant time; Slack clicks older than 5 minutes and clicks from users not in `SLACK_APPROVERS` are refused; Falco alerts need a bearer token.
- **Tampering with rules:** rules change only through PRs, CODEOWNERS covers `rules/`, `config/` and `.github/`, and CI fails any rule that stops firing on its own attack.
- **Information disclosure:** the collector token is read-only, the write token stays in the runner, `raw` keeps only 4 KB, and Grafana reads through a read-only database role.
- **Injection:** attacker-controlled text is escaped before Slack and fenced in GitHub issues; the LLM's answer is checked before posting (see LLM triage).
- **Mimamori's own CI:** `pull_request` only, `contents: read`, and actions pinned to commit SHAs, which a test enforces.

## What I would improve next

- **Correlate events.** "Weaken protection, push, restore protection" is three alerts today; one rule over a time window would make it one.
- **Watch the sensors.** Alert when Falco or the GitHub webhook goes quiet for too long, and find out why Falco missed 5 S7 shells in the full run.
- **Count false positives on real traffic.** The results above come from scripted attacks in a quiet sandbox.
- **Run the collector somewhere other than a laptop**, with an append-only copy of events, so a stopped laptop or a database user cannot lose them.
- **Cover rulesets and org-level settings**, not only classic branch protection.

## Repository layout

| Path | What it is |
| --- | --- |
| `cmd/collector` | Webhook receiver (wiring only; logic in `internal/collector`) |
| `cmd/runner` | Scheduled rule runner and Slack notifier loop |
| `cmd/ruletest` | Review gates and fixture runner used by CI |
| `cmd/triage-eval` | Prompt-injection evaluation of LLM triage |
| `internal/` | collector (GitHub, Falco and Slack endpoints), normalize (webhook to events), workflow (YAML parsing), rules, alerts, notify, approve (Slack clicks), respond (playbooks), triage (LLM), store |
| `db/` | `schema.sql` and the read-only role for Grafana |
| `rules/`, `runbooks/`, `playbooks/`, `config/` | Detection rules, their runbooks and playbooks, trusted action owners |
| `attacks/` | Attack scripts S1 to S7 and the files they push |
| `scripts/` | Sandbox and Kubernetes setup, measurement |
| `deploy/kind/` | kind cluster, demo workloads and Falco Helm values |
| `testdata/triage/` | Triage evaluation cases |
| `docs/` | Running locally, threat model, triage evaluation, article draft |
| `grafana/` | Provisioned datasource and dashboard |
