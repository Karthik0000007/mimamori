# Mimamori threat model

This is a STRIDE review of Mimamori itself: what an attacker could do to the detection system, and what stops them. "Built" means the control is in this repository and covered by the file named; "Not yet" is a known gap.

## What is being protected

- **Detection:** events reach the database, rules run on them, and alerts reach a person. An attacker who is already inside the GitHub org wants their actions to go unnoticed.
- **Response:** the runner holds a GitHub token that can write (issues, branch protection, workflows). Misusing it would turn Mimamori into an attack tool.
- **Secrets:** the webhook secret, Slack tokens and signing secret, the Falco token, and the GitHub tokens in `.env`.

## Trust boundaries

1. **Internet to collector.** GitHub, Slack and falcosidekick reach the collector through a public tunnel. Anyone who learns the URL can send requests.
2. **Event content to everything downstream.** Branch names, workflow lines, key titles and npm scripts are written by whoever can push or edit a repo, including an attacker. They flow into SQL, Slack, GitHub issues and the LLM prompt.
3. **Runner to GitHub.** The only component with a write token.
4. **LLM to Slack.** The model reads attacker text and its answer is posted for people to read.

## STRIDE

| Threat | Example | Control | Status | Where |
| --- | --- | --- | --- | --- |
| **S**poofing | Fake GitHub webhook inserts events or buries real ones | HMAC-SHA256 over the body, compared in constant time; the collector refuses to start without a secret | Built | [internal/collector/collector.go](../internal/collector/collector.go) |
| Spoofing | Forged Slack click approves a response step | Slack signature checked in constant time, timestamps older than 5 minutes refused | Built | [internal/approve/approve.go](../internal/approve/approve.go) |
| Spoofing | Someone in the Slack channel who is not on call clicks Approve | Only user IDs in `SLACK_APPROVERS` are accepted; others are logged and ignored | Built | [internal/approve/approve.go](../internal/approve/approve.go) |
| Spoofing | Fake Falco alert posted to `/webhook/falco` | Bearer token of at least 32 characters, compared in constant time; the route is off without it | Built | [internal/collector/falco.go](../internal/collector/falco.go) |
| **T**ampering | A rule is weakened so an attack no longer fires | Rules change only by pull request; CODEOWNERS covers `rules/`; CI runs every fixture and fails a rule that stops firing on its own attack | Built | [.github/CODEOWNERS](../.github/CODEOWNERS), [internal/rules/attacks_test.go](../internal/rules/attacks_test.go) |
| Tampering | Replayed approval click runs a step twice | Decisions are stored with `WHERE status = 'pending'`, so the first one wins | Built | [internal/approve/approve.go](../internal/approve/approve.go) |
| Tampering | Mimamori's own CI is hijacked through a mutable action tag | Actions pinned to commit SHAs, enforced by a test; `pull_request` only; `contents: read` | Built | [.github/workflows/ci.yml](../.github/workflows/ci.yml), [internal/workflow/workflow_test.go](../internal/workflow/workflow_test.go) |
| Tampering | Event text in SQL changes a query | Every query uses placeholders; rules read columns, never build SQL from event text | Built | [internal/store/store.go](../internal/store/store.go) |
| **R**epudiation | Nobody can tell who approved a destructive step | `decided_by` and `decided_at` stored per step; the Slack message is edited to show who decided | Built | [db/schema.sql](../db/schema.sql), [internal/respond/slack.go](../internal/respond/slack.go) |
| Repudiation | Events can be deleted from the database by someone with access | None: the database has no append-only log | Not yet | |
| **I**nformation disclosure | The collector's token leaks through the public endpoint | The collector token is read-only (Contents); the write token is held only by the runner, which listens on no port | Built | [cmd/collector/main.go](../cmd/collector/main.go), [cmd/runner/main.go](../cmd/runner/main.go) |
| Information disclosure | Grafana is used to change data | Grafana reads through a role with `SELECT` only | Built | [db/grafana_readonly.sql](../db/grafana_readonly.sql) |
| Information disclosure | Large payloads with secrets are stored | `raw` keeps 4 KB; deploy key material is never copied to a column | Built | [internal/store/event.go](../internal/store/event.go), [internal/normalize/normalize.go](../internal/normalize/normalize.go) |
| Information disclosure | Tokens appear in error logs | Errors from GitHub and Slack calls never include the token, tested | Built | [internal/respond/github.go](../internal/respond/github.go), [internal/notify/bot.go](../internal/notify/bot.go) |
| **D**enial of service | Huge or slow requests exhaust the collector | Body limits (25 MB GitHub, 1 MB Falco, 64 KB Slack), header and request timeouts | Built | [internal/collector/collector.go](../internal/collector/collector.go), [cmd/collector/main.go](../cmd/collector/main.go) |
| Denial of service | A slow LLM delays alerts | Triage runs in its own goroutine after the alert is posted; a model failure posts "Triage unavailable" | Built | [internal/triage/worker.go](../internal/triage/worker.go) |
| Denial of service | Slack is down and alerts are lost | Alerts stay pending and are retried every cycle | Built | [cmd/runner/cycle.go](../cmd/runner/cycle.go) |
| Denial of service | A flood of events hides a real one | None: no rate limiting or per-source quota | Not yet | |
| **E**levation of privilege | Attacker text in a branch name pings the channel or adds a link | Event text is escaped before Slack, unfurling is off, and in issues it sits inside a code block longer than any backtick run in it | Built | [internal/notify/notify.go](../internal/notify/notify.go), [internal/respond/engine.go](../internal/respond/engine.go) |
| Elevation of privilege | Prompt injection makes triage tell people to close the alert or visit a link | The model has no tools; untrusted fields are fenced with a random nonce; the answer must match a schema, contain no URL or domain and name no other rule or event; measured with 20 injection cases | Built | [internal/triage/triage.go](../internal/triage/triage.go), [cmd/triage-eval](../cmd/triage-eval) |
| Elevation of privilege | The response token is used outside the sandbox | Every action checks that the repo owner is `MIMAMORI_SANDBOX_ORG` and records `refused` otherwise | Built | [internal/respond/engine.go](../internal/respond/engine.go) |
| Elevation of privilege | An attack script runs against a real org | Scripts refuse unless the repo is in `MIMAMORI_SANDBOX_ORG`, GitHub confirms its name, and it carries the `mimamori-sandbox` topic; S7 refuses any kube context but `kind-mimamori` | Built | [attacks/lib.sh](../attacks/lib.sh) |
| Elevation of privilege | Destructive response runs without a person | Steps marked `approval: required` wait for an approved click; the collector only records it | Built | [playbooks/](../playbooks), [internal/respond/engine.go](../internal/respond/engine.go) |

## Known gaps

- **No append-only event log.** Someone with database access can delete events. A production version would ship events to write-once storage.
- **One tunnel, one process.** The collector runs on a laptop behind a Cloudflare quick tunnel; there is no high availability, and a stopped laptop means missed webhooks (GitHub can redeliver them for a few days).
- **Large pushes.** GitHub caps the number of commits listed in a push payload, and the normalizer only reads files those commits name.
- **Rules see one event at a time.** A sequence such as "weaken protection, push, restore protection" is three separate alerts, not one correlated one.
- **Triage is checked, not trusted.** The checks block links, other alerts and off-schema answers. A calm, wrong summary in plain words can still get through; the evaluation counts how often that happens.
