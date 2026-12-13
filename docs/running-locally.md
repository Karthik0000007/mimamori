# Running Mimamori locally

This guide connects Mimamori to your sandbox org. You need Docker Desktop, Go, the GitHub CLI (`gh auth login`) and cloudflared (on Windows: `winget install Cloudflare.cloudflared`; the quick tunnel needs no Cloudflare account). Run every command from the repo root in Git Bash.

## 1. Configure

```sh
cp .env.example .env
```

Fill in `.env`:
- `MIMAMORI_WEBHOOK_SECRET`: run `openssl rand -hex 32` and paste the result.
- `GITHUB_TOKEN`: create a fine-grained token on GitHub (Settings, Developer settings). Choose resource owner = your sandbox org, all repositories, and repository permissions **Contents: Read-only** and **Metadata: Read-only**.
- `MIMAMORI_SANDBOX_ORG`, `MIMAMORI_ATTACKER_ORG`: your two orgs.

The Makefile loads `.env` automatically. For commands you run directly (attack scripts, `psql`), load it into your shell first:

```sh
set -a; source .env; set +a
```

## 2. Start Postgres and Grafana

```sh
make up
```

Postgres listens on `127.0.0.1:5432` and Grafana on http://127.0.0.1:3000 (user `admin`, password `admin` on first login). Both are bound to localhost only.

## 3. Start the collector

```sh
make collector
```

It listens on `127.0.0.1:8080` and refuses to start without `MIMAMORI_WEBHOOK_SECRET`.

## 4. Start the tunnel

In a second terminal:

```sh
make tunnel
```

cloudflared prints a URL like `https://random-words.trycloudflare.com`. The URL changes every time you restart the tunnel, so update the webhook (next step) when it does.

## 5. Create the org webhook

In GitHub, open your sandbox org, then **Settings**, **Webhooks**, **Add webhook**:
- Payload URL: `https://<your-tunnel>.trycloudflare.com/webhook/github`
- Content type: `application/json`
- Secret: the value of `MIMAMORI_WEBHOOK_SECRET`
- Events: choose "Let me select individual events" and tick **Pushes**, **Branch protection rules** and **Deploy keys**

If you change the Payload URL with the API (`gh api -X PATCH orgs/<org>/hooks/<id>`) instead of the web page, send `config[secret]` again in the same call: GitHub replaces the whole `config`, and a webhook without its secret sends unsigned deliveries, which the collector refuses with 401.

GitHub sends a `ping` first. The webhook's **Recent Deliveries** tab should show a 200 for it, and 202 for later deliveries.

## 6. See the events

Edit a workflow file in a sandbox repo, then:

```sh
docker compose exec postgres psql -U mimamori -c "select event_type, repo, target from events order by ts desc limit 5"
```

## 7. Check that forged deliveries are refused

Send a delivery with a wrong signature. The collector must answer 401 and log `rejected delivery`:

```sh
curl -s -o /dev/null -w "%{http_code}\n" -X POST http://127.0.0.1:8080/webhook/github \
  -H "X-GitHub-Event: push" -H "X-GitHub-Delivery: test-1" \
  -H "X-Hub-Signature-256: sha256=0000000000000000000000000000000000000000000000000000000000000000" \
  -d '{}'
```

## 8. Start the rule runner

In a third terminal:

```sh
make runner
```

Every `RUNNER_INTERVAL` (15 s by default) it runs every rule, writes new alerts and posts them to Slack: through the bot (`SLACK_BOT_TOKEN`, section 9) if it is set, otherwise through `SLACK_WEBHOOK_URL`. Without either it only logs them. To see the alerts:

```sh
docker compose exec postgres psql -U mimamori -c "select rule_id, repo, first_seen, notified_at from alerts order by first_seen desc limit 5"
```

## 9. Response engine and Slack approvals

Playbooks need a second GitHub token that can write. Create a fine-grained token with resource owner = your sandbox org, all repositories, and these repository permissions: Issues, Pull requests, Administration and Actions, each "Read and write". Put it in `.env` as `MIMAMORI_RESPONSE_TOKEN`. Only the runner reads it.

Approval buttons and threads need a Slack app with a bot token. In https://api.slack.com/apps, open your app, then:

1. **OAuth & Permissions:** under "Bot Token Scopes" add `chat:write`. Click **Install to Workspace** (or **Reinstall**) and copy the "Bot User OAuth Token" (`xoxb-...`) into `.env` as `SLACK_BOT_TOKEN`.
2. In Slack, open `#mimamori-alerts`, type `/invite @YourAppName` and send it, so the bot can post there.
3. Right-click the channel name, choose **View channel details**, and copy the channel ID at the bottom (`C...`) into `.env` as `SLACK_CHANNEL`.
4. **Basic Information:** copy the **Signing Secret** into `.env` as `SLACK_SIGNING_SECRET`.
5. In Slack, click your profile picture, then **Profile**, the three dots, and **Copy member ID** (`U...`). Put it in `.env` as `SLACK_APPROVERS` (several IDs: separate them with commas).
6. Restart the collector and start the tunnel. **Interactivity & Shortcuts:** turn it on and set the Request URL to `https://<your-tunnel>.trycloudflare.com/slack/interactions`. The tunnel URL changes on every restart, so update it here when it does.

With a bot token, the runner posts each alert, then replies in its thread with Approve and Reject buttons for every step marked `approval: required`. A click is checked in the collector (Slack signature, timestamp at most 5 minutes old, user in `SLACK_APPROVERS`) and only recorded. The runner runs approved steps on its next cycle and replaces the buttons with the result.

## 10. LLM triage (optional)

Triage needs the Slack bot from section 9 and a local Ollama server (https://ollama.com):

```sh
ollama pull qwen2.5:7b   # about 4.7 GB, once
ollama serve             # if Ollama is not already running in the background
```

The runner finds Ollama at `http://127.0.0.1:11434` and uses `qwen2.5:7b` unless `OLLAMA_URL` or `OLLAMA_MODEL` say otherwise. Each new alert gets a short summary in its thread, usually within a minute on a laptop CPU. If Ollama is not running, the thread says "Triage unavailable" and alerting carries on. Set `MIMAMORI_TRIAGE=off` to turn triage off.

## 11. Falco on a local Kubernetes cluster

This adds runtime events from Kubernetes next to the GitHub events. It needs Docker Desktop, kind, kubectl and Helm. On Windows:

```powershell
winget install --id Kubernetes.kind --exact
winget install --id Helm.Helm --exact
```

kubectl comes with Docker Desktop. Open a new terminal afterwards, so the new commands are on your PATH.

1. Put a random token in `.env` as `MIMAMORI_FALCO_TOKEN` (`openssl rand -hex 32`), and restart the collector. Its log shows `falco route on`.
2. Create the cluster and install Falco (about 5 minutes the first time):

   ```sh
   set -a; source .env; set +a
   scripts/k8s-up.sh
   ```

   It creates the kind cluster `mimamori` with one nginx pod in each of the namespaces `prod` and `dev`, and installs Falco (modern eBPF probe) with falcosidekick. falcosidekick posts each Falco alert to `http://host.docker.internal:8080/webhook/falco`, which is the collector on your machine as seen from Docker Desktop.
3. Check it: `kubectl --context kind-mimamori -n prod exec -it deploy/web -- sh -c tty` opens a shell in the prod pod, and the collector log shows `falco event stored`.

falcosidekick reaches the collector directly, not through the tunnel. The tunnel still exposes `/webhook/falco` to the internet, which is why it needs the token. To remove everything: `kind delete cluster --name mimamori`.

## 12. Protect main on the Mimamori repo itself

After the first push, require a pull request and a green `check` job (the job in `.github/workflows/ci.yml`) before anything merges to `main`:

```sh
gh api -X PUT repos/Karthik0000007/mimamori/branches/main/protection --input - <<'JSON'
{
  "required_status_checks": {"strict": true, "contexts": ["check"]},
  "enforce_admins": true,
  "required_pull_request_reviews": {"required_approving_review_count": 0},
  "restrictions": null
}
JSON
gh api repos/Karthik0000007/mimamori/branches/main/protection --jq '{checks: .required_status_checks.contexts, pr_required: (.required_pull_request_reviews != null)}'
```

The approving review count is 0 because GitHub does not let you approve your own PR. With a second maintainer, raise it to 1 and turn on code-owner review.

## Stopping

Press Ctrl+C in the collector, runner and tunnel terminals, then run `make down`. The database is kept in a docker volume; `docker compose down -v` deletes it.
