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
- Events: choose "Let me select individual events" and tick **Pushes** and **Branch protection rules**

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

Every `RUNNER_INTERVAL` (15 s by default) it runs every rule, writes new alerts and posts them to `SLACK_WEBHOOK_URL`. Without a Slack URL it only logs them. To see the alerts:

```sh
docker compose exec postgres psql -U mimamori -c "select rule_id, repo, first_seen, notified_at from alerts order by first_seen desc limit 5"
```

## 9. Protect main on the Mimamori repo itself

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
