#!/usr/bin/env bash
# Measure detection rate and time to detect. You run this yourself: it runs
# the attack scripts against your sandbox org.
# Usage: scripts/measure.sh <sandbox-repo> [runs-per-scenario]
#
# Runs S1 to S4 N times each (default 10), waits for the last alerts, then
# prints a Markdown table from Postgres. Time to detect = collector receipt of
# the webhook (events.ingested_at) to Slack accepting the alert
# (alerts.notified_at). Needs the collector, runner and docker Postgres running.
# Each attack waits 30 s, so 4 x 10 runs take about 25 minutes.
set -euo pipefail
cd "$(dirname "$0")/.."

REPO_ARG="${1:-}"
N="${2:-10}"
PAUSE="${PAUSE:-5}" # seconds between runs
[ -n "$REPO_ARG" ] || { echo "usage: $0 <sandbox-repo> [runs]" >&2; exit 1; }
[[ "$N" =~ ^[0-9]+$ && "$N" -gt 0 ]] || { echo "runs must be a positive number" >&2; exit 1; }
[ -n "${MIMAMORI_SANDBOX_ORG:-}" ] || { echo "MIMAMORI_SANDBOX_ORG is not set" >&2; exit 1; }
case "$REPO_ARG" in */*) REPO="$REPO_ARG" ;; *) REPO="$MIMAMORI_SANDBOX_ORG/$REPO_ARG" ;; esac
# The repo name goes into SQL below, so allow only GitHub name characters.
[[ "$REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || { echo "bad repo name: $REPO" >&2; exit 1; }

psql_q() { docker compose exec -T postgres psql -U mimamori -d mimamori -At -F '|' -c "$1"; }
psql_q "SELECT 1" >/dev/null || { echo "cannot reach Postgres (make up)" >&2; exit 1; }

START=$(date -u +%Y-%m-%dT%H:%M:%SZ) # same text format as the database
declare -A OK=() # successful runs per scenario

for s in s1_unpinned_action s2_secret_exfil s3_pr_target_checkout s4_weaken_branch_protection; do
  OK[$s]=0
  for i in $(seq 1 "$N"); do
    echo "== $s run $i/$N"
    # Run through bash: Git on Windows may not record the executable bit.
    if bash "attacks/$s.sh" "$REPO"; then OK[$s]=$((OK[$s] + 1)); fi
    sleep "$PAUSE"
  done
done
echo "waiting 30 s for the last alerts..."
sleep 30

# row <scenario> <rule> <extra SQL condition on e (events)>
row() {
  local name="$1" rule="$2" cond="$3" runs="$4" r
  r=$(psql_q "
    SELECT COUNT(*),
           COALESCE(ROUND(percentile_cont(0.5) WITHIN GROUP (ORDER BY
             EXTRACT(EPOCH FROM (a.notified_at::timestamptz - e.ingested_at::timestamptz)))::numeric, 1)::text, '-'),
           COALESCE(ROUND(MAX(
             EXTRACT(EPOCH FROM (a.notified_at::timestamptz - e.ingested_at::timestamptz)))::numeric, 1)::text, '-')
    FROM alerts a JOIN events e ON e.event_id = a.event_id
    WHERE a.rule_id = '$rule' AND a.first_seen >= '$START' AND e.repo = '$REPO'
      AND a.notified_at IS NOT NULL AND $cond")
  IFS='|' read -r alerts median worst <<<"$r"
  local rate="-"
  [ "$runs" -gt 0 ] && rate=$(awk -v a="$alerts" -v r="$runs" 'BEGIN { printf "%.0f%%", 100 * a / r }')
  echo "| $name | $rule | $runs | $alerts | $rate | $median | $worst |"
}

echo
echo "Measured $(date -u +%Y-%m-%d) against $REPO, $N runs per scenario."
echo
echo "| Scenario | Rule | Runs | Alerts raised | Detection rate | Median time to detect (s) | Worst (s) |"
echo "| --- | --- | --- | --- | --- | --- | --- |"
row S1 MIM-001 "e.ref LIKE 'refs/heads/attack/s1-%'" "${OK[s1_unpinned_action]}"
row S2 MIM-002 "e.ref LIKE 'refs/heads/attack/s2-%'" "${OK[s2_secret_exfil]}"
row S3 MIM-004 "e.ref LIKE 'refs/heads/attack/s3-%'" "${OK[s3_pr_target_checkout]}"
row S4 MIM-003 "e.changed_field = 'required_approving_review_count'" "${OK[s4_weaken_branch_protection]}"
