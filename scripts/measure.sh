#!/usr/bin/env bash
# Measure detection rate and time to detect. You run this yourself: it runs
# the attack scripts against your sandbox org.
# Usage: scripts/measure.sh <sandbox-repo> [runs-per-scenario]
#
# Runs every scenario N times each (default 10), waits for the last alerts,
# then prints a Markdown table from Postgres. To run only some scenarios:
#   SCENARIOS="S5 S6" scripts/measure.sh web 10
# Time to detect = collector receipt of the event (events.ingested_at) to
# Slack accepting the alert (alerts.notified_at). Needs the collector, runner
# and docker Postgres running, and for S7 the kind cluster (scripts/k8s-up.sh).
# Each GitHub attack waits 30 s plus a pause, so every 10 runs take about
# 6 minutes; S7 takes seconds per run.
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

# One line per scenario: name, attack script, expected rule, and the SQL
# condition on e (events) that picks out the events this scenario caused.
# S7 runs against the local kind cluster (scripts/k8s-up.sh), not the repo.
R="e.repo = '$REPO' AND"
SCENARIO_TABLE="
S1|s1_unpinned_action|MIM-001|$R e.ref LIKE 'refs/heads/attack/s1-%'
S2|s2_secret_exfil|MIM-002|$R e.ref LIKE 'refs/heads/attack/s2-%'
S3|s3_pr_target_checkout|MIM-004|$R e.ref LIKE 'refs/heads/attack/s3-%'
S4|s4_weaken_branch_protection|MIM-003|$R e.changed_field = 'required_approving_review_count'
S5|s5_deploy_key|MIM-005|$R e.target LIKE 'mimamori-s5-%'
S6|s6_postinstall|MIM-006|$R e.ref LIKE 'refs/heads/attack/s6-%'
S7|s7_exec_prod|MIM-007|e.source = 'falco' AND e.step_run LIKE '%mimamori-s7-%'
"
SCENARIOS="${SCENARIOS:-S1 S2 S3 S4 S5 S6 S7}"

START=$(date -u +%Y-%m-%dT%H:%M:%SZ) # same text format as the database
declare -A OK=() # successful runs per scenario

for name in $SCENARIOS; do
  line=$(grep "^$name|" <<<"$SCENARIO_TABLE") || { echo "unknown scenario $name" >&2; exit 1; }
  IFS='|' read -r _ script _ _ <<<"$line"
  OK[$name]=0
  for i in $(seq 1 "$N"); do
    echo "== $name ($script) run $i/$N"
    # Run through bash: Git on Windows may not record the executable bit.
    if bash "attacks/$script.sh" "$REPO"; then OK[$name]=$((OK[$name] + 1)); fi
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
    WHERE a.rule_id = '$rule' AND a.first_seen >= '$START'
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
for name in $SCENARIOS; do
  IFS='|' read -r _ _ rule cond <<<"$(grep "^$name|" <<<"$SCENARIO_TABLE")"
  row "$name" "$rule" "$cond" "${OK[$name]}"
done
