-- One wide table for every source. Only TEXT columns, so the same DDL runs on
-- SQLite (rule tests) and PostgreSQL (runtime). Timestamps are RFC 3339 UTC in
-- the fixed form 2006-01-02T15:04:05Z, so comparing them as text sorts by time.
CREATE TABLE IF NOT EXISTS events (
  event_id          TEXT PRIMARY KEY,
  ts                TEXT NOT NULL,
  ingested_at       TEXT NOT NULL,
  source            TEXT NOT NULL,
  event_type        TEXT NOT NULL,
  action            TEXT,
  actor             TEXT,
  actor_type        TEXT,
  repo              TEXT,
  ref               TEXT,
  workflow_path     TEXT,
  workflow_triggers TEXT,
  target            TEXT,
  target_owner      TEXT,
  target_ref        TEXT,
  target_ref_type   TEXT,
  step_run          TEXT,
  changed_field     TEXT,
  old_value         TEXT,
  new_value         TEXT,
  namespace         TEXT,
  raw               TEXT
);

CREATE INDEX IF NOT EXISTS events_ingested_at ON events (ingested_at);

-- One row per (rule, event). The primary key means a rerun of the rule runner
-- can never create the same alert twice. Context such as ref, target and the
-- event time is read from events with a join, so it is stored only once.
CREATE TABLE IF NOT EXISTS alerts (
  rule_id     TEXT NOT NULL,
  event_id    TEXT NOT NULL,
  severity    TEXT NOT NULL,
  repo        TEXT,
  actor       TEXT,
  first_seen  TEXT NOT NULL,
  notified_at TEXT,
  status      TEXT NOT NULL DEFAULT 'open',
  PRIMARY KEY (rule_id, event_id)
);

CREATE INDEX IF NOT EXISTS alerts_first_seen ON alerts (first_seen);

-- Owners whose actions MIM-001 trusts by tag, loaded from
-- config/trusted_action_owners.txt by ruletest and the runner.
CREATE TABLE IF NOT EXISTS trusted_action_owners (
  owner TEXT PRIMARY KEY
);

-- Small key/value table: the rule runner keeps its last cycle time here so a
-- restart resumes where it stopped.
CREATE TABLE IF NOT EXISTS runner_state (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

-- One row per playbook step of an alert (the response engine). status is one
-- of: queued (safe step, runs next cycle), pending (waits for approval),
-- approved or rejected (decided in Slack), done, failed, skipped (nothing to
-- do) or refused (repo outside the sandbox).
-- The primary key means a playbook can never start twice for one alert.
CREATE TABLE IF NOT EXISTS actions (
  rule_id    TEXT NOT NULL,
  event_id   TEXT NOT NULL,
  step       INTEGER NOT NULL,
  action     TEXT NOT NULL,
  approval   TEXT NOT NULL,
  status     TEXT NOT NULL,
  detail     TEXT,
  decided_by TEXT,
  decided_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  PRIMARY KEY (rule_id, event_id, step)
);

CREATE INDEX IF NOT EXISTS actions_status ON actions (status);

-- Slack messages the runner posted, so it can reply in an alert's thread and
-- later edit an approval request. step 0 is the alert itself; step N is the
-- approval request for playbook step N. closed_at is set once the buttons
-- were replaced by the result.
CREATE TABLE IF NOT EXISTS slack_posts (
  rule_id   TEXT NOT NULL,
  event_id  TEXT NOT NULL,
  step      INTEGER NOT NULL,
  channel   TEXT NOT NULL,
  ts        TEXT NOT NULL,
  closed_at TEXT,
  PRIMARY KEY (rule_id, event_id, step)
);

-- One row per alert triaged by the local LLM. status is posted (a validated
-- summary), invalid (the answer failed a check) or unavailable (the model
-- could not be reached). message is the exact text posted in the alert's
-- Slack thread; posted_at stays NULL until Slack accepted it.
CREATE TABLE IF NOT EXISTS triage (
  rule_id    TEXT NOT NULL,
  event_id   TEXT NOT NULL,
  status     TEXT NOT NULL,
  detail     TEXT NOT NULL DEFAULT '',
  model      TEXT NOT NULL,
  message    TEXT NOT NULL,
  created_at TEXT NOT NULL,
  posted_at  TEXT,
  PRIMARY KEY (rule_id, event_id)
);
