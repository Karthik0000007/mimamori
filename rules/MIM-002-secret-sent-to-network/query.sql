-- MIM-002: added workflow lines both read a secret and call a network tool.
-- LOWER() because LIKE is case-insensitive in SQLite but case-sensitive in
-- PostgreSQL; lower-casing both sides gives the same result on each.
SELECT event_id, repo, workflow_path
FROM events
WHERE event_type = 'workflow.run_added'
  AND ingested_at >= :since
  AND LOWER(step_run) LIKE '%secrets.%'
  AND (
       LOWER(step_run) LIKE '%curl %'
    OR LOWER(step_run) LIKE '%wget %'
    OR LOWER(step_run) LIKE '% nc %'
    OR LOWER(step_run) LIKE '%|nc %'
    OR LOWER(step_run) LIKE '%invoke-webrequest%'
    OR LOWER(step_run) LIKE '%/dev/tcp/%'
  )
