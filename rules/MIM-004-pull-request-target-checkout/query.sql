-- MIM-004: pull_request_target workflow whose added lines check out PR code.
-- workflow_triggers looks like ",push,pull_request_target," so a LIKE with
-- commas matches one whole trigger name. In LIKE, _ matches any single
-- character; that can only over-match on trigger names that do not exist.
SELECT event_id, repo, workflow_path
FROM events
WHERE event_type = 'workflow.run_added'
  AND ingested_at >= :since
  AND workflow_triggers LIKE '%,pull_request_target,%'
  AND (
       LOWER(step_run) LIKE '%github.event.pull_request.head.%'
    OR LOWER(step_run) LIKE '%github.head_ref%'
    OR LOWER(step_run) LIKE '%refs/pull/%'
  )
