-- MIM-001: third-party action referenced by a movable ref (tag or branch).
-- Trusted owners come from config/trusted_action_owners.txt, loaded into the
-- trusted_action_owners table. GitHub owner names are case-insensitive, so
-- compare in lower case.
SELECT event_id, repo, workflow_path, target, target_ref
FROM events
WHERE event_type = 'workflow.uses_added'
  AND ingested_at >= :since
  AND target_ref_type = 'mutable'
  AND LOWER(target_owner) NOT IN (SELECT owner FROM trusted_action_owners)
