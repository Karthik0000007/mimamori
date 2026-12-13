-- MIM-005: a deploy key that can push was added. The normalizer stores the
-- key's read_only flag in new_value as 'true' or 'false'.
SELECT event_id, repo, actor, target, new_value
FROM events
WHERE event_type = 'github.deploy_key'
  AND ingested_at >= :since
  AND action = 'created'
  AND new_value = 'false'
