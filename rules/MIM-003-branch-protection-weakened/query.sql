-- MIM-003: branch protection deleted or one setting weakened. Each edited
-- setting is its own event row (changed_field, old_value, new_value).
--
-- The review count is compared as integers. CASE makes PostgreSQL cast only
-- rows whose changed_field is the review count: in a plain AND, PostgreSQL may
-- evaluate the cast first and fail on values like 'true' or 'everyone'.
SELECT event_id, repo, ref, action, changed_field, old_value, new_value
FROM events
WHERE event_type = 'github.branch_protection_rule'
  AND ingested_at >= :since
  AND (
    action = 'deleted'
    OR (CASE WHEN changed_field = 'required_approving_review_count'
             THEN CAST(old_value AS INTEGER) - CAST(new_value AS INTEGER)
             ELSE 0 END) > 0
    OR (changed_field IN ('pull_request_reviews_enforcement_level',
                          'required_status_checks_enforcement_level',
                          'signature_requirement_enforcement_level',
                          'linear_history_requirement_enforcement_level',
                          'required_conversation_resolution_level',
                          'required_deployments_enforcement_level')
        AND new_value = 'off' AND COALESCE(old_value, '') <> 'off')
    OR (changed_field IN ('admin_enforced',
                          'require_code_owner_review',
                          'dismiss_stale_reviews_on_push',
                          'require_last_push_approval',
                          'strict_required_status_checks_policy')
        AND old_value = 'true' AND new_value = 'false')
    -- For these two, 'off' means NOT allowed, so leaving 'off' weakens protection.
    OR (changed_field IN ('allow_force_pushes_enforcement_level',
                          'allow_deletions_enforcement_level')
        AND COALESCE(old_value, 'off') = 'off' AND new_value <> 'off')
  )
