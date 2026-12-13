-- MIM-006: an npm lifecycle script that runs on "npm install" was added or
-- its command changed. The normalizer emits one package.script_changed row
-- per script: changed_field is the script name, new_value the command.
-- npm script names are case-sensitive, so an exact match is enough.
SELECT event_id, repo, ref, actor, target, changed_field, new_value
FROM events
WHERE event_type = 'package.script_changed'
  AND ingested_at >= :since
  AND action IN ('added', 'changed')
  AND changed_field IN ('preinstall', 'install', 'postinstall', 'prepare')
