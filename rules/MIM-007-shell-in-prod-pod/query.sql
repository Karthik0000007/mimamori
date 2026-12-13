-- MIM-007: Falco's "Terminal shell in container" rule fired in the prod
-- namespace. The collector stores Falco alerts with source = 'falco' and
-- event_type = 'falco.' + the Falco rule name in snake_case.
SELECT event_id, namespace, target, actor, step_run
FROM events
WHERE source = 'falco'
  AND event_type = 'falco.terminal_shell_in_container'
  AND namespace = 'prod'
  AND ingested_at >= :since
