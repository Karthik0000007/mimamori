# Security policy

## Reporting a problem
Please report security problems privately through GitHub: open the
**Security** tab of this repository and choose **Report a vulnerability**.
Do not open a public issue for a security problem. I aim to answer within
7 days.

## Scope
This is a portfolio project that runs in a sandbox. Reports about the
collector (webhook signature checks, input handling), the rule runner, the
Slack notifier or the CI configuration are welcome.

## Attack scripts
The scripts in `attacks/` really change GitHub settings. They must only ever
target a sandbox org that you own:
- each script refuses to run unless `MIMAMORI_SANDBOX_ORG` is set and the
  target repo is in that org and carries the `mimamori-sandbox` topic
- every change is undone when the script exits
- the test workflows never run (manual trigger only, or `if: false`)

Never point them at an organization you do not own.
