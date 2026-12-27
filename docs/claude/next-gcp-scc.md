# Next: read Google's newer Security Command Center scanners

Open work, not started. When it ships, delete this file, its section in `AGENTS.md`
and the link to it in `docs/claude/live-e2e.md`.

## Problem

`gcp.scc` judges everything by one scanner, Security Health Analytics. Google
[no longer offers it](https://docs.cloud.google.com/security-command-center/docs/concepts-security-health-analytics)
to newly activated Security Command Center tiers. On such an organization or project:

| Policies | Result | Why |
|---|---|---|
| `soc2.cc6.8.no_critical_findings_active`, `soc2.cc6.8.no_high_findings_unaddressed`, `iso27001.8.8.no_critical_vulnerabilities` | always `error` | `collectFindings` refuses to read findings while that scanner is off |
| `soc2.cc7.1.securityhub_enabled`, `iso27001.8.16.security_aggregation_enabled` | wrongly `fail` | `collectSecurityService` reports the same scanner's state as "central monitoring is off" |

Both functions are in `internal/sources/gcp/scc/scc.go`. Threat detection is not affected.

## Settle first

Read-only, against the GCP test project, where the Standard tier is active. A maintainer signs in;
use Cloud Shell. Google says first results can take 96 hours, so look on or after 2026-12-31.

1. Is `security-health-analytics` really off there? Read its `effectiveEnablementState`
   (`serviceState` in `scc.go` has the URL).
2. Which call proves that Compliance Manager is scanning:
   [`cmEnrollment:calculate`](https://docs.cloud.google.com/security-command-center/docs/reference/cloudsecuritycompliance/rest)
   or `frameworkDeployments`? Both accept `projects/<id>/locations/global`.
3. Which finding class and severity do the replacements use? Compliance Manager findings have the
   source "Compliance Evaluation Service"; Google does not document their class, and
   `ListActiveFindings` asks only for `VULNERABILITY` and `MISCONFIGURATION`. Vulnerability
   Assessment is the source `gce-vulnerability-assessment`. What each tier includes:
   [service tiers](https://docs.cloud.google.com/security-command-center/docs/service-tiers).

## Change

- Read findings when any scanner that produces them is on. Keep the `error` when none is: no
  findings would prove nothing.
- Report central monitoring from the same signal.
- An organization migrated from the older Standard tier can report one problem twice. Google labels
  the old finding `launch_state="LAUNCH_STATE_DEPRECATED"`
  ([migration](https://docs.cloud.google.com/security-command-center/docs/migrate-standard-legacy)).
- Update `docs/reference/sources.md` (APIs, roles, the `gcp.scc` notes), `CHANGELOG.md`, the
  cassette in `internal/sources/gcp/scc/testdata/`, and `contracts/` if the new API publishes a
  discovery document.
- Update [live-e2e.md](live-e2e.md): the `LIVE_E2E_GCP_SCC` row and the GCP row of the source table
  both say the source needs Security Health Analytics.
- Ask a maintainer, then set the repository variable `LIVE_E2E_GCP_SCC` to `on` just before the push
  that releases. The live tier tests released tags only, so the release candidate's live run is the
  proof.

## Other repos

| Repo | Change |
|---|---|
| `sigcomply-cli-testing-project-github` | If the live service account needs another API or role, grant it and update the GCP entry in `test-accounts/registry.json`. |
| `sigcomply` (Rails) | Only if a policy's text or rule changes: regenerate `cmd/sigcomply/testdata/cloud-full/` with `-update`, copy it over, and push Rails first (`AGENTS.md`, "Cross-repo contracts"). |
| `sigcomply-evidence-spa`, `sigcomply-cli-testing-project-gitlab` | None. |
