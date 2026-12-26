# Changelog

All notable changes to the SigComply CLI are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Every push to `main` that changes code cuts a release automatically. Per-release binaries and
generated notes are on [GitHub Releases](https://github.com/SigComply/sigcomply-cli/releases);
this file lists the changes a user notices.

## [Unreleased]

### Added

- `gcp.scc` can read one project: set `project_id` instead of `organization_id`. The new optional
  `location` key reads findings stored under Security Command Center data residency.
- `soc2.cc6.1.org_2fa_required` and `iso27001.8.5.org_2fa_required` now also check the identity
  provider. A new evidence type, `mfa_policy`, says whether a second factor is required at sign-in:
  `gcp.cloud_identity` emits one record per Google Workspace 2-Step Verification enforcement policy
  that governs someone,
  and `azure.entra` one per tenant (security defaults, or a Conditional Access policy requiring MFA
  for all users and all resources). `azure.entra` needs the `Policy.Read.All` permission for it.
  Before upgrading a project that uses `azure.entra`, grant that permission: without it, or with
  security defaults off on a tenant without Entra ID P1/P2, the two policies report `error` and
  `sigcomply check` exits `2`.

- 12 SOC 2 policies that read fields the sources already collect, matching tests the SOC 2
  automation platforms and CIS benchmarks run:
  - `soc2.cc6.6.no_public_compute_instances`: running instances have no public IP (AWS, GCP,
    Azure).
  - `soc2.cc6.6.private_kubernetes_endpoint` and `soc2.cc7.2.kubernetes_control_plane_logging`
    (EKS, GKE, AKS), and `soc2.cc7.1.kubernetes_node_auto_upgrade`.
  - `soc2.cc6.2.inactive_user_accounts`: no active IAM user unused for more than 90 days.
  - `soc2.cc6.3.no_broad_admin_iam_bindings`: no user holds an unconditional account- or
    project-wide admin role (GCP IAM, Identity Center).
  - `soc2.cc6.3.no_external_admins`: no outside collaborator or guest is an administrator.
  - `soc2.c1.1.repositories_private`: source repositories are not public (GitHub, GitLab).
  - `soc2.cc6.3.members_cannot_create_public_repos`, `soc2.cc6.1.secret_scanning_on_by_default`
    and `soc2.cc7.1.dependency_alerts_on_by_default`: GitHub organization defaults.
  - `soc2.cc8.1.container_image_tags_immutable`: registries do not allow a tag to be overwritten
    (ECR, Artifact Registry).

  SOC 2 now has 145 policies: 93 automated and 52 manual. A project that binds these sources
  sees the new policies in its next run, and they can fail; record an exception for an
  intentionally public repository or instance.
- `check` and `evidence due` print a link to the Evidence SPA form for a missing `declaration` or
  `checklist` entry. `check` adds a `↳ fill in the form: <url>` line under a failing manual
  policy, and `evidence due` adds a `form: <url>` line under the row, `form_url` in JSON output,
  and the link in its GitHub annotation and job summary. `document_upload` entries have no form
  and get no link.

### Changed

- `gcp.scc` uses the Security Command Center v2 and Management APIs. Enable
  `securitycentermanagement.googleapis.com` before upgrading. Finding record IDs are the v2 names
  and may contain `/locations/global/`.

### Fixed

- `aws.inspector` and `azure.defender` no longer let the vulnerability policies pass while nothing
  scans: they report `error` when Amazon Inspector is off, or when no Defender plan that scans for
  vulnerabilities is on. `aws.inspector` now also needs `inspector2:BatchGetAccountStatus`.
- `aws.security_services` no longer reports Inspector as off when AWS could not read its status.
- `gcp.scc` no longer lets the vulnerability policies pass while Security Health Analytics is off:
  they report `error`. That includes new Security Command Center activations, where Google no
  longer offers that scanner.
- `gcp.cloud_identity` reads Google's policies the way Google applies them. Google's built-in
  8-character password policy no longer fails a Workspace whose top-level policy requires more. A
  field a password policy leaves out is now Google's default, not the value of another policy.
  2-Step Verification turned off (stored as 1970-01-01) no longer reads as enforced, and Google's
  admins-only policy no longer passes `*.org_2fa_required` for the whole company. That policy
  reports `error` when Google's answer does not show which organizational unit is the top level and
  a 2-Step Verification policy covers a whole unit. Results for these policies can change.
- Azure sources, the `azure_blob` vault and the `azure_blob` manual evidence backend use the
  `azure/login` session on GitHub-hosted runners that are AWS machines. Before, the run could exit
  `3` with `no usable Azure credentials`, depending on which machine GitHub assigned.
- The config `sigcomply init` writes lists only the AWS sources that a policy of the chosen
  framework reads. `aws.lambda` (no framework reads it) and, for ISO 27001, `aws.iam_access_key`,
  `aws.backup` and `aws.security_alert` only drew an `unbound-source` warning.
- `soc2.cc6.3.no_external_admins` judges only identities whose source says whether they are
  external. When no source says so, the policy reports a pass that examined nothing (vacuous)
  instead of a plain pass. `azure.entra` now reports guests and B2B accounts as external, and
  `gcp.directory` reports every Workspace user as a member. Okta, GitLab, Active Directory and
  the AWS sources still don't say, so their users are not checked by this policy.
- The `gcp.cloud_identity` entries in earlier releases said six password policies; there are
  seven (five SOC 2, two ISO 27001).
- `azure.certs` reads the expiry of App Service certificates. The certificates list API
  (2025-05-01) leaves out `expirationDate`, so every App Service certificate had an empty
  `not_after`, failed the `tls_certificate` schema, and both TLS policies were `error`. A listed
  certificate without an expiry is now read again by GET, which returns it.
- `aws.ecr` reads registry-level scanning. With Amazon Inspector (`ENHANCED`) scanning, ECR
  ignores the repository `scanOnPush` flag and scans the repositories the registry rules match,
  so `container_scan_on_push` failed on repositories Inspector scans. `scan_on_push_enabled` is
  now true when a registry rule with `SCAN_ON_PUSH` or `CONTINUOUS_SCAN` matches the repository,
  and, with basic scanning only, when the repository flag is set. The source needs
  `ecr:GetRegistryScanningConfiguration`.
- `azure.defender` emits two `security_service` records: Defender for Cloud as `siem` (it was
  `cspm`, which no policy reads, so Azure could never pass the SIEM policy) and Defender
  vulnerability assessment as `vulnerability_scanner`, enabled when Defender for Servers,
  Containers or CSPM is on Standard. The free `FoundationalCspm` and `Discovery` plans read
  Standard on every subscription and no longer count as enabling anything.
- `azure.defender` also reads a recommendation as a vulnerability finding when it carries CVE
  details. Defender reports `recommendationCategory` as `Unknown` on current subscriptions, so
  the category filter alone could read no findings.
- `aws.identity_center` reads an Identity Center account instance. AWS refuses
  `sso:ListPermissionSets` on an account instance (`ValidationException`: not supported for
  account instances), and the CLI failed the source on it, so every policy it was bound to was
  `error`. An account instance has no permission sets and grants no AWS account, so its users are
  now listed with `is_admin: false` and it emits no `iam_binding` records. Any other error still
  fails the source.
- `azure.defender` reads vulnerability findings from Defender for Cloud's individual
  recommendations, through Azure Resource Graph. Microsoft retired the security sub-assessments it
  read before on 2026-07-31; they now answer `404 SubAssessmentsDeprecated`, which made
  `soc2.cc6.8.no_critical_findings_active` and `soc2.cc6.8.no_high_findings_unaddressed` `error`
  on every Azure subscription. Only recommendations in a vulnerability category count
  (`SoftwareUpdate`, `ServiceUpgrade`, `SystemUpdate`, `CodeVulnerabilities`, `IacVulnerabilities`,
  `ApiVulnerabilities`); misconfiguration and exposed-secret recommendations are not findings.
  Each finding is now per vulnerable package and lists all its CVEs in `cve_ids`. The Reader role
  still covers it.
- `azure.keyvault` reports `rotation_enabled: true` for a key whose rotation policy rotates it.
  Azure returns the action type as `Rotate` and the CLI matched only `rotate`, so every Key Vault
  key failed `soc2.cc6.7.kms_key_rotation_enabled`.
- `azure.network` reports `flow_logs_enabled: true` for a VNet with an enabled VNet flow log. A
  VNet lists its flow logs only as references with no enabled state, so the CLI now also lists
  each Network Watcher's flow logs and matches them to the VNet they target. Before, every VNet
  failed `soc2.cc6.6.vpc_flow_logs_enabled`. The Reader role still covers it.
- `aws.security_alert` no longer counts the CIS console-sign-in-without-MFA filter
  (`userIdentity.type = "IAMUser"`) as a root-usage alarm. It counts every alarm on a metric, not
  only the last one listed. An alarm whose actions are disabled has no notification target. Before,
  a silent alarm could hide a notifying one and fail the CC7.2 alarm policies, and a disabled alarm
  passed them.
- `aws.iam` leaves out `last_login_at` and `created_at` when AWS does not report them, instead of
  recording `0001-01-01T00:00:00Z`.
- `azure.compute` reads each VM's profile from a full VM list and its power state from the status
  list. The status list alone has no network profile, so every VM reported `has_public_ip: false`
  and empty `vm_size`, `os_type` and disk encryption fields, and `iso27001.8.22` passed VMs with a
  public IP.
- `azure.policy` ignores the policy assignments Microsoft creates and hides
  (`SystemHidden`). It counts an assignment at a management group that contains the subscription
  as full coverage, and reports `management_group_scoped_count`. Before, a subscription with no
  customer policy passed `config_recording_enabled`, and a management-group layout failed
  `config_all_resource_types`.
- `gcp.asset` no longer reports `all_resource_types: true` for a feed that lists asset names but
  no asset types.
- `gcp.compute` identifies VMs by their selfLink. Same-named VMs in different zones shared one ID,
  so their violations merged and a `resource_id` exception for one waived both. A `resource_id`
  exception for a GCP VM must now use the selfLink.
- `gcp.network` skips proxy-only subnets (`REGIONAL_MANAGED_PROXY`, `INTERNAL_HTTPS_LOAD_BALANCER`,
  `GLOBAL_MANAGED_PROXY`) in `flow_logs_enabled`. GCP doesn't allow flow logs on them, so any VPC
  with a regional Application Load Balancer failed `vpc_flow_logs_enabled`.
- `github` fails the source when it can't read a member's org role (server error, rate limit,
  timeout). It used to report the member as a non-admin, so an org owner without 2FA passed the
  admin-MFA policies.
- `gitlab` changes:
  - `required_reviewers_count` counts only approval rules that apply to the default branch.
  - Merge requests merged in the period into projects archived later are now collected.
  - A fast-forward merge without squash reports its head commit as `merge_commit_sha`, so its
    deployments trace back to the approved change.
- The deployment-traceability policies (`soc2.cc8.1`, `iso27001.8.32`) read merged changes from
  90 days before the period, so a deployment of a change merged just before the period no longer
  fails as untraceable. A period with production deployments and no merged change now fails each
  deployment instead of skipping. These policies, and vendor fan-out policies, re-evaluate once on
  the next `--scheduled` run.
- `check --scheduled` re-evaluates vendor fan-out policies when `experimental.vendors` changes,
  and reads the saved state of project-local policies, which re-ran on every scheduled run.
- Unquoted `YYYY-MM-DD` dates in `experimental.scope`, `vendors` and `risks` load instead of failing
  with exit 3.
- A policy waived by an exception reports the number of waived resources in its message, not
  "0 of N resources affected". An `any` condition's `violation_message` is reported when records
  exist but none match.
- Manual evidence: lossy WebP and 16-bit PNG and TIFF uploads convert instead of failing with
  `conversion_failed`. A single PDF whose pages sit in a compressed object stream is accepted.
- A local vault rooted at `.` (`--vault .`, `vault.path: .`) reads and writes keys instead of
  rejecting every key as escaping the root.
- `report --view coverage` counts carried-forward manual passes as on file. From the second
  scheduled run of a period, they were listed as missing.
- The GitLab scheduled template runs `evidence due` when `check` fails, then exits with `check`'s
  code.
- `init-ci` ignores an inline `# comment` on the `framework:` line.
- `report --view soa` and `--view coverage` count project-local policies toward the control they
  name. A failing project-local policy used to leave its control reading "implemented".
- `okta` leaves out `last_login_at` for a user who never signed in, instead of recording
  `0001-01-01T00:00:00Z`.
- `gitlab` no longer counts merge request approval policy rules (`report_approver`) in
  `required_reviewers_count`. They require approval only when a scan, license or coverage condition
  trips, so a project with only such a rule passed the code-review policies.

## [0.89.0 to 1.0.0] - 2026-10-28 to 2026-10-31

v1.0.0 is the first major release. It carries the security hardening listed below: CI templates
give AWS its own OIDC audience, credentialed endpoints must be `https://`, pull and merge request
pipelines never submit, and manual evidence, project Rego rules, the vault and logs are bounded
and sanitized. Read "Changed" and "Removed" before upgrading.

### Added

- Releases publish `sigcomply_<version>_provenance.sigstore.json`, the build provenance bundle,
  so `gh attestation verify --bundle` checks an archive without a GitHub login.
- `install.sh` verifies the build provenance when a recent GitHub CLI (`gh`) is installed, and
  stops when it fails. `SIGCOMPLY_REQUIRE_PROVENANCE=1` makes a missing or old `gh` an error.
- The GitHub workflows `sigcomply init-ci` writes verify the build provenance before
  extracting the CLI; the GitLab file carries the same check commented out.
- A `not` operator in the `pass_when` DSL.
- `sigcomply init` writes every `aws.*` source into `.sigcomply.yaml`, the core three active and
  the rest commented out, and prints a `.gitignore` hint for the local vault.
- `sigcomply check` ends with the vault run folder and the `report` command that reads it, and
  warns in CI when the vault or the `manual.pdf` source is a local folder that the job discards.
- ISO 27001 manual entries for the documented rules the standard requires:
  `access_control_policy` (A.5.15), `cryptography_policy` (A.8.24),
  `vulnerability_management_process` (A.8.8) and `log_review_process` (A.8.15). SOC 2 gains
  `capacity_management_process` (A1.1) and `asset_disposal_process` (CC6.5).
- `report --vault s3://bucket?region=<region>`; without the query the region comes from
  `AWS_REGION`, `AWS_DEFAULT_REGION` or the config's S3 vault.
- `docs/guides/configure-sources.md` explains how to pass GitHub, GitLab, Okta and Active Directory
  credentials in CI.
- `cloud.project_id` in `.sigcomply.yaml`: the **Project ID** from your project's page on the
  SigComply dashboard. `check` sends it in the `X-SigComply-Project` header, never in the payload,
  and SigComply Cloud uses it with the OIDC token to pick the project a run belongs to, so several
  organizations can connect the same repository without receiving each other's runs. A value that
  is not `prj_` followed by 20 base58 characters (letters and digits except 0, O, I and l) exits
  `3`. `init` and `init-ci` mention the key. (v0.90.0 added the key and only warned when it was
  missing.)

### Changed

- `sigcomply init-ci` and the examples give AWS its own OIDC token with the audience
  `sts.amazonaws.com`; only the token sent to SigComply Cloud has `https://api.sigcomply.com`.
  An AWS role that trusted `https://api.sigcomply.com` trusted a token SigComply Cloud receives.
  The scheduled job and the on-push job now assume separate AWS roles: the scheduled role trusts
  only the default branch, and the on-push role can't write the vault's `state/`. On GitLab the
  role variables are `SIGCOMPLY_SCHEDULED_ROLE_ARN` and `SIGCOMPLY_ON_PUSH_ROLE_ARN`. The CI
  guides recommend `SecurityAudit` plus `ViewOnlyAccess` instead of `ReadOnlyAccess`. If you set
  up the old trust: re-scaffold (`init-ci --force`), change the trust policies as the
  [GitHub](docs/guides/ci-github.md#3-create-the-aws-oidc-provider-and-roles) and
  [GitLab](docs/guides/ci-gitlab.md#3-create-the-aws-oidc-provider-and-roles) guides show, and
  remove `https://api.sigcomply.com` from the IAM OIDC provider's client IDs. On GitLab, also
  delete a project or group CI/CD variable named `AWS_ROLE_ARN`: it outranks each job's own.
- The CLI is now licensed under the Elastic License 2.0 (source-available, not open source).
  Releases up to and including v0.90.2 remain available under Apache-2.0; see `NOTICE`.
- `sigcomply --help` and the release notes describe the CLI as SOC 2 and ISO 27001 checks and
  signed evidence, run in your own CI. `sigcomply report --help` names the SigComply Cloud
  features it leaves out: drift analysis reports and stale-data alerts.
- `cloud.project_id` is required on runs that submit: an unfiltered or `--scheduled` `check`
  with a cloud URL (`cloud.base_url` or `--cloud-url`, also with `--cloud`) and no project ID
  exits `3` before collecting, because SigComply Cloud refuses runs without it. Local runs with
  `cloud.base_url` set need it too; pass `--no-cloud` to run without it. Filtered runs never
  submit and are unaffected.
- `init-ci` scaffolds one daily workflow, `sigcomply check --scheduled`, plus a pull-request
  check, `sigcomply check --pr`, instead of one workflow per cadence. A scheduled run evaluates the
  policies that are due and carries the last result forward for the rest, so every run covers the
  whole framework. Each install step verifies the archive against `checksums.txt`. To upgrade,
  delete the old `compliance-*.yml` files (or the GitLab `CADENCE` schedules) and run `init-ci`
  again. The pull-request job skips pull requests from forks, which get no OIDC token.
- Only full runs submit to SigComply Cloud: an unfiltered `check` and `--scheduled`. A run with
  `--cadence`, `--cadences`, `--on-push` or `--pr` prints `cloud submission skipped` and sends
  nothing, because the dashboard reads a project's latest run as its current state.
  `--capture-cloud-payload` still writes the file.
- The audit period now comes from the run clock in UTC. Set `period.time_basis: commit` to keep
  the old behaviour (the `HEAD` commit time). A repository with no recent commits no longer stays
  in an old quarter. The error for a time outside every custom period names the basis it used.
- `--pr` runs, and any run in a GitHub pull-request or GitLab merge-request pipeline, no longer
  advance the cadence state.
- A monthly cadence re-evaluates after 27 days 23 hours instead of 29 days 23 hours, so a daily
  scheduled run checks every calendar month, February included.
- A `--scheduled` run re-evaluates a policy when its project configuration changes: parameters,
  bound sources, exceptions or evidence mode.
- `experimental.scope` and the unbound-source warning are judged against the whole framework, so
  a filtered run no longer reports a scope gap for sources other cadences read.
- Presence policies (audit logging, Config recording, threat detection, backup plans, log metric
  alarms, Security Hub, Inspector, the `aws.macie` source, password policy, and their ISO 27001 twins) now fail
  when the bound source finds nothing. Before, a service that was never enabled made them skip and
  left the score denominator.
- SOC 2 criterion mappings are corrected and duplicate checks are merged into one policy that
  carries every control it backs. Renamed policy IDs: `soc2.c1.3.nda_policy` →
  `soc2.c1.1.nda_policy`, `soc2.p6.1.data_retention_disposal` → `soc2.p4.2.…`,
  `soc2.cc9.1.vendor_risk_assessment` and `…due_diligence_process` → `soc2.cc9.2.…`,
  `soc2.cc6.5.termination_access_removal_process` → `soc2.cc6.2.…`,
  `soc2.cc6.5.secret_scanning_enabled` and `…push_protection_enabled` → `soc2.cc6.1.…`,
  `soc2.cc3.2.fraud_risk_assessment` → `soc2.cc3.3.…`, `soc2.a1.1.database_backup_enabled` and
  `…backup_plan_exists` → `soc2.a1.2.…`. Update `policies:` overrides and exceptions that name
  them. ISO 27001 A.8.13 and A.8.14 checks are swapped to the right controls and duplicates are
  merged. `docs/reference/frameworks.md` lists exactly which SOC 2 criteria are modeled.
- A policy mapped to several controls counts for each of them in coverage and the Statement of
  Applicability.
- The all-users MFA policies cover users who can sign in interactively; programmatic-only IAM
  users no longer fail them. `aws.iam` checks console access with `iam:GetLoginProfile` when the
  cached credential report shows no password. `SecurityAudit`, which the CI guides recommend,
  includes it; a custom policy needs it added.
- Unknown `--cadence` and `--cadences` values, an `evidence_mode: automated` override on a policy
  with no automated check, a non-https Okta `org_url`, and invalid custom period IDs (over 50
  characters, unsafe characters, duplicates or overlaps) are config errors (exit 3).
- `cloud.base_url` must use `https://` (loopback hosts excepted: `localhost`, `127.0.0.1`,
  `::1`), and a redirect from it is an error.
- `report` exits 3 for a period with no runs or a missing local vault, and `--period` accepts the
  `framework/period` form `check` prints.
- Rewrote the customer docs. To submit results to SigComply Cloud, set `cloud.base_url` in
  `.sigcomply.yaml`; without it the CLI submits nothing.

### Removed

- GitLab CI: the CLI no longer reads an OIDC token from `ID_TOKEN`. Name the `id_tokens:` entry
  `SIGCOMPLY_ID_TOKEN`, as `sigcomply init-ci` does. A generic `ID_TOKEN` often holds a token
  minted for another service, and the CLI would have sent it to SigComply Cloud. A GitLab job that
  sets only `ID_TOKEN` gets an `oidc:` warning.
- `soc2.cc6.7.kms_customer_managed_keys`, which could never pass on a real AWS account.
- The duplicate SOC 2 and ISO 27001 policies merged into their twins (see Changed).

### Fixed

- `github` and `gitlab` `base_url`, and the `s3` `endpoint` of the vault and of `manual.pdf`, must
  be `https://` (`http://` only to a loopback host: `localhost`, `127.0.0.1`, `::1`); a plaintext
  URL is a config error (exit 3). A source's `token_env` can't name a CI or cloud credential
  variable (`AWS_*`, `ACTIONS_*`, `GOOGLE_*`, `AZURE_*`, `ARM_*`, `CLOUDSDK_*`, `CI_JOB_*`, names
  containing `ID_TOKEN`, `OIDC` or `JWT`, GitLab's predefined passwords, `CI_REPOSITORY_URL`,
  `VAULT_TOKEN`), so a config change can't send the job's own credentials to a source's host.
- An Azure storage `account` in the `azure_blob` vault or `manual.pdf` backend must be 3 to 24
  lowercase letters and digits, so a crafted value can't send the job's Azure
  Storage token to another host.
- SigComply Cloud records runs only from GitHub `push`, `schedule` and `workflow_dispatch` events
  and GitLab `push`, `schedule`, `web`, `api` and `trigger` pipelines. A run from another event is
  refused; `check` prints the refusal as a submission warning and its exit code doesn't change.
- A run in a pull request or merge request pipeline never submits to SigComply Cloud, whatever
  its flags, and prints `cloud submission skipped: this run is in a pull request or merge request
  pipeline`. The pull request's branch produced it, so it is not the project's result. This
  covers GitHub `pull_request*` and `merge_group` events and GitLab merge request and external
  pull request pipelines, and such a run no longer needs `cloud.project_id`.
- `check` refuses to send SigComply Cloud an OIDC token whose audience does not include
  `https://api.sigcomply.com`, and warns when `AWS_WEB_IDENTITY_TOKEN_FILE` holds a token with
  that audience: an AWS role that trusts it accepts tokens SigComply Cloud receives.
- Manual evidence: images over 50 megapixels and files over 100 MB fail their policy
  (`conversion_failed`, `file_too_large`) instead of exhausting memory, a malformed image or PDF
  can no longer crash `check`, and a PDF with object numbers above 1,000,000 is refused
  (`merge_failed`).
- Project-local `rule.rego` can no longer call network, environment, clock or randomness
  builtins (`http.send`, `opa.runtime`, `time.now_ns` and the rest OPA marks non-deterministic);
  use `input.now`. A builtin error now makes the policy `error`.
- A policy state shard dated in the future is ignored and the policy is evaluated, so a forged
  shard can't carry a pass forward or block later writes.
- Project-local policy IDs may use only letters, digits, `.`, `_` and `-` (no `[name]` suffix),
  and every vault key segment is validated, so no ID can write outside its run folder.
- The local manual-evidence folder ignores symlinks, and the local vault refuses to follow one.
- GitHub, Okta and Microsoft Entra ID (`azure.entra`) pagination links that leave the configured
  API host are refused, so the token never goes to another host.
- A PNG upload is decoded with a bounded reader before conversion, so a small PNG whose data
  decompresses to gigabytes fails its policy (`conversion_failed`) instead of exhausting memory.
- `check` output, `report` text and CSV output, and logs neutralize newlines, GitHub workflow
  commands and terminal escapes in text from sources, the vault and SigComply Cloud's error
  replies, and logs redact GitHub, GitLab and Okta tokens and every ARN shape, including IAM, STS
  and S3 ARNs. ARNs in `check` reasons stay copyable. A SigComply Cloud error reply is read up to 1 MiB and quoted up to 512 bytes.
- CSV reports prefix cells that start with `=`, `+`, `-`, `@`, tab or carriage return with `'`, so
  a spreadsheet doesn't run them as formulas.
- Releases are promoted to latest only after `install.sh` installs them with build provenance
  required, and the release workflows run only from `main` or a `v*` tag.
- Unversioned S3, GCS and Azure storage buckets fail the versioning policies instead of making
  them error (exit 2).
- `aws.s3` reads each bucket in its own region; a bucket outside the configured region no longer
  aborts the source.
- GitHub: an unprotected default branch fails the no-force-push policies (it used to pass),
  repository rulesets are read with classic branch protection, archived repositories are skipped,
  commit statuses count as checks, code scanning is read from the analyses API, and permission,
  rate-limit and server errors fail the source instead of reading as compliant. A denied
  branch-protection or Dependabot read names the repository and the admin access the token needs;
  `docs/reference/sources.md` says the token needs admin on every repository.
- GitLab: an unprotected default branch fails the no-force-push policies, a protection read error
  fails the source, and projects shared into the group from elsewhere are not scanned.
- `aws.acm` lists certificates of every key type and reads the real renewal state; certificates
  that were never issued are skipped (also on GCP).
- `aws.ecr` decides whether a repository is public from its repository policy (it was always
  private); `aws.ec2` fails when root volumes can't be read and skips shutting-down and terminated
  instances, whose volumes may already be gone; `aws.iam` counts inline policies and
  reads activity from access keys; `aws.rds` reads Aurora settings from the DB cluster and
  surfaces parameter-group errors; `aws.kms` leaves keys that can't rotate out of the rotation
  policies.
- GCP and Azure audit trails no longer claim log file validation; `gcp.logging` reports the real
  30-day default retention; an Azure workspace with no reported retention is not treated as
  never-expiring; an Azure SQL server that doesn't report public network access is treated as
  accessible; FileStorage accounts no longer break `azure.storage`; GKE and Cloud SQL fail on
  partial location listings; GCP IAM conditions are read (policy version 3).
- Okta security-question and email factors no longer count as MFA, and `okta_app.mfa_required` is
  no longer guessed.
- Manual evidence: folder placeholder objects, hidden files such as `.DS_Store` and subfolders are
  ignored on every backend; PDFs with only an owner password merge; failure messages name the file
  and give the upload time and window.
- Log groups set to never expire pass the minimum-retention policies.
- The CC7.2 alarm policies require a notification target.
- A resource waiver no longer hides a policy's remaining failures; a rule returning an unknown
  status is an error; `count` thresholds compare without float rounding; a `matches_in` whose
  `where` excludes every record is flagged vacuous.
- `report --view integrity` reports every file missing from, or not listed in, the run manifest.
- `evidence due` says how many entries have no upload for the current period instead of "no manual
  evidence is due".
- A failed `--capture-cloud-payload` write exits 2; an invalid `--format` no longer empties the
  `--out` file; a corrupted state shard is overwritten.
- The open-port checks now also flag IPv6 rules open to `::/0`, the same as IPv4 rules open to
  `0.0.0.0/0`, on AWS security groups, GCP firewall rules and Azure NSG rules. This covers SOC 2
  `soc2.cc6.6.no_unrestricted_ssh`, `_rdp`, `_mysql`, `_postgres` and `_all_traffic`, and
  ISO 27001 `iso27001.8.20.no_unrestricted_ssh`, `_rdp` and `_database_ports`. You may see new
  failures after upgrading: each one is a port that was already reachable from the whole IPv6
  internet.
- `soc2.cc6.6.no_unrestricted_all_traffic` now checks inbound rules only. Outbound all-traffic
  rules, such as the egress rule every AWS default security group has, no longer fail it.
- The open-port and all-traffic checks no longer flag GCP firewall deny rules. A deny rule open to
  `0.0.0.0/0` or `::/0` blocks that traffic; it does not expose a port. The `firewall_rule`
  evidence type gains an optional `action` field (`allow` or `deny`; absent means allow).
- The same checks no longer flag disabled GCP firewall rules, which are not enforced. The
  `firewall_rule` evidence type gains an optional `disabled` field (absent means enabled).
  A project-local plugin that emits `firewall_rule` and already sends either field in another
  shape now fails schema validation, which makes the policies `error`: send `action` as lowercase
  `allow` or `deny` (not `ALLOW` or `accept`), and `disabled` as a boolean (not a string).
- GCP firewall rules and AWS security group rules whose protocol is given as a number (`6` for
  TCP, `17` for UDP, `1` for ICMP) are reported by protocol name. Before, the open-port checks
  never examined a TCP rule written as `6`, so you may see new failures for such rules.
- Azure NSG rules whose source is a service tag in another case (`internet`, `ANY`) are now
  recognized as open to the internet, so the open-port checks flag them.
- The install script checks the downloaded archive against the release's `checksums.txt` and stops
  on a mismatch. `SIGCOMPLY_VERSION` accepts a version without the leading `v`.
- `init-ci` scaffolds pin the CLI release that generated them (or `latest` for a development
  build) instead of `v0.73.2`.
- The GitLab template passes the CI ID token to the AWS SDK for role assumption, through
  `AWS_WEB_IDENTITY_TOKEN_FILE`.

## [0.65.0 to 0.88.3] - 2026-07-13 to 2026-10-22

Releases v0.65.0 through v0.88.3 were cut without per-version notes. This section lists their
combined changes.

### Added

- ISO 27001 ships the 16 clause 4-10 management-system requirements (`C.4.1-4.2` through `C.10.2`,
  policy IDs `iso27001.clause.<n>.<slug>`) as annual manual document uploads. They cannot be
  declared `not_applicable`. Existing ISO projects: the next annual run fails these 16 until the
  documents are uploaded; waive them with a reason and `expires_at` while you work through them.
- `sigcomply report --view soa` generates the ISO 27001 Statement of Applicability (text, JSON,
  CSV). It requires the project config and exits `3` without it.
- `controls.<id>.justification` config key: the inclusion justification printed in the SoA. Setting
  it together with an exclusion `reason` on one control is a config error.
- `experimental.risks` risk register: each risk names the Annex A controls that treat it, and the
  SoA gains a `RISKS` column. Plan-time `risks:` warnings flag unknown control IDs and stale
  registers.
- `sigcomply report --view coverage` shows, per control, whether automated or manual checks stand
  behind it and whether evidence exists for the period (`--format text|json|csv`). For ISO 27001
  it counts Annex A and management-system controls separately (`KIND` column).
- `sigcomply report --view scope` lists the declared estate, how each declared source fared, and
  every control the latest run skipped or errored, with a status column.
- `experimental.scope.required_sources`: a declared source that is unconfigured, unbound or returns
  no records makes the run report `SCOPE INCOMPLETE` and exit `1`. Opt-in.
- `sigcomply evidence due` lists manual-evidence entries whose current-period folder is empty
  (`-c`, `-f`, `-o text|json`, `--within-days`, `--all`). Read-only, always exits `0`; emits
  GitHub `::warning` annotations and a step-summary table. `init-ci` adds it to the daily workflow.
- Change management evidence: `pull_request` and `deployment` evidence types from `github` and
  `gitlab`, with four policies per framework (SOC 2 CC8.1, ISO 27001 A.8.32). GitHub tokens need
  Pull requests, Deployments, Checks and Commit statuses read; GitLab users need Reporter.
- Identity roster: `experimental.roster` designates one people source (`okta`, `azure.entra`,
  `gcp.directory`, `active_directory`) with per-source `aliases` and `non_human` lists. Four
  policies (`*.accounts_linked_to_roster`, `*.no_active_accounts_for_inactive_personnel`) check
  accounts and `iam_binding` grants against it; they skip when the block is absent. Runs print
  `unused-alias:` and `unused-non-human:` for roster keys that matched no account.
- `roster_entry` evidence type, emitted by `okta`, `azure.entra`, `gcp.directory` and
  `active_directory`. `directory_user.username` is emitted by `github`, `gitlab` and `aws.iam`.
- `active_directory` source: on-prem AD over LDAPS or StartTLS (plain LDAP refused), emits
  `roster_entry`; `service_account_ous` marks service accounts.
- `matches_in` cross-slot operator and virtual `account.*` fields in `pass_when`; slots can declare
  `role: roster | roster_subject`. Clause and condition keys are decoded strictly.
- `aws.identity_center` source: emits `directory_user`, `roster_entry` and `iam_binding`
  (permission-set assignments). Needs `identitystore:*` and `sso:*` read actions; `mfa_enabled`
  is always `false` because AWS exposes no per-user MFA, so bind MFA policies to your IdP.
- `gcp.cloud_identity` source: emits `password_policy.v2` from Cloud Identity, so the six password
  controls evaluate on a Google Workspace estate instead of skipping.
- `password_policy.v2` evidence type: `complexity_model` (`per_class | strength_enum | fixed |
  none`), `reuse_prevented` with optional `reuse_prevention_count`, optional platform fields,
  `not_configurable`, `defaulted`, `scope` and `precedence`. v1 stays registered for local plugins.
- `aws.password_policy` and `okta` emit `password_policy.v2`. Okta emits one record per active
  password policy and needs `okta.policies.read`.
- `soc2.cc6.1.password_reuse_depth_24` policy: requires a reuse history of 24 from sources that
  disclose a depth; others are out of scope.
- Vendor risk: manual entries can fan out over `experimental.vendors`, one folder per vendor at
  `{prefix}{evidence_id}.{vendor_id}/{period_id}/`. Policies `soc2.cc9.2.vendor_assurance`,
  `soc2.cc9.2.cuec_mapping` and `iso27001.5.19.supplier_assurance`; a vendor's
  `assurance_period_end` fails the check once more than 15 months old. A `low` tier requires
  `tier_rationale` and `approved_by`. Declaring a register adds one evidence obligation per vendor.
- Annual manual entries `soc2.cc9.2.vendor_lifecycle_process` and
  `iso27001.5.19.supplier_lifecycle_process`.
- `experimental.vendors` entries accept `providers:`; a configured source no entry claims produces
  a plan-time warning. Unknown `experimental.vendors` subkeys are reported.
- Multiple instances of one source via a bracket suffix (`"aws.iam[staging]"`), each producing its
  own evidence. AWS instances accept `role_arn`, `external_id` and `role_session_name`; `github`,
  `gitlab` and `okta` accept `token_env`.
- `sources.github.base_url` for GitHub Enterprise Server (usually `https://<host>/api/v3`).
- `gcp.directory` accepts `target_service_account` and `impersonate_subject` for CI.
- The effective evidence mode is recorded in `result.json` and on the wire. The cloud payload is
  `sigcomply.cloud.v5`: per-policy `evidence_mode`, `evidence_mode_overridden` and `vacuous`.
- Plan-time warnings: `coverage-gap:` for a required slot no configured source can fill,
  `unbound-source:` for a configured source no policy reads, a caveat warning when a source that
  reports an unobserved field is bound to a policy that reads it (with a suggested `bindings:`
  block), and warnings for unknown or wrongly typed keys under `sources:`. All advisory.
- `plugin` package: project-local Go sources, vault backends and manual readers import it instead
  of `internal/...`. `sigcomply build` warns about Go rule or evidence-type packages that never
  register.
- GCP evidence records carry their project, organization or customer ID as signed scope.
- `check` prints the sources it collects from before any API call, a one-line reason under each
  failing or errored policy, and a breakdown of passes by inspection versus document presence.
- `sigcomply init` scaffolds a local `manual.pdf` source (`./evidence`).

### Changed

- Manual-evidence folders are keyed by the entry's own cadence window (annual `2026`, quarterly
  `2026-Q1` and so on), not the run's period. Migration: move annual uploads from `…/{entry}/2026-Qn/`
  to `…/{entry}/2026/`; `sigcomply evidence due` prints each entry's folder.
- The prior-period duplication check compares annual entries with last year's folder, so a
  byte-identical yearly re-upload fails with `copy_paste_of_prior_period`.
- `soc2.cc9.2.vendor_contracts_reviewed` and `iso27001.5.20.supplier_security_agreements` fan out
  per vendor when `experimental.vendors` is set. Migration: copy existing evidence into each
  vendor's folder.
- `period.time_basis: wall_clock` is honored (it was ignored); `commit` remains the default.
- `evidence due` shows a `PERIOD` column, measures deadlines on the period clock, and
  `--within-days 0` means "closes today".
- `soc2.cc6.1.password_complexity` and `iso27001.8.5.password_complexity` pass on per-class rules,
  a strongest strength rating, or a platform-enforced rule. `soc2.cc6.1.password_reuse_prevention`
  asks whether reuse is prevented, so an AWS history depth of 1 passes it.
- The six password policies accept `password_policy.v2` and `password_policy`; a record that does
  not report a field is out of that clause's scope, and an empty clause is reported as vacuous.
- A pass that examined no resource (including `count` with `min_percentage: 0`) is flagged:
  `check`, `report --view latest` and the wire `message` explain it, and `vacuous` is set.
- The policy content hash covers `pass_when`; the first run after upgrading re-evaluates all policies.
- A configured source whose credentials cannot be resolved stops the run at startup with exit `3`
  (was exit `2` during collection). Covers `aws.*`, `azure.*`, `manual.pdf` and the `s3` and
  `azure_blob` vaults.
- Collection fails a binding immediately on 401, 403, 404 and schema errors instead of retrying.
- A `pass_when` filter that cannot be evaluated errors the policy instead of dropping the record;
  guard optional fields with `is_set`. `in` / `not_in` with a non-list value errors, and a clause
  naming an undeclared slot fails to load (custom policies only).
- Source keys and `catalog_entry` values must match letters, digits, `.`, `-`, `_` and an optional
  `[instance]` suffix.
- `okta` `is_active` is true for `RECOVERY`, `PASSWORD_EXPIRED` and `LOCKED_OUT`; `gcp.directory`
  `is_active` is false for archived users.
- `resources_evaluated` no longer counts slots used only as a `matches_in` lookup.
- Scaffolded monthly, quarterly and annual crons fire on day 20, inside the period. Re-run
  `init-ci` to pick this up.
- CI examples and `init-ci` templates pin `SIGCOMPLY_VERSION` to a release (`v0.73.2`) instead of
  `latest`; set `latest` to opt back in.
- `examples/github-actions/multi-environment.yml` uses source instances instead of a CI matrix.
- Runtime errors print the one-line message without the command usage block.

### Fixed

- Two instances of one source no longer merge into one violation. Waivers for an instanced
  source's resource must use the prefixed ID.
- `aws.iam` root records are keyed by `arn:aws:iam::<account>:root`, so roots in different
  accounts no longer collide. Exceptions scoped to `<root_account>` must use the ARN.
- `azure.entra` reads the tenant from the credential; a declared `tenant_id` that disagrees exits
  `3`. The credential needs `Organization.Read.All` (or a directory read scope covering it).
- Okta pagination no longer stops after the first page when the `next` link is on a second header.
- The SoA reports a control with only `na` policies as not evaluated instead of implemented, and a
  carried-forward control as implemented instead of not implemented.
- `init -f iso27001` no longer recommends `init-ci`; `init-ci --framework` help says SOC 2 only.
- A fresh `init && check` exits `1` with no `[error]` lines; `check` exits `3` when planning rejects
  the config; `init-ci` without `--ci` exits `3`.
- `--cloud` with no `cloud.base_url` warns that submission was skipped; malformed-YAML errors
  include a plain-language hint.
- Corrected several documentation errors (copyable `bindings:` examples with nonexistent slots or
  policy IDs, `tenant_id` listed as required, the extensibility guide, the `init-ci` SOC 2 gate
  reason, and A.8.13 / CC7.5 policy descriptions now say they check configuration, not testing).

### Removed

- The `overdue` field from `sigcomply evidence due -o json`.

## [0.64.38]

Baseline release for the beta-readiness changelog. For the complete history of
earlier tags, see the auto-generated notes on
[GitHub Releases](https://github.com/SigComply/sigcomply-cli/releases).

[Unreleased]: https://github.com/SigComply/sigcomply-cli/compare/v0.88.3...HEAD
[0.65.0 to 0.88.3]: https://github.com/SigComply/sigcomply-cli/compare/v0.64.38...v0.88.3
[0.64.38]: https://github.com/SigComply/sigcomply-cli/releases/tag/v0.64.38
