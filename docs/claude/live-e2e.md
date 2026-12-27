# Live E2E tier

The live E2E tier runs a released `sigcomply` binary against permanent fixture accounts in AWS,
GCP, Azure, GitHub, GitLab, Okta and Entra ID. It writes the vault to the provider's real storage
(S3, GCS, Azure Blob; a local folder for SaaS), reads the run back and verifies it. It is the only
place real-API correctness for the cloud sources is checked. The E2E repos run four read-only
sources each and check only that no policy ends in `error` and the sources wrote evidence
([11-testing-strategy.md](../architecture/11-testing-strategy.md) §2, L4b).

Read this before you change `cmd/sigcomply/live_e2e*_test.go`, `.github/workflows/live-e2e*.yml`
or the live gate in `release-promote.yml`, or when a live run fails.

## What runs, and when

| Trigger | Workflow | Binary | On failure |
|---|---|---|---|
| Each release candidate, when the repository variable `LIVE_E2E` is `on` | `release-promote.yml` job `live-e2e`, which calls `live-e2e.yml` with the tag | the prerelease's published asset | the release stays a prerelease (same as the E2E gate) |
| By hand | `live-e2e.yml` `workflow_dispatch`, optional `tag` | that tag, or the latest release | red run |
| Nightly, 03:00 UTC, only when `LIVE_E2E` and `LIVE_E2E_NIGHTLY` are both `on` (off by default) | `live-e2e-nightly.yml`, which calls `live-e2e.yml` | the latest release | red run |

Each run costs cents (vault writes and a few billed list calls), so by default the tier runs only
on release candidates and manual dispatch. Set `LIVE_E2E_NIGHTLY` to `on` to also run it every night as a drift alarm.

`live-e2e.yml` resolves the tag, checks out that tag (so the harness matches the binary), installs
the asset with `scripts/install.sh` and `SIGCOMPLY_REQUIRE_PROVENANCE=1`, and runs one job per
provider:

| Job | Test | Credentials | Vault |
|---|---|---|---|
| `aws` | `TestLiveE2E_AWS` | OIDC, `aws-actions/configure-aws-credentials` (audience `sts.amazonaws.com`) | S3 |
| `gcp` | `TestLiveE2E_GCP` | OIDC, `google-github-actions/auth` (workload identity federation) | GCS |
| `azure` | `TestLiveE2E_Azure`, `TestLiveE2E_AzureDefenderFindingsQuery` | OIDC, `azure/login` (federated credential, no secret) | Azure Blob |
| `saas` | `TestLiveE2E_SaaS`, then every per-source `Test*Live*` under `internal/` | environment secrets | local folder |

The `aws` and `gcp` jobs always run. The `azure` and `saas` jobs run unless the repository
variable `LIVE_E2E_AZURE` or `LIVE_E2E_SAAS` is `off`. Use that while a provider's test accounts
are unavailable. A skipped job does not fail the tier, so the release is still promoted, and
promote warns that it was not live-tested on that provider.

`LIVE_E2E_ENTRA` set to `off` keeps the `saas` job but leaves `azure.entra` out of
`TestLiveE2E_SaaS` and stops requiring the `AZURE_*` secrets there. Use it when the fixture tenant
has no Entra ID P1/P2 license: the source reads users from the registration details report, which
needs one, and a failed read errors every policy bound to the source. Okta still feeds the same
directory-user, roster and password policies, and the per-source Entra tests in the `saas` job still
run (users skip without the license; roster and password policy need only `User.Read.All` and
`Domain.Read.All`; the MFA policy needs `Policy.Read.All`, and with security defaults off also a
P1/P2 license for Conditional Access). What is lost is the end-to-end run of Entra through `check`.
Promote warns on every release while it is off.

Each test, for SOC 2 and then ISO 27001:

1. Writes a `.sigcomply.yaml` with the provider's sources, a local `manual.pdf` source pointing at
   an empty folder (`check` refuses to plan without one; manual policies then fail, which is
   exit 1), and the vault under a prefix unique to the run (`live-e2e/<UTC time>-<random>`).
2. Runs `sigcomply check --no-cloud`. Asserts exit 0 or 1 and `error=0` on the counts line,
   except for the one expected error named under "Sources and what the fixture accounts need".
3. Lists the run folder in the vault, runs `sigcomply report --view integrity` against it
   (manifest signature and every file hash) and verifies every envelope's signature with
   `sign.VerifyEnvelope`.

After both frameworks, it fails when a configured source is reported `unbound-source` by both: a
source no policy reads is a renamed source or a lost evidence type.

`LIVE_E2E_REQUIRED=1` (set by the workflow) turns a missing variable into a failure instead of a
skip, and refuses to build the binary from source when `SIGCOMPLY_E2E_BINARY` is unset. Without
it, each test skips unless its variables are set, so `make test-live` and `go test -tags live
./...` stay safe with no credentials.

The harness is in `cmd/sigcomply/live_e2e_harness_test.go`, untagged, and
`live_e2e_harness_self_test.go` runs it on every push against the GitHub cassette server and a
local vault. The provider tests and source allowlists are in `cmd/sigcomply/live_e2e_test.go`
(`//go:build live`). `test.yml` runs `go vet -tags live ./...` so a refactor cannot break them
unseen.

## Output rules

The repository and its Actions logs are public. The CLI's output names cloud resources (ARNs,
account, project and subscription IDs, e-mails).

- Never print the child's stdout or stderr. The harness writes them to files in the test's temp
  directory.
- Build failure messages only from parsed values: policy IDs, statuses, source IDs, exit codes,
  paths inside the run folder and the counts line. Never a `result.json` reason or an error's
  text.
- In a per-source live test, report an error with `sourcetest.PublicError(err)` and schema drift
  as counts per evidence type, never with record IDs.
- Never run `go test` with `-v`, upload an artifact, or `cat` a report in these workflows.

## Variables and secrets

All of these live in the `live-e2e` GitHub environment, except the switches (`LIVE_E2E`,
`LIVE_E2E_NIGHTLY`, `LIVE_E2E_AZURE`, `LIVE_E2E_SAAS`, `LIVE_E2E_ENTRA`, `LIVE_E2E_GCP_SCC`,
`LIVE_E2E_AWS_INSPECTOR`) and `LIVE_E2E_AWS_REGION`, which are repository variables. Every account identifier is a secret, not a
variable: GitHub prints a step's inputs in the public log and masks only secrets (`TestLiveE2E_IdentifiersAreSecrets` pins this). Optional
ones add env-gated sources.

When `live-e2e.yml` runs as a called workflow (release candidates, the nightly), its jobs see
these environment secrets only if every caller on the path passes them on. Without that they
are empty strings and the cloud logins fail with missing inputs. Each job that calls
`auto-release-pipeline.yml`, `release-promote.yml` or `live-e2e.yml` uses `secrets: inherit`
(`TestLiveE2E_SecretsReachTheLiveTier` pins this); a new caller needs it too.

| Name | Kind | Holds |
|---|---|---|
| `LIVE_E2E` | repository variable | `on` to gate every release on this tier |
| `LIVE_E2E_NIGHTLY` | repository variable, optional | `on` (with `LIVE_E2E` on) to also run the tier every night; unset is off |
| `LIVE_E2E_AZURE` | repository variable, optional | `off` to skip the `azure` job; unset runs it |
| `LIVE_E2E_SAAS` | repository variable, optional | `off` to skip the `saas` job; unset runs it |
| `LIVE_E2E_ENTRA` | repository variable, optional | `off` to leave `azure.entra` out of the `saas` job (no Entra ID P1/P2 license); unset includes it |
| `LIVE_E2E_AWS_ROLE_ARN` | secret | ARN of the read-only role the `aws` job assumes |
| `LIVE_E2E_AWS_REGION` | repository variable | Region of the fixture sources and the vault bucket |
| `LIVE_E2E_AWS_VAULT_BUCKET` | secret | S3 bucket for the vault |
| `LIVE_E2E_AWS_IDENTITY_STORE_ID` | secret, optional | Identity Center identity store ID; adds `aws.identity_center` |
| `LIVE_E2E_AWS_INSPECTOR` | repository variable, optional | `on` once Inspector is activated; adds `aws.inspector` |
| `LIVE_E2E_GCP_WIF_PROVIDER` | secret | Full resource name of the workload identity provider |
| `LIVE_E2E_GCP_SERVICE_ACCOUNT` | secret | E-mail of the service account the job impersonates |
| `LIVE_E2E_GCP_PROJECT_ID` | secret | Fixture project ID |
| `LIVE_E2E_GCP_VAULT_BUCKET` | secret | GCS bucket for the vault |
| `LIVE_E2E_GCP_SCC` | repository variable, optional | `on` adds `gcp.scc` for the fixture project. Leave it unset until `gcp.scc` reads Google's newer scanners: without Security Health Analytics the source errors and the run fails ([next-gcp-scc.md](next-gcp-scc.md)) |
| `LIVE_E2E_AZURE_CLIENT_ID` | secret | App registration with the federated credential |
| `LIVE_E2E_AZURE_TENANT_ID` | secret | Its tenant |
| `LIVE_E2E_AZURE_SUBSCRIPTION_ID` | secret | Fixture subscription |
| `LIVE_E2E_AZURE_STORAGE_ACCOUNT` | secret | Storage account name for the vault |
| `LIVE_E2E_AZURE_VAULT_CONTAINER` | secret | Blob container for the vault |
| `GH_TEST_TOKEN`, `GH_TEST_ORG` | secrets | GitHub token and org (mapped to `GITHUB_TEST_*`; a secret name cannot start with `GITHUB_`) |
| `GITLAB_TEST_TOKEN`, `GITLAB_TEST_GROUP`, `GITLAB_TEST_BASE_URL` (optional) | secrets | GitLab token, group, self-managed URL |
| `OKTA_TEST_TOKEN`, `OKTA_TEST_ORG_URL` | secrets | Okta API token and org URL |
| `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET` | secrets | Entra app registration for Microsoft Graph (not required by `TestLiveE2E_SaaS` when `LIVE_E2E_ENTRA` is `off`) |

The SaaS credentials and their permissions are the ones in
[11-testing-strategy.md](../architecture/11-testing-strategy.md) §7. Keep them as environment
secrets only, and delete any repository-level copy: a repository secret reaches every workflow.

## Test accounts and credentials

- Every `live-e2e` environment secret is a copy. The one stored value is in the encrypted
  test-account store of the private GitHub E2E repo (`sigcomply-cli-testing-project-github`,
  `test-accounts/README.md` there), and that repo's `scripts/accounts.py sync` writes the copies
  here.
- Never set, change or delete a `live-e2e` secret by hand, in the GitHub UI or with `gh secret
  set`. The next `sync` overwrites a hand edit.
- A new secret starts as a field and a CI target in that repo's `test-accounts/registry.json`:
  store the value with `accounts.py`, then `sync` (ask the human first). Only then add the
  `secrets.<NAME>` line to `live-e2e.yml`.
- Agents never see a value. A maintainer unlocks the store with the age key from the team
  password manager.
- Which accounts may exist, how they are isolated from company systems and what a human must do:
  the `cross-repo-testing` skill (`.claude/skills/cross-repo-testing/SKILL.md`), "Test accounts
  and credentials" and "Adding a service integration".

The repository variables are switches, not credentials, and a maintainer sets them by hand. The
exception is `LIVE_E2E_AWS_REGION`, which `sync` writes.

## Sources and what the fixture accounts need

Every source in the allowlist must run with zero errors in a mostly empty account. An empty
account gives zero records for most sources, and that is a pass for this tier. A source whose API
is disabled returns an error, which fails the run, so enable each API listed. The one expected
error, which every Azure run must report (exit 2), is `azure.defender` refusing vulnerability
findings because every Defender plan is on Free. The Azure job therefore also sends that source's
findings query directly
(`internal/sources/azure/defender/defender_live_test.go`).

| Provider | Allowlist (committed) | The account needs | Env-gated extras |
|---|---|---|---|
| AWS | `aws.acm`, `aws.backup`, `aws.cloudtrail`, `aws.cloudwatch`, `aws.config`, `aws.dynamodb`, `aws.ec2`, `aws.ecr`, `aws.eks`, `aws.guardduty`, `aws.iam`, `aws.iam_access_key`, `aws.kms`, `aws.password_policy`, `aws.rds`, `aws.s3`, `aws.secretsmanager`, `aws.security_alert`, `aws.security_group`, `aws.security_services`, `aws.vpc` | Nothing enabled. No trail, Config recorder or GuardDuty detector reads as zero records; Macie, Inspector and Security Hub not enabled read as "disabled" records | `aws.identity_center`: an Identity Center instance in the region (free). `aws.inspector`: Inspector activated (free trial, then paid per scanned resource) |
| GCP | `gcp.artifactregistry`, `gcp.asset`, `gcp.audit`, `gcp.backup`, `gcp.certs`, `gcp.compute`, `gcp.firestore`, `gcp.firewall`, `gcp.gke`, `gcp.iam`, `gcp.kms`, `gcp.logging`, `gcp.network`, `gcp.secretmanager`, `gcp.sql`, `gcp.storage` | These APIs enabled: `artifactregistry`, `backupdr`, `certificatemanager`, `cloudasset`, `cloudkms`, `cloudresourcemanager`, `compute`, `container`, `firestore`, `logging`, `secretmanager`, `sqladmin`, `storage` (all `*.googleapis.com`). Enabling and listing cost nothing; confirm `backupdr` before relying on it | `gcp.scc`: Security Command Center active on the fixture project with Security Health Analytics enabled, the `securitycenter` and `securitycentermanagement` APIs enabled, and `roles/securitycenter.findingsViewer` and `roles/securitycenter.settingsViewer` on the project. `gcp.directory` and `gcp.cloud_identity` are not run live: CI never reads a Workspace tenant or an organization |
| Azure | `azure.acr`, `azure.aks`, `azure.backup`, `azure.certs`, `azure.compute`, `azure.cosmos`, `azure.defender`, `azure.keyvault`, `azure.monitor`, `azure.network`, `azure.policy`, `azure.sql`, `azure.storage` | These resource providers registered (free): `Microsoft.ContainerRegistry`, `Microsoft.ContainerService`, `Microsoft.Insights`, `Microsoft.RecoveryServices`, `Microsoft.Web`, `Microsoft.CertificateRegistration`, `Microsoft.Compute`, `Microsoft.Network`, `Microsoft.DocumentDB`, `Microsoft.Security`, `Microsoft.ResourceGraph`, `Microsoft.KeyVault`, `Microsoft.OperationalInsights`, `Microsoft.Sql`, `Microsoft.DBforPostgreSQL`, `Microsoft.DBforMySQL`, `Microsoft.Storage`. Leave Defender plans on Free | none |
| SaaS | `github`, `gitlab`, `okta`, `azure.entra` (unless `LIVE_E2E_ENTRA` is `off`) | The free accounts in [11-testing-strategy.md](../architecture/11-testing-strategy.md) §7; `azure.entra` also needs an Entra ID P1/P2 license to read users | none |

Active Directory is out of scope: its live test needs a local Samba container. The Active
Directory per-source live test still logs raw errors and record IDs and runs only on a developer
machine. The Cloud Identity one logs only counts and key names, but nothing runs it: no test
Workspace exists. Never add their variables to the `live-e2e` environment: the `saas` job runs every `Test*Live*` under `internal/`.

Never create expensive resources (clusters, databases, VMs) in the fixture accounts to make a
policy pass. Their non-empty mapping is covered by cassettes. For AWS and Azure the cassette refresh
re-records those against short-lived resources it creates and deletes itself
([cassette-refresh.md](cassette-refresh.md)). A resource you do keep is named with the
`sigcomply-e2e-` prefix.

## Add a source or vendor to the live tier

Do this after the test account exists and its values are stored and synced (cross-repo-testing
skill, "Adding a service integration", step 3). Under `LIVE_E2E_REQUIRED=1` a variable that is
in `required` but has no secret fails the job, so the release that carries the change stays a
prerelease.

A source of AWS, GCP or Azure:

1. If it runs with zero errors in a mostly empty account, add it to the provider's allowlist
   (`liveAWSSources`, `liveGCPSources`, `liveAzureSources`) in `cmd/sigcomply/live_e2e_test.go`.
   If it needs something the account may lack (a paid service, a trial), add it in that test's
   `extras` behind its own variable instead. An extra's variable is not in `required`, so the
   source drops out silently when the variable is unset. Never add a source that reads a Google
   organization or Workspace: no test one exists.
2. Leave out a source no policy reads. The harness fails a source that both frameworks report as
   `unbound-source`; this is why `aws.lambda` is not in the AWS allowlist (comment above
   `liveAWSSources`).
3. For a new extra variable, add it to the `env:` of the job's "Run the live E2E test" step in
   `live-e2e.yml`, as `secrets.<NAME>` if it names an account, tenant, project, bucket or person.
   Only a value that identifies nothing may be `vars.<NAME>`, and it must be added to the
   `allowed` map in `TestLiveE2E_IdentifiersAreSecrets` (`scripts/release_workflows_test.go`).
4. A new `aws.*` source that a shipped policy reads also goes in `awsSourcesCommented` in
   `cmd/sigcomply/init.go`, and in `awsSourcesUnread` for a framework that doesn't read it
   (`TestStarterConfig_ListsTheAWSSourcesItsFrameworkReads`). This is the
   customer's starter config, not the live tier, but the test fails without it.

A SaaS vendor:

1. In `TestLiveE2E_SaaS`, add the vendor's variables to `required` and a `liveSource` with its
   config to `sources`. Name a token by `token_env`, never write it into the config.
2. In the `saas` job of `live-e2e.yml`, map each secret to the variable the test reads, in both
   steps: "Run the live E2E test" and "Run the per-source live tests". A secret name cannot start
   with `GITHUB_` (see the `GH_TEST_*` mapping).
3. Name the per-source live test `Test*Live*` under `internal/sources/<vendor>/`, so the second
   step runs it. It skips when its variables are unset and reports errors with
   `sourcetest.PublicError` ([11-testing-strategy.md](../architecture/11-testing-strategy.md) §4).
4. Add a row to §7 of 11-testing-strategy.md (variables, CI secret, the free credential and its
   scopes) and the source to the SaaS row of the sources table here.

An off switch, when the account can be unavailable (a license, a trial, an outage):

- One source inside a job, as `LIVE_E2E_ENTRA` does: the test reads the variable with
  `strings.EqualFold(..., "off")` and drops both the source and its `required` names. The job's
  "Run the live E2E test" step passes `LIVE_E2E_<X>: ${{ vars.LIVE_E2E_<X> }}`. Add it to
  `liveSourceSwitches` (`TestLiveE2E_SourceSwitchesReachTheTest`).
- A whole job, as `LIVE_E2E_AZURE` and `LIVE_E2E_SAAS` do: the job's `if:` is the ref guard plus
  `&& vars.LIVE_E2E_<X> != 'off'`. Add it to `liveProviderSwitches`
  (`TestLiveE2E_ProviderSwitches`).
- Either way: add the variable to the `allowed` map in `TestLiveE2E_IdentifiersAreSecrets`, and
  to the "Warn when a provider is not live-tested" step of the `promote` job in
  `release-promote.yml`, as an `env:` entry `${{ vars.LIVE_E2E_<X> }}` checked with
  `"${NAME,,}" = off` (`TestReleasePromote_WarnsWhenAProviderIsOff`). Document it in the
  variables table and the "When a run fails" list here.

A new provider job (a new cloud): copy an existing job. It runs in the `live-e2e` environment
with the ref guard, and has a step that runs `scripts/run-live-tests.sh '^TestLiveE2E_<X>$'`
with `LIVE_E2E_REQUIRED: '1'` and `SIGCOMPLY_E2E_BINARY`
(`TestLiveE2E_CloudCredentialsStayInTheProtectedEnvironment`). Pin its OIDC trust to the subject in "One-time setup".

Then, for every case:

1. Record the source's cassette against the same test account, inside the `env -i` wrapper
   (AGENTS.md rule 13). GCP and Azure packages have a `record` driver
   ([11-testing-strategy.md](../architecture/11-testing-strategy.md) §4); others follow
   "Adding a source plugin: required tests" in `CONTRIBUTING.md`.
2. Run `go test ./scripts/...`, `go vet -tags live ./...` and `actionlint`.
3. The next release candidate runs the change live. Ask the human before any other live run (it
   costs cents), such as a dispatch of `live-e2e.yml` with that `tag`, and fix what it finds.

## One-time setup

Do this once per account. Pin every trust to the subject
`repo:SigComply/sigcomply-cli:environment:live-e2e`, which only a job in the `live-e2e`
environment of this repository can present.

The AWS account and GCP project can be the ones the E2E repos use (GitHub: AWS; GitLab: GCP).
Give the tier its own role, pool, service account and bucket in them.

1. GitHub: create the environment `live-e2e`. Under deployment branches and tags, allow the branch
   `main` and tags matching `v*` (the re-release path dispatches `release.yml` from a tag). Write
   its secrets with `accounts.py sync` from the GitHub E2E repo ("Test accounts and
   credentials"), and set the variables above.
2. AWS:
   1. Add the IAM OIDC provider `token.actions.githubusercontent.com`, audience
      `sts.amazonaws.com`, unless the account has it already. Then reuse it: an account holds
      one provider per URL.
   2. Create a role that trusts it with `StringEquals` on `token.actions.githubusercontent.com:aud`
      = `sts.amazonaws.com` and `token.actions.githubusercontent.com:sub` = the subject above.
      Never the SigComply Cloud audience (AGENTS.md invariant 6).
   3. Attach the `SecurityAudit` managed policy, and an inline policy allowing `s3:PutObject`,
      `s3:GetObject` and `s3:ListBucket` on the vault bucket only.
   4. Create the vault bucket with public access blocked and a lifecycle rule that expires
      objects under `live-e2e/` after 14 days.
   5. Add a monthly cost budget with e-mail alerts. Also add a budget action that denies the CI
      roles if spend runs away.
3. GCP:
   1. Create a workload identity pool and an OIDC provider for
      `https://token.actions.githubusercontent.com`, mapping `google.subject` to `assertion.sub`,
      with the attribute condition `assertion.sub == 'repo:SigComply/sigcomply-cli:environment:live-e2e'`.
   2. Create a service account. Grant the pool's principal for that subject
      `roles/iam.workloadIdentityUser` on it.
   3. Grant the service account `roles/viewer`, `roles/iam.securityReviewer` and
      `roles/cloudasset.viewer` (for `gcp.asset`) on the project, and `roles/storage.objectUser`
      on the vault bucket only.
   4. Enable the APIs in the table, plus `iam`, `iamcredentials` and `sts`, which workload
      identity federation needs. Create the vault bucket with uniform access and a lifecycle
      rule that deletes objects older than 14 days.
   5. Add a monthly cost budget with e-mail alerts on the project.
4. Azure:
   1. Create an app registration with a federated credential: issuer
      `https://token.actions.githubusercontent.com`, subject as above, audience
      `api://AzureADTokenExchange`. No client secret.
   2. Grant it `Reader` on the subscription and `Storage Blob Data Contributor` on the vault
      container only.
   3. Register the resource providers in the table. Create the storage account and container,
      with a lifecycle management rule that deletes blobs under `live-e2e/` after 14 days.
5. Wait until a release that contains the tier is the latest release: with `LIVE_E2E` off,
   releases are promoted without it. The workflow checks out the tag it tests, so an older tag
   has no live tests to run.
6. Dispatch `live-e2e.yml` from `main` (any other branch fails at once) with no tag, so it tests
   the latest release, and read every job's result. When every job passes, set the repository
   variable `LIVE_E2E` to `on`. That turns on the release gate. If a provider's accounts are not
   set up yet, set `LIVE_E2E_AZURE` or `LIVE_E2E_SAAS` to `off` first, and remove it once that
   provider's job passes. Without an Entra ID P1/P2 license, set `LIVE_E2E_ENTRA` to `off`. To also run the tier nightly, set `LIVE_E2E_NIGHTLY` to `on`.

## When a run fails

The log says which test, framework and check failed, by policy ID, source ID or vault path. It
never says why a policy errored (that text names resources). To see the CLI's own output,
reproduce locally with `LIVE_E2E_OUTPUT_DIR` set.

1. Release run: if the cause was outside the release (vendor outage, expired credential), fix it
   and, after the human approves, use "Re-run failed jobs" on the release run. If the release is wrong, fix forward; it stays
   a prerelease. Never promote by hand without a passing live run for that tag.
2. Nightly run (only when `LIVE_E2E_NIGHTLY` is `on`): the red run is the only alert; §6 of
   [11-testing-strategy.md](../architecture/11-testing-strategy.md) says who gets the email. A vendor
   change gets the remediation in §7 there. Replace an expired credential in the test-account store,
   then `sync`.
3. To switch the tier off while a vendor is down, set `LIVE_E2E` to anything but `on`. That
   skips both the release gate and the nightly run; promote then warns that the release was not
   live-tested. To switch off only Azure or SaaS, set `LIVE_E2E_AZURE` or `LIVE_E2E_SAAS` to
   `off`, or only Entra with `LIVE_E2E_ENTRA`; promote then warns that the release was not
   live-tested on that provider.
4. Every call of the `aws` job fails with AccessDenied: the budget action may have denied the CI
   roles. Find what spent the money, then reverse the action.

Local reproduction, with only the fixture account's credentials visible (AGENTS.md rule 13).
Create the throwaway home, log in to the fixture account inside it, then run the test. The Go
SDKs ignore `CLOUDSDK_CONFIG`, so name the credentials file with `GOOGLE_APPLICATION_CREDENTIALS`:

```sh
eval "$(mise env -s bash)"
S="$(mktemp -d)"
CLOUDSDK_CONFIG="$S/gcloud" gcloud auth application-default login
env -i HOME="$S" PATH="$PATH" TMPDIR="${TMPDIR:-/tmp}" \
  GOPATH="$(go env GOPATH)" GOCACHE="$(go env GOCACHE)" GOMODCACHE="$(go env GOMODCACHE)" \
  AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null \
  CLOUDSDK_CONFIG="$S/gcloud" AZURE_CONFIG_DIR="$S/azure" \
  GOOGLE_APPLICATION_CREDENTIALS="$S/gcloud/application_default_credentials.json" \
  LIVE_E2E_GCP_PROJECT_ID=... LIVE_E2E_GCP_VAULT_BUCKET=... \
  go test -tags live -count=1 -run '^TestLiveE2E_GCP$' ./cmd/sigcomply
```

Without `SIGCOMPLY_E2E_BINARY` the test builds the binary from your checkout. Add
`LIVE_E2E_OUTPUT_DIR=<folder>` to keep each run's configs and the CLI's stdout and stderr
(`check-<framework>.stdout` and so on) under that folder; otherwise they are deleted with the
test's temp directory. Delete the folder when done: it holds account identifiers.
