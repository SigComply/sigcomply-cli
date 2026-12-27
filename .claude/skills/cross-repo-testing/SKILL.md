---
name: cross-repo-testing
description: How SigComply's five repos test the product together - which repo owns which test layer, the per-push, post-deploy, release-gate and scheduled tiers, the cross-repo contracts and push order, where test-account credentials live and the isolation rules for them, and the ordered checklist for adding a service integration (a new CLI source or vendor). Use before planning a change that adds or changes a source, a vendor test account, a credential, a CI secret, a contract between repos, or a test tier, and whenever a task needs to know what another repo already tests.
---

# Testing across the SigComply repos

SigComply is five repos. This skill is the one map of how they test the product together. Each
repo's own docs (table below) hold the detail for that repo; this file holds only what spans
repos. It is identical in all five repos.

## The repos

| Repo | Visibility | Role | What it tests | Its testing docs |
|---|---|---|---|---|
| `sigcomply-cli` | public | Go CLI: collect, evaluate, sign, submit counts | each source's mapping against fakes, recorded cassettes and vendor specs; every policy's outcome; the built binary as a process; the cross-repo goldens; the live tier against the real test accounts | `docs/architecture/11-testing-strategy.md`, `docs/claude/live-e2e.md`, `docs/claude/development-workflow.md`, `CONTRIBUTING.md` |
| `sigcomply` (SigComply Cloud) | private | Rails dashboard: receives counts, reports, auditor portal, billing | counts-only ingest, OIDC token checks, pages and reports, against the CLI's golden payloads; post-deploy smoke | `docs/TESTING.md`, `docs/WORKFLOW.md` |
| `sigcomply-evidence-spa` | public | React SPA: form-to-PDF helper and `/verify`, no backend | the forms and `/verify` against the CLI's catalog, period and envelope goldens; post-deploy smoke of the live site | `docs/TESTING.md`, `docs/WORKFLOW.md` |
| `sigcomply-cli-testing-project-github` | private | CLI release gate on GitHub Actions; holds the encrypted test-account store | the released binary run the way a customer runs it: generated workflow, S3 vault, keyless AWS, submission to SigComply Cloud, read-back | `AGENTS.md`, `docs/DEVELOPMENT.md`, `test-accounts/README.md` |
| `sigcomply-cli-testing-project-gitlab` | private; treat its job logs as public | the same customer path on GitLab CI | GCS vault, keyless GCP, submission and read-back | `AGENTS.md`, `docs/DEVELOPMENT.md` |

A repo is checked out next to the others as `../<repo>` on a maintainer's machine. CI has only its
own repo.

## Tiers

| Tier | When | What runs | Cost |
|---|---|---|---|
| T1 per-push gate | every push, each repo | unit and integration tests, the cross-repo goldens, and each repo's in-repo end-to-end layer: CLI binary tests with fakes, Rails request and system specs, SPA Vitest and Playwright on a Pages-like build, the E2E repos' offline self-tests | $0 |
| T2 post-deploy smoke | each SigComply Cloud and SPA deploy | Rails waits for the deploy, checks health and sign-in, then dispatches the GitHub release gate on the latest CLI release; the SPA runs a Playwright smoke against the live site, including every form link the latest CLI prints | $0, plus one gate run |
| T3 release gates | each CLI release candidate (a prerelease), before promotion to latest | 1. CLI `live-e2e.yml` (switch `LIVE_E2E`, per-provider off switches): the candidate against the permanent AWS, GCP, Azure and SaaS test accounts, vaults written and verified in real S3, GCS and Azure Blob. 2. GitHub E2E `release-gate.yml` (switch `RELEASE_GATE`): the customer path end to end. Every gate that is on must pass | cents a run |
| T4 scheduled | hourly to weekly | GitHub E2E: the release gate on latest, daily (skipped when that release already passed on the same harness commit in the last 24 hours). GitLab E2E: the pipeline, daily, without its lint job. SPA: a full deploy with the latest CLI's catalogs, daily, and the security scan weekly. CLI: vendor spec drift and the security scan weekly, the cassette sweeper hourly, and the live tier nightly when `LIVE_E2E` and `LIVE_E2E_NIGHTLY` are both on. SigComply Cloud: the security scan and the ZAP scan weekly | about $0 in the clouds; CI minutes are the limit |
| Cassette refresh | by hand in the CLI repo, with the owner's approval, when a vendor's response shape changes or a mapper reads a field the cassette lacks | `cassette-refresh.yml` creates short-lived tagged clusters, databases and VMs in the permanent AWS and Azure test accounts (not GCP: no CI identity may create billed resources in its test project), re-records their cassettes to a branch per cloud for review, and always tears down; `cassette-sweeper.yml` deletes anything left. CLI `docs/claude/cassette-refresh.md` | about $1 to $2 a run |

No tier T1 to T4 provisions cloud resources per run. The test accounts are permanent and mostly
empty. Expensive services (clusters, databases, VMs) are called live, but their non-empty mapping
is covered by cassettes in the CLI, which only the cassette refresh, or a recorder run by hand,
re-records against real resources.

A scheduled run alerts only by failing: no workflow opens an issue. GitHub emails a failed
scheduled run only to the account that last changed the workflow's cron line or re-enabled the
workflow, and GitLab to the schedule's owner, if that person's notifications allow it. The
`ops-check` skill is how an agent looks at all of them.

Only T3, T4 and the cassette refresh call vendor APIs with real credentials. The live tier owns
source correctness; the E2E repos own the customer path and use a fixed, small set of read-only
sources.

## Where a test goes

| You change | Test it in | Layer |
|---|---|---|
| How a source maps a vendor API | `sigcomply-cli` | unit test with a fake, a cassette, the spec snapshot; then the live tier against the test account |
| A policy or framework | `sigcomply-cli` | the policy-outcome golden; Rails too if the framework list changes |
| Anything a customer runs (flags, exit codes, `init-ci` output, vault layout) | `sigcomply-cli` | binary end-to-end tests; the E2E repos when the generated CI workflow changes shape |
| The run payload or OIDC claims | `sigcomply-cli` and `sigcomply` | the golden payload, copied to Rails in the same task |
| A manual-evidence catalog entry, period or envelope format | `sigcomply-cli` and `sigcomply-evidence-spa` | the catalog, period and envelope goldens, copied to the SPA |
| A dashboard page, report or API | `sigcomply` | request and system specs |
| The customer path on a CI platform | an E2E repo | its self-tests, then one gate run (ask first: it writes to production SigComply Cloud) |
| A test account or credential | `sigcomply-cli-testing-project-github` | `scripts/accounts.py check` and `verify` there; then the consuming repo's live run |

Don't duplicate a layer another repo owns. The E2E repos assert no per-policy outcomes (the CLI's
goldens do), Rails needs no real vendor account, and the SPA tests against goldens, not a live CLI.

## Cross-repo contracts and push order

Each contract has one owner and a golden fixture that the receiver copies byte for byte. The full
table with fixture paths is "Cross-repo contracts" in the CLI's `AGENTS.md`.

| Contract | Owner | Receiver |
|---|---|---|
| Run payload, `POST /api/v1/runs` | CLI | SigComply Cloud |
| OIDC audience and claims, project header | CLI | SigComply Cloud |
| Manual catalog, upload paths, period IDs | CLI | Evidence SPA |
| Evidence envelope, signature, run manifest | CLI | Evidence SPA `/verify` |
| Release assets, flags, exit codes, config schema, `init-ci` templates | CLI | E2E repos, SPA deploy |
| Run read-back, `GET /api/v1/runs/:run_id` | SigComply Cloud | E2E repos (`scripts/readback.py`, identical in both) |

Push the receiving side first. SigComply Cloud drops unknown payload fields without an error, so
it must accept a field before the CLI sends it. The SPA must accept both catalog or envelope
shapes before the CLI releases the new one.

For anything the E2E harness reads (the `init-ci` template's shape, a flag, an exit code, an output
line, a JSON key), the order is:

1. Push the harness in both E2E repos, accepting the old and the new form. The gate runs the harness
   on `main` against the release candidate, and scheduled runs use it against the latest release.
2. Push the CLI. If it releases, that dispatches the gate.
3. Remove the old form once that release is the latest.

If the harness needs something only the new CLI has, it goes after that release is the latest
instead. Cases that don't fit are in "Push order with the CLI" in each E2E repo's
`docs/DEVELOPMENT.md`.

## Test accounts and credentials

### Isolation rules

1. Every real-API test runs against a dedicated test account. Never a company or customer
   account, and never a person's own login.
2. A test account signs up with an address on the team's test-only domain, not the company
   domain. It shares no identity, SSO, org policy or password reset with company systems. Record
   any exception, with its reason, in the account's registry entry.
3. CI reaches clouds keylessly (OIDC or workload identity federation), read-only, plus write
   access to one vault bucket. A long-lived token exists only for a SaaS API that offers nothing
   else, with the narrowest read scope the API allows.
4. A paid account has a budget alert and a hard cap before its first test.
5. A token minted for a cloud role never carries the SigComply Cloud audience, and the reverse: a
   token SigComply Cloud receives must not open a customer's cloud account.
6. Test credentials and production secrets never mix. Production and deploy secrets live only in
   the deploy platform and the SigComply Cloud repo's CI secrets. Test traffic meets production
   only in the dedicated E2E organization the E2E repos submit counts to.

### Where credentials live

- Every test-account credential (passwords, TOTP seeds, recovery codes, API tokens) and every
  cloud identifier (account, tenant, subscription and project IDs, role ARNs, buckets) is stored
  once, encrypted with sops and age, in `test-accounts/` of the private
  `sigcomply-cli-testing-project-github` repo. A plaintext `registry.json` beside it lists every
  account, field, expiry date and CI target, without values.
- The age key is not in git or CI. Maintainers keep it in the team password manager and unlock
  the store for a session on their machine.
- An agent never sees a value. It asks a maintainer to unlock, then uses that repo's
  `scripts/accounts.py`, which puts a value on the clipboard for the human to paste, into one
  command's environment, or into a CI secret. `.claude/settings.json` in every repo denies the
  commands that would print one (`sops decrypt`, `sops edit`, `security find-generic-password`,
  `pbpaste`).
- CI never decrypts the store. `accounts.py sync` copies each value into the CI secret or
  variable that needs it: the CLI repo's `live-e2e`, `cassette-refresh` and
  `cassette-sweeper` environment secrets, the GitHub E2E repo's repository secrets, and the GitLab
  E2E repo's masked variables.
- The public repos and the GitLab E2E repo hold no credential, encrypted or not. Rails'
  encrypted credentials hold application secrets only.

To unlock, use, add, rotate or sync a credential, work in `sigcomply-cli-testing-project-github`
and follow its `test-accounts/README.md`. From another repo, tell the human that the change is
made there.

### What the human does

An agent creates and configures test accounts itself. It stops and asks a human for:

- payment details, CAPTCHAs, phone or SMS checks, passkeys and accepting terms;
- pasting a secret into a web page (the agent copies it to the clipboard, the human presses ⌘V);
- copying the age key from the password manager to unlock the store;
- approval before `accounts.py sync` writes CI secrets, before any live or gate run, and before
  deleting an account or resource.

## Adding a service integration

Work through these in order. Each step names the repo and doc that owns it.

1. **Scope** (CLI). Decide whether the vendor is an automated source (API evidence) or a manual
   evidence entry (a document a person uploads). Read the matching recipe in the CLI's
   `docs/claude/recipes.md`.
2. **Code and per-push tests** (CLI). Build the source with unit tests against a fake, a recorded
   and scrubbed cassette, the vendor spec snapshot for the weekly drift check, and the
   policy-outcome golden for each policy that reads it. Checklist: "Adding a source plugin:
   required tests" in the CLI's `CONTRIBUTING.md`.
3. **Test account** (GitHub E2E repo, `test-accounts/README.md`, "Add an account"). Create the
   vendor account under the isolation rules, give the CI credential the narrowest read-only scope,
   store every value with `accounts.py`, register its CI targets, then `check`, `verify` and (with
   approval) `sync`.
4. **Live tier** (CLI, `docs/claude/live-e2e.md`). Add the source to the live tests and its
   secrets to `live-e2e.yml`, with an off switch if the account can be unavailable. Record the
   cassette against the test account. Run `live-e2e.yml` once (ask first: it costs cents) and fix
   what it finds.
5. **E2E repos**. Usually nothing: they test the customer path with a fixed set of sources.
   Change them only when the service changes the CI workflow `init-ci` generates.
6. **SigComply Cloud**. The API usually needs nothing: the payload carries counts per policy and
   category. A new vendor joins the source list on the public pages once the CLI ships it (Rails
   `docs/WORKFLOW.md`, "When the CLI adds a service or framework"). Rails changes for a new framework, severity, category, CI provider or payload field, and
   re-copies the full-run goldens when the CLI regenerates them.
7. **Evidence SPA**. Nothing for an automated source. A new manual entry reaches the SPA's forms
   with its next deploy; a catalog or envelope shape change refreshes the goldens first.
8. **Docs** in every repo you touched, per that repo's routing table, in the same commits.

## Keeping this skill true

Change it when a repo's role, a tier, a contract or the credential model changes. It is part of
the shared `.claude/` set: edit all five copies in one task, then run
`bash .claude/skills/cross-repo-testing/check-shared-files.sh` from any repo with the other four
checked out next to it. It must print `OK`.
