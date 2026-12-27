# Workflow: sigcomply-cli

This file binds the shared `task-workflow` skill (`.claude/skills/task-workflow/SKILL.md`) to the
CLI repo. Read it with [AGENTS.md](../../AGENTS.md) before step 1 of any task.

The CLI is a binary, not a service. There is no web UI, no deploy, no database and no error
tracker. Don't import those assumptions from the Rails dashboard repo.

## Tools

`mise.toml` pins Go, golangci-lint, Vale, gitleaks and lefthook. If a tool is not on your PATH, load them for
one command with `mise exec -- <command>`, for example `mise exec -- make test`. Commands in these
docs leave the prefix out.

## What a push to main triggers

- `test.yml` on every push: fixture scan, full suite with `-race` and the coverage floor
  (`COVERAGE_THRESHOLD` in `test.yml`), a lint job (actionlint over the workflows, shellcheck
  `-S warning` over every committed `*.sh`, golangci-lint), and a cross-platform build matrix.
  Both release workflows call `test.yml`, so a red lint job blocks the release. On a
  push that also releases, it runs twice (directly and through `auto-release.yml`). On a
  docs-only push it still runs, so `TestDocFiguresMatchCode` gates docs pushes.
- `security.yml` on every push, every pull request and weekly: dependency, code, secret and
  workflow scanners, and fuzzing. It does not gate the release (only `test.yml` does), but a red
  job is fixed like a red test. Several of its scanners never fail, so green does not mean no
  findings. Which ones block, and what to do for each red job (Semgrep, zizmor, fuzz, govulncheck,
  gitleaks): [security-maintenance.md](security-maintenance.md).
- `auto-release.yml`, unless every file changed in the push matches its `paths-ignore`: root
  `*.md`, `docs/**`, `.claude/**`, `.vale/**`, `.vale.ini`, `LICENSE`, `.gitignore`,
  `.github/workflows/docs-lint.yml`. It waits for `test.yml`, builds and attests, pushes the tag,
  publishes a prerelease, installs it, and promotes it to latest after the release gates that are
  on. [release.md](release.md) has the steps, the gates, manual releases, and what to do when a
  release is stuck or bad.
- `docs-lint.yml` runs Vale on the customer-facing Markdown the push changed (`README.md`,
  `SECURITY.md`, `CONTRIBUTING.md` and `docs/**/*.md` except `docs/claude/**` and
  `docs/architecture/**`; every customer doc when `.vale.ini`, `.vale/**` or the workflow itself
  changes) and fails on error-level alerts.

Release rules to know before you commit:

- The version bump reads the subjects (not bodies) of every commit since the last final tag.
  `<type>!:`, or the words "breaking change" anywhere in a subject in any case, means major. So
  `fix: handle breaking changes in Okta API` is a major bump. A `feat` subject means minor, anything
  else means patch. Pick `feat` only for a user-visible capability. Commits from earlier doc-only
  pushes count toward the next release, so a docs subject containing "breaking change" makes the
  next code release major.
- To push without releasing, put the skip marker (`[skip release]`, or a `chore(release)` subject)
  in the head commit's message deliberately, and only then. The job matches it anywhere in the head
  commit's full message, so never quote it in a body by accident.
- A change to the E2E harness that a release relies on must be on the GitHub E2E repo's `main`
  before the CLI push: that push dispatches the gate.
- Renaming `auto-release-pipeline.yml` or `release.yml`, or moving the build to another workflow,
  breaks every provenance verifier ([release.md](release.md) "Provenance identity").

Doc paths that are not path-ignored, so a push that changes only them still cuts a (patch)
release:

- Markdown outside the repo root and `docs/`: `internal/sources/sourcetest/README.md`,
  `contracts/README.md` and any other nested `*.md` (`*.md` matches root files only).
- `llms.txt`, `examples/**`, `cmd/sigcomply/templates/**`.
- `.github/pull_request_template.md`, `.github/ISSUE_TEMPLATE/*`, `.github/dependabot.yml`.

Batch edits to these with a code change, or accept the patch release.

After pushing, watch the runs to the end:

```sh
gh run list --branch main
gh run watch <id>
```

A red `main` is fixed before anything else. After a release, read the `verify-windows` job's result
too: it turns the run red but does not stop promotion.

## Gate: run before every commit

```
make test && make lint
```

In an agent sandbox, run `make test` inside the wrapper in "Cloud credentials when running tests",
and `make lint` outside it.

Add, when the change calls for it:

| Change | Also run |
|---|---|
| `sigcomply build`, `plugin/`, or anything the heavy tests cover | `make test-full` |
| Source plugin, cassette, or `contracts/` | `make test-contract` and `make check-fixtures` |
| Coverage-sensitive change (new package, large deletion of tests) | `make test-coverage` and compare the total with `COVERAGE_THRESHOLD` in `test.yml` (CI enforces it, make does not) |
| `.github/workflows/*` | `mise exec actionlint@1.7.12 -- actionlint` (the version the lint job pins; it is not in `mise.toml`). It also runs the shellcheck on your PATH: a version other than the lint job's can report findings CI does not |
| `*.sh` | `git ls-files -z '*.sh' \| xargs -0 shellcheck -S warning` (shellcheck 0.11.0, the version the lint job pins) |
| `go.mod` / `go.sum` | `go mod tidy` and commit the result |
| `mise.toml` | `mise lock --platform linux-x64,macos-arm64` and commit `mise.lock` (versions stay exact) |
| `.github/workflows/*`, `.github/dependabot.yml` | `mise exec zizmor@1.31.1 -- zizmor .` (the version `security.yml` runs): no new findings |
| Customer-facing Markdown | `vale --minAlertLevel=error <files>` (Vale is pinned in `mise.toml`) |

Run the gate yourself and read the output before you commit. The git hooks (lefthook,
`lefthook.yml`) are a backstop that may not be installed in your checkout: a commit that went
through proves nothing. If `ls .git/hooks` shows only `.sample` files, the hooks are missing; tell
the human to run `make hooks-install`. Hooks started outside a shell that loads mise (an agent, an
editor) need the pinned tools on PATH: set `rc:` in the gitignored `lefthook-local.yml` to a script
that runs `eval "$(mise env -s bash)"` (with mise's absolute path if mise isn't on that PATH), then
have the human run `make hooks-install` again: lefthook copies the `rc:` path into the hooks when it
installs them.

- pre-commit: gofmt on staged Go files, `go vet ./...`, `make lint` and `make test` (these four
  only when Go files are staged), a `go mod tidy` check (when `go.mod` or `go.sum` is staged), and
  `gitleaks protect --staged`.
- pre-push: `make lint`, `go test -short -race ./...`, `gitleaks detect`. lefthook skips all three when a
  push to an existing branch leaves no added or edited file: an empty commit, only deletions, or
  commits that cancel out. "No matching push files" means nothing was checked, secrets included.
- Only CI runs: the full suite without `-short`, the coverage floor, the cross-platform build
  matrix, the `security.yml` scanners, weekly `contract-drift.yml` and the live E2E tier
  (`live-e2e.yml`, per release candidate, and nightly when `LIVE_E2E_NIGHTLY` is `on`).

`make ci` (`deps lint test build`) and `make pre-commit` are local bundles. Neither reproduces CI:
both use `-short` tests and neither enforces coverage.

While iterating, run a subset, then the full gate before you commit:

- The package you changed, for example `go test -short ./internal/evaluator/
  ./internal/frameworks/...` (seconds).
- The binary end-to-end tests: `go test -run 'TestBinaryE2E|TestInitCITemplates'
  ./cmd/sigcomply/` (about 20 seconds, most of it building the binary once).
- Everything but the binary and the command layer: `go test -short ./internal/...` (under a
  minute).

## Cloud credentials when running tests

A developer machine can hold ambient cloud credentials: env vars such as `AWS_PROFILE`,
`AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET` or `GOOGLE_APPLICATION_CREDENTIALS`,
AWS profiles in `~/.aws/`, gcloud config in `~/.config/gcloud/`, and the Azure CLI cache in
`~/.azure/`. The cloud SDKs pick these up without being asked.

- `make test`, `make test-full` and `make test-contract` are hermetic: fakes, cassettes and a fake
  cloud. They need no wrapper. The exception is a sandbox that blocks your home folder: a PDF test
  writes a config file there and panics with `config problem`, so run them inside the wrapper.
- `make test-live` (`-tags live`), `-tags record` drivers, and `sigcomply check` with a source that
  needs credentials or a cloud vault call real APIs with whatever credentials they find. Always run
  these inside the wrapper: an empty environment and a throwaway home, so no ambient credential is
  visible.

```sh
eval "$(mise env -s bash)"
S="$(mktemp -d)"
env -i HOME="$S" PATH="$PATH" TMPDIR="${TMPDIR:-/tmp}" \
  GOPATH="$(go env GOPATH)" GOCACHE="$(go env GOCACHE)" GOMODCACHE="$(go env GOMODCACHE)" \
  AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null \
  CLOUDSDK_CONFIG="$S/gcloud" AZURE_CONFIG_DIR="$S/azure" \
  make test-live
```

Replace `make test-live` with the command to run (`./bin/sigcomply check`, `make test`). For a live
or record run, add only the test account's variables to the `env -i` line, for example
`GITHUB_TEST_TOKEN=... GITHUB_TEST_ORG=...`.
Keep `TMPDIR`: without it Go writes to `/tmp`, which an agent sandbox may refuse. Run `make lint`
outside the wrapper: it calls no cloud API, and mise finds the pinned golangci-lint only under your
real home.

## Test layers

The layer table (L0 to L4b, binary end-to-end, cross-repo goldens), where each layer lives and
what runs it are in [11-testing-strategy.md](../architecture/11-testing-strategy.md). Read it
before you pick a layer.

Which tests to add:

- Any logic change: L0/L1 unit tests first (fake API client, deterministic `Now` seam), then a
  happy-path integration test.
- New or changed source plugin: also an L2 conformance test with a scrubbed cassette and an L3
  `contracts/<provider>/<service>` snapshot, in the same change. The checklist is "Testing a
  source plugin (checklist)" in [04-source-plugins.md](../architecture/04-source-plugins.md);
  the harness is described in `internal/sources/sourcetest/README.md`.
- Cloud submission contract (`internal/core/cloud*`, `internal/aggregator/`): the counts-only
  reflection test (`TestSubmissionPayload_StructurallyCountsOnly`) and the golden wire contract
  (`TestCloud_GoldenWireContract`, fixture `internal/aggregator/testdata/cloud_golden.json`)
  stay green. Regenerate with
  `go test ./internal/aggregator/ -run TestCloud_GoldenWireContract -update`, then copy the
  file to the dashboard repo (path in the test's `railsFixtureRelPath`) in the same task. The
  cross-repo byte comparison runs only when the Rails repo is checked out next to this one, so CI
  skips it. `TestBinaryE2E_CloudFullPayloadGoldens` does the same for the payload of a full SOC 2
  and a full ISO 27001 run (`cmd/sigcomply/testdata/cloud-full/`, copied to the dashboard's
  `spec/fixtures/files/contract/cloud_full_<framework>.json`). Any change to a policy's message,
  controls, cadence or content changes these files: regenerate with
  `go test ./cmd/sigcomply/ -run TestBinaryE2E_CloudFullPayloadGoldens -update`, read the diff,
  and copy both files.
- Envelope, canonical JSON, manual record, period, folder or catalog change: regenerate the SPA
  goldens with `-update` (`go test ./internal/sign/ -run TestSPAGoldenEnvelopes -update`,
  `./internal/planner/ -run TestSPAGoldenPeriods`, `./internal/manualcatalog/ -run
  TestCatalogGolden`) and copy them byte for byte to the Evidence SPA in the same task: run
  `npm run check:goldens -- --copy` in the SPA, which copies all three
  (without `-- --copy` it only reports drift). Each folder's README
  (`internal/sign/testdata/spa-golden/`, `internal/planner/testdata/spa-golden/`,
  `internal/manualcatalog/testdata/`) names its SPA destination. A golden that changes without a
  matching SPA change is a contract break.
- Policy, evidence-type schema or evaluator change: `TestPolicyOutcomesGolden`
  (`internal/frameworks/policy_outcomes_test.go`) pins every policy's status, counts and flagged
  resource IDs against the evidence in `internal/frameworks/testdata/policy-outcomes/records.json`.
  Regenerate with `go test ./internal/frameworks/ -run TestPolicyOutcomesGolden -update` and
  read the diff: each changed entry is a verdict that changed. A new policy has no entry and
  fails until you regenerate, and the test also fails unless every policy passes in the
  `compliant` scenario and fails in `noncompliant`, so add records for it. Each record must name
  a source that emits its type, or a `plugin.<name>` source for input no in-tree source
  produces.
- New command, flag, exit code or output: a test in `cmd/sigcomply/` that runs the command and
  checks output and exact exit code, and a binary case (`cmd/sigcomply/e2e_*_test.go`) when the
  behaviour depends on the process (exit code mapping, environment, files written). The binary
  tests pin every policy outcome of their runs in `cmd/sigcomply/testdata/e2e-outcomes/`; after
  an intended verdict change, regenerate with `go test ./cmd/sigcomply/ -run TestBinaryE2E
  -update` and read the diff.
- `init-ci` templates: `TestInitCITemplates_*` (`cmd/sigcomply/init_ci_contract_test.go`) check
  the GitLab `id_tokens` name and audience against the submitter's constants; `TestCIFiles_*` and
  `TestDocs_*` (`cmd/sigcomply/oidc_audience_test.go`) check that no AWS step, AWS token or
  documented trust policy uses the SigComply Cloud audience and that the scheduled role trusts
  only the main branch; the download URL
  against `.goreleaser.yml` and `install.sh`, the `checksums.txt` verification before extraction
  (run for real against a matching and a tampered archive, templates and `examples/`), and that
  the scaffold is one daily `check --scheduled` run plus `check --pr`.
  `TestBinaryE2E_InitCI_GeneratedCommandsRun` runs every `sigcomply` line the workflows contain.
  The E2E repos check the templates' shape too: they generate the customer workflow with the
  released binary's `init-ci`, check job and step names, env and variable keys, the AWS step's
  `with:` and the `id_tokens` names, and run its install and `check --scheduled` steps, with the
  vault in S3 (GitHub) or GCS (GitLab) and a few read-only sources. A renamed or added template
  step, or a changed key set, fails the release gate until their `scripts/customer_workflow.py` is
  updated, so change it there first.
- Published counts: `TestDocFiguresMatchCode` (`internal/manualcatalog/doc_figures_test.go`)
  checks exact substrings in the docs it lists. It matches raw bytes, so a line wrap, `**` or a
  changed dash inside a pinned phrase breaks it. When it fails, update the doc it names.

## Verify in the real product

Verification means building the binary and running the affected command. Run `check` inside the
wrapper in "Cloud credentials when running tests" when the project names a source that needs
credentials or a cloud vault:

```
make build
./bin/sigcomply <command>
```

| Change touches | Run | Check |
|---|---|---|
| a source, policy or the evaluator | `sigcomply check` against a fixture or scratch project (or `make test-live`, [live-e2e.md](live-e2e.md)) | stdout run summary, exit code (0 pass, 1 violations, 2 execution error, 3 config error), vault artifacts under `{framework}/{period_id}/run_*/` |
| the manual-evidence catalog or SPA contract | `sigcomply evidence catalog -o json` | JSON matches `sigcomply-evidence-spa/src/types/catalog.ts` |
| manual evidence due-dates | `sigcomply evidence due` | lists the expected entries; exits 0 whatever it finds, 3 on a config error ([commands](../reference/commands.md#sigcomply-evidence-due)) |
| the auditor read path | `sigcomply report --view <view>` | the view renders from the vault |
| CI scaffolding | `sigcomply init-ci` in a scratch dir | workflow files written as expected |
| cloud payload | `sigcomply check --capture-cloud-payload <file>` | the file holds counts only |
| version or build wiring | `sigcomply version` | version, commit and build time |

No browser is involved here; any machine-specific setup is in `AGENTS.local.md`.

A source-plugin change is checked against real APIs only by the live E2E tier, which runs after
the change is released: per release candidate when `LIVE_E2E` is on, and nightly when
`LIVE_E2E_NIGHTLY` is also on. To check it
before pushing, run `make test-live` with the fixture account's credentials inside the wrapper
([live-e2e.md](live-e2e.md)); that needs the human's credentials. CI-integration changes
(install, OIDC submission, read-back) are checked by the L4b E2E repos, which run the released
binary:
[sigcomply-cli-testing-project-github](https://github.com/SigComply/sigcomply-cli-testing-project-github)
and
[sigcomply-cli-testing-project-gitlab](https://gitlab.com/sigcomply/sigcomply-cli-testing-project-gitlab)
(cloned at `../sigcomply-cli-testing-project-*`). They see a change only after it is released:
the GitHub one through the release gate on the prerelease, then daily on `latest`; the GitLab
one on its daily run.

## Docs routing

| Change type | Agent-internal docs | Customer-facing docs |
|---|---|---|
| New or changed command, flag or output | [recipes.md](./recipes.md) if a procedure changed | `docs/reference/commands.md`, `docs/for-ai-agents.md` and `llms.txt` if their facts change |
| Config key or env var | `docs/architecture/08-project-config.md` if the design changes | `docs/configuration.md`, the guide that uses it |
| Source plugin | [recipes.md](./recipes.md), `docs/architecture/04-source-plugins.md` (matrix and per-plugin table), `docs/architecture/12-multicloud-sources.md`, [live-e2e.md](./live-e2e.md) (allowlists, secrets, sources table) | `docs/reference/sources.md`, `docs/guides/configure-sources.md`, `README.md` if the provider list changes |
| Policy, control mapping or framework | `docs/architecture/03-policy-spec.md` if the DSL changes | `docs/reference/frameworks.md` and every doc `TestDocFiguresMatchCode` names |
| Manual evidence, catalog, fan-out | `docs/architecture/14-manual-evidence.md` | `docs/guides/manual-evidence.md`, `docs/guides/vendor-risk.md`, `docs/guides/isms-clauses.md`, `docs/reference/sources.md` §Manual evidence, `docs/how-it-works.md` and `docs/concepts.md` if they summarise what changed |
| Signing, vault layout, `report` | `docs/architecture/05-vault-layout.md`, `SECURITY.md` (threat model owner) | `docs/guides/verify-evidence.md`, `docs/concepts.md`, `docs/how-it-works.md` |
| Cloud payload, aggregation, OIDC | `docs/architecture/06-aggregation.md`, [auth.md](./auth.md), the AGENTS.md cross-repo table; note the matching Rails change | `docs/guides/cloud-dashboard.md`, `docs/concepts.md`, `docs/how-it-works.md` (the sent/stays table) |
| Cadence, periods, CI scaffolding | `docs/architecture/10-cadence-model.md`, `docs/architecture/09-ci-execution-model.md` | `docs/guides/ci-github.md`, `docs/guides/ci-gitlab.md`, `examples/` |
| Identity roster | `docs/architecture/03-policy-spec.md`, [recipes.md](./recipes.md) | `docs/guides/identity-roster.md` |
| Errors and exit codes | `docs/architecture/09-ci-execution-model.md` §Results and exit codes | `docs/reference/commands.md`, `docs/guides/troubleshooting.md`, `docs/for-ai-agents.md`, `llms.txt` |
| Install, release, packaging | [release.md](./release.md), and this doc if a rule under "What a push to main triggers" changes | `docs/guides/install.md`, `README.md` |
| Architecture or layer change | the owning `docs/architecture/` doc and `ARCHITECTURE.md` | `docs/concepts.md` if the model a user sees changes |
| Test process | `docs/architecture/11-testing-strategy.md`, this doc; [live-e2e.md](./live-e2e.md) for the live tier | `CONTRIBUTING.md` |
| Cassette refresh, `scripts/refresh/`, `scripts/cassettescrub` | [cassette-refresh.md](./cassette-refresh.md), `docs/architecture/11-testing-strategy.md` §4 | |
| A live-tier secret or test account | [live-e2e.md](./live-e2e.md) (variables table, "Test accounts and credentials"), `docs/architecture/11-testing-strategy.md` §7 for a SaaS account; the value itself changes in the GitHub E2E repo's `test-accounts/`, then `accounts.py sync` | |
| Security scanner, Dependabot config | [security-maintenance.md](./security-maintenance.md) | `SECURITY.md` if the reporting or support policy changes |
| Scheduled workflow, monitoring | this doc, "Operations" | |
| Agent workflow or process | AGENTS.md, this doc | `CONTRIBUTING.md` |
| Any user-visible change | | `CHANGELOG.md` under `[Unreleased]` (hand-written; GitHub Release notes are generated separately) |
| New or renamed customer doc | | `docs/README.md`, `llms.txt`, `README.md` doc table |

A purely internal change with no behavioural or architectural surface may need no doc update.
That is the exception you state in the plan, not the default.

Never put counts (plugins, evidence types, policies) in AGENTS.md or this doc. Published policy
and catalog counts live in the docs `TestDocFiguresMatchCode` pins. Source and evidence-type counts
in `04-source-plugins.md` and `12-multicloud-sources.md` are not test-pinned: update them by hand.

## Repo-specific review lenses

The self-review "contracts and invariants" lens checks the diff against every Sacred Invariant and
every item under "Code smells to catch in review" in AGENTS.md. Also check:

- `init-ci` templates and `examples/`: no untrusted `${{ github.event.* }}` interpolated into
  `run:` steps (GitHub Actions injection), pinned action SHAs, least-privilege `permissions`.
- Public repo: no secrets, personal emails, SSH host aliases, local paths or private Rails
  details in committed files, cassettes or fixtures.
- Release impact: the commit type matches the change, and no commit message quotes the skip
  marker by accident.

## Operations

The shared `ops-check` skill looks for problems with this section; `security-maintenance` works
through scanner alerts, dependency updates and vulnerability reports with
[security-maintenance.md](security-maintenance.md).

### Scheduled workflows

A red run is the only alert: no workflow opens an issue, and GitHub emails only the account that
last changed the cron line or re-enabled the workflow. The agent that finds a red run triages it.

| Workflow | Cron (UTC) | A green run proves | When it is red |
|---|---|---|---|
| `security.yml` | Monday 00:00 | the blocking scanners and the fuzz targets pass on `main` | [security-maintenance.md](security-maintenance.md) |
| `contract-drift.yml` | Monday 00:30 | the vendors' published API specs match `contracts/` | [11-testing-strategy.md](../architecture/11-testing-strategy.md) §6 |
| `live-e2e-nightly.yml` | daily 03:00 | the latest release works against the live fixture accounts | [live-e2e.md](live-e2e.md) "When a run fails" |
| `cassette-sweeper.yml` | hourly, at :17 | no expired cassette-refresh resource is left (it costs money) | [cassette-refresh.md](cassette-refresh.md) "If it fails or must stop" |
| `release-gate.yml` in the GitHub E2E repo | see that repo | the customer path works on the latest release, daily and after each SigComply Cloud deploy | that repo's `docs/WORKFLOW.md` "Operations" |
| The GitLab E2E pipeline | see that repo | the same on GitLab CI, with the latest release | that repo's `docs/WORKFLOW.md` "Operations" |

GitHub starts scheduled runs hours late and drops some: expect the daily and weekly runs 3 to 12
hours after the cron time, sometimes more, and the hourly sweeper a few times a day. When to call
one missing: the `ops-check` skill, step 1. `live-e2e-nightly.yml` concludes `skipped` when
`LIVE_E2E` or `LIVE_E2E_NIGHTLY` is not `on`; a skipped run proves nothing.

The hourly sweeper crowds out the weekly runs in a plain list, so group the runs by workflow: newest
scheduled run of each, and how many have run since the last success.

```sh
gh run list --event schedule --limit 300 --json workflowName,conclusion,createdAt,url --jq 'group_by(.workflowName)|map(sort_by(.createdAt)|reverse)|.[]|[.[0].workflowName,.[0].conclusion,.[0].createdAt,((map(.conclusion)|index("success"))//length),.[0].url]|@tsv'
gh run view <id> --log-failed
gh workflow list --all
gh variable list
```

`gh workflow list --all` shows a schedule that GitHub paused after 60 days without repository
activity. Re-enabling it moves its alert emails to the account that does it.

### Releases

```sh
gh release list --limit 5
gh run list --workflow auto-release.yml --limit 5
```

Healthy: the release marked Latest is the one the last releasing push cut, and no newer one is a
prerelease. A successful Auto Release run with no new release was a push with the skip marker. A
newer prerelease is waiting for a gate or failed one: [release.md](release.md) "A release is stuck
as a prerelease". A prerelease older than Latest was superseded; leave it.

### Alerts, dependencies and the gate token

The commands that list alerts and Dependabot pull requests are in the `security-maintenance` skill,
"Find".

- CodeQL, gosec, Trivy, OSV-Scanner and Scorecard findings appear only as code scanning alerts, the
  license check's only in its job log. None of them fails CI.
- Dependabot pull requests are not merged. Their bumps are committed to `main`, then the pull
  request is closed. Never run `make deps-update`: it ignores the age rule and the held Azure SDKs.
  Steps: [security-maintenance.md](security-maintenance.md) "Dependabot pull requests".
- `E2E_GATE_TOKEN` expires. The symptom is a red `E2E Release Gate` job with
  `HTTP 401: Bad credentials`, and a release that stays a prerelease. No command shows the expiry
  date. Ask the owner to replace it, then, with their approval, re-run the failed jobs ([release.md](release.md)
  "Release gates").

### Performance

The repo has no benchmarks and no performance targets. Measure before and after the change, on the
same machine, and report both numbers.

- Wall time of a run: in a scratch folder, `sigcomply init`, remove the `aws.*` sources so only
  `manual.pdf` is left, then run this with the path of the built binary. It exits 1, because no
  manual evidence is on file. It times planning, evaluation, signing and vault writes; collection
  time is mostly the vendor's API and shows only in a live run.

  ```sh
  time <repo>/bin/sigcomply check --no-cloud
  ```

- CPU and memory profile of a package, here every policy through the real planner and evaluator:

  ```sh
  go test -run TestPolicyOutcomesGolden -count=20 -cpuprofile "$TMPDIR/cpu.out" -memprofile "$TMPDIR/mem.out" -o "$TMPDIR/frameworks.test" ./internal/frameworks/
  go tool pprof -top "$TMPDIR/cpu.out"
  go tool pprof -top -sample_index=alloc_space "$TMPDIR/mem.out"
  ```

- For a hot function, write a `Benchmark*` next to its tests and run it with
  `go test -run '^$' -bench . -benchmem <package>`.

## Pre-launch rules

- Maintainers commit and push straight to `main` after the gate and the review skills pass. No
  PRs for internal work. `CONTRIBUTING.md` and `.github/pull_request_template.md` govern
  external pull requests.
- No backward-compatibility code for local state. Cadence state files are recoverable by design
  (loss means the next run is a first run), so write no migrations, backfills or shims for them.
- Cross-repo contracts are the exception: the cloud payload, the catalog export and OIDC claims
  change in lockstep with `../sigcomply/` and `../sigcomply-evidence-spa/`, receiver first.
- Every push to `main` that touches a non-ignored path is a public release. Push only green,
  verified work.
- At public launch, internal work moves to pull requests with review, and this section changes.

## Debugging

1. Reproduce deterministically: a failing unit or contract test, or a replayed scrubbed cassette
   (`make test-contract`).
2. Read the run output. `sigcomply check` prints a fixed text summary; the exit code localizes
   the class (2 execution or policy `error`, 3 config). Vault artifacts under
   `{framework}/{period_id}/run_*/` show what was collected, evaluated and signed.
3. CI failures: `gh run list`, then `gh run view <id> --log-failed`. Reproduce with
   `make pre-commit` then `make test-full`, or `make test-coverage` for a coverage failure.
4. Real-API failures reproduce with the live E2E tests and `LIVE_E2E_OUTPUT_DIR`
   ([live-e2e.md](live-e2e.md)); CI-integration failures reproduce in the E2E repos against the
   released binary.
