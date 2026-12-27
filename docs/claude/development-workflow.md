# Workflow: sigcomply-cli

This file binds the shared `task-workflow` skill (`.claude/skills/task-workflow/SKILL.md`) to the
CLI repo. Read it with [AGENTS.md](../../AGENTS.md) before step 1 of any task.

The CLI is a binary, not a service. There is no web UI, no deploy, no database and no error
tracker. Don't import those assumptions from the Rails dashboard repo.

## What a push to main triggers

- `test.yml` on every push: fixture scan, full suite with `-race` and the coverage floor
  (`COVERAGE_THRESHOLD` in `test.yml`), a lint job (actionlint over the workflows, shellcheck
  `-S warning` over every committed `*.sh`, golangci-lint), and a cross-platform build matrix.
  Both release workflows call `test.yml`, so a red lint job blocks the release. On a
  push that also releases, it runs twice (directly and through `auto-release.yml`). On a
  docs-only push it still runs, so `TestDocFiguresMatchCode` gates docs pushes.
- `security.yml` on every push, every pull request and weekly: dependency, code, secret and
  workflow scanners, and fuzzing. It does not gate the release (only `test.yml` does), but a red
  job is fixed like a red test. Blocking: `go mod verify`, the `go mod tidy` check, govulncheck
  (a vulnerability the code reaches), gitleaks over the full history, Semgrep, zizmor and the
  fuzz job. CodeQL, gosec, Trivy, OSV-Scanner, Scorecard and the license check upload SARIF or
  print and do not fail (`continue-on-error`, `|| true`), so for them a green run does not mean
  no findings.
  - Semgrep red: fix the code, or suppress one false positive on its line with
    `// nosemgrep: <rule-id> -- <reason>`. A file that cannot carry a comment (JSON test data)
    goes into the `--exclude` list in the Semgrep step by exact path, with the reason in the
    comment above it. Never exclude a directory.
  - zizmor red (it audits the workflows and `dependabot.yml`): fix the workflow. A finding
    accepted on purpose goes in `.github/zizmor.yml` or an inline `# zizmor: ignore[...]` with
    the reason.
  - Fuzz red (pushes to main and weekly, not pull requests): each target in the job's matrix
    runs for two minutes. A target missing from its package fails the job, so a renamed target
    must be renamed in the matrix too. A crasher is uploaded as the artifact
    `fuzz-crashers-<target>`; to reproduce, download it with
    `gh run download <run-id> -n fuzz-crashers-<target> -D <package>/testdata/fuzz/<target>/`,
    then run `go test -run '<target>/<file>' <package>`. Fix the bug and commit the crasher
    file: under `testdata/fuzz/` it runs as a regression case in every `go test`.
  - govulncheck red: upgrade the module (or the Go toolchain in `go.mod` and `mise.toml`, for a
    standard-library finding). The fix may be under 7 days old: the age rule in the
    `review-security` skill. Never make the step warn-only again.
  - gitleaks red: a real secret must be revoked first, then removed. A false positive gets an
    inline `gitleaks:allow` comment; one already pushed gets its fingerprint (`commit:file:rule:line`,
    from `gitleaks detect --report-path`) in `.gitleaksignore` with a comment. Never widen the
    `paths` allowlist in `.gitleaks.toml`.
- `auto-release.yml`, unless every file changed in the push matches its `paths-ignore`: root
  `*.md`, `docs/**`, `.claude/**`, `.vale/**`, `.vale.ini`, `LICENSE`, `.gitignore`,
  `.github/workflows/docs-lint.yml`. It calls `test.yml` and waits for it, then, unless the head
  commit carries the skip marker, runs `auto-release-pipeline.yml`:
  1. Reads the subjects (not bodies) of every commit since the last final tag (prerelease tags
     such as `v1.2.3-rc.1` are skipped). `<type>!:`, or the words "breaking change" anywhere in
     a subject in any case, means major. So `fix: handle breaking changes in Okta API` is a
     major bump. A `feat` subject means minor, anything else means patch. Commits from earlier
     doc-only pushes count toward the next release, so a docs subject containing "breaking
     change" makes the next code release major.
  2. Builds with GoReleaser (pinned version, no module cache) from a local tag and attests build
     provenance (`actions/attest-build-provenance`). Only then does it push the tag and publish
     the GitHub Release, as a prerelease, with notes from `gh release create --generate-notes`
     (`scripts/publish-release.sh`). The attestation bundle ships as the asset
     `sigcomply_<version>_provenance.sigstore.json`; `install.sh` and the `init-ci` templates
     verify against it, and the E2E repos fetch the same attestation online; all pin a
     certificate identity that names
     `auto-release-pipeline.yml` and `release.yml`. Renaming either workflow, or moving the build
     to another workflow, breaks every verifier: change `PROVENANCE_IDENTITY` in
     `scripts/install.sh`, the templates, `docs/guides/install.md` and the E2E repos together. A failed build leaves
     no tag. A re-run is safe: when HEAD already carries a final tag it resumes that version
     instead of bumping again, a tag already on origin is not pushed twice (one at another commit
     fails the run), and an existing release only gets the assets it lacks.
  3. Installs the prerelease on Linux and macOS with `install.sh` and
     `SIGCOMPLY_REQUIRE_PROVENANCE=1` (the `verify` job), so a release whose checksum or build
     provenance does not verify is never promoted. The `verify-windows` job does the same on
     Windows in Git Bash. No job needs it: a Windows failure turns the run red but does not stop
     promotion, so read its result before you call a release done.
  4. Promotes the prerelease to latest (`release-promote.yml`) after two gates, which run in
     parallel. Each runs only when its repository variable is `on`; a gate that is off is
     skipped, and promotion prints a warning that the release was not checked by it. A failed
     gate turns the release run (Auto Release or Release) red and the release stays a
     prerelease.
     - `RELEASE_GATE`: dispatches `release-gate.yml` on the GitHub E2E repo's `main` for that
       exact tag and waits for it: up to 10 minutes for the gate run to appear, then up to 60 minutes for
       it to finish. A cancelled gate run is dispatched once more (the job is capped at 150
       minutes for both attempts). A failed or timed-out run, a second cancel, or a missing or
       expired `E2E_GATE_TOKEN` secret fails the `E2E Release Gate` job (an expired one with
       `HTTP 401: Bad credentials`). It is a repository secret of this repo: a fine-grained token
       with Actions read and write on the GitHub E2E repo only. The dashboard repo has its own
       under the same name, so replacing one does not replace the other. After the owner replaces
       it, re-run the failed jobs of the release run. A harness change must be on the E2E
       repo's `main` before the CLI push that relies on it.
     - `LIVE_E2E`: runs `live-e2e.yml` for the tag, the released binary against the live fixture
       accounts in the protected `live-e2e` environment. `LIVE_E2E_AZURE` or `LIVE_E2E_SAAS` set
       to `off` skips that provider (`LIVE_E2E_ENTRA` only Entra within SaaS), and promote warns
       about it. Setup, variables and triage:
       [live-e2e.md](live-e2e.md).

  Releases run one at a time: the release job (not the tests) holds `concurrency: release`,
  shared with `release.yml`, from version bump to promotion. A red test run or a skip-marker push
  never enters the group. GitHub keeps one running and one pending run per group and cancels the
  pending one when a third arrives, whatever `cancel-in-progress` says. A cancelled pending
  auto-release loses nothing: the newer run releases a later commit of `main`, and its bump reads
  every commit since the last final tag. A cancelled pending `release.yml` dispatch must be
  dispatched again. Customers,
  `install.sh` with `latest`, and the E2E repos' scheduled runs see a release only after it is
  promoted. `go install ...@latest` sees the tag as soon as it is pushed.
- `docs-lint.yml` runs Vale on the customer-facing Markdown the push changed (`README.md`,
  `SECURITY.md`, `CONTRIBUTING.md` and `docs/**/*.md` except `docs/claude/**` and
  `docs/architecture/**`; every customer doc when `.vale.ini`, `.vale/**` or the workflow itself
  changes) and fails on error-level alerts.
- `live-e2e-nightly.yml` runs the live E2E tier on `releases/latest` every night only when
  `LIVE_E2E` and `LIVE_E2E_NIGHTLY` are both `on` (off by default); a failure turns the run red.
  The GitHub E2E repo's `release-gate.yml` tests each release candidate when its gate is on, runs daily on `releases/latest`, and runs on `latest` after
  each SigComply Cloud production deploy. The GitLab E2E repo runs daily and resolves the latest
  release at run time.

Doc paths that are not path-ignored, so a push that changes only them still cuts a (patch)
release:

- Markdown outside the repo root and `docs/`: `internal/sources/sourcetest/README.md`,
  `contracts/README.md` and any other nested `*.md` (`*.md` matches root files only).
- `llms.txt`, `examples/**`, `cmd/sigcomply/templates/**`.
- `.github/pull_request_template.md`, `.github/ISSUE_TEMPLATE/*`, `.github/dependabot.yml`.

Batch edits to these with a code change, or accept the patch release.

The commit type sets the release. Pick `feat` only for a user-visible capability.

To push without releasing, put the skip marker (`[skip release]`, or a `chore(release)` subject)
in the head commit's message deliberately, and only then. The job matches it anywhere in the head
commit's full message, so never quote it in a body by accident. A release that was skipped or
path-ignored can be cut by hand with `workflow_dispatch` on `auto-release.yml`. `release.yml` is a
separate manual release that takes an explicit version. Its `verify` job runs `install.sh` with
`SIGCOMPLY_REQUIRE_PROVENANCE=1`, and promotion waits for it, so a release whose provenance does
not verify turns the run red and stays a prerelease. Its `verify-windows` job, as in the
pipeline, gates nothing. Both release workflows release only from
`refs/heads/main` or a `refs/tags/v*` ref: a dispatch from any other branch skips every job that
builds, signs, tags, publishes or promotes. `scripts/release_workflows_test.go` fails when a
privileged release job loses that guard, a promote job stops needing the verified install, or a
job starts needing `verify-windows`.
`release.yml` calls `test.yml` first and builds only
when the suite passes on the dispatched commit; unlike `auto-release.yml` it holds the `release`
group for the whole run, tests included. A version with a suffix (`v1.2.3-rc.1`)
stays a prerelease, any other goes through the same gate and promotion. It also tags only after
the build, and refuses a tag that already exists at another commit; to re-release an existing tag,
dispatch it with the tag as the ref.

A release stuck as a prerelease (a gate red or cancelled):

1. Open the failed gate: the E2E gate run linked in the job's summary, or the failed `Live E2E`
   job ([live-e2e.md](live-e2e.md) "When a run fails"). Find the cause.
2. If the cause was outside the release (a flaky vendor, a cancelled or broken E2E run), use
   "Re-run failed jobs" on the release run. The gate's correlation ID includes the run attempt,
   so the re-run dispatches a fresh gate run for the same tag.
3. If the release itself is wrong, fix forward: fix the cause and push. The next release is gated
   again, and the bad one stays a prerelease.
4. Promote by hand with `gh release edit <tag> --prerelease=false --latest` only when every gate
   that is on passed for that exact tag outside the release run (for example, a manual dispatch
   of `release-gate.yml` with that `cli_version`, or of `live-e2e.yml` with that `tag`). Link
   those runs where you report the release. Never promote by hand without them.

After pushing, watch the runs: `gh run list --branch main`, then `gh run watch <id>`. A red
`main` is fixed before anything else.

## Gate: run before every commit

```
make test && make lint
```

Add, when the change calls for it:

| Change | Also run |
|---|---|
| `sigcomply build`, `plugin/`, or anything the heavy tests cover | `make test-full` |
| Source plugin, cassette, or `contracts/` | `make test-contract` and `make check-fixtures` |
| Coverage-sensitive change (new package, large deletion of tests) | `make test-coverage` and compare the total with `COVERAGE_THRESHOLD` in `test.yml` (CI enforces it, make does not) |
| `.github/workflows/*` | `actionlint` (1.7.12, the version the lint job pins; install it yourself, it is not in `mise.toml`) |
| `*.sh` | `git ls-files -z '*.sh' \| xargs -0 shellcheck -S warning` (shellcheck 0.11.0, the version the lint job pins) |
| `go.mod` / `go.sum` | `go mod tidy` and commit the result |
| `mise.toml` | `mise lock --platform linux-x64,macos-arm64` and commit `mise.lock` (versions stay exact) |
| `.github/workflows/*`, `.github/dependabot.yml` | `zizmor .` (1.31.1, the version `security.yml` runs; `mise exec zizmor@1.31.1 -- zizmor .`): no new findings |
| Customer-facing Markdown | `vale --minAlertLevel=error <files>` (Vale is pinned in `mise.toml`) |

Lefthook (`lefthook.yml`, installed by `make hooks-install`) is a backstop, not the gate. Run the
gate yourself and read the output before you commit.

- pre-commit: gofmt on staged Go files, `go vet ./...`, `make lint` and `make test` (these four
  only when Go files are staged), a `go mod tidy` check (when `go.mod` or `go.sum` is staged), and
  `gitleaks protect --staged`.
- pre-push: `make lint`, `go test -short -race ./...`, `gitleaks detect`.
- Only CI runs: the full suite without `-short`, the coverage floor, the cross-platform build
  matrix, the `security.yml` scanners, weekly `contract-drift.yml` and the live E2E tier
  (`live-e2e.yml`, per release candidate, and nightly when `LIVE_E2E_NIGHTLY` is `on`).

`make ci` (`deps lint test build`) and `make pre-commit` are local bundles. Neither reproduces CI:
both use `-short` tests and neither enforces coverage.

While iterating, run a subset inside the wrapper in "Cloud credentials when running tests", then
the full gate before you commit:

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

- Unit, contract and binary E2E tests (`make test`, `make test-full`, `make test-contract`) are
  hermetic: fakes, cassettes and a fake cloud.
- `make test-live` (`-tags live`), `-tags record` drivers, and a manual `sigcomply check` with a
  cloud source or a cloud vault call real APIs with whatever credentials they find.

Run the CLI and the tests with an empty environment and a throwaway home, so no ambient
credential is visible:

```sh
S="$(mktemp -d)"
env -i HOME="$S" PATH="$PATH" \
  GOPATH="$(go env GOPATH)" GOCACHE="$(go env GOCACHE)" GOMODCACHE="$(go env GOMODCACHE)" \
  AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null \
  CLOUDSDK_CONFIG="$S/gcloud" AZURE_CONFIG_DIR="$S/azure" \
  make test
```

Replace `make test` with the command to run (`./bin/sigcomply check`, `make test-live`). For a
live or record run, add only the test account's variables to the `env -i` line, for example
`GITHUB_TEST_TOKEN=... GITHUB_TEST_ORG=...`. Run `make lint` outside the wrapper: it calls no
cloud API, and mise finds the pinned golangci-lint only under your real home.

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
  `npm run check:goldens -- --copy` in the SPA, which copies all three. Each folder's README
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
- Published counts: `TestDocFiguresMatchCode` (`internal/manualcatalog/doc_figures_test.go`)
  checks exact substrings in the docs it lists. It matches raw bytes, so a line wrap, `**` or a
  changed dash inside a pinned phrase breaks it. When it fails, update the doc it names.

## Verify in the real product

Verification means building the binary and running the affected command. Run it inside the
wrapper in "Cloud credentials when running tests":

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
| Install, release, packaging | this doc | `docs/guides/install.md`, `README.md` |
| Architecture or layer change | the owning `docs/architecture/` doc and `ARCHITECTURE.md` | `docs/concepts.md` if the model a user sees changes |
| Test process | `docs/architecture/11-testing-strategy.md`, this doc; [live-e2e.md](./live-e2e.md) for the live tier | `CONTRIBUTING.md` |
| Cassette refresh, `scripts/refresh/`, `scripts/cassettescrub` | [cassette-refresh.md](./cassette-refresh.md), `docs/architecture/11-testing-strategy.md` §4 | |
| A live-tier secret or test account | [live-e2e.md](./live-e2e.md) (variables table, "Test accounts and credentials"), `docs/architecture/11-testing-strategy.md` §7 for a SaaS account; the value itself changes in the GitHub E2E repo's `test-accounts/`, then `accounts.py sync` | |
| Agent workflow or process | AGENTS.md, this doc | `CONTRIBUTING.md` |
| Any user-visible change | | `CHANGELOG.md` under `[Unreleased]` (hand-written; GitHub Release notes are generated separately) |
| New or renamed customer doc | | `docs/README.md`, `llms.txt`, `README.md` doc table |

A purely internal change with no behavioural or architectural surface may need no doc update.
That is the exception you state in the plan, not the default.

Never put counts (plugins, evidence types, policies) in AGENTS.md or this doc. Published policy
and catalog counts live in the docs `TestDocFiguresMatchCode` pins. Source and evidence-type counts
in `04-source-plugins.md` and `12-multicloud-sources.md` are not test-pinned: update them by hand.

## Repo-specific review lenses

The self-review "contracts and invariants" lens checks every Sacred Invariant in AGENTS.md
against the diff, and also:

- Aggregation boundary: nothing new on `SubmissionPayload` can carry an identifier; the
  reflection test and golden contract still pass; the dashboard's runs API allow-lists every field.
- Evidence flows: no third flow and no evidence sub-types in the evaluator; `validatePDF` stays
  stdlib byte checks.
- Signing: per-file ephemeral keys, signatures over canonical JSON, the run manifest still
  covers every file the run writes.
- Evidence-type contracts: no source IDs in policies, no policy IDs in plugins, schemas
  satisfiable by every plausible source.
- Cadence: manual folders keyed by the entry's cadence; every run artifact keyed by the run's
  period.
- Manual catalog export: shape still matches `sigcomply-evidence-spa/src/types/catalog.ts` and
  stays config-independent.
- `init-ci` templates and `examples/`: no untrusted `${{ github.event.* }}` interpolated into
  `run:` steps (GitHub Actions injection), pinned action SHAs, least-privilege `permissions`.
- Public repo: no secrets, personal emails, SSH host aliases, local paths or private Rails
  details in committed files, cassettes or fixtures.
- Release impact: the commit type matches the change, and no commit message quotes the skip
  marker by accident.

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
