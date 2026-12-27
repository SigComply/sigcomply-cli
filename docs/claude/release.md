# Releases

Read this before you change a release workflow, when a release run is red, or when a published
release is bad. What a push must contain to cut a release, how the version bump is chosen and how
the skip marker works are in [development-workflow.md](development-workflow.md) "What a push to main
triggers".

## The pipeline

`auto-release.yml` calls `test.yml` and waits for it, then runs `auto-release-pipeline.yml`:

1. Picks the version from the commit subjects since the last final tag. Prerelease tags such as
   `v1.2.3-rc.1` are skipped.
2. Builds with GoReleaser (pinned version, no module cache) from a local tag and attests build
   provenance (`actions/attest-build-provenance`). Only then does it push the tag and publish
   the GitHub Release, as a prerelease, with notes from `gh release create --generate-notes`
   (`scripts/publish-release.sh`). A failed build leaves no tag.
3. Installs the prerelease on Linux and macOS with `install.sh` and
   `SIGCOMPLY_REQUIRE_PROVENANCE=1` (the `verify` job), so a release whose checksum or build
   provenance does not verify is never promoted. The `verify-windows` job does the same on
   Windows in Git Bash. No job needs it: a Windows failure turns the run red but does not stop
   promotion, so read its result before you call a release done.
4. Promotes the prerelease to latest (`release-promote.yml`) after the release gates.

A re-run is safe. When HEAD already carries a final tag it resumes that version instead of bumping
again, a tag already on origin is not pushed twice (one at another commit fails the run), and an
existing release only gets the assets it lacks.

Customers, `install.sh` with `latest`, and the E2E repos' scheduled runs see a release only after it
is promoted. `go install ...@latest` sees the tag as soon as it is pushed.

## Release gates

The two gates run in parallel. Each runs only when its repository variable is `on`; a gate that is
off is skipped, and promotion prints a warning that the release was not checked by it. A failed gate
turns the release run (Auto Release or Release) red and the release stays a prerelease.

- `RELEASE_GATE`: dispatches `release-gate.yml` on the GitHub E2E repo's `main` for that exact tag
  and waits for it: up to 10 minutes for the gate run to appear, then up to 60 minutes for it to
  finish. A cancelled gate run is dispatched once more (the job is capped at 150 minutes for both
  attempts). A failed or timed-out run, a second cancel, or a missing or expired `E2E_GATE_TOKEN`
  secret fails the `E2E Release Gate` job (an expired one with `HTTP 401: Bad credentials`).
- `LIVE_E2E`: runs `live-e2e.yml` for the tag, the released binary against the live fixture
  accounts in the protected `live-e2e` environment. Per-provider switches, setup and triage:
  [live-e2e.md](live-e2e.md).

`E2E_GATE_TOKEN` is a repository secret of this repo: a fine-grained token with Actions read and
write on the GitHub E2E repo only. The dashboard repo has its own under the same name, so replacing
one does not replace the other. After the owner replaces it, ask them to approve re-running the
failed jobs of the release run.

## Provenance identity

The attestation bundle ships as the asset `sigcomply_<version>_provenance.sigstore.json`.
`install.sh` and the `init-ci` templates verify against it, and the E2E repos fetch the same
attestation online. All pin a certificate identity that names `auto-release-pipeline.yml` and
`release.yml`. Renaming either workflow, or moving the build to another workflow, breaks every
verifier: change `PROVENANCE_IDENTITY` in `scripts/install.sh`, the templates,
`docs/guides/install.md` and the E2E repos together.

## One release at a time

The release job (not the tests) holds `concurrency: release`, shared with `release.yml`, from
version bump to promotion. A red test run or a skip-marker push never enters the group. GitHub keeps
one running and one pending run per group and cancels the pending one when a third arrives, whatever
`cancel-in-progress` says.

- A cancelled pending auto-release loses nothing: the newer run releases a later commit of `main`,
  and its bump reads every commit since the last final tag.
- A cancelled pending `release.yml` dispatch must be dispatched again.

## Release by hand

- A release that was skipped or path-ignored: `workflow_dispatch` on `auto-release.yml`.
- An explicit version: `workflow_dispatch` on `release.yml` with `version`. It calls `test.yml` first
  and builds only when the suite passes on the dispatched commit. Unlike `auto-release.yml` it holds
  the `release` group for the whole run, tests included. A version with a suffix (`v1.2.3-rc.1`)
  stays a prerelease; any other goes through the same `verify` job, gates and promotion. It tags only
  after the build, and refuses a tag that already exists at another commit. To re-release an
  existing tag, dispatch it with the tag as the ref.

Both workflows release only from `refs/heads/main` or a `refs/tags/v*` ref: a dispatch from any other
branch skips every job that builds, signs, tags, publishes or promotes.
`scripts/release_workflows_test.go` fails when a privileged release job loses that guard, a promote
job stops needing the verified install, or a job starts needing `verify-windows`.

## A release is stuck as a prerelease

A gate is red or was cancelled.

1. Open the failed gate: the E2E gate run linked in the job's summary, or the failed `Live E2E`
   job ([live-e2e.md](live-e2e.md) "When a run fails"). Find the cause.
2. If the cause was outside the release (a flaky vendor, a cancelled or broken E2E run), use
   "Re-run failed jobs" on the release run, after the human approves: the gate writes to
   production. The gate's correlation ID includes the run attempt, so the re-run dispatches a
   fresh gate run for the same tag.
3. If the release itself is wrong, fix forward: fix the cause and push. The next release is gated
   again, and the bad one stays a prerelease.
4. Promote by hand with `gh release edit <tag> --prerelease=false --latest` only when every gate
   that is on passed for that exact tag outside the release run (for example, a manual dispatch
   of `release-gate.yml` with that `cli_version`, or of `live-e2e.yml` with that `tag`). Link
   those runs where you report the release. Never promote by hand without them.

## A bad release is already Latest

1. Reproduce the defect with the released binary and name the affected versions. If it can put an
   identifier into the cloud payload, break signing or verification, or expose a credential, tell the
   owner before anything else.
2. Fix forward by default: fix the cause and push. The next version is higher and takes over Latest
   once its gates pass.
3. If customers should not install the bad version while you fix it, **ask the owner to approve**
   moving Latest back to the last good release. With approval, run these in order:

   ```sh
   gh release edit <last good tag> --latest
   gh release edit <bad tag> --prerelease
   gh api repos/SigComply/sigcomply-cli/releases/latest --jq .tag_name
   ```

   The last command must print the good tag.
4. Until the fix is pushed, don't re-run the bad version's release run, and don't dispatch
   `auto-release.yml` or `release.yml` at that commit or tag. Each one resumes the existing tag, and
   its promote job would make that version Latest again. After the fix is pushed, never re-run the
   bad version's run or dispatch its tag.
5. If the bad release changed the manual catalog, the Evidence SPA has to be redeployed: its deploy
   builds the forms from the latest release. Do that in the SPA's repo.
6. Add the defect and the fix to `CHANGELOG.md` under `[Unreleased]`. For a vulnerability, follow
   [security-maintenance.md](security-maintenance.md) "Private vulnerability reports" first: the
   changelog is public.

Moving Latest back reaches only installs that resolve `latest`. Workflows from `init-ci` pin the
version that generated them, and `go install ...@latest` picks the highest tag, so both keep the bad
version until the fixed one is out and the pin is changed.

Never delete or move a published tag, and never replace a release asset: checksums, provenance and
pinned installs depend on them, and the version bump counts from the last final tag.
