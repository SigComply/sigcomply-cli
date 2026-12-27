# Security maintenance

What the shared `security-maintenance` skill needs to know about this repo: which scanners fail CI,
what to do about each red job, and how dependency updates and vulnerability reports are handled. The
commands that list open alerts, pull requests and reports are in that skill, "Find".

## Which scanners fail CI

All are jobs of `security.yml`.

| Fails the job | Never fails; read its findings yourself |
|---|---|
| `go mod verify` and the `go mod tidy` check | CodeQL (code scanning) |
| govulncheck, for a vulnerability the code reaches | gosec, high severity only (code scanning) |
| gitleaks over the full history, and TruffleHog for verified secrets | Trivy (code scanning) |
| Semgrep | OSV-Scanner (code scanning) |
| zizmor | Scorecard (code scanning) |
| Fuzz (pushes to `main` and weekly, not pull requests) | License check (job log) |
| Dependency Review (pull requests only; high severity or a denied licence) | |

A CodeQL finding does not fail its job, but a broken build or analysis does. Code scanning can also
list a Semgrep finding that is suppressed in the code; check the line before you act on it.

## When a job is red

- Semgrep: fix the code, or suppress one false positive on its line with
  `// nosemgrep: <rule-id> -- <reason>`. A file that cannot carry a comment (JSON test data)
  goes into the `--exclude` list in the Semgrep step by exact path, with the reason in the
  comment above it. Never exclude a directory.
- zizmor (it audits the workflows and `dependabot.yml`): reproduce it with the zizmor command in
  [development-workflow.md](development-workflow.md), then fix the workflow. A finding accepted on
  purpose goes in `.github/zizmor.yml` or an inline `# zizmor: ignore[...]` with the reason.
- Fuzz: each target in the job's matrix runs for two minutes. A target missing from its package
  fails the job, so a renamed target must be renamed in the matrix too. A crasher is uploaded as
  the artifact `fuzz-crashers-<target>`. Download it and reproduce:

  ```sh
  gh run download <run-id> -n fuzz-crashers-<target> -D <package>/testdata/fuzz/<target>/
  go test -run '<target>/<file>' <package>
  ```

  Fix the bug and commit the crasher file: under `testdata/fuzz/` it runs as a regression case in
  every `go test`.
- govulncheck: upgrade the module (or the Go toolchain in `go.mod` and `mise.toml`, for a
  standard-library finding). The fix may be under 7 days old: the age rule in the
  `review-security` skill. Never make the step warn-only.
- gitleaks: a real secret must be revoked first, then removed. A false positive gets an inline
  `gitleaks:allow` comment; one already pushed gets its fingerprint (`commit:file:rule:line`,
  from `gitleaks detect --report-path`) in `.gitleaksignore` with a comment. Never widen the
  `paths` allowlist in `.gitleaks.toml`.

## Dependabot pull requests

Dependabot proposes Go module and GitHub Actions updates weekly, each version at least 7 days old
(30 for a major Go module version). Maintainers push to `main`, so the pull requests are not merged:

1. Read the checks of each: `gh pr checks <number>`.
2. For a red one, find out why before taking the bump. A cloud SDK can move its default API version
   in a minor release, and the recorded cassette then no longer matches the request.
3. Apply the proposed versions on `main` through the normal workflow, one commit for the modules
   (`deps:`) and one for the actions (`ci:`). For a module: `go get <module>@<version>`, then
   `go mod tidy`. For an action: change the commit SHA and its version comment everywhere it is used,
   `cmd/sigcomply/templates/` and `examples/` included.
4. Run the gate, `make test-contract` and `make security-deps`. Both commits cut a release: `go.mod`,
   every workflow except `docs-lint.yml`, the templates and `examples/` all count.
5. After the push, comment `Included in <sha> on main.` on each covered pull request that
   Dependabot has not closed itself, and close it.

Traps:

- Never run `make deps-update`. It runs `go get -u ./...`, which moves every module to its newest
  version, ignoring the 7-day age rule and the modules held below. Upgrade named modules only.
- Three Azure SDKs are held at the API version their cassettes were recorded at:
  `armcontainerservice`, `armstorage` and `armrecoveryservicesbackup`. The `ignore` list in
  `.github/dependabot.yml` has the versions and the reason. To move one, re-record its cassette live
  ([cassette-refresh.md](cassette-refresh.md), or its `record` driver), then bump the module, then
  drop its `ignore` entry. Never edit the API version in a cassette by hand. A vulnerability in a held
  module is a stop-and-ask if the fix moves the API version.
- `github.com/gobwas/glob` is held because OPA needs the older API.

## Private vulnerability reports

Follow the skill's "A privately reported vulnerability". In this repo:

- `SECURITY.md` promises an acknowledgement within 48 hours and defines the scope. The owner replies.
- `CHANGELOG.md`, commit messages and workflow logs are public. Keep the details out of them until
  the owner publishes the advisory.
- A push to `main` publishes the fix, and the release follows once the gates pass. Agree
  the timing with the owner first, then ship as in [release.md](release.md).
