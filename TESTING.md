# Testing

- Test layers (L0 to L4b, binary end-to-end, cross-repo goldens), the system tiers from per-push
  to the release gates, cassettes, contract snapshots, live tests and coverage:
  [`docs/architecture/11-testing-strategy.md`](docs/architecture/11-testing-strategy.md).
- Binary end-to-end tests (the built CLI run as a process): `cmd/sigcomply/e2e_*_test.go`, with
  per-policy outcome golden files in `cmd/sigcomply/testdata/e2e-outcomes/`.
- Live end-to-end tests (the released binary against real AWS, GCP, Azure and SaaS accounts,
  per release candidate, and nightly when switched on): `cmd/sigcomply/live_e2e_test.go`, set up and triaged in
  [`docs/claude/live-e2e.md`](docs/claude/live-e2e.md).
- Goldens (policy outcomes, and the files other repos copy byte for byte), how to regenerate each and
  where its copy goes: [`docs/claude/development-workflow.md`](docs/claude/development-workflow.md)
  "Test layers".
- Which commands use the ambient cloud credentials of a developer machine, and the `env -i` wrapper
  to run those in: [`docs/claude/development-workflow.md`](docs/claude/development-workflow.md)
  "Cloud credentials when running tests".
- Make targets, the per-commit gate and what CI runs:
  [`docs/claude/development-workflow.md`](docs/claude/development-workflow.md).
- Setting up and running the tests as a contributor: [`CONTRIBUTING.md`](CONTRIBUTING.md).
- The source-plugin test harness: [`internal/sources/sourcetest/README.md`](internal/sources/sourcetest/README.md).
