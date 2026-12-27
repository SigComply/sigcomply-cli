# 11. Testing strategy

How the CLI tests itself, and in particular its vendor API integrations. This doc owns the test
layer table; `TESTING.md` and `CONTRIBUTING.md` link here. How tests fit into a task (tests first,
the gate, exercising the built binary) is in
[../claude/development-workflow.md](../claude/development-workflow.md).

## 1. Regression tests and drift detectors

Every test is one of two kinds:

- A **regression test** checks the code against a frozen contract (a fake, a cassette, a spec
  snapshot). It is fast and free, and blind to vendor API changes: if the vendor moves, the frozen
  contract does not.
- A **drift detector** checks the frozen contract against reality. Only drift detectors catch an
  upstream change.

Rule: a green per-change suite must be backed by a scheduled drift detector that is allowed to
fail loudly. Behaviour drift (L4a) is checked per release candidate; its nightly run is opt-in.
While that is off, only L3 and the E2E repos' daily runs watch the vendors between releases.

## 2. Test layers

| Layer | Checks | Catches a vendor change? | Runs | Where | Command |
|---|---|---|---|---|---|
| L0 invariants | structural and privacy guarantees, such as no freeform field on the cloud wire type (`internal/core/cloud_test.go`) | n/a | every push | CLI | `make test` |
| L1 mapping unit | fake API response to `EvidenceRecord`; fields populated; deterministic | No | every push | CLI | `make test` |
| L2 contract | cassette replayed through the real SDK deserializer; cassette and fixtures validated against the vendor's published spec | Only on re-record or snapshot refresh | every push | CLI | `make test-contract` |
| L3 spec-diff drift | the vendor's machine-readable API model, diffed against `contracts/` | Yes, shape changes | weekly (`contract-drift.yml`, Monday 00:30 UTC) | CLI | `make contracts-diff` |
| L4a live | real calls with the released binary and the per-source live tests, `//go:build live`: AWS, GCP and Azure sources against permanent fixture accounts with the vault on S3, GCS and Azure Blob read back and verified, and the SaaS sources against free accounts ([live-e2e.md](../claude/live-e2e.md)) | Yes, including behaviour | per release candidate (`release-promote.yml`) when `LIVE_E2E` is `on`, and by hand; nightly (`live-e2e-nightly.yml`) only when `LIVE_E2E_NIGHTLY` is also `on` (off by default) | CLI | `make test-live` |
| Binary E2E | the built binary as a process (`cmd/sigcomply/e2e_*_test.go`): exact exit codes 0/1/2/3, vault tree, manifest and envelope signatures, the cloud submission (fake OIDC endpoint and cloud), `check` for SOC 2 and ISO 27001, `report` on the vault `check` wrote (including a tampered file), `--scheduled` state carried through a local vault and through an S3 vault with the manual evidence in the same bucket (the `internal/storagetest` fake, reached through `endpoint`), `--pr`, `evidence due`, `evidence catalog`, `init` followed by `check` (exit 3 naming the missing AWS credentials), `init-ci` and every command its workflows run. Every policy's outcome is pinned in `cmd/sigcomply/testdata/e2e-outcomes/` (regenerate with `-update`). The only automated source is GitHub, replaying its committed cassette from a local server through `base_url`; sources with no endpoint override stay in-process | No | every push | CLI | `make test` |
| Policy outcomes | every shipped policy of every framework, planned by the real planner for a project that configures every fixture source and run through the real evaluator against one committed evidence fixture in three scenarios (compliant, noncompliant, sparse). Every policy must pass in compliant and fail in noncompliant; the status, resource counts and flagged resource IDs per policy are pinned in a golden (`internal/frameworks/policy_outcomes_test.go`). A policy with no golden entry fails. A companion static check fails when a clause reads a field that no evidence type its slot accepts declares (`clause_fields_test.go`) | n/a | every push | CLI | `make test` |
| Cross-repo goldens | committed fixtures the other repos copy byte for byte: the run payload (Rails), the payloads of a full SOC 2 and a full ISO 27001 run that the binary captures (`cmd/sigcomply/testdata/cloud-full/`, Rails), envelope vectors, the period and folder table, the manual catalogs (Evidence SPA). Regenerated with `-update`; a stale golden fails the test | n/a | every push | CLI | `make test` |
| L4b integration E2E | the released binary on a real CI platform, run the way a customer runs it: the workflow `init-ci` generates (shape checked, its install and `check --scheduled` steps executed), the vault in the customer's storage (S3 from GitHub Actions, GCS from GitLab CI, keyless OIDC), four read-only sources from that cloud, a manual-evidence PDF (rendered by the SPA on GitHub), which `check` reads from the same bucket, the form links `check` prints (GitHub), `report --view integrity` against the remote vault, envelope verification with the SPA's verifier, submission to SigComply Cloud with the platform's OIDC token, and read-back of counts and provenance. Asserts no policy errored and the sources wrote evidence; it judges no source's findings | Integration only | per release candidate and after each SigComply Cloud production deploy (GitHub), daily (both) | E2E repos | see the E2E repos |

How these layers group into per-push, post-deploy, release and scheduled tiers, and what each
costs: [§8](#8-system-tiers).

L3 covers AWS (Smithy models), Azure (`azure-rest-api-specs` Swagger), GCP (Discovery documents),
GitHub (`github/rest-api-description`) and Okta (OpenAPI). GitLab's published spec is too thin;
GitLab relies on L4a.

To list which sources have a per-source live test: `grep -rl 'go:build live' internal/sources`.
AWS, GCP and Azure ARM sources are checked live by the live E2E tests in
`cmd/sigcomply/live_e2e_test.go`, against permanent fixture accounts; which sources run and what
each account needs is in [live-e2e.md](../claude/live-e2e.md). Sources whose posture an empty
account cannot produce keep their non-empty mapping in L2 cassettes.

## 3. Repo split

- `sigcomply-cli` owns correctness: L0 to L4a, the binary E2E tests and the goldens. L4a reads
  permanent fixture accounts (AWS, GCP, Azure, and free SaaS accounts), set up once
  ([live-e2e.md](../claude/live-e2e.md)).
- Test-account credentials and cloud identifiers are stored only in the encrypted store of the
  private GitHub E2E repo (`test-accounts/` there); this repo's `live-e2e` secrets are copies its
  `accounts.py sync` writes. The repo map, the tiers, the isolation rules and the steps to add a
  service: the `cross-repo-testing` skill (`.claude/skills/cross-repo-testing/SKILL.md`).
- The E2E repos own L4b, integration on a real CI platform: install, OIDC submission and
  read-back against SigComply Cloud. They test the released binary, including the prerelease the
  GitHub one gates. The GitHub one uses the AWS test account and the GitLab one the GCP test
  project, which the live tier also reads. They hold no per-policy expectations.
- The CLI repo never provisions per run: CI creates no cloud resource except the vault files of
  a live run, which the bucket's lifecycle rule expires. The one exception is the manually
  dispatched cassette refresh ([cassette-refresh.md](../claude/cassette-refresh.md)), whose
  resources live for one run and are torn down by it or by the sweeper. The E2E repos contain no Go unit tests
  of mappers.

## 4. Conventions

1. **Package layout.** A source package holds the mapper, its tests and its `testdata/` as
   siblings. A typical package: `factory.go`, `<service>.go`, `<service>_test.go` (L1),
   `<service>_conformance_test.go` (L2 replay via `sourcetest.RunConformance`), sometimes
   `<service>_spec_conformance_test.go`, `<service>_record_test.go` (recorder) or
   `<service>_live_test.go` (L4a), and `testdata/cassettes/`. Multi-service providers (`aws`,
   `gcp`, `azure`) use one package per service (`internal/sources/aws/s3/`); single-service
   providers are flat (`internal/sources/github/`). List a real package to confirm.
2. **Cassettes.** go-vcr v4 YAML under `testdata/cassettes/`. Most sources have one cassette
   covering their whole collect call (`aws/s3/testdata/cassettes/buckets.yaml`,
   `github/testdata/cassettes/org_collect.yaml`). Scenario variety (encrypted vs unencrypted,
   present vs absent) lives in L1 fakes, not in extra cassettes.
3. **Spec snapshots.** `contracts/<provider>/<service>@<api-version>.json`, sliced to the
   operations and fields the mapper reads. They serve L2 (validate cassettes) and L3 (diff over
   time). See [`contracts/README.md`](../../contracts/README.md).
4. **Redaction.** The recorder's go-vcr `BeforeSaveHook` replaces secrets and identity with stable
   placeholders so re-recording is deterministic:

   | Real value | Placeholder |
   |---|---|
   | `Authorization`, bearer token, API key headers | `REDACTED` |
   | AWS access key (`AKIA…`) | `AKIAEXAMPLE0000000000` |
   | AWS account ID, quoted or in an ARN | `000000000000` |
   | 12-digit bare JSON number | `0` (leading zeros are invalid JSON) |
   | ARN | `arn:aws:<svc>:<region>:000000000000:<resource>` |
   | email address | `user-<hash>@example.com`, distinct per address so identity-bearing sources do not alias members |
   | username or login | `example-user` |

   The hook does not catch a person's name, an avatar URL (its image hash identifies the
   person), or an Azure tenant, principal or object GUID (in bodies and in the
   `X-Ms-Operation-Identifier` header). Replace those by hand after recording: names with
   `Example`-style placeholders, the avatar hash with zeros, and each GUID with a
   repeated-letter one (`aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa`). A repeated-digit GUID trips
   the 12-digit account-ID check.

   `scripts/check-fixtures.sh` scans every `testdata/` directory and `contracts/` for AWS keys,
   bare account IDs, ARNs with a real account, non-`example.*` emails and bearer tokens, and fails
   on a hit. It runs in `test.yml`, `make check-fixtures` and `make pre-commit`;
   `internal/fixturehygiene` proves it catches planted secrets. A fixture that leaks identity
   breaks the rule that evidence stays in the customer's storage.
5. **Build tags.**
   - `live`: L4a. A per-source live test's first call is `sourcetest.RequireEnv(t, ...)`, which
     skips when any named variable is unset. The `saas` job of `live-e2e.yml` runs
     `go test -tags live -run Live ./internal/...`, so name every per-source live test
     `Test*Live*` or it never runs. It reports errors with `sourcetest.PublicError` and schema
     drift as counts per type: the log is public. The live E2E tests (`TestLiveE2E_*`) skip the
     same way unless `LIVE_E2E_REQUIRED=1`, which makes a missing variable fail.
   - `record`: committed recorders (`<service>_record_test.go`) for GCP and Azure ARM packages,
     using `gcptest.RecordLiveOptions` / `gcptest.RecordLiveClient` and
     `azuretest.RecordLiveOptions`, and for AWS `ec2`, `rds` and `eks`, using
     `awstest.RecordConfig` (gated by `AWS_TEST_RECORD=1`). Run with live credentials:
     `go test -tags record -run <Test> ./internal/sources/<provider>/<service>/`.
   - `cassette`: `internal/sources/aws/identitycenter/identitycenter_cassette_test.go` constructs
     a cassette that could not be recorded (no Identity Center tenant): real SDK-serialized
     requests paired with response bodies transcribed from the Smithy models. Regenerate with
     `go test -tags cassette -run TestConstructCassette ./internal/sources/aws/identitycenter/`,
     then paste back the provenance header that go-vcr drops. It stays a shape test until
     re-recorded against a real tenant.
   - A tagged file must never be the only test for a production mapper: the default build does
     not compile it, so the mapper would show 0% coverage.
6. **Coverage.** `test.yml` runs the full suite with `-coverprofile` and fails below
   `COVERAGE_THRESHOLD` (read the value there). Locally, `make test` runs the `-short` unit suite;
   `make test-full` matches CI. Tagged tests and E2E never count. Raise the floor as coverage
   improves; never lower it silently.
7. **Shared harness.** All source tests use `internal/sources/sourcetest/` (schema conformance,
   field completeness, determinism, metadata, go-vcr wiring, live gating). See
   [`internal/sources/sourcetest/README.md`](../../internal/sources/sourcetest/README.md).
8. **Resource names.** A resource kept in a fixture account uses the `sigcomply-e2e-` prefix.
9. **Drift jobs never run on pull requests or block a push.** They alert only by a
   red run (§6). The live E2E tier is also a release gate: there it keeps a failing release a
   prerelease.
10. **Non-HTTP sources.** `active_directory` (LDAP) cannot use cassettes or L3. Its L2 layer is an
    in-process protocol responder behind a package-private dial seam
    (`internal/sources/activedirectory/fakedc_test.go`): it decodes real client requests and
    replays canned responses, with `sourcetest.RunConformance` over it. Nothing scheduled
    checks drift: a developer can run its live test against a disposable Samba AD DC container. See
    [04-source-plugins.md](04-source-plugins.md).

### Recorded and hand-authored cassettes

- GCP and Azure ARM cassettes are recorded through the committed `record` drivers, against the
  permanent fixture project and subscription of the live tier
  ([live-e2e.md](../claude/live-e2e.md)), with any posture a recording needs created by hand
  and removed afterwards. To see which packages have a recorder: `grep -rl 'go:build record'
  internal/sources`.
- The cassettes of the expensive services (AWS `ec2`, `rds`, `eks`; Azure `compute`, `aks`,
  `sql`, `cosmos`) are re-recorded when needed by the manually dispatched cassette refresh, which
  creates short-lived tagged resources, records, scrubs with `scripts/cassettescrub` behind a fail-closed redaction gate, pushes one
  `cassette-refresh/<run id>-<cloud>` branch per cloud and always tears down; a sweeper deletes anything left
  ([cassette-refresh.md](../claude/cassette-refresh.md)). It does not cover GCP: `compute`, `sql` and
  `gke` are recorded by hand with their `record` drivers.
- `scripts/cassettescrub scrub` also replaces what the recorder's hook misses: GCP project IDs
  and numbers, Azure subscription, tenant and other GUIDs (with letters-only placeholders), public
  IPv4 addresses (`203.0.113.x`), RDS and EKS endpoint hashes, the run's name suffix, and encoded
  tokens that hold a real ID or GUID (an Azure `$skiptoken` holds the subscription ID). Its
  `check` mode fails on any of them without printing the value.
- Some cassettes stay hand-authored because the posture cannot be produced cheaply: GCP `scc`
  and `directory`, Azure `defender` and `certs`, and the Entra MFA registration report
  (`reports/authenticationMethods/userRegistrationDetails`, in
  `internal/sources/azure/entra/testdata/cassettes/directory.yaml`), which needs an Entra ID P1/P2
  licence, and the Entra security defaults and Conditional Access reads
  (`testdata/cassettes/mfa_policy.yaml`, built from Microsoft's documented bodies; recording one
  needs a tenant with Conditional Access, which needs P1/P2). Hand-authored cassettes are still
  validated against the vendor spec.
- `gcp.cloud_identity` has a hand-authored cassette with invented IDs, built from published Policy
  API responses, because no test Workspace exists. It shows that the client decodes those shapes, not
  that Google still sends them. `cloudidentity_live_test.go` could check that, but nothing runs it.

## 5. Tooling

| Concern | Tool |
|---|---|
| HTTP record/replay | `dnaeon/go-vcr` v4 |
| AWS test seam | fake `HTTPClient` via `config.WithHTTPClient` (runs the real deserializer); interface stubs for pure logic |
| GCP test seam | `option.WithHTTPClient` + `option.WithoutAuthentication` |
| Azure test seam | `arm.ClientOptions{Transport: ...}` and a fake `azcore.TokenCredential` |
| Storage SDK seam (all three vault backends, all three manual-evidence readers) | `internal/storagetest`: in-memory GCS, Azure Blob and S3 servers that speak each wire protocol, so the real SDK client runs: request signing, pagination, response decoding, not-found mapping |
| Spec snapshots | `scripts/contracts-fetch.sh` (`make contracts-fetch`), slicing with `scripts/contracts/slice_smithy.py` (AWS), `slice_swagger.py` (Azure), `slice_discovery.py` (GCP), `slice_openapi.py` (GitHub, Okta) |
| Spec diff | `scripts/contracts-diff.sh` (`make contracts-diff`) running `scripts/contracts/diff_contracts.py`: removed or changed operations, shapes, fields and enums the mapper reads are breaking; additions are not |
| Spec toolchain | `curl`, `python3`, and `ruby` (Okta YAML to JSON) |
| Schema validation | `internal/evidence_types` (`gojsonschema`) |

## 6. L3 drift triage

`contract-drift.yml` re-fetches every pinned spec slice and diffs it against `contracts/`. The
script exits 1 on breaking drift and 2 on a tooling failure; both turn the run red, and its log
holds the report. That is the only alert: no workflow opens a GitHub issue
(`TestWorkflows_AlertByFailingNotByIssue`), because issues are public and never close themselves.
The run stays red every week until the snapshot is refreshed. A tooling failure means no spec was
compared that week: the fetch names the URL that failed (`contracts-fetch: GET <url> failed`),
usually a vendor moving a spec file.

GitHub emails a failed scheduled run only to the account that last changed the workflow's cron line
or re-enabled the workflow, if that account's Actions email is on. The same holds for the nightly
live run.

1. Reproduce: `make contracts-diff`. It prints `BREAKING …` lines and an additions count; a clean
   tree exits 0.
2. Additions only: go to step 5.
3. For each breaking change, find the consumer: `contracts/<provider>/<service>` maps to
   `internal/sources/<provider>/<service>`. If the mapper and schema do not read the changed
   field, note it and go to step 5.
4. Fix the mapper. If the canonical shape changed, add a new evidence-type schema version in
   `internal/evidence_types/schemas/` (never mutate one). Re-record the affected cassette with the
   package's `record` driver, or hand-edit it from a real response. Re-run its conformance tests.
5. Re-baseline: `make contracts-fetch`, commit the updated `contracts/` files.
6. Run `contract-drift.yml` by hand and confirm it is green.

The differ skips what never describes a shape a mapper reads: Smithy endpoint-routing rules
(`smithy.rules#endpointBdd` and its relatives), documentation strings, and how many `../` a
relative `$ref` starts with (`scripts/contracts_diff_test.go` pins both what is skipped and what
still counts). Never silence real drift by editing the differ.

## 7. L4a live setup

Each live test skips unless its variables are set. In CI they come from the `live-e2e`
environment's secrets, mapped in `live-e2e.yml` (GitHub secrets are stored as `GH_TEST_*` because
secret names cannot start with `GITHUB_`). When the nightly run is on (`LIVE_E2E_NIGHTLY`), a failure turns `live-e2e-nightly.yml` red. The cloud fixture accounts, their
variables and the live E2E tests: [live-e2e.md](../claude/live-e2e.md). Every CI secret below
is a copy synced from the GitHub E2E repo's encrypted store; never set one by hand (live-e2e.md, "Test accounts and credentials"). Each account follows the isolation rules in
the `cross-repo-testing` skill. The SaaS accounts:

| Provider | Env the test reads | CI secret | Free credential |
|---|---|---|---|
| GitHub | `GITHUB_TEST_TOKEN`, `GITHUB_TEST_ORG` | `GH_TEST_TOKEN`, `GH_TEST_ORG` | A free org that enforces 2FA (the test asserts `two_factor_required`); classic PAT with `read:org`, `admin:org`, `repo` |
| GitLab | `GITLAB_TEST_TOKEN`, `GITLAB_TEST_GROUP`, optional `GITLAB_TEST_BASE_URL` | same names | gitlab.com free group; classic `read_api` PAT (fine-grained tokens get 403 on `/user`) |
| Okta | `OKTA_TEST_TOKEN`, `OKTA_TEST_ORG_URL` | same names | Okta Integrator Free Plan org; SSWS API token whose owner can read policies and roles (the test expects at least one `password_policy`, so zero means missing permission) |
| Entra | `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET` | same names | Free Azure tenant; app registration with admin-consented application permissions `User.Read.All`, `AuditLog.Read.All`, `Domain.Read.All`, `Policy.Read.All`. Without P1/P2, `TestEntraLive` (users) skips on any error from the registration-report read, so it cannot tell a missing licence from a missing `AuditLog.Read.All` consent; by then the test has proven only that the credential mints a Graph token and reads its own tenant. `TestEntraLiveRoster` has no skip. The password-policy and MFA-policy tests skip on `Authorization_RequestDenied`; the MFA-policy test expects security defaults on, and with them off needs P1/P2 for Conditional Access. The full run in `TestLiveE2E_SaaS` drops `azure.entra` when `LIVE_E2E_ENTRA` is `off` |
| Active Directory | `SIGCOMPLY_AD_TEST_URL`, `SIGCOMPLY_AD_TEST_BIND_DN`, `SIGCOMPLY_AD_TEST_PASSWORD`, optional `SIGCOMPLY_AD_TEST_*` | none (not in `live-e2e.yml`) | Local `diegogslomp/samba-ad-dc` container; see the header of `activedirectory_live_test.go` |
| GCP Cloud Identity | `GCP_TEST_TARGET_SERVICE_ACCOUNT`, `GCP_TEST_IMPERSONATE_SUBJECT` | none (not in `live-e2e.yml`) | None: no test tenant exists. Never use a company Workspace. See `cloudidentity_live_test.go` |

Remediating a live failure: reproduce with `make test-live`, fix the mapper or schema, re-record
the affected cassette, and re-baseline the L3 snapshot if the upstream shape moved. L3 catches
spec-shape changes with no accounts; L4a catches behaviour a spec diff cannot see.

## 8. System tiers

The layers above sit in four tiers across the SigComply repos, plus the manually dispatched
cassette refresh. Each tier runs at a different moment and costs a different amount. The
cross-repo view of the tiers is in the `cross-repo-testing` skill.

| Tier | When | What runs | Cost |
|---|---|---|---|
| T1 per-push gate | every push, in each repo | unit, integration, cross-repo goldens and the repo's own E2E layer. Here: L0 to L2 and the binary E2E tests in `test.yml`, which a release waits for | $0 |
| T2 post-deploy smoke | after the dashboard or the Evidence SPA deploys | the deployed site answers. The SPA smoke also opens every form link the latest CLI prints in a failed `check`. A SigComply Cloud production deploy also dispatches the GitHub E2E gate on `latest`. Owned by those repos | $0 |
| T3 release gates | every CLI release candidate; each gate runs when its repository variable is `on` | `LIVE_E2E`: the live E2E tier (`live-e2e.yml`) runs the prerelease against the AWS, GCP, Azure and SaaS fixture accounts and reads the vault back from real storage. Azure or SaaS can be switched off (`LIVE_E2E_AZURE`, `LIVE_E2E_SAAS` set to `off`), and Entra alone within SaaS (`LIVE_E2E_ENTRA`); promote then warns that the release was not live-tested there. `RELEASE_GATE`: `release-gate.yml` in the GitHub E2E repo runs the prerelease through the workflow `init-ci` generates, with an S3 vault and four AWS sources in the AWS test account the live tier shares, reads a manual PDF from the same bucket, checks the form links `check` prints, verifies the vault with the CLI and the SPA's verifier, submits counts to SigComply Cloud and reads them and the run's provenance back. The release becomes latest only if every gate that is on passes | cents per run, about $1 a month (release candidates only); SaaS accounts are free tiers |
| T4 scheduled | daily, weekly, nightly by opt-in | the release gate on `latest` daily (skipped when the same release already passed on the same harness commit in the last 24 hours), the GitLab E2E pipeline daily, L3 weekly; the live E2E tier on `latest` nightly only when `LIVE_E2E_NIGHTLY` is `on` (off by default, since each run costs money in the cloud accounts) | well under $1 a month (the daily GitHub gate's AWS calls); the opt-in live nightly adds cents per run |
| Cassette refresh | by hand with the owner's approval, when a vendor's response shape changes or a mapper reads a field the cassette lacks | `cassette-refresh.yml` creates short-lived tagged resources in the AWS and Azure test accounts (each can be switched off), re-records the L2 cassettes of the expensive services, pushes them to a branch per cloud for review and always tears down; `cassette-sweeper.yml` deletes anything left ([cassette-refresh.md](../claude/cassette-refresh.md)) | about $1 to $2 a run |

The daily release-gate run on `latest` lives in the GitHub E2E repo, which is private. A failure shows
as a red run in that repo, not as an issue here.

No tier T1 to T4 provisions clusters, databases or VMs. Their list APIs are still called live and
return empty; their non-empty mapping stays covered by L2 cassettes, which the cassette refresh
re-records for AWS and Azure ([cassette-refresh.md](../claude/cassette-refresh.md)).
