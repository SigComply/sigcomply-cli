# Common Task Recipes

> **When to read**: First time doing a common task (adding sources,
> policies, evidence types, frameworks, storage backends).

> **Scope**: these recipes cover *adding a thing*. For the surrounding
> change loop — plan → tests-first → implement → **verify by running the
> built CLI** → update docs → commit — and for **debugging a failing check
> or CI run**, see
> [development-workflow.md](./development-workflow.md).

> **Architecture note**: policies are Go values, not `.rego` files. The
> source plugin emits evidence types, the policy accepts them, and the
> evidence-type registry mediates (AGENTS.md Invariant #4). See
> [04a-evidence-type-registry.md](../architecture/04a-evidence-type-registry.md).

---

## Adding a New Source Plugin (automated collector)

A source plugin produces `core.EvidenceRecord`s for the evidence types it
declares via `Emits()`. It never references a policy. Live example:
`internal/sources/okta/`.

1. **Create the package** under `internal/sources/<service>/` (cloud
   providers nest by service, e.g. `internal/sources/aws/iam/`).

2. **Implement `core.SourcePlugin`** (`internal/core/source.go`):
   ```go
   ID() string                                                  // unique source id, e.g. "okta"
   Emits() []string                                             // evidence type IDs it can produce
   Init(ctx context.Context, cfg map[string]any) error
   Collect(ctx context.Context, req core.SlotRequest) ([]core.EvidenceRecord, error)
   ```
   In `Collect`, use `req.Accepts(typeID)` to decide which emitted types
   the slot actually wants, build one `core.EvidenceRecord` per resource,
   and **sort records by `ID` lexicographically** before returning (keeps
   envelope bytes stable across runs):
   ```go
   records = append(records, core.EvidenceRecord{
       Type:        EvidenceTypeDirectoryUser, // must be a registered evidence type
       ID:          u.ID,                      // unique within the source
       IdentityKey: u.Email,                   // set when the type has cross-source identity
       Payload:     body,                       // json.Marshal of the canonical payload shape
       SourceID:    SourceID,
       CollectedAt: now,
       Scope:       &core.RecordScope{...},    // account/subscription/project queried, when known
   })
   ```
   `Scope` is signed into the envelope; set it whenever the plugin knows
   which account, subscription or project it queried (the conformance
   test asserts it through `Options.WantScope`).
   The payload must conform to the evidence type's JSON Schema. The
   collector validates every record (full draft-07) before signing; the
   first non-conforming record fails the binding and makes the policy
   `error` (exit 2). Do the full vendor-to-canonical translation here;
   never leave a field null expecting the policy to guard it (see "The
   null trap" in
   [04a-evidence-type-registry.md](../architecture/04a-evidence-type-registry.md)).

   If a field cannot be observed with the plugin's credentials or API,
   declare it with `core.SourceCaveat` (implement `core.CaveatedSource`).
   Caveats are advisory: they never change a status, a count or the wire
   payload.

3. **Register the factory** in a `factory.go` `init()`:
   ```go
   func init() { sources.RegisterFactory(SourceID, build, "org_url", "api_token", "token_env") }

   func build(ctx context.Context, env sources.Env) (core.SourcePlugin, error) {
       // pull config via sources.StringOpt(env.Config, "...");
       // credentials via sources.ResolveToken, URLs via sources.ResolveEndpoint
       return NewFromConfig(ctx, ...)
   }
   ```
   Read a credential only through `sources.ResolveToken` (it refuses a
   `token_env` naming a CI or cloud credential; forbidigo bans
   `os.Getenv` elsewhere in `internal/sources`), and a URL the credential
   goes to only through `sources.ResolveEndpoint` (https, or http to
   localhost). `TestEverySourceRefusesPlaintextEndpoints` and
   `TestEverySourceRefusesCredentialTokenEnv`
   (`internal/sources/builtin`) check every registered factory; a new
   URL-like key must be added to the first one's table.
   The trailing arguments name every config key the factory reads, so
   the planner can warn about a typo in the source's config block. AWS
   and Azure plugins pass the shared sets `awscfg.ConfigKeys` /
   `azcommon.ConfigKeys`. A key read as anything but a string also goes
   to `sources.RegisterTypedConfigKeys(SourceID, ...)`, and the factory
   rejects a wrong type itself (see `activedirectory/config.go`).

   The factory must resolve credentials, not just build a client. A
   listed source with missing credentials is a config error (exit 3)
   before collection. The AWS and Azure SDKs don't fail on their own, so
   use `awscfg.Load` / `azcommon.NewCredential(ctx, scope)`, which resolve
   eagerly with a 60-second timeout. Multiple instances of one source
   (`aws.iam[prod]`) are handled by the sources package; see
   `sources.SplitInstanceID` and
   [04-source-plugins.md](../architecture/04-source-plugins.md).

4. **Blank-import it** in `internal/sources/builtin/builtin.go` (one
   line). `cmd/sigcomply` needs no other changes.

5. **Write the layered tests** — not just unit tests. A new plugin ships
   L0/L1 unit tests (fake API client, see `okta_test.go`) **plus** an L2
   `*_conformance_test.go` replaying a scrubbed go-vcr cassette through
   `sourcetest.RunConformance`, **plus** a `contracts/<provider>/…`
   snapshot for L3 drift. Follow the canonical **Testing a source plugin
   (checklist)** in
   [`docs/architecture/04-source-plugins.md`](../architecture/04-source-plugins.md);
   `CONTRIBUTING.md` gates it in review.

   **Non-HTTP protocols** (e.g. `internal/sources/activedirectory/`,
   LDAP): go-vcr cassettes and `contracts/` snapshots don't apply. Put the
   connection behind an unexported dial seam and write a scripted
   in-process protocol responder (`fakedc_test.go`) that decodes the
   client's real wire requests and replays canned responses, so the
   production adapter and library decoder run unmodified; run
   `RunConformance` over it, and add a `//go:build live` test against a
   disposable server container. See the non-HTTP exemption in the
   checklist above and `11-testing-strategy.md` §4.

6. **Test account first.** A new vendor needs a test account before any
   live test or cassette. Follow "Adding a service integration" in the
   `cross-repo-testing` skill: the account and its credentials are created
   and stored in the private GitHub E2E repo (`test-accounts/`), never
   here.

7. **Live E2E.** Wire the source into the live tier with the checklist
   "Add a source or vendor to the live tier" in
   [`live-e2e.md`](live-e2e.md): the allowlist or an env-gated extra, the
   secrets in `live-e2e.yml`, an off switch if the account can be
   unavailable, and the cassette recorded against the test account. Tell
   the human what the fixture account needs (an API to enable, a role to
   grant).

8. **No policy changes** are needed if the plugin emits an existing
   evidence type — every policy already accepting that type can now bind
   to this source (the substitutability property).

---

## Adding a New Evidence Type

Only needed when a source emits a shape no existing type covers. Design
the schema **top-down from the semantic concept**, not from one vendor's
API — every field must be satisfiable by all plausible sources without
null placeholders.

1. **Add a JSON Schema** at
   `internal/evidence_types/schemas/<type>.v<N>.json` (draft-07). Follow
   the existing files (e.g. `directory_user.v1.json`): set `title`,
   `version`, a cross-vendor `description`, and a minimal `required` list.
   Schemas are embedded via `go:embed schemas/*.json` and auto-registered
   by `evidence_types.Register` — no Go wiring needed.

2. **Version, don't mutate.** A breaking field change is a new
   `<type>.v<N+1>.json`; policies opt in by listing the new type ID in
   `accepts:`. v2-only fields stay out of v1 consumers.

3. Reference the new type ID from a source's `Emits()` and a policy
   slot's `accepts:`. These must land in the **same change**:
   `TestEmitterCoverage_EveryAcceptedTypeHasAnEmitter` fails when a policy
   accepts a type no in-tree plugin emits, and `VerifyRegistrations` exits 3
   at bootstrap when a plugin emits a type with no registered schema.

4. **Pre-compute anything the DSL cannot do.** `pass_when` has no
   field-to-field comparison, no array length, and no date arithmetic —
   `lt`/`gt` error on non-numeric operands. So a check like "the author is
   not among the approvers" or "approved before merged" must arrive as a
   scalar the plugin already derived (`independent_approval_count`,
   `approved_before_merge`), exactly as `age_days` and `unused_days` do.
   Decide this while designing the schema; retrofitting it means a v2.

5. **Every declared property is a mapper obligation.** The source
   conformance harness asserts every key in `properties` is present in the
   emitted payload — not just the `required` ones — unless listed in
   `Options.OptionalFields`. And any *filter* reading a field that is not in
   `required` must be `is_set`-guarded inside an `all_of`, or
   `TestEveryFilterGuardsOptionalFields` fails the build.

6. **Update the counts by hand; no test pins them.** Adding a type
   changes figures in `docs/architecture/04-source-plugins.md` (the
   plugin and evidence-type count line, the provider × evidence-type
   matrix, the per-plugin table) and
   `docs/architecture/12-multicloud-sources.md` (count lines and the
   per-provider row). If you also added policies, `TestDocFiguresMatchCode`
   fails with the exact string to write into each doc it names; run it
   and paste what it asks for.

---

## Adding a New Automated Policy

Policies are Go values built with the compact builders in each
framework's `builders.go`. ~95% of checks fit the **`pass_when` DSL** —
reach for the `rule:` escape hatch only for logic the DSL can't express.

1. **Pick the file** by control family: append to the relevant
   `internal/frameworks/<fw>/policies_*.go` slice (e.g.
   `policies_cc6.go`).

2. **For a `pass_when` policy**, add an `autoPolicy{...}.policy()`:
   ```go
   autoPolicy{
       id: "soc2.cc6.1.mfa_enforced_all_users", control: "CC6.1",
       severity: core.SeverityCritical, category: "access", cadence: "daily",
       accepts: directoryUserTypes,           // evidence type IDs this slot consumes
       desc:    "All directory users have MFA enabled.",
       rem:     "Enable MFA for every user in each bound identity source.",
       clause:  all(leaf("payload.mfa_enabled", "eq", true),
                    "user {{.payload.display_name}} does not have MFA enabled"),
   }.policy(),
   ```
   Clause builders (in `builders.go`): `all` / `none` / `anyRec` (over
   every record), and `allWhere` / `noneWhere` / `anyWhere` (over records
   matching a filter). Conditions: `leaf(field, op, value)`, combined with
   `allOf` / `anyOf`. `evidence_mode` is set to `automated` by the
   builder. There is **no `source:` field** — a policy never names a
   plugin.

   **A filter on a schema-optional field must be `is_set`-guarded:**
   `allWhere(allOf(isSet(f), leaf(f, "eq", true)), cond, msg)`. An
   unevaluable filter errors the policy rather than dropping the record,
   so a bare filter on an optional field is a latent failure — and before
   that changed it was a latent *vacuous pass*.
   `TestEveryFilterGuardsOptionalFields` (`internal/manualcatalog/`)
   fails the build otherwise. Fields that are `required` in the evidence
   type need no guard.

3. **For a `rule:` escape-hatch policy** (logic the DSL cannot express;
   cross-slot key joins do not need it, see the roster recipe below): no
   shipped policy uses `rule:`, so there is no builder for it. Each
   framework's `rules()` (`rules.go`) returns nil. To add one, write a
   `core.Rule` (`evaluator.GoRule` in `internal/evaluator/go_rule.go`, or
   inline Rego via `evaluator.NewRegoRule` in `rego_rule.go`), return it
   from `rules()`, add a builder that sets the policy's rule reference,
   and say why `pass_when` cannot express the check in the commit.

4. **Register happens automatically** — `Policies()` aggregates every
   slice, and `Register` walks it. Just make sure your new slice is
   appended in the framework's `Policies()` function.

5. The framework tests enforce: unique IDs, `soc2.`/`iso27001.` namespace,
   non-empty `evidence_mode`, every `accepts:` type is registered, every
   rule reference resolves, and every policy passes `spec.ValidatePassWhen`
   (`pass_when_validation_test.go` — declared slots, `matches_in` shape,
   slot roles), and every field a clause reads is declared by each evidence
   type its slot accepts (`TestClauseFieldsExistInAcceptedSchemas` in
   `internal/frameworks/`; a field only one version declares must be read
   behind `is_set`). Run `make test`.

6. **Pin its outcome.** `TestPolicyOutcomesGolden`
   (`internal/frameworks/policy_outcomes_test.go`) fails for a policy with
   no golden entry. Add records to
   `internal/frameworks/testdata/policy-outcomes/records.json` so the new
   policy passes in the `compliant` scenario and fails in `noncompliant`
   (values on and one past any threshold; the test enforces both, and
   each record must name a source that emits its type), then run
   `go test ./internal/frameworks/ -run TestPolicyOutcomesGolden -update`
   and check the new entries say what the control means. A SOC 2 or ISO
   27001 policy also changes the full-run payload goldens: run
   `go test ./cmd/sigcomply/ -run TestBinaryE2E_CloudFullPayloadGoldens -update`
   and copy both files to the dashboard repo
   (`spec/fixtures/files/contract/cloud_full_<framework>.json`).

### Two-slot roster policy (identities checked against the roster)

For an access-lifecycle check that compares identities in every other
source against the designated roster (`experimental.roster.source`), use
`rosterPolicy` in `builders.go` rather than `autoPolicy`. It declares the
`roster` slot (`roster_entry`, `role: roster`, exactly-one, never
auto-bound) and the `accounts` slot (`rosterSubjectTypes`,
`role: roster_subject` — the planner excludes the roster source from it),
and sets `identity_key: account.ref`, cadence `daily`, category `access`:

```go
rosterPolicy{
    id: "soc2.cc6.2.accounts_linked_to_roster", control: "CC6.2", severity: core.SeverityHigh,
    desc: "...", rem: "...",
    clause: allWhere(
        allOf(leaf("account.active", "eq", true), leaf("account.non_human", "eq", false)),
        inRoster(nil), // matches_in account.key in roster.payload.email, lower_trim
        "account {{.account.ref}} is not linked to anyone in the roster"),
}.policy(),
```

`inRoster(where)` narrows the roster side, e.g.
`inRoster(leaf("payload.status", "eq", "inactive"))` with `noneWhere` for
"no active identity belongs to an inactive person". Filter and message on
the virtual `account.*` fields (`ref`, `key`, `linked_by`, `non_human`,
`active`) so aliases, `non_human` declarations, AWS root and non-person
IAM principals are honored — not on raw `payload.email`.

**Widening what a roster policy sees is a slot edit, not a new policy.**
`rosterSubjectTypes` carries the `directory_user` family plus
`iam_binding`; a new identity shape joins by being added there and by
`resolveAccount` learning to derive `account.key` from it. Do not add a
parallel policy per evidence type: it fights the substitutability model,
and — because a policy with no emitting source *skips*, and `statusRank`
ranks `skip` worse than `pass` while `soaStatus` counts it as evaluated
but not passed — it silently downgrades that control's coverage row and
its Statement of Applicability entry for every estate lacking the source. Spec: `03-policy-spec.md` §Multi-slot policies;
end-to-end test model: `internal/orchestrator/roster_e2e_test.go`.

---

## Adding a New Manual Evidence Policy

Manual policies check that customer-supplied files exist in the
catalog-resolved folder `{prefix}{evidence_catalog_id}/{period_id}/`
within the temporal window. The CLI converts images to PDF, merges, and
runs byte-level sanity checks; it never reads document contents. The
contract (checks, fan-out, non-goals) is
[14-manual-evidence.md](../architecture/14-manual-evidence.md).

An entry can also **fan out** over a set the project declares in config —
see step 4 below.

1. **Add a `manualPolicy{...}` to `manualSpecs()`** in
   `internal/frameworks/<fw>/policies_manual.go` (the single authoring
   list — `manualPolicies()` and the catalog export both derive from it):
   ```go
   {
       id: "soc2.cc1.1.security_awareness_training", control: "CC1.1",
       cadence: "annual", catalog: "security_awareness_training",
       desc: "Employees complete security awareness training.",
       rem:  "Upload evidence of completed security awareness training.",
       tsc:  "security", // SOC 2 only
   },
   ```
   The builder sets `evidence_mode: manual` and `CatalogEntry` from
   `catalog`. There is no `pass_when`/`rule` — the universal PDF-presence
   check (`internal/evaluator/manual_check.go`) runs for all manual
   policies regardless of the presentation metadata below.

2. **Presentation metadata for the Evidence SPA (optional).** Each spec
   carries descriptive fields that feed `sigcomply evidence catalog`
   (consumed by the SPA) but that the evaluator **ignores**. They default:
   `etype` → `document_upload`, `name` → `TitleFromID(catalog)`,
   `severity` → `medium`. Set `etype: manualcatalog.TypeDeclaration` with a
   `declarationText`, or `etype: manualcatalog.TypeChecklist` with `items`,
   only for entries the SPA should render as a clickable form.
   `document_upload` entries are produced externally and the SPA filters
   them out. See `internal/manualcatalog` for the exported shape (it
   mirrors `sigcomply-evidence-spa/src/types/catalog.ts`).

3. **No separate catalog file.** Both `ManualCatalog()` (runtime path
   resolution → `manual.CatalogEntry`) and `ManualCatalogExport()`
   (SPA-facing → `manualcatalog.Catalog`) in `framework.go` derive from
   `manualSpecs()`. Adding the spec is enough — the framework test asserts
   every manual policy's `CatalogEntry` resolves, and the command test
   asserts the export satisfies the SPA contract. If you change the export
   shape, update `sigcomply-evidence-spa/src/types/catalog.ts` too. The
   policy-outcome golden needs an entry for the new policy: run
   `go test ./internal/frameworks/ -run TestPolicyOutcomesGolden -update`,
   then regenerate and copy the full-run payload goldens (step 6 of
   "Adding a New Automated Policy").

4. **Fan-out entries (one entry, N folders) — optional.** Set `fanOut` on
   the spec to make the entry collect one folder per member of a set the
   project declares in config:
   ```go
   {
       id: "soc2.cc9.2.vendor_assurance", control: "CC9.2",
       cadence: "annual", catalog: "vendor_assurance",
       fanOut: manual.FanOutVendors,   // or manual.FanOutSubserviceVendors
       desc:   "Each vendor in the third-party register has current assurance evidence on file.",
       rem:    "For each vendor, upload their current report into that vendor's folder.",
       tsc:    "security",
   },
   ```
   The plugin then scans
   `{prefix}{catalog}.{member_id}/{period_id}/` once per member and emits
   **one** record carrying every member's verdict. Members are resolved in
   `internal/vendorfanout` from `experimental.vendors` — never in the
   framework, which must stay config-free so the SPA export and the
   published coverage figures remain deterministic. `fanOut` reaches
   `manual.CatalogEntry` only; `manualcatalog.Entry` (the SPA contract) is
   untouched, and its 15-field shape is pinned by a test.

   Do **not** mint one policy per member. The member slug would become an
   identity that state shards, project-config overrides, `evidence due`
   and the `report --view coverage`/`soa` control join all key off — and
   it would put the member list on the wire via `policy_id`. One policy,
   N folders, two counts at the boundary.

---

## Adding a New Compliance Framework

Each framework is a self-contained package that self-registers via a
factory. Models: `internal/frameworks/soc2/` and `iso27001/`.

1. **Create `internal/frameworks/<fw>/`** with:
   - `framework.go` — the `core.Framework` impl (`ID`, `Version`,
     `Controls`, `Policies`), a `Policies()` aggregator, a `Register(set
     *registry.Set)` that registers the framework + rules + policies, and
     `ManualCatalog()` / `ManualCatalogExport()` if it has manual policies.
   - `controls.go` — the control catalog (`[]core.Control`).
   - `builders.go` — the `autoPolicy`/`rosterPolicy`/`manualPolicy` shapes
     and clause helpers (copy from an existing framework; they're
     per-framework so control-ref wiring stays local).
   - `policies_*.go` — the policy slices.

2. **Self-register** in `framework.go` `init()`:
   ```go
   func init() {
       frameworks.RegisterFactory(FrameworkID, frameworks.Factory{
           Register:            Register,
           ManualCatalog:       ManualCatalog,       // omit if no manual policies
           ManualCatalogExport: ManualCatalogExport, // omit if no manual policies
       })
   }
   ```

3. **Blank-import** the package in
   `internal/frameworks/builtin/builtin.go` (one line). Commands resolve
   frameworks by ID from the registry — no hardcoded switch.

4. **Update the docs and gates.** `README.md`,
   `docs/reference/frameworks.md`, `docs/reference/commands.md` and
   `docs/configuration.md`; a new case in `TestDocFiguresMatchCode` (it
   hardcodes the frameworks it measures); and decide whether `init-ci`
   supports the framework (`frameworkSupported` in
   `cmd/sigcomply/init_ci.go` accepts only `soc2`).

5. **Generate its policy-outcome golden** with
   `go test ./internal/frameworks/ -run TestPolicyOutcomesGolden -update`
   (it writes `testdata/policy-outcomes/<fw>_golden.json`), extending
   `records.json` until each automated policy has a pass and a fail.

---

## Adding a New Storage (Vault) Backend

Vault backends are symmetric with manual-evidence readers and use the
same self-registering-factory pattern. In-tree backends: `local`, `s3`,
`gcs`, `azure_blob` (package `internal/vault/azureblob`). A backend that
builds its own cloud client resolves credentials eagerly, like source
factories (step 3 of the source recipe).

1. **Implement `core.Vault`** (`internal/core/vault.go`): `Init`,
   `PutEnvelope`, `PutJSON`, `PutBinary`, `GetBinary`, `List`.

2. **Register** in a `register.go` `init()`:
   ```go
   func init() { vault.RegisterBackend("<id>", build) }

   func build(ctx context.Context, cfg *spec.VaultConfig) (core.Vault, error) {
       v := New(cfg.Path /* or cfg.Bucket, cfg.Endpoint, … */)
       if err := v.Init(ctx); err != nil { return nil, err }
       return v, nil
   }
   ```

3. **Blank-import** the package in `internal/vault/builtin/builtin.go`.

4. **Write integration tests** (see `internal/vault/vaulttest/`): run the
   contract suite against an in-memory fake of your API interface, and
   again against the real SDK client pointed at a fake server
   (`internal/storagetest`: GCS, Azure Blob and S3), with a listing
   longer than one page and a missing key. Write
   evidence using the period-first run layout — see the
   [vault layout](../architecture/05-vault-layout.md#layout) (`{framework}/{period_id}/
   run_{timestamp}_{run_id_short}/policies/{policy_id}/...`, basic ISO 8601
   timestamps, no colons).

---

## Project-local extensions and manual-reader backends

Customer-side sources, policies, evidence types, vault backends and
manual-evidence readers live under `.sigcomply/` in the customer repo and
are compiled in by `sigcomply build` through the `plugin/` package. See
[07-extensibility.md](../architecture/07-extensibility.md).
