# Cassette refresh

The expensive cloud services (clusters, databases, VMs) have no standing resources in the
fixture accounts, so the live tier sees them empty and their non-empty mapping is covered only by
L2 cassettes ([11-testing-strategy.md](../architecture/11-testing-strategy.md) §4). The cassette
refresh re-records them against real, short-lived resources, so the cassettes follow the vendors'
current responses. It runs for AWS and Azure. GCP stays off: no CI identity may create billed
resources in the GCP test project. The GCP parts of this page describe what the workflows support;
don't create those identities or secrets.

## What it covers

| Cloud | Packages (`internal/sources/...`) | Resources created |
|---|---|---|
| AWS (us-east-1) | `aws/ec2`, `aws/rds`, `aws/eks` | t3.micro; PostgreSQL db.t4g.micro; EKS control plane only, with a KMS key and a one-day log group |
| GCP (us-east1) | `gcp/compute`, `gcp/sql`, `gcp/gke` | e2-micro; Cloud SQL db-f1-micro; zonal GKE with one e2-small spot node |
| Azure | `azure/compute`, `azure/aks`, `azure/sql`, `azure/cosmos` | `eastus`: VM Standard_D2als_v7, free-tier AKS with one Standard_D2as_v4 node; `westus3`: SQL Basic database; `eastus2`: serverless Cosmos DB; PostgreSQL flexible General Purpose D2ds_v5 in the first of `westus3`, `centralus` and `canadacentral` that takes it |

Each resource takes the cheapest shape that still shows the posture the package's conformance test
asserts. The shapes are in the header of each `scripts/refresh/provision-*.sh`. A run lasts about
an hour and costs about $1 to $2. Out of scope, because a tenant, licence or per-item price makes
them unsuitable: `aws.config`, `aws.inspector`, `aws.identitycenter`, `gcp.scc`, `azure.entra`.

## When to run it

- After a vendor changes a response shape: a red L3 drift run or a red live run
  ([11-testing-strategy.md](../architecture/11-testing-strategy.md) §6 and §7).
- When a mapper starts reading a field the cassette lacks.

It runs only when someone dispatches it. Ask the owner first: it creates billed resources and
needs their approval.

## How it works

`.github/workflows/cassette-refresh.yml`, `workflow_dispatch` from `main` only, no inputs, one run
at a time:

1. **clouds** lists the clouds that are switched on. The two other jobs run once per cloud, so one
   cloud's failure does not cost the other's recording.
2. **refresh** (environment `cassette-refresh`, 60 minutes, `scripts/refresh/provision-<cloud>.sh`):
   - Compiles the recorders before anything is created. On Azure, `preflight` then checks that the
     VM sizes are offered and that vCPU quota is left.
   - `create`, then `wait`. Every resource gets the tags (GCP: labels)
     `sigcomply-e2e=cassette-refresh`, `sigcomply-e2e-run=<run id>`, `sigcomply-e2e-created` and
     `sigcomply-e2e-expires` (three hours later). Names that must be globally unique carry a suffix
     derived from the run ID.
   - On Azure, a resource that is refused or never becomes ready costs only its own recording: the
     others go on, and the job fails at the end. Creating and waiting share 40 minutes, so a slow
     Azure still leaves time to record.
   - Logs in to Azure again: the login's GitHub token lasts five minutes.
   - Deletes each cassette and runs the package's `-tags record` driver with only that cloud's
     credentials (`env -i`), up to three times. A driver that still fails keeps its old cassette, the
     others go on, and the job fails at the end. The log shows only error codes, record counts and
     test locations.
   - Scrubs with `scripts/cassettescrub scrub`, then runs the redaction gate: `scripts/cassettescrub
     check` (the real IDs from the environment's secrets, GUIDs left in place, public IPv4
     addresses, RDS and EKS endpoint hashes, and real IDs or GUIDs inside base64, compressed or
     not),
     `scripts/check-fixtures.sh`, and a check that no other file changed.
   - Pushes branch `cassette-refresh/<run id>-<cloud>`, never `main`, then replays the conformance
     tests. A cassette that breaks one is therefore on the branch, and the log shows why.
3. **teardown** (environment `cassette-sweeper`, 60 minutes): runs even when `refresh` failed, was
   rejected or was cancelled. It runs `scripts/refresh/sweep-<cloud>.sh --run-id <run id> --age 0
   --force --wait-gone 900`, up to three times, and fails if anything of the run is left. While it
   waits it deletes again every two minutes what refused at first. The EKS key and log group go only
   after the cluster: a cluster that is shutting down creates its log group again, untagged.

`.github/workflows/cassette-sweeper.yml` is the backstop. When a refresh ends, however it
ended, it deletes what is left of that run. On a schedule it deletes resources tagged
`sigcomply-e2e=cassette-refresh` that are past their expiry or more than three hours old. The
schedule says hourly, but GitHub delays and drops scheduled runs, often for hours, so treat it as
the last resort. A dispatch is a dry run unless `delete` is ticked. The sweepers select only on that
tag; Azure also only inside the `sigcomply-e2e-refresh-*` resource groups. Azure's tag index can
keep listing a resource Azure already dropped; the Azure sweeper skips a resource that
`az resource show` confirms is gone. `scripts/refresh_sweeper_test.go` runs the sweepers against
stub CLIs and pins that untagged, young or other-run resources are never deleted and that a dry
run deletes nothing. GitHub pauses a schedule after 60 days without repository activity;
re-enable it in the Actions tab.

Repository variables `CASSETTE_REFRESH_AWS`, `CASSETTE_REFRESH_GCP` and `CASSETTE_REFRESH_AZURE` set
to `off` leave that cloud out of both workflows. Unset means on, so
`CASSETTE_REFRESH_GCP` must stay `off`. Check them with `gh variable list`.

## Prerequisites

The owner sets these up once. The steps with account details are in the private E2E repo's setup
runbook; this list says what must exist.

- GitHub environments: `cassette-refresh` (required reviewer: the owner's account; deployment
  branch `main` only) and `cassette-sweeper` (`main` only, no reviewer).
- One identity per environment and cloud, keyless (OIDC), trusting only that environment of this
  repository and separate from the live tier's roles:

  | Cloud | Refresh identity (`cassette-refresh`) | Sweeper identity (`cassette-sweeper`) |
  |---|---|---|
  | AWS | role `sigcomply-cassette-refresh`: read (SecurityAudit) plus create only with the refresh tag, in us-east-1, in the sizes above; may pass only the EKS cluster role | role `sigcomply-cassette-sweeper`: list, and delete only tagged resources |
  | Azure | app `sigcomply-cassette-refresh`: Contributor on the three `sigcomply-e2e-refresh-*` resource groups, Reader on the subscription | app `sigcomply-cassette-sweeper`: a custom role with read and the needed deletes on the three groups, Reader on the subscription |
  | GCP | a refresh service account through workload identity federation | a sweeper service account; GCP IAM cannot limit a delete by label, so the sweeper's label check is the only scoping |

- AWS: a permanent EKS cluster role (`sigcomply-e2e-eks-cluster-role`) the refresh role may pass,
  and a second, automatic action on the runaway budget that attaches a deny-create policy to the
  refresh role. Teardown still works when it trips.
- Azure: the resource groups `sigcomply-e2e-refresh-eastus`, `-westus3` and `-eastus2`; on each,
  a policy allowing only the listed VM sizes and requiring the `sigcomply-e2e` tag; a small budget
  scoped to those groups.
- GCP: a node service account for GKE.
- Secrets. In `cassette-refresh`: `CASSETTE_REFRESH_AWS_ROLE_ARN`,
  `CASSETTE_REFRESH_AWS_EKS_CLUSTER_ROLE_ARN`, `CASSETTE_REFRESH_AWS_ACCOUNT_ID`,
  `CASSETTE_REFRESH_GCP_WIF_PROVIDER`, `CASSETTE_REFRESH_GCP_SERVICE_ACCOUNT`,
  `CASSETTE_REFRESH_GCP_PROJECT_ID`, `CASSETTE_REFRESH_GCP_PROJECT_NUMBER`,
  `CASSETTE_REFRESH_GCP_NODE_SERVICE_ACCOUNT`, `CASSETTE_REFRESH_AZURE_CLIENT_ID`,
  `CASSETTE_REFRESH_AZURE_TENANT_ID`, `CASSETTE_REFRESH_AZURE_SUBSCRIPTION_ID`. In
  `cassette-sweeper`: `CASSETTE_SWEEPER_AWS_ROLE_ARN`, `CASSETTE_SWEEPER_GCP_WIF_PROVIDER`,
  `CASSETTE_SWEEPER_GCP_SERVICE_ACCOUNT`, `CASSETTE_SWEEPER_GCP_PROJECT_ID`,
  `CASSETTE_SWEEPER_AZURE_CLIENT_ID`, `CASSETTE_SWEEPER_AZURE_TENANT_ID`,
  `CASSETTE_SWEEPER_AZURE_SUBSCRIPTION_ID`. Like the live tier's, they are copies synced from the
  GitHub E2E repo's encrypted store (`accounts.py sync`); never set one by hand. List them with
  `gh secret list --env cassette-refresh` and `--env cassette-sweeper`.

## Run it

1. Dry-run the sweeper: `gh workflow run cassette-sweeper.yml --ref main`. Its log must list no
   resource, neither `keep` nor `would delete`. If it lists one, clean up first (see "Check that
   nothing is left").
2. Dispatch: `gh workflow run cassette-refresh.yml --ref main`. Find the run ID with
   `gh run list --workflow cassette-refresh.yml --limit 1`.
3. The owner approves in the run's page (Review deployments). Both clouds wait on the same
   environment, so approve both at once. If one stays pending, approve it straight away or cancel
   the run: teardown starts only when both clouds are done, and the first one is billed until then.
   Only the required reviewer's account sees the button; a bot or other account does not. Nothing
   is billed before the approval.
4. If `refresh` is red for one cloud, the other cloud's branch is still good. Always dispatch a new
   run: the workflow refuses "Re-run jobs" for `refresh`, because a re-run repeats the run ID that
   names and the sweeper depend on. `teardown` can be re-run.
5. Watch with `gh run watch <run id>`. When it ends, check that `teardown` is green and its log
   ends in `== nothing of run <run id> is left ==` for each cloud that is on.

Rejecting the approval still runs the teardown.

## If it fails or must stop

- To stop a run, cancel it: `gh run cancel <run id>`. Every teardown step runs on `always()`, so a
  normal cancel still tears down. Wait for `teardown` to finish.
- If `refresh` fails, teardown runs by itself. Read the failing step; the recorder's
  output is withheld from the log because it names cloud resources, so reproduce a recorder
  failure locally if you need the detail.
- If teardown fails, it already tried three times. Find what is left (next section). Dispatch the
  sweeper with `delete` ticked after the resources are three hours old, or delete them by hand,
  or let the scheduled sweeper take them.
- If teardown hangs and a normal cancel does not end the run, first check that nothing real is
  left in any cloud, then force-cancel:
  `gh api -X POST repos/{owner}/{repo}/actions/runs/<run id>/force-cancel`. A force-cancel skips
  teardown.
- The scheduled sweeper deletes anything tagged that is past its expiry. It is the backstop, not the
  plan: check by hand after any failed run.

## Check that nothing is left

Run these with your own read access to the test accounts. Each must print nothing of the refresh:

- All clouds: dispatch the sweeper as a dry run (step 1 above), or run a sweeper locally as a dry
  run for one run: `scripts/refresh/sweep-aws.sh --run-id <run id> --age 0` (without `--force` it
  deletes nothing). The GCP one needs `GCP_PROJECT` set.
- AWS log groups: look for `/aws/eks/` in CloudWatch (us-east-1). A group EKS created by itself has
  no tags, so no sweep lists it; the next refresh takes it over.
- AWS: `aws resourcegroupstaggingapi get-resources --region us-east-1 --tag-filters
  Key=sigcomply-e2e,Values=cassette-refresh`. The tag index lags a deletion by some minutes; confirm
  any entry with its own describe call (`aws eks list-clusters`, `aws rds describe-db-instances`,
  `aws ec2 describe-instances`). A KMS key stays in `PendingDeletion` for its waiting period and
  costs nothing.
- Azure: `az resource list --tag sigcomply-e2e=cassette-refresh -o table`. For each entry run
  `az resource show --ids <id>`; "not found" means a tag-index ghost, which costs nothing.
- GCP: `gcloud container clusters list`, `gcloud sql instances list` and
  `gcloud compute instances list --filter=labels.sigcomply-e2e=cassette-refresh`, each with
  `--project` set to the test project.

## Merge the branch

1. For each cloud: `git fetch origin cassette-refresh/<run id>-<cloud>` and read the diff against `main`. Each cassette
   should change in values, not in which requests it holds. A request that appears or disappears
   means the mapper's calls changed. A response field that disappears is drift to triage as in
   [11-testing-strategy.md](../architecture/11-testing-strategy.md) §6. Check that no real
   identifier slipped through: account, subscription and tenant IDs, project IDs, public IPs and
   the run's name suffix must all be placeholders.
2. Check out the cassettes on `main`
   (`git checkout origin/cassette-refresh/<run id>-<cloud> -- <cassette paths>`), run `make test`,
   `make test-contract` and `make check-fixtures`, and fix any test whose pinned values moved (for
   example a VM size).
3. Commit with type `test`. The cassettes are test data only, so put the release skip marker in the
   commit message on purpose (see [development-workflow.md](development-workflow.md)). Push `main`,
   then delete the branch: `git push origin --delete cassette-refresh/<run id>-<cloud>`.

## Known provider constraints

Read these before changing a size, a SKU or a region in `scripts/refresh/provision-*.sh`.

1. **Azure: a size needs both an offer and quota.** A subscription can be refused a size in a
   region (`SkuNotAvailable`) even when the size exists there. A size it is offered can still fail
   for want of vCPU quota: the limit is per VM family and per region, and a test subscription can
   have zero for whole families (the v2 B-series ones among them). Before choosing a size, check
   both `az vm list-skus -l <region> --size <size>` (look at `restrictions`) and
   `az vm list-usage -l <region> -o table` (the family's and the regional total's limit). The
   policy on the resource groups must allow the size too.
2. **Azure PostgreSQL is refused in many regions.** Burstable B1ms was refused in `eastus`,
   `eastus2` and `westus3`, and General Purpose D2ds_v5 in `eastus2` failed after 22 minutes with an
   internal error (2026-12-23). So the refresh tries General Purpose in three regions, ten minutes
   each. It skips a region whose `az postgres flexible-server list-skus` has `OfferRestricted`
   enabled or lacks the size. An open answer there is no promise: it does not show capacity.
3. **Azure's tag index keeps ghosts.** A resource whose creation failed can stay in
   `az resource list --tag ...` after Azure dropped it, and deleting it answers "not found". The
   sweeper skips these (`TestSweepAzure_SkipsIndexGhosts`); when checking by hand, confirm each
   entry with `az resource show --ids`.
4. **Regions are per resource.** Azure VM and AKS run in `eastus`, SQL in `westus3`, Cosmos DB in
   `eastus2`, and PostgreSQL where it is taken, because each lands where the test subscription has
   capacity. A resource's region need not match its group's, so a new region needs no new group:
   the groups' policies limit VM sizes and require the tag, not the region.
