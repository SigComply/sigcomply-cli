# Cassette refresh

The expensive cloud services (clusters, databases, VMs) have no standing resources in the
fixture accounts, so the live tier sees them empty and their non-empty mapping is covered only by
L2 cassettes ([11-testing-strategy.md](../architecture/11-testing-strategy.md) §4). Some of those
cassettes were recorded once, and the AWS RDS and EKS ones were written by hand. The cassette
refresh re-records them against real, short-lived resources, so the cassettes follow the vendors'
current responses.

## What it covers

| Cloud | Packages (`internal/sources/...`) | Resources created |
|---|---|---|
| AWS (us-east-1) | `aws/ec2`, `aws/rds`, `aws/eks` | t3.micro; PostgreSQL db.t4g.micro; EKS control plane only, with a KMS key and a one-day log group |
| GCP (us-east1) | `gcp/compute`, `gcp/sql`, `gcp/gke` | e2-micro; Cloud SQL db-f1-micro; zonal GKE with one e2-small spot node |
| Azure | `azure/compute`, `azure/aks`, `azure/sql`, `azure/cosmos` | one VM, free-tier AKS with one B2als_v2 node, SQL Basic database, PostgreSQL flexible B1ms, serverless Cosmos DB |

Each resource takes the cheapest shape that still shows the posture the package's conformance test
asserts. The shapes are in the header of each `scripts/refresh/provision-*.sh`. A run lasts about
an hour and costs about a dollar across the three clouds. Out of scope, because a tenant, licence
or per-item price makes them unsuitable: `aws.config`, `aws.inspector`, `aws.identitycenter`,
`gcp.scc`, `azure.entra`.

## When

About once a quarter, after a vendor changes a response shape (an L3 drift issue, see
[11-testing-strategy.md](../architecture/11-testing-strategy.md) §6), or when a mapper starts
reading a field the cassette lacks. It runs only when someone dispatches it.

## How it works

`.github/workflows/cassette-refresh.yml`, `workflow_dispatch` from `main` only, one run at a time:

1. **provision** (environment `cassette-refresh`, 45 minutes): `scripts/refresh/provision-<cloud>.sh
   create`, then `wait`. Every resource gets the tags (GCP: labels) `sigcomply-e2e=cassette-refresh`,
   `sigcomply-e2e-run=<run id>`, `sigcomply-e2e-created` and `sigcomply-e2e-expires` (three hours
   later). Names that must be globally unique carry a suffix derived from the run ID.
2. **record** (environment `cassette-refresh`, 20 minutes): deletes each cassette, runs the
   package's `-tags record` driver with only that cloud's credentials (`env -i`), scrubs the
   cassettes with `scripts/cassettescrub scrub`, then runs the redaction gate:
   `scripts/cassettescrub check` (the real IDs from the environment's secrets, GUIDs left in place,
   public IPv4 addresses, RDS and EKS endpoint hashes), `scripts/check-fixtures.sh`, and a check
   that no other file changed. Then it replays the conformance tests and pushes branch
   `cassette-refresh/<run id>`. It never pushes `main`. Test output goes to a file that is never
   printed or uploaded; the log shows only test names and results.
3. **teardown** (environment `cassette-sweeper`, 60 minutes): runs even when an earlier job failed,
   was rejected or was cancelled. For each cloud it runs `scripts/refresh/sweep-<cloud>.sh --run-id
   <run id> --age 0 --force --wait-gone 900`, up to three times, and fails if anything of the run is
   left.

`.github/workflows/cassette-sweeper.yml` is the backstop. Every hour it deletes resources tagged
`sigcomply-e2e=cassette-refresh` that are past their expiry or more than three hours old. A dispatch
is a dry run unless `delete` is ticked. The sweepers select only on that tag; Azure also only inside
the `sigcomply-e2e-refresh-*` resource groups. `scripts/refresh_sweeper_test.go` runs them against
stub CLIs and pins that untagged, young or other-run resources are never deleted and that a dry run
deletes nothing. GitHub pauses a schedule after 60 days without repository activity; re-enable it
in the Actions tab.

Repository variables `CASSETTE_REFRESH_AWS`, `CASSETTE_REFRESH_GCP` and `CASSETTE_REFRESH_AZURE` set
to `off` leave that cloud out of both workflows. Unset means on.

## What the owner sets up once

Steps with the account details are in the maintainers' private runbook. In outline:

- GitHub environments: `cassette-refresh` (required reviewer: the owner; deployment branch `main`
  only) and `cassette-sweeper` (`main` only, no reviewer).
- One identity per environment and cloud, keyless (OIDC), trusting only that environment of this
  repository and separate from the live tier's roles. The refresh identity can create the resources
  above (AWS: only with the refresh tags, in us-east-1, in the listed sizes) and read them. The
  sweeper identity can list and delete (AWS: only tagged resources). GCP IAM cannot limit a delete
  by label, so there the sweeper's label check is the only scoping.
- AWS: a permanent EKS cluster role the refresh role may pass, and a budget action that denies
  creation to the refresh role when the runaway budget trips. GCP: a node service account for GKE.
  Azure: the three resource groups, a policy allowing only the listed SKUs and requiring the tag,
  and a small budget scoped to those groups.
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
  GitHub E2E repo's encrypted store (`accounts.py sync`); never set one by hand.

## Run it

1. Run the sweeper as a dry run: `gh workflow run cassette-sweeper.yml --ref main`. It must list
   nothing to delete.
2. `gh workflow run cassette-refresh.yml --ref main`. Approve `provision` when GitHub asks, then
   `record` when provisioning is done. Rejecting either still tears everything down.
3. Check the run: teardown green and its log ending in "nothing of run ... is left" for each cloud.
   If teardown failed, dispatch the sweeper with `delete` ticked after three hours, or delete by
   hand.

## Merge the branch

1. `git fetch origin cassette-refresh/<run id>` and read the diff. Each cassette should change in
   values, not in which requests it holds. A request that appears or disappears means the mapper's
   calls changed. A response field that disappears is drift to triage as in
   [11-testing-strategy.md](../architecture/11-testing-strategy.md) §6.
2. Check out the cassettes on `main`, run `make test`, `make test-contract` and `make check-fixtures`,
   and fix any test whose pinned values moved (for example a VM size).
3. Commit with type `test`. The cassettes are test data only, so put the release skip marker in the
   commit message on purpose (see [development-workflow.md](development-workflow.md)). Push `main`,
   then delete the branch: `git push origin --delete cassette-refresh/<run id>`.
