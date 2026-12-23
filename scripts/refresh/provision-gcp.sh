#!/usr/bin/env bash
#
# Creates the GCP resources the cassette refresh records in project
# $GCP_PROJECT, in the cheapest shape that still shows the posture the
# conformance tests pin:
#   Compute    e2-micro sigcomply-e2e-vm in us-east1-b, no external IP,
#              Shielded VM, no service account; GCE deletes it after three
#              hours by itself
#   Cloud SQL  PostgreSQL db-f1-micro, 10 GB HDD, deletion protection
#   GKE        zonal, one e2-small spot node, Cloud Logging on (default)
# Every resource carries the refresh labels (scripts/refresh/lib.sh).
#
#   provision-gcp.sh create   start every creation
#   provision-gcp.sh wait     wait until all of them are ready
#
# Needs REFRESH_RUN_ID, GCP_PROJECT and GCP_NODE_SERVICE_ACCOUNT (the
# permanent service account the GKE node runs as).
set -euo pipefail
# shellcheck source=scripts/refresh/lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

[ -n "${GCP_PROJECT:-}" ] || die "set GCP_PROJECT"
REGION="us-east1"
ZONE="us-east1-b"
VM_NAME="sigcomply-e2e-vm"
GKE_NAME="sigcomply-e2e-gke"

labels() {
  printf '%s=%s,%s=%s,%s=%s,%s=%s' \
    "$REFRESH_TAG_NAME" "$REFRESH_TAG_VALUE" "$REFRESH_RUN_TAG" "$REFRESH_RUN_ID" \
    "$REFRESH_CREATED_TAG" "$REFRESH_CREATED" "$REFRESH_EXPIRES_TAG" "$REFRESH_EXPIRES"
}

# A Cloud SQL name stays reserved for up to a week after deletion, so it
# carries the run's suffix.
sql_name() { echo "sigcomply-e2e-sql-${REFRESH_SUFFIX}"; }

create() {
  [ -n "${GCP_NODE_SERVICE_ACCOUNT:-}" ] || die "set GCP_NODE_SERVICE_ACCOUNT"
  echo "creating GKE cluster $GKE_NAME"
  gcloud container clusters create "$GKE_NAME" --project "$GCP_PROJECT" --zone "$ZONE" \
    --num-nodes 1 --machine-type e2-small --spot --disk-type pd-standard --disk-size 20 \
    --service-account "$GCP_NODE_SERVICE_ACCOUNT" --release-channel regular \
    --labels "$(labels)" --async --quiet >/dev/null

  echo "creating Cloud SQL instance"
  gcloud sql instances create "$(sql_name)" --project "$GCP_PROJECT" --region "$REGION" \
    --database-version POSTGRES_16 --edition enterprise --tier db-f1-micro \
    --storage-type HDD --storage-size 10 --no-backup --deletion-protection \
    --labels "$(labels)" --async --quiet >/dev/null

  echo "creating VM $VM_NAME"
  gcloud compute instances create "$VM_NAME" --project "$GCP_PROJECT" --zone "$ZONE" \
    --machine-type e2-micro --no-address \
    --image-family debian-12 --image-project debian-cloud \
    --boot-disk-size 10GB --boot-disk-type pd-standard \
    --shielded-secure-boot --shielded-vtpm --shielded-integrity-monitoring \
    --no-service-account --no-scopes \
    --max-run-duration "$((REFRESH_TTL / 60))m" --instance-termination-action DELETE \
    --labels "$(labels)" --quiet >/dev/null
}

wait_ready() {
  WAIT_FAIL_STATES="TERMINATED STOPPING" wait_for "VM $VM_NAME" 600 RUNNING \
    gcloud compute instances describe "$VM_NAME" --project "$GCP_PROJECT" --zone "$ZONE" --format 'value(status)'
  WAIT_FAIL_STATES="FAILED SUSPENDED MAINTENANCE" wait_for "Cloud SQL" 1800 RUNNABLE \
    gcloud sql instances describe "$(sql_name)" --project "$GCP_PROJECT" --format 'value(state)'
  WAIT_FAIL_STATES="ERROR DEGRADED STOPPING" wait_for "GKE $GKE_NAME" 1800 RUNNING \
    gcloud container clusters describe "$GKE_NAME" --project "$GCP_PROJECT" --zone "$ZONE" --format 'value(status)'
}

refresh_init
case "${1:-}" in
  create) create ;;
  wait) wait_ready ;;
  *) die "usage: $(basename "$0") create|wait" ;;
esac
