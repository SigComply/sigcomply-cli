#!/usr/bin/env bash
#
# Deletes GCP resources left by the cassette refresh: GKE clusters, Cloud SQL
# instances and Compute Engine VMs labeled sigcomply-e2e=cassette-refresh in
# project $GCP_PROJECT, past expiry or older than --age. Dry run unless
# --force. Usage and rules: scripts/refresh/lib.sh, and
# docs/claude/cassette-refresh.md.
#
# GCP IAM cannot limit the sweeper's delete permission to labeled
# resources, so the label check below is the only scoping; the tests in
# scripts/refresh_sweeper_test.go pin it.
set -euo pipefail
# shellcheck source=scripts/refresh/lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

[ -n "${GCP_PROJECT:-}" ] || die "set GCP_PROJECT"
# shellcheck disable=SC2034 # read by sweep_pass in lib.sh
SWEEP_GONE='was not found|notFound|NOT_FOUND|does not exist|HTTPError 404|The Cloud SQL instance does not exist'

TSV_JQ='.[]? | .labels = (.labels // {}) | select(.labels[$k] == $v)
  | [$kind, .name, (.labels[$run] // ""), (.labels[$created] // ""), (.labels[$expires] // ""), (.extra // ""), ""]
  | map(tostring) | join("\u001f")'

tsv() { # <kind>; reads a JSON array of {name, labels, extra}
  jq -r --arg kind "$1" --arg k "$REFRESH_TAG_NAME" --arg v "$REFRESH_TAG_VALUE" \
    --arg run "$REFRESH_RUN_TAG" --arg created "$REFRESH_CREATED_TAG" --arg expires "$REFRESH_EXPIRES_TAG" \
    "$TSV_JQ"
}

# Server-side filters keep the listing small; the jq label check above is
# what decides.
sweep_list() {
  gcloud container clusters list --project "$GCP_PROJECT" \
    --filter="resourceLabels.${REFRESH_TAG_NAME}=${REFRESH_TAG_VALUE}" --format=json |
    jq '[.[]? | {name, labels: .resourceLabels, extra: .location}]' | tsv gke || return 1

  gcloud sql instances list --project "$GCP_PROJECT" \
    --filter="settings.userLabels.${REFRESH_TAG_NAME}=${REFRESH_TAG_VALUE}" --format=json |
    jq '[.[]? | {name, labels: .settings.userLabels, extra: .state}]' | tsv sql || return 1

  gcloud compute instances list --project "$GCP_PROJECT" \
    --filter="labels.${REFRESH_TAG_NAME}=${REFRESH_TAG_VALUE}" --format=json |
    jq '[.[]? | {name, labels, extra: (.zone | split("/") | last)}]' | tsv gce || return 1
}

sweep_delete() {
  local kind="$1" id="$2" extra="$3"
  case "$kind" in
    gke)
      gcloud container clusters delete "$id" --location "$extra" --project "$GCP_PROJECT" --quiet --async
      ;;
    sql)
      # Provisioned with deletion protection on, so the cassette shows it.
      gcloud sql instances patch "$id" --no-deletion-protection --project "$GCP_PROJECT" --quiet
      gcloud sql instances delete "$id" --project "$GCP_PROJECT" --quiet
      ;;
    gce)
      gcloud compute instances delete "$id" --zone "$extra" --project "$GCP_PROJECT" --quiet
      ;;
    *) return 1 ;;
  esac
}

sweep_main "$@"
