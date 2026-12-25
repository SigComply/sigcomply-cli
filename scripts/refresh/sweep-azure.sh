#!/usr/bin/env bash
#
# Deletes Azure resources left by the cassette refresh: everything tagged
# sigcomply-e2e=cassette-refresh in the sigcomply-e2e-refresh-* resource
# groups of the logged-in subscription, past expiry or older than --age.
# Resources outside those groups are never touched, tagged or not (AKS
# copies the cluster's tags into its own node resource group, which AKS
# deletes with the cluster). Dry run unless --force. Usage and rules:
# scripts/refresh/lib.sh, and docs/claude/cassette-refresh.md.
set -euo pipefail
# shellcheck source=scripts/refresh/lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

RG_PREFIX="sigcomply-e2e-refresh-"
# shellcheck disable=SC2034 # read by sweep_pass in lib.sh
SWEEP_GONE='ResourceNotFound|ResourceGroupNotFound|NotFound|could not be found|was not found'

# Parents before their parts: a VM before its disk and NIC, a NIC before
# its network. Within a rank, deletion order does not matter. The label is
# type/name: a resource ID holds the subscription ID, and the log is public.
sweep_list() {
  local tmp
  tmp="$(mktemp)"
  az resource list --tag "${REFRESH_TAG_NAME}=${REFRESH_TAG_VALUE}" -o json |
    jq -r --arg k "$REFRESH_TAG_NAME" --arg v "$REFRESH_TAG_VALUE" --arg rg "$RG_PREFIX" \
      --arg run "$REFRESH_RUN_TAG" --arg created "$REFRESH_CREATED_TAG" --arg expires "$REFRESH_EXPIRES_TAG" '
      def rank: ascii_downcase as $t
        | if ($t | test("/(virtualmachines|managedclusters|databaseaccounts|flexibleservers)$")) then 0
          elif ($t | test("^microsoft.sql/servers/databases$")) then 1
          elif ($t | test("^microsoft.sql/servers$")) then 2
          elif ($t | test("/(disks|networkinterfaces|publicipaddresses)$")) then 3
          elif ($t | test("/(networksecuritygroups|virtualnetworks)$")) then 4
          else 5 end;
      [.[]? | .tags = (.tags // {})
        | select(.tags[$k] == $v)
        | select((.resourceGroup // "" | ascii_downcase) | startswith($rg))]
      | sort_by(.type | rank)
      | .[]
      | ["azure", .id, (.tags[$run] // ""), (.tags[$created] // ""), (.tags[$expires] // ""), .type, (.type + "/" + .name)]
      | map(tostring) | join("\u001f")' > "$tmp" || { rm -f "$tmp"; return 1; }
  # The tag index can keep a resource for a while after Azure dropped it (a
  # PostgreSQL server whose creation failed is one), and deleting it answers
  # "not found". Skip what Azure confirms is gone; keep anything else, so an
  # error never hides a real resource.
  local line id err
  while IFS= read -r line; do
    id="$(printf '%s' "$line" | cut -d $'\037' -f 2)"
    if ! err="$(az resource show --ids "$id" --query id -o tsv 2>&1 >/dev/null </dev/null)" &&
      grep -Eq "$SWEEP_GONE" <<<"$err"; then
      continue
    fi
    printf '%s\n' "$line"
  done < "$tmp"
  rm -f "$tmp"
}

# Without --verbose, az says only that a delete failed, not why. The output
# goes to a file, and lib.sh prints nothing of it but the error code.
sweep_delete() {
  az resource delete --verbose --ids "$2"
}

sweep_main "$@"
