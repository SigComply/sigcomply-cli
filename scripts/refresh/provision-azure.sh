#!/usr/bin/env bash
#
# Creates the Azure resources the cassette refresh records in the logged-in
# subscription, inside three resource groups the owner created once
# (sigcomply-e2e-refresh-eastus, -westus3, -eastus2), in the cheapest shape
# that still shows the posture the conformance tests pin:
#   VM          Linux, no public IP, platform-encrypted disk, NIC and disk
#               deleted with it. Size: AZURE_VM_SIZE, default the size the
#               conformance test pins
#   AKS         free tier, one Standard_D2as_v4 node, RBAC on (default)
#   SQL         logical server without public network access, one Basic
#               database (westus3)
#   PostgreSQL  flexible server, Burstable B1ms, no public access (eastus2:
#               westus3 has no Burstable capacity for the test subscription);
#               General Purpose D2ds_v5 if Azure refuses the Burstable one
#   Cosmos DB   serverless, continuous (point-in-time) backup (eastus2)
# Every resource carries the refresh tags (scripts/refresh/lib.sh).
#
#   provision-azure.sh preflight  check sizes and quota; creates nothing
#   provision-azure.sh create   create the servers; start the VM and AKS
#   provision-azure.sh wait     wait for the VM and AKS
#
# Needs REFRESH_RUN_ID.
set -euo pipefail
# shellcheck source=scripts/refresh/lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

RG_EASTUS="sigcomply-e2e-refresh-eastus"
RG_WESTUS3="sigcomply-e2e-refresh-westus3"
RG_EASTUS2="sigcomply-e2e-refresh-eastus2"
VM_NAME="sigcomply-e2e-vm"
AKS_NAME="sigcomply-e2e-aks"
VM_SIZE="${AZURE_VM_SIZE:-Standard_D2als_v7}"
AKS_SIZE="Standard_D2as_v4"

tags() {
  TAGS=(
    "${REFRESH_TAG_NAME}=${REFRESH_TAG_VALUE}" "${REFRESH_RUN_TAG}=${REFRESH_RUN_ID}"
    "${REFRESH_CREATED_TAG}=${REFRESH_CREATED}" "${REFRESH_EXPIRES_TAG}=${REFRESH_EXPIRES}"
  )
}

# preflight: fails on a VM size the subscription is not offered in eastus, or
# without vCPU quota, before anything is billed. Only a clear answer fails;
# a call that does not work is a warning, since the create decides anyway.
# It cannot vouch for PostgreSQL: Azure lists sizes there that it refuses.
preflight() {
  local size sku usage family vcpus free bad=0
  if ! usage="$(az vm list-usage -l eastus -o json 2>/dev/null)"; then
    echo "::warning::could not read the vCPU quota; skipping the preflight"
    return 0
  fi
  for size in "$VM_SIZE" "$AKS_SIZE"; do
    if ! sku="$(az vm list-skus -l eastus --resource-type virtualMachines --size "$size" --all -o json 2>/dev/null |
      jq -c --arg s "$size" '[.[]? | select(.name == $s)] | first // empty')"; then
      echo "::warning::could not look up $size"
      continue
    fi
    if [ -z "$sku" ] || jq -e '[.restrictions[]? | select(.type == "Location")] | length > 0' <<<"$sku" >/dev/null; then
      if [ "$size" = "$AKS_SIZE" ]; then
        # AKS keeps its own list of allowed sizes, so this is only a hint.
        echo "::warning::$size is not offered for plain VMs in eastus; AKS may still take it"
      else
        echo "::error::$size is not offered to the subscription in eastus"
        bad=1
      fi
      continue
    fi
    family="$(jq -r '.family // "" | ascii_downcase' <<<"$sku")"
    vcpus="$(jq -r '[.capabilities[]? | select(.name == "vCPUs") | .value | tonumber] | first // 2' <<<"$sku")"
    free="$(jq -r --arg f "$family" '[.[]? | select((.name.value | ascii_downcase) == $f)
      | (.limit | tonumber) - (.currentValue | tonumber)] | first // empty' <<<"$usage")"
    if [ -z "$free" ]; then
      echo "::warning::no quota entry for the family of $size"
    elif [ "$free" -lt "$vcpus" ]; then
      echo "::error::$size needs $vcpus vCPUs; the quota left in eastus is $free"
      bad=1
    else
      echo "$size: offered, $free vCPUs of quota left"
    fi
  done
  [ "$bad" = 0 ] || die "the Azure preflight failed; nothing was created"
}

create_postgres() { # <name> <tier> <sku> <password>
  az postgres flexible-server create -g "$RG_EASTUS2" -n "$1" -l eastus2 \
    --tier "$2" --sku-name "$3" --storage-size 32 --version 16 \
    --public-access Disabled --admin-user e2eadmin --admin-password "$4" \
    --tags "${TAGS[@]}" --yes -o none
}

create() {
  local password sql_server pg_server cosmos pids=() names=() i failed=0
  tags
  password="$(random_password)"
  # Server and account names are global DNS names, so they carry the run's
  # suffix (removed from the cassettes by scripts/cassettescrub).
  sql_server="sigcomply-e2e-sql-${REFRESH_SUFFIX}"
  pg_server="sigcomply-e2e-pg-${REFRESH_SUFFIX}"
  cosmos="sigcomply-e2e-cosmos-${REFRESH_SUFFIX}"

  echo "starting AKS cluster $AKS_NAME and VM $VM_NAME"
  # A refusal is counted, not fatal: the run still learns about the others.
  # The DNS prefix is explicit because the default holds the first characters
  # of the subscription ID, and the cassette records the name.
  az aks create -g "$RG_EASTUS" -n "$AKS_NAME" --tier free --node-count 1 \
    --dns-name-prefix "$AKS_NAME" --node-vm-size "$AKS_SIZE" --generate-ssh-keys \
    --tags "${TAGS[@]}" --no-wait -o none || { echo "::error::Azure refused the AKS cluster"; failed=$((failed + 1)); }
  az vm create -g "$RG_EASTUS" -n "$VM_NAME" --image Ubuntu2204 --size "$VM_SIZE" \
    --public-ip-address "" --nsg "" --admin-username e2eadmin --generate-ssh-keys \
    --os-disk-delete-option Delete --nic-delete-option Delete --storage-sku StandardSSD_LRS \
    --tags "${TAGS[@]}" --no-wait -o none || { echo "::error::Azure refused the VM"; failed=$((failed + 1)); }

  # These commands have no reliable --no-wait; run them side by side.
  echo "creating SQL server, PostgreSQL server and Cosmos DB account"
  (
    az sql server create -g "$RG_WESTUS3" -n "$sql_server" -l westus3 \
      --admin-user e2eadmin --admin-password "$password" --enable-public-network false \
      --tags "${TAGS[@]}" -o none
    az sql db create -g "$RG_WESTUS3" -s "$sql_server" -n e2edb --service-objective Basic \
      --backup-storage-redundancy Local --tags "${TAGS[@]}" -o none
  ) &
  pids+=("$!")
  names+=("SQL server and database")
  (
    if ! create_postgres "$pg_server" Burstable Standard_B1ms "$password"; then
      echo "::warning::Azure refused Burstable PostgreSQL; trying General Purpose"
      # Remove what the refused create may have left: a second server would
      # end up in the cassette. The name can stay reserved, hence a new one.
      az postgres flexible-server delete -g "$RG_EASTUS2" -n "$pg_server" --yes -o none 2>/dev/null || true
      create_postgres "sigcomply-e2e-pg2-${REFRESH_SUFFIX}" GeneralPurpose Standard_D2ds_v5 "$password"
    fi
  ) &
  pids+=("$!")
  names+=("PostgreSQL server")
  az cosmosdb create -g "$RG_EASTUS2" -n "$cosmos" \
    --locations regionName=eastus2 failoverPriority=0 isZoneRedundant=False \
    --capabilities EnableServerless --backup-policy-type Continuous --continuous-tier Continuous7Days \
    --public-network-access DISABLED --tags "${TAGS[@]}" -o none &
  pids+=("$!")
  names+=("Cosmos DB account")
  for i in "${!pids[@]}"; do
    wait "${pids[$i]}" || {
      echo "::error::creating the ${names[$i]} failed"
      failed=$((failed + 1))
    }
  done
  [ "$failed" = 0 ] || die "$failed Azure creation(s) failed"
}

# Not `az ... wait`: that exits 0 when it times out.
wait_ready() {
  local WAIT_FAIL_STATES="Failed Canceled"
  echo "waiting for the VM"
  wait_for "VM $VM_NAME" 1200 Succeeded \
    az vm show -g "$RG_EASTUS" -n "$VM_NAME" --query provisioningState -o tsv
  echo "waiting for AKS"
  wait_for "AKS $AKS_NAME" 1800 Succeeded \
    az aks show -g "$RG_EASTUS" -n "$AKS_NAME" --query provisioningState -o tsv
}

refresh_init
case "${1:-}" in
  preflight) preflight ;;
  create) create ;;
  wait) wait_ready ;;
  *) die "usage: $(basename "$0") preflight|create|wait" ;;
esac
