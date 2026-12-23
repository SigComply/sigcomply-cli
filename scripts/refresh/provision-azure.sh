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
#               westus3 has no Burstable capacity for the test subscription)
#   Cosmos DB   serverless, continuous (point-in-time) backup (eastus2)
# Every resource carries the refresh tags (scripts/refresh/lib.sh).
#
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

tags() {
  TAGS=(
    "${REFRESH_TAG_NAME}=${REFRESH_TAG_VALUE}" "${REFRESH_RUN_TAG}=${REFRESH_RUN_ID}"
    "${REFRESH_CREATED_TAG}=${REFRESH_CREATED}" "${REFRESH_EXPIRES_TAG}=${REFRESH_EXPIRES}"
  )
}

create() {
  local password sql_server pg_server cosmos pids=() pid failed=0
  tags
  password="$(random_password)"
  # Server and account names are global DNS names, so they carry the run's
  # suffix (removed from the cassettes by scripts/cassettescrub).
  sql_server="sigcomply-e2e-sql-${REFRESH_SUFFIX}"
  pg_server="sigcomply-e2e-pg-${REFRESH_SUFFIX}"
  cosmos="sigcomply-e2e-cosmos-${REFRESH_SUFFIX}"

  echo "starting AKS cluster $AKS_NAME and VM $VM_NAME"
  az aks create -g "$RG_EASTUS" -n "$AKS_NAME" --tier free --node-count 1 \
    --node-vm-size Standard_D2as_v4 --generate-ssh-keys --tags "${TAGS[@]}" --no-wait -o none
  az vm create -g "$RG_EASTUS" -n "$VM_NAME" --image Ubuntu2204 --size "$VM_SIZE" \
    --public-ip-address "" --nsg "" --admin-username e2eadmin --generate-ssh-keys \
    --os-disk-delete-option Delete --nic-delete-option Delete --storage-sku StandardSSD_LRS \
    --tags "${TAGS[@]}" --no-wait -o none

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
  az postgres flexible-server create -g "$RG_EASTUS2" -n "$pg_server" -l eastus2 \
    --tier Burstable --sku-name Standard_B1ms --storage-size 32 --version 16 \
    --public-access Disabled --admin-user e2eadmin --admin-password "$password" \
    --tags "${TAGS[@]}" --yes -o none &
  pids+=("$!")
  az cosmosdb create -g "$RG_EASTUS2" -n "$cosmos" \
    --locations regionName=eastus2 failoverPriority=0 isZoneRedundant=False \
    --capabilities EnableServerless --backup-policy-type Continuous --continuous-tier Continuous7Days \
    --public-network-access DISABLED --tags "${TAGS[@]}" -o none &
  pids+=("$!")
  for pid in "${pids[@]}"; do
    wait "$pid" || failed=$((failed + 1))
  done
  [ "$failed" = 0 ] || die "$failed Azure creation(s) failed"
}

wait_ready() {
  echo "waiting for the VM"
  az vm wait -g "$RG_EASTUS" -n "$VM_NAME" --created --timeout 1200 -o none
  echo "waiting for AKS"
  az aks wait -g "$RG_EASTUS" -n "$AKS_NAME" --created --timeout 1800 -o none
}

refresh_init
case "${1:-}" in
  create) create ;;
  wait) wait_ready ;;
  *) die "usage: $(basename "$0") create|wait" ;;
esac
