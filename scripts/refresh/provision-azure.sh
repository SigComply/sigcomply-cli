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
#   PostgreSQL  flexible server, General Purpose D2ds_v5, no public access, in
#               the first of PG_REGIONS that takes it (Azure refused the
#               subscription a Burstable one in eastus, eastus2 and westus3)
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
PG_SIZE="Standard_D2ds_v5"
# A resource's region need not be its group's, so all tries share one group.
PG_REGIONS=(westus3 centralus canadacentral)
PG_TIMEOUT=600     # seconds a region gets
CREATE_TIMEOUT=900 # seconds each other blocking create gets
# create and wait share this, so a slow Azure still leaves the 60-minute job
# time to compile before them and to record after them.
BUDGET=2400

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

# limit <seconds> <command...>: az waits for a create for as long as Azure
# takes. macOS has no timeout; there the command runs without one.
limit() {
  local secs="$1"
  shift
  if command -v timeout >/dev/null; then timeout "$secs" "$@"; else "$@"; fi
}

# lost <recorder> <message>: a resource Azure did not give us costs only its
# own recording. The workflow names a file in REFRESH_NOT_CREATED, skips the
# recorders listed in it, and fails the job at the end.
lost() {
  echo "::error::$2"
  echo "$1" >>"$NOT_CREATED"
}

is_lost() { grep -qxF "$1" "$NOT_CREATED"; }

# postgres_offered <region>: false only when Azure says the region or the size
# is closed to the subscription. An open answer is no promise of capacity.
postgres_offered() {
  local caps rc=0
  caps="$(az postgres flexible-server list-skus -l "$1" -o json 2>/dev/null)" && [ -n "$caps" ] || return 0
  jq -e --arg sku "$PG_SIZE" '
    (length > 0)
    and ([.[].supportedFeatures[]? | select(.name == "OfferRestricted" and .status == "Enabled")] | length == 0)
    and ([.[].supportedServerEditions] | any(. == null) | not or error("no editions"))
    and ([.[].supportedServerEditions[]?.supportedServerSkus[]?.name | ascii_downcase] | index($sku | ascii_downcase) != null)
  ' <<<"$caps" >/dev/null || rc=$?
  # Only a clear "no" (1) closes a region; an answer jq cannot read does not.
  [ "$rc" != 1 ]
}

delete_postgres() {
  limit 120 az postgres flexible-server delete -g "$RG_EASTUS2" -n "$1" --yes -o none 2>/dev/null
}

# create_postgres <password>: the first region that takes the server. Each try
# has its own name, since a refused one can stay reserved.
create_postgres() {
  local region name undeleted=() n=0
  for region in "${PG_REGIONS[@]}"; do
    n=$((n + 1))
    name="sigcomply-e2e-pg${n}-${REFRESH_SUFFIX}"
    if ! postgres_offered "$region"; then
      echo "PostgreSQL $PG_SIZE is not offered in $region"
      continue
    fi
    echo "creating PostgreSQL in $region"
    if limit "$PG_TIMEOUT" az postgres flexible-server create -g "$RG_EASTUS2" -n "$name" -l "$region" \
      --tier GeneralPurpose --sku-name "$PG_SIZE" --storage-size 32 --version 16 \
      --public-access Disabled --admin-user e2eadmin --admin-password "$1" \
      --tags "${TAGS[@]}" --yes -o none; then
      for name in ${undeleted[@]+"${undeleted[@]}"}; do
        delete_postgres "$name" || echo "::warning::a failed PostgreSQL server is still there; the SQL recording may be refused"
      done
      return 0
    fi
    echo "::warning::PostgreSQL could not be created in $region"
    # Remove what the failed create may have left: a second server would end
    # up in the cassette.
    delete_postgres "$name" || undeleted+=("$name")
  done
  return 1
}

create() {
  local password sql_server cosmos pids=() tests=() names=() i
  tags
  echo $(($(now) + BUDGET)) >"$NOT_CREATED.deadline"
  password="$(random_password)"
  # Server and account names are global DNS names, so they carry the run's
  # suffix (removed from the cassettes by scripts/cassettescrub).
  sql_server="sigcomply-e2e-sql-${REFRESH_SUFFIX}"
  cosmos="sigcomply-e2e-cosmos-${REFRESH_SUFFIX}"

  echo "starting AKS cluster $AKS_NAME and VM $VM_NAME"
  # The DNS prefix is explicit because the default holds the first characters
  # of the subscription ID, and the cassette records the name.
  az aks create -g "$RG_EASTUS" -n "$AKS_NAME" --tier free --node-count 1 \
    --dns-name-prefix "$AKS_NAME" --node-vm-size "$AKS_SIZE" --generate-ssh-keys \
    --tags "${TAGS[@]}" --no-wait -o none || lost TestRecordAKS "Azure refused the AKS cluster"
  az vm create -g "$RG_EASTUS" -n "$VM_NAME" --image Ubuntu2204 --size "$VM_SIZE" \
    --public-ip-address "" --nsg "" --admin-username e2eadmin --generate-ssh-keys \
    --os-disk-delete-option Delete --nic-delete-option Delete --storage-sku StandardSSD_LRS \
    --tags "${TAGS[@]}" --no-wait -o none || lost TestRecordCompute "Azure refused the VM"

  # These commands have no reliable --no-wait; run them side by side.
  echo "creating SQL server, PostgreSQL server and Cosmos DB account"
  (
    limit "$CREATE_TIMEOUT" az sql server create -g "$RG_WESTUS3" -n "$sql_server" -l westus3 \
      --admin-user e2eadmin --admin-password "$password" --enable-public-network false \
      --tags "${TAGS[@]}" -o none
    limit "$CREATE_TIMEOUT" az sql db create -g "$RG_WESTUS3" -s "$sql_server" -n e2edb --service-objective Basic \
      --backup-storage-redundancy Local --tags "${TAGS[@]}" -o none
  ) &
  pids+=("$!")
  tests+=(TestRecordSQL)
  names+=("SQL server and database")
  create_postgres "$password" &
  pids+=("$!")
  tests+=(TestRecordSQL)
  names+=("PostgreSQL server")
  limit "$CREATE_TIMEOUT" az cosmosdb create -g "$RG_EASTUS2" -n "$cosmos" \
    --locations regionName=eastus2 failoverPriority=0 isZoneRedundant=False \
    --capabilities EnableServerless --backup-policy-type Continuous --continuous-tier Continuous7Days \
    --public-network-access DISABLED --tags "${TAGS[@]}" -o none &
  pids+=("$!")
  tests+=(TestRecordCosmos)
  names+=("Cosmos DB account")
  for i in "${!pids[@]}"; do
    wait "${pids[$i]}" || lost "${tests[$i]}" "creating the ${names[$i]} failed"
  done
}

# time_left: seconds of the budget left, at least a minute and at most 20.
time_left() {
  local left=1200 deadline
  if [ -s "$NOT_CREATED.deadline" ]; then
    deadline="$(cat "$NOT_CREATED.deadline")"
    left=$((deadline - $(now)))
  fi
  [ "$left" -le 1200 ] || left=1200
  [ "$left" -ge 60 ] || left=60
  echo "$left"
}

# Not `az ... wait`: that exits 0 when it times out.
wait_ready() {
  local WAIT_FAIL_STATES="Failed Canceled"
  if ! is_lost TestRecordCompute; then
    echo "waiting for the VM"
    (wait_for "VM $VM_NAME" "$(time_left)" Succeeded \
      az vm show -g "$RG_EASTUS" -n "$VM_NAME" --query provisioningState -o tsv) ||
      lost TestRecordCompute "the VM did not become ready"
  fi
  if ! is_lost TestRecordAKS; then
    echo "waiting for AKS"
    (wait_for "AKS $AKS_NAME" "$(time_left)" Succeeded \
      az aks show -g "$RG_EASTUS" -n "$AKS_NAME" --query provisioningState -o tsv) ||
      lost TestRecordAKS "the AKS cluster did not become ready"
  fi
}

# finish: without a caller that reads REFRESH_NOT_CREATED, any loss fails.
finish() {
  [ -n "${REFRESH_NOT_CREATED:-}" ] || [ ! -s "$NOT_CREATED" ] || die "not every Azure resource is there"
}

refresh_init
NOT_CREATED="${REFRESH_NOT_CREATED:-$(mktemp)}"
touch "$NOT_CREATED"
case "${1:-}" in
  preflight) preflight ;;
  create)
    create
    finish
    ;;
  wait)
    wait_ready
    finish
    ;;
  *) die "usage: $(basename "$0") preflight|create|wait" ;;
esac
