#!/usr/bin/env bash
#
# Deletes AWS resources left by the cassette refresh: EKS clusters, RDS
# instances, EC2 instances, KMS keys and CloudWatch log groups tagged
# sigcomply-e2e=cassette-refresh, past expiry or older than --age. Dry run
# unless --force. Usage and rules: scripts/refresh/lib.sh, and
# docs/claude/cassette-refresh.md. Account-agnostic: the account is whatever
# the ambient credentials reach; the region is the one the cassettes use.
set -euo pipefail
# shellcheck source=scripts/refresh/lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

REGION="${AWS_REGION:-us-east-1}"
# shellcheck disable=SC2034 # read by sweep_pass in lib.sh
SWEEP_GONE='NotFound|ResourceNotFoundException|is pending deletion|KMSInvalidStateException|already being deleted'

# jq: one record (lib.sh, sweep_list) from an object whose .tags is a key/value map.
TSV_JQ='select(.tags[$k] == $v)
  | [$kind, .id, (.tags[$run] // ""), (.tags[$created] // ""), (.tags[$expires] // ""), (.extra // ""), (.label // "")]
  | map(tostring) | join("\u001f")'

tsv() { # <kind>; reads objects {id, tags, extra, label} on stdin
  jq -r --arg kind "$1" --arg k "$REFRESH_TAG_NAME" --arg v "$REFRESH_TAG_VALUE" \
    --arg run "$REFRESH_RUN_TAG" --arg created "$REFRESH_CREATED_TAG" --arg expires "$REFRESH_EXPIRES_TAG" \
    "$TSV_JQ"
}

# Slowest deletions first, so the waits overlap.
sweep_list() {
  local names name out
  names="$(aws eks list-clusters --region "$REGION" --output json)" || return 1
  for name in $(jq -r '.clusters[]?' <<<"$names"); do
    if ! out="$(aws eks describe-cluster --name "$name" --region "$REGION" --output json 2>&1)"; then
      grep -Eq "$SWEEP_GONE" <<<"$out" && continue
      return 1
    fi
    jq -c '.cluster | {id: .name, tags: (.tags // {}), extra: .status}' <<<"$out" | tsv eks || return 1
  done

  aws rds describe-db-instances --region "$REGION" --output json |
    jq -c '.DBInstances[]? | {id: .DBInstanceIdentifier, extra: .DBInstanceStatus,
      tags: (reduce (.TagList // [])[] as $t ({}; .[$t.Key] = $t.Value))}' |
    tsv rds || return 1

  aws ec2 describe-instances --region "$REGION" \
    --filters "Name=tag:${REFRESH_TAG_NAME},Values=${REFRESH_TAG_VALUE}" \
    "Name=instance-state-name,Values=pending,running,shutting-down,stopping,stopped" \
    --output json |
    jq -c '.Reservations[]?.Instances[]? | {id: .InstanceId, extra: .State.Name,
      tags: (reduce (.Tags // [])[] as $t ({}; .[$t.Key] = $t.Value))}' |
    tsv ec2 || return 1

  # Key IDs and log group names, not ARNs: the log is public and an ARN
  # names the account.
  local mappings arn id kstate
  mappings="$(aws resourcegroupstaggingapi get-resources --region "$REGION" \
    --tag-filters "Key=${REFRESH_TAG_NAME},Values=${REFRESH_TAG_VALUE}" \
    --resource-type-filters kms:key logs:log-group --output json)" || return 1
  while IFS= read -r obj; do
    [ -n "$obj" ] || continue
    arn="$(jq -r '.ResourceARN' <<<"$obj")"
    case "$arn" in
      arn:*:kms:*:key/*)
        id="${arn##*:key/}"
        # The tagging API keeps listing a key scheduled for deletion; that
        # key is gone as far as the refresh is concerned.
        kstate="$(aws kms describe-key --key-id "$id" --region "$REGION" --query KeyMetadata.KeyState --output text 2>&1)" || {
          grep -Eq "$SWEEP_GONE" <<<"$kstate" && continue
          return 1
        }
        [ "$kstate" = PendingDeletion ] && continue
        jq -c --arg id "$id" '{id: $id, tags: (reduce (.Tags // [])[] as $t ({}; .[$t.Key] = $t.Value))}' <<<"$obj" | tsv kms
        ;;
      arn:*:logs:*:log-group:*)
        id="${arn##*:log-group:}"
        id="${id%:\*}"
        jq -c --arg id "$id" '{id: $id, tags: (reduce (.Tags // [])[] as $t ({}; .[$t.Key] = $t.Value))}' <<<"$obj" | tsv logs
        ;;
    esac
  done < <(jq -c '.ResourceTagMappingList[]?' <<<"$mappings")
}

sweep_delete() {
  local kind="$1" id="$2" extra="$3"
  case "$kind" in
    eks)
      # shellcheck disable=SC2034 # cleared by sweep_pass in lib.sh
      SWEEP_BLOCKED=1
      [ "$extra" = DELETING ] && return 0
      aws eks delete-cluster --name "$id" --region "$REGION"
      ;;
    rds)
      [ "$extra" = deleting ] && return 0
      # Provisioned with deletion protection on, so the cassette shows it.
      aws rds modify-db-instance --db-instance-identifier "$id" --no-deletion-protection \
        --apply-immediately --region "$REGION"
      aws rds delete-db-instance --db-instance-identifier "$id" --skip-final-snapshot \
        --delete-automated-backups --region "$REGION"
      ;;
    ec2)
      [ "$extra" = shutting-down ] && return 0
      aws ec2 terminate-instances --instance-ids "$id" --region "$REGION"
      ;;
    kms)
      # The cluster's secrets are encrypted with it.
      [ -z "$SWEEP_BLOCKED" ] || return "$SWEEP_LATER"
      aws kms schedule-key-deletion --key-id "$id" --pending-window-in-days 7 --region "$REGION"
      ;;
    logs)
      # A cluster that is still shutting down creates its log group again,
      # without the refresh tags, where no sweep would find it.
      [ -z "$SWEEP_BLOCKED" ] || return "$SWEEP_LATER"
      aws logs delete-log-group --log-group-name "$id" --region "$REGION"
      ;;
    *) return 1 ;;
  esac
}

sweep_main "$@"
