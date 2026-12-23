#!/usr/bin/env bash
#
# Creates the AWS resources the cassette refresh records, in the cheapest
# shape that still shows the posture the conformance tests pin:
#   EC2  t3.micro, public IP, encrypted gp3 root, IMDSv2; it also shuts
#        itself down (terminate on shutdown) after three hours
#   RDS  PostgreSQL db.t4g.micro, 20 GB, single-AZ, encrypted, 1-day
#        backups, deletion protection, default parameter group (forces SSL)
#   EKS  control plane only, private endpoint, API logging into a
#        pre-created log group that keeps one day, secrets encrypted with
#        a new KMS key
# Every resource carries the refresh tags (scripts/refresh/lib.sh).
#
#   provision-aws.sh create   start every creation; returns in about a minute
#   provision-aws.sh wait     wait until all of them are ready
#
# Needs REFRESH_RUN_ID and AWS_EKS_CLUSTER_ROLE_ARN (the permanent cluster
# role the EKS control plane assumes). The account is whatever the ambient
# credentials reach; the region is the one the cassettes are recorded in.
set -euo pipefail
# shellcheck source=scripts/refresh/lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

REGION="us-east-1"
EC2_NAME="sigcomply-e2e-ec2"
RDS_ID="sigcomply-e2e-rds"
EKS_NAME="sigcomply-e2e-eks"
EKS_LOG_GROUP="/aws/eks/${EKS_NAME}/cluster"
# EKS refuses some us-east-1 zones; it accepts these two.
EKS_ZONES="us-east-1a,us-east-1b"

# create_log_group <account's KMS key ARN> <tags>: EKS can leave its log group
# behind untagged; take that one over, so the sweeper sees it again.
create_log_group() {
  local key_arn="$1" tags_kv="$2" err part account try
  if ! err="$(aws logs create-log-group --region "$REGION" --log-group-name "$EKS_LOG_GROUP" --tags "$tags_kv" 2>&1)"; then
    grep -q ResourceAlreadyExistsException <<<"$err" ||
      die "creating the EKS log group failed ($(error_codes <<<"$err"))"
    echo "the EKS log group exists already; tagging it"
    IFS=: read -r _ part _ _ account _ <<<"$key_arn"
    aws logs tag-resource --region "$REGION" --tags "$tags_kv" \
      --resource-arn "arn:${part}:logs:${REGION}:${account}:log-group:${EKS_LOG_GROUP}"
  fi
  # The role may change only tagged groups, and a new tag takes a moment.
  for try in 1 2 3 4 5 6; do
    if err="$(aws logs put-retention-policy --region "$REGION" --log-group-name "$EKS_LOG_GROUP" --retention-in-days 1 2>&1)"; then
      return 0
    fi
    [ "$try" = 6 ] || sleep "${WAIT_POLL:-20}"
  done
  die "setting the log group's retention failed ($(error_codes <<<"$err"))"
}

create() {
  [ -n "${AWS_EKS_CLUSTER_ROLE_ARN:-}" ] || die "set AWS_EKS_CLUSTER_ROLE_ARN"
  local tags_kv tags_key tags_rds tags_kms ec2_tags subnets subnet_list ami key_arn
  tags_kv="${REFRESH_TAG_NAME}=${REFRESH_TAG_VALUE},${REFRESH_RUN_TAG}=${REFRESH_RUN_ID},${REFRESH_CREATED_TAG}=${REFRESH_CREATED},${REFRESH_EXPIRES_TAG}=${REFRESH_EXPIRES}"
  tags_key="{Key=${REFRESH_TAG_NAME},Value=${REFRESH_TAG_VALUE}},{Key=${REFRESH_RUN_TAG},Value=${REFRESH_RUN_ID}},{Key=${REFRESH_CREATED_TAG},Value=${REFRESH_CREATED}},{Key=${REFRESH_EXPIRES_TAG},Value=${REFRESH_EXPIRES}}"
  tags_rds=(
    "Key=${REFRESH_TAG_NAME},Value=${REFRESH_TAG_VALUE}" "Key=${REFRESH_RUN_TAG},Value=${REFRESH_RUN_ID}"
    "Key=${REFRESH_CREATED_TAG},Value=${REFRESH_CREATED}" "Key=${REFRESH_EXPIRES_TAG},Value=${REFRESH_EXPIRES}"
  )
  tags_kms=(
    "TagKey=${REFRESH_TAG_NAME},TagValue=${REFRESH_TAG_VALUE}" "TagKey=${REFRESH_RUN_TAG},TagValue=${REFRESH_RUN_ID}"
    "TagKey=${REFRESH_CREATED_TAG},TagValue=${REFRESH_CREATED}" "TagKey=${REFRESH_EXPIRES_TAG},TagValue=${REFRESH_EXPIRES}"
  )

  subnets="$(aws ec2 describe-subnets --region "$REGION" \
    --filters Name=default-for-az,Values=true "Name=availability-zone,Values=${EKS_ZONES}" \
    --query 'Subnets[].SubnetId' --output text)"
  read -r -a subnet_list <<<"$subnets"
  [ "${#subnet_list[@]}" -ge 2 ] || die "need the default VPC's subnets in ${EKS_ZONES}"

  # EKS first: it takes longest.
  echo "creating the KMS key and log group for EKS"
  key_arn="$(aws kms create-key --region "$REGION" --description "sigcomply-e2e cassette refresh" \
    --tags "${tags_kms[@]}" --query KeyMetadata.Arn --output text)"
  create_log_group "$key_arn" "$tags_kv"
  echo "creating EKS cluster $EKS_NAME"
  aws eks create-cluster --region "$REGION" --name "$EKS_NAME" \
    --role-arn "$AWS_EKS_CLUSTER_ROLE_ARN" \
    --resources-vpc-config "subnetIds=${subnet_list[0]},${subnet_list[1]},endpointPublicAccess=false,endpointPrivateAccess=true" \
    --encryption-config "[{\"resources\":[\"secrets\"],\"provider\":{\"keyArn\":\"${key_arn}\"}}]" \
    --logging '{"clusterLogging":[{"types":["api"],"enabled":true}]}' \
    --tags "$tags_kv" >/dev/null

  echo "creating RDS instance $RDS_ID"
  aws rds create-db-instance --region "$REGION" --db-instance-identifier "$RDS_ID" \
    --engine postgres --db-instance-class db.t4g.micro \
    --allocated-storage 20 --storage-type gp3 --storage-encrypted \
    --backup-retention-period 1 --deletion-protection \
    --no-multi-az --no-publicly-accessible \
    --master-username e2eadmin --master-user-password "$(random_password)" \
    --tags "${tags_rds[@]}" >/dev/null

  echo "creating EC2 instance $EC2_NAME"
  ami="$(aws ssm get-parameter --region "$REGION" \
    --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64 \
    --query Parameter.Value --output text)"
  ec2_tags="{Key=Name,Value=${EC2_NAME}},${tags_key}"
  aws ec2 run-instances --region "$REGION" --image-id "$ami" --instance-type t3.micro \
    --subnet-id "${subnet_list[0]}" --associate-public-ip-address \
    --block-device-mappings '[{"DeviceName":"/dev/xvda","Ebs":{"Encrypted":true,"VolumeSize":8,"VolumeType":"gp3","DeleteOnTermination":true}}]' \
    --metadata-options HttpTokens=required,HttpEndpoint=enabled \
    --instance-initiated-shutdown-behavior terminate \
    --user-data "$(printf '#!/bin/sh\nshutdown -h +%d\n' $((REFRESH_TTL / 60)))" \
    --tag-specifications "ResourceType=instance,Tags=[${ec2_tags}]" "ResourceType=volume,Tags=[${tags_key}]" \
    --count 1 >/dev/null
}

wait_ready() {
  echo "waiting for EC2"
  aws ec2 wait instance-running --region "$REGION" \
    --filters "Name=tag:${REFRESH_RUN_TAG},Values=${REFRESH_RUN_ID}"
  echo "waiting for RDS"
  WAIT_FAIL_STATES="failed deleting incompatible-network incompatible-parameters incompatible-restore incompatible-create insufficient-capacity inaccessible-encryption-credentials" \
    wait_for "RDS $RDS_ID" 1800 available \
    aws rds describe-db-instances --region "$REGION" --db-instance-identifier "$RDS_ID" \
    --query 'DBInstances[0].DBInstanceStatus' --output text
  echo "waiting for EKS"
  WAIT_FAIL_STATES="FAILED DELETING" wait_for "EKS $EKS_NAME" 1800 ACTIVE \
    aws eks describe-cluster --region "$REGION" --name "$EKS_NAME" --query cluster.status --output text
}

refresh_init
case "${1:-}" in
  create) create ;;
  wait) wait_ready ;;
  *) die "usage: $(basename "$0") create|wait" ;;
esac
