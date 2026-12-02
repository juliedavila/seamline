#!/usr/bin/env bash
# Applies deploy/aws to a local AWS emulator and reports what happened. It is
# a probe: it exits 0 so the report is always printed. The AWS CLI must
# already be pointed at the emulator.
set -uo pipefail
cd "$(dirname "$0")/../../../.." || exit 1

account="$(aws sts get-caller-identity --query Account --output text 2>/dev/null)"
[ "$account" = "000000000000" ] || { echo "Not an emulator (account: ${account:-none}). Stopping." >&2; exit 1; }

work="$(mktemp -d)"
cp deploy/aws/*.tf deploy/aws/.terraform.lock.hcl "$work/"
cp deploy/aws/test/emulator/provider.tf "$work/"
cp deploy/aws/test/emulator/emulator.tfvars "$work/"

# The two secrets the Terraform expects to exist already.
key_arn="$(aws secretsmanager create-secret --name seamline-ticket-key --secret-string placeholder --query ARN --output text)"
token_arn="$(aws secretsmanager create-secret --name seamline-broker-token --secret-string placeholder --query ARN --output text)"

cd "$work" || exit 1
terraform init -input=false -lockfile=readonly > init.log 2>&1 || { tail -20 init.log; exit 0; }
terraform apply -input=false -auto-approve -no-color -var-file=emulator.tfvars \
  -var "ticket_private_key_secret_arn=$key_arn" -var "broker_token_secret_arn=$token_arn" > apply.log 2>&1
code=$?

echo "== terraform apply exit code: $code"
grep -E "^(Apply complete|Plan:)" apply.log || true
echo
echo "== Resources created ($(terraform state list 2>/dev/null | wc -l))"
terraform state list 2>/dev/null | sed 's/\[.*//' | sort | uniq -c
echo
echo "== Errors"
awk '/Error:/{show=14} show>0{print substr($0,1,400); show--}' apply.log | head -160
[ "$code" = 0 ] && echo "none"

echo
echo "== What the emulator did with the services Terraform started"
cluster="$(terraform output -raw cluster_name 2>/dev/null || aws ecs list-clusters --query 'clusterArns[0]' --output text)"
sleep 45
for arn in $(aws ecs list-tasks --cluster "$cluster" --desired-status RUNNING --query 'taskArns' --output text 2>/dev/null) \
           $(aws ecs list-tasks --cluster "$cluster" --desired-status STOPPED --query 'taskArns' --output text 2>/dev/null); do
  aws ecs describe-tasks --cluster "$cluster" --tasks "$arn" --output json |
    jq -c '.tasks[0] | {group, lastStatus, stopCode, stoppedReason: (.stoppedReason // "" | .[0:200]), containers: [.containers[]? | {name, lastStatus, exitCode}]}'
done
exit 0
