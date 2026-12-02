#!/usr/bin/env bash
# Runs the AWS CLI calls Seamline makes against whatever endpoint the AWS
# CLI is pointed at, and reports which ones work. It is a probe, not a test:
# it exits 0 and prints a table, so one unsupported call does not hide the
# rest. Point the CLI at a local emulator first; never at a real account.
set -uo pipefail

account="$(aws sts get-caller-identity --query Account --output text 2>/dev/null)"
if [ "$account" != "000000000000" ]; then
  echo "This does not look like an emulator (account: ${account:-none}). Stopping." >&2
  exit 1
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
results="$work/results"
: > "$results"

# probe NAME COMMAND...: record ok, or the first line of the error.
probe() {
  name="$1"
  shift
  if out="$("$@" 2>&1)"; then
    printf '%s|ok|\n' "$name" >> "$results"
  else
    printf '%s|FAILED|%s\n' "$name" "$(echo "$out" | tr '\n' ' ' | cut -c1-160)" >> "$results"
  fi
  LAST="$out"
}

bucket="seamline-probe-$$"
echo '{"job_id":"probe"}' > "$work/job.json"
mkdir -p "$work/evidence" && echo evidence > "$work/evidence/a.txt"

echo "== S3: what the sinks and the ECS runner use"
probe "s3api create-bucket" aws s3api create-bucket --bucket "$bucket"
probe "s3 cp (upload a file)" aws s3 cp "$work/job.json" "s3://$bucket/in/job.json" --only-show-errors
probe "s3 cp (download a file)" aws s3 cp "s3://$bucket/in/job.json" "$work/back.json" --only-show-errors
probe "the downloaded file matches" cmp "$work/job.json" "$work/back.json"
probe "s3 cp --recursive (evidence)" aws s3 cp "$work/evidence" "s3://$bucket/evidence" --recursive --only-show-errors

echo "== SQS: what the sqs sink uses"
probe "sqs create-queue" aws sqs create-queue --queue-name "seamline-probe-$$" --query QueueUrl --output text
queue="$LAST"
probe "sqs send-message (body from a file)" aws sqs send-message --queue-url "$queue" --message-body "file://$work/job.json" --output json
probe "sqs receive-message" aws sqs receive-message --queue-url "$queue" --query 'Messages[0].Body' --output text
[ "$LAST" = "$(cat "$work/job.json")" ] && r=ok || r=FAILED
printf 'the received message matches|%s|\n' "$r" >> "$results"

echo "== Secrets Manager: where the AWS target keeps the signing key and registry"
probe "secretsmanager create-secret" aws secretsmanager create-secret --name "seamline-probe-$$" --secret-string '{"k":"v"}'
probe "secretsmanager get-secret-value" aws secretsmanager get-secret-value --secret-id "seamline-probe-$$" --query SecretString --output text

echo "== ECS: what the ECS runner uses"
cat > "$work/taskdef.json" <<JSON
{"family":"seamline-probe","networkMode":"awsvpc","requiresCompatibilities":["FARGATE"],"cpu":"256","memory":"512",
 "containerDefinitions":[{"name":"plugin","image":"public.ecr.aws/docker/library/busybox:stable","essential":true,
   "command":["sh","-c","echo hello from the task"]}]}
JSON
cat > "$work/overrides.json" <<JSON
{"containerOverrides":[{"name":"plugin","environment":[{"name":"SEAMLINE_PROBE","value":"1"}]}]}
JSON
# The emulator checks that the subnet and security group exist, so make them.
probe "ec2 create-vpc" aws ec2 create-vpc --cidr-block 10.42.0.0/16 --query Vpc.VpcId --output text
vpc="$LAST"
probe "ec2 create-subnet" aws ec2 create-subnet --vpc-id "$vpc" --cidr-block 10.42.1.0/24 --query Subnet.SubnetId --output text
subnet="$LAST"
probe "ec2 create-security-group" aws ec2 create-security-group --group-name seamline-probe --description probe --vpc-id "$vpc" --query GroupId --output text
group="$LAST"
probe "ecs create-cluster" aws ecs create-cluster --cluster-name seamline-probe
probe "ecs register-task-definition" aws ecs register-task-definition --cli-input-json "file://$work/taskdef.json"
probe "ecs run-task (FARGATE, with overrides)" aws ecs run-task --cluster seamline-probe --launch-type FARGATE \
  --task-definition seamline-probe --count 1 --overrides "file://$work/overrides.json" \
  --network-configuration "awsvpcConfiguration={subnets=[$subnet],securityGroups=[$group],assignPublicIp=DISABLED}" \
  --query 'tasks[0].taskArn' --output text
task="$LAST"
probe "ecs describe-tasks" aws ecs describe-tasks --cluster seamline-probe --tasks "$task" --output json
echo "--- describe-tasks said:"
echo "$LAST" | jq -c '.tasks[0] | {lastStatus, desiredStatus, stopCode, containers: [.containers[]? | {name, lastStatus, exitCode}]}' 2> /dev/null || echo "$LAST" | head -5
# Does the task run? A real task whose container exits goes PENDING,
# RUNNING, STOPPED and reports the container's exit code.
for wait in 10 20 30; do
  sleep 10
  echo "--- after $wait seconds:"
  aws ecs describe-tasks --cluster seamline-probe --tasks "$task" --output json 2>&1 |
    jq -c '.tasks[0] | {lastStatus, stopCode, stoppedReason, containers: [.containers[]? | {name, lastStatus, exitCode}]}' 2> /dev/null || true
done
echo "--- containers on this machine while the task exists:"
docker ps -a --format '{{.Image}} {{.Status}}' 2> /dev/null | head -5 || true
# The same task in a subnet that can reach the internet. If the emulator
# really runs containers, this one pulls its image, prints and exits 0.
probe "ec2 create-internet-gateway" aws ec2 create-internet-gateway --query InternetGateway.InternetGatewayId --output text
igw="$LAST"
probe "ec2 attach-internet-gateway" aws ec2 attach-internet-gateway --internet-gateway-id "$igw" --vpc-id "$vpc"
probe "ec2 create-subnet (public)" aws ec2 create-subnet --vpc-id "$vpc" --cidr-block 10.42.2.0/24 --query Subnet.SubnetId --output text
public="$LAST"
probe "ec2 create-route-table" aws ec2 create-route-table --vpc-id "$vpc" --query RouteTable.RouteTableId --output text
table="$LAST"
probe "ec2 create-route (to the internet)" aws ec2 create-route --route-table-id "$table" --destination-cidr-block 0.0.0.0/0 --gateway-id "$igw"
probe "ec2 associate-route-table" aws ec2 associate-route-table --route-table-id "$table" --subnet-id "$public"
probe "ec2 describe-security-groups" aws ec2 describe-security-groups --group-ids "$group" --query 'SecurityGroups[0].IpPermissionsEgress' --output json
probe "ecs run-task (subnet with an internet route)" aws ecs run-task --cluster seamline-probe --launch-type FARGATE \
  --task-definition seamline-probe --count 1 \
  --network-configuration "awsvpcConfiguration={subnets=[$public],securityGroups=[$group],assignPublicIp=ENABLED}" \
  --query 'tasks[0].taskArn' --output text
online="$LAST"
for wait in 15 30 45 60; do
  sleep 15
  echo "--- task with an internet route, after $wait seconds:"
  aws ecs describe-tasks --cluster seamline-probe --tasks "$online" --output json 2>&1 |
    jq -c '.tasks[0] | {lastStatus, stopCode, stoppedReason: (.stoppedReason // "" | .[0:200]), containers: [.containers[]? | {name, lastStatus, exitCode}]}' 2> /dev/null || true
done

probe "ecs stop-task" aws ecs stop-task --cluster seamline-probe --task "$task" --reason "Seamline time limit"

echo
echo "== Result"
printf '%-42s %-7s %s\n' CALL RESULT DETAIL
while IFS='|' read -r name result detail; do
  printf '%-42s %-7s %s\n' "$name" "$result" "$detail"
done < "$results"
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  {
    echo "### AWS emulator probe"
    echo
    echo "| Call | Result | Detail |"
    echo "| --- | --- | --- |"
    while IFS='|' read -r name result detail; do echo "| $name | $result | \`${detail:- }\` |"; done < "$results"
  } >> "$GITHUB_STEP_SUMMARY"
fi
exit 0
