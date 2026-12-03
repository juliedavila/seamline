# Seamline on AWS

Terraform for running Seamline on ECS Fargate: the harness service, the scope proxy, and one task per plugin per scan.

> **Run twice on AWS, in a test account.** The stack was applied in one region, scanned a target inside the VPC, and was destroyed, twice. The first run passed the [first deployment checks](#first-deployment-checks). The second added personas through a broker, TLS interception, the service's HTTP API and sinks, and found four defects that are now fixed. [What the test runs covered](#what-the-test-runs-covered) lists both, and what neither reached. CI still only checks that this Terraform is valid, builds the images, and exercises the task layout under Docker. Treat your first deployment as a test and work through the same checks. A separate, opt-in workflow (`aws-emulator-spike.yml`) probes AWS's local emulator with the same AWS calls; an emulator does not evaluate IAM policies, so it is not a substitute for those checks.

## What it builds

- **A VPC with private subnets only.** There is no internet gateway and no NAT gateway. AWS services are reached through VPC endpoints.
- **The scope proxy** as a Fargate service, found by plugin tasks at `proxy.<name>.internal:8080`.
- **The harness service** (`seamline serve`) as a Fargate service, with run records and gate baselines on EFS.
- **One task definition per plugin**, each with three containers on one scratch volume.
- **A transit bucket** that job files and plugin output pass through, emptied after a few days.
- **IAM roles**: one for Fargate to pull images and inject configuration, one for the harness service. Plugin tasks and the proxy have none.

## How a plugin runs

| Container | Image | Does |
| --- | --- | --- |
| `fetch` | `seamline-io` | Downloads the job file, makes the work directory writable, installs the helper on the volume |
| `plugin` | The plugin image, unchanged | Runs the plugin's own command, started through the helper so its exit is recorded |
| `collect` | `seamline-io` | Waits for the plugin to exit, uploads its output, and ends the task |

The harness uploads the job file and the plugin's proxy address, which carries its ticket, to the transit bucket. It then starts the task with per-run overrides: presigned S3 URLs for `fetch` and `collect`, and for `plugin` only the path of the file `fetch` will write. The ticket itself is never in the overrides, because CloudTrail records them and `DescribeTasks` shows them to anyone with read access. Afterwards it downloads the output archive and unpacks it as untrusted input.

## What keeps a plugin contained

- **Network.** The plugin security group allows traffic out to the scope proxy, to S3 through the gateway endpoint, and to the interface endpoints Fargate needs to pull the image and write logs. Nothing else, and the VPC has no route to the internet.
- **No credentials.** The task has no task role. Reaching an AWS endpoint gets a plugin nothing.
- **Storage by URL.** Each presigned URL allows one method on one object until shortly after the plugin's time limit. They are given to the helper containers, not to the plugin container. The transit bucket's policy refuses any object read or write that does not come through this VPC's S3 endpoint, so a URL copied from CloudTrail is useless outside the VPC.
- **Targets.** Only the proxy's security group may reach `target_cidr_blocks`, and the proxy enforces the ticket and its own scopes on top.

## What you must add

- **Routing to your pre-production targets**: a peering connection or transit gateway attachment, and a rule on the targets' side admitting the proxy's security group. Never route this VPC to production.
- **Names the VPC may resolve.** A DNS firewall answers only for this stack's own namespace and this region's AWS endpoints. If the proxy reaches your targets or broker by name, list those names in `resolvable_domains`.
- **A way for the harness to read your CI system's signing keys.** To check a pipeline's workload token the harness fetches the issuer's keys, for GitHub from `token.actions.githubusercontent.com`. This VPC has no route to the internet, so that fetch fails and every scan request is refused until you add one: an egress proxy or NAT that allows only the issuer's host, with its name in `resolvable_domains`. Do not give the VPC general internet access to solve this.
- **TLS and ingress for the harness service.** It listens on plain HTTP inside the VPC. Put a load balancer or gateway with a certificate in front, and make sure your CI runners can reach it.
- **Your targets' private CA**, if they are not signed by a publicly trusted one. Pass its PEM in `upstream_ca_pem`; without it the proxy refuses to connect to them over TLS.
- **The identity broker and identity provider**, if you use personas. Pass the broker's address and network range in.
- **Images.** Build and push `seamline-proxy`, `seamline-io` and each plugin with `deploy/local/Dockerfile` and the plugin Dockerfiles, and the harness with `deploy/aws/Dockerfile.harness`.
- **The ticket signing key.** Run `seamline keygen`, store `ticket.key` in a Secrets Manager secret yourself, and pass its ARN. It is kept out of Terraform so it never enters Terraform state.

## Use

```sh
cd deploy/aws
cp example.tfvars my.tfvars   # then edit: every value in the example is a placeholder
terraform init
terraform plan -var-file=my.tfvars
```

`apps` and `ticket_scopes` take the same content as the registry's `apps` section and the proxy's ticket `scopes`, described in [docs/pipelines.md](../../docs/pipelines.md#the-registry) and [docs/proxy.md](../../docs/proxy.md#job-tickets).

## First deployment checks

These are the assumptions that only a real account can confirm. Check them in this order.

1. **Tasks start.** In a VPC with no NAT, image pulls depend on the ECR endpoints and on the S3 endpoint policy allowing ECR's layer bucket. If a task stops with an image pull error, look there first.
2. **The helper runs from the scratch volume.** The `plugin` container starts `/seamline/bin/seamline-io`, which `fetch` copied onto the shared volume. If Fargate refuses to execute from that volume, the plugin container fails at once and the task log says so.
3. **The task ends.** `collect` is the only essential container. Confirm the task stops when it exits, and that a failed `fetch` stops the task instead of leaving it waiting.
4. **Presigned URLs work through the gateway endpoint** and its policy, for both the download and the upload.
5. **The harness role is enough** to run, describe and stop tasks. A missing permission shows up as an error in the run record.
6. **Containment holds.** From a plugin task, confirm that a target is unreachable except through the proxy and that the internet is unreachable. The local stack's `deploy/local/smoke.sh` shows the checks to repeat.
7. **Secrets Manager size.** The registry is stored as one secret, which holds up to 64 KB.

## What the test runs covered

**First run.** One apply of 0.1.1 in a single region, with the images copied into ECR by digest, a deployer role limited to this stack's services, and a demo target running in the same VPC.

| Check | Result |
| --- | --- |
| 1. Tasks start | Passed. The proxy, the harness and a plugin task all pulled their images with no NAT |
| 2. The helper runs from the scratch volume | Passed |
| 3. The task ends | Passed. A plugin task started with no job stopped at once, with `fetch` exiting 1 |
| 4. Presigned URLs through the gateway endpoint | Passed for download and upload. The same objects were refused from outside the VPC, with and without a presigned URL |
| 5. The harness role is enough | Passed. The run finished `complete` with the plugin's finding in the record |
| 6. Containment | Passed from a task in the plugin security group: outside names did not resolve, the internet, the target and the harness could not be reached directly, the proxy refused a request with no ticket, and only the ECR and logs endpoints accepted a connection |
| 7. Secrets Manager size | The registry for one app was under 1 KB |

**Second run.** The same stack with the fixes it led to, plus an identity provider, a policy engine, the broker and an HTTPS target signed by a private CA, all inside the VPC and added by hand as [What you must add](#what-you-must-add) describes.

| What | Result |
| --- | --- |
| The service's HTTP API | A pipeline's workload token started a run and read it back. Requests with no token, a token that does not verify, another commit, an unlisted profile, a token used twice, and a second run of the same app were each refused with the documented status |
| Personas | All three signed in through the broker, before and after the plugins |
| TLS interception | persona-swap, Schemathesis and Nuclei scanned the HTTPS target through the proxy, which verified it against the private CA |
| Sinks | Every run was stored in S3 and announced on SQS from inside the VPC |
| An unchanged plan | Empty, after the fix below |

It found four defects, each fixed since:

- The proxy on AWS had no way to trust a private CA. `upstream_ca_pem` is new.
- Schemathesis refused every connection over intercepted HTTPS, because it was never given the proxy's CA certificate.
- Every `apply` replaced all task definitions and restarted the proxy and the harness.
- A broker token stored with a trailing newline failed every sign-in.

**Not covered by either run:**

- A pipeline on GitHub. The workload tokens came from the identity provider inside the VPC, so the route to a CI system's signing keys, and TLS and ingress in front of the harness, are still yours to prove.
- A target reached over peering or a transit gateway. The target ran in the stack's own VPC.
- `openapi_source`, the agent plugin, and more than one app or region.

## Known limits

- One proxy task and one harness task. Budgets and runs in progress are held in memory. Used workload tokens are also kept in the state directory, which is on the shared file system, so they survive a restart.
- Plugin output in CloudWatch Logs is not copied into the run directory; the run's `stdout.log` names the task instead.
- The ECS runner drives the AWS CLI, so the harness image carries it.
- Presigned URLs are signed with the harness role's temporary credentials and stop working if those expire first.
