# Seamline on AWS

Terraform for running Seamline on ECS Fargate: the harness service, the scope proxy, and one task per plugin per scan.

> **Run four times on AWS, in a test account.** The stack was applied in one region, scanned a target, and was destroyed, four times. The first run passed the [first deployment checks](#first-deployment-checks). The second added personas through a broker, TLS interception, the service's HTTP API and sinks, and found four defects that are now fixed. The third scanned from a real GitHub pipeline through the public endpoint, with the target in a peered VPC. The fourth ran the agent plugin, with the proxy admitted to the broker by its task role. [What the test runs covered](#what-the-test-runs-covered) lists all four, and what none reached. CI still only checks that this Terraform is valid, builds the images, and exercises the task layout under Docker. Treat your first deployment as a test and work through the same checks. A separate, opt-in workflow (`aws-emulator-spike.yml`) probes AWS's local emulator with the same AWS calls; an emulator does not evaluate IAM policies, so it is not a substitute for those checks.

## What it builds

- **A VPC with private subnets only.** By default there is no internet gateway and no NAT gateway, and AWS services are reached through VPC endpoints. `harness_egress_domains` adds a NAT gateway that only the harness's own subnets route to; the subnets the proxy and plugins run in never get a route out.
- **The scope proxy** as a Fargate service, found by plugin tasks at `proxy.<name>.internal:8080`.
- **The harness service** (`seamline serve`) as a Fargate service, with run records and gate baselines on EFS.
- **One task definition per plugin**, each with three containers on one scratch volume.
- **A transit bucket** that job files and plugin output pass through, emptied after a few days.
- **IAM roles**: one for Fargate to pull images and inject configuration, one for the harness service. Plugin tasks and the proxy have none.

<img src="../../docs/assets/aws-network.png" width="900" alt="What may connect to what on AWS. Inside the VPC: the harness service in its own subnets; the scope proxy and the plugin tasks in subnets that never get a route out; a transit bucket behind an S3 gateway endpoint. Plugin tasks reach the proxy and, through helper containers, the bucket. The proxy reaches your pre-production targets and your identity broker, both of which you add. The pipeline reaches the harness, and the harness reaches the CI token issuer, only if you turn those on.">

<sub>Diagram source: [docs/diagrams/aws-network.mmd](../../docs/diagrams/aws-network.mmd). A solid arrow is a connection the stack always allows; a dashed one exists only if you turn it on.</sub>

## How a plugin runs

| Container | Image | Does |
| --- | --- | --- |
| `fetch` | `seamline-io` | Downloads the job file, makes the work directory writable, installs the helper on the volume |
| `plugin` | The plugin image, unchanged | Runs the plugin's own command, started through the helper so its exit is recorded |
| `collect` | `seamline-io` | Waits for the plugin to exit, uploads its output, and ends the task |

The harness uploads the job file and the plugin's proxy address, which carries its ticket, to the transit bucket. It then starts the task with per-run overrides: presigned S3 URLs for `fetch` and `collect`, and for `plugin` only the path of the file `fetch` will write. The ticket itself is never in the overrides, because CloudTrail records them and `DescribeTasks` shows them to anyone with read access. Afterwards it downloads the output archive and unpacks it as untrusted input.

## What keeps a plugin contained

- **Network.** The plugin security group allows traffic out to the scope proxy, to S3 through the gateway endpoint, and to the interface endpoints Fargate needs to pull the image and write logs. Nothing else, and by default the VPC has no route to the internet. `harness_egress_domains` gives the harness's subnets one; the proxy's and the plugins' subnets never get one.
- **No credentials.** The task has no task role. Reaching an AWS endpoint gets a plugin nothing.
- **Storage by URL.** Each presigned URL allows one method on one object until shortly after the plugin's time limit. They are given to the helper containers, not to the plugin container. The transit bucket's policy refuses any object read or write that does not come through this VPC's S3 endpoint, so a URL copied from CloudTrail is useless outside the VPC.
- **Targets.** Only the proxy's security group may reach `target_cidr_blocks`, and the proxy enforces the ticket and its own scopes on top.

## What you must add

- **Routing to your pre-production targets**: a peering connection or transit gateway attachment, and a rule on the targets' side admitting the proxy's security group. Never route this VPC to production.
- **Names the VPC may resolve.** A DNS firewall answers only for this stack's own namespace and this region's AWS endpoints. It limits names, not addresses: where `harness_egress_domains` is set, the harness's security group allows HTTPS to any address, and a process that already knows an address does not need a lookup. Put an egress proxy or a network firewall in front if destinations must be held to a list. If the proxy reaches your targets or broker by name, list those names in `resolvable_domains`.
- **A way for the harness to read your CI system's signing keys**, if your pipelines run on hosted CI. To check a pipeline's workload token the harness fetches the issuer's keys, for GitHub from `token.actions.githubusercontent.com`. Without a route that fetch fails and every scan request is refused. Set `harness_egress_domains` to the issuer's host (and your code host's API if you use `openapi_source`), or build your own egress. Do not give the VPC general internet access to solve this.
- **TLS and ingress for the harness service.** It listens on plain HTTP inside the VPC. Set `public_endpoint = true` for a public HTTPS address, or put your own load balancer or gateway with a certificate in front and list it in `harness_ingress_cidr_blocks`.
- **Your targets' private CA**, if they are not signed by a publicly trusted one. Pass its PEM in `upstream_ca_pem`; without it the proxy refuses to connect to them over TLS.
- **The identity broker and identity provider**, if you use personas. Pass the broker's address and network range in. Set `broker_audience` and the proxy proves its task role to the broker, with no token to store: list the `proxy_role_arn` output in the broker's `caller_aws.roles`. Otherwise pass `broker_token_secret_arn`.
- **A model service**, if you use the agent plugin. `services` gives the proxy the service's host, the header its key goes in, the Secrets Manager secret that holds the key, and the network ranges it lives in; the agent's entry in `plugins` names the service, its budget and the model settings. A scope in `ticket_scopes` and the app in `apps` must each allow the service, and `ticket_max_service_requests` caps the budget ([docs/agent.md](../../docs/agent.md)). The stack gives the proxy no route to the internet: put a model gateway where the proxy can reach it, as for a target.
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

### The third run: a pipeline on GitHub

`public_endpoint` and `harness_egress_domains` were on. The target ran in a second VPC, reached over a peering connection.

| What | Result |
| --- | --- |
| The public endpoint | A workflow in this repository called the scan Action against the endpoint's HTTPS address, and the harness verified GitHub's workload token. Requests with no token and with the wrong audience were refused. Paths other than the two a pipeline uses never reached the harness |
| The route to the issuer's keys | The harness fetched GitHub's signing keys through the NAT gateway, after the fix below |
| `openapi_source` | The pipeline sent no document. The harness fetched it from GitHub's API at the token's commit |
| A target in another VPC | The proxy reached it over peering, by a name in the stack's namespace |
| Several scans at once | Three apps were scanned at the same time, each with two plugins running together (`parallel`). All six tasks overlapped and all three runs completed |
| Containment, with a NAT gateway in the VPC | A task in the plugin's network position connected to the proxy and to nothing else: not to GitHub, not to an internet address, not to the target directly, not to the harness. It could look up the two names in `harness_egress_domains` and no other public name |

It found two defects, each fixed since:

- **A listed name that is an alias could not be looked up.** The DNS firewall checked every name in an alias chain against the list, so `token.actions.githubusercontent.com`, an alias, returned nothing. The allow rule now trusts where a listed name points. This also affected `resolvable_domains` for any target behind an alias. The change takes a few minutes to take effect.
- **The images could not be built for x86 on an ARM machine.** The Dockerfiles ran the Go compiler under emulation, where it fails. They now cross-compile.

### The fourth run: the agent plugin, and no shared token

The stack at 1.1.0, with stand-ins for the app, the identity provider, the broker and the model inside the VPC. The model was the scripted stand-in CI uses, reached as a proxy service with its key in Secrets Manager. The broker had no shared token: it admitted the proxy by its task role (`broker_audience`, `caller_aws`).

| What | Result |
| --- | --- |
| The agent plugin | Ran to the end as a Fargate task and reported the same result as the local run: one claim confirmed by replay, one recorded as unconfirmed, one thrown out. The gate blocked on the confirmed flaw |
| The model service | The agent's eight model calls went through the proxy, which attached the key. The plugin task held none. The proxy found nothing to redact that the plugin had missed |
| The proxy's task role | All three personas signed in, before and after the plugin. The broker's log names the proxy's role as the caller on every session, and nothing else |
| A caller that is not the proxy | From the proxy's own network position, a call with no identity, with a made-up token and with a made-up signed request each got 401. AWS itself refused the last |

The broker reached AWS's who-am-I service (STS) through an interface endpoint added for it. The stack does not create one, because the broker is yours to run.

It found no defect in the stack. A real model provider was not used on AWS: that would need a key, and a route from the proxy to the provider.

**Not covered by any run:**

- A target reached over a transit gateway, or a broker and identity provider outside the stack's VPC.
- A real model provider reached from AWS, and more than one region.
- Your own load balancer and certificate in place of `public_endpoint`.

## Known limits

- With `harness_egress_domains`, the harness's security group allows HTTPS to any address, because a security group cannot name a domain. The DNS firewall holds the harness to the listed names. A plugin can also look those names up, though it cannot connect to them.
- `public_endpoint` is reachable by anyone on the internet. The harness refuses requests without a valid workload token, and the endpoint has one rate limit across all callers (`public_endpoint_rate_limit`).
- One proxy task and one harness task. Budgets and runs in progress are held in memory. Used workload tokens are also kept in the state directory, which is on the shared file system, so they survive a restart.
- Plugin output in CloudWatch Logs is not copied into the run directory; the run's `stdout.log` names the task instead.
- The ECS runner drives the AWS CLI, so the harness image carries it.
- Presigned URLs are signed with the harness role's temporary credentials and stop working if those expire first.
