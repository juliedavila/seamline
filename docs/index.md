# Seamline

Seamline is a small harness for running dynamic application security tests (DAST) at release time. A release triggers a scan; the harness runs containerized attack plugins against the new build; and a gate decides whether the release may ship.

> **This is an attack tool.** Use it only against systems you own or are authorized to test, and only in pre-production. Read [Responsible use](responsible-use.md).

## What it looks like

A release with flaws is scanned and blocked. The commands and the output are real.

![Terminal recording: seamline run scans release 1.4.0 and exits 3; the run record shows four findings and a gate decision of fail; the evidence shows one customer reading another customer's order](assets/demo-1-blocked.gif)

[Four more recordings](demo.md) show the fixed release passing, a plugin held to its scope, a floor rule, and a first scan waiting for security's approval.

## What makes it different

- **Plugins hold no credentials.** A plugin names a persona, such as `customer_basic`, and the [scope proxy](proxy.md) attaches that persona's session. The [identity broker](broker.md) signs the personas in.
- **Plugins cannot leave their scope.** The scope proxy is a plugin's only route to the app, and it enforces which hosts, methods and paths a job may touch, and how many requests it may send.
- **A pass has to be earned.** The [gate](gate.md) holds a release when sign-in failed, when a plugin tested nothing, or when the app's declared access widened without security's approval.
- **Every tool reports the same way.** A scanner, a fuzzer and an [AI agent](agent.md) all emit one findings format, with the requests that prove each finding.

## Try it

You need Git, Go 1.27 or later, Docker with Compose, `jq`, Python 3 and `openssl`. It takes about 10 minutes the first time.

```sh
git clone https://github.com/juliedavila/seamline.git
cd seamline
go test ./...
deploy/local/check.sh
```

The script builds and starts the whole harness on your machine, scans a deliberately vulnerable demo API, and checks that the release is blocked. You are done when it ends with no `FAIL` line. [The local stack](local-stack.md) walks through each step by hand.

## Where to go next

| You are | Start with |
| --- | --- |
| Deciding whether to adopt it | [Design](design.md), then the [threat model](threat-model.md) |
| Deploying it | [Deploy Seamline at your scale](deploying.md) |
| Wiring it into a pipeline | [The registry and pipelines](pipelines.md) |
| On an app team that will be scanned | [For app teams](app-teams.md) |
| On a security team setting the rules | [Release gate](gate.md) |
| Sending results somewhere | [Sinks](sinks.md) |
| Building on its interfaces | [Interfaces and compatibility](interfaces.md) |
| Checking what it pulls and how releases are signed | [What the repository pulls](supply-chain.md) |

The code, the issues and the changelog are on [GitHub](https://github.com/juliedavila/seamline).
