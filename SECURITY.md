# Security policy

## Reporting a vulnerability

Report security issues in Seamline privately, through GitHub's private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue.

Include:

- what you found and which component it is in
- the commit you tested
- steps to reproduce it against the local stack (`deploy/local`), if you can

Use neutral examples such as `orders-api` and `example.test`. Do not include hostnames, account IDs or any other detail of a real environment.

## What counts

Seamline exists to hold a few properties. A way to break any of them is a vulnerability:

- a plugin obtaining a credential or a session
- plugin traffic reaching anything outside its job's scope, or reaching the network without going through the scope proxy
- a test identity being issued for a production environment or by an issuer outside the allowlist
- the scanned repository, or a pipeline other than the bound one, changing what is scanned, how it is judged, or what is suppressed
- a failed, unauthenticated or unrecorded scan being reported as a pass
- data that should have been redacted reaching a model provider

The threat model is in [docs/threat-model.md](docs/threat-model.md), with the known gaps listed.

## What does not count

- Flaws in the demo API. It is vulnerable on purpose; they are listed in [demo/FLAWS.md](demo/FLAWS.md).
- The limits each component's page lists under "Current limits". They are known. Improvements are welcome as ordinary issues or pull requests.

## Supported versions

Seamline is early. Only the latest release is supported: fixes land on `main` and ship in the next release.
