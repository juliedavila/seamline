# Responsible use

Seamline sends attack traffic. Using it against systems you do not own or are not authorized to test may be illegal and can cause harm.

- **Authorization first.** Scan only systems you own or have written permission to test.
- **Pre-production only.** The harness and the proxy refuse production environment names (`prod`, `prd`, `production`, `live`, in any letter case). A fixed proxy job, the kind written straight into the proxy's configuration for local use, names hosts and no environment, so that check has nothing to read there: what such a job can reach is whatever hosts you list. The design requires that no network route to production exists. Do not work around either.
- **Test identities only.** Never point Seamline at real user accounts or a production identity realm.
- **Expect side effects.** Fuzzers create junk data and can disturb shared environments. Seamline caps how many requests each plugin sends (`max_requests` is per plugin, so a scan with three plugins can send three times that, plus a few for the sign-in checks) and runs plugins one after another unless a profile sets `parallel`. It does not pace them: there is no requests-per-second limit, and one plugin can send a few thousand requests in a couple of minutes. Use deny lists and a dedicated test tenant, and keep `parallel` off against an environment others share.
- **The demo API is vulnerable on purpose.** Never expose it to a network you do not control.
- **Findings are sensitive.** They are a map of unfixed flaws. Store and share them accordingly.

## Reporting a vulnerability in Seamline

See [SECURITY.md](../SECURITY.md).
