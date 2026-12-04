# Responsible use

Seamline sends attack traffic. Using it against systems you do not own or are not authorized to test may be illegal and can cause harm.

- **Authorization first.** Scan only systems you own or have written permission to test.
- **Pre-production only.** Two things keep Seamline out of production, and you must not work around either. First, the harness and the proxy refuse production environment names (`prod`, `prd`, `production`, `live`, in any letter case). Second, the design requires that the network gives Seamline no route to production. The name check does not cover a fixed proxy job, the kind written straight into the proxy's configuration for local use: it names hosts and no environment, so it can reach whatever hosts you list. For those jobs the network is the only guard.
- **Test identities only.** Never point Seamline at real user accounts or a production identity realm.
- **Expect side effects.** Fuzzers create junk data and can disturb shared environments. With writes turned on, persona-swap sends changes and deletes as a test persona, and one the app wrongly accepts changes real data in that environment: scan an environment whose data you can lose. Seamline caps how many requests each plugin sends. The cap, `max_requests`, is per plugin, so a scan with three plugins can send three times that, plus a few for the sign-in checks. Plugins run one after another unless a profile sets `parallel`. It does not pace them: there is no requests-per-second limit, and one plugin can send a few thousand requests in a couple of minutes. Use deny lists and a dedicated test tenant, and keep `parallel` off against an environment others share.
- **The demo API is vulnerable on purpose.** Never expose it to a network you do not control.
- **Findings are sensitive.** They are a map of unfixed flaws. Store them where only the people who fix them can read them, and share them as you would an open vulnerability report.

## Reporting a vulnerability in Seamline

See [SECURITY.md](../SECURITY.md).
