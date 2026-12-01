# Responsible use

Seamline sends attack traffic. Using it against systems you do not own or are not authorized to test may be illegal and can cause harm.

- **Authorization first.** Scan only systems you own or have written permission to test.
- **Pre-production only.** The job schema refuses production environment names, and the design requires that no network route to production exists. Do not work around either.
- **Test identities only.** Never point Seamline at real user accounts or a production identity realm.
- **Expect side effects.** Fuzzers create junk data and can disturb shared environments. Use rate limits, deny lists and dedicated test tenants.
- **The demo API is vulnerable on purpose.** Never expose it to a network you do not control.
- **Findings are sensitive.** They are a map of unfixed flaws. Store and share them accordingly.

## Reporting a vulnerability in Seamline

Please report security issues privately through the repository's security advisory feature, not in a public issue. Use neutral examples and do not include details of any real environment.
