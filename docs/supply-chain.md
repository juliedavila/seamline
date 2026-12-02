# What the repository pulls

Everything is pinned to content, not to a name that can be moved:

- GitHub Actions by commit SHA.
- Container images by digest, in every Dockerfile and in the Compose file.
- The Schemathesis image's Python packages by exact version and hash (`plugins/schemathesis/requirements.txt`).
- The Terraform AWS provider by version and hash (`deploy/aws/.terraform.lock.hcl`).
- The Go code has no third-party dependencies.

`scripts/check-pins.sh` runs in CI and fails if an unpinned Action, image or `pip install` is added. Dependabot proposes updates as pull requests, which CI runs against the whole stack.

When you use the release-scan Action in your own workflow, pin it to a commit of this repository the same way.

## Published images

Pushing a version tag runs `.github/workflows/release.yml`, which builds each image, pushes it to this repository's container registry, and signs it. It publishes the proxy, the broker, the harness, the `seamline-io` helper and the five plugins. It does not publish the demo API, which is vulnerable on purpose.

> **No release has been cut yet.** The workflow's build step runs on pull requests as a dry run. The push, the signing and the verify command below have not been exercised.

**Use an image by digest, not by tag.** The release run lists each image as `name@sha256:...`. Verify one before you use it:

```sh
cosign verify ghcr.io/juliedavila/seamline/seamline-proxy@sha256:<digest> \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/juliedavila/seamline/\.github/workflows/release\.yml@refs/tags/v'
```

That checks the image was signed by this repository's release workflow running on a version tag. The signature is keyless: there is no signing key to steal, and each signing is recorded in a public transparency log.

**To cut a release** (maintainers): make sure `main` is green, then push a tag such as `v0.1.0`. To build every image locally without publishing, run `scripts/release-images.sh 0.1.0`.
