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

**Release 0.1.0** was built from the tag `v0.1.0`. The workflow pushed and signed these nine images:

| Image | Digest |
| --- | --- |
| `seamline-proxy` | `sha256:9884919ca6d95deeced5a8dc99dca9027ba9bc9ff19ac937bc5d018f201ce9a6` |
| `seamline-broker` | `sha256:be5e1cf430604a52f6d52f50ed9b18651662e7733ad33bc2303bf9083a6ef7e5` |
| `seamline-io` | `sha256:fb738987f697393beb1dfadfb1b1a2e74565a28485a681e56c8576546f05783a` |
| `seamline-harness` | `sha256:4875ea1cc431c23b3b6eba1f12b0f4d7fa89ee5071ef81d28ad6629dc5e39dd6` |
| `seamline-plugin-canary` | `sha256:e9e353ebe96a2177b780a6a4491902e924c9597a4a90ed01e625df263cc5d37c` |
| `seamline-plugin-persona-swap` | `sha256:c06cf509bab8aebb854dbeceea656daef16e9a0f25a0faf3065713e9d87950d6` |
| `seamline-plugin-agent` | `sha256:b6b39b4dae6883a54398517fa02b50acbe0235456c8edd33aa34287c72ea50a2` |
| `seamline-plugin-schemathesis` | `sha256:2657e6ec16dce472e1f2408d6148943ddd4f9c880b442309c5b665d6dc3924d7` |
| `seamline-plugin-nuclei` | `sha256:3f98b3f113559553c8ec4ee3db4eddb1e21cc446e0d52801c3f62138e928e1e3` |

Each lives at `ghcr.io/juliedavila/seamline/<image>`.

**Use an image by digest, not by tag.** The release run lists each image as `name@sha256:...`. Verify one before you use it:

```sh
cosign verify ghcr.io/juliedavila/seamline/seamline-proxy@sha256:<digest> \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/juliedavila/seamline/\.github/workflows/release\.yml@refs/tags/v'
```

That checks the image was signed by this repository's release workflow running on a version tag. The release workflow signed every image above; the verify command itself has not yet been run by the maintainers from outside the workflow, so report it if it fails. The signature is keyless: there is no signing key to steal, and each signing is recorded in a public transparency log.

**To cut a release** (maintainers): make sure `main` is green, then push a tag such as `v0.1.0`. To build every image locally without publishing, run `scripts/release-images.sh 0.1.0`.
