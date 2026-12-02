# What the repository pulls

Everything is pinned to content, not to a name that can be moved:

- GitHub Actions by commit SHA.
- Container images by digest, in every Dockerfile and in the Compose file.
- The Schemathesis image's Python packages by exact version and hash (`plugins/schemathesis/requirements.txt`).
- The Terraform AWS provider by version and hash (`deploy/aws/.terraform.lock.hcl`).
- The Go code has no third-party dependencies.

`scripts/check-pins.sh` runs in CI and fails if an unpinned Action, image or `pip install` is added. Dependabot proposes updates as pull requests, which CI runs against the whole stack.

When you use the release-scan Action in your own workflow, pin it to a commit of this repository the same way.
