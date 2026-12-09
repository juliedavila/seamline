# What the repository pulls

Everything the build, the tests and the released images pull is pinned to content, not to a name that can be moved. One workflow is the exception: the AWS emulator trial (`aws-emulator-spike.yml`) downloads the emulator's latest package and checks its publisher's signature, which shows who made it and does not fix which version it is. Nothing released depends on it. The rest:

- GitHub Actions by commit SHA.
- Container images by digest, in every Dockerfile and in the Compose file.
- The Schemathesis image's Python packages by exact version and hash (`plugins/schemathesis/requirements.txt`).
- The Terraform AWS provider by version and hash (`deploy/aws/.terraform.lock.hcl`).
- The Go code has no third-party dependencies.

`scripts/check-pins.sh` runs in CI and fails if an unpinned Action, image or `pip install` is added. Dependabot proposes updates as pull requests, which CI runs against the whole stack.

When you use the release-scan Action in your own workflow, pin it to a commit of this repository the same way.

## Published images

Pushing a version tag runs `.github/workflows/release.yml`, which builds each image, pushes it to this repository's container registry, and signs it. It publishes the proxy, the broker, the harness, the `seamline-io` helper and the five plugins. It does not publish the demo API, which is vulnerable on purpose.

**Release 1.2.0** was built from the tag `v1.2.0`. The workflow pushed, signed and attested these nine images. Each was verified from outside the workflow: the signature against the release workflow at that exact tag, the build attestation, and the `1.2.0` image tag resolving to the digest below.

| Image | Digest |
| --- | --- |
| `seamline-proxy` | `sha256:aa49b9e97cdd9ed5a6f084ba698353a98237f20b3eedf268f24ee9f9571ef06d` |
| `seamline-broker` | `sha256:01da063a8597885e56a36125467c718b9f1074146b56004cdda69b8a03224650` |
| `seamline-io` | `sha256:f69c7f552386ca4c59f8904359a7bcfa52ac9fc504994e32c69e76c5697886ac` |
| `seamline-harness` | `sha256:1d9bbb4d1c3b82bd4c13ac3355f306cc1a513e863c3c4fc398791180eda1ad33` |
| `seamline-plugin-canary` | `sha256:dd20ded83b0b833880305c9ca21b3df70202ee8be520de2848f7fc1c7c9f176b` |
| `seamline-plugin-persona-swap` | `sha256:c06e1d907f7305cf1669c4d474683e1194d3f800e3f244d6d38b026f50665f41` |
| `seamline-plugin-agent` | `sha256:a3d88664ddbc021905b9901bbad956136b35a803dceb15eacf87136f6e63c4b7` |
| `seamline-plugin-schemathesis` | `sha256:cbf9ecda28d11e3a429656917ba35da0cdb99518e00099e3e292f1c73a1788ca` |
| `seamline-plugin-nuclei` | `sha256:afb4692ea291e08023220bd592b3b305d617566c49da4abf34c67bb79cd6ffb7` |

**Release 1.1.0** was built from the tag `v1.1.0`. The workflow pushed, signed and attested these nine images. Each was verified from outside the workflow: the signature against the release workflow at that exact tag, the build attestation, and the `1.1.0` image tag resolving to the digest below.

| Image | Digest |
| --- | --- |
| `seamline-proxy` | `sha256:91341882f1a0a09764168bf752de95d5bcd838138e380a4dd39897d013e81707` |
| `seamline-broker` | `sha256:44bb29146b4c89088b38da697b2e4a2c33605be3d53d9e12996a5e1112f0925d` |
| `seamline-io` | `sha256:9f65f65bfef65803103823b3ecbd6be58187fce9adc3cae04a50d8cc818744f8` |
| `seamline-harness` | `sha256:45c646dc0d233019eda39d35e3901954cd741712984886f7ad8df3a417b693cc` |
| `seamline-plugin-canary` | `sha256:1c08de343a64043e165ae4c6e9d5a2a81492a9e1bcff4388f6bcfe4c7b51dc07` |
| `seamline-plugin-persona-swap` | `sha256:b50868e9ddd992d60c2587ffbabe5ea81fdd30d8257595807a29cf0e44b87bb3` |
| `seamline-plugin-agent` | `sha256:58e77cc95a1d109228a39bcb16643e74937aebaa847e9b1b5385f8eebeea3510` |
| `seamline-plugin-schemathesis` | `sha256:67f81078d6c8e447d0f320dd2c11ea712216fb66dd37fb1cdbc67bde4e24219b` |
| `seamline-plugin-nuclei` | `sha256:39cac519b34de5f60841a47231571d70b446949f6cc311685a72168f320e24a7` |

**Release 1.0.0** was built from the tag `v1.0.0`. The workflow pushed, signed and attested these nine images. Each was verified from outside the workflow: the signature against the release workflow at that exact tag, the build attestation, and the `1.0.0` image tag resolving to the digest below.

| Image | Digest |
| --- | --- |
| `seamline-proxy` | `sha256:0632d4bcb4172a7c418a4774b1c5f493346e2f4562a9de63afc4b33538c83a60` |
| `seamline-broker` | `sha256:483044e59389a61bd7a1bf3bf14bfd344c40510f3bf1bee6676fbd6818d99677` |
| `seamline-io` | `sha256:5378040c93cbf618729953999803a627cca8571ec130c2f0395c205ec63483ff` |
| `seamline-harness` | `sha256:10517b4cc5af8bac6144b581d9aca7ae57f98d86be138e38e685a1a23434bc93` |
| `seamline-plugin-canary` | `sha256:51108b3622c32af7243a1ecffc15dd5c62b6119cd355e25ea4b4b5102fce6cf8` |
| `seamline-plugin-persona-swap` | `sha256:da675e09c331219099e0a6f9d440550988132f90135197637270d24f46c0bd8b` |
| `seamline-plugin-agent` | `sha256:ac44e0f577d7071c80551257d37304f43d674e30a981c9db1547a9dc42910b15` |
| `seamline-plugin-schemathesis` | `sha256:2c80da7464ea9de3540ad1ee94d8083c99c0d2a56c08958c5288f985021c9e89` |
| `seamline-plugin-nuclei` | `sha256:f9833ef2cc5cf84e3a39015450d9190da56da130f23ad8f340c9b1e65cd47f16` |

**Release candidate 1.0.0-rc.1** was built from the tag `v1.0.0-rc.1`. The workflow pushed, signed and attested these nine images. Each was verified from outside the workflow: the signature against the release workflow at that exact tag, the build attestation, and the `1.0.0-rc.1` image tag resolving to the digest below. Its release page lists the digests in its notes and has no `image-digests.txt`.

| Image | Digest |
| --- | --- |
| `seamline-proxy` | `sha256:3a76a6b8587f77cd6debb0082909ad731e017615546b0665e9fdf8b4a985f107` |
| `seamline-broker` | `sha256:b6b32aeab48a76dd69b86c6abe4a8bdc61a8a7a2392ba963e0a8aac1fdfbf03d` |
| `seamline-io` | `sha256:283e8b0d1d90dffd66fb468d3552083533cecc93b764307ed80f81aa5ee63463` |
| `seamline-harness` | `sha256:16e8a30ca2f59ae117577015faa4348fcb666796795766e44656f7305703e2c5` |
| `seamline-plugin-canary` | `sha256:527c966904fd0fd9cb9bd74b5e13e38bfb0be996c1d1b0357ed0700a36175f45` |
| `seamline-plugin-persona-swap` | `sha256:661d9505d92e73b06cc509d831a5d87eb83c3500194fdc8c084826570a584c9c` |
| `seamline-plugin-agent` | `sha256:8e0ea7fd19117546a0ad39139c7e06e156e78e3e9b4b4bec328e78293dc3ed5c` |
| `seamline-plugin-schemathesis` | `sha256:c8211a22423e6c406aa4be9740f09a95e7847db629aef55648808958b1c29f35` |
| `seamline-plugin-nuclei` | `sha256:f0d318e27e0c945cdf741e26fed808957a4406b961b18508f656e600dd09a5ad` |

**Release 0.1.1** was built from the tag `v0.1.1`. The workflow pushed, signed and attested these nine images:

| Image | Digest |
| --- | --- |
| `seamline-proxy` | `sha256:a5ef7e95da5ee577f23cf0e9dce31c0fe308755db893a554b106b8a8b2651ee8` |
| `seamline-broker` | `sha256:89b80826b55c005d7f7c391ef41c1188bbc3b0e00c845df24f82d5a0295927f1` |
| `seamline-io` | `sha256:878c054a375a8f0af7a26970e039c4dda53c07fef7d27d0b0dedc26fb8282526` |
| `seamline-harness` | `sha256:fbd3737e14550827cc221c8353fc7ddf0c320f9670bae36d516064fd6f8330b3` |
| `seamline-plugin-canary` | `sha256:d782e04ae88cf0bff5ca948710183d29c068e25875e88c200e1395dc6e199ded` |
| `seamline-plugin-persona-swap` | `sha256:19744a11ef1a4f27b9b448c841aed081a4d66403dce04ebb7ca4e29f8ac75388` |
| `seamline-plugin-agent` | `sha256:9ce60441f991e4baf51905b515babaef8bb7011ae871a0f62527d990ec82cc2f` |
| `seamline-plugin-schemathesis` | `sha256:9ccc5b0edc6777d2769933e88e7ece8251238c3f8c0b0190e355d6bd4db1df29` |
| `seamline-plugin-nuclei` | `sha256:f6ccc60d1f3ac4a8d7b456bd013fa6fc4d82302ef35fb5374ec964c2dcb09f21` |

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

**Use an image by digest, not by tag.** Each release page carries `image-digests.txt`, one `name@sha256:...` line per image, attached by the release run. Verify one before you use it:

```sh
cosign verify ghcr.io/juliedavila/seamline/seamline-proxy@sha256:<digest> \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/juliedavila/seamline/\.github/workflows/release\.yml@refs/tags/v'
```

That checks the image was signed by this repository's release workflow running on a version tag. This command was run against all nine 0.1.1 images from outside the workflow and passed. The signature is keyless: there is no signing key to steal, and each signing is recorded in a public transparency log.

From 0.1.1 on, each image also carries a build provenance attestation, which records the workflow run and commit that built it:

```sh
gh attestation verify oci://ghcr.io/juliedavila/seamline/seamline-proxy@sha256:<digest> --repo juliedavila/seamline
```

This too was run against all nine 0.1.1 images and passed.

**To cut a release** (maintainers): run the tests CI does not run ([CONTRIBUTING](../CONTRIBUTING.md#tests-ci-does-not-run)), then push a tag such as `v1.0.0`. Only a repository admin can create a version tag. The release run refuses to go on unless the tagged commit is on `main` and the `ci` workflow has a successful run for that exact commit; a green `main` at some other commit does not count. The publishing job then waits for approval in the `release` environment. It builds every image and checks the harness image reports the tag's version before it pushes or signs any of them, then attests each one. A second job then creates a draft release for the tag with `image-digests.txt` attached. **Publish that draft; do not draft a new release for the tag.** Published releases in this repository are immutable, so a release published any other way can never take the file. For a release candidate, tick "Set as a pre-release". To build every image locally without publishing, run `scripts/release-images.sh 0.1.0`.
