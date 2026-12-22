# Governance

`JustFixIt-AI/justfixit-cloud-ce` is the **canonical public-first open-source
repository** for JustFixIt Cloud Community Edition (`@justfixit/cloud-ce`),
the BYO Ed25519 + Hybrid PQC v2 catalog CLI, the JavaScript/TypeScript SDK
(`@justfixit/sdk`), the Python SDK (`justfixit`), and the supporting workspace
packages in this repository.

## Principles

- **Public-first development:** Features, fixes, security hardening, and
  documentation changes are proposed and reviewed through public pull requests
  in this repository.
- **Security by default:** Fail-closed defaults (mandatory confirmation secret,
  Bearer authentication, loopback bind, catalog signature verification, and
  zero-shell JFX validation) are core invariants and may not be weakened without
  explicit maintainer review.
- **Open licensing without a CLA:** Contributions use the
  [Developer Certificate of Origin (DCO 1.1)](https://developercertificate.org/)
  rather than a Contributor License Agreement.

## Licensing

This repository follows a dual open-license boundary:

| Artifact | License | Reference |
| --- | --- | --- |
| Source code, packages, scripts, schemas, docs, and test fixtures | Apache License 2.0 (`Apache-2.0`) | [LICENSE](LICENSE), [NOTICE](NOTICE) |
| Published community JFX fix catalog packages | Creative Commons Attribution-ShareAlike 4.0 International (`CC-BY-SA-4.0`) | [LICENSE-CC-BY-SA-4.0](LICENSE-CC-BY-SA-4.0), [docs/public/CATALOG_LICENSE_POLICY.md](docs/public/CATALOG_LICENSE_POLICY.md) |
| Brand names, logos, and artwork | Reserved (not open source) | [TRADEMARKS.md](TRADEMARKS.md) |

## Decision Making and Merge Criteria

Every change merges via pull request to `main`. Direct pushes to `main` are not
permitted. A pull request is eligible to merge when:

1. **DCO sign-off:** Every commit carries a `Signed-off-by:` trailer
   (`git commit -s`).
2. **Public PR review:** At least one maintainer listed in
   [MAINTAINERS.md](MAINTAINERS.md) reviews and approves the pull request at the
   current head commit.
3. **Green CI:** All required GitHub Actions checks (build, test suites across
   supported platforms, Python SDK tests, container/compose checks, secret scan,
   markdown link checks, and dependency review) pass on the pull request head.
4. **Security invariants preserved:** Changes touching authentication,
   cryptographic verification, catalog path containment, SSRF guards, or
   deployment defaults receive focused security review.

Routine maintenance changes proceed by lazy consensus among maintainers.
Architectural changes, breaking API changes, license changes, and new releases
require explicit sign-off from the project lead / maintainers.

## Maintainers

Current maintainers and their responsibilities are listed in
[MAINTAINERS.md](MAINTAINERS.md).

## Security

Do **not** report security vulnerabilities in public issues or pull requests.
Follow [SECURITY.md](SECURITY.md) to use GitHub Private Vulnerability Reporting
or email [`security@justfixit.ai`](mailto:security@justfixit.ai).

## Code of Conduct

All contributors and maintainers are expected to follow the
[Code of Conduct](CODE_OF_CONDUCT.md).

## Releases

Tagged releases (`v*`) are built and attested on GitHub-hosted runners via
[`.github/workflows/release.yml`](.github/workflows/release.yml), producing a
release archive, `SHA256SUMS.txt`, and GitHub build provenance attestation.
Release status and verification history are tracked in
[docs/public/RELEASE_STATUS.md](docs/public/RELEASE_STATUS.md).

## Legal

Terms of Service, Privacy Policy, and Legal FAQ are published at
[https://legal.justfixit.ai](https://legal.justfixit.ai).
