# Releases and how to verify them

Pushing a version tag runs [.github/workflows/release.yml](../.github/workflows/release.yml),
which publishes a GitHub release with these files:

| File | What it is |
|---|---|
| `ams-<tag>-source.tar.gz` | The source tree at the tag (`git archive`) |
| `ams-<tag>-core.wasm` | The MLS core, rebuilt from `core/` in the pinned container |
| `ams-<tag>-sbom.cdx.json` | CycloneDX bill of materials (Composer, Cargo and npm) |
| `SHA256SUMS` | SHA-256 of the three files above |
| `SHA256SUMS.sigstore.json` | Sigstore bundle: signature, certificate and log entry for `SHA256SUMS` |

Before publishing, the workflow rebuilds the wasm module with `core/build-wasm.sh` and
stops if the result differs from the `public/assets/core` committed at the tag, so the
module in the release and in the source archive is the one the source produces.
Tags with a suffix, such as `v0.1.0-experimental`, are published as pre-releases.

## Check the files

Download the files into one directory, then:

```bash
sha256sum -c SHA256SUMS
```

## Check the signature on SHA256SUMS

The signature is keyless: the certificate in the bundle names the workflow that signed it,
and the signing event is recorded in Sigstore's public transparency log. With
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/):

```bash
cosign verify-blob SHA256SUMS \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity "https://github.com/bakill3/AMS/.github/workflows/release.yml@refs/tags/<tag>"
```

A valid result means this exact `SHA256SUMS` was signed by the release workflow of this
repository, running for that tag.

## Check the build provenance

Each file listed in `SHA256SUMS` also has an SLSA build provenance attestation, stored by
GitHub and in Sigstore's log, which records the workflow, commit and runner that produced
it. With the
[GitHub CLI](https://cli.github.com/):

```bash
gh attestation verify ams-<tag>-core.wasm --repo bakill3/AMS
```

## Rebuild the wasm yourself

```bash
docker run --rm -v "$PWD":/src -w /src \
  rust:1.100.0-slim-bookworm@sha256:bb875b0f8ce726053e259034848c471840e96bfe591fd52556178ae9a05e6126 \
  sh core/build-wasm.sh /src/rebuilt
cmp rebuilt/ams_core_bg.wasm public/assets/core/ams_core_bg.wasm
```

## What this does not prove

- That the code is secure. AMS has not been independently audited.
- That a server runs this release. A browser loads whatever JavaScript and wasm the server
  it talks to serves; these checks cover the files you download, not a live deployment.
- Anything about the build platform beyond what GitHub's runners and Sigstore attest.
- Releases before the first one built by this workflow (including `v0.1.0-experimental`,
  which is a plain tag) carry no signature or provenance.
- `v0.2.0-experimental` is a tag without a release: its workflow run stopped before
  signing because the build container lacked `envsubst`. `v0.2.1-experimental`, the latest
  release, is the same code with that fixed.
- That the Docker images are reproducible. They are not published, and the Dockerfile pulls
  its base images by tag rather than by digest.
