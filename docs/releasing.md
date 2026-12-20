# Releasing

## How a release happens

1. Run the **Create a release PR** workflow (Actions → Create a release PR → patch / minor / major). It bumps the
   version in `Cargo.toml`, regenerates `CHANGELOG.md` with git-cliff from the conventional commits, and opens a pull
   request titled `Release vX.Y.Z` with the release notes as its body.
2. Review and merge it. The **Release** workflow tags the merge commit, creates the GitHub release with the notes,
   and runs Publish.
3. The **Publish** workflow builds the binary for each target, archives each with its SBOM, signs GitHub attestations
   of the archives' provenance and of each one's SBOM, writes `SHA256SUMS` and its GPG signature, and uploads
   everything to the release. It publishes only a tag whose commit is on `main`.

Every push to `main` also updates the `latest` pre-release (the **Latest** workflow): the tag moves to the new
commit, the notes list the unreleased changes, and Publish uploads the same files, signed the same way, with the
version marked as a build of main: `0.0.9-dev.205+abc1234` is the 205th commit of `main`, abc1234 (from
`ENV_SECRETS_VERSION_SUFFIX`). The pre-release is never marked as GitHub's latest release, so `releases/latest` keeps
pointing at the newest `vX.Y.Z`.

Asset names never change, so `https://github.com/nikarh/env-secrets/releases/latest/download/<name>` always points at
the newest file:

| Asset | Contents |
| --- | --- |
| `env-secrets-x86_64-linux-gnu.tar.gz` | x86_64 Linux, glibc 2.28 or newer (RHEL/Alma/Rocky 8, Debian 10, Ubuntu 18.10 and newer) |
| `env-secrets-aarch64-linux-gnu.tar.gz` | aarch64 Linux, glibc 2.28 or newer |
| `env-secrets-x86_64-macos.tar.gz` | Intel macOS |
| `env-secrets-aarch64-macos.tar.gz` | Apple silicon macOS |
| `env-secrets-<platform>.tar.gz.spdx.json` | The SBOM of each archive (SPDX 2.3 JSON, by Syft): the crates its executable is built from |
| `SHA256SUMS`, `SHA256SUMS.asc` | Checksums of all of the above and their detached GPG signature |

Each archive is flat (no directory): the `env-secrets` executable (mode 0755), `LICENSE-MIT`, `LICENSE-APACHE`,
the README and `CHANGELOG.md`, so `curl -L <url> | tar xz env-secrets` takes the executable alone. The Linux binaries
are built with [cargo-zigbuild](https://github.com/rust-cross/cargo-zigbuild) against glibc 2.28
(`mise run build:linux <arch>`), whatever the runner's glibc, and [`scripts/check-glibc.sh`](../scripts/check-glibc.sh)
fails the build if one needs a newer glibc symbol or links a library that isn't glibc's own; the macOS binaries are
built natively. Every build goes through [cargo-auditable](https://github.com/rust-secure-code/cargo-auditable), which
embeds the list of crates it was built from in the executable (`cargo audit bin` and SBOM scanners such as Syft, Trivy
and Grype read it), and [`scripts/check-auditable.sh`](../scripts/check-auditable.sh) fails the build if it is missing.
The archives are all made on Linux by [`scripts/archive.sh`](../scripts/archive.sh), with fixed
owners, order and times and `gzip -n`, so the same binary gives the same archive, and each with its SBOM by
[Syft](https://github.com/anchore/syft) (which has a timestamp and a random namespace, so it differs every time).

Run by hand, Publish builds a release's tag again with that tag's scripts: a tag from before the SBOMs were added
has none, and the run fails at the archive step.

Dependabot proposes an update only once it is a week old, and its pull requests are merged by the **Auto-merge**
workflow once every required check is green, except updates of GitHub Actions, which are merged by hand.

### Credentials

The workflows act with their own `GITHUB_TOKEN`, which is good for one repository and one run: no credential outlives
a run or reaches another repository. Its events start no workflows, so each workflow starts the next itself: Release
and Latest call Publish, and Create a release PR approves the checks of the pull request it opens (GitHub holds them
for approval, as an outside contributor's).

Publish keeps the tools apart from the credentials, one per job: the builds and the archives (cargo, zig, syft) run
with a read-only token and no secrets; the attestations (GitHub's OIDC token, `actions/attest`), the signing (gpg, with
no token at all, [`scripts/sign-release.sh`](../scripts/sign-release.sh)) and the upload (gh, `contents: write`) each
get only what they need, and run nothing else.

## One-time setup

### The `release` environment

The `release` environment (Settings → Environments) only allows the `main` branch and `v*` tags, and holds the signing
key, used by Publish's sign job alone:

| Secret | Value |
| --- | --- |
| `GPG_PRIVATE_KEY` | ASCII armored private key that signs `SHA256SUMS` |
| `GPG_PASSPHRASE` | Its passphrase |

### GPG signing key

"env-secrets releases" (`1AB5D94D247B77FFB037A897437207ED84F21A21`, ed25519, until 2029-12-03) is in the maintainer's
GPG keyring, its passphrase in the desktop keyring (`secret-tool lookup service env-secrets-release-gpg`). The public
key is [`signing-key.asc`](signing-key.asc). To set the secrets again:

```sh
secret-tool lookup service env-secrets-release-gpg | gh secret set GPG_PASSPHRASE --env release --repo nikarh/env-secrets
secret-tool lookup service env-secrets-release-gpg \
  | gpg --batch --pinentry-mode loopback --passphrase-fd 0 --armor \
    --export-secret-keys 1AB5D94D247B77FFB037A897437207ED84F21A21 \
  | gh secret set GPG_PRIVATE_KEY --env release --repo nikarh/env-secrets
```
