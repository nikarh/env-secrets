#!/usr/bin/env bash
# The release archive of one build: out/env-secrets-<platform>.tar.gz, flat (no directory), with the executable, the
# licenses, the README and the changelog, so `curl -L <url> | tar xz env-secrets` takes the executable alone. The same
# bytes for the same commit and binary: owners, modes, order, times and gzip's header are fixed. Needs GNU tar (the
# release workflow runs it on Linux for every platform, the macOS builds included). Next to it, its SBOM,
# out/env-secrets-<platform>.tar.gz.spdx.json (SPDX, by Syft, from the dependency list cargo-auditable embeds in the
# executable); the build fails if it doesn't list the env-secrets crate. Needs syft (mise.toml) and jq.
#
#   scripts/archive.sh <platform, e.g. x86_64-linux-gnu> <binary>
set -euo pipefail
name=env-secrets-$1
binary=$(realpath "$2")
cd "$(dirname "$0")/.."
mtime=$(git log -1 --format=%ct 2>/dev/null || echo 0)
dir=target/archive/${name}
rm -rf "${dir}"
mkdir -p "${dir}" out
install -m 0755 "${binary}" "${dir}/env-secrets"
install -m 0644 LICENSE-MIT LICENSE-APACHE README.md CHANGELOG.md "${dir}/"
tar --owner=0 --group=0 --numeric-owner --sort=name --mtime="@${mtime}" -C "${dir}" -cf - \
  env-secrets CHANGELOG.md LICENSE-APACHE LICENSE-MIT README.md | gzip -9n > "out/${name}.tar.gz"
sbom=out/${name}.tar.gz.spdx.json
SYFT_CHECK_FOR_APP_UPDATE=false syft scan -q "out/${name}.tar.gz" -o "spdx-json=${sbom}"
jq -e '[.packages[] | select(.name == "env-secrets")] | length == 1' "${sbom}" > /dev/null \
  || { echo "${sbom} doesn't list the env-secrets crate" >&2; exit 1; }
echo "out/${name}.tar.gz" "${sbom}"
