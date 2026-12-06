#!/usr/bin/env bash
# Checks that a release build carries the list of crates it was built from (cargo-auditable's .dep-v0 section, which
# stripping keeps), which `cargo audit bin`, Syft, Trivy and Grype read. Linux (ELF, readelf) or macOS (Mach-O, otool).
#
#   scripts/check-auditable.sh <binary>
set -euo pipefail
binary=$1
case $(uname -s) in
  Darwin) otool -l "${binary}" | grep -qE 'sectname \.dep-v0$' ;;
  *) readelf -S -W "${binary}" | grep -q ' \.dep-v0 ' ;;
esac || { echo "${binary} has no dependency list (not built with cargo auditable?)" >&2; exit 1; }
echo "${binary}: has its dependency list"
