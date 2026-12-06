#!/usr/bin/env bash
# Checks that a Linux build runs on glibc 2.28 or newer (RHEL/Alma/Rocky 8, Debian 10, Ubuntu 18.10): it is dynamically
# linked against glibc, links no library but glibc's own (a -sys crate that found a system library with pkg-config
# would make it need that library at that version), and needs no symbol version newer than GLIBC_2.28.
#
#   scripts/check-glibc.sh <binary>
set -euo pipefail
floor=2.28
binary=$1
fail() {
  echo "${binary}: $1" >&2
  exit 1
}
readelf -dW "${binary}" | grep -qF '(NEEDED)' || fail "not dynamically linked"
readelf -dW "${binary}" | grep -qF '[libc.so.6]' || fail "not linked against glibc"
needed=$(readelf -dW "${binary}" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p')
others=$(grep -vxE 'libc\.so\.6|libm\.so\.6|libpthread\.so\.0|libdl\.so\.2|librt\.so\.1|ld-linux.*' <<< "${needed}" || true)
[[ -z ${others} ]] || fail "links libraries that aren't glibc's: $(paste -sd ' ' <<< "${others}")"
newest=$(readelf -VW "${binary}" | grep -o 'GLIBC_[0-9.]*' | sed 's/GLIBC_//' | sort -uV | tail -n 1)
[[ -n ${newest} ]] || fail "no glibc symbol versions"
[[ $(printf '%s\n' "${newest}" "${floor}" | sort -V | tail -n 1) == "${floor}" ]] \
  || fail "needs glibc ${newest}, newer than ${floor}"
echo "${binary}: glibc ${newest} or newer, needs $(paste -sd ' ' <<< "${needed}")"
