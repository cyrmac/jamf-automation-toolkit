#!/bin/bash
# Build jamfkit-compliance with pkgbuild on macOS, or check the layout anywhere.
# munkipkg reads build-info.plist from this directory. On a Mac with munkipkg
# installed you can also run `munkipkg packaging/jamfkit-compliance`.

set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "${root}/../.." && pwd)"
source_script="${repo}/scripts/policies/filevault-compliance.sh"
payload_script="${root}/payload/usr/local/jamfkit-compliance/filevault-compliance.sh"

plist_value() {
  local key="$1"
  python3 -c 'import plistlib, sys; print(plistlib.load(open(sys.argv[1], "rb"))[sys.argv[2]])' \
    "${root}/build-info.plist" "${key}"
}

if [[ "${1:-}" == "--check" ]]; then
  python3 -c 'import plistlib, sys; plistlib.load(open(sys.argv[1], "rb"))' "${root}/build-info.plist"
  test -f "${source_script}"
  test -f "${payload_script}"
  test -x "${root}/scripts/postinstall"
  test -x "${root}/scripts/preinstall"
  if ! cmp -s "${source_script}" "${payload_script}"; then
    echo "payload script is out of date. Copy scripts/policies/filevault-compliance.sh into the payload." >&2
    exit 1
  fi
  echo "layout ok"
  exit 0
fi

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "pkgbuild is available on macOS. Run this script with --check on Linux." >&2
  exit 1
fi

identifier="$(plist_value identifier)"
version="$(plist_value version)"
location="$(plist_value install_location)"
mkdir -p "${root}/build"
mkdir -p "$(dirname "${payload_script}")"
cp "${source_script}" "${payload_script}"
chmod 755 "${payload_script}"

pkgbuild \
  --root "${root}/payload" \
  --scripts "${root}/scripts" \
  --identifier "${identifier}" \
  --version "${version}" \
  --install-location "${location}" \
  "${root}/build/jamfkit-compliance-${version}.pkg"

echo "built ${root}/build/jamfkit-compliance-${version}.pkg"
