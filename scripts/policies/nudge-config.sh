#!/bin/bash
# Jamf policy: write a Nudge JSON config.
#   $4 requiredMinimumOSVersion, for example 15.2
#   $5 requiredInstallationDate in UTC, for example 2026-06-01T17:00:00Z
#   $6 targetedOSVersionsRule, default "default"
# NUDGE_DRY_RUN=1 prints the JSON and does not write it.
# NUDGE_CONFIG_PATH overrides the destination.

set -euo pipefail

required_version="${4:-}"
deadline="${5:-}"
rule="${6:-default}"
dest="${NUDGE_CONFIG_PATH:-/Library/Preferences/com.github.macadmins.Nudge.json}"

if [[ ! "${required_version}" =~ ^[0-9]+(\.[0-9]+){1,3}$ ]]; then
  echo "Parameter 4 must be an OS version such as 15.2" >&2
  exit 2
fi
if [[ ! "${deadline}" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]]; then
  echo "Parameter 5 must be a UTC deadline such as 2026-06-01T17:00:00Z" >&2
  exit 2
fi
if [[ ! "${rule}" =~ ^[A-Za-z0-9._-]+$ ]]; then
  echo "Parameter 6 must be a targetedOSVersionsRule such as default" >&2
  exit 2
fi

json="$(
  cat <<EOF
{
  "osVersionRequirements": [
    {
      "requiredMinimumOSVersion": "${required_version}",
      "requiredInstallationDate": "${deadline}",
      "targetedOSVersionsRule": "${rule}"
    }
  ],
  "userExperience": {
    "allowedDeferrals": 10,
    "approachingWindowTime": 72,
    "allowUserQuitDeferrals": true
  },
  "userInterface": {
    "simpleMode": false,
    "showDeferralCount": true
  }
}
EOF
)"

if [[ "${NUDGE_DRY_RUN:-0}" == "1" ]]; then
  printf '%s\n' "${json}"
  exit 0
fi

if [[ "${EUID}" -ne 0 ]]; then
  echo "Nudge config must be installed as root" >&2
  exit 1
fi

mkdir -p "$(dirname "${dest}")"
tmp="$(mktemp "${dest}.XXXXXX")"
cleanup() {
  rm -f "${tmp}"
}
trap cleanup EXIT
printf '%s\n' "${json}" > "${tmp}"
mv "${tmp}" "${dest}"
chmod 644 "${dest}"
trap - EXIT
echo "Wrote ${dest}"
