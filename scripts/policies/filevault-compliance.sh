#!/bin/bash
# Jamf policy script. Parameters:
#   $1 mount point of the target volume
#   $2 computer name
#   $3 username currently logging in, when the policy runs at login
#   $4 minimum macOS version, for example 15.2
# Exit 0 when FileVault is on and the installed OS meets that version.

set -euo pipefail

mount_point="${1:-/}"
computer_name="${2:-}"
username="${3:-}"
minimum="${4:-}"

echo "FileVault compliance on ${computer_name:-this Mac} (${username:-current user}) at ${mount_point}"

if [[ -z "${minimum}" ]]; then
  echo "Parameter 4 must be the minimum macOS version, for example 15.2" >&2
  exit 2
fi
if [[ ! "${minimum}" =~ ^[0-9]+(\.[0-9]+){0,3}$ ]]; then
  echo "Parameter 4 is not an OS version" >&2
  exit 2
fi

version_gte() {
  local current="$1"
  local required="$2"
  local i c m
  IFS='.' read -r -a current_parts <<< "${current}"
  IFS='.' read -r -a required_parts <<< "${required}"
  for ((i = 0; i < ${#required_parts[@]}; i++)); do
    c="${current_parts[i]:-0}"
    m="${required_parts[i]:-0}"
    if [[ ! "${c}" =~ ^[0-9]+$ || ! "${m}" =~ ^[0-9]+$ ]]; then
      return 2
    fi
    if ((10#${c} > 10#${m})); then
      return 0
    fi
    if ((10#${c} < 10#${m})); then
      return 1
    fi
  done
  return 0
}

os_version="$(/usr/bin/sw_vers -productVersion 2>/dev/null || true)"
if [[ -z "${os_version}" ]]; then
  echo "Could not read the macOS version" >&2
  exit 1
fi

fv_status="$(/usr/bin/fdesetup status 2>/dev/null || true)"
fv_ok=0
if [[ "${fv_status}" == "FileVault is On." ]]; then
  fv_ok=1
fi

os_ok=0
if version_gte "${os_version}" "${minimum}"; then
  os_ok=1
fi

if [[ "${fv_ok}" -eq 1 && "${os_ok}" -eq 1 ]]; then
  echo "Compliant: FileVault on, macOS ${os_version} >= ${minimum}"
  exit 0
fi

echo "Non-compliant: os=${os_version} filevault=${fv_status:-unknown}" >&2
exit 1
