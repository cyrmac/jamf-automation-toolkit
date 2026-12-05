#!/bin/bash
# Jamf policy: install or update one Installomator label.
#   $4 label, for example googlechrome or firefoxpkg
#   $5 BLOCKING_PROCESS_ACTION: prompt_user, tell_user, kill, or silent_fail
# INSTALL_DRY_RUN=1 prints the command. INSTALLER_PATH overrides the script path.
# Deploy Installomator's own package first. This wrapper does not download it.

set -euo pipefail

label="${4:-}"
action="${5:-prompt_user}"
installer="${INSTALLER_PATH:-/usr/local/Installomator/Installomator.sh}"

case "${action}" in
  prompt_user | tell_user | kill | silent_fail) ;;
  *)
    echo "Parameter 5 must be prompt_user, tell_user, kill, or silent_fail" >&2
    exit 2
    ;;
esac

if [[ ! "${label}" =~ ^[A-Za-z0-9_-]+$ ]]; then
  echo "Parameter 4 must be an Installomator label such as googlechrome" >&2
  exit 2
fi

if [[ "${INSTALL_DRY_RUN:-0}" == "1" ]]; then
  printf 'dry-run %q %q DEBUG=0 NOTIFY=silent BLOCKING_PROCESS_ACTION=%q\n' \
    "${installer}" "${label}" "${action}"
  exit 0
fi

if [[ ! -x "${installer}" ]]; then
  echo "Installomator was not found at ${installer}" >&2
  exit 1
fi

"${installer}" "${label}" DEBUG=0 NOTIFY=silent "BLOCKING_PROCESS_ACTION=${action}"
