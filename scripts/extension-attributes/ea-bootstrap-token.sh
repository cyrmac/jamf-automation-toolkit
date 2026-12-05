#!/bin/bash
# Jamf extension attribute for the Bootstrap Token.
# Values: Escrowed, Supported Not Escrowed, Unsupported, Unknown.

set -euo pipefail

status="$(/usr/bin/profiles status -type bootstraptoken 2>/dev/null || true)"
result="Unknown"
if [[ "${status}" == *"Bootstrap Token supported on server: YES"* ]]; then
  if [[ "${status}" == *"Bootstrap Token escrowed to server: YES"* ]]; then
    result="Escrowed"
  else
    result="Supported Not Escrowed"
  fi
elif [[ -n "${status}" ]]; then
  result="Unsupported"
fi

printf '<result>%s</result>\n' "${result}"
