#!/bin/bash
# Jamf extension attribute. Prints On, Off, or Unknown.
# Upload the script as is. Jamf expects a single <result> element and no other output.

set -euo pipefail

status="$(/usr/bin/fdesetup status 2>/dev/null || true)"
result="Unknown"
case "${status}" in
  "FileVault is On."*) result="On" ;;
  "FileVault is Off."*) result="Off" ;;
  *) result="Unknown" ;;
esac

printf '<result>%s</result>\n' "${result}"
