#!/bin/bash
# Jamf extension attribute. Prints the marketing macOS version from sw_vers.

set -euo pipefail

version="$(/usr/bin/sw_vers -productVersion 2>/dev/null || true)"
if [[ -z "${version}" ]]; then
  version="Unknown"
fi
# Keep the result XML well formed if a future sw_vers ever included markup.
version="${version//</}"
version="${version//>/}"

printf '<result>%s</result>\n' "${version}"
