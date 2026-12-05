#!/bin/bash
# Jamf extension attribute. User-approved MDM is the Mac equivalent of supervision
# for profiles that require it. Values: Approved, Enrolled, No, Unknown.

set -euo pipefail

status="$(/usr/bin/profiles status -type enrollment 2>/dev/null || true)"
result="Unknown"
if [[ "${status}" == *"User Approved"* ]]; then
  result="Approved"
elif [[ "${status}" == *"MDM enrollment: Yes"* ]]; then
  result="Enrolled"
elif [[ "${status}" == *"MDM enrollment: No"* ]]; then
  result="No"
fi

printf '<result>%s</result>\n' "${result}"
