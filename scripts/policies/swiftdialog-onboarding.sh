#!/bin/bash
# Jamf policy: a short swiftDialog welcome during onboarding.
#   $4 title
#   $5 message
#   $6 optional icon path
# Set DIALOG_DRY_RUN=1 to print the command instead of launching the UI.
# The script is standalone because Jamf stores each policy script on its own.

set -euo pipefail

title="${4:-Welcome}"
message="${5:-Your Mac is being prepared. FileVault, software updates, and sign-in are configured by your management service.}"
icon="${6:-}"

if [[ -z "${title}" || -z "${message}" ]]; then
  echo "Title and message must not be empty" >&2
  exit 2
fi

dialog=""
for candidate in \
  "/usr/local/bin/dialog" \
  "/Library/Application Support/Dialog/Dialog.app/Contents/MacOS/Dialog"
do
  if [[ -x "${candidate}" ]]; then
    dialog="${candidate}"
    break
  fi
done

if [[ -z "${dialog}" ]]; then
  echo "swiftDialog is not installed" >&2
  exit 1
fi

args=(
  --title "${title}"
  --message "${message}"
  --button1text "Continue"
  --ontop
  --width "720"
  --height "280"
  --json
)
if [[ -n "${icon}" ]]; then
  if [[ ! -f "${icon}" ]]; then
    echo "Icon not found: ${icon}" >&2
    exit 2
  fi
  args+=(--icon "${icon}")
fi

if [[ "${DIALOG_DRY_RUN:-0}" == "1" ]]; then
  printf 'dry-run'
  printf ' %q' "${dialog}" "${args[@]}"
  printf '\n'
  exit 0
fi

"${dialog}" "${args[@]}"
