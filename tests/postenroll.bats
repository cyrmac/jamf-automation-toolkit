#!/usr/bin/env bats
# Mocked-command tests for scripts/postenroll/post-enroll.sh.
# The fake root is POSTENROLL_ROOT. Nothing here talks to a real MDM.

setup() {
  local root_base
  root_base="${BATS_TEST_TMPDIR:-${BATS_TMPDIR}/postenroll.${BATS_TEST_NUMBER}}"
  export POSTENROLL_ROOT="${root_base}/root"
  export POSTENROLL_LOG_PATH="${root_base}/postenroll.log"
  export STUB_LOG="${root_base}/stub.log"
  export POSTENROLL_DIALOG_FOREGROUND=1
  export ENROLL_TEXT=""
  export FV_TEXT="FileVault is On."
  export ARCH_TEXT="arm64"
  export TIME_TEXT="Network Time: On"
  export MDATP_EXIT=0
  SCRIPT="${BATS_TEST_DIRNAME}/../scripts/postenroll/post-enroll.sh"
  : >"${STUB_LOG}"
  mkdir -p \
    "${POSTENROLL_ROOT}/usr/bin" \
    "${POSTENROLL_ROOT}/usr/sbin" \
    "${POSTENROLL_ROOT}/usr/local/bin" \
    "${POSTENROLL_ROOT}/usr/local/jamf/bin" \
    "${POSTENROLL_ROOT}/bin" \
    "${POSTENROLL_ROOT}/Library/Apple/usr/libexec" \
    "${POSTENROLL_ROOT}/Library/LaunchDaemons" \
    "${POSTENROLL_ROOT}/var/log" \
    "${POSTENROLL_ROOT}/var/db"
  write_stub "${POSTENROLL_ROOT}/usr/bin/profiles" profiles
  write_stub "${POSTENROLL_ROOT}/usr/bin/fdesetup" fdesetup
  write_stub "${POSTENROLL_ROOT}/usr/bin/sw_vers" sw_vers
  write_stub "${POSTENROLL_ROOT}/usr/bin/uname" uname
  write_stub "${POSTENROLL_ROOT}/usr/sbin/softwareupdate" softwareupdate
  write_stub "${POSTENROLL_ROOT}/usr/sbin/systemsetup" systemsetup
  write_stub "${POSTENROLL_ROOT}/bin/launchctl" launchctl
  write_stub "${POSTENROLL_ROOT}/usr/local/bin/dialog" dialog
}

enable_jamf() {
  write_stub "${POSTENROLL_ROOT}/usr/local/jamf/bin/jamf" jamf
}

enable_mdatp() {
  write_stub "${POSTENROLL_ROOT}/usr/local/bin/mdatp" mdatp
}

write_stub() {
  local path="$1"
  local kind="$2"
  cat >"${path}" <<EOF
#!/bin/bash
printf '%s %s\n' "${kind}" "\$*" >> "${STUB_LOG}"
case "${kind}" in
  profiles)
    if [[ "\${1:-}" == "status" ]]; then
      printf '%s\n' "\${ENROLL_TEXT}"
      exit 0
    fi
    exit 0
    ;;
  fdesetup)
    printf '%s\n' "\${FV_TEXT}"
    exit 0
    ;;
  sw_vers)
    printf '%s\n' "15.6.1"
    exit 0
    ;;
  uname)
    printf '%s\n' "\${ARCH_TEXT}"
    exit 0
    ;;
  systemsetup)
    if [[ "\${1:-}" == "-getusingnetworktime" ]]; then
      printf '%s\n' "\${TIME_TEXT}"
      exit 0
    fi
    exit 0
    ;;
  mdatp)
    exit "\${MDATP_EXIT}"
    ;;
  *)
    exit 0
    ;;
esac
EOF
  chmod 755 "${path}"
}

@test "unmanaged dry-run does not call jamf or launchctl" {
  run "${SCRIPT}" --dry-run
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"mode=unmanaged"* ]]
  [[ "${output}" == *"filevault=on"* ]]
  ! grep -q '^jamf ' "${STUB_LOG}"
  ! grep -q '^launchctl ' "${STUB_LOG}"
}

@test "jamf enrollment runs recon and skips it in dry-run" {
  enable_jamf
  export ENROLL_TEXT=$'Enrolled via DEP: Yes\nMDM enrollment: Yes (User Approved)\nMDM server: https://example.jamfcloud.com/mdm/ServerURL'
  run "${SCRIPT}" --dry-run
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"mode=jamf"* ]]
  [[ "${output}" == *"user_approved=1"* ]]
  [[ "${output}" == *"dep=1"* ]]
  [[ "${output}" == *"dry-run: jamf recon"* ]]
  ! grep -q '^jamf ' "${STUB_LOG}"

  : >"${STUB_LOG}"
  run "${SCRIPT}"
  [ "${status}" -eq 0 ]
  grep -q '^jamf recon$' "${STUB_LOG}"
  grep -q '^profiles renew -type enrollment$' "${STUB_LOG}"
}

@test "jamf with company portal and defender is co-managed" {
  enable_jamf
  enable_mdatp
  export ENROLL_TEXT=$'MDM enrollment: Yes (User Approved)\nMDM server: https://example.jamfcloud.com/mdm/ServerURL'
  mkdir -p "${POSTENROLL_ROOT}/Applications/Company Portal.app"
  mkdir -p "${POSTENROLL_ROOT}/Applications/Microsoft Defender.app"
  printf 'plist\n' >"${POSTENROLL_ROOT}/Library/LaunchDaemons/com.microsoft.intuneMDMAgent.plist"
  mkdir -p "${POSTENROLL_ROOT}/Library/Intune/Microsoft Intune Agent.app/Contents/MacOS"
  touch "${POSTENROLL_ROOT}/Library/Intune/Microsoft Intune Agent.app/Contents/MacOS/IntuneMdmAgent"
  run "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"mode=jamf-comanaged"* ]]
  [[ "${output}" == *"company_portal=1"* ]]
  [[ "${output}" == *"mde=1"* ]]
  [[ "${output}" == *"intune_agent=1"* ]]
  grep -q '^jamf recon$' "${STUB_LOG}"
  grep -q '^launchctl kickstart -k system/com.microsoft.intuneMDMAgent$' "${STUB_LOG}"
  grep -q '^mdatp health$' "${STUB_LOG}"
}

@test "intune enrollment does not call jamf when the binary is absent" {
  export ENROLL_TEXT=$'MDM enrollment: Yes\nMDM server: https://manage.microsoft.com/EnrollmentServer/Discovery.svc'
  printf 'plist\n' >"${POSTENROLL_ROOT}/Library/LaunchDaemons/com.microsoft.intuneMDMAgent.plist"
  mkdir -p "${POSTENROLL_ROOT}/Library/Intune/Microsoft Intune Agent.app/Contents/MacOS"
  touch "${POSTENROLL_ROOT}/Library/Intune/Microsoft Intune Agent.app/Contents/MacOS/IntuneMdmAgent"
  run "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"mode=intune"* ]]
  grep -q '^launchctl kickstart -k system/com.microsoft.intuneMDMAgent$' "${STUB_LOG}"
  grep -q '^profiles renew -type enrollment$' "${STUB_LOG}"
  ! grep -q '^jamf ' "${STUB_LOG}"
}

@test "intune mdm plus a jamf binary is intune-comanaged" {
  enable_jamf
  export ENROLL_TEXT=$'MDM enrollment: Yes (User Approved)\nMDM server: https://manage.microsoft.com/EnrollmentServer/Discovery.svc'
  run "${SCRIPT}" --dry-run
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"mode=intune-comanaged"* ]]
  [[ "${output}" == *"dry-run: jamf recon"* ]]
  [[ "${output}" == *"dry-run: mdm enrollment renew"* ]]
}

@test "filevault off is exit 1 and does not record state" {
  enable_jamf
  export FV_TEXT="FileVault is Off."
  export ENROLL_TEXT=$'MDM enrollment: Yes\nMDM server: https://example.jamfcloud.com/mdm/ServerURL'
  run "${SCRIPT}"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"filevault=off"* ]]
  [ ! -f "${POSTENROLL_ROOT}/var/db/com.github.cyrmac.postenroll.state" ]
}

@test "rosetta installs once on apple silicon and network time is unchanged when already on" {
  run "${SCRIPT}"
  [ "${status}" -eq 0 ]
  grep -q '^softwareupdate --install-rosetta --agree-to-license$' "${STUB_LOG}"
  ! grep -q 'setusingnetworktime' "${STUB_LOG}"

  touch "${POSTENROLL_ROOT}/Library/Apple/usr/libexec/oahd"
  : >"${STUB_LOG}"
  run "${SCRIPT}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"rosetta already installed"* ]]
  [[ "${output}" == *"dialog already shown for mode unmanaged"* ]]
  ! grep -q '^softwareupdate ' "${STUB_LOG}"
  ! grep -q '^dialog ' "${STUB_LOG}"
}

@test "intel macs do not install rosetta" {
  export ARCH_TEXT="x86_64"
  run "${SCRIPT}" --dry-run
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"rosetta not applicable"* ]]
  ! grep -q '^softwareupdate ' "${STUB_LOG}"
}

@test "plist sets the policy event and the minimum os" {
  local plist="${BATS_TEST_TMPDIR:-${BATS_TMPDIR}}/config.plist"
  cat >"${plist}" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>jamf_policy_event</key>
  <string>enrollmentComplete</string>
  <key>minimum_os</key>
  <string>15.0</string>
  <key>require_filevault</key>
  <true/>
</dict>
</plist>
EOF
  enable_jamf
  export ENROLL_TEXT=$'MDM enrollment: Yes\nMDM server: https://example.jamfcloud.com/mdm/ServerURL'
  run "${SCRIPT}" --config "${plist}"
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"os=15.6.1 minimum=15.0"* ]]
  grep -q '^jamf policy -event enrollmentComplete$' "${STUB_LOG}"
}

@test "jamf parameter 4 dry-run overrides a real run" {
  enable_jamf
  export ENROLL_TEXT=$'MDM enrollment: Yes\nMDM server: https://example.jamfcloud.com/mdm/ServerURL'
  run "${SCRIPT}" / "sample-mac" "sample.user" 1
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"computer=sample-mac"* ]]
  [[ "${output}" == *"dry_run=1"* ]]
  ! grep -q '^jamf ' "${STUB_LOG}"
}

@test "a bad parameter 4 is exit 2" {
  run "${SCRIPT}" / "mac" "user" "not-a-flag"
  [ "${status}" -eq 2 ]
}

@test "minimum os failure is exit 1" {
  run "${SCRIPT}" --dry-run / "mac" "user" "" "" "" "26.0"
  [ "${status}" -eq 1 ]
  [[ "${output}" == *"below 26.0"* ]]
}
