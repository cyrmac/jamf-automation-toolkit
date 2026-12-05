#!/bin/bash
# Post-enrollment baseline for Macs managed by Jamf Pro, Microsoft Intune, or both.
#
# The script detects the management state itself, then applies an idempotent
# baseline. Dry-run prints the actions and does not change the Mac.
#
# Jamf passes: $1 mount point, $2 computer name, $3 username,
#   $4  "1" / "dry-run"  or a path to a config plist,
#   $5  require FileVault (1 or 0),
#   $6  optional Jamf policy event,
#   $7  optional minimum macOS version.
# Intune does not pass those parameters. Deploy the plist instead.
#
# Exit 0: baseline ok. Exit 1: a required check failed. Exit 2: bad arguments.
# No secrets belong in this script or in the plist.

set -euo pipefail

readonly DEFAULT_PLIST_RELATIVE="/Library/Preferences/com.github.cyrmac.postenroll.plist"
readonly DEFAULT_LABEL="com.microsoft.intuneMDMAgent"

CLI_DRY=""
CLI_CONFIG=""
PARAM4=""
PARAM5=""
PARAM6=""
PARAM7=""
MOUNT="/"
COMPUTER_NAME=""
USERNAME=""
CONFIG_PATH=""

DRY_RUN=0
REQUIRE_FILEVAULT=1
REQUIRE_ENROLLMENT=0
INSTALL_ROSETTA=1
USE_DIALOG=1
JAMF_RECON=1
JAMF_POLICY_EVENT=""
INTUNE_CHECKIN=1
INTUNE_LAUNCHD_LABEL="$DEFAULT_LABEL"
MDE_HEALTH_CHECK=1
ENABLE_NETWORK_TIME=1
MDM_RENEW=1
MINIMUM_OS=""
DIALOG_TITLE="Mac configuration"
LOG_PATH=""

MODE="unmanaged"
MDM_URL=""
MDM_VENDOR="none"
ENROLLED=0
USER_APPROVED=0
DEP_ENROLLED=0
HAS_JAMF=0
HAS_INTUNE_AGENT=0
HAS_PORTAL=0
HAS_MDE=0
JAMF_BIN=""
DIALOG_BIN=""
failures=0

usage() {
  cat <<'EOF'
usage: post-enroll.sh [--dry-run] [--config /path/to/config.plist]

Detect Jamf Pro and Microsoft Intune, then apply an idempotent baseline.
--dry-run logs actions and does not change the Mac.
EOF
}

log() {
  local line
  line="$(date -u +%Y-%m-%dT%H:%M:%SZ) post-enroll: $*"
  printf '%s\n' "$line"
  if [[ -n "${LOG_PATH}" ]]; then
    mkdir -p "$(dirname "${LOG_PATH}")" 2>/dev/null || true
    printf '%s\n' "$line" >>"${LOG_PATH}" 2>/dev/null || true
  fi
}

root_path() {
  local absolute="$1"
  if [[ -n "${POSTENROLL_ROOT:-}" ]]; then
    printf '%s%s' "${POSTENROLL_ROOT}" "${absolute}"
  else
    printf '%s' "${absolute}"
  fi
}

is_truthy() {
  local value
  value="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
  case "${value}" in
    1 | true | yes | on) return 0 ;;
    *) return 1 ;;
  esac
}

assign_bool() {
  local name="$1"
  local value="$2"
  if is_truthy "${value}"; then
    printf -v "${name}" '%s' 1
  else
    printf -v "${name}" '%s' 0
  fi
}

plist_read() {
  local file="$1"
  local key="$2"
  if [[ -x /usr/bin/plutil ]]; then
    /usr/bin/plutil -extract "${key}" raw -o - "${file}" 2>/dev/null || return 1
    return 0
  fi
  if command -v python3 >/dev/null 2>&1; then
    python3 - "${file}" "${key}" <<'PY' || return 1
import plistlib
import sys

path, key = sys.argv[1], sys.argv[2]
with open(path, "rb") as handle:
    data = plistlib.load(handle)
if key not in data:
    sys.exit(1)
value = data[key]
if isinstance(value, bool):
    print("true" if value else "false")
else:
    print(value)
PY
    return 0
  fi
  return 1
}

apply_plist_value() {
  local key="$1"
  local kind="$2"
  local raw
  if [[ -z "${CONFIG_PATH}" || ! -f "${CONFIG_PATH}" ]]; then
    return 0
  fi
  if ! raw="$(plist_read "${CONFIG_PATH}" "${key}")"; then
    return 0
  fi
  case "${kind}" in
    bool) assign_bool "${3}" "${raw}" ;;
    string) printf -v "${3}" '%s' "${raw}" ;;
    *) return 1 ;;
  esac
}

load_config() {
  local default_plist
  default_plist="$(root_path "${DEFAULT_PLIST_RELATIVE}")"
  if [[ -n "${CLI_CONFIG}" ]]; then
    CONFIG_PATH="${CLI_CONFIG}"
  elif [[ -n "${POSTENROLL_CONFIG:-}" ]]; then
    CONFIG_PATH="${POSTENROLL_CONFIG}"
  elif [[ "${PARAM4}" == *.plist ]]; then
    CONFIG_PATH="${PARAM4}"
  elif [[ -f "${default_plist}" ]]; then
    CONFIG_PATH="${default_plist}"
  fi
  if [[ -n "${CONFIG_PATH}" && ! -f "${CONFIG_PATH}" ]]; then
    printf 'config plist not found: %s\n' "${CONFIG_PATH}" >&2
    exit 2
  fi

  apply_plist_value dry_run bool DRY_RUN
  apply_plist_value require_filevault bool REQUIRE_FILEVAULT
  apply_plist_value require_enrollment bool REQUIRE_ENROLLMENT
  apply_plist_value install_rosetta bool INSTALL_ROSETTA
  apply_plist_value use_dialog bool USE_DIALOG
  apply_plist_value jamf_recon bool JAMF_RECON
  apply_plist_value intune_checkin bool INTUNE_CHECKIN
  apply_plist_value mde_health_check bool MDE_HEALTH_CHECK
  apply_plist_value enable_network_time bool ENABLE_NETWORK_TIME
  apply_plist_value mdm_renew bool MDM_RENEW
  apply_plist_value jamf_policy_event string JAMF_POLICY_EVENT
  apply_plist_value intune_launchd_label string INTUNE_LAUNCHD_LABEL
  apply_plist_value minimum_os string MINIMUM_OS
  apply_plist_value dialog_title string DIALOG_TITLE
  apply_plist_value log_path string LOG_PATH

  if [[ "${PARAM4}" != *.plist && -n "${PARAM4}" ]]; then
    case "${PARAM4}" in
      1 | true | TRUE | yes | YES | dry-run | dryrun) DRY_RUN=1 ;;
      0 | false | FALSE | no | NO) DRY_RUN=0 ;;
      *)
        printf 'parameter 4 must be a dry-run flag or a plist path\n' >&2
        exit 2
        ;;
    esac
  fi
  if [[ -n "${PARAM5}" ]]; then
    assign_bool REQUIRE_FILEVAULT "${PARAM5}"
  fi
  if [[ -n "${PARAM6}" ]]; then
    JAMF_POLICY_EVENT="${PARAM6}"
  fi
  if [[ -n "${PARAM7}" ]]; then
    MINIMUM_OS="${PARAM7}"
  fi

  if [[ -n "${POSTENROLL_DRY_RUN+x}" ]]; then
    assign_bool DRY_RUN "${POSTENROLL_DRY_RUN}"
  fi
  if [[ -n "${POSTENROLL_REQUIRE_FILEVAULT+x}" ]]; then
    assign_bool REQUIRE_FILEVAULT "${POSTENROLL_REQUIRE_FILEVAULT}"
  fi
  if [[ -n "${POSTENROLL_REQUIRE_ENROLLMENT+x}" ]]; then
    assign_bool REQUIRE_ENROLLMENT "${POSTENROLL_REQUIRE_ENROLLMENT}"
  fi
  if [[ -n "${POSTENROLL_INSTALL_ROSETTA+x}" ]]; then
    assign_bool INSTALL_ROSETTA "${POSTENROLL_INSTALL_ROSETTA}"
  fi
  if [[ -n "${POSTENROLL_USE_DIALOG+x}" ]]; then
    assign_bool USE_DIALOG "${POSTENROLL_USE_DIALOG}"
  fi
  if [[ -n "${POSTENROLL_JAMF_RECON+x}" ]]; then
    assign_bool JAMF_RECON "${POSTENROLL_JAMF_RECON}"
  fi
  if [[ -n "${POSTENROLL_INTUNE_CHECKIN+x}" ]]; then
    assign_bool INTUNE_CHECKIN "${POSTENROLL_INTUNE_CHECKIN}"
  fi
  if [[ -n "${POSTENROLL_MDE_HEALTH_CHECK+x}" ]]; then
    assign_bool MDE_HEALTH_CHECK "${POSTENROLL_MDE_HEALTH_CHECK}"
  fi
  if [[ -n "${POSTENROLL_ENABLE_NETWORK_TIME+x}" ]]; then
    assign_bool ENABLE_NETWORK_TIME "${POSTENROLL_ENABLE_NETWORK_TIME}"
  fi
  if [[ -n "${POSTENROLL_MDM_RENEW+x}" ]]; then
    assign_bool MDM_RENEW "${POSTENROLL_MDM_RENEW}"
  fi
  if [[ -n "${POSTENROLL_JAMF_POLICY_EVENT+x}" ]]; then
    JAMF_POLICY_EVENT="${POSTENROLL_JAMF_POLICY_EVENT}"
  fi
  if [[ -n "${POSTENROLL_INTUNE_LAUNCHD_LABEL+x}" ]]; then
    INTUNE_LAUNCHD_LABEL="${POSTENROLL_INTUNE_LAUNCHD_LABEL}"
  fi
  if [[ -n "${POSTENROLL_MINIMUM_OS+x}" ]]; then
    MINIMUM_OS="${POSTENROLL_MINIMUM_OS}"
  fi
  if [[ -n "${POSTENROLL_DIALOG_TITLE+x}" ]]; then
    DIALOG_TITLE="${POSTENROLL_DIALOG_TITLE}"
  fi
  if [[ -n "${POSTENROLL_LOG_PATH+x}" ]]; then
    LOG_PATH="${POSTENROLL_LOG_PATH}"
  fi
  if [[ "${CLI_DRY}" == "1" ]]; then
    DRY_RUN=1
  fi
  if [[ -z "${LOG_PATH}" ]]; then
    LOG_PATH="$(root_path /var/log/com.github.cyrmac.postenroll.log)"
  fi
  if [[ -n "${MINIMUM_OS}" && ! "${MINIMUM_OS}" =~ ^[0-9]+(\.[0-9]+){0,3}$ ]]; then
    printf 'minimum_os is not a version: %s\n' "${MINIMUM_OS}" >&2
    exit 2
  fi
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --dry-run)
        CLI_DRY=1
        shift
        ;;
      --config)
        if [[ $# -lt 2 ]]; then
          printf 'missing path after --config\n' >&2
          exit 2
        fi
        CLI_CONFIG="$2"
        shift 2
        ;;
      --help | -h)
        usage
        exit 0
        ;;
      --)
        shift
        break
        ;;
      -*)
        printf 'unknown option: %s\n' "$1" >&2
        exit 2
        ;;
      *)
        break
        ;;
    esac
  done
  MOUNT="${1:-/}"
  COMPUTER_NAME="${2:-}"
  USERNAME="${3:-}"
  PARAM4="${4:-}"
  PARAM5="${5:-}"
  PARAM6="${6:-}"
  PARAM7="${7:-}"
}

version_gte() {
  local current="$1"
  local required="$2"
  local i c m
  local -a current_parts=()
  local -a required_parts=()
  IFS='.' read -r -a current_parts <<<"${current}"
  IFS='.' read -r -a required_parts <<<"${required}"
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

trim_line() {
  local value="$1"
  value="${value#"${value%%[![:space:]]*}"}"
  value="${value%"${value##*[![:space:]]}"}"
  printf '%s' "${value}"
}

extract_mdm_url() {
  local status="$1"
  local line
  MDM_URL=""
  while IFS= read -r line; do
    case "${line}" in
      *"MDM server:"*)
        MDM_URL="$(trim_line "${line#*MDM server:}")"
        return 0
        ;;
    esac
  done <<<"${status}"
}

detect_management() {
  local profiles status url_lc jamf candidate
  profiles="$(root_path /usr/bin/profiles)"
  status=""
  if [[ -x "${profiles}" ]]; then
    status="$("${profiles}" status -type enrollment 2>/dev/null || true)"
  fi
  extract_mdm_url "${status}"
  ENROLLED=0
  USER_APPROVED=0
  DEP_ENROLLED=0
  if [[ "${status}" == *"MDM enrollment: Yes"* ]]; then
    ENROLLED=1
  fi
  if [[ "${status}" == *"User Approved"* ]]; then
    USER_APPROVED=1
  fi
  if [[ "${status}" == *"Enrolled via DEP: Yes"* ]]; then
    DEP_ENROLLED=1
  fi

  HAS_JAMF=0
  JAMF_BIN=""
  for candidate in /usr/local/jamf/bin/jamf /usr/local/bin/jamf; do
    jamf="$(root_path "${candidate}")"
    if [[ -x "${jamf}" ]]; then
      JAMF_BIN="${jamf}"
      HAS_JAMF=1
      break
    fi
  done

  HAS_INTUNE_AGENT=0
  for candidate in \
    "/Library/Intune/Microsoft Intune Agent.app/Contents/MacOS/IntuneMdmAgent" \
    "/Library/Intune/Intune.app/Contents/MacOS/IntuneMdmAgent"; do
    if [[ -e "$(root_path "${candidate}")" ]]; then
      HAS_INTUNE_AGENT=1
      break
    fi
  done

  HAS_PORTAL=0
  if [[ -d "$(root_path "/Applications/Company Portal.app")" ]]; then
    HAS_PORTAL=1
  fi

  HAS_MDE=0
  if [[ -x "$(root_path /usr/local/bin/mdatp)" || -d "$(root_path "/Applications/Microsoft Defender.app")" ]]; then
    HAS_MDE=1
  fi

  url_lc="$(printf '%s' "${MDM_URL}" | tr '[:upper:]' '[:lower:]')"
  MDM_VENDOR="none"
  if [[ "${ENROLLED}" -eq 1 ]]; then
    if [[ "${url_lc}" == *jamf* || "${url_lc}" == *"/mdm/serverurl"* ]]; then
      MDM_VENDOR="jamf"
    elif [[ "${url_lc}" == *manage.microsoft.com* || "${url_lc}" == *enrollmentserver* ]]; then
      MDM_VENDOR="intune"
    elif [[ -n "${url_lc}" ]]; then
      MDM_VENDOR="other"
    elif [[ "${HAS_JAMF}" -eq 1 ]]; then
      MDM_VENDOR="jamf"
    elif [[ "${HAS_INTUNE_AGENT}" -eq 1 || "${HAS_PORTAL}" -eq 1 ]]; then
      MDM_VENDOR="intune"
    else
      MDM_VENDOR="other"
    fi
  fi

  local intune_stack=0
  if [[ "${HAS_INTUNE_AGENT}" -eq 1 || "${HAS_PORTAL}" -eq 1 || "${HAS_MDE}" -eq 1 ]]; then
    intune_stack=1
  fi
  if [[ "${MDM_VENDOR}" == "jamf" && "${intune_stack}" -eq 1 ]]; then
    MODE="jamf-comanaged"
  elif [[ "${MDM_VENDOR}" == "jamf" ]]; then
    MODE="jamf"
  elif [[ "${MDM_VENDOR}" == "intune" && "${HAS_JAMF}" -eq 1 ]]; then
    MODE="intune-comanaged"
  elif [[ "${MDM_VENDOR}" == "intune" ]]; then
    MODE="intune"
  elif [[ "${MDM_VENDOR}" == "other" ]]; then
    MODE="other-mdm"
  elif [[ "${HAS_JAMF}" -eq 1 && "${intune_stack}" -eq 1 ]]; then
    MODE="jamf-comanaged"
  elif [[ "${HAS_JAMF}" -eq 1 ]]; then
    MODE="jamf"
  elif [[ "${intune_stack}" -eq 1 ]]; then
    MODE="agent-only"
  else
    MODE="unmanaged"
  fi
}

run_mutate() {
  local description="$1"
  shift
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    log "dry-run: ${description}"
    return 0
  fi
  log "run: ${description}"
  if "$@"; then
    return 0
  fi
  log "failed: ${description}"
  failures=$((failures + 1))
  return 0
}

find_dialog() {
  local candidate resolved
  DIALOG_BIN=""
  for candidate in \
    "/usr/local/bin/dialog" \
    "/Library/Application Support/Dialog/Dialog.app/Contents/MacOS/Dialog"; do
    resolved="$(root_path "${candidate}")"
    if [[ -x "${resolved}" ]]; then
      DIALOG_BIN="${resolved}"
      return 0
    fi
  done
}

show_dialog() {
  local message="$1"
  local console stat_bin sudo_bin
  if [[ "${USE_DIALOG}" -ne 1 ]]; then
    return 0
  fi
  find_dialog
  if [[ -z "${DIALOG_BIN}" ]]; then
    return 0
  fi
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    log "dry-run: dialog: ${message}"
    return 0
  fi
  console=""
  stat_bin="$(root_path /usr/bin/stat)"
  if [[ -x "${stat_bin}" ]]; then
    console="$("${stat_bin}" -f '%Su' /dev/console 2>/dev/null || true)"
  fi
  if [[ "${POSTENROLL_DIALOG_FOREGROUND:-0}" == "1" ]]; then
    "${DIALOG_BIN}" --title "${DIALOG_TITLE}" --message "${message}" --mini --timer 4 >/dev/null 2>&1 || true
    return 0
  fi
  if [[ "${EUID}" -eq 0 && -n "${console}" && "${console}" != "root" ]]; then
    sudo_bin="$(root_path /usr/bin/sudo)"
    if [[ -x "${sudo_bin}" ]]; then
      "${sudo_bin}" -u "${console}" "${DIALOG_BIN}" \
        --title "${DIALOG_TITLE}" \
        --message "${message}" \
        --mini \
        --timer 4 >/dev/null 2>&1 &
      return 0
    fi
  fi
  "${DIALOG_BIN}" \
    --title "${DIALOG_TITLE}" \
    --message "${message}" \
    --mini \
    --timer 4 >/dev/null 2>&1 &
}

ensure_rosetta() {
  local uname_bin arch marker softwareupdate
  if [[ "${INSTALL_ROSETTA}" -ne 1 ]]; then
    return 0
  fi
  uname_bin="$(root_path /usr/bin/uname)"
  arch=""
  if [[ -x "${uname_bin}" ]]; then
    arch="$("${uname_bin}" -m 2>/dev/null || true)"
  fi
  if [[ "${arch}" != "arm64" ]]; then
    log "rosetta not applicable (${arch:-unknown arch})"
    return 0
  fi
  marker="$(root_path /Library/Apple/usr/libexec/oahd)"
  if [[ -e "${marker}" ]]; then
    log "rosetta already installed"
    return 0
  fi
  softwareupdate="$(root_path /usr/sbin/softwareupdate)"
  run_mutate "install Rosetta" "${softwareupdate}" --install-rosetta --agree-to-license
}

ensure_network_time() {
  local systemsetup current
  if [[ "${ENABLE_NETWORK_TIME}" -ne 1 ]]; then
    return 0
  fi
  systemsetup="$(root_path /usr/sbin/systemsetup)"
  if [[ ! -x "${systemsetup}" ]]; then
    log "systemsetup is not available; skip network time"
    return 0
  fi
  current="$("${systemsetup}" -getusingnetworktime 2>/dev/null || true)"
  if [[ "${current}" == *"On"* ]]; then
    log "network time already on"
    return 0
  fi
  run_mutate "enable network time" "${systemsetup}" -setusingnetworktime on
}

check_filevault() {
  local fdesetup raw state
  fdesetup="$(root_path /usr/bin/fdesetup)"
  state="unknown"
  if [[ -x "${fdesetup}" ]]; then
    raw="$("${fdesetup}" status 2>/dev/null || true)"
    case "${raw}" in
      "FileVault is On."*) state="on" ;;
      "FileVault is Off."*) state="off" ;;
      *) state="unknown" ;;
    esac
  fi
  log "filevault=${state}"
  if [[ "${REQUIRE_FILEVAULT}" -eq 1 && "${state}" != "on" ]]; then
    log "FileVault is required but status is ${state}"
    failures=$((failures + 1))
  fi
}

check_os() {
  local sw_vers current
  if [[ -z "${MINIMUM_OS}" ]]; then
    return 0
  fi
  sw_vers="$(root_path /usr/bin/sw_vers)"
  current=""
  if [[ -x "${sw_vers}" ]]; then
    current="$("${sw_vers}" -productVersion 2>/dev/null || true)"
  fi
  log "os=${current:-unknown} minimum=${MINIMUM_OS}"
  if [[ -z "${current}" ]] || ! version_gte "${current}" "${MINIMUM_OS}"; then
    log "macOS ${current:-unknown} is below ${MINIMUM_OS}"
    failures=$((failures + 1))
  fi
}

valid_token() {
  [[ "$1" =~ ^[A-Za-z0-9._-]+$ ]]
}

run_jamf() {
  if [[ "${HAS_JAMF}" -ne 1 || -z "${JAMF_BIN}" ]]; then
    log "jamf binary is not installed; skip recon"
    return 0
  fi
  if [[ "${JAMF_RECON}" -eq 1 ]]; then
    run_mutate "jamf recon" "${JAMF_BIN}" recon
  fi
  if [[ -z "${JAMF_POLICY_EVENT}" ]]; then
    return 0
  fi
  if ! valid_token "${JAMF_POLICY_EVENT}"; then
    log "refusing policy event name"
    failures=$((failures + 1))
    return 0
  fi
  run_mutate "jamf policy -event ${JAMF_POLICY_EVENT}" \
    "${JAMF_BIN}" policy -event "${JAMF_POLICY_EVENT}"
}

run_mdm_renew() {
  local profiles
  if [[ "${MDM_RENEW}" -ne 1 || "${ENROLLED}" -ne 1 ]]; then
    return 0
  fi
  profiles="$(root_path /usr/bin/profiles)"
  if [[ ! -x "${profiles}" ]]; then
    log "profiles is not available; skip MDM renew"
    return 0
  fi
  run_mutate "mdm enrollment renew" "${profiles}" renew -type enrollment
}

run_intune_agent() {
  local launchctl plist
  if [[ "${INTUNE_CHECKIN}" -ne 1 || "${HAS_INTUNE_AGENT}" -ne 1 ]]; then
    return 0
  fi
  if [[ -z "${INTUNE_LAUNCHD_LABEL}" ]] || ! valid_token "${INTUNE_LAUNCHD_LABEL}"; then
    log "refusing launchd label"
    failures=$((failures + 1))
    return 0
  fi
  plist="$(root_path "/Library/LaunchDaemons/${INTUNE_LAUNCHD_LABEL}.plist")"
  if [[ ! -f "${plist}" ]]; then
    log "intune launch daemon ${INTUNE_LAUNCHD_LABEL} is not installed; skip check-in"
    return 0
  fi
  launchctl="$(root_path /bin/launchctl)"
  if [[ ! -x "${launchctl}" ]]; then
    log "launchctl is not available; skip intune check-in"
    return 0
  fi
  run_mutate "intune agent check-in" "${launchctl}" kickstart -k "system/${INTUNE_LAUNCHD_LABEL}"
}

run_mde() {
  local mdatp
  if [[ "${MDE_HEALTH_CHECK}" -ne 1 || "${HAS_MDE}" -ne 1 ]]; then
    return 0
  fi
  mdatp="$(root_path /usr/local/bin/mdatp)"
  if [[ ! -x "${mdatp}" ]]; then
    log "mdatp is not installed; Defender app is present"
    return 0
  fi
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    log "dry-run: mdatp health"
    return 0
  fi
  if "${mdatp}" health >/dev/null 2>&1; then
    log "mdatp health ok"
    return 0
  fi
  log "mdatp health failed"
  failures=$((failures + 1))
  return 0
}

apply_baseline() {
  local do_jamf=0 do_intune=0
  case "${MODE}" in
    jamf | jamf-comanaged | intune-comanaged) do_jamf=1 ;;
  esac
  case "${MODE}" in
    intune | intune-comanaged | jamf-comanaged) do_intune=1 ;;
  esac

  show_dialog "Checking management and applying the baseline."
  ensure_rosetta
  ensure_network_time
  if [[ "${do_jamf}" -eq 1 ]]; then
    run_jamf
  fi
  if [[ "${ENROLLED}" -eq 1 ]]; then
    run_mdm_renew
  fi
  if [[ "${do_intune}" -eq 1 ]]; then
    run_intune_agent
  fi
  run_mde
  check_filevault
  check_os
  if [[ "${REQUIRE_ENROLLMENT}" -eq 1 && "${ENROLLED}" -ne 1 ]]; then
    log "enrollment is required but this Mac is not MDM enrolled"
    failures=$((failures + 1))
  fi
  if [[ "${failures}" -eq 0 ]]; then
    show_dialog "Baseline finished."
  else
    show_dialog "Baseline finished with items to review. See the log."
  fi
}

write_state() {
  local state_path previous
  if [[ "${DRY_RUN}" -eq 1 || "${failures}" -ne 0 ]]; then
    return 0
  fi
  state_path="$(root_path /var/db/com.github.cyrmac.postenroll.state)"
  previous=""
  if [[ -f "${state_path}" ]]; then
    previous="$(<"${state_path}")"
  fi
  mkdir -p "$(dirname "${state_path}")" 2>/dev/null || true
  printf '%s\n' "${MODE}" >"${state_path}" 2>/dev/null || true
  if [[ "${previous}" == "${MODE}" ]]; then
    log "state unchanged (${MODE})"
  fi
}

should_show_dialog_gate() {
  local state_path previous
  state_path="$(root_path /var/db/com.github.cyrmac.postenroll.state)"
  if [[ ! -f "${state_path}" ]]; then
    return 0
  fi
  previous="$(<"${state_path}")"
  if [[ "${previous}" != "${MODE}" ]]; then
    return 0
  fi
  USE_DIALOG=0
  log "dialog already shown for mode ${MODE}"
}

main() {
  parse_args "$@"
  load_config
  detect_management
  log "start mount=${MOUNT} computer=${COMPUTER_NAME:-unknown} user=${USERNAME:-unknown} dry_run=${DRY_RUN}"
  log "mode=${MODE} mdm=${MDM_VENDOR} url=${MDM_URL:-none} user_approved=${USER_APPROVED} dep=${DEP_ENROLLED} jamf_binary=${HAS_JAMF} intune_agent=${HAS_INTUNE_AGENT} company_portal=${HAS_PORTAL} mde=${HAS_MDE}"
  should_show_dialog_gate
  apply_baseline
  write_state
  log "result mode=${MODE} failures=${failures} dry_run=${DRY_RUN}"
  if [[ "${failures}" -gt 0 ]]; then
    exit 1
  fi
  exit 0
}

main "$@"
