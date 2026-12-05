# Post-enrollment baseline

`scripts/postenroll/post-enroll.sh` runs on the Mac after enrollment. It decides for itself whether the Mac is in Jamf Pro, Microsoft Intune, both, or neither, then applies one idempotent baseline. Nothing in the script or the example plist is a secret.

## What it detects

| Signal | How |
| --- | --- |
| MDM enrollment, user-approved MDM, ADE (DEP) | `profiles status -type enrollment` |
| MDM server | the `MDM server:` line of that status. A URL containing `jamf` or `/mdm/ServerURL` is Jamf. `manage.microsoft.com` or `EnrollmentServer` is Intune. |
| Jamf binary | `/usr/local/jamf/bin/jamf`, then `/usr/local/bin/jamf` |
| Intune management agent | `IntuneMdmAgent` under `/Library/Intune` |
| Company Portal | `/Applications/Company Portal.app` |
| Microsoft Defender (MDE) | `/usr/local/bin/mdatp` or Microsoft Defender.app |

| Mode | Meaning |
| --- | --- |
| `jamf` | Jamf is the MDM, and no Intune agent, Company Portal, or Defender is installed |
| `jamf-comanaged` | Jamf is the MDM, and at least one of those Microsoft pieces is present |
| `intune` | Intune is the MDM, and the Jamf binary is absent |
| `intune-comanaged` | Intune is the MDM, and the Jamf binary is still installed (typical during a migration) |
| `agent-only` | Not MDM enrolled, but a Jamf binary and/or a Microsoft agent is on disk |
| `other-mdm` | Enrolled, and the server URL is neither Jamf nor Intune |
| `unmanaged` | None of the above |

## What it does

The same checks are safe to run again.

- Apple silicon: install Rosetta only when `/Library/Apple/usr/libexec/oahd` is missing.
- Turn network time on only when `systemsetup` reports it off.
- Jamf modes, including `intune-comanaged`: `jamf recon`, then `jamf policy -event <name>` when a policy event is configured.
- Enrolled Macs: `profiles renew -type enrollment` so the MDM checks in. This is the check-in both Jamf and Intune honor.
- Intune modes, including `jamf-comanaged`, when the management agent is installed: `launchctl kickstart` of the configured launch daemon, and only if that daemon's plist exists.
- Defender: `mdatp health` when `mdatp` is installed.
- FileVault: read `fdesetup status`. The script does not turn FileVault on. If `require_filevault` is true (the default) and FileVault is not on, the script exits 1.
- Optional minimum OS, compared the same way as the FileVault policy script.
- swiftDialog, when the binary is installed and this mode has not already been recorded: a short mini dialog as the console user. A second run in the same mode does not show it again.

A state file at `/var/db/com.github.cyrmac.postenroll.state` records the last successful mode. The log is `/var/log/com.github.cyrmac.postenroll.log` unless the plist says otherwise. Both paths are skipped if they cannot be written. Stdout always gets the same lines, which is what Jamf and Intune keep in the script log.

## Dry-run

```bash
bash scripts/postenroll/post-enroll.sh --dry-run
```

Detection still runs. Rosetta install, `jamf recon`, `profiles renew`, `launchctl kickstart`, network-time changes, and swiftDialog are logged with a `dry-run:` prefix and are not executed. FileVault and the OS version are still read, so a Mac that fails the FileVault check exits 1 even in dry-run. That exit code is the finding, not a change.

## Configuration

Copy `scripts/postenroll/com.github.cyrmac.postenroll.plist.example` to `/Library/Preferences/com.github.cyrmac.postenroll.plist` and edit it. Empty strings mean "no policy event" and "no minimum OS".

Precedence, highest first: `--dry-run` / `--config`, environment variables (`POSTENROLL_DRY_RUN`, `POSTENROLL_REQUIRE_FILEVAULT`, `POSTENROLL_JAMF_POLICY_EVENT`, `POSTENROLL_MINIMUM_OS`, and the same names as the plist keys in uppercase), Jamf script parameters, the plist, then built-in defaults.

On macOS the plist is read with `plutil`. If `plutil` is absent, Python's `plistlib` is the fallback, which is also what CI uses.

## Exit codes

| Code | Meaning | Jamf | Intune |
| --- | --- | --- | --- |
| 0 | Baseline finished, required checks passed | Policy success | Script success |
| 1 | A required check or a command failed | Policy failed | Retried, up to the retry count you set |
| 2 | Bad argument or missing plist path | Policy failed | Retried; fix the plist path before relying on retries |

## Deploy with Jamf Pro

1. Computers, Scripts, New. Upload `scripts/postenroll/post-enroll.sh`. Run it with bash (the shebang does this).
2. Parameter labels:
   - Parameter 4: `1` or `dry-run` for a dry run, or the full path of a plist
   - Parameter 5: require FileVault, `1` or `0`
   - Parameter 6: Jamf policy event, for example `enrollmentComplete`. Leave empty to skip.
   - Parameter 7: minimum macOS version, for example `15.6`. Leave empty to skip.
3. Policy, trigger Enrollment Complete, frequency Once per computer. Add the script. Scope it to the Macs that should receive the baseline.
4. Add a second policy, trigger Custom or Self Service, parameter 4 set to `1`, so you can dry-run a single Mac without waiting for enrollment.
5. If four parameters are not enough, deploy the plist with a package or a configuration profile to `/Library/Preferences/com.github.cyrmac.postenroll.plist`. Parameters still override the plist.

Do not put a client secret, an API password, or a webhook token in parameter 4. This script does not call the Jamf API.

## Deploy with Intune

Intune macOS shell scripts do not take Jamf-style parameters. The plist is the configuration.

1. Endpoint Manager or the Intune admin center: Devices, macOS, Shell scripts, Add.
2. Upload `scripts/postenroll/post-enroll.sh`.
3. Run script as signed-in user: No. The baseline uses root for `jamf`, `launchctl`, Rosetta, and network time.
4. Hide script notifications: Yes. swiftDialog, when it is installed, is the user-facing part.
5. Script frequency: Not configured, so Intune runs it once. Choose a repeat only when you want recon and check-in on that schedule. Re-running is safe.
6. Max number of times to retry if the script fails: 3. Exit 1 is the retryable failure.
7. Assign a macOS device group.
8. Deploy the plist separately, as a pkg that writes `/Library/Preferences/com.github.cyrmac.postenroll.plist`, or as a custom configuration profile. Until that file exists, the built-in defaults apply.

A Mac whose MDM is Jamf and which also has Company Portal or Defender is `jamf-comanaged`: Jamf recon runs, and the Intune agent is kicked only when its launch daemon is installed. A Mac whose MDM is Intune and which still has the Jamf binary is `intune-comanaged`: Intune check-in runs, and so does `jamf recon`.
