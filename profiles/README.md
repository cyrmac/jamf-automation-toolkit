# Profiles and declarations

These files are templates. Replace versions, deadlines, and the SCEP challenge before you upload anything. They are not scoped to a device.

## Declarative Device Management

`profiles/ddm/` is Apple declaration JSON, not a Jamf plist.

| File | Declaration |
| --- | --- |
| `software-update-enforcement.json` | `com.apple.configuration.softwareupdate.enforcement.specific` |
| `software-update-settings.json` | `com.apple.configuration.softwareupdate.settings` |
| `activation-software-update.json` | `com.apple.activation.simple` that activates the two configurations |
| `status-subscriptions.json` | `softwareupdate.pending-version`, `install-state`, `install-reason`, `failure-reason` |

`TargetOSVersion` in the sample is `15.6` and `TargetLocalDateTime` is `2027-03-31T18:00:00` (local time on the Mac, no offset). Enforcement only runs when Apple's GDMF feed (`https://gdmf.apple.com/v2/pmv`) still lists that version. Check the feed, then change the version and the deadline. `jamfkit ddm validate` checks the envelope and the required enforcement keys.

`ServerToken` must change whenever the payload changes, or the device keeps the previous declaration.

## Configuration profiles

| File | Payload |
| --- | --- |
| `mobileconfig/filevault.mobileconfig` | `com.apple.MCX.FileVault2` plus `com.apple.security.FDERecoveryKeyEscrow` |
| `mobileconfig/platform-sso.mobileconfig` | `com.apple.extensiblesso` with a `PlatformSSO` dictionary |
| `mobileconfig/scep-template.mobileconfig` | `com.apple.security.scep` |

The FileVault escrow payload points `EncryptCertPayloadUUID` at a certificate payload you still have to add from your Jamf instance. Uploading this file as-is will not escrow a recovery key.

Platform SSO uses the public Microsoft Company Portal extension identifier and team id. `AuthenticationMethod` is `Password` in the template. Switch it to `UserSecureEnclaveKey` when the identity provider supports that method, and fill in the tenant registration data from that provider. Nothing here is a tenant id.

The SCEP challenge is `__SET_AT_DEPLOY_TIME__`. Put the real challenge in at deploy time from the Keychain or a masked CI variable.

## Nudge

`profiles/nudge/com.github.macadmins.Nudge.json` is a sample Nudge 2 preference. `scripts/policies/nudge-config.sh` writes the same shape from Jamf parameters `$4` (minimum OS) and `$5` (UTC deadline `YYYY-MM-DDTHH:MM:SSZ`) to `/Library/Preferences/com.github.macadmins.Nudge.json`. You can also deploy the JSON as a Jamf Application & Custom Settings profile for the domain `com.github.macadmins.Nudge`.

DDM enforcement and Nudge solve different problems. DDM can force the update. Nudge explains the deadline. Keep the version and the date aligned if you use both.
