# API role

Create a dedicated API role and a dedicated API client. Do not reuse a personal Jamf account. OAuth client credentials (`POST /api/oauth/token`, `grant_type=client_credentials`) are the supported path. Username and password still work as a legacy bearer token (`POST /api/v1/auth/token`) and are refreshed with `POST /api/v1/auth/keep-alive`, but new automation should not use them.

Start with read privileges. Add a write privilege only for the command you are about to try on a lab Mac.

## Read-only report

- Read Computers
- Read Computer Inventory Collection (or the current "Read Computers" inventory privilege on your Jamf version)
- Read Smart Computer Groups
- Read Static Computer Groups
- Read macOS Configuration Profiles
- Read Computer PreStage Enrollments
- Read Automated Device Enrollment (the Device Enrollment instance synced from Apple Business Manager)
- View MDM command information in Jamf Pro API, if you want `jamfkit mdm status`

`jamfkit inventory export` calls `GET /api/v3/computers-inventory` by default and asks for `GENERAL`, `HARDWARE`, `OPERATING_SYSTEM`, `DISK_ENCRYPTION`, `USER_AND_LOCATION`, and `SECURITY`. Jamf deprecated `/api/v1/computers-inventory` on 2025-06-30. Set `JAMF_INVENTORY_API=v1` or `v4` when an instance only serves that path. A 404 from the inventory call says so.

## Writes, each behind `--apply`

| Command | Privilege to add |
| --- | --- |
| `groups create-smart` | Create Smart Computer Groups |
| `groups members` | Update Static Computer Groups |
| `profiles upload` | Create macOS Configuration Profiles |
| `mdm send --command DEVICE_LOCK` | Send Computer Remote Lock Command |
| `mdm send --command RESTART_DEVICE` | Send Computer Restart Device Command |
| `mdm send --command SHUTDOWN_DEVICE` | Send Computer Shut Down Device Command |
| `mdm send --command DECLARATIVE_MANAGEMENT` | Send the Declarative Management command |
| `mdm classic --command Inventory` | Send Computer Inventory Request (Classic) |
| `mdm send --command ERASE_DEVICE` | Send Computer Erase Command, and only on a lab Mac you can restore |

Classic `BlankPush` and `DeleteUser` were removed in Jamf Pro 11.28. This toolkit does not send them.

`ERASE_DEVICE` and Classic `UnmanageDevice` also require `--confirm-destructive`. Without `--apply`, every mutating command prints the JSON it would send and does not call Jamf.

Narrow the token with `JAMF_OAUTH_SCOPE` when the client has more roles than the job needs. Jamf rejects a scope the client does not have with `invalid_scope`.
