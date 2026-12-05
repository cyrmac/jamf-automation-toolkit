# Secrets

Nothing in this repository is a credential. Hosts are placeholders (`https://example.jamfcloud.com`, `https://example.service-now.com`). The SCEP example uses `__SET_AT_DEPLOY_TIME__` instead of a challenge.

## Local environment

Copy the template and fill it in on your machine:

```bash
cp .env.example .env
```

`.env` is gitignored. `direnv` or your shell can export it. Do not `source .env` from a script that is committed.

Prefer the macOS Keychain for the Jamf client secret so it is not sitting in a file:

```bash
security add-generic-password -a "$USER" -s jamfkit-client-secret -w
```

`security` prompts for the password. Then:

```bash
export JAMF_URL="https://example.jamfcloud.com"
export JAMF_CLIENT_ID="example-client-id"
export JAMF_CLIENT_SECRET_KEYCHAIN_SERVICE="jamfkit-client-secret"
export JAMF_CLIENT_SECRET_KEYCHAIN_ACCOUNT="$USER"
jamfkit auth status
```

If `JAMF_CLIENT_SECRET` is set, it wins and the Keychain is not read. The client refuses a `JAMF_URL` that is not `https://`, and it refuses a URL that already contains a username or password.

## CI does not call Jamf

GitHub Actions (`.github/workflows/ci.yml`) runs lint, pytest, bats, and secret scanning. It does not export inventory, and the workflow file has no Jamf URL or client secret. Run the export on your machine:

```bash
jamfkit inventory export --format csv --output /tmp/compliance.csv --min-os 15.6 --stale-days 14
```

`/tmp/compliance.csv` can contain serial numbers from the lab. Do not commit it.

Create the API client in Jamf under Settings, System, API roles and clients. The role should be read-only until you deliberately test a write. See [api-privileges.md](api-privileges.md).

Do not paste a client secret into a workflow file. If you later add a manual workflow for a lab instance, store `JAMF_URL`, `JAMF_CLIENT_ID`, and `JAMF_CLIENT_SECRET` as GitHub Actions secrets and do not `echo` them. `MIN_OS_VERSION` and `STALE_DAYS` are not secrets (`--min-os` defaults to `15.0`, `--stale-days` to `14`).

## Scanners

- pre-commit runs `detect-private-key`, gitleaks (`gitleaks-system`, so `brew install gitleaks` first), and detect-secrets against `.secrets.baseline`.
- The Actions job `secret scanning` installs gitleaks 8.30.1, checks its published checksum, and runs `detect-secrets-hook` against `.secrets.baseline`.

A new finding fails the job. Update the baseline only after you have looked at the finding and confirmed it is a false positive:

```bash
detect-secrets scan --baseline .secrets.baseline
```
