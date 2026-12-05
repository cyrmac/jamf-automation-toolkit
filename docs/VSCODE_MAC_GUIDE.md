# Work on this repo from VS Code on a Mac

Clone, virtualenv, tests, and a local dry-run. Commands assume macOS and zsh. Nothing in the clone is a credential. Hosts such as `https://example.jamfcloud.com` are placeholders.

## 1. Tools

- Homebrew
- Git
- Python 3.12 (3.11 is the minimum)
- shellcheck
- bats-core
- gitleaks
- pre-commit (also installed in the virtualenv)
- Visual Studio Code

## 2. Homebrew

On Apple silicon, Homebrew lives in `/opt/homebrew`.

```bash
/bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
echo 'eval "$(/opt/homebrew/bin/brew shellenv)"' >> ~/.zprofile
eval "$(/opt/homebrew/bin/brew shellenv)"
which brew
```

`which brew` should print `/opt/homebrew/bin/brew`. If it does not, open a new terminal so `~/.zprofile` is loaded.

## 3. Git, Python, linters

```bash
brew install git python@3.12 shellcheck bats-core gitleaks
brew install --cask visual-studio-code
/opt/homebrew/bin/python3.12 --version
```

## 4. Visual Studio Code

Open VS Code once, then install the `code` command: Command Palette, **Shell Command: Install 'code' command in PATH**.

Recommended extensions are listed in `.vscode/extensions.json` (Python, Pylance, Ruff, ShellCheck, YAML, GitHub Actions, EditorConfig).

```bash
code --install-extension ms-python.python
code --install-extension ms-python.vscode-pylance
code --install-extension charliermarsh.ruff
code --install-extension timonwong.shellcheck
code --install-extension redhat.vscode-yaml
code --install-extension github.vscode-github-actions
code --install-extension editorconfig.editorconfig
```

`.vscode/settings.json` selects the `.venv` interpreter and formats Python with Ruff on save. Open the repository folder, not a single file.

## 5. Clone

Use `~/Desktop/git` when Desktop is a normal local folder.

```bash
mkdir -p ~/Desktop/git
cd ~/Desktop/git
git clone https://github.com/cyrmac/jamf-automation-toolkit.git
cd jamf-automation-toolkit
code .
```

If iCloud syncs Desktop and Documents (System Settings, your name, iCloud), do not clone onto the Desktop. iCloud can corrupt `.git` and virtualenvs. Use `~/Developer` instead:

```bash
mkdir -p ~/Developer
cd ~/Developer
git clone https://github.com/cyrmac/jamf-automation-toolkit.git
cd jamf-automation-toolkit
code .
```

HTTPS uses your GitHub credentials (macOS Keychain via `osxkeychain`). Prefer an SSH key if you already use one with GitHub. The private key stays on the Mac.

```bash
git status
git branch
```

You should be on `main`, with a clean tree and no `.env`.

## 6. Virtualenv

```bash
/opt/homebrew/bin/python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -e ".[dev]"
jamfkit --help
```

`.venv` is gitignored. In VS Code: **Python: Select Interpreter**, then `.venv/bin/python`.

## 7. Tests and linters

```bash
source .venv/bin/activate
pytest
ruff check src tests
ruff format --check src tests
yamllint .github/workflows .pre-commit-config.yaml .yamllint.yml
jamfkit assets check
bash packaging/jamfkit-compliance/build.sh --check
bats tests/postenroll.bats
find scripts packaging \( -name '*.sh' -o -name preinstall -o -name postinstall -o -name build.sh \) -print0 \
  | xargs -0 shellcheck
```

`pytest` mocks Jamf. It does not contact an instance. Coverage must stay at or above 85%. `make test` and `make lint` group the same commands, except bats and the secret scanners.

```bash
pre-commit install
pre-commit run --all-files
```

Hooks run Ruff, private-key detection, gitleaks, detect-secrets, and shellcheck. gitleaks must be the Homebrew binary (`gitleaks-system`). The first `pre-commit run --all-files` downloads hook environments and needs the network.

## 8. Secrets on the Mac

Never commit `.env`.

```bash
cp .env.example .env
```

The values in `.env.example` are fake (`example-client-id`, `example-client-secret`). Replace them locally. The client refuses a `JAMF_URL` that is not `https://`, and a URL that already contains a password.

Prefer the Keychain so the client secret is not in a file. This prompts instead of putting the secret on the command line:

```bash
security add-generic-password -a "$USER" -s jamfkit-client-secret -w
export JAMF_URL="https://example.jamfcloud.com"
export JAMF_CLIENT_ID="example-client-id"
export JAMF_CLIENT_SECRET_KEYCHAIN_SERVICE="jamfkit-client-secret"
export JAMF_CLIENT_SECRET_KEYCHAIN_ACCOUNT="$USER"
```

If `JAMF_CLIENT_SECRET` is set, it is used and the Keychain is not read.

Before every commit, `git status` must not list `.env`. Add files by name.

## 9. Branch, commit, pull request

```bash
git checkout main
git pull
git checkout -b feature/short-name
```

Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/): `feat`, `fix`, `docs`, `test`, `ci`, `refactor`. If a GitHub issue exists, cite it as `#12`.

```bash
git add src/jamfkit/reporting.py tests/test_compliance_and_exports.py
git commit -m "feat: add a column to the compliance report"
git push -u origin feature/short-name
```

If pre-commit reformats a file, the commit is rejected. `git add` the result and commit again. Do not use `--no-verify`.

Open a pull request into `main`. GitHub Actions must be green before merge: Ruff, shellcheck, yamllint, asset checks, gitleaks, detect-secrets, pytest, and bats. Actions does not call Jamf and does not receive a client secret. The review checklist is in `CONTRIBUTING.md`.

## 10. Try a real Jamf lab instance

Do this only after `pytest` passes. Use a dedicated API role, not a personal Jamf account.

1. In Jamf: Settings, System, API roles and clients.
2. Create a read-only role. The list is in `docs/api-privileges.md`. Do not add erase, delete, or MDM command privileges for the first try.
3. Create an API client on that role. Put the secret in the Keychain, as in section 8, and set `JAMF_CLIENT_ID` to that client's id.
4. Confirm auth without printing the token: `jamfkit auth status` and `jamfkit version`.
5. Read-only export. The CSV contains serial numbers. Do not commit it.

   ```bash
   jamfkit inventory export --format csv --output /tmp/compliance.csv --min-os 15.6 --stale-days 14
   ```

6. Writes (`groups create-smart`, `profiles upload`, `mdm send`) send nothing until you add `--apply`. Read the JSON first.
7. For a write test, prefix the name (`zz-lab-...`) and target a lab Mac. `ERASE_DEVICE` also requires `--confirm-destructive`.
8. `JAMF_INVENTORY_API` defaults to `v3`. A 404 suggests `v1` or `v4`. v1 was deprecated on 2025-06-30.

Revoke the API client in Jamf when you are done, and delete the Keychain item if you no longer need it:

```bash
security delete-generic-password -a "$USER" -s jamfkit-client-secret
```

## 11. Post-enrollment dry-run

`scripts/postenroll/post-enroll.sh` detects Jamf, Intune, both, or neither, then logs an idempotent baseline. Dry-run does not change the Mac. From the clone (`~/Desktop/git/jamf-automation-toolkit`, or `~/Developer/jamf-automation-toolkit` when Desktop is iCloud-synced):

```bash
bash scripts/postenroll/post-enroll.sh --dry-run
```

The `mode=` line is one of `jamf`, `intune`, `jamf-comanaged`, `intune-comanaged`, `agent-only`, `other-mdm`, or `unmanaged`. Actions are printed with a `dry-run:` prefix. Exit 0 means the required checks passed. FileVault is required by default: if it is off, the script exits 1 even in dry-run, and it does not turn FileVault on.

Deployment as a Jamf policy or an Intune shell script is in `docs/post-enroll.md`. The script takes no secret.

## 12. Webhook on localhost

The receiver does not call ServiceNow while `SERVICENOW_DRY_RUN` is true, which is the default.

```bash
source .venv/bin/activate
export WEBHOOK_SHARED_SECRET="example-webhook-secret"
export WEBHOOK_INCIDENT_ON_ENROLL=true
export WEBHOOK_ALERT_GROUPS="FileVault disabled"
export SERVICENOW_DRY_RUN=true
uvicorn jamfkit.webhook.app:app --host 127.0.0.1 --port 8080
```

In another terminal:

```bash
curl -sS -X POST http://127.0.0.1:8080/hooks/jamf \
  -H "Content-Type: application/json" \
  -H "X-Jamf-Webhook-Token: example-webhook-secret" \
  -d @examples/webhook-computer-added.json
```

`202` carries a `DRYRUN` incident number. `GET http://127.0.0.1:8080/health` reports whether auth is configured and does not return the secret. A Jamf webhook uses the same `X-Jamf-Webhook-Token` header. Details are in `docs/webhooks.md`.

## 13. Troubleshooting

| Symptom | What to check |
| --- | --- |
| `brew: command not found` | Reload `~/.zprofile` or open a new terminal. |
| `python: command not found` inside the venv | `source .venv/bin/activate` from the repo root. |
| VS Code uses system Python | **Python: Select Interpreter**, choose `.venv`. |
| `Permission denied (publickey)` | `ssh-add --apple-use-keychain ~/.ssh/id_ed25519`, then retry. Or clone with HTTPS. |
| pre-commit rejects the commit | Ruff often reformatted a file. `git add` it and commit again. |
| gitleaks not found | `brew install gitleaks`, then a new terminal. |
| pytest fails on coverage | The report lists the missing lines. The floor is 85%. |
| `JAMF_URL` must be https | Use `https://`. Do not put a password in the URL. |
| shellcheck missing in VS Code | `brew install shellcheck`. The extension uses `PATH`. |
