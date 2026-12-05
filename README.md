# jamf-automation-toolkit

Personal lab toolkit for Macs managed with Jamf Pro, Microsoft Intune, and Apple Business Manager. The Python package is `jamfkit`. The shell scripts, profiles, and package layout are the pieces you would upload into a Jamf or Intune lab.

This is not a Jamf product, and it is not a record of a production deployment. Hosts in the repo are placeholders (`https://example.jamfcloud.com`). There are no credentials in git.

Cyril Golé (YOUHELP). Jamf 300 certified, preparing Jamf 400. GitHub: [cyrmac](https://github.com/cyrmac).

## What it contains

- **Jamf Pro API CLI** (`jamfkit`) with OAuth client credentials, token refresh, pagination, retries, and rate limiting. A legacy bearer token remains only as a fallback.
- **Post-enrollment detection** (`scripts/postenroll/post-enroll.sh`) for Jamf, Intune, both co-managed states (`jamf-comanaged`, `intune-comanaged`), agent-only, other MDM, or unmanaged. `--dry-run` logs the baseline and does not change the Mac.
- **Declarative Device Management and configuration profile examples** under `profiles/ddm/` and `profiles/mobileconfig/` (software update enforcement, FileVault, Platform SSO, SCEP).
- **Packaging example** at `packaging/jamfkit-compliance/` (munkipkg layout and `pkgbuild`).
- **Pre-commit and secret scanning**: ruff, gitleaks, detect-secrets, and shellcheck (`.pre-commit-config.yaml`, `docs/secrets.md`).
- Also in the tree: extension attributes and policy scripts, smart-group and webhook samples, a FastAPI webhook receiver that can open a ServiceNow incident in dry-run, and an Intune CSV diff.

| Topic | Where |
| --- | --- |
| OAuth client credentials | `src/jamfkit/auth.py`, `jamfkit auth status` |
| Inventory and compliance export | `jamfkit inventory export` |
| Post-enrollment | `scripts/postenroll/`, [docs/post-enroll.md](docs/post-enroll.md) |
| API privileges | [docs/api-privileges.md](docs/api-privileges.md) |
| DDM and profiles | `profiles/`, [profiles/README.md](profiles/README.md) |
| Packaging | [docs/packaging.md](docs/packaging.md) |
| Webhooks | `src/jamfkit/webhook/`, [docs/webhooks.md](docs/webhooks.md) |
| Secrets | [docs/secrets.md](docs/secrets.md), `.pre-commit-config.yaml` |

## Install

Python 3.11 or newer.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Shell scripts need shellcheck, and the post-enrollment tests need bats:

```bash
brew install shellcheck bats-core gitleaks
```

On Debian or Ubuntu the packages are `shellcheck` and `bats`.

Working on a Mac from VS Code: [docs/VSCODE_MAC_GUIDE.md](docs/VSCODE_MAC_GUIDE.md).

## Tests

`pytest` mocks Jamf with respx. It does not call a live instance. Coverage fails under 85%.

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

`make test` runs pytest. `make lint` runs ruff, shellcheck, yamllint, the asset check, and the package layout check. Secret scanning is pre-commit and CI, because it needs gitleaks and detect-secrets:

```bash
pre-commit install
pre-commit run --all-files
```

## Talking to a lab Jamf

Copy the template and replace every `example-*` value. Do not commit `.env`.

```bash
cp .env.example .env
export JAMF_URL="https://example.jamfcloud.com"
export JAMF_CLIENT_ID="example-client-id"
export JAMF_CLIENT_SECRET="example-client-secret"
jamfkit auth status
jamfkit inventory export --format csv --output compliance.csv --min-os 15.6 --stale-days 14
```

`auth status` prints how long the cached token stays valid. It does not print the token. On a Mac, keep the secret in the Keychain. See [docs/secrets.md](docs/secrets.md).

Writes stay dry-run until `--apply`. `ERASE_DEVICE` and Classic `UnmanageDevice` also need `--confirm-destructive`.

```bash
bash scripts/postenroll/post-enroll.sh --dry-run
jamfkit ddm validate profiles/ddm/software-update-enforcement.json
```

## CI

Pull requests and pushes to `main` run GitHub Actions (`.github/workflows/ci.yml`):

- lint: ruff, shellcheck, yamllint, `jamfkit assets check`, package layout check
- pytest
- bats (`tests/postenroll.bats`)
- secret scanning: gitleaks 8.30.1 and detect-secrets against `.secrets.baseline`

Actions does not call Jamf. There is no client secret in the workflow. Run `jamfkit inventory export` on your own machine when you have a lab instance.

## What's next

Planned lab work, not in this tree yet:

- Terraform for Jamf Pro resources
- Declarative Device Management blueprints

## License

MIT. Copyright Cyril Golé (YOUHELP). See [LICENSE](LICENSE).
