# Contributing

This is a personal toolkit. Changes still go through a branch and a pull request so CI and the review checklist stay honest.

## Branches

`main` is the branch pull requests merge into. Do not commit there directly.

```bash
git checkout main
git pull
git checkout -b feature/short-description
```

Use a lowercase name. Keep the branch focused on one change.

## Commits

[Conventional Commits](https://www.conventionalcommits.org/):

```text
feat: export non-compliant Macs to SQLite
fix: refresh the OAuth token after HTTP 401
docs: describe ADE prestage fields
test: cover smart-group parenthesis checks
ci: run shellcheck on the package scripts
```

When a GitHub issue exists, mention it in the commit or the pull request body as `#123`. `Fixes #123` closes it on merge.

## Before you push

```bash
source .venv/bin/activate
pytest
ruff check src tests
ruff format --check src tests
find scripts packaging \( -name '*.sh' -o -name preinstall -o -name postinstall -o -name build.sh \) -print0 \
  | xargs -0 shellcheck
yamllint .github/workflows .pre-commit-config.yaml .yamllint.yml
jamfkit assets check
bats tests/postenroll.bats
pre-commit run --all-files
```

`pre-commit install` once per clone, after `brew install gitleaks shellcheck bats-core` (or the equivalents). The hook runs ruff, gitleaks, detect-secrets, and shellcheck.

Look at `git diff` and `git status` before committing. `.env` must not appear. A real Jamf hostname, client secret, SCEP challenge, or ServiceNow password must not appear. Placeholders stay `example.jamfcloud.com` and `example-client-id`.

## Pull requests

Push the branch and open a pull request into `main`.

```bash
git push -u origin feature/short-description
```

GitHub Actions on the pull request must be green before merge.

Write the description as if someone else will read it in six months: what changed, how you tested it, and which API privilege it needs if it calls Jamf.

## Review checklist

- Tests cover the new behaviour, including the failure path.
- Mutating Jamf calls still require `--apply`. Erase and unmanage still require `--confirm-destructive`.
- Shell scripts are standalone (Jamf does not deploy this repo onto the Mac) and pass shellcheck.
- No secret, no customer serial, no real hostname.
- CI is green: ruff, shellcheck, yamllint, asset check, secret scan, pytest, bats.
- A change to an endpoint names the Jamf privilege in [docs/api-privileges.md](docs/api-privileges.md) when the privilege set changed.

One review is enough. On a solo change, walk the checklist yourself and say so in the pull request.
