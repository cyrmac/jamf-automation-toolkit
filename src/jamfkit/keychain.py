"""Read a client secret from the macOS Keychain via the ``security`` CLI.

Linux CI and the unit tests never call this unless the Keychain service env var
is set. The password is returned to the caller and is not logged.
"""

from __future__ import annotations

import subprocess

from jamfkit.exceptions import JamfConfigError


def read_generic_password(service: str, account: str | None = None) -> str:
    """Return the generic password stored under ``service``.

    ``account`` maps to ``security -a``. When it is omitted, Keychain search
    uses the service name alone.
    """
    if not service or any(char.isspace() for char in service):
        raise JamfConfigError("Keychain service name must be a single token")
    if account and any(char.isspace() for char in account):
        raise JamfConfigError("Keychain account must be a single token")
    command = ["security", "find-generic-password", "-s", service, "-w"]
    if account:
        command = ["security", "find-generic-password", "-a", account, "-s", service, "-w"]
    try:
        completed = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
        )
    except FileNotFoundError as exc:
        raise JamfConfigError(
            "The security command is not available. Keychain lookup works on macOS."
        ) from exc
    if completed.returncode != 0:
        # stderr from `security` describes a missing item. It does not contain the password.
        reason = completed.stderr.strip() or "keychain item not found"
        raise JamfConfigError(f"Keychain lookup failed: {reason}")
    secret = completed.stdout.strip()
    if not secret:
        raise JamfConfigError("Keychain item was empty")
    return secret
