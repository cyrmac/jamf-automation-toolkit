"""Check the files that ship in this repository: DDM JSON, profiles, scripts, packaging."""

from __future__ import annotations

import json
import os
import plistlib
import subprocess
import sys
from pathlib import Path

from jamfkit.ddm import DDMError, validate_file
from jamfkit.exceptions import JamfError


def check_repository(root: Path) -> list[str]:
    """Return a list of problems. An empty list means the checkout is consistent."""
    errors: list[str] = []
    root = root.resolve()
    _check_ddm(root, errors)
    _check_mobileconfigs(root, errors)
    _check_nudge(root, errors)
    _check_packaging(root, errors)
    _check_scripts(root, errors)
    _check_hygiene(root, errors)
    return errors


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    root = Path(args[0]) if args else Path.cwd()
    errors = check_repository(root)
    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        return 1
    print(f"assets ok ({root})")
    return 0


def _check_ddm(root: Path, errors: list[str]) -> None:
    folder = root / "profiles" / "ddm"
    files = sorted(folder.glob("*.json")) if folder.is_dir() else []
    if not files:
        errors.append("profiles/ddm has no JSON declarations")
        return
    for path in files:
        try:
            validate_file(path)
        except DDMError as exc:
            errors.append(str(exc))


def _check_mobileconfigs(root: Path, errors: list[str]) -> None:
    folder = root / "profiles" / "mobileconfig"
    files = sorted(folder.glob("*.mobileconfig")) if folder.is_dir() else []
    if not files:
        errors.append("profiles/mobileconfig has no profiles")
        return
    for path in files:
        try:
            payload = plistlib.loads(path.read_bytes())
        except Exception:
            errors.append(f"{path.relative_to(root)} is not a valid XML plist")
            continue
        if payload.get("PayloadType") != "Configuration":
            errors.append(f"{path.name} PayloadType must be Configuration")
        content = payload.get("PayloadContent")
        if not isinstance(content, list) or not content:
            errors.append(f"{path.name} PayloadContent must be a non-empty array")
            continue
        for item in content:
            if not isinstance(item, dict) or not item.get("PayloadType"):
                errors.append(f"{path.name} has a payload without PayloadType")


def _check_nudge(root: Path, errors: list[str]) -> None:
    folder = root / "profiles" / "nudge"
    files = sorted(folder.glob("*.json")) if folder.is_dir() else []
    if not files:
        errors.append("profiles/nudge has no JSON config")
        return
    for path in files:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            errors.append(f"{path.name} is not valid JSON")
            continue
        requirements = data.get("osVersionRequirements") if isinstance(data, dict) else None
        if not isinstance(requirements, list) or not requirements:
            errors.append(f"{path.name} needs osVersionRequirements")
            continue
        for item in requirements:
            if not isinstance(item, dict) or not item.get("requiredMinimumOSVersion"):
                errors.append(f"{path.name} requirement is missing requiredMinimumOSVersion")


def _check_packaging(root: Path, errors: list[str]) -> None:
    plist_path = root / "packaging" / "jamfkit-compliance" / "build-info.plist"
    if not plist_path.is_file():
        errors.append("packaging build-info.plist is missing")
        return
    try:
        info = plistlib.loads(plist_path.read_bytes())
    except Exception:
        errors.append("build-info.plist is not a valid plist")
        return
    for key in ("identifier", "version", "install_location", "name"):
        if not info.get(key):
            errors.append(f"build-info.plist is missing {key}")
    policy = root / "scripts" / "policies" / "filevault-compliance.sh"
    packaged = (
        root
        / "packaging"
        / "jamfkit-compliance"
        / "payload"
        / "usr"
        / "local"
        / "jamfkit-compliance"
        / "filevault-compliance.sh"
    )
    if policy.is_file() and packaged.is_file() and policy.read_bytes() != packaged.read_bytes():
        errors.append("packaged filevault-compliance.sh does not match scripts/policies")
    elif not packaged.is_file():
        errors.append("packaged filevault-compliance.sh is missing")


def _check_scripts(root: Path, errors: list[str]) -> None:
    scripts = sorted((root / "scripts").rglob("*.sh")) + sorted((root / "packaging").rglob("*.sh"))
    if not scripts:
        errors.append("no shell scripts found")
        return
    for path in scripts:
        if not os.access(path, os.X_OK):
            errors.append(f"{path.relative_to(root)} is not executable")
        completed = subprocess.run(
            ["bash", "-n", str(path)],
            check=False,
            capture_output=True,
            text=True,
        )
        if completed.returncode != 0:
            detail = completed.stderr.strip() or "syntax error"
            errors.append(f"{path.relative_to(root)}: {detail}")


def _check_hygiene(root: Path, errors: list[str]) -> None:
    gitignore = root / ".gitignore"
    if not gitignore.is_file() or ".env" not in gitignore.read_text(encoding="utf-8").splitlines():
        errors.append(".gitignore must ignore .env")
    if not (root / ".env.example").is_file():
        errors.append(".env.example is missing")
    dockerfile = root / "Dockerfile"
    if not dockerfile.is_file() or "uvicorn" not in dockerfile.read_text(encoding="utf-8"):
        errors.append("Dockerfile must exist and start uvicorn")


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except JamfError as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(1) from exc
