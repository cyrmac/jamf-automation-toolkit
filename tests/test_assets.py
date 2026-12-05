"""Repository files stay valid, and the packaging layout matches its source script."""

from __future__ import annotations

import re
import subprocess

from jamfkit.assets import check_repository


def test_repository_assets(repo_root) -> None:
    assert check_repository(repo_root) == []


def test_packaging_check(repo_root) -> None:
    completed = subprocess.run(
        ["bash", str(repo_root / "packaging" / "jamfkit-compliance" / "build.sh"), "--check"],
        check=False,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0, completed.stderr
    assert "layout ok" in completed.stdout


def test_no_real_hosts_are_committed(repo_root) -> None:
    suffixes = {
        ".py",
        ".md",
        ".yml",
        ".yaml",
        ".sh",
        ".json",
        ".mobileconfig",
        ".plist",
        ".toml",
        ".example",
    }
    skip = {".git", ".venv", ".pytest_cache", "htmlcov", "dist", "build", "__pycache__"}
    blob = []
    for path in repo_root.rglob("*"):
        if not path.is_file() or path.suffix not in suffixes:
            continue
        if skip.intersection(path.parts):
            continue
        blob.append(path.read_text(encoding="utf-8", errors="ignore"))
    text = "\n".join(blob)
    jamf_hosts = set(re.findall(r"https://([A-Za-z0-9.-]+\.jamfcloud\.com)", text))
    snow_hosts = set(re.findall(r"https://([A-Za-z0-9.-]+\.service-now\.com)", text))
    assert jamf_hosts == {"example.jamfcloud.com"}
    assert snow_hosts == {"example.service-now.com"}
    assert ("-----BEGIN " + "PRIVATE KEY-----") not in text
    assert ("AK" + "IA") not in text
