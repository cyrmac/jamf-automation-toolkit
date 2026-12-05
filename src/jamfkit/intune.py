"""Compare a jamfkit compliance export with an Intune device CSV.

Intune portal and Microsoft Graph exports do not share one header row. Column
names are matched loosely (``Serial number`` and ``serialNumber`` both work).
This is a file diff, not a Graph client: export Intune yourself, then diff.
"""

from __future__ import annotations

import csv
import re
from dataclasses import dataclass, field
from pathlib import Path

from jamfkit.exceptions import JamfError
from jamfkit.versions import version_gte

_KEY = re.compile(r"[^a-z0-9]")


@dataclass
class FleetDiff:
    only_jamf: list[str] = field(default_factory=list)
    only_intune: list[str] = field(default_factory=list)
    os_mismatch: list[dict[str, str]] = field(default_factory=list)
    compliance_mismatch: list[dict[str, str]] = field(default_factory=list)
    skipped_rows: int = 0

    def as_dict(self) -> dict[str, object]:
        return {
            "only_jamf": self.only_jamf,
            "only_intune": self.only_intune,
            "os_mismatch": self.os_mismatch,
            "compliance_mismatch": self.compliance_mismatch,
            "skipped_rows": self.skipped_rows,
        }


def diff_exports(jamf_csv: Path, intune_csv: Path) -> FleetDiff:
    jamf_rows, jamf_skipped = _read(jamf_csv, source="jamf")
    intune_rows, intune_skipped = _read(intune_csv, source="intune")
    result = FleetDiff(skipped_rows=jamf_skipped + intune_skipped)
    jamf_serials = set(jamf_rows)
    intune_serials = set(intune_rows)
    result.only_jamf = sorted(jamf_serials - intune_serials)
    result.only_intune = sorted(intune_serials - jamf_serials)
    for serial in sorted(jamf_serials & intune_serials):
        left = jamf_rows[serial]
        right = intune_rows[serial]
        if not _same_os(left["os"], right["os"]):
            result.os_mismatch.append(
                {
                    "serial_number": serial,
                    "jamf_os": left["os"],
                    "intune_os": right["os"],
                }
            )
        jamf_ok = left["compliant"]
        intune_ok = right["compliant"]
        if jamf_ok is not None and intune_ok is not None and jamf_ok != intune_ok:
            result.compliance_mismatch.append(
                {
                    "serial_number": serial,
                    "jamf_compliant": "true" if jamf_ok else "false",
                    "intune_compliance": right["compliance_raw"],
                }
            )
    return result


def _read(path: Path, *, source: str) -> tuple[dict[str, dict[str, object]], int]:
    if not path.is_file():
        raise JamfError(f"{source} CSV not found: {path}")
    records: dict[str, dict[str, object]] = {}
    skipped = 0
    with path.open(newline="", encoding="utf-8-sig") as handle:
        reader = csv.DictReader(handle)
        if reader.fieldnames is None:
            raise JamfError(f"{source} CSV has no header")
        for raw in reader:
            mapped = {_norm(key): (value or "").strip() for key, value in raw.items() if key}
            serial = _first(mapped, ("serialnumber", "serial"))
            if not serial:
                skipped += 1
                continue
            serial_key = serial.upper()
            if source == "jamf":
                os_version = _first(mapped, ("osversion", "operatingsystemversion"))
                compliant: bool | None = _parse_bool(_first(mapped, ("compliant",)))
                compliance_raw = "true" if compliant else "false"
            else:
                os_version = _first(
                    mapped,
                    ("osversion", "operatingsystemversion", "os"),
                )
                compliance_raw = _first(mapped, ("compliancestate", "compliance"))
                compliant = _intune_compliant(compliance_raw)
            records[serial_key] = {
                "os": os_version,
                "compliant": compliant,
                "compliance_raw": compliance_raw,
            }
    return records, skipped


def _same_os(left: object, right: object) -> bool:
    a = str(left or "")
    b = str(right or "")
    if not a or not b:
        return a == b
    try:
        return version_gte(a, b) and version_gte(b, a)
    except ValueError:
        return a == b


def _intune_compliant(value: str) -> bool | None:
    text = value.strip().lower().replace(" ", "")
    if not text:
        return None
    if text in {"compliant", "true", "yes"}:
        return True
    if text in {"noncompliant", "false", "no"}:
        return False
    return None


def _parse_bool(value: str) -> bool | None:
    text = value.strip().lower()
    if text in {"true", "1", "yes"}:
        return True
    if text in {"false", "0", "no"}:
        return False
    return None


def _first(mapped: dict[str, str], names: tuple[str, ...]) -> str:
    for name in names:
        if mapped.get(name):
            return mapped[name]
    return ""


def _norm(key: str) -> str:
    return _KEY.sub("", key.lower())
