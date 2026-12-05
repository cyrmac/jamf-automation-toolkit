"""Write compliance rows to CSV, JSON, or SQLite."""

from __future__ import annotations

import csv
import io
import json
import sqlite3
from pathlib import Path

from jamfkit.compliance import ComplianceRow

COLUMNS: tuple[str, ...] = (
    "computer_id",
    "name",
    "serial_number",
    "username",
    "os_version",
    "os_build",
    "filevault_status",
    "filevault_compliant",
    "last_check_in",
    "days_since_check_in",
    "stale",
    "os_compliant",
    "user_approved_mdm",
    "compliant",
    "model",
    "management_id",
    "enrolled_via_ade",
    "ddm_enabled",
    "recovery_lock_enabled",
)


def render_csv(rows: list[ComplianceRow]) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=COLUMNS, lineterminator="\n")
    writer.writeheader()
    for row in rows:
        writer.writerow({key: _cell(row.as_dict()[key]) for key in COLUMNS})
    return buffer.getvalue()


def render_json(rows: list[ComplianceRow]) -> str:
    return json.dumps([row.as_dict() for row in rows], indent=2) + "\n"


def write_sqlite(path: Path, rows: list[ComplianceRow]) -> None:
    """Replace ``devices`` with this snapshot and expose ``non_compliant``.

    The view is the SQL surface for a fleet report: ``SELECT * FROM non_compliant``.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(path) as connection:
        connection.execute("DROP VIEW IF EXISTS non_compliant")
        connection.execute("DROP TABLE IF EXISTS devices")
        column_sql = ", ".join(_sqlite_column(name) for name in COLUMNS)
        connection.execute(f"CREATE TABLE devices ({column_sql})")
        placeholders = ", ".join("?" for _ in COLUMNS)
        payload = [tuple(_sql_value(row.as_dict()[name]) for name in COLUMNS) for row in rows]
        connection.executemany(f"INSERT INTO devices VALUES ({placeholders})", payload)
        connection.execute("CREATE VIEW non_compliant AS SELECT * FROM devices WHERE compliant = 0")


_NULLABLE_INT = {
    "days_since_check_in",
    "user_approved_mdm",
    "enrolled_via_ade",
    "ddm_enabled",
    "recovery_lock_enabled",
}
_REQUIRED_INT = {"filevault_compliant", "stale", "os_compliant", "compliant"}


def _sqlite_column(name: str) -> str:
    if name == "computer_id":
        return "computer_id TEXT PRIMARY KEY"
    if name in _NULLABLE_INT:
        return f"{name} INTEGER"
    if name in _REQUIRED_INT:
        return f"{name} INTEGER NOT NULL"
    return f"{name} TEXT NOT NULL"


def _cell(value: object) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _sql_value(value: object) -> object:
    if isinstance(value, bool):
        return 1 if value else 0
    return value
