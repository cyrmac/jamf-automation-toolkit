"""Command line for inventory, groups, profiles, MDM, and local file checks."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import replace
from datetime import UTC
from pathlib import Path

from jamfkit.assets import check_repository
from jamfkit.client import JamfClient
from jamfkit.compliance import CompliancePolicy, evaluate
from jamfkit.config import JamfConfig
from jamfkit.ddm import DDMError, validate_file
from jamfkit.exceptions import JamfAPIError, JamfAuthError, JamfConfigError, JamfError
from jamfkit.groups import (
    build_smart_group,
    create_smart_group,
    get_group,
    list_groups,
    load_criteria_file,
    update_static_membership,
    validate_criteria,
)
from jamfkit.intune import diff_exports
from jamfkit.inventory import get_classic_computer, list_computers
from jamfkit.mdm import (
    build_pro_command,
    classic_command_path,
    list_command_status,
    send_classic_command,
    send_pro_command,
)
from jamfkit.prestages import list_ade_instances, list_prestages
from jamfkit.profiles import (
    build_profile_upload,
    get_profile,
    list_profiles,
    render_mobileconfig,
    upload_profile,
)
from jamfkit.reporting import render_csv, render_json, write_sqlite
from jamfkit.version import __version__


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="jamfkit",
        description="Jamf Pro automation: inventory, compliance, groups, profiles, and MDM.",
    )
    parser.add_argument("--version", action="version", version=f"jamfkit {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    version = sub.add_parser("version", help="Read the Jamf Pro version from the API")
    version.set_defaults(func=cmd_version)

    auth = sub.add_parser("auth", help="Check API credentials")
    auth_sub = auth.add_subparsers(dest="auth_command", required=True)
    status = auth_sub.add_parser("status", help="Acquire a token and print its remaining lifetime")
    status.set_defaults(func=cmd_auth_status)

    inventory = sub.add_parser("inventory", help="Computer inventory and compliance")
    inv_sub = inventory.add_subparsers(dest="inventory_command", required=True)
    export = inv_sub.add_parser("export", help="Export a compliance report")
    _add_report_args(export)
    export.set_defaults(func=cmd_inventory_export, stale_only=False)
    stale = inv_sub.add_parser("stale", help="Export computers that have not checked in")
    _add_report_args(stale)
    stale.set_defaults(func=cmd_inventory_export, stale_only=True)
    classic = inv_sub.add_parser("classic", help="Read one computer from the Classic API")
    classic.add_argument("--id", required=True, help="Jamf computer id")
    classic.set_defaults(func=cmd_inventory_classic)

    groups = sub.add_parser("groups", help="Classic API computer groups")
    grp = groups.add_subparsers(dest="groups_command", required=True)
    grp_list = grp.add_parser("list", help="List computer groups")
    grp_list.set_defaults(func=cmd_groups_list)
    show = grp.add_parser("show", help="Show one computer group")
    show.add_argument("--id", required=True)
    show.set_defaults(func=cmd_groups_show)
    create = grp.add_parser("create-smart", help="Create a smart computer group")
    create.add_argument("--name", help="Group name, unless --criteria-file sets it")
    create.add_argument("--criteria-file", help="JSON file with name and criteria")
    create.add_argument("--criterion", help="Criterion name, for a single-criterion group")
    create.add_argument("--search-type", default="is")
    create.add_argument("--value", help="Criterion value")
    create.add_argument("--and-or", default="and", dest="and_or")
    _add_apply(create)
    create.set_defaults(func=cmd_groups_create)
    members = grp.add_parser("members", help="Add or remove computers on a static group")
    members.add_argument("--id", required=True)
    members.add_argument("--add", default="", help="Comma-separated computer ids")
    members.add_argument("--remove", default="", help="Comma-separated computer ids")
    _add_apply(members)
    members.set_defaults(func=cmd_groups_members)

    profiles = sub.add_parser("profiles", help="Classic API macOS configuration profiles")
    prof = profiles.add_subparsers(dest="profiles_command", required=True)
    prof_list = prof.add_parser("list", help="List macOS configuration profiles")
    prof_list.set_defaults(func=cmd_profiles_list)
    prof_show = prof.add_parser("show", help="Show one profile")
    prof_show.add_argument("--id", required=True)
    prof_show.set_defaults(func=cmd_profiles_show)
    upload = prof.add_parser("upload", help="Create an unscoped profile from a mobileconfig")
    upload.add_argument("--name", required=True)
    upload.add_argument("--mobileconfig", required=True)
    _add_apply(upload)
    upload.set_defaults(func=cmd_profiles_upload)

    mdm = sub.add_parser("mdm", help="Queue MDM commands")
    mdm_sub = mdm.add_subparsers(dest="mdm_command", required=True)
    send = mdm_sub.add_parser("send", help="Send a Pro API MDM command")
    send.add_argument("--command", required=True)
    send.add_argument("--management-id", required=True, help="Comma-separated management UUIDs")
    send.add_argument("--pin", help="6-digit pin for DEVICE_LOCK")
    send.add_argument("--message", default="")
    send.add_argument("--confirm-destructive", action="store_true")
    _add_apply(send)
    send.set_defaults(func=cmd_mdm_send)
    classic_mdm = mdm_sub.add_parser("classic", help="Send a Classic API computer command")
    classic_mdm.add_argument("--command", required=True)
    classic_mdm.add_argument("--computer-id", required=True)
    classic_mdm.add_argument("--pin")
    classic_mdm.add_argument("--confirm-destructive", action="store_true")
    _add_apply(classic_mdm)
    classic_mdm.set_defaults(func=cmd_mdm_classic)
    mdm_status = mdm_sub.add_parser("status", help="List MDM command status for one management id")
    mdm_status.add_argument("--management-id", required=True)
    mdm_status.set_defaults(func=cmd_mdm_status)

    prestages = sub.add_parser("prestages", help="Automated Device Enrollment prestages")
    pre_sub = prestages.add_subparsers(dest="prestages_command", required=True)
    pre_list = pre_sub.add_parser("list", help="List computer prestages")
    pre_list.set_defaults(func=cmd_prestages_list)

    ade = sub.add_parser("ade", help="Apple Business Manager device-enrollment connections")
    ade_sub = ade.add_subparsers(dest="ade_command", required=True)
    ade_list = ade_sub.add_parser("list", help="List ADE server tokens known to Jamf")
    ade_list.set_defaults(func=cmd_ade_list)

    diff = sub.add_parser("diff", help="Compare exports")
    diff_sub = diff.add_subparsers(dest="diff_command", required=True)
    intune = diff_sub.add_parser("intune", help="Diff a jamfkit CSV against an Intune device CSV")
    intune.add_argument("--jamf", required=True)
    intune.add_argument("--intune", required=True)
    intune.set_defaults(func=cmd_diff_intune)

    ddm = sub.add_parser("ddm", help="Declarative Device Management files")
    ddm_sub = ddm.add_subparsers(dest="ddm_command", required=True)
    ddm_validate = ddm_sub.add_parser("validate", help="Validate a declaration JSON file")
    ddm_validate.add_argument("path")
    ddm_validate.set_defaults(func=cmd_ddm_validate)

    mobile = sub.add_parser("mobileconfig", help="Build a configuration profile locally")
    mob_sub = mobile.add_subparsers(dest="mobile_command", required=True)
    render = mob_sub.add_parser("render", help="Wrap payload JSON in a mobileconfig")
    render.add_argument("--name", required=True)
    render.add_argument("--identifier", required=True)
    render.add_argument("--organization", default="Personal toolkit")
    render.add_argument("--payloads", required=True, help="JSON array of payload dictionaries")
    render.add_argument("--output", required=True)
    render.set_defaults(func=cmd_mobileconfig_render)

    assets = sub.add_parser("assets", help="Validate files in this checkout")
    assets_sub = assets.add_subparsers(dest="assets_command", required=True)
    assets_check = assets_sub.add_parser(
        "check", help="Validate DDM, profiles, scripts, and packaging"
    )
    assets_check.add_argument("--root", default=".")
    assets_check.set_defaults(func=cmd_assets_check)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except JamfConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2
    except JamfAuthError as exc:
        print(f"authentication failed: {exc}", file=sys.stderr)
        return 1
    except (JamfAPIError, JamfError, DDMError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


def cmd_version(_args: argparse.Namespace) -> int:
    with _client() as client:
        payload = client.get_json("/api/v1/jamf-pro-version")
    version = payload.get("version") if isinstance(payload, dict) else None
    _emit({"jamfkit": __version__, "jamf_pro": version})
    return 0


def cmd_auth_status(_args: argparse.Namespace) -> int:
    with _client() as client:
        ttl = client.token_ttl_seconds()
    _emit({"authenticated": True, "token_valid_for_seconds": ttl})
    return 0


def cmd_inventory_export(args: argparse.Namespace) -> int:
    config = JamfConfig.from_env()
    if args.inventory_api:
        config = replace(config, inventory_api=args.inventory_api)
    policy = CompliancePolicy(
        minimum_os=args.min_os,
        stale_days=args.stale_days,
        require_ddm=args.require_ddm,
    )
    from datetime import datetime

    now = datetime.now(UTC)
    with _client(config) as client:
        records = list_computers(
            client,
            inventory_api=config.inventory_api,
            filter_expression=args.filter or None,
        )
    rows = [evaluate(record, policy, now) for record in records]
    if args.stale_only:
        rows = [row for row in rows if row.stale]
    if args.sqlite:
        write_sqlite(Path(args.sqlite), rows)
    text = render_json(rows) if args.format == "json" else render_csv(rows)
    _write_text(text, args.output)
    non_compliant = sum(1 for row in rows if not row.compliant)
    print(f"{len(rows)} computers, {non_compliant} non-compliant", file=sys.stderr)
    return 0


def cmd_inventory_classic(args: argparse.Namespace) -> int:
    computer_id = _positive_int(args.id, "computer id")
    with _client() as client:
        record = get_classic_computer(client, computer_id)
    _emit(
        {
            "computer_id": record.computer_id,
            "name": record.name,
            "serial_number": record.serial_number,
            "os_version": record.os_version,
            "filevault_status": record.filevault_status,
            "management_id": record.management_id,
        }
    )
    return 0


def cmd_groups_list(_args: argparse.Namespace) -> int:
    with _client() as client:
        groups = list_groups(client)
    _emit([{"id": group.group_id, "name": group.name, "smart": group.smart} for group in groups])
    return 0


def cmd_groups_show(args: argparse.Namespace) -> int:
    group_id = _positive_int(args.id, "group id")
    with _client() as client:
        _emit(get_group(client, group_id))
    return 0


def cmd_groups_create(args: argparse.Namespace) -> int:
    if args.criteria_file:
        name, criteria = load_criteria_file(Path(args.criteria_file))
    else:
        if not args.name or not args.criterion or args.value is None:
            raise JamfError("pass --criteria-file or --name, --criterion, and --value")
        name = args.name
        criteria = [
            {
                "name": args.criterion,
                "search_type": args.search_type,
                "value": args.value,
                "and_or": args.and_or,
            }
        ]
    body = build_smart_group(name, validate_criteria(criteria))
    if not args.apply:
        return _dry_run(body, "smart group was not created")
    with _client() as client:
        _emit(create_smart_group(client, name, criteria))
    return 0


def cmd_groups_members(args: argparse.Namespace) -> int:
    group_id = _positive_int(args.id, "group id")
    add_ids = _id_list(args.add)
    remove_ids = _id_list(args.remove)
    from jamfkit.groups import build_membership_update

    body = build_membership_update(add_ids, remove_ids)
    if not args.apply:
        return _dry_run(body, "group membership was not changed")
    with _client() as client:
        _emit(update_static_membership(client, group_id, add_ids=add_ids, remove_ids=remove_ids))
    return 0


def cmd_profiles_list(_args: argparse.Namespace) -> int:
    with _client() as client:
        profiles = list_profiles(client)
    _emit([{"id": profile.profile_id, "name": profile.name} for profile in profiles])
    return 0


def cmd_profiles_show(args: argparse.Namespace) -> int:
    profile_id = _positive_int(args.id, "profile id")
    with _client() as client:
        _emit(get_profile(client, profile_id))
    return 0


def cmd_profiles_upload(args: argparse.Namespace) -> int:
    text = Path(args.mobileconfig).read_text(encoding="utf-8")
    build_profile_upload(args.name, text)
    if not args.apply:
        return _dry_run(
            {"name": args.name, "bytes": len(text), "distribution_method": "Install Automatically"},
            "profile was not uploaded",
        )
    with _client() as client:
        _emit(upload_profile(client, args.name, text))
    return 0


def cmd_mdm_send(args: argparse.Namespace) -> int:
    management_ids = [part.strip() for part in args.management_id.split(",") if part.strip()]
    body = build_pro_command(
        args.command,
        management_ids,
        pin=args.pin,
        message=args.message or None,
        confirm_destructive=args.confirm_destructive,
    )
    if not args.apply:
        return _dry_run(body, "MDM command was not queued")
    with _client() as client:
        _emit(send_pro_command(client, body))
    return 0


def cmd_mdm_classic(args: argparse.Namespace) -> int:
    computer_id = _positive_int(args.computer_id, "computer id")
    if args.command in {"UnmanageDevice"} and not args.confirm_destructive:
        raise JamfError("UnmanageDevice requires --confirm-destructive")
    path = classic_command_path(args.command, computer_id, args.pin)
    if not args.apply:
        return _dry_run({"path": path}, "Classic command was not queued")
    with _client() as client:
        _emit(
            send_classic_command(
                client,
                args.command,
                computer_id,
                pin=args.pin,
                confirm_destructive=args.confirm_destructive,
            )
        )
    return 0


def cmd_mdm_status(args: argparse.Namespace) -> int:
    with _client() as client:
        _emit(list_command_status(client, args.management_id))
    return 0


def cmd_prestages_list(_args: argparse.Namespace) -> int:
    with _client() as client:
        _emit(list_prestages(client))
    return 0


def cmd_ade_list(_args: argparse.Namespace) -> int:
    with _client() as client:
        _emit(list_ade_instances(client))
    return 0


def cmd_diff_intune(args: argparse.Namespace) -> int:
    result = diff_exports(Path(args.jamf), Path(args.intune))
    _emit(result.as_dict())
    return 0


def cmd_ddm_validate(args: argparse.Namespace) -> int:
    validate_file(Path(args.path))
    print(f"valid {args.path}")
    return 0


def cmd_mobileconfig_render(args: argparse.Namespace) -> int:
    try:
        payloads = json.loads(Path(args.payloads).read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise JamfError(f"payload file is not JSON: {args.payloads}") from exc
    if not isinstance(payloads, list):
        raise JamfError("payload file must be a JSON array")
    rendered = render_mobileconfig(
        display_name=args.name,
        identifier=args.identifier,
        organization=args.organization,
        payloads=payloads,
    )
    Path(args.output).write_bytes(rendered)
    print(f"wrote {args.output}", file=sys.stderr)
    return 0


def cmd_assets_check(args: argparse.Namespace) -> int:
    errors = check_repository(Path(args.root))
    if errors:
        for error in errors:
            print(error, file=sys.stderr)
        return 1
    print(f"assets ok ({Path(args.root).resolve()})")
    return 0


def _add_report_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--format", choices=("csv", "json"), default="csv")
    parser.add_argument("--output", default="-", help="File path, or - for stdout")
    parser.add_argument("--sqlite", help="Also write a SQLite snapshot")
    parser.add_argument("--min-os", default="15.0")
    parser.add_argument("--stale-days", type=int, default=14)
    parser.add_argument("--require-ddm", action="store_true")
    parser.add_argument("--filter", default="", help="Pro API RSQL filter, passed through")
    parser.add_argument("--inventory-api", choices=("v1", "v3", "v4"))


def _add_apply(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Send the change to Jamf. Without this flag the command only prints the request.",
    )


def _client(config: JamfConfig | None = None) -> JamfClient:
    return JamfClient(config or JamfConfig.from_env())


def _emit(payload: object) -> None:
    print(json.dumps(payload, indent=2, default=str))


def _dry_run(payload: object, message: str) -> int:
    _emit(payload)
    print(f"dry-run: {message}. Pass --apply to send it.", file=sys.stderr)
    return 0


def _write_text(text: str, output: str) -> None:
    if output == "-":
        sys.stdout.write(text)
        return
    path = Path(output)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _positive_int(value: str, label: str) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise JamfError(f"{label} must be an integer") from exc
    if number < 1:
        raise JamfError(f"{label} must be a positive integer")
    return number


def _id_list(value: str) -> list[int]:
    if not value.strip():
        return []
    return [_positive_int(part.strip(), "computer id") for part in value.split(",") if part.strip()]
