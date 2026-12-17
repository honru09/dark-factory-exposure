"""§13 & Stage-2 Upgrades state transfer (GET /_test/export, POST /_test/import)."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import sqlite3
from typing import Any

from .errors import validation_failed
from .validation import (
    canonical_json,
    parse_json_object,
    require_exact_keys,
    sla_days_for_severity,
    validate_criticality,
    validate_day,
    validate_id,
    validate_nonempty_str,
    validate_package,
    validate_ranges,
    validate_strict_int,
    validate_windows,
)
from .versions import (
    ParsedRange,
    parse_version,
    validate_ecosystem,
    version_in_ranges,
)

EXPORT_FORMAT_V2 = "exposure-stage2-export"
EXPORT_SCHEMA_VERSION_V2 = 2
EXPORT_FORMAT_V1 = "exposure-stage1-export"
EXPORT_SCHEMA_VERSION_V1 = 1

ENVELOPE_REQUIRED_KEYS = {"format", "schema_version", "checksum", "state"}

STATE_REQUIRED_KEYS_V2 = {
    "highest_accepted_day",
    "teams",
    "callers",
    "used_tokens",
    "deployments",
    "releases",
    "advisories",
    "deployment_packages",
    "exposures",
    "freezes",
    "plans",
    "idempotency_keys",
}
STATE_REQUIRED_KEYS_V1 = {
    "highest_accepted_day",
    "teams",
    "callers",
    "used_tokens",
    "deployments",
    "releases",
    "advisories",
    "deployment_packages",
    "exposures",
    "plans",
    "idempotency_keys",
}

CALLER_KEYS = {"caller_id", "role", "team_id", "current_token"}
DEPLOYMENT_KEYS = {
    "deployment_id",
    "team_id",
    "criticality",
    "windows",
    "last_scan_day",
}
RELEASE_KEYS_V2 = {"ecosystem", "package", "version", "day", "yanked_day"}
RELEASE_KEYS_V1 = {"package", "version", "day"}
ADVISORY_KEYS_V2 = {
    "advisory_id",
    "ecosystem",
    "package",
    "ranges",
    "severity",
    "likelihood",
    "published_day",
    "exploited_day",
}
ADVISORY_KEYS_V1 = {
    "advisory_id",
    "package",
    "ranges",
    "severity",
    "likelihood",
    "published_day",
    "exploited_day",
}
DEP_PKG_KEYS_V2 = {"deployment_id", "ecosystem", "package", "version"}
DEP_PKG_KEYS_V1 = {"deployment_id", "package", "version"}
EXPOSURE_KEYS_V2 = {
    "deployment_id",
    "advisory_id",
    "ecosystem",
    "package",
    "opened_day",
    "fix_by",
}
EXPOSURE_KEYS_V1 = {"deployment_id", "advisory_id", "package", "opened_day", "fix_by"}
FREEZE_KEYS_V2 = {"deployment_id", "from", "until", "day"}
PLAN_KEYS = {"day", "slots", "upgrades"}
PLAN_UPGRADE_KEYS_V2 = {"deployment_id", "ecosystem", "package", "version"}
PLAN_UPGRADE_KEYS_V1 = {"deployment_id", "package", "version"}
IDEM_KEYS = {
    "caller_id",
    "idempotency_key",
    "method",
    "path",
    "request_body",
    "response_status",
    "response_body",
}
SHA256_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z", re.ASCII)


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant not allowed: {token}")


def _validate_json_object_str(value: Any, field: str) -> str:
    if type(value) is not str or len(value) == 0:
        raise validation_failed(f"Field '{field}' must be a non-empty JSON string")
    try:
        parsed = json.loads(value, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise validation_failed(f"Field '{field}' must contain valid JSON: {exc}") from exc
    if type(parsed) is not dict:
        raise validation_failed(f"Field '{field}' must encode a JSON object")
    return value


def export_snapshot_bytes(conn: sqlite3.Connection) -> bytes:
    """Serialize full consistent Stage-2 DB snapshot into checksummed JSON bytes."""
    meta_row = conn.execute(
        "SELECT highest_accepted_day FROM meta WHERE id = 1"
    ).fetchone()
    highest_accepted_day = int(meta_row["highest_accepted_day"]) if meta_row else 0

    teams = [
        row["team_id"]
        for row in conn.execute(
            "SELECT team_id FROM teams ORDER BY team_id ASC"
        ).fetchall()
    ]

    callers = [
        {
            "caller_id": row["caller_id"],
            "role": row["role"],
            "team_id": row["team_id"],
            "current_token": row["current_token"],
        }
        for row in conn.execute(
            "SELECT caller_id, role, team_id, current_token "
            "FROM callers ORDER BY caller_id ASC"
        ).fetchall()
    ]

    used_tokens = [
        row["token"]
        for row in conn.execute(
            "SELECT token FROM used_tokens ORDER BY token ASC"
        ).fetchall()
    ]

    deployments = [
        {
            "deployment_id": row["deployment_id"],
            "team_id": row["team_id"],
            "criticality": int(row["criticality"]),
            "windows": json.loads(row["windows_json"]),
            "last_scan_day": (
                None if row["last_scan_day"] is None else int(row["last_scan_day"])
            ),
        }
        for row in conn.execute(
            "SELECT deployment_id, team_id, criticality, windows_json, last_scan_day "
            "FROM deployments ORDER BY deployment_id ASC"
        ).fetchall()
    ]

    releases = [
        {
            "ecosystem": row["ecosystem"],
            "package": row["package"],
            "version": row["version"],
            "day": int(row["day"]),
            "yanked_day": (
                None if row["yanked_day"] is None else int(row["yanked_day"])
            ),
        }
        for row in conn.execute(
            "SELECT ecosystem, package, version, day, yanked_day "
            "FROM releases ORDER BY ecosystem ASC, package ASC, canon_key ASC"
        ).fetchall()
    ]

    advisories = [
        {
            "advisory_id": row["advisory_id"],
            "ecosystem": row["ecosystem"],
            "package": row["package"],
            "ranges": json.loads(row["ranges_json"]),
            "severity": int(row["severity"]),
            "likelihood": int(row["likelihood"]),
            "published_day": int(row["published_day"]),
            "exploited_day": (
                None if row["exploited_day"] is None else int(row["exploited_day"])
            ),
        }
        for row in conn.execute(
            "SELECT advisory_id, ecosystem, package, ranges_json, severity, likelihood, "
            "published_day, exploited_day "
            "FROM advisories ORDER BY advisory_id ASC"
        ).fetchall()
    ]

    deployment_packages = [
        {
            "deployment_id": row["deployment_id"],
            "ecosystem": row["ecosystem"],
            "package": row["package"],
            "version": row["version"],
        }
        for row in conn.execute(
            "SELECT deployment_id, ecosystem, package, version "
            "FROM deployment_packages ORDER BY deployment_id ASC, ecosystem ASC, package ASC"
        ).fetchall()
    ]

    exposures = [
        {
            "deployment_id": row["deployment_id"],
            "advisory_id": row["advisory_id"],
            "ecosystem": row["ecosystem"],
            "package": row["package"],
            "opened_day": int(row["opened_day"]),
            "fix_by": int(row["fix_by"]),
        }
        for row in conn.execute(
            "SELECT deployment_id, advisory_id, ecosystem, package, opened_day, fix_by "
            "FROM exposures ORDER BY deployment_id ASC, advisory_id ASC"
        ).fetchall()
    ]

    freezes = [
        {
            "deployment_id": row["deployment_id"],
            "from": int(row["from_day"]),
            "until": int(row["until_day"]),
            "day": int(row["day"]),
        }
        for row in conn.execute(
            "SELECT deployment_id, from_day, until_day, day "
            "FROM freezes ORDER BY deployment_id ASC, from_day ASC, until_day ASC, day ASC, id ASC"
        ).fetchall()
    ]

    plans = [
        {
            "day": int(row["day"]),
            "slots": int(row["slots"]),
            "upgrades": json.loads(row["upgrades_json"]),
        }
        for row in conn.execute(
            "SELECT day, slots, upgrades_json FROM plans ORDER BY day ASC"
        ).fetchall()
    ]

    idempotency_keys = [
        {
            "caller_id": row["caller_id"],
            "idempotency_key": row["idempotency_key"],
            "method": row["method"],
            "path": row["path"],
            "request_body": row["request_body"],
            "response_status": int(row["response_status"]),
            "response_body": row["response_body"],
        }
        for row in conn.execute(
            "SELECT caller_id, idempotency_key, method, path, request_body, "
            "response_status, response_body "
            "FROM idempotency_keys ORDER BY caller_id ASC, idempotency_key ASC"
        ).fetchall()
    ]

    state = {
        "highest_accepted_day": highest_accepted_day,
        "teams": teams,
        "callers": callers,
        "used_tokens": used_tokens,
        "deployments": deployments,
        "releases": releases,
        "advisories": advisories,
        "deployment_packages": deployment_packages,
        "exposures": exposures,
        "freezes": freezes,
        "plans": plans,
        "idempotency_keys": idempotency_keys,
    }
    state_canon = canonical_json(state)
    checksum = hashlib.sha256(state_canon.encode("utf-8")).hexdigest()
    envelope_str = (
        f'{{"format":"{EXPORT_FORMAT_V2}",'
        f'"schema_version":{EXPORT_SCHEMA_VERSION_V2},'
        f'"checksum":"{checksum}",'
        f'"state":{state_canon}}}'
    )
    return envelope_str.encode("utf-8")


def parse_and_validate_import(raw_body: bytes) -> dict[str, Any]:
    """Validate a Stage-2 (v2) or Stage-1 (v1) export document before mutating DB."""
    envelope = parse_json_object(raw_body)
    require_exact_keys(envelope, ENVELOPE_REQUIRED_KEYS, context="import document")

    fmt = envelope["format"]
    schema_version = envelope["schema_version"]
    if type(fmt) is not str or type(schema_version) is not int:
        raise validation_failed("Invalid export format or schema_version")

    if fmt == EXPORT_FORMAT_V2 and schema_version == EXPORT_SCHEMA_VERSION_V2:
        is_v2 = True
    elif fmt == EXPORT_FORMAT_V1 and schema_version == EXPORT_SCHEMA_VERSION_V1:
        is_v2 = False
    else:
        raise validation_failed("Unsupported or unrecognized export format/version")

    checksum = envelope["checksum"]
    if type(checksum) is not str or not SHA256_HEX_RE.match(checksum):
        raise validation_failed("Invalid export checksum format")

    state = envelope["state"]
    if type(state) is not dict:
        raise validation_failed("Field 'state' must be an object")

    expected_checksum = hashlib.sha256(
        canonical_json(state).encode("utf-8")
    ).hexdigest()
    if not hmac.compare_digest(checksum, expected_checksum):
        raise validation_failed("Export checksum mismatch")

    require_exact_keys(
        state,
        STATE_REQUIRED_KEYS_V2 if is_v2 else STATE_REQUIRED_KEYS_V1,
        context="state",
    )

    highest_day = validate_day(
        state["highest_accepted_day"], "state.highest_accepted_day"
    )

    # 1. Teams
    raw_teams = state["teams"]
    if type(raw_teams) is not list:
        raise validation_failed("state.teams must be a list")
    team_ids: set[str] = set()
    team_rows: list[tuple[str]] = []
    for idx, item in enumerate(raw_teams):
        tid = validate_id(item, f"state.teams[{idx}]")
        if tid in team_ids:
            raise validation_failed(f"Duplicate team_id '{tid}' in state.teams")
        team_ids.add(tid)
        team_rows.append((tid,))

    # 2. Used tokens
    raw_used_tokens = state["used_tokens"]
    if type(raw_used_tokens) is not list:
        raise validation_failed("state.used_tokens must be a list")
    used_tokens_set: set[str] = set()
    used_token_rows: list[tuple[str]] = []
    for idx, tok in enumerate(raw_used_tokens):
        token = validate_nonempty_str(tok, f"state.used_tokens[{idx}]")
        if token in used_tokens_set:
            raise validation_failed(f"Duplicate token in state.used_tokens[{idx}]")
        used_tokens_set.add(token)
        used_token_rows.append((token,))

    # 3. Callers
    raw_callers = state["callers"]
    if type(raw_callers) is not list:
        raise validation_failed("state.callers must be a list")
    caller_ids: set[str] = set()
    current_tokens: set[str] = set()
    caller_team_ids: set[str] = set()
    caller_roles_seen: set[str] = set()
    caller_rows: list[tuple[str, str, str | None, str]] = []
    for idx, item in enumerate(raw_callers):
        if type(item) is not dict:
            raise validation_failed(f"state.callers[{idx}] must be an object")
        require_exact_keys(item, CALLER_KEYS, context=f"state.callers[{idx}]")
        cid = validate_nonempty_str(item["caller_id"], f"state.callers[{idx}].caller_id")
        role = item["role"]
        if type(role) is not str or role not in ("feed", "scanner", "ops", "team"):
            raise validation_failed(f"Invalid role in state.callers[{idx}]")
        team_id = item["team_id"]
        cur_tok = validate_nonempty_str(
            item["current_token"], f"state.callers[{idx}].current_token"
        )
        if cid in caller_ids:
            raise validation_failed(f"Duplicate caller_id '{cid}'")
        if cur_tok in current_tokens:
            raise validation_failed(f"Duplicate current_token in state.callers[{idx}]")
        if cur_tok not in used_tokens_set:
            raise validation_failed(
                f"state.callers[{idx}].current_token is missing from used_tokens"
            )
        if role == "team":
            tid = validate_id(team_id, f"state.callers[{idx}].team_id")
            if tid not in team_ids:
                raise validation_failed(
                    f"state.callers[{idx}].team_id '{tid}' is not in teams"
                )
            if cid != f"team:{tid}":
                raise validation_failed(
                    f"state.callers[{idx}].caller_id must be 'team:{tid}'"
                )
            if tid in caller_team_ids:
                raise validation_failed(f"Duplicate team caller for '{tid}'")
            caller_team_ids.add(tid)
        else:
            if team_id is not None:
                raise validation_failed(
                    f"state.callers[{idx}].team_id must be null for role '{role}'"
                )
            if cid != f"role:{role}":
                raise validation_failed(
                    f"state.callers[{idx}].caller_id must be 'role:{role}'"
                )
            caller_roles_seen.add(role)
        caller_ids.add(cid)
        current_tokens.add(cur_tok)
        caller_rows.append((cid, role, team_id, cur_tok))

    is_empty_boot = len(caller_rows) == 0
    if is_empty_boot:
        non_empty = (
            highest_day != 0
            or bool(team_ids)
            or bool(used_tokens_set)
            or state["deployments"] != []
            or state["releases"] != []
            or state["advisories"] != []
            or state["deployment_packages"] != []
            or state["exposures"] != []
            or (is_v2 and state["freezes"] != [])
            or state["plans"] != []
            or state["idempotency_keys"] != []
        )
        if non_empty:
            raise validation_failed(
                "Uninitialized state with no callers cannot contain non-empty data"
            )
    else:
        if caller_roles_seen != {"feed", "scanner", "ops"}:
            raise validation_failed(
                "Initialized state must contain feed, scanner, and ops callers"
            )
        if caller_team_ids != team_ids:
            raise validation_failed(
                "Initialized state must have a team caller for every team"
            )

    # 4. Deployments
    raw_deployments = state["deployments"]
    if type(raw_deployments) is not list:
        raise validation_failed("state.deployments must be a list")
    dep_last_scan: dict[str, int | None] = {}
    deployment_rows: list[tuple[str, str, int, str, int | None]] = []
    for idx, item in enumerate(raw_deployments):
        if type(item) is not dict:
            raise validation_failed(f"state.deployments[{idx}] must be an object")
        require_exact_keys(item, DEPLOYMENT_KEYS, context=f"state.deployments[{idx}]")
        dep_id = validate_id(
            item["deployment_id"], f"state.deployments[{idx}].deployment_id"
        )
        if dep_id in dep_last_scan:
            raise validation_failed(f"Duplicate deployment_id '{dep_id}'")
        dep_team = validate_id(item["team_id"], f"state.deployments[{idx}].team_id")
        if dep_team not in team_ids:
            raise validation_failed(
                f"state.deployments[{idx}].team_id '{dep_team}' is not in teams"
            )
        criticality = validate_criticality(
            item["criticality"], f"state.deployments[{idx}].criticality"
        )
        windows = validate_windows(
            item["windows"], f"state.deployments[{idx}].windows"
        )
        raw_last_scan = item["last_scan_day"]
        if raw_last_scan is None:
            last_scan: int | None = None
        else:
            last_scan = validate_day(
                raw_last_scan, f"state.deployments[{idx}].last_scan_day"
            )
            if last_scan > highest_day:
                raise validation_failed(
                    f"state.deployments[{idx}].last_scan_day exceeds highest_accepted_day"
                )
        dep_last_scan[dep_id] = last_scan
        deployment_rows.append(
            (dep_id, dep_team, criticality, json.dumps(windows), last_scan)
        )

    # 5. Releases
    raw_releases = state["releases"]
    if type(raw_releases) is not list:
        raise validation_failed("state.releases must be a list")
    release_canon_set: set[tuple[str, str, str]] = set()
    release_rows: list[tuple[str, str, str, str, int, int | None]] = []
    rel_keys = RELEASE_KEYS_V2 if is_v2 else RELEASE_KEYS_V1
    for idx, item in enumerate(raw_releases):
        if type(item) is not dict:
            raise validation_failed(f"state.releases[{idx}] must be an object")
        require_exact_keys(item, rel_keys, context=f"state.releases[{idx}]")
        eco = (
            validate_ecosystem(item["ecosystem"], f"state.releases[{idx}].ecosystem")
            if is_v2
            else "plain"
        )
        pkg = validate_package(item["package"], f"state.releases[{idx}].package")
        pv = parse_version(eco, item["version"], f"state.releases[{idx}].version")
        day = validate_day(item["day"], f"state.releases[{idx}].day")
        if day > highest_day:
            raise validation_failed(
                f"state.releases[{idx}].day exceeds highest_accepted_day"
            )
        if is_v2:
            raw_yank = item["yanked_day"]
            if raw_yank is None:
                yanked_day: int | None = None
            else:
                yanked_day = validate_day(
                    raw_yank, f"state.releases[{idx}].yanked_day"
                )
                if yanked_day < day or yanked_day > highest_day:
                    raise validation_failed(
                        f"state.releases[{idx}].yanked_day out of valid range"
                    )
        else:
            yanked_day = None
        rkey = (eco, pkg, pv.canon_key)
        if rkey in release_canon_set:
            raise validation_failed(f"Duplicate release ({eco}, {pkg}, {pv.text})")
        release_canon_set.add(rkey)
        release_rows.append((eco, pkg, pv.canon_key, pv.text, day, yanked_day))

    # 6. Advisories
    raw_advisories = state["advisories"]
    if type(raw_advisories) is not list:
        raise validation_failed("state.advisories must be a list")
    # adv_id -> (eco, pkg, severity, published_day, parsed_ranges)
    advisory_meta: dict[str, tuple[str, str, int, int, list[ParsedRange]]] = {}
    advisories_by_ep: dict[tuple[str, str], list[tuple[str, list[ParsedRange]]]] = {}
    advisory_rows: list[tuple[str, str, str, str, int, int, int, int | None]] = []
    adv_keys = ADVISORY_KEYS_V2 if is_v2 else ADVISORY_KEYS_V1
    for idx, item in enumerate(raw_advisories):
        if type(item) is not dict:
            raise validation_failed(f"state.advisories[{idx}] must be an object")
        require_exact_keys(item, adv_keys, context=f"state.advisories[{idx}]")
        adv_id = validate_id(
            item["advisory_id"], f"state.advisories[{idx}].advisory_id"
        )
        if adv_id in advisory_meta:
            raise validation_failed(f"Duplicate advisory_id '{adv_id}'")
        eco = (
            validate_ecosystem(item["ecosystem"], f"state.advisories[{idx}].ecosystem")
            if is_v2
            else "plain"
        )
        pkg = validate_package(item["package"], f"state.advisories[{idx}].package")
        raw_ranges, parsed_ranges = validate_ranges(
            eco, item["ranges"], f"state.advisories[{idx}].ranges"
        )
        severity = validate_strict_int(
            item["severity"], f"state.advisories[{idx}].severity", min_val=0, max_val=100
        )
        likelihood = validate_strict_int(
            item["likelihood"],
            f"state.advisories[{idx}].likelihood",
            min_val=0,
            max_val=1000,
        )
        pub_day = validate_day(
            item["published_day"], f"state.advisories[{idx}].published_day"
        )
        if pub_day > highest_day:
            raise validation_failed(
                f"state.advisories[{idx}].published_day exceeds highest_accepted_day"
            )
        raw_exp = item["exploited_day"]
        if raw_exp is None:
            exp_day: int | None = None
        else:
            exp_day = validate_day(
                raw_exp, f"state.advisories[{idx}].exploited_day"
            )
            if exp_day < pub_day or exp_day > highest_day:
                raise validation_failed(
                    f"state.advisories[{idx}].exploited_day out of valid range"
                )
        ranges_json = json.dumps(raw_ranges, separators=(",", ":"), ensure_ascii=False)
        advisory_meta[adv_id] = (eco, pkg, severity, pub_day, parsed_ranges)
        advisories_by_ep.setdefault((eco, pkg), []).append((adv_id, parsed_ranges))
        advisory_rows.append(
            (adv_id, eco, pkg, ranges_json, severity, likelihood, pub_day, exp_day)
        )

    # 7. Deployment packages
    raw_dep_pkgs = state["deployment_packages"]
    if type(raw_dep_pkgs) is not list:
        raise validation_failed("state.deployment_packages must be a list")
    dep_pkg_seen: set[tuple[str, str, str]] = set()
    dep_pkg_rows: list[tuple[str, str, str, str, str]] = []
    expected_exposures: set[tuple[str, str]] = set()
    dp_keys = DEP_PKG_KEYS_V2 if is_v2 else DEP_PKG_KEYS_V1
    for idx, item in enumerate(raw_dep_pkgs):
        if type(item) is not dict:
            raise validation_failed(f"state.deployment_packages[{idx}] must be an object")
        require_exact_keys(
            item, dp_keys, context=f"state.deployment_packages[{idx}]"
        )
        dep_id = validate_id(
            item["deployment_id"], f"state.deployment_packages[{idx}].deployment_id"
        )
        if dep_id not in dep_last_scan:
            raise validation_failed(
                f"state.deployment_packages[{idx}].deployment_id '{dep_id}' is unknown"
            )
        if dep_last_scan[dep_id] is None:
            raise validation_failed(
                f"Deployment '{dep_id}' has packages without last_scan_day"
            )
        eco = (
            validate_ecosystem(
                item["ecosystem"], f"state.deployment_packages[{idx}].ecosystem"
            )
            if is_v2
            else "plain"
        )
        pkg = validate_package(
            item["package"], f"state.deployment_packages[{idx}].package"
        )
        pv = parse_version(
            eco, item["version"], f"state.deployment_packages[{idx}].version"
        )
        dp_key = (dep_id, eco, pkg)
        if dp_key in dep_pkg_seen:
            raise validation_failed(
                f"Duplicate deployment_package ({dep_id}, {eco}, {pkg})"
            )
        if (eco, pkg, pv.canon_key) not in release_canon_set:
            raise validation_failed(
                f"state.deployment_packages[{idx}] references unreleased ({eco}, {pkg}, {pv.text})"
            )
        dep_pkg_seen.add(dp_key)
        dep_pkg_rows.append((dep_id, eco, pkg, pv.text, pv.canon_key))

        # Rule 2 expected open exposures for this (deployment, eco, package)
        pkg_advs = advisories_by_ep.get((eco, pkg))
        if pkg_advs:
            for adv_id, parsed_ranges in pkg_advs:
                if version_in_ranges(eco, pv, parsed_ranges):
                    expected_exposures.add((dep_id, adv_id))

    # 8. Exposures (exact Rule 2 and Rule 5 fix_by consistency)
    raw_exposures = state["exposures"]
    if type(raw_exposures) is not list:
        raise validation_failed("state.exposures must be a list")
    imported_exposures: set[tuple[str, str]] = set()
    exposure_rows: list[tuple[str, str, str, str, int, str]] = []
    exp_keys = EXPOSURE_KEYS_V2 if is_v2 else EXPOSURE_KEYS_V1
    for idx, item in enumerate(raw_exposures):
        if type(item) is not dict:
            raise validation_failed(f"state.exposures[{idx}] must be an object")
        require_exact_keys(item, exp_keys, context=f"state.exposures[{idx}]")
        dep_id = validate_id(
            item["deployment_id"], f"state.exposures[{idx}].deployment_id"
        )
        adv_id = validate_id(
            item["advisory_id"], f"state.exposures[{idx}].advisory_id"
        )
        if dep_id not in dep_last_scan:
            raise validation_failed(
                f"state.exposures[{idx}].deployment_id '{dep_id}' is unknown"
            )
        if adv_id not in advisory_meta:
            raise validation_failed(
                f"state.exposures[{idx}].advisory_id '{adv_id}' is unknown"
            )
        exp_key = (dep_id, adv_id)
        if exp_key in imported_exposures:
            raise validation_failed(f"Duplicate exposure ({dep_id}, {adv_id})")
        adv_eco, adv_pkg, adv_sev, adv_pub_day, _ = advisory_meta[adv_id]
        eco = (
            validate_ecosystem(item["ecosystem"], f"state.exposures[{idx}].ecosystem")
            if is_v2
            else "plain"
        )
        if eco != adv_eco:
            raise validation_failed(
                f"state.exposures[{idx}].ecosystem '{eco}' does not match advisory ecosystem '{adv_eco}'"
            )
        pkg = validate_package(item["package"], f"state.exposures[{idx}].package")
        if pkg != adv_pkg:
            raise validation_failed(
                f"state.exposures[{idx}].package '{pkg}' does not match advisory package '{adv_pkg}'"
            )
        opened_day = validate_day(
            item["opened_day"], f"state.exposures[{idx}].opened_day"
        )
        if opened_day < adv_pub_day or opened_day > highest_day:
            raise validation_failed(
                f"state.exposures[{idx}].opened_day out of valid range"
            )
        raw_fix_by = item["fix_by"]
        if type(raw_fix_by) is not int:
            raise validation_failed(f"state.exposures[{idx}].fix_by must be an integer")
        expected_fix_by = opened_day + sla_days_for_severity(adv_sev)
        if raw_fix_by != expected_fix_by:
            raise validation_failed(
                f"state.exposures[{idx}].fix_by does not match opened_day + SLA"
            )
        imported_exposures.add(exp_key)
        exposure_rows.append((dep_id, adv_id, eco, pkg, opened_day, str(raw_fix_by)))

    if imported_exposures != expected_exposures:
        raise validation_failed(
            "Imported exposures do not match Rule 2 (deployment_packages vs advisories)"
        )

    # 9. Freezes (v2 only; empty for v1 migration)
    freeze_rows: list[tuple[str, int, int, int]] = []
    if is_v2:
        raw_freezes = state["freezes"]
        if type(raw_freezes) is not list:
            raise validation_failed("state.freezes must be a list")
        for idx, item in enumerate(raw_freezes):
            if type(item) is not dict:
                raise validation_failed(f"state.freezes[{idx}] must be an object")
            require_exact_keys(item, FREEZE_KEYS_V2, context=f"state.freezes[{idx}]")
            f_dep = validate_id(
                item["deployment_id"], f"state.freezes[{idx}].deployment_id"
            )
            if f_dep not in dep_last_scan:
                raise validation_failed(
                    f"state.freezes[{idx}].deployment_id '{f_dep}' is unknown"
                )
            f_day = validate_day(item["day"], f"state.freezes[{idx}].day")
            if f_day > highest_day:
                raise validation_failed(
                    f"state.freezes[{idx}].day exceeds highest_accepted_day"
                )
            f_from = validate_day(item["from"], f"state.freezes[{idx}].from")
            f_until = validate_day(item["until"], f"state.freezes[{idx}].until")
            if f_from < f_day:
                raise validation_failed(
                    f"state.freezes[{idx}].from must be at least day"
                )
            if f_until < f_from:
                raise validation_failed(
                    f"state.freezes[{idx}].until must be at least from"
                )
            freeze_rows.append((f_dep, f_from, f_until, f_day))

    # 10. Plans (with Stage-2 shared-slot counting!)
    raw_plans = state["plans"]
    if type(raw_plans) is not list:
        raise validation_failed("state.plans must be a list")
    plan_days: set[int] = set()
    plan_rows: list[tuple[int, int, str]] = []
    up_keys = PLAN_UPGRADE_KEYS_V2 if is_v2 else PLAN_UPGRADE_KEYS_V1
    for idx, item in enumerate(raw_plans):
        if type(item) is not dict:
            raise validation_failed(f"state.plans[{idx}] must be an object")
        require_exact_keys(item, PLAN_KEYS, context=f"state.plans[{idx}]")
        pday = validate_day(item["day"], f"state.plans[{idx}].day")
        if pday > highest_day:
            raise validation_failed(
                f"state.plans[{idx}].day exceeds highest_accepted_day"
            )
        if pday in plan_days:
            raise validation_failed(f"Duplicate plan for day {pday}")
        slots = validate_strict_int(
            item["slots"], f"state.plans[{idx}].slots", min_val=0, max_val=1000
        )
        raw_upgrades = item["upgrades"]
        if type(raw_upgrades) is not list:
            raise validation_failed(f"state.plans[{idx}].upgrades must be a list")
        seen_up_triples: set[tuple[str, str, str]] = set()
        plain_slots = 0
        shared_slots: set[tuple[str, str, str]] = set()
        clean_upgrades: list[dict[str, str]] = []
        for uidx, up in enumerate(raw_upgrades):
            if type(up) is not dict:
                raise validation_failed(
                    f"state.plans[{idx}].upgrades[{uidx}] must be an object"
                )
            require_exact_keys(
                up, up_keys, context=f"state.plans[{idx}].upgrades[{uidx}]"
            )
            u_dep = validate_id(
                up["deployment_id"],
                f"state.plans[{idx}].upgrades[{uidx}].deployment_id",
            )
            if u_dep not in dep_last_scan:
                raise validation_failed(
                    f"state.plans[{idx}].upgrades[{uidx}].deployment_id '{u_dep}' is unknown"
                )
            u_eco = (
                validate_ecosystem(
                    up["ecosystem"], f"state.plans[{idx}].upgrades[{uidx}].ecosystem"
                )
                if is_v2
                else "plain"
            )
            u_pkg = validate_package(
                up["package"], f"state.plans[{idx}].upgrades[{uidx}].package"
            )
            u_pv = parse_version(
                u_eco, up["version"], f"state.plans[{idx}].upgrades[{uidx}].version"
            )
            if (u_eco, u_pkg, u_pv.canon_key) not in release_canon_set:
                raise validation_failed(
                    f"state.plans[{idx}].upgrades[{uidx}] references unreleased ({u_eco}, {u_pkg}, {u_pv.text})"
                )
            triple = (u_dep, u_eco, u_pkg)
            if triple in seen_up_triples:
                raise validation_failed(
                    f"Duplicate upgrade for ({u_dep}, {u_eco}, {u_pkg}) in plan day {pday}"
                )
            seen_up_triples.add(triple)
            if u_eco == "plain":
                plain_slots += 1
            else:
                shared_slots.add((u_eco, u_pkg, u_pv.canon_key))
            clean_upgrades.append(
                {
                    "deployment_id": u_dep,
                    "ecosystem": u_eco,
                    "package": u_pkg,
                    "version": u_pv.text,
                }
            )
        if plain_slots + len(shared_slots) > slots:
            raise validation_failed(
                f"state.plans[{idx}].upgrades slot usage exceeds slots"
            )
        plan_days.add(pday)
        plan_rows.append(
            (
                pday,
                slots,
                json.dumps(clean_upgrades, separators=(",", ":"), ensure_ascii=False),
            )
        )

    # 11. Idempotency keys (preserved byte-for-byte verbatim for both v1 and v2!)
    raw_idems = state["idempotency_keys"]
    if type(raw_idems) is not list:
        raise validation_failed("state.idempotency_keys must be a list")
    idem_seen: set[tuple[str, str]] = set()
    idem_rows: list[tuple[str, str, str, str, str, int, str]] = []
    for idx, item in enumerate(raw_idems):
        if type(item) is not dict:
            raise validation_failed(f"state.idempotency_keys[{idx}] must be an object")
        require_exact_keys(item, IDEM_KEYS, context=f"state.idempotency_keys[{idx}]")
        cid = validate_nonempty_str(
            item["caller_id"], f"state.idempotency_keys[{idx}].caller_id"
        )
        if cid not in caller_ids:
            raise validation_failed(
                f"state.idempotency_keys[{idx}].caller_id '{cid}' is unknown"
            )
        ikey = item["idempotency_key"]
        if type(ikey) is not str or not (1 <= len(ikey) <= 200):
            raise validation_failed(
                f"state.idempotency_keys[{idx}].idempotency_key must be 1..200 chars"
            )
        ik_pair = (cid, ikey)
        if ik_pair in idem_seen:
            raise validation_failed(
                f"Duplicate idempotency key ({cid}, {ikey})"
            )
        method = item["method"]
        if type(method) is not str or method != "POST":
            raise validation_failed(
                f"state.idempotency_keys[{idx}].method must be 'POST'"
            )
        path = item["path"]
        if type(path) is not str or not path.startswith("/"):
            raise validation_failed(
                f"state.idempotency_keys[{idx}].path must start with '/'"
            )
        req_body = _validate_json_object_str(
            item["request_body"], f"state.idempotency_keys[{idx}].request_body"
        )
        resp_status = validate_strict_int(
            item["response_status"],
            f"state.idempotency_keys[{idx}].response_status",
            min_val=200,
            max_val=599,
        )
        resp_body = _validate_json_object_str(
            item["response_body"], f"state.idempotency_keys[{idx}].response_body"
        )
        idem_seen.add(ik_pair)
        idem_rows.append(
            (cid, ikey, method, path, req_body, resp_status, resp_body)
        )

    return {
        "highest_accepted_day": highest_day,
        "teams": team_rows,
        "callers": caller_rows,
        "used_tokens": used_token_rows,
        "deployments": deployment_rows,
        "releases": release_rows,
        "advisories": advisory_rows,
        "deployment_packages": dep_pkg_rows,
        "exposures": exposure_rows,
        "freezes": freeze_rows,
        "plans": plan_rows,
        "idempotency_keys": idem_rows,
    }


def apply_validated_import(
    conn: sqlite3.Connection, validated: dict[str, Any]
) -> None:
    """Atomically replace all Stage-2 DB state inside caller's BEGIN IMMEDIATE transaction."""
    # Delete children before parents to satisfy foreign_keys=ON.
    conn.execute("DELETE FROM plans")
    conn.execute("DELETE FROM freezes")
    conn.execute("DELETE FROM exposure_log")
    conn.execute("DELETE FROM deployment_scans")
    conn.execute("DELETE FROM deployment_history")
    conn.execute("DELETE FROM exposures")
    conn.execute("DELETE FROM deployment_packages")
    conn.execute("DELETE FROM advisories")
    conn.execute("DELETE FROM idempotency_keys")
    conn.execute("DELETE FROM releases")
    conn.execute("DELETE FROM deployments")
    conn.execute("DELETE FROM teams")
    conn.execute("DELETE FROM callers")
    conn.execute("DELETE FROM used_tokens")

    conn.execute(
        "INSERT INTO meta (id, highest_accepted_day) VALUES (1, ?) "
        "ON CONFLICT(id) DO UPDATE SET highest_accepted_day = excluded.highest_accepted_day",
        (validated["highest_accepted_day"],),
    )

    if validated["teams"]:
        conn.executemany(
            "INSERT INTO teams (team_id) VALUES (?)",
            validated["teams"],
        )
    if validated["callers"]:
        conn.executemany(
            "INSERT INTO callers (caller_id, role, team_id, current_token) "
            "VALUES (?, ?, ?, ?)",
            validated["callers"],
        )
    if validated["used_tokens"]:
        conn.executemany(
            "INSERT INTO used_tokens (token) VALUES (?)",
            validated["used_tokens"],
        )
    if validated["deployments"]:
        conn.executemany(
            "INSERT INTO deployments "
            "(deployment_id, team_id, criticality, windows_json, last_scan_day) "
            "VALUES (?, ?, ?, ?, ?)",
            validated["deployments"],
        )
    if validated["releases"]:
        conn.executemany(
            "INSERT INTO releases (ecosystem, package, canon_key, version, day, yanked_day) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            validated["releases"],
        )
    if validated["advisories"]:
        conn.executemany(
            "INSERT INTO advisories "
            "(advisory_id, ecosystem, package, ranges_json, severity, likelihood, "
            "published_day, exploited_day) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            validated["advisories"],
        )
    if validated["deployment_packages"]:
        conn.executemany(
            "INSERT INTO deployment_packages "
            "(deployment_id, ecosystem, package, version, canon_key) "
            "VALUES (?, ?, ?, ?, ?)",
            validated["deployment_packages"],
        )
    if validated["exposures"]:
        conn.executemany(
            "INSERT INTO exposures "
            "(deployment_id, advisory_id, ecosystem, package, opened_day, fix_by) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            validated["exposures"],
        )
    if validated["freezes"]:
        conn.executemany(
            "INSERT INTO freezes (deployment_id, from_day, until_day, day) "
            "VALUES (?, ?, ?, ?)",
            validated["freezes"],
        )
    if validated["plans"]:
        conn.executemany(
            "INSERT INTO plans (day, slots, upgrades_json) VALUES (?, ?, ?)",
            validated["plans"],
        )
    if validated["idempotency_keys"]:
        conn.executemany(
            "INSERT INTO idempotency_keys "
            "(caller_id, idempotency_key, method, path, request_body, "
            "response_status, response_body) VALUES (?, ?, ?, ?, ?, ?, ?)",
            validated["idempotency_keys"],
        )
