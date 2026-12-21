"""§13 & Stage-4 Upgrades state transfer (GET /_test/export v4, POST /_test/import v4/v3/v2/v1)."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import sqlite3
from typing import Any

from .errors import validation_failed
from .validation import (
    MAX_INT64,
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
    validate_requires,
    validate_strict_int,
    validate_windows,
)
from .versions import (
    ParsedRange,
    ParsedVersion,
    parse_version,
    validate_ecosystem,
    version_in_ranges,
)

EXPORT_FORMAT_V4 = "exposure-stage4-export"
EXPORT_SCHEMA_VERSION_V4 = 4
EXPORT_FORMAT_V3 = "exposure-stage3-export"
EXPORT_SCHEMA_VERSION_V3 = 3
EXPORT_FORMAT_V2 = "exposure-stage2-export"
EXPORT_SCHEMA_VERSION_V2 = 2
EXPORT_FORMAT_V1 = "exposure-stage1-export"
EXPORT_SCHEMA_VERSION_V1 = 1

ENVELOPE_REQUIRED_KEYS = {"format", "schema_version", "checksum", "state"}

STATE_REQUIRED_KEYS_V4 = {
    "highest_accepted_day",
    "min_as_of_day",
    "min_known_day",
    "min_scan_day",
    "next_seq",
    "day_rise",
    "teams",
    "callers",
    "used_tokens",
    "deployments",
    "releases",
    "advisories",
    "advisory_revisions",
    "deployment_packages",
    "exposures",
    "freezes",
    "acceptances",
    "plans",
    "idempotency_keys",
    "deployment_history",
    "deployment_scans",
    "exposure_log",
}
STATE_REQUIRED_KEYS_V3 = {
    "highest_accepted_day",
    "min_as_of_day",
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
    "deployment_history",
    "deployment_scans",
    "exposure_log",
}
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

DAY_RISE_KEYS_V4 = {"seq", "new_day"}
CALLER_KEYS = {"caller_id", "role", "team_id", "current_token"}
DEPLOYMENT_KEYS = {
    "deployment_id",
    "team_id",
    "criticality",
    "windows",
    "last_scan_day",
}
RELEASE_KEYS_V4 = {
    "ecosystem",
    "package",
    "version",
    "day",
    "seq",
    "yanked_day",
    "yanked_seq",
    "requires",
}
RELEASE_KEYS_V3 = {"ecosystem", "package", "version", "day", "yanked_day", "requires"}
RELEASE_KEYS_V2 = {"ecosystem", "package", "version", "day", "yanked_day"}
RELEASE_KEYS_V1 = {"package", "version", "day"}
ADVISORY_KEYS_V4 = {
    "advisory_id",
    "ecosystem",
    "package",
    "ranges",
    "severity",
    "likelihood",
    "published_day",
    "published_seq",
    "exploited_day",
    "exploited_seq",
    "exploited_req_day",
    "amended_day",
    "withdrawn_day",
}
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
ADVISORY_REV_KEYS_V4 = {"advisory_id", "kind", "day", "seq", "ranges", "severity"}
DEP_PKG_KEYS_V2 = {"deployment_id", "ecosystem", "package", "version"}
DEP_PKG_KEYS_V1 = {"deployment_id", "package", "version"}
EXPOSURE_KEYS_V4 = {
    "deployment_id",
    "advisory_id",
    "ecosystem",
    "package",
    "opened_day",
    "opened_seq",
}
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
ACCEPTANCE_KEYS_V4 = {"deployment_id", "advisory_id", "from", "until", "seq"}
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
DEP_HISTORY_KEYS_V4 = {"deployment_id", "day", "seq", "criticality", "windows"}
DEP_HISTORY_KEYS_V3 = {"deployment_id", "day", "criticality", "windows"}
DEP_SCAN_KEYS_V4 = {"deployment_id", "day", "seq", "packages"}
DEP_SCAN_KEYS_V3 = {"deployment_id", "day", "packages"}
DEP_SCAN_PKG_KEYS_V3 = {"ecosystem", "package", "version"}
EXPOSURE_LOG_KEYS_V4 = {
    "deployment_id",
    "advisory_id",
    "ecosystem",
    "package",
    "opened_day",
    "opened_seq",
    "closed_day",
    "closed_seq",
}
EXPOSURE_LOG_KEYS_V3 = {
    "deployment_id",
    "advisory_id",
    "ecosystem",
    "package",
    "opened_day",
    "fix_by",
    "closed_day",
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
    """Serialize full consistent Stage-4 DB snapshot into checksummed v4 JSON bytes."""
    orig_rf = conn.row_factory
    conn.row_factory = None
    try:
        meta_row = conn.execute(
            "SELECT highest_accepted_day, min_as_of_day, min_known_day, min_scan_day, next_seq "
            "FROM meta WHERE id = 1"
        ).fetchone()
        if meta_row:
            highest_accepted_day = int(meta_row[0])
            min_as_of_day = int(meta_row[1])
            min_known_day = int(meta_row[2])
            min_scan_day = int(meta_row[3])
            next_seq = int(meta_row[4])
        else:
            highest_accepted_day = 0
            min_as_of_day = 0
            min_known_day = 0
            min_scan_day = 0
            next_seq = 0

        day_rise = [
            {"seq": int(seq), "new_day": int(nday)}
            for seq, nday in conn.execute(
                "SELECT seq, new_day FROM day_rise ORDER BY seq ASC"
            ).fetchall()
        ]

        teams = [
            row[0]
            for row in conn.execute(
                "SELECT team_id FROM teams ORDER BY team_id ASC"
            ).fetchall()
        ]

        callers = [
            {
                "caller_id": cid,
                "role": role,
                "team_id": tid,
                "current_token": tok,
            }
            for cid, role, tid, tok in conn.execute(
                "SELECT caller_id, role, team_id, current_token "
                "FROM callers ORDER BY caller_id ASC"
            ).fetchall()
        ]

        used_tokens = [
            row[0]
            for row in conn.execute(
                "SELECT token FROM used_tokens ORDER BY token ASC"
            ).fetchall()
        ]

        deployments = [
            {
                "deployment_id": dep_id,
                "team_id": tid,
                "criticality": int(crit),
                "windows": json.loads(win_json),
                "last_scan_day": None if lsd is None else int(lsd),
            }
            for dep_id, tid, crit, win_json, lsd in conn.execute(
                "SELECT deployment_id, team_id, criticality, windows_json, last_scan_day "
                "FROM deployments ORDER BY deployment_id ASC"
            ).fetchall()
        ]

        releases = [
            {
                "ecosystem": eco,
                "package": pkg,
                "version": ver,
                "day": int(rday),
                "seq": int(rseq),
                "yanked_day": None if yday is None else int(yday),
                "yanked_seq": None if yseq is None else int(yseq),
                "requires": [] if req_json == "[]" else json.loads(req_json),
            }
            for eco, pkg, ver, rday, rseq, yday, yseq, req_json in conn.execute(
                "SELECT ecosystem, package, version, day, seq, yanked_day, yanked_seq, requires_json "
                "FROM releases ORDER BY ecosystem ASC, package ASC, canon_key ASC"
            ).fetchall()
        ]

        advisories = [
            {
                "advisory_id": aid,
                "ecosystem": eco,
                "package": pkg,
                "ranges": json.loads(rng_json),
                "severity": int(sev),
                "likelihood": int(lik),
                "published_day": int(pday),
                "published_seq": int(pseq),
                "exploited_day": None if eday is None else int(eday),
                "exploited_seq": None if eseq is None else int(eseq),
                "exploited_req_day": None if ereq is None else int(ereq),
                "amended_day": None if aday is None else int(aday),
                "withdrawn_day": None if wday is None else int(wday),
            }
            for (
                aid,
                eco,
                pkg,
                rng_json,
                sev,
                lik,
                pday,
                pseq,
                eday,
                eseq,
                ereq,
                aday,
                wday,
            ) in conn.execute(
                "SELECT advisory_id, ecosystem, package, ranges_json, severity, likelihood, "
                "published_day, published_seq, exploited_day, exploited_seq, "
                "exploited_req_day, amended_day, withdrawn_day "
                "FROM advisories ORDER BY advisory_id ASC"
            ).fetchall()
        ]

        advisory_revisions = [
            {
                "advisory_id": aid,
                "kind": kind,
                "day": int(rday),
                "seq": int(rseq),
                "ranges": json.loads(rng_json),
                "severity": int(sev),
            }
            for aid, kind, rday, rseq, rng_json, sev in conn.execute(
                "SELECT advisory_id, kind, day, seq, ranges_json, severity "
                "FROM advisory_revisions ORDER BY advisory_id ASC, day ASC, seq ASC, id ASC"
            ).fetchall()
        ]

        deployment_packages = [
            {
                "deployment_id": dep_id,
                "ecosystem": eco,
                "package": pkg,
                "version": ver,
            }
            for dep_id, eco, pkg, ver in conn.execute(
                "SELECT deployment_id, ecosystem, package, version "
                "FROM deployment_packages ORDER BY deployment_id ASC, ecosystem ASC, package ASC"
            ).fetchall()
        ]

        exposures = [
            {
                "deployment_id": dep_id,
                "advisory_id": aid,
                "ecosystem": eco,
                "package": pkg,
                "opened_day": int(oday),
                "opened_seq": int(oseq),
            }
            for dep_id, aid, eco, pkg, oday, oseq in conn.execute(
                "SELECT deployment_id, advisory_id, ecosystem, package, opened_day, opened_seq "
                "FROM exposures ORDER BY deployment_id ASC, advisory_id ASC"
            ).fetchall()
        ]

        freezes = [
            {
                "deployment_id": dep_id,
                "from": int(fday),
                "until": int(uday),
                "day": int(day),
            }
            for dep_id, fday, uday, day in conn.execute(
                "SELECT deployment_id, from_day, until_day, day "
                "FROM freezes ORDER BY deployment_id ASC, from_day ASC, until_day ASC, day ASC, id ASC"
            ).fetchall()
        ]

        acceptances = [
            {
                "deployment_id": dep_id,
                "advisory_id": aid,
                "from": int(fday),
                "until": int(uday),
                "seq": int(aseq),
            }
            for dep_id, aid, fday, uday, aseq in conn.execute(
                "SELECT deployment_id, advisory_id, from_day, until_day, seq "
                "FROM acceptances "
                "ORDER BY deployment_id ASC, advisory_id ASC, from_day ASC, until_day ASC, seq ASC, id ASC"
            ).fetchall()
        ]

        plans = [
            {
                "day": int(pday),
                "slots": int(slots),
                "upgrades": json.loads(up_json),
            }
            for pday, slots, up_json in conn.execute(
                "SELECT day, slots, upgrades_json FROM plans ORDER BY day ASC"
            ).fetchall()
        ]

        idempotency_keys = [
            {
                "caller_id": cid,
                "idempotency_key": ikey,
                "method": meth,
                "path": path,
                "request_body": rbody,
                "response_status": int(rstat),
                "response_body": resp_body,
            }
            for cid, ikey, meth, path, rbody, rstat, resp_body in conn.execute(
                "SELECT caller_id, idempotency_key, method, path, request_body, "
                "response_status, response_body "
                "FROM idempotency_keys ORDER BY caller_id ASC, idempotency_key ASC"
            ).fetchall()
        ]

        deployment_history = [
            {
                "deployment_id": dep_id,
                "day": int(hday),
                "seq": int(hseq),
                "criticality": int(crit),
                "windows": json.loads(win_json),
            }
            for dep_id, hday, hseq, crit, win_json in conn.execute(
                "SELECT deployment_id, day, seq, criticality, windows_json "
                "FROM deployment_history "
                "ORDER BY deployment_id ASC, day ASC, seq ASC, id ASC"
            ).fetchall()
        ]

        deployment_scans = [
            {
                "deployment_id": dep_id,
                "day": int(sday),
                "seq": int(sseq),
                "packages": [
                    {"ecosystem": p[0], "package": p[1], "version": p[2]}
                    for p in sorted(json.loads(pkgs_json), key=lambda x: (x[0], x[1]))
                ],
            }
            for dep_id, sday, sseq, pkgs_json in conn.execute(
                "SELECT deployment_id, day, seq, packages_json "
                "FROM deployment_scans "
                "ORDER BY deployment_id ASC, day ASC, seq ASC, id ASC"
            ).fetchall()
        ]

        exposure_log = [
            {
                "deployment_id": dep_id,
                "advisory_id": aid,
                "ecosystem": eco,
                "package": pkg,
                "opened_day": int(oday),
                "opened_seq": int(oseq),
                "closed_day": None if cday is None else int(cday),
                "closed_seq": None if cseq is None else int(cseq),
            }
            for dep_id, aid, eco, pkg, oday, oseq, cday, cseq in conn.execute(
                "SELECT deployment_id, advisory_id, ecosystem, package, opened_day, "
                "opened_seq, closed_day, closed_seq FROM exposure_log "
                "ORDER BY deployment_id ASC, advisory_id ASC, opened_day ASC, opened_seq ASC, id ASC"
            ).fetchall()
        ]
    finally:
        conn.row_factory = orig_rf

    state = {
        "highest_accepted_day": highest_accepted_day,
        "min_as_of_day": min_as_of_day,
        "min_known_day": min_known_day,
        "min_scan_day": min_scan_day,
        "next_seq": next_seq,
        "day_rise": day_rise,
        "teams": teams,
        "callers": callers,
        "used_tokens": used_tokens,
        "deployments": deployments,
        "releases": releases,
        "advisories": advisories,
        "advisory_revisions": advisory_revisions,
        "deployment_packages": deployment_packages,
        "exposures": exposures,
        "freezes": freezes,
        "acceptances": acceptances,
        "plans": plans,
        "idempotency_keys": idempotency_keys,
        "deployment_history": deployment_history,
        "deployment_scans": deployment_scans,
        "exposure_log": exposure_log,
    }
    state_canon = canonical_json(state)
    checksum = hashlib.sha256(state_canon.encode("utf-8")).hexdigest()
    envelope_str = (
        f'{{"format":"{EXPORT_FORMAT_V4}",'
        f'"schema_version":{EXPORT_SCHEMA_VERSION_V4},'
        f'"checksum":"{checksum}",'
        f'"state":{state_canon}}}'
    )
    return envelope_str.encode("utf-8")


def parse_and_validate_import(raw_body: bytes) -> dict[str, Any]:
    """Validate a Stage-4 (v4), Stage-3 (v3), Stage-2 (v2), or Stage-1 (v1) export document."""
    envelope = parse_json_object(raw_body)
    require_exact_keys(envelope, ENVELOPE_REQUIRED_KEYS, context="import document")

    fmt = envelope["format"]
    schema_version = envelope["schema_version"]
    if type(fmt) is not str or type(schema_version) is not int:
        raise validation_failed("Invalid export format or schema_version")

    if fmt == EXPORT_FORMAT_V4 and schema_version == EXPORT_SCHEMA_VERSION_V4:
        ver_tag = 4
    elif fmt == EXPORT_FORMAT_V3 and schema_version == EXPORT_SCHEMA_VERSION_V3:
        ver_tag = 3
    elif fmt == EXPORT_FORMAT_V2 and schema_version == EXPORT_SCHEMA_VERSION_V2:
        ver_tag = 2
    elif fmt == EXPORT_FORMAT_V1 and schema_version == EXPORT_SCHEMA_VERSION_V1:
        ver_tag = 1
    else:
        raise validation_failed("Unsupported or unrecognized export format/version")

    is_v4 = ver_tag == 4
    has_v3_fields = ver_tag >= 3
    has_v2_fields = ver_tag >= 2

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

    req_state_keys = (
        STATE_REQUIRED_KEYS_V4
        if is_v4
        else (
            STATE_REQUIRED_KEYS_V3
            if has_v3_fields
            else (STATE_REQUIRED_KEYS_V2 if has_v2_fields else STATE_REQUIRED_KEYS_V1)
        )
    )
    require_exact_keys(state, req_state_keys, context="state")

    highest_day = validate_day(
        state["highest_accepted_day"], "state.highest_accepted_day"
    )
    if is_v4:
        min_as_of_day = validate_day(state["min_as_of_day"], "state.min_as_of_day")
        min_known_day = validate_day(state["min_known_day"], "state.min_known_day")
        min_scan_day = validate_day(state["min_scan_day"], "state.min_scan_day")
        if min_as_of_day > highest_day:
            raise validation_failed(
                "state.min_as_of_day cannot exceed state.highest_accepted_day"
            )
        if min_known_day > highest_day:
            raise validation_failed(
                "state.min_known_day cannot exceed state.highest_accepted_day"
            )
        if min_scan_day > highest_day:
            raise validation_failed(
                "state.min_scan_day cannot exceed state.highest_accepted_day"
            )
        next_seq = validate_strict_int(
            state["next_seq"], "state.next_seq", min_val=0, max_val=MAX_INT64
        )
    elif has_v3_fields:
        min_as_of_day = validate_day(state["min_as_of_day"], "state.min_as_of_day")
        if min_as_of_day > highest_day:
            raise validation_failed(
                "state.min_as_of_day cannot exceed state.highest_accepted_day"
            )
        min_known_day = highest_day
        min_scan_day = highest_day
        next_seq = 0
    else:
        min_as_of_day = highest_day
        min_known_day = highest_day
        min_scan_day = highest_day
        next_seq = 0

    def _validate_seq(val: Any, field: str, min_val: int = 0) -> int:
        seq_val = validate_strict_int(val, field, min_val=min_val, max_val=MAX_INT64)
        if seq_val > next_seq:
            raise validation_failed(f"Field '{field}' ({seq_val}) exceeds next_seq ({next_seq})")
        return seq_val

    # 0. day_rise (v4 only)
    day_rise_rows: list[tuple[int, int]] = []
    if is_v4:
        raw_dr = state["day_rise"]
        if type(raw_dr) is not list:
            raise validation_failed("state.day_rise must be a list")
        prev_dr_seq = 0
        prev_dr_day = 0
        for idx, item in enumerate(raw_dr):
            if type(item) is not dict:
                raise validation_failed(f"state.day_rise[{idx}] must be an object")
            require_exact_keys(
                item, DAY_RISE_KEYS_V4, context=f"state.day_rise[{idx}]"
            )
            dr_seq = _validate_seq(
                item["seq"], f"state.day_rise[{idx}].seq", min_val=1
            )
            dr_day = validate_strict_int(
                item["new_day"],
                f"state.day_rise[{idx}].new_day",
                min_val=1,
                max_val=MAX_INT64,
            )
            if dr_day > highest_day:
                raise validation_failed(
                    f"state.day_rise[{idx}].new_day exceeds highest_accepted_day"
                )
            if dr_seq <= prev_dr_seq:
                raise validation_failed(
                    f"state.day_rise[{idx}].seq must be strictly increasing"
                )
            if dr_day <= prev_dr_day:
                raise validation_failed(
                    f"state.day_rise[{idx}].new_day must be strictly increasing"
                )
            prev_dr_seq = dr_seq
            prev_dr_day = dr_day
            day_rise_rows.append((dr_seq, dr_day))

        if day_rise_rows:
            if day_rise_rows[0][1] <= min_known_day:
                raise validation_failed(
                    "state.day_rise entries must have new_day > state.min_known_day"
                )
            if day_rise_rows[-1][1] != highest_day:
                raise validation_failed(
                    "Final state.day_rise.new_day must equal state.highest_accepted_day"
                )
        elif highest_day != min_known_day:
            raise validation_failed(
                "Empty state.day_rise requires highest_accepted_day == min_known_day"
            )

    pv_cache: dict[tuple[str, str], ParsedVersion] = {}

    def _parse_ver_cached(eco: str, value: Any, field: str) -> ParsedVersion:
        if type(value) is str:
            hit = pv_cache.get((eco, value))
            if hit is not None:
                return hit
            pv = parse_version(eco, value, field)
            pv_cache[(eco, value)] = pv
            return pv
        return parse_version(eco, value, field)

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
        cid = validate_nonempty_str(
            item["caller_id"], f"state.callers[{idx}].caller_id"
        )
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
            or min_as_of_day != 0
            or min_known_day != 0
            or min_scan_day != 0
            or next_seq != 0
            or bool(day_rise_rows)
            or bool(team_ids)
            or bool(used_tokens_set)
            or state["deployments"] != []
            or state["releases"] != []
            or state["advisories"] != []
            or state["deployment_packages"] != []
            or state["exposures"] != []
            or (has_v2_fields and state["freezes"] != [])
            or state["plans"] != []
            or state["idempotency_keys"] != []
            or (
                has_v3_fields
                and (
                    state["deployment_history"] != []
                    or state["deployment_scans"] != []
                    or state["exposure_log"] != []
                )
            )
            or (
                is_v4
                and (
                    state["advisory_revisions"] != []
                    or state["acceptances"] != []
                )
            )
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
    # dep_id -> (criticality, windows_list, last_scan_day)
    dep_meta: dict[str, tuple[int, list[int], int | None]] = {}
    deployment_rows: list[tuple[str, str, int, str, int | None]] = []
    for idx, item in enumerate(raw_deployments):
        if type(item) is not dict:
            raise validation_failed(f"state.deployments[{idx}] must be an object")
        require_exact_keys(item, DEPLOYMENT_KEYS, context=f"state.deployments[{idx}]")
        dep_id = validate_id(
            item["deployment_id"], f"state.deployments[{idx}].deployment_id"
        )
        if dep_id in dep_meta:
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
        dep_meta[dep_id] = (criticality, windows, last_scan)
        deployment_rows.append(
            (dep_id, dep_team, criticality, json.dumps(windows), last_scan)
        )

    # 5. Releases
    raw_releases = state["releases"]
    if type(raw_releases) is not list:
        raise validation_failed("state.releases must be a list")
    # (eco, pkg, canon_key) -> release seq
    release_seq_map: dict[tuple[str, str, str], int] = {}
    release_rows: list[
        tuple[str, str, str, str, int, int, int | None, int | None, str]
    ] = []
    rel_keys = (
        RELEASE_KEYS_V4
        if is_v4
        else (
            RELEASE_KEYS_V3
            if has_v3_fields
            else (RELEASE_KEYS_V2 if has_v2_fields else RELEASE_KEYS_V1)
        )
    )
    for idx, item in enumerate(raw_releases):
        if type(item) is not dict:
            raise validation_failed(f"state.releases[{idx}] must be an object")
        require_exact_keys(item, rel_keys, context=f"state.releases[{idx}]")
        eco = (
            validate_ecosystem(item["ecosystem"], f"state.releases[{idx}].ecosystem")
            if has_v2_fields
            else "plain"
        )
        pkg = validate_package(item["package"], f"state.releases[{idx}].package")
        pv = _parse_ver_cached(eco, item["version"], f"state.releases[{idx}].version")
        day = validate_day(item["day"], f"state.releases[{idx}].day")
        if day > highest_day:
            raise validation_failed(
                f"state.releases[{idx}].day exceeds highest_accepted_day"
            )
        rseq = (
            _validate_seq(item["seq"], f"state.releases[{idx}].seq")
            if is_v4
            else 0
        )
        if has_v2_fields:
            raw_yank = item["yanked_day"]
            if raw_yank is None:
                yanked_day: int | None = None
                yanked_seq: int | None = None
                if is_v4 and item["yanked_seq"] is not None:
                    raise validation_failed(
                        f"state.releases[{idx}].yanked_seq must be null when yanked_day is null"
                    )
            else:
                yanked_day = validate_day(
                    raw_yank, f"state.releases[{idx}].yanked_day"
                )
                if yanked_day < day or yanked_day > highest_day:
                    raise validation_failed(
                        f"state.releases[{idx}].yanked_day out of valid range"
                    )
                if is_v4:
                    if item["yanked_seq"] is None:
                        raise validation_failed(
                            f"state.releases[{idx}].yanked_seq must be set when yanked_day is set"
                        )
                    yanked_seq = _validate_seq(
                        item["yanked_seq"], f"state.releases[{idx}].yanked_seq"
                    )
                    if yanked_seq < rseq:
                        raise validation_failed(
                            f"state.releases[{idx}].yanked_seq cannot precede release seq"
                        )
                else:
                    yanked_seq = 0
        else:
            yanked_day = None
            yanked_seq = None

        if has_v3_fields:
            reqs = validate_requires(
                eco, pkg, item["requires"], f"state.releases[{idx}].requires"
            )
            req_json = (
                "[]"
                if not reqs
                else json.dumps(reqs, separators=(",", ":"), ensure_ascii=False)
            )
        else:
            req_json = "[]"
        rkey = (eco, pkg, pv.canon_key)
        if rkey in release_seq_map:
            raise validation_failed(f"Duplicate release ({eco}, {pkg}, {pv.text})")
        release_seq_map[rkey] = rseq
        release_rows.append(
            (eco, pkg, pv.canon_key, pv.text, day, rseq, yanked_day, yanked_seq, req_json)
        )

    # 6. Advisories
    raw_advisories = state["advisories"]
    if type(raw_advisories) is not list:
        raise validation_failed("state.advisories must be a list")
    # adv_id -> (eco, pkg, severity, published_day, published_seq, raw_ranges,
    #            parsed_ranges, exploited_req_day, exploited_seq, amended_day, withdrawn_day)
    advisory_meta: dict[
        str,
        tuple[
            str,
            str,
            int,
            int,
            int,
            list[dict[str, str | None]],
            list[ParsedRange],
            int | None,
            int | None,
            int | None,
            int | None,
        ],
    ] = {}
    advisories_by_ep: dict[tuple[str, str], list[tuple[str, list[ParsedRange]]]] = {}
    advisory_rows: list[
        tuple[
            str,
            str,
            str,
            str,
            int,
            int,
            int,
            int,
            int | None,
            int | None,
            int | None,
            int | None,
            int | None,
        ]
    ] = []
    adv_keys = (
        ADVISORY_KEYS_V4
        if is_v4
        else (ADVISORY_KEYS_V2 if has_v2_fields else ADVISORY_KEYS_V1)
    )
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
            if has_v2_fields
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
        pub_seq = (
            _validate_seq(
                item["published_seq"], f"state.advisories[{idx}].published_seq"
            )
            if is_v4
            else 0
        )

        raw_exp = item["exploited_day"]
        if raw_exp is None:
            exp_day: int | None = None
            exp_seq: int | None = None
            exp_req_day: int | None = None
            if is_v4 and (
                item["exploited_seq"] is not None
                or item["exploited_req_day"] is not None
            ):
                raise validation_failed(
                    f"state.advisories[{idx}] exploited_seq/exploited_req_day must be null when exploited_day is null"
                )
        else:
            exp_day = validate_day(
                raw_exp, f"state.advisories[{idx}].exploited_day"
            )
            if exp_day < pub_day or exp_day > highest_day:
                raise validation_failed(
                    f"state.advisories[{idx}].exploited_day out of valid range"
                )
            if is_v4:
                if (
                    item["exploited_seq"] is None
                    or item["exploited_req_day"] is None
                ):
                    raise validation_failed(
                        f"state.advisories[{idx}] exploited_seq and exploited_req_day must be set when exploited_day is set"
                    )
                exp_seq = _validate_seq(
                    item["exploited_seq"], f"state.advisories[{idx}].exploited_seq"
                )
                exp_req_day = validate_day(
                    item["exploited_req_day"],
                    f"state.advisories[{idx}].exploited_req_day",
                )
                if exp_req_day < exp_day or exp_req_day > highest_day:
                    raise validation_failed(
                        f"state.advisories[{idx}].exploited_req_day out of valid range"
                    )
                if exp_seq < pub_seq:
                    raise validation_failed(
                        f"state.advisories[{idx}].exploited_seq cannot precede published_seq"
                    )
            else:
                exp_seq = 0
                exp_req_day = exp_day

        if is_v4:
            raw_amend = item["amended_day"]
            if raw_amend is None:
                amended_day: int | None = None
            else:
                amended_day = validate_day(
                    raw_amend, f"state.advisories[{idx}].amended_day"
                )
                if amended_day < pub_day or amended_day > highest_day:
                    raise validation_failed(
                        f"state.advisories[{idx}].amended_day out of valid range"
                    )

            raw_withdraw = item["withdrawn_day"]
            if raw_withdraw is None:
                withdrawn_day: int | None = None
            else:
                withdrawn_day = validate_day(
                    raw_withdraw, f"state.advisories[{idx}].withdrawn_day"
                )
                if withdrawn_day < pub_day or withdrawn_day > highest_day:
                    raise validation_failed(
                        f"state.advisories[{idx}].withdrawn_day out of valid range"
                    )
                if amended_day is not None and amended_day > withdrawn_day:
                    raise validation_failed(
                        f"state.advisories[{idx}].amended_day cannot exceed withdrawn_day"
                    )
                if exp_req_day is not None and exp_req_day > withdrawn_day:
                    raise validation_failed(
                        f"state.advisories[{idx}].exploited_req_day cannot exceed withdrawn_day"
                    )
        else:
            amended_day = None
            withdrawn_day = None

        ranges_json = json.dumps(raw_ranges, separators=(",", ":"), ensure_ascii=False)
        advisory_meta[adv_id] = (
            eco,
            pkg,
            severity,
            pub_day,
            pub_seq,
            raw_ranges,
            parsed_ranges,
            exp_req_day,
            exp_seq,
            amended_day,
            withdrawn_day,
        )
        if withdrawn_day is None:
            advisories_by_ep.setdefault((eco, pkg), []).append((adv_id, parsed_ranges))
        advisory_rows.append(
            (
                adv_id,
                eco,
                pkg,
                ranges_json,
                severity,
                likelihood,
                pub_day,
                pub_seq,
                exp_day,
                exp_seq,
                exp_req_day,
                amended_day,
                withdrawn_day,
            )
        )

    # 6b. Advisory revisions (v4 validated; v3/v2/v1 synthesized as 'publish' seq=0)
    advisory_rev_rows: list[tuple[str, str, int, int, str, int]] = []
    # adv_id -> (withdraw_day, withdraw_seq) for withdrawn advisories
    withdraw_moment: dict[str, tuple[int, int]] = {}
    if is_v4:
        raw_revs = state["advisory_revisions"]
        if type(raw_revs) is not list:
            raise validation_failed("state.advisory_revisions must be a list")
        revs_by_adv: dict[
            str,
            list[tuple[str, int, int, list[dict[str, str | None]], str, int]],
        ] = {}
        for idx, item in enumerate(raw_revs):
            if type(item) is not dict:
                raise validation_failed(
                    f"state.advisory_revisions[{idx}] must be an object"
                )
            require_exact_keys(
                item, ADVISORY_REV_KEYS_V4, context=f"state.advisory_revisions[{idx}]"
            )
            adv_id = validate_id(
                item["advisory_id"], f"state.advisory_revisions[{idx}].advisory_id"
            )
            if adv_id not in advisory_meta:
                raise validation_failed(
                    f"state.advisory_revisions[{idx}].advisory_id '{adv_id}' is unknown"
                )
            kind = item["kind"]
            if type(kind) is not str or kind not in ("publish", "amend", "withdraw"):
                raise validation_failed(
                    f"state.advisory_revisions[{idx}].kind must be publish, amend, or withdraw"
                )
            rday = validate_day(
                item["day"], f"state.advisory_revisions[{idx}].day"
            )
            if rday > highest_day:
                raise validation_failed(
                    f"state.advisory_revisions[{idx}].day exceeds highest_accepted_day"
                )
            rseq = _validate_seq(
                item["seq"], f"state.advisory_revisions[{idx}].seq"
            )
            adv_eco = advisory_meta[adv_id][0]
            raw_r, _parsed_r = validate_ranges(
                adv_eco, item["ranges"], f"state.advisory_revisions[{idx}].ranges"
            )
            rsev = validate_strict_int(
                item["severity"],
                f"state.advisory_revisions[{idx}].severity",
                min_val=0,
                max_val=100,
            )
            rjson = json.dumps(raw_r, separators=(",", ":"), ensure_ascii=False)
            revs_by_adv.setdefault(adv_id, []).append(
                (kind, rday, rseq, raw_r, rjson, rsev)
            )
            advisory_rev_rows.append((adv_id, kind, rday, rseq, rjson, rsev))

        for adv_id, meta_t in advisory_meta.items():
            (
                _eco,
                _pkg,
                adv_sev,
                adv_pub_day,
                adv_pub_seq,
                adv_raw_ranges,
                _adv_parsed,
                adv_exp_req_day,
                adv_exp_seq,
                adv_amended_day,
                adv_withdrawn_day,
            ) = meta_t
            rlist = revs_by_adv.get(adv_id)
            if not rlist:
                raise validation_failed(
                    f"Advisory '{adv_id}' is missing advisory_revisions entries"
                )
            # First revision must be 'publish' matching published_day & published_seq.
            k0, d0, s0, _rr0, _rj0, _sev0 = rlist[0]
            if k0 != "publish" or d0 != adv_pub_day or s0 != adv_pub_seq:
                raise validation_failed(
                    f"First revision for advisory '{adv_id}' must match publish metadata"
                )
            last_amend_day: int | None = None
            withdrew_at: tuple[int, int] | None = None
            for r_idx in range(1, len(rlist)):
                prev_k, prev_d, prev_s, prev_rr, _prev_rj, prev_sev = rlist[r_idx - 1]
                cur_k, cur_d, cur_s, cur_rr, _cur_rj, cur_sev = rlist[r_idx]
                if prev_k == "withdraw":
                    raise validation_failed(
                        f"Advisory '{adv_id}' cannot have revisions after withdrawal"
                    )
                if cur_k == "publish":
                    raise validation_failed(
                        f"Advisory '{adv_id}' has duplicate publish revision"
                    )
                if cur_d < prev_d or cur_s <= prev_s:
                    raise validation_failed(
                        f"Revisions for advisory '{adv_id}' must be strictly ordered in (day, seq)"
                    )
                if cur_k == "amend":
                    last_amend_day = cur_d
                else:
                    # withdraw preserves the advisory's current ranges & severity
                    if cur_rr != prev_rr or cur_sev != prev_sev:
                        raise validation_failed(
                            f"Withdrawal revision for '{adv_id}' must preserve ranges and severity"
                        )
                    withdrew_at = (cur_d, cur_s)

            if last_amend_day != adv_amended_day:
                raise validation_failed(
                    f"Advisory '{adv_id}' amended_day does not match advisory_revisions"
                )
            if withdrew_at is None:
                if adv_withdrawn_day is not None:
                    raise validation_failed(
                        f"Advisory '{adv_id}' has withdrawn_day without withdraw revision"
                    )
            else:
                if adv_withdrawn_day != withdrew_at[0]:
                    raise validation_failed(
                        f"Advisory '{adv_id}' withdrawn_day does not match withdraw revision"
                    )
                withdraw_moment[adv_id] = withdrew_at
                if adv_exp_req_day is not None and adv_exp_seq is not None:
                    if (adv_exp_req_day, adv_exp_seq) >= withdrew_at:
                        raise validation_failed(
                            f"Advisory '{adv_id}' exploited event cannot occur at or after withdrawal"
                        )

            final_rr = rlist[-1][3]
            final_sev = rlist[-1][5]
            if final_rr != adv_raw_ranges or final_sev != adv_sev:
                raise validation_failed(
                    f"Final advisory_revisions entry for '{adv_id}' does not match advisories table"
                )
    else:
        for row in advisory_rows:
            # (adv_id, eco, pkg, ranges_json, severity, likelihood, pub_day, pub_seq, ...)
            advisory_rev_rows.append(
                (row[0], "publish", row[6], 0, row[3], row[4])
            )

    # 7. Deployment packages
    raw_dep_pkgs = state["deployment_packages"]
    if type(raw_dep_pkgs) is not list:
        raise validation_failed("state.deployment_packages must be a list")
    dep_pkg_seen: set[tuple[str, str, str]] = set()
    dep_pkg_rows: list[tuple[str, str, str, str, str]] = []
    dep_live_pkgs: dict[str, dict[tuple[str, str], tuple[str, str]]] = {
        dep_id: {} for dep_id in dep_meta
    }
    expected_exposures: set[tuple[str, str]] = set()
    dp_keys = DEP_PKG_KEYS_V2 if has_v2_fields else DEP_PKG_KEYS_V1
    for idx, item in enumerate(raw_dep_pkgs):
        if type(item) is not dict:
            raise validation_failed(
                f"state.deployment_packages[{idx}] must be an object"
            )
        require_exact_keys(
            item, dp_keys, context=f"state.deployment_packages[{idx}]"
        )
        dep_id = validate_id(
            item["deployment_id"], f"state.deployment_packages[{idx}].deployment_id"
        )
        if dep_id not in dep_meta:
            raise validation_failed(
                f"state.deployment_packages[{idx}].deployment_id '{dep_id}' is unknown"
            )
        if dep_meta[dep_id][2] is None:
            raise validation_failed(
                f"Deployment '{dep_id}' has packages without last_scan_day"
            )
        eco = (
            validate_ecosystem(
                item["ecosystem"], f"state.deployment_packages[{idx}].ecosystem"
            )
            if has_v2_fields
            else "plain"
        )
        pkg = validate_package(
            item["package"], f"state.deployment_packages[{idx}].package"
        )
        pv = _parse_ver_cached(
            eco, item["version"], f"state.deployment_packages[{idx}].version"
        )
        dp_key = (dep_id, eco, pkg)
        if dp_key in dep_pkg_seen:
            raise validation_failed(
                f"Duplicate deployment_package ({dep_id}, {eco}, {pkg})"
            )
        if (eco, pkg, pv.canon_key) not in release_seq_map:
            raise validation_failed(
                f"state.deployment_packages[{idx}] references unreleased ({eco}, {pkg}, {pv.text})"
            )
        dep_pkg_seen.add(dp_key)
        dep_pkg_rows.append((dep_id, eco, pkg, pv.text, pv.canon_key))
        dep_live_pkgs[dep_id][(eco, pkg)] = (pv.text, pv.canon_key)

        pkg_advs = advisories_by_ep.get((eco, pkg))
        if pkg_advs:
            for adv_id, parsed_ranges in pkg_advs:
                if version_in_ranges(eco, pv, parsed_ranges):
                    expected_exposures.add((dep_id, adv_id))

    # 8. Exposures (exact Rule 2; v3/v2/v1 also validate Rule 5 static fix_by)
    raw_exposures = state["exposures"]
    if type(raw_exposures) is not list:
        raise validation_failed("state.exposures must be a list")
    imported_exposures: set[tuple[str, str]] = set()
    # (dep_id, adv_id) -> (eco, pkg, opened_day, opened_seq)
    live_exp_map: dict[tuple[str, str], tuple[str, str, int, int]] = {}
    exposure_rows: list[tuple[str, str, str, str, int, int]] = []
    exp_keys = (
        EXPOSURE_KEYS_V4
        if is_v4
        else (EXPOSURE_KEYS_V2 if has_v2_fields else EXPOSURE_KEYS_V1)
    )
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
        if dep_id not in dep_meta:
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
        adv_eco, adv_pkg, adv_sev, adv_pub_day = advisory_meta[adv_id][:4]
        if advisory_meta[adv_id][10] is not None:
            raise validation_failed(
                f"state.exposures[{idx}] references withdrawn advisory '{adv_id}'"
            )
        eco = (
            validate_ecosystem(item["ecosystem"], f"state.exposures[{idx}].ecosystem")
            if has_v2_fields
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
        if is_v4:
            opened_seq = _validate_seq(
                item["opened_seq"], f"state.exposures[{idx}].opened_seq"
            )
        else:
            opened_seq = 0
            raw_fix_by = item["fix_by"]
            if type(raw_fix_by) is not int:
                raise validation_failed(
                    f"state.exposures[{idx}].fix_by must be an integer"
                )
            expected_fix_by = opened_day + sla_days_for_severity(adv_sev)
            if raw_fix_by != expected_fix_by:
                raise validation_failed(
                    f"state.exposures[{idx}].fix_by does not match opened_day + SLA"
                )
        imported_exposures.add(exp_key)
        live_exp_map[exp_key] = (eco, pkg, opened_day, opened_seq)
        exposure_rows.append((dep_id, adv_id, eco, pkg, opened_day, opened_seq))

    if imported_exposures != expected_exposures:
        raise validation_failed(
            "Imported exposures do not match Rule 2 (deployment_packages vs advisories)"
        )

    # 9. Freezes (v4/v3/v2; empty for v1 migration)
    freeze_rows: list[tuple[str, int, int, int]] = []
    if has_v2_fields:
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
            if f_dep not in dep_meta:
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

    # 9b. Acceptances (v4 only; empty for v3/v2/v1)
    acceptance_rows: list[tuple[str, str, int, int, int]] = []
    if is_v4:
        raw_acc = state["acceptances"]
        if type(raw_acc) is not list:
            raise validation_failed("state.acceptances must be a list")
        for idx, item in enumerate(raw_acc):
            if type(item) is not dict:
                raise validation_failed(f"state.acceptances[{idx}] must be an object")
            require_exact_keys(
                item, ACCEPTANCE_KEYS_V4, context=f"state.acceptances[{idx}]"
            )
            a_dep = validate_id(
                item["deployment_id"], f"state.acceptances[{idx}].deployment_id"
            )
            if a_dep not in dep_meta:
                raise validation_failed(
                    f"state.acceptances[{idx}].deployment_id '{a_dep}' is unknown"
                )
            a_adv = validate_id(
                item["advisory_id"], f"state.acceptances[{idx}].advisory_id"
            )
            if a_adv not in advisory_meta:
                raise validation_failed(
                    f"state.acceptances[{idx}].advisory_id '{a_adv}' is unknown"
                )
            a_from = validate_day(item["from"], f"state.acceptances[{idx}].from")
            a_until = validate_day(item["until"], f"state.acceptances[{idx}].until")
            if a_from > highest_day:
                raise validation_failed(
                    f"state.acceptances[{idx}].from exceeds highest_accepted_day"
                )
            if a_from < advisory_meta[a_adv][3]:
                raise validation_failed(
                    f"state.acceptances[{idx}].from precedes advisory published_day"
                )
            if a_until < a_from:
                raise validation_failed(
                    f"state.acceptances[{idx}].until must be at least from"
                )
            a_seq = _validate_seq(
                item["seq"], f"state.acceptances[{idx}].seq", min_val=1
            )
            if a_seq <= advisory_meta[a_adv][4]:
                raise validation_failed(
                    f"state.acceptances[{idx}].seq must exceed advisory published_seq"
                )
            if a_adv in withdraw_moment and (a_from, a_seq) >= withdraw_moment[a_adv]:
                raise validation_failed(
                    f"state.acceptances[{idx}] cannot occur at or after advisory withdrawal"
                )
            acceptance_rows.append((a_dep, a_adv, a_from, a_until, a_seq))

    # 10. Plans (shared-slot counting!)
    raw_plans = state["plans"]
    if type(raw_plans) is not list:
        raise validation_failed("state.plans must be a list")
    plan_days: set[int] = set()
    plan_rows: list[tuple[int, int, str]] = []
    up_keys = PLAN_UPGRADE_KEYS_V2 if has_v2_fields else PLAN_UPGRADE_KEYS_V1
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
            if u_dep not in dep_meta:
                raise validation_failed(
                    f"state.plans[{idx}].upgrades[{uidx}].deployment_id '{u_dep}' is unknown"
                )
            u_eco = (
                validate_ecosystem(
                    up["ecosystem"], f"state.plans[{idx}].upgrades[{uidx}].ecosystem"
                )
                if has_v2_fields
                else "plain"
            )
            u_pkg = validate_package(
                up["package"], f"state.plans[{idx}].upgrades[{uidx}].package"
            )
            u_pv = _parse_ver_cached(
                u_eco, up["version"], f"state.plans[{idx}].upgrades[{uidx}].version"
            )
            if (u_eco, u_pkg, u_pv.canon_key) not in release_seq_map:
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

    # 11. Idempotency keys (preserved byte-for-byte verbatim for v4, v3, v2, and v1!)
    raw_idems = state["idempotency_keys"]
    if type(raw_idems) is not list:
        raise validation_failed("state.idempotency_keys must be a list")
    idem_seen: set[tuple[str, str]] = set()
    idem_rows: list[tuple[str, str, str, str, str, int, str]] = []
    for idx, item in enumerate(raw_idems):
        if type(item) is not dict:
            raise validation_failed(
                f"state.idempotency_keys[{idx}] must be an object"
            )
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

    # 12. Historical tables (v4 sequenced; v3 mapped to seq=0; v2/v1 rebuilt after insert)
    dep_history_rows: list[tuple[str, int, int, int, str]] = []
    dep_scan_rows: list[tuple[str, int, int, str]] = []
    exposure_log_rows: list[
        tuple[str, str, str, str, int, int, int | None, int | None]
    ] = []

    if has_v3_fields:
        # 12a. deployment_history
        raw_dh = state["deployment_history"]
        if type(raw_dh) is not list:
            raise validation_failed("state.deployment_history must be a list")
        dh_keys = DEP_HISTORY_KEYS_V4 if is_v4 else DEP_HISTORY_KEYS_V3
        dh_min_day: dict[str, int] = {}
        # dep_id -> (day, seq, idx, criticality, windows)
        dh_latest: dict[str, tuple[int, int, int, int, list[int]]] = {}
        for idx, item in enumerate(raw_dh):
            if type(item) is not dict:
                raise validation_failed(
                    f"state.deployment_history[{idx}] must be an object"
                )
            require_exact_keys(
                item, dh_keys, context=f"state.deployment_history[{idx}]"
            )
            dep_id = validate_id(
                item["deployment_id"],
                f"state.deployment_history[{idx}].deployment_id",
            )
            if dep_id not in dep_meta:
                raise validation_failed(
                    f"state.deployment_history[{idx}].deployment_id '{dep_id}' is unknown"
                )
            hday = validate_day(item["day"], f"state.deployment_history[{idx}].day")
            if hday > highest_day:
                raise validation_failed(
                    f"state.deployment_history[{idx}].day exceeds highest_accepted_day"
                )
            hseq = (
                _validate_seq(item["seq"], f"state.deployment_history[{idx}].seq")
                if is_v4
                else 0
            )
            crit = validate_criticality(
                item["criticality"], f"state.deployment_history[{idx}].criticality"
            )
            wins = validate_windows(
                item["windows"], f"state.deployment_history[{idx}].windows"
            )
            dep_history_rows.append((dep_id, hday, hseq, crit, json.dumps(wins)))
            if dep_id not in dh_min_day or hday < dh_min_day[dep_id]:
                dh_min_day[dep_id] = hday
            prev = dh_latest.get(dep_id)
            if prev is None or (hday, hseq, idx) > (prev[0], prev[1], prev[2]):
                dh_latest[dep_id] = (hday, hseq, idx, crit, wins)

        for dep_id, (dep_crit, dep_wins, _dep_lsd) in dep_meta.items():
            if dep_id not in dh_latest:
                raise validation_failed(
                    f"Deployment '{dep_id}' is missing deployment_history entries"
                )
            if dh_min_day[dep_id] > min_as_of_day:
                raise validation_failed(
                    f"Deployment '{dep_id}' has no deployment_history at or before min_as_of_day"
                )
            _ld, _ls, _li, l_crit, l_wins = dh_latest[dep_id]
            if l_crit != dep_crit or l_wins != dep_wins:
                raise validation_failed(
                    f"Latest deployment_history for '{dep_id}' does not match deployments table"
                )

        # 12b. deployment_scans
        raw_ds = state["deployment_scans"]
        if type(raw_ds) is not list:
            raise validation_failed("state.deployment_scans must be a list")
        ds_keys = DEP_SCAN_KEYS_V4 if is_v4 else DEP_SCAN_KEYS_V3
        # dep_id -> (day, seq, idx, pkg_map)
        ds_latest: dict[
            str, tuple[int, int, int, dict[tuple[str, str], tuple[str, str]]]
        ] = {}
        for idx, item in enumerate(raw_ds):
            if type(item) is not dict:
                raise validation_failed(
                    f"state.deployment_scans[{idx}] must be an object"
                )
            require_exact_keys(
                item, ds_keys, context=f"state.deployment_scans[{idx}]"
            )
            dep_id = validate_id(
                item["deployment_id"], f"state.deployment_scans[{idx}].deployment_id"
            )
            if dep_id not in dep_meta:
                raise validation_failed(
                    f"state.deployment_scans[{idx}].deployment_id '{dep_id}' is unknown"
                )
            sday = validate_day(item["day"], f"state.deployment_scans[{idx}].day")
            if sday > highest_day:
                raise validation_failed(
                    f"state.deployment_scans[{idx}].day exceeds highest_accepted_day"
                )
            sseq = (
                _validate_seq(item["seq"], f"state.deployment_scans[{idx}].seq")
                if is_v4
                else 0
            )
            raw_pkgs = item["packages"]
            if type(raw_pkgs) is not list:
                raise validation_failed(
                    f"state.deployment_scans[{idx}].packages must be a list"
                )
            scan_pkg_map: dict[tuple[str, str], tuple[str, str]] = {}
            scan_tuples: list[tuple[str, str, str, str]] = []
            for pidx, pitem in enumerate(raw_pkgs):
                if type(pitem) is not dict:
                    raise validation_failed(
                        f"state.deployment_scans[{idx}].packages[{pidx}] must be an object"
                    )
                require_exact_keys(
                    pitem,
                    DEP_SCAN_PKG_KEYS_V3,
                    context=f"state.deployment_scans[{idx}].packages[{pidx}]",
                )
                eco = validate_ecosystem(
                    pitem["ecosystem"],
                    f"state.deployment_scans[{idx}].packages[{pidx}].ecosystem",
                )
                pkg = validate_package(
                    pitem["package"],
                    f"state.deployment_scans[{idx}].packages[{pidx}].package",
                )
                pv = _parse_ver_cached(
                    eco,
                    pitem["version"],
                    f"state.deployment_scans[{idx}].packages[{pidx}].version",
                )
                ep = (eco, pkg)
                if ep in scan_pkg_map:
                    raise validation_failed(
                        f"Duplicate package ({eco}, {pkg}) in state.deployment_scans[{idx}]"
                    )
                rkey = (eco, pkg, pv.canon_key)
                if rkey not in release_seq_map:
                    raise validation_failed(
                        f"state.deployment_scans[{idx}].packages[{pidx}] references unreleased ({eco}, {pkg}, {pv.text})"
                    )
                if is_v4 and release_seq_map[rkey] > sseq:
                    raise validation_failed(
                        f"state.deployment_scans[{idx}].packages[{pidx}] references release accepted after scan seq"
                    )
                scan_pkg_map[ep] = (pv.text, pv.canon_key)
                scan_tuples.append((eco, pkg, pv.text, pv.canon_key))
            scan_tuples.sort(key=lambda t: (t[0], t[1]))
            pkgs_json = json.dumps(
                [[e, p, v, ck] for e, p, v, ck in scan_tuples],
                separators=(",", ":"),
                ensure_ascii=False,
            )
            dep_scan_rows.append((dep_id, sday, sseq, pkgs_json))
            prev_s = ds_latest.get(dep_id)
            if prev_s is None or (sday, sseq, idx) > (prev_s[0], prev_s[1], prev_s[2]):
                ds_latest[dep_id] = (sday, sseq, idx, scan_pkg_map)

        for dep_id, (_dep_crit, _dep_wins, dep_lsd) in dep_meta.items():
            if dep_lsd is None:
                if dep_id in ds_latest:
                    raise validation_failed(
                        f"Deployment '{dep_id}' has deployment_scans despite null last_scan_day"
                    )
            else:
                if dep_id not in ds_latest:
                    raise validation_failed(
                        f"Deployment '{dep_id}' has last_scan_day={dep_lsd} but no deployment_scans"
                    )
                latest_day, _lseq, _lidx, latest_pkgs = ds_latest[dep_id]
                if latest_day != dep_lsd:
                    raise validation_failed(
                        f"Latest deployment_scans day ({latest_day}) for '{dep_id}' != last_scan_day ({dep_lsd})"
                    )
                if latest_pkgs != dep_live_pkgs[dep_id]:
                    raise validation_failed(
                        f"Latest deployment_scans packages for '{dep_id}' do not match deployment_packages"
                    )

        # 12c. exposure_log
        raw_el = state["exposure_log"]
        if type(raw_el) is not list:
            raise validation_failed("state.exposure_log must be a list")
        el_keys = EXPOSURE_LOG_KEYS_V4 if is_v4 else EXPOSURE_LOG_KEYS_V3
        log_open_map: dict[tuple[str, str], tuple[str, str, int, int]] = {}
        # (dep_id, adv_id) -> last closed (day, seq) or None if currently open
        log_lifecycle: dict[tuple[str, str], tuple[int, int] | None] = {}
        for idx, item in enumerate(raw_el):
            if type(item) is not dict:
                raise validation_failed(
                    f"state.exposure_log[{idx}] must be an object"
                )
            require_exact_keys(
                item, el_keys, context=f"state.exposure_log[{idx}]"
            )
            dep_id = validate_id(
                item["deployment_id"], f"state.exposure_log[{idx}].deployment_id"
            )
            adv_id = validate_id(
                item["advisory_id"], f"state.exposure_log[{idx}].advisory_id"
            )
            if dep_id not in dep_meta:
                raise validation_failed(
                    f"state.exposure_log[{idx}].deployment_id '{dep_id}' is unknown"
                )
            if dep_meta[dep_id][2] is None:
                raise validation_failed(
                    f"state.exposure_log[{idx}] references unscanned deployment '{dep_id}'"
                )
            if adv_id not in advisory_meta:
                raise validation_failed(
                    f"state.exposure_log[{idx}].advisory_id '{adv_id}' is unknown"
                )
            adv_eco, adv_pkg, adv_sev, adv_pub_day = advisory_meta[adv_id][:4]
            eco = validate_ecosystem(
                item["ecosystem"], f"state.exposure_log[{idx}].ecosystem"
            )
            if eco != adv_eco:
                raise validation_failed(
                    f"state.exposure_log[{idx}].ecosystem '{eco}' does not match advisory ecosystem '{adv_eco}'"
                )
            pkg = validate_package(
                item["package"], f"state.exposure_log[{idx}].package"
            )
            if pkg != adv_pkg:
                raise validation_failed(
                    f"state.exposure_log[{idx}].package '{pkg}' does not match advisory package '{adv_pkg}'"
                )
            opened_day = validate_day(
                item["opened_day"], f"state.exposure_log[{idx}].opened_day"
            )
            if opened_day < adv_pub_day or opened_day > highest_day:
                raise validation_failed(
                    f"state.exposure_log[{idx}].opened_day out of valid range"
                )
            if is_v4:
                opened_seq = _validate_seq(
                    item["opened_seq"], f"state.exposure_log[{idx}].opened_seq"
                )
            else:
                opened_seq = 0
                raw_fix_by = item["fix_by"]
                if type(raw_fix_by) is not int:
                    raise validation_failed(
                        f"state.exposure_log[{idx}].fix_by must be an integer"
                    )
                if raw_fix_by != opened_day + sla_days_for_severity(adv_sev):
                    raise validation_failed(
                        f"state.exposure_log[{idx}].fix_by does not match opened_day + SLA"
                    )

            raw_closed = item["closed_day"]
            if raw_closed is None:
                closed_day: int | None = None
                closed_seq: int | None = None
                if is_v4 and item["closed_seq"] is not None:
                    raise validation_failed(
                        f"state.exposure_log[{idx}].closed_seq must be null when closed_day is null"
                    )
                if adv_id in withdraw_moment:
                    raise validation_failed(
                        f"state.exposure_log[{idx}] leaves withdrawn advisory '{adv_id}' open"
                    )
            else:
                closed_day = validate_day(
                    raw_closed, f"state.exposure_log[{idx}].closed_day"
                )
                if closed_day < opened_day or closed_day > highest_day:
                    raise validation_failed(
                        f"state.exposure_log[{idx}].closed_day out of valid range"
                    )
                if is_v4:
                    if item["closed_seq"] is None:
                        raise validation_failed(
                            f"state.exposure_log[{idx}].closed_seq must be set when closed_day is set"
                        )
                    closed_seq = _validate_seq(
                        item["closed_seq"], f"state.exposure_log[{idx}].closed_seq"
                    )
                    if (closed_day, closed_seq) < (opened_day, opened_seq):
                        raise validation_failed(
                            f"state.exposure_log[{idx}] closed moment precedes opened moment"
                        )
                else:
                    closed_seq = 0

            if is_v4 and adv_id in withdraw_moment:
                w_mom = withdraw_moment[adv_id]
                if (opened_day, opened_seq) >= w_mom:
                    raise validation_failed(
                        f"state.exposure_log[{idx}] opens at or after advisory withdrawal"
                    )
                assert closed_day is not None and closed_seq is not None
                if (closed_day, closed_seq) > w_mom:
                    raise validation_failed(
                        f"state.exposure_log[{idx}] closes after advisory withdrawal"
                    )

            ekey = (dep_id, adv_id)
            if ekey in log_lifecycle:
                prev_closed = log_lifecycle[ekey]
                if prev_closed is None:
                    raise validation_failed(
                        f"state.exposure_log[{idx}] opens ({dep_id}, {adv_id}) while an earlier entry is still open"
                    )
                if (opened_day, opened_seq) < prev_closed:
                    raise validation_failed(
                        f"state.exposure_log[{idx}] overlaps an earlier closed entry for ({dep_id}, {adv_id})"
                    )
            log_lifecycle[ekey] = (
                None
                if closed_day is None
                else (closed_day, 0 if closed_seq is None else closed_seq)
            )

            if closed_day is None:
                log_open_map[ekey] = (eco, pkg, opened_day, opened_seq)
            exposure_log_rows.append(
                (
                    dep_id,
                    adv_id,
                    eco,
                    pkg,
                    opened_day,
                    opened_seq,
                    closed_day,
                    closed_seq,
                )
            )

        if log_open_map != live_exp_map:
            raise validation_failed(
                "Open rows in state.exposure_log do not match state.exposures"
            )

    return {
        "highest_accepted_day": highest_day,
        "min_as_of_day": min_as_of_day,
        "min_known_day": min_known_day,
        "min_scan_day": min_scan_day,
        "next_seq": next_seq,
        "day_rise": day_rise_rows,
        "rebuild_history": not has_v3_fields,
        "teams": team_rows,
        "callers": caller_rows,
        "used_tokens": used_token_rows,
        "deployments": deployment_rows,
        "releases": release_rows,
        "advisories": advisory_rows,
        "advisory_revisions": advisory_rev_rows,
        "deployment_packages": dep_pkg_rows,
        "exposures": exposure_rows,
        "freezes": freeze_rows,
        "acceptances": acceptance_rows,
        "plans": plan_rows,
        "idempotency_keys": idem_rows,
        "deployment_history": dep_history_rows,
        "deployment_scans": dep_scan_rows,
        "exposure_log": exposure_log_rows,
    }


def apply_validated_import(
    conn: sqlite3.Connection, validated: dict[str, Any]
) -> None:
    """Atomically replace all Stage-4 DB state inside caller's BEGIN IMMEDIATE transaction."""
    conn.execute("DELETE FROM plans")
    conn.execute("DELETE FROM acceptances")
    conn.execute("DELETE FROM freezes")
    conn.execute("DELETE FROM exposure_log")
    conn.execute("DELETE FROM deployment_scans")
    conn.execute("DELETE FROM deployment_history")
    conn.execute("DELETE FROM exposures")
    conn.execute("DELETE FROM deployment_packages")
    conn.execute("DELETE FROM advisory_revisions")
    conn.execute("DELETE FROM advisories")
    conn.execute("DELETE FROM idempotency_keys")
    conn.execute("DELETE FROM releases")
    conn.execute("DELETE FROM deployments")
    conn.execute("DELETE FROM teams")
    conn.execute("DELETE FROM callers")
    conn.execute("DELETE FROM used_tokens")
    conn.execute("DELETE FROM day_rise")

    conn.execute(
        "INSERT INTO meta "
        "(id, highest_accepted_day, min_as_of_day, min_known_day, min_scan_day, next_seq) "
        "VALUES (1, ?, ?, ?, ?, ?) "
        "ON CONFLICT(id) DO UPDATE SET "
        "highest_accepted_day = excluded.highest_accepted_day, "
        "min_as_of_day = excluded.min_as_of_day, "
        "min_known_day = excluded.min_known_day, "
        "min_scan_day = excluded.min_scan_day, "
        "next_seq = excluded.next_seq",
        (
            validated["highest_accepted_day"],
            validated["min_as_of_day"],
            validated["min_known_day"],
            validated["min_scan_day"],
            validated["next_seq"],
        ),
    )

    if validated["day_rise"]:
        conn.executemany(
            "INSERT INTO day_rise (seq, new_day) VALUES (?, ?)",
            validated["day_rise"],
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
            "INSERT INTO releases "
            "(ecosystem, package, canon_key, version, day, seq, yanked_day, yanked_seq, requires_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            validated["releases"],
        )
    if validated["advisories"]:
        conn.executemany(
            "INSERT INTO advisories "
            "(advisory_id, ecosystem, package, ranges_json, severity, likelihood, "
            "published_day, published_seq, exploited_day, exploited_seq, "
            "exploited_req_day, amended_day, withdrawn_day) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            validated["advisories"],
        )
    if validated["advisory_revisions"]:
        conn.executemany(
            "INSERT INTO advisory_revisions "
            "(advisory_id, kind, day, seq, ranges_json, severity) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            validated["advisory_revisions"],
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
            "(deployment_id, advisory_id, ecosystem, package, opened_day, opened_seq) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            validated["exposures"],
        )
    if validated["freezes"]:
        conn.executemany(
            "INSERT INTO freezes (deployment_id, from_day, until_day, day) "
            "VALUES (?, ?, ?, ?)",
            validated["freezes"],
        )
    if validated["acceptances"]:
        conn.executemany(
            "INSERT INTO acceptances "
            "(deployment_id, advisory_id, from_day, until_day, seq) "
            "VALUES (?, ?, ?, ?, ?)",
            validated["acceptances"],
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
    if validated["deployment_history"]:
        conn.executemany(
            "INSERT INTO deployment_history "
            "(deployment_id, day, seq, criticality, windows_json) "
            "VALUES (?, ?, ?, ?, ?)",
            validated["deployment_history"],
        )
    if validated["deployment_scans"]:
        conn.executemany(
            "INSERT INTO deployment_scans (deployment_id, day, seq, packages_json) "
            "VALUES (?, ?, ?, ?)",
            validated["deployment_scans"],
        )
    if validated["exposure_log"]:
        conn.executemany(
            "INSERT INTO exposure_log "
            "(deployment_id, advisory_id, ecosystem, package, opened_day, opened_seq, "
            "closed_day, closed_seq) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            validated["exposure_log"],
        )
