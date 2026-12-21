"""Stage 4 business logic: (day, seq) temporal engine, revisions, late exploits/scans, dynamic fix_by."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from typing import Any, Callable

from .dashboard import DASHBOARD_BYTES
from .errors import (
    ApiError,
    conflict,
    forbidden,
    not_found,
    unauthenticated,
    validation_failed,
)
from . import history
from .planner import compute_plan
from .state_transfer import (
    apply_validated_import,
    export_snapshot_bytes,
    parse_and_validate_import,
)
from .store import Caller, ExposureStore, rebuild_history_from_current_state
from .validation import (
    canonical_json,
    parse_as_of_values,
    parse_deployment_query,
    parse_exposures_query,
    parse_json_object,
    parse_known_values,
    parse_stored_ranges,
    parse_summary_query,
    reject_extra_keys,
    require_exact_keys,
    require_keys_with_optional,
    sla_days_for_severity,
    validate_criticality,
    validate_day,
    validate_id,
    validate_idempotency_key,
    validate_nonempty_str,
    validate_optional_ecosystem,
    validate_package,
    validate_ranges,
    validate_requires,
    validate_strict_int,
    validate_windows,
)
from .versions import ParsedVersion, parse_version, version_in_ranges

RESET_TOP_KEYS = {"teams", "deployments", "feed_token", "scanner_token", "ops_token"}
RESET_TEAM_KEYS = {"team_id", "token"}
RESET_DEPLOYMENT_KEYS = {"deployment_id", "team_id", "criticality", "windows"}
TOKENS_ALLOWED_KEYS = {"day", "token", "role", "team_id"}
RELEASES_REQUIRED_KEYS = {"package", "version", "day"}
RELEASES_OPTIONAL_KEYS = {"ecosystem", "requires"}
ADVISORIES_REQUIRED_KEYS = {
    "advisory_id",
    "package",
    "ranges",
    "severity",
    "likelihood",
    "day",
}
ADVISORIES_OPTIONAL_KEYS = {"ecosystem"}
AMENDMENTS_ALLOWED_KEYS = {"day", "ranges", "severity"}
WITHDRAWAL_REQUIRED_KEYS = {"day"}
EXPLOITED_REQUIRED_KEYS = {"day"}
EXPLOITED_OPTIONAL_KEYS = {"since"}
SCANS_REQUIRED_KEYS = {"day", "packages"}
SCAN_PACKAGE_REQUIRED_KEYS = {"package", "version"}
SCAN_PACKAGE_OPTIONAL_KEYS = {"ecosystem"}
CHANGES_ALLOWED_KEYS = {"day", "criticality", "windows"}
YANKS_REQUIRED_KEYS = {"package", "version", "day"}
YANKS_OPTIONAL_KEYS = {"ecosystem"}
FREEZES_REQUIRED_KEYS = {"deployment_id", "from", "until", "day"}
ACCEPTANCES_REQUIRED_KEYS = {"deployment_id", "advisory_id", "until", "day"}
PLANS_REQUIRED_KEYS = {"day", "slots"}

LATE_SCAN_WINDOW_DAYS = 14


@dataclass(frozen=True)
class HttpResponse:
    status: int
    body: bytes | None = None
    content_type: str = "application/json; charset=utf-8"

    @staticmethod
    def json(status: int, payload: dict[str, Any]) -> HttpResponse:
        encoded = json.dumps(
            payload, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        return HttpResponse(status=status, body=encoded)

    @staticmethod
    def from_error(err: ApiError) -> HttpResponse:
        return HttpResponse(status=err.status, body=err.to_json().encode("utf-8"))


def _extract_bearer_token(auth_headers: list[str] | None) -> str:
    if not auth_headers or len(auth_headers) != 1:
        raise unauthenticated()
    header = auth_headers[0]
    if not header.startswith("Bearer "):
        raise unauthenticated()
    token = header[7:]
    if not token:
        raise unauthenticated()
    return token


class ExposureService:
    """Implements Stage 4 endpoints with strict §4 validation ordering."""

    def __init__(self, store: ExposureStore) -> None:
        self.store = store

    # --- Public / test endpoints (no auth) ---

    def handle_health(self) -> HttpResponse:
        return HttpResponse.json(200, {"status": "ok"})

    def handle_dashboard(self) -> HttpResponse:
        return HttpResponse(
            status=200,
            body=DASHBOARD_BYTES,
            content_type="text/html; charset=utf-8",
        )

    def handle_test_reset(self, raw_body: bytes) -> HttpResponse:
        obj = parse_json_object(raw_body)
        require_exact_keys(obj, RESET_TOP_KEYS, context="reset body")

        feed_token = validate_nonempty_str(obj["feed_token"], "feed_token")
        scanner_token = validate_nonempty_str(obj["scanner_token"], "scanner_token")
        ops_token = validate_nonempty_str(obj["ops_token"], "ops_token")

        used_tokens: set[str] = set()
        for field_name, tok in (
            ("feed_token", feed_token),
            ("scanner_token", scanner_token),
            ("ops_token", ops_token),
        ):
            if tok in used_tokens:
                raise validation_failed(f"Duplicate token in '{field_name}'")
            used_tokens.add(tok)

        raw_teams = obj["teams"]
        if type(raw_teams) is not list:
            raise validation_failed("Field 'teams' must be a list")

        teams: list[tuple[str, str]] = []
        team_ids: set[str] = set()
        for idx, item in enumerate(raw_teams):
            if type(item) is not dict:
                raise validation_failed(f"teams[{idx}] must be an object")
            require_exact_keys(item, RESET_TEAM_KEYS, context=f"teams[{idx}]")
            team_id = validate_id(item["team_id"], f"teams[{idx}].team_id")
            if team_id in team_ids:
                raise validation_failed(f"Duplicate team_id '{team_id}'")
            token = validate_nonempty_str(item["token"], f"teams[{idx}].token")
            if token in used_tokens:
                raise validation_failed(f"Duplicate token in teams[{idx}]")
            team_ids.add(team_id)
            used_tokens.add(token)
            teams.append((team_id, token))

        raw_deployments = obj["deployments"]
        if type(raw_deployments) is not list:
            raise validation_failed("Field 'deployments' must be a list")

        deployments: list[tuple[str, str, int, str]] = []
        deployment_ids: set[str] = set()
        for idx, item in enumerate(raw_deployments):
            if type(item) is not dict:
                raise validation_failed(f"deployments[{idx}] must be an object")
            require_exact_keys(
                item, RESET_DEPLOYMENT_KEYS, context=f"deployments[{idx}]"
            )
            dep_id = validate_id(
                item["deployment_id"], f"deployments[{idx}].deployment_id"
            )
            if dep_id in deployment_ids:
                raise validation_failed(f"Duplicate deployment_id '{dep_id}'")
            dep_team = validate_id(item["team_id"], f"deployments[{idx}].team_id")
            if dep_team not in team_ids:
                raise validation_failed(
                    f"deployments[{idx}].team_id '{dep_team}' is not in teams"
                )
            criticality = validate_criticality(
                item["criticality"], f"deployments[{idx}].criticality"
            )
            windows = validate_windows(item["windows"], f"deployments[{idx}].windows")
            deployment_ids.add(dep_id)
            deployments.append((dep_id, dep_team, criticality, json.dumps(windows)))

        with self.store.write_transaction() as conn:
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
                "VALUES (1, 0, 0, 0, 0, 0) "
                "ON CONFLICT(id) DO UPDATE SET "
                "highest_accepted_day = 0, min_as_of_day = 0, "
                "min_known_day = 0, min_scan_day = 0, next_seq = 0"
            )

            conn.executemany(
                "INSERT INTO teams (team_id) VALUES (?)",
                [(tid,) for tid, _ in teams],
            )
            conn.executemany(
                "INSERT INTO deployments (deployment_id, team_id, criticality, windows_json, last_scan_day) "
                "VALUES (?, ?, ?, ?, NULL)",
                deployments,
            )
            conn.executemany(
                "INSERT INTO deployment_history "
                "(deployment_id, day, seq, criticality, windows_json) VALUES (?, 0, 0, ?, ?)",
                [(d[0], d[2], d[3]) for d in deployments],
            )

            callers = [
                ("role:feed", "feed", None, feed_token),
                ("role:scanner", "scanner", None, scanner_token),
                ("role:ops", "ops", None, ops_token),
            ] + [(f"team:{tid}", "team", tid, tok) for tid, tok in teams]
            conn.executemany(
                "INSERT INTO callers (caller_id, role, team_id, current_token) "
                "VALUES (?, ?, ?, ?)",
                callers,
            )
            conn.executemany(
                "INSERT INTO used_tokens (token) VALUES (?)",
                [(tok,) for tok in used_tokens],
            )

        return HttpResponse(status=204, body=None)

    def handle_test_export(self) -> HttpResponse:
        with self.store.read_transaction() as conn:
            body = export_snapshot_bytes(conn)
        return HttpResponse(status=200, body=body)

    def handle_test_import(self, raw_body: bytes) -> HttpResponse:
        validated = parse_and_validate_import(raw_body)
        with self.store.write_transaction() as conn:
            apply_validated_import(conn, validated)
            if validated["rebuild_history"]:
                rebuild_history_from_current_state(conn)
        return HttpResponse(status=204, body=None)

    # --- Strict §4 authenticated mutating pipeline ---

    def execute_mutating(
        self,
        *,
        method: str,
        path: str,
        auth_headers: list[str] | None,
        idempotency_headers: list[str] | None,
        raw_body: bytes,
        allowed_roles: set[str],
        resolve_path_ids: Callable[[sqlite3.Connection, Caller], Any] | None,
        execute_domain: Callable[
            [sqlite3.Connection, Caller, Any, Any, int, int], tuple[int, dict[str, Any]]
        ],
        validate_body: Callable[[dict[str, Any]], tuple[int, Any]] | None = None,
        validate_body_with_ctx: Callable[[dict[str, Any], Any], tuple[int, Any]] | None = None,
        allow_late_scan: bool = False,
    ) -> HttpResponse:
        """Run exact §4 check order inside a serialized write transaction."""
        # Step 1 syntax check (401 if missing/malformed header) needs no DB lock.
        token = _extract_bearer_token(auth_headers)

        # Pre-run Step 4 pure-Python parsing/validation outside _write_lock to minimize
        # lock hold time under concurrency, deferring any ApiError until Step 4 so
        # exact §4 precedence (401 -> 403 -> 404 -> 422 -> 409) is preserved.
        pre_err: ApiError | None = None
        idem_key = ""
        raw_obj: dict[str, Any] = {}
        day = 0
        validated: Any = None
        canon_body = ""
        try:
            idem_key = validate_idempotency_key(idempotency_headers)
            raw_obj = parse_json_object(raw_body)
            canon_body = canonical_json(raw_obj)
            if validate_body is not None:
                day, validated = validate_body(raw_obj)
        except ApiError as err:
            pre_err = err

        with self.store.write_transaction() as conn:
            # 1. Bearer token -> 401 unauthenticated
            caller = self.store.get_caller_by_token(conn, token)
            if caller is None:
                raise unauthenticated()

            # 2. Caller permission -> 403 forbidden
            if caller.role not in allowed_roles:
                raise forbidden()

            # 3. Path IDs -> 404 not_found
            path_ctx = (
                resolve_path_ids(conn, caller) if resolve_path_ids is not None else None
            )

            # 4. Idempotency-Key header & strict body validation -> 422 validation_failed
            if pre_err is not None:
                raise pre_err
            if validate_body_with_ctx is not None:
                day, validated = validate_body_with_ctx(raw_obj, path_ctx)

            # 5. Repeated Idempotency-Key -> replay or 409 idempotency_key_reuse
            existing = self.store.get_idempotency_record(conn, caller.caller_id, idem_key)
            if existing is not None:
                if (
                    existing["method"] == method
                    and existing["path"] == path
                    and existing["request_body"] == canon_body
                ):
                    conn.execute("ROLLBACK")
                    return HttpResponse(
                        status=int(existing["response_status"]),
                        body=str(existing["response_body"]).encode("utf-8"),
                    )
                raise conflict(
                    "idempotency_key_reuse",
                    "Idempotency-Key was already used with a different path or body",
                )

            # 6. stale_time -> 409 stale_time (recorded under Idempotency-Key)
            highest_day, _min_as_of, _min_known, min_scan_day, next_seq = (
                self.store.get_meta(conn)
            )
            min_allowed_day = (
                max(highest_day - LATE_SCAN_WINDOW_DAYS, min_scan_day, 0)
                if allow_late_scan
                else highest_day
            )
            if day < min_allowed_day:
                err = conflict(
                    "stale_time",
                    f"Request day {day} is lower than minimum allowed day {min_allowed_day}",
                )
                resp_json = err.to_json()
                self.store.save_idempotency_record(
                    conn,
                    caller.caller_id,
                    idem_key,
                    method,
                    path,
                    canon_body,
                    err.status,
                    resp_json,
                )
                return HttpResponse(status=err.status, body=resp_json.encode("utf-8"))

            # 7. Domain state checks & mutation (isolated with savepoint)
            seq = next_seq + 1
            conn.execute("SAVEPOINT domain_step")
            try:
                status, payload = execute_domain(
                    conn, caller, path_ctx, validated, seq, highest_day
                )
            except ApiError as err:
                conn.execute("ROLLBACK TO SAVEPOINT domain_step")
                conn.execute("RELEASE SAVEPOINT domain_step")
                resp_json = err.to_json()
                self.store.save_idempotency_record(
                    conn,
                    caller.caller_id,
                    idem_key,
                    method,
                    path,
                    canon_body,
                    err.status,
                    resp_json,
                )
                return HttpResponse(status=err.status, body=resp_json.encode("utf-8"))
            conn.execute("RELEASE SAVEPOINT domain_step")

            if status in (200, 201):
                self.store.commit_accepted_meta(conn, day, seq, highest_day)

            resp_json = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
            self.store.save_idempotency_record(
                conn,
                caller.caller_id,
                idem_key,
                method,
                path,
                canon_body,
                status,
                resp_json,
            )
            return HttpResponse(status=status, body=resp_json.encode("utf-8"))

    # --- POST /tokens (§5) ---

    def handle_post_tokens(
        self,
        *,
        path: str,
        auth_headers: list[str] | None,
        idempotency_headers: list[str] | None,
        raw_body: bytes,
    ) -> HttpResponse:
        def _validate(obj: dict[str, Any]) -> tuple[int, tuple[str, str, str, int]]:
            reject_extra_keys(obj, TOKENS_ALLOWED_KEYS, context="tokens body")
            if "day" not in obj:
                raise validation_failed("Missing required field 'day'")
            if "token" not in obj:
                raise validation_failed("Missing required field 'token'")
            has_role = "role" in obj
            has_team = "team_id" in obj
            if has_role == has_team:
                raise validation_failed(
                    "Exactly one of 'role' or 'team_id' must be specified"
                )
            day = validate_day(obj["day"])
            token = validate_nonempty_str(obj["token"], "token")
            if has_role:
                role = obj["role"]
                if type(role) is not str or role not in ("feed", "scanner"):
                    raise validation_failed("Field 'role' must be 'feed' or 'scanner'")
                return day, ("role", role, token, day)
            team_id = validate_id(obj["team_id"], "team_id")
            return day, ("team", team_id, token, day)

        def _domain(
            conn: sqlite3.Connection,
            _caller: Caller,
            _path_ctx: Any,
            data: tuple[str, str, str, int],
            _seq: int,
            _highest_day: int,
        ) -> tuple[int, dict[str, Any]]:
            kind, target, new_token, day_val = data
            if kind == "team":
                exists = conn.execute(
                    "SELECT 1 FROM teams WHERE team_id = ?", (target,)
                ).fetchone()
                if exists is None:
                    raise not_found(f"Unknown team_id '{target}'")
                target_caller_id = f"team:{target}"
                resp_payload: dict[str, Any] = {
                    "token": {"team_id": target, "day": day_val}
                }
            else:
                target_caller_id = f"role:{target}"
                resp_payload = {"token": {"role": target, "day": day_val}}

            taken = conn.execute(
                "SELECT 1 FROM used_tokens WHERE token = ?", (new_token,)
            ).fetchone()
            if taken is not None:
                raise conflict("token_taken", "Token is currently or previously held")

            conn.execute(
                "UPDATE callers SET current_token = ? WHERE caller_id = ?",
                (new_token, target_caller_id),
            )
            conn.execute("INSERT INTO used_tokens (token) VALUES (?)", (new_token,))
            return 200, resp_payload

        return self.execute_mutating(
            method="POST",
            path=path,
            auth_headers=auth_headers,
            idempotency_headers=idempotency_headers,
            raw_body=raw_body,
            allowed_roles={"ops"},
            resolve_path_ids=None,
            validate_body=_validate,
            execute_domain=_domain,
        )

    # --- POST /releases (§6 + Stage 2/3) ---

    def handle_post_releases(
        self,
        *,
        path: str,
        auth_headers: list[str] | None,
        idempotency_headers: list[str] | None,
        raw_body: bytes,
    ) -> HttpResponse:
        def _validate(
            obj: dict[str, Any],
        ) -> tuple[int, tuple[str, str, ParsedVersion, int, list[dict[str, Any]]]]:
            require_keys_with_optional(
                obj,
                RELEASES_REQUIRED_KEYS,
                RELEASES_OPTIONAL_KEYS,
                context="releases body",
            )
            ecosystem = validate_optional_ecosystem(obj)
            package = validate_package(obj["package"])
            parsed_ver = parse_version(ecosystem, obj["version"], "version")
            day = validate_day(obj["day"])
            requires = (
                validate_requires(ecosystem, package, obj["requires"])
                if "requires" in obj
                else []
            )
            return day, (ecosystem, package, parsed_ver, day, requires)

        def _domain(
            conn: sqlite3.Connection,
            _caller: Caller,
            _path_ctx: Any,
            data: tuple[str, str, ParsedVersion, int, list[dict[str, Any]]],
            seq: int,
            _highest_day: int,
        ) -> tuple[int, dict[str, Any]]:
            ecosystem, package, parsed_ver, day, requires = data
            exists = conn.execute(
                "SELECT 1 FROM releases WHERE ecosystem = ? AND package = ? AND canon_key = ?",
                (ecosystem, package, parsed_ver.canon_key),
            ).fetchone()
            if exists is not None:
                raise conflict(
                    "already_released",
                    f"Release {ecosystem} {package} {parsed_ver.text} already exists",
                )
            conn.execute(
                "INSERT INTO releases "
                "(ecosystem, package, canon_key, version, day, seq, requires_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    ecosystem,
                    package,
                    parsed_ver.canon_key,
                    parsed_ver.text,
                    day,
                    seq,
                    json.dumps(requires, separators=(",", ":"), ensure_ascii=False),
                ),
            )
            return 201, {
                "release": {
                    "ecosystem": ecosystem,
                    "package": package,
                    "version": parsed_ver.text,
                    "day": day,
                    "requires": requires,
                }
            }

        return self.execute_mutating(
            method="POST",
            path=path,
            auth_headers=auth_headers,
            idempotency_headers=idempotency_headers,
            raw_body=raw_body,
            allowed_roles={"feed"},
            resolve_path_ids=None,
            validate_body=_validate,
            execute_domain=_domain,
        )

    # --- Read pipeline helper ---

    def execute_read(
        self,
        *,
        auth_headers: list[str] | None,
        allowed_roles: set[str],
        handler: Callable[[sqlite3.Connection, Caller], HttpResponse],
    ) -> HttpResponse:
        with self.store.read_transaction() as conn:
            token = _extract_bearer_token(auth_headers)
            caller = self.store.get_caller_by_token(conn, token)
            if caller is None:
                raise unauthenticated()
            if caller.role not in allowed_roles:
                raise forbidden()
            return handler(conn, caller)

    def _resolve_as_of(
        self, conn: sqlite3.Connection, values: list[str] | None
    ) -> int | None:
        """Validate `as_of` (422 unless one day min_as_of_day..highest). None means 'now'."""
        if values is None:
            return None
        highest = self.store.get_highest_accepted_day(conn)
        min_day = self.store.get_min_as_of_day(conn)
        as_of = parse_as_of_values(values, highest, min_day)
        return None if as_of == highest else as_of

    def _resolve_as_of_and_known(
        self,
        conn: sqlite3.Connection,
        as_of_values: list[str] | None,
        known_values: list[str] | None,
    ) -> tuple[int | None, int | None]:
        """Validate `as_of` then `known`; return (as_of_or_None, max_seq_or_None)."""
        if as_of_values is None:
            if known_values is not None:
                raise validation_failed("Query parameter 'known' requires 'as_of'")
            return None, None
        highest, min_as_of, min_known, _min_scan, _next_seq = self.store.get_meta(conn)
        as_of = parse_as_of_values(as_of_values, highest, min_as_of)
        if known_values is None:
            return (None if as_of == highest else as_of), None
        known = parse_known_values(known_values, as_of, highest, min_known)
        max_seq = history.resolve_known_max_seq(conn, known)
        if max_seq is None:
            return (None if as_of == highest else as_of), None
        return as_of, max_seq

    @staticmethod
    def _serialize_advisory(row: sqlite3.Row) -> dict[str, Any]:
        return {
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
            "amended_day": (
                None if row["amended_day"] is None else int(row["amended_day"])
            ),
            "withdrawn_day": (
                None if row["withdrawn_day"] is None else int(row["withdrawn_day"])
            ),
        }

    @staticmethod
    def _serialize_deployment(
        conn: sqlite3.Connection, deployment_id: str
    ) -> dict[str, Any]:
        dep = conn.execute(
            "SELECT deployment_id, team_id, criticality, windows_json, last_scan_day "
            "FROM deployments WHERE deployment_id = ?",
            (deployment_id,),
        ).fetchone()
        assert dep is not None
        pkg_rows = conn.execute(
            "SELECT ecosystem, package, version FROM deployment_packages "
            "WHERE deployment_id = ? ORDER BY ecosystem ASC, package ASC",
            (deployment_id,),
        ).fetchall()
        return {
            "deployment_id": dep["deployment_id"],
            "team_id": dep["team_id"],
            "criticality": int(dep["criticality"]),
            "windows": json.loads(dep["windows_json"]),
            "packages": [
                {
                    "ecosystem": r["ecosystem"],
                    "package": r["package"],
                    "version": r["version"],
                }
                for r in pkg_rows
            ],
            "last_scan_day": (
                None if dep["last_scan_day"] is None else int(dep["last_scan_day"])
            ),
        }

    # --- POST /advisories (§7 + Stage 2/4) ---

    def handle_post_advisories(
        self,
        *,
        path: str,
        auth_headers: list[str] | None,
        idempotency_headers: list[str] | None,
        raw_body: bytes,
    ) -> HttpResponse:
        def _validate(obj: dict[str, Any]) -> tuple[int, dict[str, Any]]:
            require_keys_with_optional(
                obj,
                ADVISORIES_REQUIRED_KEYS,
                ADVISORIES_OPTIONAL_KEYS,
                context="advisories body",
            )
            ecosystem = validate_optional_ecosystem(obj)
            advisory_id = validate_id(obj["advisory_id"], "advisory_id")
            package = validate_package(obj["package"], "package")
            raw_ranges, parsed_ranges = validate_ranges(ecosystem, obj["ranges"], "ranges")
            severity = validate_strict_int(
                obj["severity"], "severity", min_val=0, max_val=100
            )
            likelihood = validate_strict_int(
                obj["likelihood"], "likelihood", min_val=0, max_val=1000
            )
            day = validate_day(obj["day"])
            return day, {
                "advisory_id": advisory_id,
                "ecosystem": ecosystem,
                "package": package,
                "raw_ranges": raw_ranges,
                "parsed_ranges": parsed_ranges,
                "severity": severity,
                "likelihood": likelihood,
                "day": day,
            }

        def _domain(
            conn: sqlite3.Connection,
            _caller: Caller,
            _path_ctx: Any,
            data: dict[str, Any],
            seq: int,
            _highest_day: int,
        ) -> tuple[int, dict[str, Any]]:
            adv_id = data["advisory_id"]
            exists = conn.execute(
                "SELECT 1 FROM advisories WHERE advisory_id = ?", (adv_id,)
            ).fetchone()
            if exists is not None:
                raise conflict("already_exists", f"Advisory '{adv_id}' already exists")

            ecosystem = data["ecosystem"]
            package = data["package"]
            ranges_json = json.dumps(
                data["raw_ranges"], separators=(",", ":"), ensure_ascii=False
            )
            severity = data["severity"]
            likelihood = data["likelihood"]
            day = data["day"]
            parsed_ranges = data["parsed_ranges"]

            conn.execute(
                "INSERT INTO advisories "
                "(advisory_id, ecosystem, package, ranges_json, severity, likelihood, "
                " published_day, published_seq, exploited_day, exploited_seq, "
                " exploited_req_day, amended_day, withdrawn_day) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, NULL, NULL, NULL)",
                (adv_id, ecosystem, package, ranges_json, severity, likelihood, day, seq),
            )
            conn.execute(
                "INSERT INTO advisory_revisions "
                "(advisory_id, kind, day, seq, ranges_json, severity) "
                "VALUES (?, 'publish', ?, ?, ?, ?)",
                (adv_id, day, seq, ranges_json, severity),
            )

            running = conn.execute(
                "SELECT deployment_id, version "
                "FROM deployment_packages WHERE ecosystem = ? AND package = ?",
                (ecosystem, package),
            ).fetchall()
            new_exposures: list[tuple[str, str, str, str, int, int]] = []
            for row in running:
                pv = parse_version(ecosystem, row["version"])
                if version_in_ranges(ecosystem, pv, parsed_ranges):
                    new_exposures.append(
                        (row["deployment_id"], adv_id, ecosystem, package, day, seq)
                    )
            if new_exposures:
                conn.executemany(
                    "INSERT INTO exposures "
                    "(deployment_id, advisory_id, ecosystem, package, opened_day, opened_seq) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    new_exposures,
                )
                conn.executemany(
                    "INSERT INTO exposure_log "
                    "(deployment_id, advisory_id, ecosystem, package, opened_day, opened_seq, closed_day, closed_seq) "
                    "VALUES (?, ?, ?, ?, ?, ?, NULL, NULL)",
                    new_exposures,
                )

            return 201, {
                "advisory": {
                    "advisory_id": adv_id,
                    "ecosystem": ecosystem,
                    "package": package,
                    "ranges": data["raw_ranges"],
                    "severity": severity,
                    "likelihood": likelihood,
                    "published_day": day,
                    "exploited_day": None,
                    "amended_day": None,
                    "withdrawn_day": None,
                }
            }

        return self.execute_mutating(
            method="POST",
            path=path,
            auth_headers=auth_headers,
            idempotency_headers=idempotency_headers,
            raw_body=raw_body,
            allowed_roles={"feed"},
            resolve_path_ids=None,
            validate_body=_validate,
            execute_domain=_domain,
        )

    # --- POST /advisories/{advisory_id}/amendments (Stage 4) ---

    def handle_post_advisory_amendments(
        self,
        *,
        advisory_id: str,
        path: str,
        auth_headers: list[str] | None,
        idempotency_headers: list[str] | None,
        raw_body: bytes,
    ) -> HttpResponse:
        def _resolve(conn: sqlite3.Connection, _caller: Caller) -> sqlite3.Row:
            row = conn.execute(
                "SELECT advisory_id, ecosystem, package, ranges_json, severity, likelihood, "
                "published_day, exploited_day, amended_day, withdrawn_day "
                "FROM advisories WHERE advisory_id = ?",
                (advisory_id,),
            ).fetchone()
            if row is None:
                raise not_found(f"Unknown advisory_id '{advisory_id}'")
            return row

        def _validate_with_ctx(
            obj: dict[str, Any], adv_row: sqlite3.Row
        ) -> tuple[int, dict[str, Any]]:
            reject_extra_keys(obj, AMENDMENTS_ALLOWED_KEYS, context="amendments body")
            if "day" not in obj:
                raise validation_failed("Missing required field 'day'")
            day = validate_day(obj["day"])
            has_ranges = "ranges" in obj
            has_severity = "severity" in obj
            if not has_ranges and not has_severity:
                raise validation_failed(
                    "At least one of 'ranges' or 'severity' must be provided"
                )
            ecosystem = adv_row["ecosystem"]
            raw_ranges = None
            parsed_ranges = None
            if has_ranges:
                raw_ranges, parsed_ranges = validate_ranges(
                    ecosystem, obj["ranges"], "ranges"
                )
            severity = (
                validate_strict_int(obj["severity"], "severity", min_val=0, max_val=100)
                if has_severity
                else None
            )
            return day, {
                "day": day,
                "raw_ranges": raw_ranges,
                "parsed_ranges": parsed_ranges,
                "severity": severity,
            }

        def _domain(
            conn: sqlite3.Connection,
            _caller: Caller,
            adv_row: sqlite3.Row,
            data: dict[str, Any],
            seq: int,
            _highest_day: int,
        ) -> tuple[int, dict[str, Any]]:
            if adv_row["withdrawn_day"] is not None:
                raise conflict(
                    "withdrawn",
                    f"Advisory '{advisory_id}' has been withdrawn",
                )

            day = data["day"]
            ecosystem = adv_row["ecosystem"]
            package = adv_row["package"]
            new_severity = (
                data["severity"]
                if data["severity"] is not None
                else int(adv_row["severity"])
            )
            if data["raw_ranges"] is not None:
                new_ranges_list = data["raw_ranges"]
                new_ranges_json = json.dumps(
                    new_ranges_list, separators=(",", ":"), ensure_ascii=False
                )
                parsed_ranges = data["parsed_ranges"]
            else:
                new_ranges_json = adv_row["ranges_json"]
                new_ranges_list = json.loads(new_ranges_json)
                parsed_ranges = None

            conn.execute(
                "UPDATE advisories SET ranges_json = ?, severity = ?, amended_day = ? "
                "WHERE advisory_id = ?",
                (new_ranges_json, new_severity, day, advisory_id),
            )
            conn.execute(
                "INSERT INTO advisory_revisions "
                "(advisory_id, kind, day, seq, ranges_json, severity) "
                "VALUES (?, 'amend', ?, ?, ?, ?)",
                (advisory_id, day, seq, new_ranges_json, new_severity),
            )

            if parsed_ranges is not None:
                running = conn.execute(
                    "SELECT deployment_id, version "
                    "FROM deployment_packages WHERE ecosystem = ? AND package = ?",
                    (ecosystem, package),
                ).fetchall()
                matching_deps: set[str] = set()
                for row in running:
                    pv = parse_version(ecosystem, row["version"])
                    if version_in_ranges(ecosystem, pv, parsed_ranges):
                        matching_deps.add(row["deployment_id"])

                existing_deps = {
                    r["deployment_id"]
                    for r in conn.execute(
                        "SELECT deployment_id FROM exposures WHERE advisory_id = ?",
                        (advisory_id,),
                    ).fetchall()
                }

                to_close = existing_deps - matching_deps
                if to_close:
                    conn.executemany(
                        "DELETE FROM exposures WHERE deployment_id = ? AND advisory_id = ?",
                        [(dep_id, advisory_id) for dep_id in to_close],
                    )
                    conn.executemany(
                        "UPDATE exposure_log SET closed_day = ?, closed_seq = ? "
                        "WHERE deployment_id = ? AND advisory_id = ? AND closed_day IS NULL",
                        [(day, seq, dep_id, advisory_id) for dep_id in to_close],
                    )

                to_open = matching_deps - existing_deps
                if to_open:
                    open_rows = [
                        (dep_id, advisory_id, ecosystem, package, day, seq)
                        for dep_id in sorted(to_open)
                    ]
                    conn.executemany(
                        "INSERT INTO exposures "
                        "(deployment_id, advisory_id, ecosystem, package, opened_day, opened_seq) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        open_rows,
                    )
                    conn.executemany(
                        "INSERT INTO exposure_log "
                        "(deployment_id, advisory_id, ecosystem, package, opened_day, opened_seq, closed_day, closed_seq) "
                        "VALUES (?, ?, ?, ?, ?, ?, NULL, NULL)",
                        open_rows,
                    )

            adv_dict = self._serialize_advisory(adv_row)
            adv_dict["ranges"] = new_ranges_list
            adv_dict["severity"] = new_severity
            adv_dict["amended_day"] = day
            return 200, {"advisory": adv_dict}

        return self.execute_mutating(
            method="POST",
            path=path,
            auth_headers=auth_headers,
            idempotency_headers=idempotency_headers,
            raw_body=raw_body,
            allowed_roles={"feed"},
            resolve_path_ids=_resolve,
            validate_body_with_ctx=_validate_with_ctx,
            execute_domain=_domain,
        )

    # --- POST /advisories/{advisory_id}/withdrawal (Stage 4) ---

    def handle_post_advisory_withdrawal(
        self,
        *,
        advisory_id: str,
        path: str,
        auth_headers: list[str] | None,
        idempotency_headers: list[str] | None,
        raw_body: bytes,
    ) -> HttpResponse:
        def _resolve(conn: sqlite3.Connection, _caller: Caller) -> sqlite3.Row:
            row = conn.execute(
                "SELECT advisory_id, ecosystem, package, ranges_json, severity, likelihood, "
                "published_day, exploited_day, amended_day, withdrawn_day "
                "FROM advisories WHERE advisory_id = ?",
                (advisory_id,),
            ).fetchone()
            if row is None:
                raise not_found(f"Unknown advisory_id '{advisory_id}'")
            return row

        def _validate(obj: dict[str, Any]) -> tuple[int, int]:
            require_exact_keys(obj, WITHDRAWAL_REQUIRED_KEYS, context="withdrawal body")
            day = validate_day(obj["day"])
            return day, day

        def _domain(
            conn: sqlite3.Connection,
            _caller: Caller,
            adv_row: sqlite3.Row,
            day: int,
            seq: int,
            _highest_day: int,
        ) -> tuple[int, dict[str, Any]]:
            if adv_row["withdrawn_day"] is not None:
                raise conflict(
                    "withdrawn",
                    f"Advisory '{advisory_id}' has already been withdrawn",
                )
            conn.execute(
                "UPDATE advisories SET withdrawn_day = ? WHERE advisory_id = ?",
                (day, advisory_id),
            )
            conn.execute(
                "INSERT INTO advisory_revisions "
                "(advisory_id, kind, day, seq, ranges_json, severity) "
                "VALUES (?, 'withdraw', ?, ?, ?, ?)",
                (
                    advisory_id,
                    day,
                    seq,
                    adv_row["ranges_json"],
                    int(adv_row["severity"]),
                ),
            )
            conn.execute(
                "DELETE FROM exposures WHERE advisory_id = ?",
                (advisory_id,),
            )
            conn.execute(
                "UPDATE exposure_log SET closed_day = ?, closed_seq = ? "
                "WHERE advisory_id = ? AND closed_day IS NULL",
                (day, seq, advisory_id),
            )
            adv_dict = self._serialize_advisory(adv_row)
            adv_dict["withdrawn_day"] = day
            return 200, {"advisory": adv_dict}

        return self.execute_mutating(
            method="POST",
            path=path,
            auth_headers=auth_headers,
            idempotency_headers=idempotency_headers,
            raw_body=raw_body,
            allowed_roles={"feed"},
            resolve_path_ids=_resolve,
            validate_body=_validate,
            execute_domain=_domain,
        )

    # --- POST /advisories/{advisory_id}/exploited (§7 + Stage 4 late exploits) ---

    def handle_post_advisory_exploited(
        self,
        *,
        advisory_id: str,
        path: str,
        auth_headers: list[str] | None,
        idempotency_headers: list[str] | None,
        raw_body: bytes,
    ) -> HttpResponse:
        def _resolve(conn: sqlite3.Connection, _caller: Caller) -> sqlite3.Row:
            row = conn.execute(
                "SELECT advisory_id, ecosystem, package, ranges_json, severity, likelihood, "
                "published_day, exploited_day, amended_day, withdrawn_day "
                "FROM advisories WHERE advisory_id = ?",
                (advisory_id,),
            ).fetchone()
            if row is None:
                raise not_found(f"Unknown advisory_id '{advisory_id}'")
            return row

        def _validate(obj: dict[str, Any]) -> tuple[int, tuple[int, int | None]]:
            require_keys_with_optional(
                obj,
                EXPLOITED_REQUIRED_KEYS,
                EXPLOITED_OPTIONAL_KEYS,
                context="exploited body",
            )
            day = validate_day(obj["day"])
            since: int | None = None
            if "since" in obj:
                since = validate_strict_int(obj["since"], "since", min_val=0, max_val=day)
            return day, (day, since)

        def _domain(
            conn: sqlite3.Connection,
            _caller: Caller,
            adv_row: sqlite3.Row,
            data: tuple[int, int | None],
            seq: int,
            _highest_day: int,
        ) -> tuple[int, dict[str, Any]]:
            day, since = data
            if adv_row["withdrawn_day"] is not None:
                raise conflict(
                    "withdrawn",
                    f"Advisory '{advisory_id}' has been withdrawn",
                )
            if adv_row["exploited_day"] is not None:
                raise conflict(
                    "already_exploited",
                    f"Advisory '{advisory_id}' is already flagged exploited",
                )
            pub_day = int(adv_row["published_day"])
            if since is not None and since < pub_day:
                raise conflict(
                    "before_publication",
                    f"Exploit day {since} is earlier than publication day {pub_day}",
                )
            eff_day = since if since is not None else day
            conn.execute(
                "UPDATE advisories "
                "SET exploited_day = ?, exploited_seq = ?, exploited_req_day = ? "
                "WHERE advisory_id = ?",
                (eff_day, seq, day, advisory_id),
            )
            adv_dict = self._serialize_advisory(adv_row)
            adv_dict["exploited_day"] = eff_day
            return 200, {"advisory": adv_dict}

        return self.execute_mutating(
            method="POST",
            path=path,
            auth_headers=auth_headers,
            idempotency_headers=idempotency_headers,
            raw_body=raw_body,
            allowed_roles={"feed"},
            resolve_path_ids=_resolve,
            validate_body=_validate,
            execute_domain=_domain,
        )

    # --- GET /advisories/{advisory_id} (§7 + Stage 4) ---

    def handle_get_advisory(
        self,
        *,
        advisory_id: str,
        auth_headers: list[str] | None,
    ) -> HttpResponse:
        def _run(conn: sqlite3.Connection, _caller: Caller) -> HttpResponse:
            row = conn.execute(
                "SELECT advisory_id, ecosystem, package, ranges_json, severity, likelihood, "
                "published_day, exploited_day, amended_day, withdrawn_day "
                "FROM advisories WHERE advisory_id = ?",
                (advisory_id,),
            ).fetchone()
            if row is None:
                raise not_found(f"Unknown advisory_id '{advisory_id}'")
            return HttpResponse.json(200, {"advisory": self._serialize_advisory(row)})

        return self.execute_read(
            auth_headers=auth_headers,
            allowed_roles={"ops"},
            handler=_run,
        )

    # --- POST /yanks (Stage 2) ---

    def handle_post_yanks(
        self,
        *,
        path: str,
        auth_headers: list[str] | None,
        idempotency_headers: list[str] | None,
        raw_body: bytes,
    ) -> HttpResponse:
        def _validate(
            obj: dict[str, Any],
        ) -> tuple[int, tuple[str, str, ParsedVersion, int]]:
            require_keys_with_optional(
                obj,
                YANKS_REQUIRED_KEYS,
                YANKS_OPTIONAL_KEYS,
                context="yanks body",
            )
            ecosystem = validate_optional_ecosystem(obj)
            package = validate_package(obj["package"])
            parsed_ver = parse_version(ecosystem, obj["version"], "version")
            day = validate_day(obj["day"])
            return day, (ecosystem, package, parsed_ver, day)

        def _domain(
            conn: sqlite3.Connection,
            _caller: Caller,
            _path_ctx: Any,
            data: tuple[str, str, ParsedVersion, int],
            seq: int,
            _highest_day: int,
        ) -> tuple[int, dict[str, Any]]:
            ecosystem, package, parsed_ver, day = data
            row = conn.execute(
                "SELECT version, yanked_day FROM releases "
                "WHERE ecosystem = ? AND package = ? AND canon_key = ?",
                (ecosystem, package, parsed_ver.canon_key),
            ).fetchone()
            if row is None:
                raise conflict(
                    "unknown_release",
                    f"Release {ecosystem} {package} {parsed_ver.text} has not been published",
                )
            if row["yanked_day"] is not None:
                raise conflict(
                    "already_yanked",
                    f"Release {ecosystem} {package} {row['version']} is already yanked",
                )
            conn.execute(
                "UPDATE releases SET yanked_day = ?, yanked_seq = ? "
                "WHERE ecosystem = ? AND package = ? AND canon_key = ?",
                (day, seq, ecosystem, package, parsed_ver.canon_key),
            )
            return 200, {
                "yank": {
                    "ecosystem": ecosystem,
                    "package": package,
                    "version": row["version"],
                    "day": day,
                }
            }

        return self.execute_mutating(
            method="POST",
            path=path,
            auth_headers=auth_headers,
            idempotency_headers=idempotency_headers,
            raw_body=raw_body,
            allowed_roles={"feed"},
            resolve_path_ids=None,
            validate_body=_validate,
            execute_domain=_domain,
        )

    # --- POST /freezes (Stage 2) ---

    def handle_post_freezes(
        self,
        *,
        path: str,
        auth_headers: list[str] | None,
        idempotency_headers: list[str] | None,
        raw_body: bytes,
    ) -> HttpResponse:
        def _validate(
            obj: dict[str, Any],
        ) -> tuple[int, tuple[str, int, int, int]]:
            require_exact_keys(obj, FREEZES_REQUIRED_KEYS, context="freezes body")
            deployment_id = validate_id(obj["deployment_id"], "deployment_id")
            day = validate_day(obj["day"], "day")
            from_day = validate_day(obj["from"], "from")
            until_day = validate_day(obj["until"], "until")
            if from_day < day:
                raise validation_failed("Field 'from' must be at least 'day'")
            if until_day < from_day:
                raise validation_failed("Field 'until' must be at least 'from'")
            return day, (deployment_id, from_day, until_day, day)

        def _domain(
            conn: sqlite3.Connection,
            caller: Caller,
            _path_ctx: Any,
            data: tuple[str, int, int, int],
            _seq: int,
            _highest_day: int,
        ) -> tuple[int, dict[str, Any]]:
            deployment_id, from_day, until_day, day = data
            dep = conn.execute(
                "SELECT team_id FROM deployments WHERE deployment_id = ?",
                (deployment_id,),
            ).fetchone()
            if dep is None:
                raise not_found(f"Unknown deployment_id '{deployment_id}'")
            if caller.role == "team" and dep["team_id"] != caller.team_id:
                raise not_found(f"Unknown deployment_id '{deployment_id}'")
            conn.execute(
                "INSERT INTO freezes (deployment_id, from_day, until_day, day) "
                "VALUES (?, ?, ?, ?)",
                (deployment_id, from_day, until_day, day),
            )
            return 201, {
                "freeze": {
                    "deployment_id": deployment_id,
                    "from": from_day,
                    "until": until_day,
                    "day": day,
                }
            }

        return self.execute_mutating(
            method="POST",
            path=path,
            auth_headers=auth_headers,
            idempotency_headers=idempotency_headers,
            raw_body=raw_body,
            allowed_roles={"team", "ops"},
            resolve_path_ids=None,
            validate_body=_validate,
            execute_domain=_domain,
        )

    # --- POST /acceptances (Stage 4 accepted risk) ---

    def handle_post_acceptances(
        self,
        *,
        path: str,
        auth_headers: list[str] | None,
        idempotency_headers: list[str] | None,
        raw_body: bytes,
    ) -> HttpResponse:
        def _validate(
            obj: dict[str, Any],
        ) -> tuple[int, tuple[str, str, int, int]]:
            require_exact_keys(
                obj, ACCEPTANCES_REQUIRED_KEYS, context="acceptances body"
            )
            deployment_id = validate_id(obj["deployment_id"], "deployment_id")
            advisory_id = validate_id(obj["advisory_id"], "advisory_id")
            day = validate_day(obj["day"], "day")
            until = validate_day(obj["until"], "until")
            if until < day:
                raise validation_failed("Field 'until' must be at least 'day'")
            return day, (deployment_id, advisory_id, day, until)

        def _domain(
            conn: sqlite3.Connection,
            caller: Caller,
            _path_ctx: Any,
            data: tuple[str, str, int, int],
            seq: int,
            _highest_day: int,
        ) -> tuple[int, dict[str, Any]]:
            deployment_id, advisory_id, day, until = data
            dep = conn.execute(
                "SELECT team_id FROM deployments WHERE deployment_id = ?",
                (deployment_id,),
            ).fetchone()
            if dep is None:
                raise not_found(f"Unknown deployment_id '{deployment_id}'")
            if caller.role == "team" and dep["team_id"] != caller.team_id:
                raise not_found(f"Unknown deployment_id '{deployment_id}'")
            exposed = conn.execute(
                "SELECT 1 FROM exposures WHERE deployment_id = ? AND advisory_id = ?",
                (deployment_id, advisory_id),
            ).fetchone()
            if exposed is None:
                raise conflict(
                    "not_exposed",
                    f"Deployment '{deployment_id}' has no open exposure to '{advisory_id}'",
                )
            conn.execute(
                "INSERT INTO acceptances "
                "(deployment_id, advisory_id, from_day, until_day, seq) "
                "VALUES (?, ?, ?, ?, ?)",
                (deployment_id, advisory_id, day, until, seq),
            )
            return 201, {
                "acceptance": {
                    "deployment_id": deployment_id,
                    "advisory_id": advisory_id,
                    "from": day,
                    "until": until,
                }
            }

        return self.execute_mutating(
            method="POST",
            path=path,
            auth_headers=auth_headers,
            idempotency_headers=idempotency_headers,
            raw_body=raw_body,
            allowed_roles={"team", "ops"},
            resolve_path_ids=None,
            validate_body=_validate,
            execute_domain=_domain,
        )

    # --- POST /plans ---

    def handle_post_plans(
        self,
        *,
        path: str,
        auth_headers: list[str] | None,
        idempotency_headers: list[str] | None,
        raw_body: bytes,
    ) -> HttpResponse:
        def _validate(obj: dict[str, Any]) -> tuple[int, tuple[int, int]]:
            require_exact_keys(obj, PLANS_REQUIRED_KEYS, context="plans body")
            day = validate_day(obj["day"])
            slots = validate_strict_int(obj["slots"], "slots", min_val=0, max_val=1000)
            return day, (day, slots)

        def _domain(
            conn: sqlite3.Connection,
            _caller: Caller,
            _path_ctx: Any,
            data: tuple[int, int],
            _seq: int,
            _highest_day: int,
        ) -> tuple[int, dict[str, Any]]:
            day, slots = data
            exists = conn.execute(
                "SELECT 1 FROM plans WHERE day = ?", (day,)
            ).fetchone()
            if exists is not None:
                raise conflict(
                    "already_planned", f"A plan already exists for day {day}"
                )

            upgrades = compute_plan(conn, day, slots)
            upgrades_json = json.dumps(
                upgrades, separators=(",", ":"), ensure_ascii=False
            )
            conn.execute(
                "INSERT INTO plans (day, slots, upgrades_json) VALUES (?, ?, ?)",
                (day, slots, upgrades_json),
            )
            return 201, {
                "plan": {
                    "day": day,
                    "slots": slots,
                    "upgrades": upgrades,
                }
            }

        return self.execute_mutating(
            method="POST",
            path=path,
            auth_headers=auth_headers,
            idempotency_headers=idempotency_headers,
            raw_body=raw_body,
            allowed_roles={"ops"},
            resolve_path_ids=None,
            validate_body=_validate,
            execute_domain=_domain,
        )

    # --- POST /deployments/{deployment_id}/scans (§8, §9 + Stage 4 late scans) ---

    def handle_post_deployment_scans(
        self,
        *,
        deployment_id: str,
        path: str,
        auth_headers: list[str] | None,
        idempotency_headers: list[str] | None,
        raw_body: bytes,
    ) -> HttpResponse:
        def _resolve(conn: sqlite3.Connection, _caller: Caller) -> str:
            row = conn.execute(
                "SELECT 1 FROM deployments WHERE deployment_id = ?",
                (deployment_id,),
            ).fetchone()
            if row is None:
                raise not_found(f"Unknown deployment_id '{deployment_id}'")
            return deployment_id

        def _validate(
            obj: dict[str, Any],
        ) -> tuple[int, tuple[int, list[tuple[str, str, ParsedVersion]]]]:
            require_exact_keys(obj, SCANS_REQUIRED_KEYS, context="scans body")
            day = validate_day(obj["day"])
            raw_pkgs = obj["packages"]
            if type(raw_pkgs) is not list:
                raise validation_failed("Field 'packages' must be a list")
            seen_pkgs: set[tuple[str, str]] = set()
            parsed_pkgs: list[tuple[str, str, ParsedVersion]] = []
            for idx, item in enumerate(raw_pkgs):
                if type(item) is not dict:
                    raise validation_failed(f"packages[{idx}] must be an object")
                require_keys_with_optional(
                    item,
                    SCAN_PACKAGE_REQUIRED_KEYS,
                    SCAN_PACKAGE_OPTIONAL_KEYS,
                    context=f"packages[{idx}]",
                )
                eco = validate_optional_ecosystem(item, f"packages[{idx}].ecosystem")
                pkg = validate_package(item["package"], f"packages[{idx}].package")
                pair = (eco, pkg)
                if pair in seen_pkgs:
                    raise validation_failed(
                        f"Duplicate package ({eco}, '{pkg}') in scan"
                    )
                pv = parse_version(eco, item["version"], f"packages[{idx}].version")
                seen_pkgs.add(pair)
                parsed_pkgs.append((eco, pkg, pv))
            return day, (day, parsed_pkgs)

        def _domain(
            conn: sqlite3.Connection,
            _caller: Caller,
            dep_id: str,
            data: tuple[int, list[tuple[str, str, ParsedVersion]]],
            seq: int,
            highest_day: int,
        ) -> tuple[int, dict[str, Any]]:
            day, parsed_pkgs = data
            for eco, pkg, pv in parsed_pkgs:
                rel = conn.execute(
                    "SELECT 1 FROM releases WHERE ecosystem = ? AND package = ? AND canon_key = ?",
                    (eco, pkg, pv.canon_key),
                ).fetchone()
                if rel is None:
                    raise conflict(
                        "unknown_release",
                        f"Release {eco} {pkg} {pv.text} has not been published",
                    )

            conn.execute(
                "INSERT INTO deployment_scans (deployment_id, day, seq, packages_json) "
                "VALUES (?, ?, ?, ?)",
                (
                    dep_id,
                    day,
                    seq,
                    json.dumps(
                        [
                            [eco, pkg, pv.text, pv.canon_key]
                            for eco, pkg, pv in sorted(
                                parsed_pkgs, key=lambda t: (t[0], t[1])
                            )
                        ],
                        separators=(",", ":"),
                        ensure_ascii=False,
                    ),
                ),
            )

            if day < highest_day:
                # Late scan: replay affected (dep_id, adv_id) timelines in exact (day, seq) order.
                history.replay_late_scan(conn, dep_id, day, seq, parsed_pkgs)
                return 200, {"deployment": self._serialize_deployment(conn, dep_id)}

            # Fast live path: day >= highest_day guarantees (day, seq) is strictly after every prior event.
            conn.execute(
                "DELETE FROM deployment_packages WHERE deployment_id = ?",
                (dep_id,),
            )
            if parsed_pkgs:
                conn.executemany(
                    "INSERT INTO deployment_packages "
                    "(deployment_id, ecosystem, package, version, canon_key) "
                    "VALUES (?, ?, ?, ?, ?)",
                    [
                        (dep_id, eco, pkg, pv.text, pv.canon_key)
                        for eco, pkg, pv in parsed_pkgs
                    ],
                )
            conn.execute(
                "UPDATE deployments SET last_scan_day = ? WHERE deployment_id = ?",
                (day, dep_id),
            )

            by_eco: dict[str, dict[str, ParsedVersion]] = {}
            for eco, pkg, pv in parsed_pkgs:
                by_eco.setdefault(eco, {})[pkg] = pv

            matching: dict[str, tuple[str, str]] = {}
            for eco, pkg_ver_map in by_eco.items():
                pkg_names = list(pkg_ver_map.keys())
                for offset in range(0, len(pkg_names), 500):
                    chunk = pkg_names[offset : offset + 500]
                    placeholders = ",".join("?" for _ in chunk)
                    adv_rows = conn.execute(
                        f"SELECT advisory_id, package, ranges_json "
                        f"FROM advisories "
                        f"WHERE withdrawn_day IS NULL AND ecosystem = ? AND package IN ({placeholders})",
                        [eco, *chunk],
                    ).fetchall()
                    for adv in adv_rows:
                        pkg_name = adv["package"]
                        ranges = parse_stored_ranges(eco, adv["ranges_json"])
                        if version_in_ranges(eco, pkg_ver_map[pkg_name], ranges):
                            matching[adv["advisory_id"]] = (eco, pkg_name)

            existing_rows = conn.execute(
                "SELECT advisory_id FROM exposures WHERE deployment_id = ?",
                (dep_id,),
            ).fetchall()
            existing_ids = {r["advisory_id"] for r in existing_rows}
            matching_ids = set(matching.keys())

            to_close = existing_ids - matching_ids
            if to_close:
                conn.executemany(
                    "DELETE FROM exposures WHERE deployment_id = ? AND advisory_id = ?",
                    [(dep_id, adv_id) for adv_id in to_close],
                )
                conn.executemany(
                    "UPDATE exposure_log SET closed_day = ?, closed_seq = ? "
                    "WHERE deployment_id = ? AND advisory_id = ? AND closed_day IS NULL",
                    [(day, seq, dep_id, adv_id) for adv_id in to_close],
                )

            to_open = matching_ids - existing_ids
            if to_open:
                open_rows = [
                    (
                        dep_id,
                        adv_id,
                        matching[adv_id][0],
                        matching[adv_id][1],
                        day,
                        seq,
                    )
                    for adv_id in sorted(to_open)
                ]
                conn.executemany(
                    "INSERT INTO exposures "
                    "(deployment_id, advisory_id, ecosystem, package, opened_day, opened_seq) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    open_rows,
                )
                conn.executemany(
                    "INSERT INTO exposure_log "
                    "(deployment_id, advisory_id, ecosystem, package, opened_day, opened_seq, closed_day, closed_seq) "
                    "VALUES (?, ?, ?, ?, ?, ?, NULL, NULL)",
                    open_rows,
                )

            return 200, {"deployment": self._serialize_deployment(conn, dep_id)}

        return self.execute_mutating(
            method="POST",
            path=path,
            auth_headers=auth_headers,
            idempotency_headers=idempotency_headers,
            raw_body=raw_body,
            allowed_roles={"scanner"},
            resolve_path_ids=_resolve,
            validate_body=_validate,
            allow_late_scan=True,
            execute_domain=_domain,
        )

    # --- GET /deployments/{deployment_id} (§8 + Stage 3/4) ---

    def handle_get_deployment(
        self,
        *,
        deployment_id: str,
        auth_headers: list[str] | None,
        raw_query: str = "",
    ) -> HttpResponse:
        def _run(conn: sqlite3.Connection, caller: Caller) -> HttpResponse:
            dep = conn.execute(
                "SELECT team_id FROM deployments WHERE deployment_id = ?",
                (deployment_id,),
            ).fetchone()
            if dep is None:
                raise not_found(f"Unknown deployment_id '{deployment_id}'")
            if caller.role == "team" and dep["team_id"] != caller.team_id:
                raise not_found(f"Unknown deployment_id '{deployment_id}'")
            as_of = self._resolve_as_of(conn, parse_deployment_query(raw_query))
            if as_of is None:
                payload = self._serialize_deployment(conn, deployment_id)
            else:
                payload = history.deployment_as_of(conn, deployment_id, as_of)
            return HttpResponse.json(200, {"deployment": payload})

        return self.execute_read(
            auth_headers=auth_headers,
            allowed_roles={"team", "ops"},
            handler=_run,
        )

    # --- POST /deployments/{deployment_id}/changes (§8) ---

    def handle_post_deployment_changes(
        self,
        *,
        deployment_id: str,
        path: str,
        auth_headers: list[str] | None,
        idempotency_headers: list[str] | None,
        raw_body: bytes,
    ) -> HttpResponse:
        def _resolve(conn: sqlite3.Connection, _caller: Caller) -> str:
            row = conn.execute(
                "SELECT 1 FROM deployments WHERE deployment_id = ?",
                (deployment_id,),
            ).fetchone()
            if row is None:
                raise not_found(f"Unknown deployment_id '{deployment_id}'")
            return deployment_id

        def _validate(
            obj: dict[str, Any],
        ) -> tuple[int, tuple[int | None, list[int] | None, int]]:
            reject_extra_keys(obj, CHANGES_ALLOWED_KEYS, context="changes body")
            if "day" not in obj:
                raise validation_failed("Missing required field 'day'")
            day = validate_day(obj["day"])
            has_crit = "criticality" in obj
            has_win = "windows" in obj
            if not has_crit and not has_win:
                raise validation_failed(
                    "At least one of 'criticality' or 'windows' must be provided"
                )
            criticality = (
                validate_criticality(obj["criticality"]) if has_crit else None
            )
            windows = validate_windows(obj["windows"]) if has_win else None
            return day, (criticality, windows, day)

        def _domain(
            conn: sqlite3.Connection,
            _caller: Caller,
            dep_id: str,
            data: tuple[int | None, list[int] | None, int],
            seq: int,
            _highest_day: int,
        ) -> tuple[int, dict[str, Any]]:
            criticality, windows, change_day = data
            if criticality is not None and windows is not None:
                conn.execute(
                    "UPDATE deployments SET criticality = ?, windows_json = ? "
                    "WHERE deployment_id = ?",
                    (criticality, json.dumps(windows), dep_id),
                )
            elif criticality is not None:
                conn.execute(
                    "UPDATE deployments SET criticality = ? WHERE deployment_id = ?",
                    (criticality, dep_id),
                )
            else:
                assert windows is not None
                conn.execute(
                    "UPDATE deployments SET windows_json = ? WHERE deployment_id = ?",
                    (json.dumps(windows), dep_id),
                )
            now = conn.execute(
                "SELECT criticality, windows_json FROM deployments "
                "WHERE deployment_id = ?",
                (dep_id,),
            ).fetchone()
            conn.execute(
                "INSERT INTO deployment_history "
                "(deployment_id, day, seq, criticality, windows_json) VALUES (?, ?, ?, ?, ?)",
                (dep_id, change_day, seq, int(now["criticality"]), now["windows_json"]),
            )
            return 200, {"deployment": self._serialize_deployment(conn, dep_id)}

        return self.execute_mutating(
            method="POST",
            path=path,
            auth_headers=auth_headers,
            idempotency_headers=idempotency_headers,
            raw_body=raw_body,
            allowed_roles={"ops"},
            resolve_path_ids=_resolve,
            validate_body=_validate,
            execute_domain=_domain,
        )

    # --- GET /exposures (§9 + Stage 2/3/4 dynamic fix_by, acceptances, bitemporal known) ---

    def handle_get_exposures(
        self,
        *,
        raw_query: str,
        auth_headers: list[str] | None,
    ) -> HttpResponse:
        def _run(conn: sqlite3.Connection, caller: Caller) -> HttpResponse:
            (
                dep_filter,
                eco_filter,
                limit,
                after_cursor,
                as_of_values,
                known_values,
            ) = parse_exposures_query(raw_query)

            if dep_filter is not None:
                dep = conn.execute(
                    "SELECT team_id FROM deployments WHERE deployment_id = ?",
                    (dep_filter,),
                ).fetchone()
                if dep is None:
                    raise not_found(f"Unknown deployment_id '{dep_filter}'")
                if caller.role == "team" and dep["team_id"] != caller.team_id:
                    raise not_found(f"Unknown deployment_id '{dep_filter}'")

            as_of, max_seq = self._resolve_as_of_and_known(
                conn, as_of_values, known_values
            )

            where_clauses: list[str] = []
            params: list[Any] = []
            if as_of is not None:
                where_clauses.append(
                    "e.opened_day <= ? AND (e.closed_day IS NULL OR e.closed_day > ?)"
                )
                params.extend([as_of, as_of])
            if caller.role == "team":
                where_clauses.append("d.team_id = ?")
                params.append(caller.team_id)
            if dep_filter is not None:
                where_clauses.append("e.deployment_id = ?")
                params.append(dep_filter)
            if eco_filter is not None:
                where_clauses.append("e.ecosystem = ?")
                params.append(eco_filter)
            if after_cursor is not None:
                where_clauses.append(
                    "(e.deployment_id > ? OR (e.deployment_id = ? AND e.advisory_id > ?))"
                )
                params.extend([after_cursor[0], after_cursor[0], after_cursor[1]])

            cur = conn.cursor()
            cur.row_factory = None
            highest_day = self.store.get_highest_accepted_day(conn)
            day_view = highest_day if as_of is None else as_of

            if as_of is None:
                where_sql = (
                    f"WHERE {' AND '.join(where_clauses)}" if where_clauses else ""
                )
                params.append(limit + 1)
                rows = cur.execute(
                    f"""
                    SELECT
                        e.deployment_id,
                        e.advisory_id,
                        e.ecosystem,
                        e.package,
                        e.opened_day,
                        a.severity,
                        a.exploited_day,
                        dp.version
                    FROM exposures e
                    JOIN deployments d ON d.deployment_id = e.deployment_id
                    JOIN advisories a ON a.advisory_id = e.advisory_id
                    JOIN deployment_packages dp
                      ON dp.deployment_id = e.deployment_id
                     AND dp.ecosystem = e.ecosystem
                     AND dp.package = e.package
                    {where_sql}
                    ORDER BY e.deployment_id ASC, e.advisory_id ASC
                    LIMIT ?
                    """,
                    params,
                ).fetchall()

                has_more = len(rows) > limit
                page = rows[:limit]
                dep_ids = sorted({r[0] for r in page})
                acc_map = history.accepted_until_map(
                    conn, day_view, deployment_ids=dep_ids
                )
                has_req = (
                    bool(page)
                    and cur.execute(
                        "SELECT 1 FROM releases WHERE requires_json != '[]' LIMIT 1"
                    ).fetchone()
                    is not None
                )
                if not has_req:
                    exposures = []
                    for dep_id, adv_id, eco, pkg, oday, sev, eday, ver in page:
                        opened_day = int(oday)
                        fix_by = opened_day + sla_days_for_severity(int(sev))
                        acc_until = acc_map.get((dep_id, adv_id))
                        exposures.append(
                            {
                                "deployment_id": dep_id,
                                "advisory_id": adv_id,
                                "ecosystem": eco,
                                "package": pkg,
                                "version": ver,
                                "via": [pkg],
                                "opened_day": opened_day,
                                "fix_by": fix_by,
                                "exploited": eday is not None and int(eday) <= day_view,
                                "overdue": (day_view > fix_by) and (acc_until is None),
                                "accepted_until": acc_until,
                            }
                        )
                    return HttpResponse.json(
                        200, {"exposures": exposures, "has_more": has_more}
                    )

                _running_by_dep, via_by_dep = history.via_for_deployments(
                    conn, dep_ids, None
                )
                exposures = []
                for dep_id, adv_id, eco, pkg, oday, sev, eday, ver in page:
                    opened_day = int(oday)
                    fix_by = opened_day + sla_days_for_severity(int(sev))
                    acc_until = acc_map.get((dep_id, adv_id))
                    exposures.append(
                        {
                            "deployment_id": dep_id,
                            "advisory_id": adv_id,
                            "ecosystem": eco,
                            "package": pkg,
                            "version": ver,
                            "via": via_by_dep[dep_id].get((eco, pkg), []),
                            "opened_day": opened_day,
                            "fix_by": fix_by,
                            "exploited": eday is not None and int(eday) <= day_view,
                            "overdue": (day_view > fix_by) and (acc_until is None),
                            "accepted_until": acc_until,
                        }
                    )
                return HttpResponse.json(
                    200, {"exposures": exposures, "has_more": has_more}
                )

            # Historical (`as_of`) or bitemporal (`as_of` + `known` -> `max_seq`) path.
            dirty_deps_filtered: list[str] = []
            if max_seq is not None:
                raw_dirty = history.dirty_deployments_for_known(conn, as_of, max_seq)
                if raw_dirty:
                    if dep_filter is not None:
                        cand_dirty = [dep_filter] if dep_filter in raw_dirty else []
                    elif caller.role == "team":
                        team_deps = {
                            r[0]
                            for r in cur.execute(
                                "SELECT deployment_id FROM deployments WHERE team_id = ?",
                                (caller.team_id,),
                            ).fetchall()
                        }
                        cand_dirty = sorted(raw_dirty & team_deps)
                    else:
                        cand_dirty = sorted(raw_dirty)
                    if after_cursor is not None:
                        cand_dirty = [d for d in cand_dirty if d >= after_cursor[0]]
                    dirty_deps_filtered = cand_dirty

            if dirty_deps_filtered:
                placeholders = ",".join("?" for _ in dirty_deps_filtered)
                where_clauses.append(f"e.deployment_id NOT IN ({placeholders})")
                params.extend(dirty_deps_filtered)

            where_sql = f"WHERE {' AND '.join(where_clauses)}" if where_clauses else ""
            params.append(limit + 1)

            clean_rows = cur.execute(
                f"""
                SELECT
                    e.deployment_id,
                    e.advisory_id,
                    e.ecosystem,
                    e.package,
                    e.opened_day,
                    a.exploited_day,
                    a.exploited_seq
                FROM exposure_log e
                JOIN deployments d ON d.deployment_id = e.deployment_id
                JOIN advisories a ON a.advisory_id = e.advisory_id
                {where_sql}
                ORDER BY e.deployment_id ASC, e.advisory_id ASC
                LIMIT ?
                """,
                params,
            ).fetchall()

            # Unified tuples: (dep_id, adv_id, eco, pkg, opened_day, sev_or_None, eff_exp_day)
            merged: list[tuple[str, str, str, str, int, int | None, int | None]] = []
            for dep_id, adv_id, eco, pkg, oday, eday, eseq in clean_rows:
                if max_seq is None:
                    eff_exp = None if eday is None else int(eday)
                else:
                    eff_exp = (
                        int(eday)
                        if (
                            eday is not None
                            and eseq is not None
                            and int(eseq) <= max_seq
                        )
                        else None
                    )
                merged.append((dep_id, adv_id, eco, pkg, int(oday), None, eff_exp))

            if dirty_deps_filtered:
                assert max_seq is not None
                # Prune dirty deployments strictly beyond the (limit+1)-th clean row.
                if len(clean_rows) > limit:
                    cutoff_dep = clean_rows[limit][0]
                    dirty_to_replay = [d for d in dirty_deps_filtered if d <= cutoff_dep]
                else:
                    dirty_to_replay = dirty_deps_filtered
                if dirty_to_replay:
                    replayed = history.replay_deployments_at_known(
                        conn, dirty_to_replay, as_of, max_seq, eco_filter=eco_filter
                    )
                    for dep_id in dirty_to_replay:
                        for adv_id, eco, pkg, oday, sev, eff_exp, _ver in replayed.get(
                            dep_id, ()
                        ):
                            if after_cursor is not None and not (
                                (dep_id, adv_id) > after_cursor
                            ):
                                continue
                            merged.append(
                                (dep_id, adv_id, eco, pkg, oday, sev, eff_exp)
                            )
                    merged.sort(key=lambda t: (t[0], t[1]))

            has_more = len(merged) > limit
            page = merged[:limit]
            dep_ids = sorted({r[0] for r in page})
            clean_adv_ids = sorted({r[1] for r in page if r[5] is None})
            running_by_dep, via_by_dep = history.via_for_deployments(
                conn, dep_ids, as_of, max_seq=max_seq
            )
            sev_by_adv = history.advisory_severity_at_batch(
                conn, clean_adv_ids, as_of, max_seq=max_seq
            )
            acc_map = history.accepted_until_map(
                conn, as_of, max_seq=max_seq, deployment_ids=dep_ids
            )
            exposures = []
            for dep_id, adv_id, eco, pkg, opened_day, sev_pre, eff_exp in page:
                key = (eco, pkg)
                running = running_by_dep[dep_id]
                version = running[key][0] if key in running else ""
                via = via_by_dep[dep_id].get(key, [])
                sev = sev_pre if sev_pre is not None else sev_by_adv[adv_id]
                fix_by = opened_day + sla_days_for_severity(sev)
                acc_until = acc_map.get((dep_id, adv_id))
                exposures.append(
                    {
                        "deployment_id": dep_id,
                        "advisory_id": adv_id,
                        "ecosystem": eco,
                        "package": pkg,
                        "version": version,
                        "via": via,
                        "opened_day": opened_day,
                        "fix_by": fix_by,
                        "exploited": eff_exp is not None and eff_exp <= day_view,
                        "overdue": (day_view > fix_by) and (acc_until is None),
                        "accepted_until": acc_until,
                    }
                )
            return HttpResponse.json(
                200, {"exposures": exposures, "has_more": has_more}
            )

        return self.execute_read(
            auth_headers=auth_headers,
            allowed_roles={"team", "ops"},
            handler=_run,
        )

    # --- GET /summary (§11 + Stage 4 dynamic fix_by, acceptances, bitemporal known) ---

    def handle_get_summary(
        self,
        *,
        auth_headers: list[str] | None,
        raw_query: str = "",
    ) -> HttpResponse:
        def _run(conn: sqlite3.Connection, _caller: Caller) -> HttpResponse:
            as_of_values, known_values = parse_summary_query(raw_query)
            as_of, max_seq = self._resolve_as_of_and_known(
                conn, as_of_values, known_values
            )
            if as_of is not None:
                return HttpResponse.json(
                    200, history.summary_as_of(conn, as_of, max_seq=max_seq)
                )
            d = self.store.get_highest_accepted_day(conn)
            sla_sql = (
                "CASE WHEN a.severity >= 90 THEN 7 "
                "WHEN a.severity >= 70 THEN 30 "
                "WHEN a.severity >= 40 THEN 90 "
                "ELSE 180 END"
            )
            overdue_sql = f"(? - e.opened_day) > ({sla_sql})"
            acc_exists_sql = (
                "EXISTS (SELECT 1 FROM acceptances ac "
                "WHERE ac.deployment_id = e.deployment_id "
                "AND ac.advisory_id = e.advisory_id "
                "AND ac.from_day <= ? AND ac.until_day >= ?)"
            )
            cur = conn.cursor()
            cur.row_factory = None
            rows = cur.execute(
                f"""
                SELECT
                    d.criticality,
                    COUNT(*),
                    COALESCE(SUM(CASE WHEN NOT ({acc_exists_sql}) AND {overdue_sql} THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(
                        CASE WHEN a.exploited_day IS NOT NULL AND a.exploited_day <= ?
                             THEN 1 ELSE 0 END
                    ), 0),
                    COALESCE(SUM(
                        CASE WHEN ({acc_exists_sql}) THEN 0 ELSE
                            a.severity
                            * (CASE WHEN a.exploited_day IS NOT NULL AND a.exploited_day <= ?
                                    THEN 10 ELSE 1 END)
                            * (CASE WHEN {overdue_sql} THEN 5 ELSE 1 END)
                        END
                    ), 0)
                FROM exposures e
                JOIN deployments d ON d.deployment_id = e.deployment_id
                JOIN advisories a ON a.advisory_id = e.advisory_id
                GROUP BY e.deployment_id
                """,
                (d, d, d, d, d, d, d, d),
            ).fetchall()

            open_n = overdue = exploited = risk = 0
            for crit, n, ov, ex, wt in rows:
                open_n += int(n)
                overdue += int(ov)
                exploited += int(ex)
                risk += int(crit) * int(wt)

            return HttpResponse.json(
                200,
                {
                    "day": d,
                    "open_exposures": open_n,
                    "overdue": overdue,
                    "exploited_open": exploited,
                    "risk": risk,
                },
            )

        return self.execute_read(
            auth_headers=auth_headers,
            allowed_roles={"ops"},
            handler=_run,
        )
