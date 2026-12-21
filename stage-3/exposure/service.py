"""Stage 3 business logic: ecosystems, release requirements, `via`, `as_of`, strict §4 pipeline."""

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
    collect_as_of_only,
    parse_as_of_values,
    parse_exposures_query,
    parse_json_object,
    parse_stored_ranges,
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
EXPLOITED_REQUIRED_KEYS = {"day"}
SCANS_REQUIRED_KEYS = {"day", "packages"}
SCAN_PACKAGE_REQUIRED_KEYS = {"package", "version"}
SCAN_PACKAGE_OPTIONAL_KEYS = {"ecosystem"}
CHANGES_ALLOWED_KEYS = {"day", "criticality", "windows"}
YANKS_REQUIRED_KEYS = {"package", "version", "day"}
YANKS_OPTIONAL_KEYS = {"ecosystem"}
FREEZES_REQUIRED_KEYS = {"deployment_id", "from", "until", "day"}
PLANS_REQUIRED_KEYS = {"day", "slots"}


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
    """Implements Stage 3 endpoints with strict §4 validation ordering."""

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
                "INSERT INTO meta (id, highest_accepted_day, min_as_of_day) VALUES (1, 0, 0) "
                "ON CONFLICT(id) DO UPDATE SET highest_accepted_day = 0, min_as_of_day = 0"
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
                "(deployment_id, day, criticality, windows_json) VALUES (?, 0, ?, ?)",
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
        validate_body: Callable[[dict[str, Any]], tuple[int, Any]],
        execute_domain: Callable[
            [sqlite3.Connection, Caller, Any, Any], tuple[int, dict[str, Any]]
        ],
    ) -> HttpResponse:
        """Run exact §4 check order inside a serialized write transaction."""
        # Step 1 syntax check (401 if missing/malformed header) needs no DB lock.
        token = _extract_bearer_token(auth_headers)

        # Pre-run Step 4 pure-Python parsing/validation outside _write_lock to minimize
        # lock hold time under concurrency, deferring any ApiError until Step 4 so
        # exact §4 precedence (401 -> 403 -> 404 -> 422 -> 409) is preserved.
        pre_err: ApiError | None = None
        idem_key = ""
        day = 0
        validated: Any = None
        canon_body = ""
        try:
            idem_key = validate_idempotency_key(idempotency_headers)
            raw_obj = parse_json_object(raw_body)
            day, validated = validate_body(raw_obj)
            canon_body = canonical_json(raw_obj)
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
            highest_day = self.store.get_highest_accepted_day(conn)
            if day < highest_day:
                err = conflict(
                    "stale_time",
                    f"Request day {day} is lower than highest accepted day {highest_day}",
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
            conn.execute("SAVEPOINT domain_step")
            try:
                status, payload = execute_domain(conn, caller, path_ctx, validated)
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
                self.store.advance_highest_accepted_day(conn, day)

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

    # --- POST /releases (§6 + Stage 2 Ecosystems & Versions) ---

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
                "(ecosystem, package, canon_key, version, day, requires_json) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (
                    ecosystem,
                    package,
                    parsed_ver.canon_key,
                    parsed_ver.text,
                    day,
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
        """Validate `as_of` (422 unless one day min_as_of_day..highest). None means "now".

        `as_of` equal to the highest accepted day is the live view by definition, so it
        is served by the live path and is identical to a request without `as_of`.
        """
        if values is None:
            return None
        highest = self.store.get_highest_accepted_day(conn)
        min_day = self.store.get_min_as_of_day(conn)
        as_of = parse_as_of_values(values, highest, min_day)
        return None if as_of == highest else as_of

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

    # --- POST /advisories (§7 + Stage 2 Ecosystems & Versions) ---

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
                "(advisory_id, ecosystem, package, ranges_json, severity, likelihood, published_day, exploited_day) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, NULL)",
                (adv_id, ecosystem, package, ranges_json, severity, likelihood, day),
            )

            running = conn.execute(
                "SELECT deployment_id, version "
                "FROM deployment_packages WHERE ecosystem = ? AND package = ?",
                (ecosystem, package),
            ).fetchall()
            fix_by = str(day + sla_days_for_severity(severity))
            new_exposures: list[tuple[str, str, str, str, int, str]] = []
            for row in running:
                pv = parse_version(ecosystem, row["version"])
                if version_in_ranges(ecosystem, pv, parsed_ranges):
                    new_exposures.append(
                        (row["deployment_id"], adv_id, ecosystem, package, day, fix_by)
                    )
            if new_exposures:
                conn.executemany(
                    "INSERT INTO exposures "
                    "(deployment_id, advisory_id, ecosystem, package, opened_day, fix_by) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    new_exposures,
                )
                conn.executemany(
                    "INSERT INTO exposure_log "
                    "(deployment_id, advisory_id, ecosystem, package, opened_day, fix_by) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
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

    # --- POST /advisories/{advisory_id}/exploited (§7) ---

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
                "published_day, exploited_day FROM advisories WHERE advisory_id = ?",
                (advisory_id,),
            ).fetchone()
            if row is None:
                raise not_found(f"Unknown advisory_id '{advisory_id}'")
            return row

        def _validate(obj: dict[str, Any]) -> tuple[int, int]:
            require_exact_keys(obj, EXPLOITED_REQUIRED_KEYS, context="exploited body")
            day = validate_day(obj["day"])
            return day, day

        def _domain(
            conn: sqlite3.Connection,
            _caller: Caller,
            adv_row: sqlite3.Row,
            day: int,
        ) -> tuple[int, dict[str, Any]]:
            if adv_row["exploited_day"] is not None:
                raise conflict(
                    "already_exploited",
                    f"Advisory '{advisory_id}' is already flagged exploited",
                )
            conn.execute(
                "UPDATE advisories SET exploited_day = ? WHERE advisory_id = ?",
                (day, advisory_id),
            )
            adv_dict = self._serialize_advisory(adv_row)
            adv_dict["exploited_day"] = day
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

    # --- GET /advisories/{advisory_id} (§7) ---

    def handle_get_advisory(
        self,
        *,
        advisory_id: str,
        auth_headers: list[str] | None,
    ) -> HttpResponse:
        def _run(conn: sqlite3.Connection, _caller: Caller) -> HttpResponse:
            row = conn.execute(
                "SELECT advisory_id, ecosystem, package, ranges_json, severity, likelihood, "
                "published_day, exploited_day FROM advisories WHERE advisory_id = ?",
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
                "UPDATE releases SET yanked_day = ? "
                "WHERE ecosystem = ? AND package = ? AND canon_key = ?",
                (day, ecosystem, package, parsed_ver.canon_key),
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

    # --- POST /plans (Stage 2 shared-slot, freeze-aware, yank-aware) ---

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

    # --- POST /deployments/{deployment_id}/scans (§8, §9 + Stage 2 Ecosystems) ---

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
            conn.execute(
                "INSERT INTO deployment_scans (deployment_id, day, packages_json) "
                "VALUES (?, ?, ?)",
                (
                    dep_id,
                    day,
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

            by_eco: dict[str, dict[str, ParsedVersion]] = {}
            for eco, pkg, pv in parsed_pkgs:
                by_eco.setdefault(eco, {})[pkg] = pv

            matching: dict[str, tuple[str, str, int]] = {}
            for eco, pkg_ver_map in by_eco.items():
                pkg_names = list(pkg_ver_map.keys())
                for offset in range(0, len(pkg_names), 500):
                    chunk = pkg_names[offset : offset + 500]
                    placeholders = ",".join("?" for _ in chunk)
                    adv_rows = conn.execute(
                        f"SELECT advisory_id, package, ranges_json, severity "
                        f"FROM advisories WHERE ecosystem = ? AND package IN ({placeholders})",
                        [eco, *chunk],
                    ).fetchall()
                    for adv in adv_rows:
                        pkg_name = adv["package"]
                        ranges = parse_stored_ranges(eco, adv["ranges_json"])
                        if version_in_ranges(eco, pkg_ver_map[pkg_name], ranges):
                            matching[adv["advisory_id"]] = (
                                eco,
                                pkg_name,
                                int(adv["severity"]),
                            )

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
                    "UPDATE exposure_log SET closed_day = ? "
                    "WHERE deployment_id = ? AND advisory_id = ? AND closed_day IS NULL",
                    [(day, dep_id, adv_id) for adv_id in to_close],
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
                        str(day + sla_days_for_severity(matching[adv_id][2])),
                    )
                    for adv_id in sorted(to_open)
                ]
                conn.executemany(
                    "INSERT INTO exposures "
                    "(deployment_id, advisory_id, ecosystem, package, opened_day, fix_by) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    open_rows,
                )
                conn.executemany(
                    "INSERT INTO exposure_log "
                    "(deployment_id, advisory_id, ecosystem, package, opened_day, fix_by) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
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
            execute_domain=_domain,
        )

    # --- GET /deployments/{deployment_id} (§8) ---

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
            as_of = self._resolve_as_of(conn, collect_as_of_only(raw_query))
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
                "(deployment_id, day, criticality, windows_json) VALUES (?, ?, ?, ?)",
                (dep_id, change_day, int(now["criticality"]), now["windows_json"]),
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

    # --- GET /exposures (§9 + Stage 2 ecosystem filter) ---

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

            as_of = self._resolve_as_of(conn, as_of_values)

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

            where_sql = f"WHERE {' AND '.join(where_clauses)}" if where_clauses else ""
            params.append(limit + 1)

            cur = conn.cursor()
            cur.row_factory = None
            if as_of is None:
                rows = cur.execute(
                    f"""
                    SELECT
                        e.deployment_id,
                        e.advisory_id,
                        e.ecosystem,
                        e.package,
                        e.opened_day,
                        e.fix_by,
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
            else:
                rows = cur.execute(
                    f"""
                    SELECT
                        e.deployment_id,
                        e.advisory_id,
                        e.ecosystem,
                        e.package,
                        e.opened_day,
                        e.fix_by,
                        a.exploited_day
                    FROM exposure_log e
                    JOIN deployments d ON d.deployment_id = e.deployment_id
                    JOIN advisories a ON a.advisory_id = e.advisory_id
                    {where_sql}
                    ORDER BY e.deployment_id ASC, e.advisory_id ASC
                    LIMIT ?
                    """,
                    params,
                ).fetchall()

            has_more = len(rows) > limit
            page = rows[:limit]
            highest_day = self.store.get_highest_accepted_day(conn)
            day_view = highest_day if as_of is None else as_of

            if as_of is None:
                has_req = (
                    bool(page)
                    and cur.execute(
                        "SELECT 1 FROM releases WHERE requires_json != '[]' LIMIT 1"
                    ).fetchone()
                    is not None
                )
                if not has_req:
                    exposures = []
                    for dep_id, adv_id, eco, pkg, oday, fby_raw, eday, ver in page:
                        fix_by = int(fby_raw)
                        exposures.append(
                            {
                                "deployment_id": dep_id,
                                "advisory_id": adv_id,
                                "ecosystem": eco,
                                "package": pkg,
                                "version": ver,
                                "via": [pkg],
                                "opened_day": int(oday),
                                "fix_by": fix_by,
                                "exploited": eday is not None and int(eday) <= day_view,
                                "overdue": day_view > fix_by,
                            }
                        )
                    return HttpResponse.json(
                        200, {"exposures": exposures, "has_more": has_more}
                    )

                dep_ids = sorted({r[0] for r in page})
                _running_by_dep, via_by_dep = history.via_for_deployments(
                    conn, dep_ids, None
                )
                exposures = []
                for dep_id, adv_id, eco, pkg, oday, fby_raw, eday, ver in page:
                    fix_by = int(fby_raw)
                    exposures.append(
                        {
                            "deployment_id": dep_id,
                            "advisory_id": adv_id,
                            "ecosystem": eco,
                            "package": pkg,
                            "version": ver,
                            "via": via_by_dep[dep_id].get((eco, pkg), []),
                            "opened_day": int(oday),
                            "fix_by": fix_by,
                            "exploited": eday is not None and int(eday) <= day_view,
                            "overdue": day_view > fix_by,
                        }
                    )
                return HttpResponse.json(
                    200, {"exposures": exposures, "has_more": has_more}
                )

            dep_ids = sorted({r[0] for r in page})
            running_by_dep, via_by_dep = history.via_for_deployments(
                conn, dep_ids, as_of
            )
            exposures = []
            for dep_id, adv_id, eco, pkg, oday, fby_raw, eday in page:
                key = (eco, pkg)
                running = running_by_dep[dep_id]
                version = running[key][0] if key in running else ""
                via = via_by_dep[dep_id].get(key, [])
                fix_by = int(fby_raw)
                exposures.append(
                    {
                        "deployment_id": dep_id,
                        "advisory_id": adv_id,
                        "ecosystem": eco,
                        "package": pkg,
                        "version": version,
                        "via": via,
                        "opened_day": int(oday),
                        "fix_by": fix_by,
                        "exploited": eday is not None and int(eday) <= day_view,
                        "overdue": day_view > fix_by,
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

    # --- GET /summary (§11, exact integer SQLite aggregation) ---

    def handle_get_summary(
        self,
        *,
        auth_headers: list[str] | None,
        raw_query: str = "",
    ) -> HttpResponse:
        def _run(conn: sqlite3.Connection, _caller: Caller) -> HttpResponse:
            as_of = self._resolve_as_of(conn, collect_as_of_only(raw_query))
            if as_of is not None:
                return HttpResponse.json(200, history.summary_as_of(conn, as_of))
            d = self.store.get_highest_accepted_day(conn)
            d_str = str(d)
            d_len = len(d_str)
            row = conn.execute(
                """
                SELECT
                    COUNT(*) AS open_exposures,
                    COALESCE(SUM(
                        CASE
                            WHEN (? > LENGTH(e.fix_by) OR (? = LENGTH(e.fix_by) AND ? > e.fix_by))
                            THEN 1 ELSE 0
                        END
                    ), 0) AS overdue,
                    COALESCE(SUM(
                        CASE WHEN a.exploited_day IS NOT NULL THEN 1 ELSE 0 END
                    ), 0) AS exploited_open,
                    COALESCE(SUM(
                        d.criticality * a.severity
                        * (CASE WHEN a.exploited_day IS NOT NULL AND a.exploited_day <= ? THEN 10 ELSE 1 END)
                        * (CASE
                            WHEN (? > LENGTH(e.fix_by) OR (? = LENGTH(e.fix_by) AND ? > e.fix_by))
                            THEN 5 ELSE 1
                        END)
                    ), 0) AS risk
                FROM exposures e
                JOIN deployments d ON d.deployment_id = e.deployment_id
                JOIN advisories a ON a.advisory_id = e.advisory_id
                """,
                (d_len, d_len, d_str, d, d_len, d_len, d_str),
            ).fetchone()
            assert row is not None

            return HttpResponse.json(
                200,
                {
                    "day": d,
                    "open_exposures": int(row["open_exposures"]),
                    "overdue": int(row["overdue"]),
                    "exploited_open": int(row["exploited_open"]),
                    "risk": int(row["risk"]),
                },
            )

        return self.execute_read(
            auth_headers=auth_headers,
            allowed_roles={"ops"},
            handler=_run,
        )
