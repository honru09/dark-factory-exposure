"""Stage 1 business logic and strict §4 request pipeline."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from typing import Any, Callable

from .errors import (
    ApiError,
    conflict,
    forbidden,
    not_found,
    unauthenticated,
    validation_failed,
)
from .store import Caller, ExposureStore
from .validation import (
    canonical_json,
    parse_json_object,
    parse_version,
    reject_extra_keys,
    require_exact_keys,
    validate_criticality,
    validate_day,
    validate_id,
    validate_idempotency_key,
    validate_nonempty_str,
    validate_package,
    validate_windows,
)

RESET_TOP_KEYS = {"teams", "deployments", "feed_token", "scanner_token", "ops_token"}
RESET_TEAM_KEYS = {"team_id", "token"}
RESET_DEPLOYMENT_KEYS = {"deployment_id", "team_id", "criticality", "windows"}
TOKENS_ALLOWED_KEYS = {"day", "token", "role", "team_id"}
RELEASES_REQUIRED_KEYS = {"package", "version", "day"}


@dataclass(frozen=True)
class HttpResponse:
    status: int
    body: bytes | None = None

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
    """Implements Stage 1 endpoints with strict §4 validation ordering."""

    def __init__(self, store: ExposureStore) -> None:
        self.store = store

    # --- Public / test endpoints (no auth) ---

    def handle_health(self) -> HttpResponse:
        return HttpResponse.json(200, {"status": "ok"})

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
            conn.execute("DELETE FROM idempotency_keys")
            conn.execute("DELETE FROM releases")
            conn.execute("DELETE FROM deployments")
            conn.execute("DELETE FROM teams")
            conn.execute("DELETE FROM callers")
            conn.execute("DELETE FROM used_tokens")
            conn.execute(
                "INSERT INTO meta (id, highest_accepted_day) VALUES (1, 0) "
                "ON CONFLICT(id) DO UPDATE SET highest_accepted_day = 0"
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
        with self.store.write_transaction() as conn:
            # 1. Bearer token -> 401 unauthenticated
            token = _extract_bearer_token(auth_headers)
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
            idem_key = validate_idempotency_key(idempotency_headers)
            raw_obj = parse_json_object(raw_body)
            day, validated = validate_body(raw_obj)
            canon_body = canonical_json(raw_obj)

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

    # --- POST /releases (§6) ---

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
        ) -> tuple[int, tuple[str, str, int, int, int, int]]:
            require_exact_keys(obj, RELEASES_REQUIRED_KEYS, context="releases body")
            package = validate_package(obj["package"])
            version = obj["version"]
            major, minor, patch = parse_version(version)
            day = validate_day(obj["day"])
            return day, (package, version, major, minor, patch, day)

        def _domain(
            conn: sqlite3.Connection,
            _caller: Caller,
            _path_ctx: Any,
            data: tuple[str, str, int, int, int, int],
        ) -> tuple[int, dict[str, Any]]:
            package, version, major, minor, patch, day = data
            exists = conn.execute(
                "SELECT 1 FROM releases WHERE package = ? AND version = ?",
                (package, version),
            ).fetchone()
            if exists is not None:
                raise conflict(
                    "already_released",
                    f"Release {package} {version} already exists",
                )
            conn.execute(
                "INSERT INTO releases (package, version, major, minor, patch, day) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (package, version, major, minor, patch, day),
            )
            return 201, {
                "release": {"package": package, "version": version, "day": day}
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
