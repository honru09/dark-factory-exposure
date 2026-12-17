"""Strict request parsing and field validation helpers for Stage 2 (§3, §4, §12)."""

from __future__ import annotations

import json
import re
import urllib.parse
from typing import Any

from .errors import validation_failed
from .versions import (
    ParsedRange,
    parse_version,
    validate_ecosystem,
)

MAX_INT64 = (1 << 63) - 1

PACKAGE_RE = re.compile(r"\A[a-z0-9][a-z0-9-]{0,63}\Z", re.ASCII)
ID_RE = re.compile(r"\A[A-Za-z0-9_.:-]{1,64}\Z", re.ASCII)
POSITIVE_INT_STR_RE = re.compile(r"\A[1-9][0-9]{0,8}\Z", re.ASCII)
RANGE_REQUIRED_KEYS = {"introduced", "fixed"}
EXPOSURES_QUERY_KEYS = {"deployment_id", "ecosystem", "limit", "after"}


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant not allowed: {token}")


def parse_json_object(raw_body: bytes) -> dict[str, Any]:
    """Parse raw UTF-8 bytes as a strict JSON object (no NaN/Infinity)."""
    if not raw_body:
        raise validation_failed("Request body must be a JSON object")
    try:
        text = raw_body.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise validation_failed("Request body must be valid UTF-8") from exc
    try:
        parsed = json.loads(text, parse_constant=_reject_json_constant)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise validation_failed(f"Malformed JSON body: {exc}") from exc
    if type(parsed) is not dict:
        raise validation_failed("Request body must be a JSON object")
    return parsed


def canonical_json(obj: Any) -> str:
    """Deterministic JSON encoding for structural equality checks (§12)."""
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def require_exact_keys(
    obj: dict[str, Any], required: set[str], context: str = "body"
) -> None:
    keys = set(obj.keys())
    extra = keys - required
    if extra:
        raise validation_failed(
            f"Unexpected field(s) in {context}: {', '.join(sorted(extra))}"
        )
    missing = required - keys
    if missing:
        raise validation_failed(
            f"Missing required field(s) in {context}: {', '.join(sorted(missing))}"
        )


def reject_extra_keys(
    obj: dict[str, Any], allowed: set[str], context: str = "body"
) -> None:
    extra = set(obj.keys()) - allowed
    if extra:
        raise validation_failed(
            f"Unexpected field(s) in {context}: {', '.join(sorted(extra))}"
        )


def require_keys_with_optional(
    obj: dict[str, Any],
    required: set[str],
    optional: set[str],
    context: str = "body",
) -> None:
    keys = set(obj.keys())
    extra = keys - (required | optional)
    if extra:
        raise validation_failed(
            f"Unexpected field(s) in {context}: {', '.join(sorted(extra))}"
        )
    missing = required - keys
    if missing:
        raise validation_failed(
            f"Missing required field(s) in {context}: {', '.join(sorted(missing))}"
        )


def validate_strict_int(
    value: Any, field: str, min_val: int = 0, max_val: int = MAX_INT64
) -> int:
    if type(value) is not int:
        raise validation_failed(f"Field '{field}' must be an integer")
    if value < min_val or value > max_val:
        raise validation_failed(
            f"Field '{field}' must be between {min_val} and {max_val}"
        )
    return value


def validate_day(value: Any, field: str = "day") -> int:
    return validate_strict_int(value, field, min_val=0, max_val=MAX_INT64)


def validate_nonempty_str(value: Any, field: str) -> str:
    if type(value) is not str or len(value) == 0:
        raise validation_failed(f"Field '{field}' must be a non-empty string")
    return value


def validate_id(value: Any, field: str) -> str:
    if type(value) is not str or not ID_RE.match(value):
        raise validation_failed(f"Field '{field}' must be a valid identifier")
    return value


def validate_package(value: Any, field: str = "package") -> str:
    if type(value) is not str or not PACKAGE_RE.match(value):
        raise validation_failed(f"Field '{field}' must be a valid package name")
    return value


def validate_optional_ecosystem(
    obj: dict[str, Any], field: str = "ecosystem"
) -> str:
    if "ecosystem" not in obj:
        return "plain"
    return validate_ecosystem(obj["ecosystem"], field)


def validate_criticality(value: Any, field: str = "criticality") -> int:
    return validate_strict_int(value, field, min_val=1, max_val=5)


def validate_windows(value: Any, field: str = "windows") -> list[int]:
    if type(value) is not list or len(value) == 0:
        raise validation_failed(
            f"Field '{field}' must be a non-empty list of distinct integers 0..6"
        )
    seen: set[int] = set()
    for idx, item in enumerate(value):
        day_of_week = validate_strict_int(item, f"{field}[{idx}]", min_val=0, max_val=6)
        if day_of_week in seen:
            raise validation_failed(
                f"Field '{field}' contains duplicate day {day_of_week}"
            )
        seen.add(day_of_week)
    return sorted(seen)


def validate_idempotency_key(values: list[str] | None) -> str:
    if not values or len(values) != 1:
        raise validation_failed("Exactly one Idempotency-Key header is required")
    key = values[0]
    if not (1 <= len(key) <= 200):
        raise validation_failed("Idempotency-Key header must be 1 to 200 characters")
    return key


def validate_ranges(
    ecosystem: str, value: Any, field: str = "ranges"
) -> tuple[list[dict[str, str | None]], list[ParsedRange]]:
    """Validate 1..10 half-open [introduced, fixed) ranges in ecosystem order."""
    if type(value) is not list or not (1 <= len(value) <= 10):
        raise validation_failed(f"Field '{field}' must be a list of 1 to 10 ranges")
    raw_ranges: list[dict[str, str | None]] = []
    parsed_ranges: list[ParsedRange] = []
    for idx, item in enumerate(value):
        if type(item) is not dict:
            raise validation_failed(f"{field}[{idx}] must be an object")
        require_exact_keys(item, RANGE_REQUIRED_KEYS, context=f"{field}[{idx}]")
        intro_raw = item["introduced"]
        fixed_raw = item["fixed"]
        intro_ver = (
            None
            if intro_raw is None
            else parse_version(ecosystem, intro_raw, f"{field}[{idx}].introduced")
        )
        fixed_ver = (
            None
            if fixed_raw is None
            else parse_version(ecosystem, fixed_raw, f"{field}[{idx}].fixed")
        )
        if intro_ver is not None and fixed_ver is not None and not (intro_ver < fixed_ver):
            raise validation_failed(
                f"{field}[{idx}].introduced must be strictly older than fixed"
            )
        raw_ranges.append({"introduced": intro_raw, "fixed": fixed_raw})
        parsed_ranges.append((intro_ver, fixed_ver))
    return raw_ranges, parsed_ranges


def parse_stored_ranges(ecosystem: str, ranges_json: str) -> list[ParsedRange]:
    """Decode validated JSON ranges stored in SQLite into ParsedVersion bounds."""
    items = json.loads(ranges_json)
    result: list[ParsedRange] = []
    for item in items:
        intro = (
            None
            if item["introduced"] is None
            else parse_version(ecosystem, item["introduced"])
        )
        fixed = (
            None
            if item["fixed"] is None
            else parse_version(ecosystem, item["fixed"])
        )
        result.append((intro, fixed))
    return result


def sla_days_for_severity(severity: int) -> int:
    """Return SLA window in days for an exposure opened with given severity (§9)."""
    if severity >= 90:
        return 7
    if severity >= 70:
        return 30
    if severity >= 40:
        return 90
    return 180


def parse_exposures_query(
    raw_query: str,
) -> tuple[str | None, str | None, int, tuple[str, str] | None]:
    """Strictly validate GET /exposures query parameters (§9 + Stage 2 ecosystem)."""
    if not raw_query:
        return None, None, 100, None
    try:
        pairs = urllib.parse.parse_qsl(
            raw_query, keep_blank_values=True, strict_parsing=True
        )
    except ValueError as exc:
        raise validation_failed("Malformed query string") from exc

    params: dict[str, str] = {}
    for key, val in pairs:
        if key not in EXPOSURES_QUERY_KEYS:
            raise validation_failed(f"Unknown query parameter '{key}'")
        if key in params:
            raise validation_failed(f"Duplicate query parameter '{key}'")
        params[key] = val

    eco_filter: str | None = None
    if "ecosystem" in params:
        eco_filter = validate_ecosystem(params["ecosystem"], "ecosystem")

    limit = 100
    if "limit" in params:
        raw_limit = params["limit"]
        if not POSITIVE_INT_STR_RE.match(raw_limit):
            raise validation_failed("Query parameter 'limit' must be an integer 1..500")
        limit = int(raw_limit)
        if not (1 <= limit <= 500):
            raise validation_failed("Query parameter 'limit' must be between 1 and 500")

    after_cursor: tuple[str, str] | None = None
    if "after" in params:
        raw_after = params["after"]
        parts = raw_after.split("/")
        if len(parts) != 2 or not ID_RE.match(parts[0]) or not ID_RE.match(parts[1]):
            raise validation_failed(
                "Query parameter 'after' must be '<deployment_id>/<advisory_id>'"
            )
        after_cursor = (parts[0], parts[1])

    dep_filter = params.get("deployment_id")
    return dep_filter, eco_filter, limit, after_cursor
