"""Strict request parsing and field validation helpers (§3, §4, §12)."""

from __future__ import annotations

import json
import re
from typing import Any

from .errors import validation_failed

MAX_INT64 = (1 << 63) - 1

PACKAGE_RE = re.compile(r"\A[a-z0-9][a-z0-9-]{0,63}\Z", re.ASCII)
ID_RE = re.compile(r"\A[A-Za-z0-9_.:-]{1,64}\Z", re.ASCII)
VERSION_RE = re.compile(
    r"\A(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\Z",
    re.ASCII,
)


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


def parse_version(value: Any, field: str = "version") -> tuple[int, int, int]:
    if type(value) is not str:
        raise validation_failed(f"Field '{field}' must be a valid version string")
    m = VERSION_RE.match(value)
    if not m:
        raise validation_failed(f"Field '{field}' must be a valid MAJOR.MINOR.PATCH version")
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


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
            raise validation_failed(f"Field '{field}' contains duplicate day {day_of_week}")
        seen.add(day_of_week)
    return sorted(seen)


def validate_idempotency_key(values: list[str] | None) -> str:
    if not values or len(values) != 1:
        raise validation_failed("Exactly one Idempotency-Key header is required")
    key = values[0]
    if not (1 <= len(key) <= 200):
        raise validation_failed("Idempotency-Key header must be 1 to 200 characters")
    return key
