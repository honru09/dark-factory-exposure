"""Structured API errors matching the Stage 1 & Stage 2 runtime contract."""

from __future__ import annotations

import json
from typing import Any


class ApiError(Exception):
    """Represents a spec-defined HTTP error response."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message

    def to_dict(self) -> dict[str, Any]:
        return {"error": {"code": self.code, "message": self.message}}

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), separators=(",", ":"), ensure_ascii=False)


def unauthenticated(message: str = "Missing or unknown bearer token") -> ApiError:
    return ApiError(401, "unauthenticated", message)


def forbidden(message: str = "Caller is not permitted to perform this action") -> ApiError:
    return ApiError(403, "forbidden", message)


def not_found(message: str = "Resource not found") -> ApiError:
    return ApiError(404, "not_found", message)


def method_not_allowed(message: str = "Method not allowed") -> ApiError:
    return ApiError(405, "method_not_allowed", message)


def validation_failed(message: str) -> ApiError:
    return ApiError(422, "validation_failed", message)


def conflict(code: str, message: str) -> ApiError:
    return ApiError(409, code, message)
