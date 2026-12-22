"""Typed, bounded contract shared by outbound agent feature modules.

Schemas are plain dicts so the same shape can be mirrored in the Worker's
cloudflare/src/contract.mjs. Only explicit fields survive validation.
"""
from __future__ import annotations

import math
import re
from typing import Any

MAX_RESULT_BYTES = 16_384
DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
EMAIL_RE = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9.-]{1,253}$")
IDENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
ARCHIVE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")


class ContractError(ValueError):
    """A request or result does not match the typed contract."""


def _fail(path: str, message: str) -> None:
    raise ContractError(f"{path}: {message}")


def validate_string(schema: dict[str, Any], value: Any, path: str) -> None:
    if not isinstance(value, str):
        _fail(path, "must be a string")
    minimum = schema.get("min", 0)
    maximum = schema.get("max", 4096)
    if not minimum <= len(value) <= maximum:
        _fail(path, "length out of range")
    enum = schema.get("enum")
    if enum is not None and value not in enum:
        _fail(path, "not an allowed value")
    pattern = schema.get("pattern")
    if pattern is not None and re.fullmatch(pattern, value) is None:
        _fail(path, "invalid format")
    fmt = schema.get("format")
    if fmt == "domain":
        if len(value) > 253 or DOMAIN_RE.fullmatch(value) is None:
            _fail(path, "invalid domain")
    elif fmt == "email":
        if EMAIL_RE.fullmatch(value) is None or ".." in value:
            _fail(path, "invalid email")
    elif fmt == "identifier":
        if IDENT_RE.fullmatch(value) is None:
            _fail(path, "invalid identifier")
    elif fmt == "archive":
        if ARCHIVE_RE.fullmatch(value) is None or value in (".", ".."):
            _fail(path, "invalid archive name")
    elif fmt == "host":
        if HOST_RE.fullmatch(value) is None or ".." in value:
            _fail(path, "invalid host")
    multiline = schema.get("multiline", False)
    for char in value:
        code = ord(char)
        if code < 0x20 and not (multiline and char in "\n\t"):
            _fail(path, "control characters are not allowed")
        if code == 0x7F:
            _fail(path, "control characters are not allowed")


def validate(schema: dict[str, Any], value: Any, path: str = "value") -> None:
    if not isinstance(schema, dict):
        _fail(path, "invalid schema")
    kind = schema.get("type")
    if kind == "object":
        if not isinstance(value, dict):
            _fail(path, "must be an object")
        fields = schema.get("fields", {})
        required = schema.get("required", [])
        for key in value:
            if key not in fields:
                _fail(path, f"unexpected field {key!r}")
        for key in required:
            if key not in value:
                _fail(path, f"missing field {key!r}")
        for key, item in value.items():
            validate(fields[key], item, f"{path}.{key}")
        return
    if kind == "array":
        if not isinstance(value, list):
            _fail(path, "must be an array")
        if len(value) > schema.get("max", 100):
            _fail(path, "too many items")
        for index, item in enumerate(value):
            validate(schema.get("items", {"type": "null"}), item, f"{path}[{index}]")
        return
    if kind == "string":
        validate_string(schema, value, path)
        return
    if kind == "integer":
        if isinstance(value, bool) or not isinstance(value, int):
            _fail(path, "must be an integer")
        if value < schema.get("min", -(2**31)) or value > schema.get("max", 2**31 - 1):
            _fail(path, "integer out of range")
        return
    if kind == "number":
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            _fail(path, "must be a number")
        if isinstance(value, float) and not math.isfinite(value):
            _fail(path, "must be a finite number")
        if value < schema.get("min", -(2**31)) or value > schema.get("max", 2**31 - 1):
            _fail(path, "number out of range")
        return
    if kind == "boolean":
        if not isinstance(value, bool):
            _fail(path, "must be a boolean")
        return
    if kind == "null":
        if value is not None:
            _fail(path, "must be null")
        return
    _fail(path, "unknown schema type")


def sanitize_text(value: Any, max_len: int = 2000, *, multiline: bool = False) -> str:
    """Strip control characters and bound an untrusted local output string."""
    if not isinstance(value, str):
        value = "" if value is None else str(value)
    allowed = "\n\t" if multiline else ""
    cleaned = "".join(
        char for char in value
        if (char in allowed or (ord(char) >= 0x20 and ord(char) != 0x7F))
    )
    return cleaned[:max_len]


def validate_result(outcome: dict[str, Any], result_schema: dict[str, Any]) -> dict[str, Any]:
    """Validate a feature result envelope and bound its serialized size."""
    if not isinstance(outcome, dict):
        raise ContractError("result must be an object")
    allowed = {"ok", "code", "data"}
    if not set(outcome) <= allowed or "ok" not in outcome or "code" not in outcome:
        raise ContractError("result envelope is invalid")
    if not isinstance(outcome["ok"], bool) or outcome["code"] not in {
            "ok", "failed", "skipped", "interrupted", "expired", "rejected"}:
        raise ContractError("result envelope is invalid")
    if outcome["ok"] != (outcome["code"] == "ok"):
        raise ContractError("result envelope is inconsistent")
    if "data" in outcome:
        validate(result_schema, outcome["data"], "data")
        import json
        try:
            encoded = json.dumps(outcome["data"], separators=(",", ":"), ensure_ascii=True, allow_nan=False)
        except (TypeError, ValueError):
            raise ContractError("result data is not JSON-serializable") from None
        if len(encoded.encode("utf-8")) > MAX_RESULT_BYTES:
            raise ContractError("result data exceeds protocol limit")
    return outcome
