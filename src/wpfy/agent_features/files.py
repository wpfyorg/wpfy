"""Feature module: bounded site file manager operations."""
from __future__ import annotations

import base64
import binascii
import hashlib
import io
import json
from typing import Any

from .. import files as file_ops
from ..agent_contract import (
    ContractError,
    MAX_RESULT_BYTES,
    sanitize_text,
    validate,
    validate_result,
)
from ..site_paths import validate_domain

ACTIONS = (
    "list", "read", "write", "read_chunk", "write_chunk",
    "mkdir", "rename", "delete", "chmod",
)
MAX_PATH = 512
MAX_CONTENT = 65536
MAX_ENTRIES = 200
MAX_MESSAGE = 200
MAX_SIZE = 10**15
# Chunked transfers keep every job request/result well below the 16 KiB
# protocol result limit and the 64 KiB request limit.
MAX_CHUNK_BYTES = 8192
MAX_CHUNK_B64 = ((MAX_CHUNK_BYTES + 2) // 3) * 4
MAX_CHUNKED_FILE_BYTES = 1024 * 1024
VERSION_PATTERN = "^[a-f0-9]{64}$"
BASE64_PATTERN = "^[A-Za-z0-9+/]*={0,2}$"

PARAMS_SCHEMA: dict[str, Any] = {
    "type": "object",
    "fields": {
        "action": {"type": "string", "enum": list(ACTIONS)},
        "path": {"type": "string", "max": MAX_PATH},
        "to_path": {"type": "string", "max": MAX_PATH},
        "content": {"type": "string", "max": MAX_CONTENT, "multiline": True},
        "content_b64": {"type": "string", "max": MAX_CHUNK_B64, "pattern": BASE64_PATTERN},
        "offset": {"type": "integer", "min": 0, "max": MAX_CHUNKED_FILE_BYTES},
        "length": {"type": "integer", "min": 1, "max": MAX_CHUNK_BYTES},
        "expected_size": {"type": "integer", "min": 0, "max": MAX_CHUNKED_FILE_BYTES},
        "expected_version": {"type": "string", "max": 64, "pattern": VERSION_PATTERN},
        "truncate": {"type": "boolean"},
        "final": {"type": "boolean"},
        "mode": {"type": "string", "pattern": "^[0-7]{3,4}$"},
        "confirm": {"type": "string", "max": MAX_PATH},
    },
    "required": ["action", "path"],
}

RESULT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "fields": {
        "domain": {"type": "string", "max": 253, "format": "domain"},
        "action": {"type": "string", "enum": list(ACTIONS)},
        "path": {"type": "string", "max": MAX_PATH},
        "entries": {
            "type": "array",
            "max": MAX_ENTRIES,
            "items": {
                "type": "object",
                "fields": {
                    "name": {"type": "string", "max": 255},
                    "type": {"type": "string", "max": 16},
                    "size": {"type": "integer", "min": 0, "max": MAX_SIZE},
                },
                "required": ["name", "type", "size"],
            },
        },
        "content": {"type": "string", "max": MAX_CONTENT, "multiline": True},
        "content_b64": {"type": "string", "max": MAX_CHUNK_B64, "pattern": BASE64_PATTERN},
        "offset": {"type": "integer", "min": 0, "max": MAX_SIZE},
        "length": {"type": "integer", "min": 0, "max": MAX_CHUNK_BYTES},
        "written": {"type": "integer", "min": 0, "max": MAX_CHUNK_BYTES},
        "size": {"type": "integer", "min": 0, "max": MAX_SIZE},
        "version": {"type": "string", "max": 64, "pattern": VERSION_PATTERN},
        "next_offset": {"type": "integer", "min": 0, "max": MAX_SIZE},
        "eof": {"type": "boolean"},
        "complete": {"type": "boolean"},
        "message": {"type": "string", "max": MAX_MESSAGE},
    },
    "required": ["domain", "action", "path"],
}

OPERATIONS: dict[str, dict[str, Any]] = {
    "files.manage": {
        "params": PARAMS_SCHEMA,
        "result": RESULT_SCHEMA,
        "domain_required": True,
        # Delete is destructive only for action=delete and requires confirm == path.
        "destructive": False,
    }
}

_DESTRUCTIVE_ACTIONS = frozenset({"delete"})
_SENSITIVE_BASENAMES = frozenset({
    ".env", "wp-config.php", "htpasswd", ".htpasswd", "id_rsa", "id_ed25519",
})
_SENSITIVE_SUFFIXES = (".pem", ".key")
_CONTENT_ACTIONS = frozenset({"read", "write", "read_chunk", "write_chunk"})


def _sensitive_path(path: str) -> bool:
    try:
        normalised = file_ops.normalise_path(path)
    except ValueError:
        return False
    parts = [part.lower() for part in normalised.split("/") if part]
    if not parts:
        return False
    base = parts[-1]
    if base in _SENSITIVE_BASENAMES or base.startswith(".env.") or base.startswith("wp-config.php."):
        return True
    if base.endswith(_SENSITIVE_SUFFIXES) or ".ssh" in parts:
        return True
    return False


def _rejected() -> dict[str, Any]:
    return {"ok": False, "code": "rejected"}


def _failed(domain: str, action: str, path: str, message: str) -> dict[str, Any]:
    outcome = {
        "ok": False,
        "code": "failed",
        "data": {
            "domain": domain,
            "action": action,
            "path": sanitize_text(path, MAX_PATH),
            "message": sanitize_text(message, MAX_MESSAGE) or "file operation failed",
        },
    }
    return outcome


def _clean_entry(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    name = raw.get("name")
    kind = raw.get("type")
    size = raw.get("size")
    if not isinstance(name, str) or not isinstance(kind, str):
        return None
    if isinstance(size, bool) or not isinstance(size, int):
        size = 0
    size = max(0, min(size, MAX_SIZE))
    return {
        "name": sanitize_text(name, 255),
        "type": sanitize_text(kind, 16),
        "size": size,
    }


def _result_path(result: Any, fallback: str) -> str:
    if isinstance(result, dict):
        candidate = result.get("path")
        if isinstance(candidate, str):
            return sanitize_text(candidate, MAX_PATH)
    return sanitize_text(fallback, MAX_PATH)


def _fit_entries(data: dict[str, Any], entries: list[dict[str, Any]], truncated_note: str) -> None:
    data["entries"] = entries
    if len(json.dumps(data, separators=(",", ":")).encode("utf-8")) <= MAX_RESULT_BYTES:
        return
    data["message"] = truncated_note
    while entries and len(json.dumps(data, separators=(",", ":")).encode("utf-8")) > MAX_RESULT_BYTES:
        entries.pop()


def _version(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_current(domain: str, path: str, *, allow_missing: bool = False) -> bytes:
    try:
        download = file_ops.open_download(domain, path)
    except FileNotFoundError:
        if allow_missing:
            return b""
        raise
    with download.stream:
        if download.size > MAX_CHUNKED_FILE_BYTES:
            raise ValueError(f"file exceeds the {MAX_CHUNKED_FILE_BYTES}-byte chunked transfer limit")
        data = download.stream.read(MAX_CHUNKED_FILE_BYTES + 1)
    if len(data) > MAX_CHUNKED_FILE_BYTES:
        raise ValueError(f"file exceeds the {MAX_CHUNKED_FILE_BYTES}-byte chunked transfer limit")
    return data


def _decode_chunk(value: str) -> bytes:
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("invalid base64 content") from None
    if base64.b64encode(raw).decode("ascii") != value:
        raise ValueError("invalid base64 content")
    if len(raw) > MAX_CHUNK_BYTES:
        raise ValueError(f"chunk exceeds the {MAX_CHUNK_BYTES}-byte limit")
    return raw


def _check_expected(data: bytes, params: dict[str, Any]) -> None:
    expected_size = params.get("expected_size")
    if expected_size is not None and len(data) != expected_size:
        raise ValueError("file size changed since it was read")
    expected_version = params.get("expected_version")
    if expected_version is not None and _version(data) != expected_version:
        raise ValueError("file version changed since it was read")


def _encode_chunk(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def execute(operation: str, domain: str, params: dict[str, Any]) -> dict[str, Any]:
    if operation != "files.manage" or not isinstance(params, dict):
        return _rejected()
    try:
        validate(PARAMS_SCHEMA, params)
    except ContractError:
        return _rejected()
    try:
        if not isinstance(domain, str):
            raise ValueError("invalid domain")
        validate_domain(domain)
    except (TypeError, ValueError):
        return _rejected()

    action = params["action"]
    path = params["path"]

    if action == "rename" and "to_path" not in params:
        return _rejected()
    if action == "write" and "content" not in params:
        return _rejected()
    if action == "read_chunk" and ("offset" not in params or "length" not in params):
        return _rejected()
    if action == "write_chunk" and ("offset" not in params or "content_b64" not in params):
        return _rejected()
    if action == "chmod" and "mode" not in params:
        return _rejected()
    if action in _DESTRUCTIVE_ACTIONS:
        if "confirm" not in params or params["confirm"] != path:
            return _rejected()
    if action in _CONTENT_ACTIONS and _sensitive_path(path):
        return _failed(domain, action, path, "sensitive file access is not allowed")

    try:
        if action == "list":
            result = file_ops.list_files(domain, path)
            raw_entries = result.get("entries", []) if isinstance(result, dict) else []
            if not isinstance(raw_entries, list):
                raw_entries = []
            entries: list[dict[str, Any]] = []
            for item in raw_entries[:MAX_ENTRIES]:
                cleaned = _clean_entry(item)
                if cleaned is not None:
                    entries.append(cleaned)
            data: dict[str, Any] = {
                "domain": domain,
                "action": action,
                "path": _result_path(result, path),
                "entries": entries,
                "message": f"Listed {len(entries)} entries",
            }
            if len(raw_entries) > MAX_ENTRIES:
                data["message"] = f"Showing first {MAX_ENTRIES} entries"
            _fit_entries(data, entries, "Listing truncated to fit result limit")
            outcome: dict[str, Any] = {"ok": True, "code": "ok", "data": data}
        elif action == "read":
            result = file_ops.read_file(domain, path)
            content = result.get("content") if isinstance(result, dict) else None
            if not isinstance(content, str):
                raise ValueError("file content is unavailable")
            if len(content) > MAX_CONTENT:
                raise ValueError(f"file exceeds the {MAX_CONTENT}-character limit")
            content = sanitize_text(content, MAX_CONTENT, multiline=True)
            data = {
                "domain": domain,
                "action": action,
                "path": _result_path(result, path),
                "content": content,
                "message": "File read",
            }
            if len(json.dumps(data, separators=(",", ":")).encode("utf-8")) > MAX_RESULT_BYTES:
                return _failed(domain, action, path, "file exceeds the remote result size limit")
            outcome = {"ok": True, "code": "ok", "data": data}
        elif action == "read_chunk":
            data_bytes = _read_current(domain, path)
            _check_expected(data_bytes, params)
            offset = params["offset"]
            length = params["length"]
            if offset > len(data_bytes):
                raise ValueError("offset is beyond the end of the file")
            chunk = data_bytes[offset:offset + length]
            eof = offset + len(chunk) >= len(data_bytes)
            data = {
                "domain": domain,
                "action": action,
                "path": file_ops.normalise_path(path),
                "offset": offset,
                "length": len(chunk),
                "size": len(data_bytes),
                "version": _version(data_bytes),
                "content_b64": _encode_chunk(chunk),
                "next_offset": offset + len(chunk),
                "eof": eof,
                "message": f"Read {len(chunk)} bytes at offset {offset}",
            }
            outcome = {"ok": True, "code": "ok", "data": data}
        elif action == "write_chunk":
            try:
                chunk = _decode_chunk(params["content_b64"])
            except ValueError:
                return _rejected()
            current = _read_current(domain, path, allow_missing=True)
            _check_expected(current, params)
            offset = params["offset"]
            if offset > len(current):
                raise ValueError("offset is beyond the end of the file")
            truncate = bool(params.get("truncate", False))
            if truncate:
                updated = current[:offset] + chunk
            else:
                updated = current[:offset] + chunk + current[offset + len(chunk):]
            if len(updated) > MAX_CHUNKED_FILE_BYTES:
                raise ValueError(f"file exceeds the {MAX_CHUNKED_FILE_BYTES}-byte chunked transfer limit")
            result = file_ops.upload_file(domain, path, io.BytesIO(updated), len(updated))
            data = {
                "domain": domain,
                "action": action,
                "path": _result_path(result, path),
                "offset": offset,
                "written": len(chunk),
                "size": len(updated),
                "version": _version(updated),
                "complete": bool(params.get("final", False)),
                "message": f"Wrote {len(chunk)} bytes at offset {offset}",
            }
            outcome = {"ok": True, "code": "ok", "data": data}
        elif action == "write":
            result = file_ops.write_file(domain, path, params["content"])
            data = {
                "domain": domain,
                "action": action,
                "path": _result_path(result, path),
                "message": "File written",
            }
            outcome = {"ok": True, "code": "ok", "data": data}
        elif action == "mkdir":
            result = file_ops.make_directory(domain, path)
            data = {
                "domain": domain,
                "action": action,
                "path": _result_path(result, path),
                "message": "Directory created",
            }
            outcome = {"ok": True, "code": "ok", "data": data}
        elif action == "rename":
            result = file_ops.rename_path(domain, path, params["to_path"])
            data = {
                "domain": domain,
                "action": action,
                "path": _result_path(result, params["to_path"]),
                "message": "Renamed",
            }
            outcome = {"ok": True, "code": "ok", "data": data}
        elif action == "delete":
            result = file_ops.delete_path(domain, path, confirm=params["confirm"])
            data = {
                "domain": domain,
                "action": action,
                "path": _result_path(result, path),
                "message": "Deleted",
            }
            outcome = {"ok": True, "code": "ok", "data": data}
        else:  # chmod
            result = file_ops.chmod_path(domain, path, params["mode"])
            data = {
                "domain": domain,
                "action": action,
                "path": _result_path(result, path),
                "message": "Mode updated",
            }
            outcome = {"ok": True, "code": "ok", "data": data}
    except (ValueError, FileNotFoundError) as exc:
        return _failed(domain, action, path, str(exc))
    except OSError:
        # Host error text can include filesystem paths or sensitive state.
        return _failed(domain, action, path, "file operation failed")

    try:
        validate_result(outcome, RESULT_SCHEMA)
    except ContractError:
        return _failed(domain, action, path, "result could not be encoded safely")
    return outcome
