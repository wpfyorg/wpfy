"""Feature module: bounded site backup listing, creation, and restore."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .. import agent_contract
from ..site_layout import backup_site, list_backup_archives, restore_site
from ..site_runtime import docker_available, runtime_skip_requested

_ACTION_VALUES = ("list", "create", "restore")
_MAX_ARCHIVES = 100
_MAX_ARCHIVE_NAME = 128
_MAX_MESSAGE = 300
_MAX_SIZE = 10**15

_DOMAIN_SCHEMA: dict[str, Any] = {"type": "string", "format": "domain", "max": 253}

_PARAMS_SCHEMA: dict[str, Any] = {
    "type": "object",
    "fields": {
        "action": {"type": "string", "enum": list(_ACTION_VALUES)},
        "archive": {"type": "string", "format": "archive", "max": _MAX_ARCHIVE_NAME},
        "confirm": {"type": "string", "max": 253},
    },
    "required": ["action"],
}

_BACKUP_SCHEMA: dict[str, Any] = {
    "type": "object",
    "fields": {
        "name": {"type": "string", "min": 1, "max": _MAX_ARCHIVE_NAME},
        "size_bytes": {"type": "integer", "min": 0, "max": _MAX_SIZE},
        "created_at": {"type": "string", "max": 40},
    },
    "required": ["name", "size_bytes", "created_at"],
}

_RESULT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "fields": {
        "domain": _DOMAIN_SCHEMA,
        "action": {"type": "string", "enum": list(_ACTION_VALUES)},
        "backups": {"type": "array", "items": _BACKUP_SCHEMA, "max": _MAX_ARCHIVES},
        "message": {"type": "string", "max": _MAX_MESSAGE},
    },
    "required": ["domain", "action", "backups", "message"],
}

OPERATIONS: dict[str, dict[str, Any]] = {
    "backups.manage": {
        "params": _PARAMS_SCHEMA,
        "result": _RESULT_SCHEMA,
        "domain_required": True,
        "destructive": True,
    }
}


def _message(value: Any) -> str:
    text = agent_contract.sanitize_text(value, _MAX_MESSAGE)
    return text or "backup operation failed"


def _outcome(
    domain: str,
    action: str,
    code: str,
    message: Any,
    backups: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "ok": code == "ok",
        "code": code,
        "data": {
            "domain": domain,
            "action": action,
            "backups": list(backups or [])[:_MAX_ARCHIVES],
            "message": _message(message),
        },
    }


def _safe_listing(domain: str) -> list[dict[str, Any]]:
    """Return bounded archive metadata without paths or secrets."""
    try:
        return _collect_listing(domain)
    except Exception:
        return []


def _collect_listing(domain: str) -> list[dict[str, Any]]:
    archives = list_backup_archives(domain)
    entries: list[dict[str, Any]] = []
    for archive in archives:
        if len(entries) >= _MAX_ARCHIVES:
            break
        try:
            path = Path(archive)
            name = path.name
            if not name or len(name) > _MAX_ARCHIVE_NAME:
                continue
            stat = path.stat()
            created_at = datetime.fromtimestamp(stat.st_mtime, timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            )
            entries.append(
                {
                    "name": name,
                    "size_bytes": min(max(int(stat.st_size), 0), _MAX_SIZE),
                    "created_at": created_at,
                }
            )
        except (OSError, TypeError, ValueError, OverflowError):
            continue
    return entries


def _list_backups(domain: str) -> list[Path]:
    return [Path(item) for item in list_backup_archives(domain) if isinstance(item, (str, Path))]


def execute(operation: str, domain: str, params: dict[str, Any]) -> dict[str, Any]:
    if operation != "backups.manage":
        return {"ok": False, "code": "rejected"}
    try:
        agent_contract.validate(_PARAMS_SCHEMA, params)
        agent_contract.validate(_DOMAIN_SCHEMA, domain)
    except agent_contract.ContractError:
        return {"ok": False, "code": "rejected"}

    action = params["action"]

    if action == "list":
        try:
            backups = _collect_listing(domain)
        except Exception:
            return _outcome(domain, action, "failed", "unable to list backups")
        return _outcome(domain, action, "ok", f"found {len(backups)} backup archive(s)", backups)

    if action == "create":
        if runtime_skip_requested() or not docker_available():
            return _outcome(
                domain,
                action,
                "skipped",
                "backup skipped: Docker runtime is unavailable",
                _safe_listing(domain),
            )
        try:
            result = backup_site(domain)
        except Exception:
            return _outcome(
                domain, action, "failed", "backup creation failed", _safe_listing(domain)
            )
        backups = _safe_listing(domain)
        if getattr(result, "skipped", False):
            return _outcome(
                domain, action, "skipped", "backup skipped by runtime policy", backups
            )
        if getattr(result, "exit_code", 1) == 0:
            return _outcome(domain, action, "ok", "backup created", backups)
        return _outcome(domain, action, "failed", "backup creation failed", backups)

    # restore
    archive = params.get("archive")
    confirm = params.get("confirm")
    if not isinstance(archive, str) or not archive or not isinstance(confirm, str) or not confirm:
        return _outcome(
            domain,
            action,
            "rejected",
            "restore requires an archive and confirmation",
            _safe_listing(domain),
        )
    if confirm != archive:
        return _outcome(
            domain,
            action,
            "rejected",
            "restore confirmation must exactly match the archive name",
            _safe_listing(domain),
        )
    try:
        archives = _list_backups(domain)
    except Exception:
        return _outcome(domain, action, "failed", "unable to list backups")
    target = next((path for path in archives if path.name == archive), None)
    if target is None:
        return _outcome(
            domain,
            action,
            "rejected",
            "backup archive not found",
            _safe_listing(domain),
        )
    try:
        result = restore_site(domain, str(target))
    except Exception:
        return _outcome(domain, action, "failed", "restore failed", _safe_listing(domain))
    backups = _safe_listing(domain)
    if getattr(result, "skipped", False):
        return _outcome(domain, action, "skipped", "restore skipped", backups)
    if getattr(result, "exit_code", 1) == 0:
        return _outcome(domain, action, "ok", f"site restored from {archive}", backups)
    return _outcome(domain, action, "failed", "restore failed", backups)
