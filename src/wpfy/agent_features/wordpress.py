"""Feature module: bounded, allowlisted WordPress management via WP-CLI."""
from __future__ import annotations

import json
from typing import Any

from .. import events
from ..agent_contract import ContractError, sanitize_text, validate, validate_result
from ..site_paths import validate_domain
from ..site_runtime import run_wp_cli

ACTIONS = ("info", "plugin_list", "plugin_update", "theme_list", "cache_flush", "cron_list", "user_list")
LIST_ACTIONS = frozenset({"plugin_list", "theme_list", "cron_list", "user_list"})
MAX_MESSAGE = 2000
MAX_ITEMS = 200
MAX_ITEM_LEN = 200
PLUGIN_PATTERN = r"^[a-z0-9][a-z0-9._-]*$"

PARAMS_SCHEMA: dict[str, Any] = {
    "type": "object",
    "fields": {
        "action": {"type": "string", "enum": list(ACTIONS)},
        "plugin": {"type": "string", "min": 1, "max": 100, "pattern": PLUGIN_PATTERN},
        "confirm": {"type": "string", "max": 300},
    },
    "required": ["action"],
}

RESULT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "fields": {
        "domain": {"type": "string", "min": 1, "max": 253},
        "action": {"type": "string", "enum": list(ACTIONS)},
        "message": {"type": "string", "max": MAX_MESSAGE, "multiline": True},
        "items": {
            "type": "array",
            "items": {"type": "string", "max": MAX_ITEM_LEN},
            "max": MAX_ITEMS,
        },
    },
    "required": ["domain", "action", "message", "items"],
}

OPERATIONS: dict[str, dict[str, Any]] = {
    "wordpress.manage": {
        "params": PARAMS_SCHEMA,
        "result": RESULT_SCHEMA,
        "domain_required": True,
        "destructive": False,
    },
}


def wp_args(action: str, plugin: str | None = None) -> tuple[str, ...]:
    """Return the fixed allowlisted WP-CLI argv for one supported action."""
    if action == "info":
        return ("core", "version")
    if action == "plugin_list":
        return ("plugin", "list", "--format=json")
    if action == "plugin_update":
        if not isinstance(plugin, str) or not plugin:
            raise ValueError("plugin is required for plugin_update")
        return ("plugin", "update", plugin)
    if action == "theme_list":
        return ("theme", "list", "--format=json")
    if action == "cache_flush":
        return ("cache", "flush")
    if action == "cron_list":
        return ("cron", "event", "list", "--format=json")
    if action == "user_list":
        return ("user", "list", "--format=json", "--fields=ID,user_login,display_name,roles")
    raise ValueError("unsupported action")


def _clean(value: Any, max_len: int, *, multiline: bool = False) -> str:
    text = events._redact("" if value is None else str(value))
    return sanitize_text(text, max_len, multiline=multiline).strip()


def _line_items(text: str) -> list[str]:
    items: list[str] = []
    for line in text.splitlines():
        cleaned = _clean(line, MAX_ITEM_LEN)
        if cleaned:
            items.append(cleaned)
        if len(items) >= MAX_ITEMS:
            break
    return items


def _row_text(row: Any) -> str:
    if isinstance(row, dict):
        parts = []
        for key in sorted(row):
            value = row[key]
            if not isinstance(value, str):
                value = json.dumps(value, ensure_ascii=True, sort_keys=True)
            parts.append(f"{key}={value}")
        return ", ".join(parts)
    if isinstance(row, str):
        return row
    return json.dumps(row, ensure_ascii=True, sort_keys=True)


def _structured_items(action: str, stdout: str) -> list[str]:
    if action not in LIST_ACTIONS:
        return _line_items(stdout)
    try:
        parsed = json.loads(stdout)
    except (TypeError, ValueError):
        return _line_items(stdout)
    if not isinstance(parsed, list):
        return _line_items(stdout)
    items: list[str] = []
    for row in parsed:
        cleaned = _clean(_row_text(row), MAX_ITEM_LEN)
        if cleaned:
            items.append(cleaned)
        if len(items) >= MAX_ITEMS:
            break
    return items


def _outcome(ok: bool, code: str, data: dict[str, Any] | None = None) -> dict[str, Any]:
    result: dict[str, Any] = {"ok": ok, "code": code}
    if data is not None:
        result["data"] = data
    return validate_result(result, RESULT_SCHEMA)


def execute(operation: str, domain: str, params: dict[str, Any]) -> dict[str, Any]:
    if operation != "wordpress.manage":
        return _outcome(False, "rejected")
    if not isinstance(params, dict):
        return _outcome(False, "rejected")
    try:
        validate(PARAMS_SCHEMA, params)
    except ContractError:
        return _outcome(False, "rejected")
    action = params["action"]
    plugin = params.get("plugin")
    if action == "plugin_update" and not plugin:
        return _outcome(False, "rejected")
    if action in ("plugin_update", "cache_flush") and params.get("confirm") != f"{action}:{domain}":
        return _outcome(False, "rejected")
    if not isinstance(domain, str):
        return _outcome(False, "rejected")
    try:
        validate_domain(domain)
        argv = wp_args(action, plugin if action == "plugin_update" else None)
    except (TypeError, ValueError):
        return _outcome(False, "rejected")

    try:
        process = run_wp_cli(domain, *argv)
    except Exception:
        return _outcome(False, "failed")
    if getattr(process, "skipped", False):
        return _outcome(False, "skipped")

    stdout = getattr(process, "stdout", "") or ""
    stderr = getattr(process, "stderr", "") or ""
    exit_code = getattr(process, "exit_code", 1)
    if exit_code != 0:
        raw = stderr.strip() or stdout.strip() or "wp-cli command failed"
        data = {
            "domain": domain,
            "action": action,
            "message": _clean(raw, MAX_MESSAGE, multiline=True),
            "items": _line_items(stdout) if stdout.strip() else [],
        }
        return _outcome(False, "failed", data)

    raw = stdout.strip() or stderr.strip() or f"{action} completed"
    data = {
        "domain": domain,
        "action": action,
        "message": _clean(raw, MAX_MESSAGE, multiline=True),
        "items": _structured_items(action, stdout),
    }
    return _outcome(True, "ok", data)
