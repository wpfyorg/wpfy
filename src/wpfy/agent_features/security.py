"""Feature module: security settings get/update over the validated site config."""
from __future__ import annotations

from typing import Any

from .. import agent_contract, site_security

_LIST_ITEM_MAX = {"deny_ips": 64, "ua_blocks": 256}
_BOOL_FIELDS = ("cloudflare_only", "login_rate_limit", "fail2ban")

CONFIG_SCHEMA: dict[str, Any] = {
    "type": "object",
    "fields": {
        "cloudflare_only": {"type": "boolean"},
        "login_rate_limit": {"type": "boolean"},
        "fail2ban": {"type": "boolean"},
        "deny_ips": {
            "type": "array",
            "items": {"type": "string", "min": 1, "max": 64},
            "max": 100,
        },
        "ua_blocks": {
            "type": "array",
            "items": {"type": "string", "min": 1, "max": 256},
            "max": 100,
        },
    },
    "required": [],
}

PARAMS_SCHEMA: dict[str, Any] = {
    "type": "object",
    "fields": {
        "action": {"type": "string", "enum": ["get", "update"]},
        "config": CONFIG_SCHEMA,
        "confirm": {"type": "string", "max": 300},
    },
    "required": ["action"],
}

RESULT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "fields": {
        "domain": {"type": "string", "format": "domain", "min": 1, "max": 253},
        "action": {"type": "string", "enum": ["get", "update"]},
        "config": CONFIG_SCHEMA,
        "message": {"type": "string", "min": 1, "max": 200},
        "status": {"type": "string", "enum": ["applied", "staged", "persisted"]},
    },
    "required": ["domain", "action", "config", "message"],
}

OPERATIONS: dict[str, dict[str, Any]] = {
    "security.manage": {
        "params": PARAMS_SCHEMA,
        "result": RESULT_SCHEMA,
        "domain_required": True,
        "destructive": False,
    }
}


def _bounded_list(value: Any, max_len: int) -> list[str]:
    if not isinstance(value, list):
        return []
    items: list[str] = []
    for raw in value:
        if not isinstance(raw, str):
            continue
        cleaned = agent_contract.sanitize_text(raw, max_len).strip()
        if cleaned and cleaned not in items:
            items.append(cleaned)
        if len(items) >= 100:
            break
    return items


def _safe_config(config: Any) -> dict[str, Any]:
    """Project only explicit non-secret security fields, with bounded values."""
    source = config if isinstance(config, dict) else {}
    result: dict[str, Any] = {}
    for key in _BOOL_FIELDS:
        value = source.get(key, False)
        result[key] = value if isinstance(value, bool) else False
    for key, max_len in _LIST_ITEM_MAX.items():
        result[key] = _bounded_list(source.get(key, []), max_len)
    return result


def _preserved_fields(current: dict[str, Any]) -> dict[str, Any]:
    """Keep non-managed fields without carrying unknown keys or credentials."""
    basic = current.get("basic_auth") if isinstance(current.get("basic_auth"), dict) else {}
    username = basic.get("username")
    plugin = current.get("fail2ban_plugin") if isinstance(current.get("fail2ban_plugin"), dict) else {}
    preserved_plugin: dict[str, Any] = {}
    for key in ("slug", "version", "ownership", "auto_updates_disabled", "active"):
        if key in plugin:
            preserved_plugin[key] = plugin[key]
    updated: dict[str, Any] = {
        "basic_auth": {
            "enabled": basic.get("enabled", False) if isinstance(basic.get("enabled", False), bool) else False,
            "username": username if isinstance(username, str) else None,
        },
        "fail2ban_plugin": preserved_plugin,
    }
    updated.update(_safe_config(current))
    return updated


def execute(operation: str, domain: str, params: dict[str, Any]) -> dict[str, Any]:
    if operation != "security.manage":
        return {"ok": False, "code": "rejected"}
    try:
        agent_contract.validate({"type": "string", "format": "domain", "min": 1, "max": 253}, domain, "domain")
        agent_contract.validate(PARAMS_SCHEMA, params, "params")
    except agent_contract.ContractError:
        return {"ok": False, "code": "rejected"}

    action = params["action"]
    if action == "get":
        if "config" in params:
            return {"ok": False, "code": "rejected"}
        try:
            current = site_security.load_security(domain)
        except (OSError, TypeError, ValueError, RuntimeError):
            return {"ok": False, "code": "failed"}
        if not isinstance(current, dict):
            return {"ok": False, "code": "failed"}
        outcome = {
            "ok": True,
            "code": "ok",
            "data": {
                "domain": domain,
                "action": "get",
                "config": _safe_config(current),
                "message": "security settings loaded",
            },
        }
        try:
            return agent_contract.validate_result(outcome, RESULT_SCHEMA)
        except agent_contract.ContractError:
            return {"ok": False, "code": "failed"}

    if action != "update" or "config" not in params:
        return {"ok": False, "code": "rejected"}
    if params.get("confirm") != f"update:{domain}":
        return {"ok": False, "code": "rejected"}
    try:
        current = site_security.load_security(domain)
    except (OSError, TypeError, ValueError, RuntimeError):
        return {"ok": False, "code": "failed"}
    if not isinstance(current, dict):
        return {"ok": False, "code": "failed"}

    updated = _preserved_fields(current)
    updated.update(params["config"])
    try:
        normalized = site_security._validated_config(updated)
        site_security.save_security(domain, normalized)
    except (TypeError, ValueError):
        return {"ok": False, "code": "rejected"}
    except (OSError, RuntimeError):
        return {"ok": False, "code": "failed"}

    try:
        result = site_security.apply_security_runtime_update(domain, current, normalized)
    except (TypeError, ValueError):
        return {"ok": False, "code": "failed"}
    except (OSError, RuntimeError):
        return {
            "ok": False,
            "code": "failed",
            "data": {
                "domain": domain,
                "action": "update",
                "config": _safe_config(normalized),
                "message": "security settings saved; runtime application failed",
                "status": "persisted",
            },
        }

    exit_code = getattr(result, "exit_code", 1)
    runtime_status = getattr(result, "status", None)
    if exit_code != 0:
        persisted = normalized
        try:
            latest = site_security.load_security(domain)
            if isinstance(latest, dict):
                persisted = latest
        except (OSError, TypeError, ValueError, RuntimeError):
            pass
        outcome = {
            "ok": False,
            "code": "failed",
            "data": {
                "domain": domain,
                "action": "update",
                "config": _safe_config(persisted),
                "message": "security settings saved; runtime application failed",
                "status": "persisted",
            },
        }
    elif runtime_status == "applied":
        outcome = {
            "ok": True,
            "code": "ok",
            "data": {
                "domain": domain,
                "action": "update",
                "config": _safe_config(normalized),
                "message": "security settings updated and applied",
                "status": "applied",
            },
        }
    elif runtime_status == "staged":
        outcome = {
            "ok": False,
            "code": "skipped",
            "data": {
                "domain": domain,
                "action": "update",
                "config": _safe_config(normalized),
                "message": "security settings saved; staged until site starts",
                "status": "staged",
            },
        }
    elif runtime_status == "skipped":
        outcome = {
            "ok": False,
            "code": "skipped",
            "data": {
                "domain": domain,
                "action": "update",
                "config": _safe_config(normalized),
                "message": "security settings saved; runtime application skipped",
                "status": "persisted",
            },
        }
    else:
        outcome = {
            "ok": False,
            "code": "skipped",
            "data": {
                "domain": domain,
                "action": "update",
                "config": _safe_config(normalized),
                "message": "security settings saved; runtime application not confirmed",
                "status": "persisted",
            },
        }
    try:
        return agent_contract.validate_result(outcome, RESULT_SCHEMA)
    except agent_contract.ContractError:
        return {"ok": False, "code": "failed"}
