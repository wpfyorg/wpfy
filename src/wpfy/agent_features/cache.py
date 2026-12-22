"""Feature module: cache inspection, purge, and page/object cache selection."""
from __future__ import annotations

from typing import Any

from .. import site_cache, site_definition, site_paths
from ..agent_contract import sanitize_text, validate

ACTIONS = ("status", "purge", "set_page_cache", "set_object_cache")
PAGE_CACHE_PLUGINS = (
    "cache-enabler",
    "flying-press",
    "none",
    "w3-total-cache",
    "wp-fastest-cache",
    "wp-rocket",
    "wp-super-cache",
    "wpfc",
)
OBJECT_CACHE_BACKENDS = ("none", "redis")

PARAMS_SCHEMA: dict[str, Any] = {
    "type": "object",
    "fields": {
        "action": {"type": "string", "enum": list(ACTIONS)},
        "plugin": {"type": "string", "enum": list(PAGE_CACHE_PLUGINS)},
        "backend": {"type": "string", "enum": list(OBJECT_CACHE_BACKENDS)},
        "confirm": {"type": "string", "max": 300},
    },
    "required": ["action"],
}

RESULT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "fields": {
        "domain": {"type": "string", "format": "domain"},
        "action": {"type": "string", "enum": list(ACTIONS)},
        "page_cache": {"type": "string", "max": 32},
        "object_cache": {"type": "string", "max": 32},
        "purged": {
            "type": "array",
            "items": {"type": "string", "max": 64},
            "max": 10,
        },
        "message": {"type": "string", "max": 200},
    },
    "required": ["domain", "action", "page_cache", "object_cache", "purged", "message"],
}

OPERATIONS: dict[str, dict[str, Any]] = {
    "cache.manage": {
        "params": PARAMS_SCHEMA,
        "result": RESULT_SCHEMA,
        "domain_required": True,
        "destructive": False,
    },
}


def _rejected() -> dict[str, Any]:
    return {"ok": False, "code": "rejected"}


def _failed() -> dict[str, Any]:
    return {"ok": False, "code": "failed"}


def _skipped() -> dict[str, Any]:
    return {"ok": False, "code": "skipped"}


def _safe_option(value: Any, allowed: tuple[str, ...]) -> str:
    return value if isinstance(value, str) and value in allowed else "none"


def _ok(
    domain: str,
    action: str,
    page_cache: str,
    object_cache: str,
    purged: list[str],
    message: str,
) -> dict[str, Any]:
    return {
        "ok": True,
        "code": "ok",
        "data": {
            "domain": domain,
            "action": action,
            "page_cache": page_cache,
            "object_cache": object_cache,
            "purged": purged[:10],
            "message": sanitize_text(message, 200),
        },
    }


def _load_definition(domain: str) -> site_definition.SiteDefinition:
    definition = site_definition.SiteDefinition.from_env(
        domain,
        site_paths.read_env(site_paths.env_path(domain)),
    )
    if definition.flavor not in site_definition.WORDPRESS_FLAVORS:
        raise ValueError("cache integration requires a WordPress site")
    return definition


def _execute(domain: str, params: dict[str, Any]) -> dict[str, Any]:
    action = params["action"]
    plugin = params.get("plugin")
    backend = params.get("backend")

    if action == "set_page_cache":
        if plugin is None or backend is not None:
            return _rejected()
    elif action == "set_object_cache":
        if backend is None or plugin is not None:
            return _rejected()
    elif plugin is not None or backend is not None:
        return _rejected()

    try:
        domain = site_paths.validate_domain(domain)
        if not site_paths.site_exists(domain):
            return _rejected()
    except (TypeError, ValueError):
        return _rejected()
    except Exception:
        return _failed()

    if action == "status":
        try:
            definition = _load_definition(domain)
        except (FileNotFoundError, ValueError):
            return _rejected()
        except Exception:
            return _failed()
        return _ok(
            domain,
            action,
            _safe_option(definition.page_cache, PAGE_CACHE_PLUGINS),
            _safe_option(definition.object_cache, OBJECT_CACHE_BACKENDS),
            [],
            "cache configuration loaded",
        )

    if site_cache.runtime_skip_requested():
        return _skipped()

    if action == "purge":
        try:
            definition = _load_definition(domain)
            result = site_cache.purge_site_cache(domain)
        except (FileNotFoundError, ValueError):
            return _rejected()
        except Exception:
            return _failed()
        outcomes = getattr(result, "outcomes", ()) or ()
        purged: list[str] = []
        for outcome in outcomes:
            if getattr(outcome, "status", None) != "ok":
                continue
            name = sanitize_text(getattr(outcome, "cache", ""), 64)
            if name and name not in purged:
                purged.append(name)
            if len(purged) >= 10:
                break
        if getattr(result, "exit_code", 1) != 0:
            return _failed()
        return _ok(
            domain,
            action,
            _safe_option(definition.page_cache, PAGE_CACHE_PLUGINS),
            _safe_option(definition.object_cache, OBJECT_CACHE_BACKENDS),
            purged,
            "cache purged",
        )

    if action == "set_page_cache":
        try:
            result = site_cache.set_page_cache(domain, plugin)
        except (FileNotFoundError, ValueError):
            return _rejected()
        except Exception:
            return _failed()
        if getattr(result, "exit_code", 1) != 0:
            return _failed()
        definition = getattr(result, "definition", None)
        return _ok(
            domain,
            action,
            _safe_option(getattr(definition, "page_cache", plugin), PAGE_CACHE_PLUGINS),
            _safe_option(getattr(definition, "object_cache", "none"), OBJECT_CACHE_BACKENDS),
            [],
            f"page cache set to {plugin}",
        )

    try:
        result = site_cache.set_object_cache(domain, backend)
    except (FileNotFoundError, ValueError):
        return _rejected()
    except Exception:
        return _failed()
    if getattr(result, "exit_code", 1) != 0:
        return _failed()
    definition = getattr(result, "definition", None)
    return _ok(
        domain,
        action,
        _safe_option(getattr(definition, "page_cache", "none"), PAGE_CACHE_PLUGINS),
        _safe_option(getattr(definition, "object_cache", backend), OBJECT_CACHE_BACKENDS),
        [],
        f"object cache set to {backend}",
    )


def execute(operation: str, domain: str, params: dict[str, Any]) -> dict[str, Any]:
    if operation != "cache.manage":
        return _rejected()
    try:
        validate(OPERATIONS["cache.manage"]["params"], params)
    except Exception:
        return _rejected()
    action = params.get("action")
    if action in ("purge", "set_page_cache", "set_object_cache") and params.get("confirm") != f"{action}:{domain}":
        return _rejected()
    try:
        return _execute(domain, params)
    except Exception:
        return _failed()
