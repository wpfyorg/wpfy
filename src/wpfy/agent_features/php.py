"""Feature module: php (bounded PHP version and php.ini settings management)."""
from __future__ import annotations

from typing import Any

from .. import site_configuration, site_lifecycle, site_paths
from ..agent_contract import sanitize_text, validate, validate_result
from ..php_runtime import SUPPORTED_PHP_VERSIONS
from ..site_definition import SiteDefinition

ACTIONS = ("get", "update")
PHP_VERSION_PATTERN = r"^[0-9]+\.[0-9]+$"
SIZE_PATTERN = r"^\d{1,6}[KMG]?$"
INT_PATTERN = r"^\d{1,6}$"
MAX_SETTING_LENGTH = 16

DOMAIN_SCHEMA: dict[str, Any] = {"type": "string", "format": "domain", "max": 253}
PHP_VERSION_PARAM_SCHEMA: dict[str, Any] = {
    "type": "string",
    "pattern": PHP_VERSION_PATTERN,
    "max": 8,
}
SETTINGS_PARAM_FIELDS: dict[str, Any] = {
    "php_memory_limit": {"type": "string", "pattern": SIZE_PATTERN, "max": MAX_SETTING_LENGTH},
    "php_max_execution_time": {"type": "string", "pattern": INT_PATTERN, "max": MAX_SETTING_LENGTH},
    "php_max_input_time": {"type": "string", "pattern": INT_PATTERN, "max": MAX_SETTING_LENGTH},
    "php_max_input_vars": {"type": "string", "pattern": INT_PATTERN, "max": MAX_SETTING_LENGTH},
    "php_upload_max_size": {"type": "string", "pattern": SIZE_PATTERN, "max": MAX_SETTING_LENGTH},
}
RESULT_SETTINGS_FIELDS: dict[str, Any] = {
    key: {"type": "string", "max": MAX_SETTING_LENGTH}
    for key in SETTINGS_PARAM_FIELDS
}

PARAMS_SCHEMA: dict[str, Any] = {
    "type": "object",
    "fields": {
        "action": {"type": "string", "enum": list(ACTIONS)},
        "php_version": PHP_VERSION_PARAM_SCHEMA,
        "settings": {
            "type": "object",
            "fields": SETTINGS_PARAM_FIELDS,
        },
        "confirm": {"type": "string", "max": 300},
    },
    "required": ["action"],
}

RESULT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "fields": {
        "domain": DOMAIN_SCHEMA,
        "php_version": {"type": "string", "max": 16},
        "settings": {
            "type": "object",
            "fields": RESULT_SETTINGS_FIELDS,
        },
    },
    "required": ["domain", "php_version", "settings"],
}

OPERATIONS: dict[str, dict[str, Any]] = {
    "php.manage": {
        "params": PARAMS_SCHEMA,
        "result": RESULT_SCHEMA,
        "domain_required": True,
        "destructive": False,
    },
}


def bounded_settings(values: Any) -> dict[str, str]:
    """Keep only known PHP setting keys with bounded sanitized string values."""
    if not isinstance(values, dict):
        return {}
    bounded: dict[str, str] = {}
    for key in SETTINGS_PARAM_FIELDS:
        if key in values:
            bounded[key] = sanitize_text(values[key], MAX_SETTING_LENGTH)
    return bounded


def _current_php_version(domain: str) -> str:
    definition = SiteDefinition.from_env(domain, site_paths.read_env(site_paths.env_path(domain)))
    version = definition.php_version
    if not isinstance(version, str) or len(version) > 16:
        raise ValueError("invalid php version")
    return version


def _rejected() -> dict[str, Any]:
    return {"ok": False, "code": "rejected"}


def _ok(domain: str, php_version: str, settings: dict[str, str]) -> dict[str, Any]:
    outcome = {
        "ok": True,
        "code": "ok",
        "data": {
            "domain": domain,
            "php_version": sanitize_text(php_version, 16),
            "settings": bounded_settings(settings),
        },
    }
    validate_result(outcome, RESULT_SCHEMA)
    return outcome


def _runtime_skipped(result: Any) -> bool:
    runtime = getattr(result, "runtime", None)
    return bool(getattr(runtime, "skipped", False))


def execute(operation: str, domain: str, params: dict[str, Any]) -> dict[str, Any]:
    """Read or update a site's PHP version and bounded ini settings."""
    if operation != "php.manage":
        return _rejected()
    try:
        validate(PARAMS_SCHEMA, params, "params")
        validate(DOMAIN_SCHEMA, domain, "domain")
    except (TypeError, ValueError):
        return _rejected()

    action = params["action"]
    if action == "update" and params.get("confirm") != f"update:{domain}":
        return _rejected()
    if action == "update":
        php_version = params.get("php_version")
        if not php_version or php_version not in SUPPORTED_PHP_VERSIONS:
            return _rejected()
        requested_settings = params.get("settings", {})
    else:
        php_version = None
        requested_settings = {}

    try:
        current_settings = bounded_settings(site_configuration.php_settings(domain))
        current_version = _current_php_version(domain)
    except (FileNotFoundError, ValueError):
        return _rejected()
    except Exception:
        return {"ok": False, "code": "failed"}

    if action == "get":
        try:
            return _ok(domain, current_version, current_settings)
        except Exception:
            return {"ok": False, "code": "failed"}

    try:
        if requested_settings:
            result = site_configuration.update_php_settings(domain, **requested_settings)
            if _runtime_skipped(result):
                return {"ok": False, "code": "skipped"}
            if getattr(result, "exit_code", 1) != 0:
                return {"ok": False, "code": "failed"}

        if php_version != current_version:
            update = site_lifecycle.update_site(site_lifecycle.UpdateSiteRequest(
                domain=domain, php_version=php_version,
            ))
            if _runtime_skipped(update):
                return {"ok": False, "code": "skipped"}
            if getattr(update, "exit_code", 1) != 0:
                return {"ok": False, "code": "failed"}

        merged = dict(current_settings)
        merged.update(requested_settings)
        return _ok(domain, php_version, merged)
    except (FileNotFoundError, ValueError):
        return _rejected()
    except Exception:
        # Local exception text can contain paths or secrets; never return it.
        return {"ok": False, "code": "failed"}
