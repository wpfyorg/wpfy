"""Feature module: domains (inspect domains and manage explicit aliases)."""
from __future__ import annotations

from typing import Any

from .. import domain_aliases, registry
from ..agent_contract import validate, validate_result
from ..site_paths import site_exists

ACTIONS = ("list", "add_alias", "remove_alias", "primary_info")
READ_ONLY_ACTIONS = ("list", "primary_info")
MAX_ALIASES = 50

DOMAIN_SCHEMA: dict[str, Any] = {"type": "string", "format": "domain", "max": 253}

PARAMS_SCHEMA: dict[str, Any] = {
    "type": "object",
    "fields": {
        "action": {"type": "string", "enum": list(ACTIONS)},
        "alias": DOMAIN_SCHEMA,
    },
    "required": ["action"],
}

RESULT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "fields": {
        "domain": DOMAIN_SCHEMA,
        "aliases": {"type": "array", "items": DOMAIN_SCHEMA, "max": MAX_ALIASES},
        "primary": DOMAIN_SCHEMA,
        "supported_actions": {
            "type": "array",
            "items": {"type": "string", "enum": list(ACTIONS)},
            "max": 10,
        },
    },
    "required": ["domain", "aliases", "primary", "supported_actions"],
}

OPERATIONS: dict[str, dict[str, Any]] = {
    "domains.manage": {
        "params": PARAMS_SCHEMA,
        "result": RESULT_SCHEMA,
        "domain_required": True,
        "destructive": False,
    },
}


def bounded_aliases(domain: str, values: Any) -> list[str]:
    """Return unique valid alias domains, excluding the primary, bounded."""
    if not isinstance(values, list):
        return []
    aliases: list[str] = []
    for value in values:
        if len(aliases) >= MAX_ALIASES:
            break
        if not isinstance(value, str) or value == domain or value in aliases:
            continue
        try:
            validate(DOMAIN_SCHEMA, value, "alias")
        except ValueError:
            continue
        aliases.append(value)
    return aliases


def _rejected() -> dict[str, Any]:
    return {"ok": False, "code": "rejected"}


def _result(domain: str, aliases: list[str]) -> dict[str, Any]:
    outcome: dict[str, Any] = {
        "ok": True,
        "code": "ok",
        "data": {
            "domain": domain,
            "aliases": aliases,
            "primary": domain,
            "supported_actions": list(ACTIONS),
        },
    }
    validate_result(outcome, RESULT_SCHEMA)
    return outcome


def execute(operation: str, domain: str, params: dict[str, Any]) -> dict[str, Any]:
    """Inspect a site's domain/aliases or add/remove one explicit alias."""
    if operation != "domains.manage":
        return _rejected()
    try:
        validate(PARAMS_SCHEMA, params, "params")
        validate(DOMAIN_SCHEMA, domain, "domain")
    except (TypeError, ValueError):
        return _rejected()
    action = params["action"]
    alias = params.get("alias")
    if action in ("add_alias", "remove_alias"):
        if not isinstance(alias, str) or not alias:
            return _rejected()
    try:
        registered = registry.get_site(domain)
        if (not isinstance(registered, dict) or registered.get("domain") != domain
                or not site_exists(domain)):
            return _rejected()
        if action in ("add_alias", "remove_alias"):
            outcome = domain_aliases.mutate_alias(domain, alias, add=action == "add_alias")
            if outcome.code == "rejected":
                return _rejected()
            if outcome.code == "failed":
                return {"ok": False, "code": "failed"}
            if outcome.code == "skipped":
                return {"ok": False, "code": "skipped"}
            return _result(domain, list(outcome.aliases))
        aliases = bounded_aliases(domain, registered.get("aliases"))
        return _result(domain, aliases)
    except Exception:
        # Local exception text can contain paths or secrets; never return it.
        return {"ok": False, "code": "failed"}
