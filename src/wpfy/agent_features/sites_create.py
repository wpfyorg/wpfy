"""Feature module: sites_create. Create WordPress sites via site_lifecycle."""
from __future__ import annotations

from typing import Any

from .. import agent_contract
from .. import registry, site_lifecycle, site_paths, site_runtime
from ..site_definition import OBJECT_CACHE_OPTIONS, PAGE_CACHE_OPTIONS, WORDPRESS_FLAVORS

FLAVORS = ("wp", "wpsubdir", "wpsubdomain")
PAGE_CACHES = ("none", "wpfc", "wp-rocket", "wp-super-cache")
OBJECT_CACHES = ("none", "redis")

assert set(FLAVORS) <= WORDPRESS_FLAVORS
assert set(PAGE_CACHES) <= PAGE_CACHE_OPTIONS
assert set(OBJECT_CACHES) <= OBJECT_CACHE_OPTIONS

PHP_PATTERN = r"^[0-9]+\.[0-9]+$"

PARAMS: dict[str, Any] = {
    "type": "object",
    "fields": {
        "domain": {"type": "string", "format": "domain", "max": 253},
        "flavor": {"type": "string", "enum": list(FLAVORS), "max": 20},
        "php_version": {"type": "string", "pattern": PHP_PATTERN, "max": 8},
        "title": {"type": "string", "max": 120},
        "admin_email": {"type": "string", "format": "email", "max": 254},
        "page_cache": {"type": "string", "enum": list(PAGE_CACHES), "max": 32},
        "object_cache": {"type": "string", "enum": list(OBJECT_CACHES), "max": 8},
    },
    "required": ["domain", "flavor", "php_version"],
}

RESULT: dict[str, Any] = {
    "type": "object",
    "fields": {
        "domain": {"type": "string", "format": "domain", "max": 253},
        "flavor": {"type": "string", "enum": list(FLAVORS), "max": 20},
        "created": {"type": "boolean"},
        "php_version": {"type": "string", "pattern": PHP_PATTERN, "max": 8},
        "steps": {
            "type": "array",
            "items": {"type": "string", "min": 1, "max": 64},
            "max": 20,
        },
        "password_generated": {"type": "boolean"},
        "credentials_stored": {"type": "boolean"},
    },
    "required": ["domain", "flavor", "created", "php_version", "steps", "password_generated"],
}

OPERATIONS: dict[str, dict[str, Any]] = {
    "sites.create": {
        "params": PARAMS,
        "result": RESULT,
        "domain_required": True,
        "destructive": False,
    },
}


def _fail(code: str) -> dict[str, Any]:
    return {"ok": False, "code": code}


def _steps(recorded: list[str]) -> list[str]:
    bounded: list[str] = []
    for item in recorded[:20]:
        text = agent_contract.sanitize_text(item, 64).strip()
        if text:
            bounded.append(text)
    return bounded


def execute(operation: str, domain: str, params: dict[str, Any]) -> dict[str, Any]:
    if operation != "sites.create" or not isinstance(params, dict):
        return _fail("rejected")
    try:
        agent_contract.validate(PARAMS, params)
    except agent_contract.ContractError:
        return _fail("rejected")
    target = params["domain"]
    if domain and domain != target:
        return _fail("rejected")
    if registry.get_site(target) is not None or site_paths.site_exists(target):
        return _fail("rejected")
    if site_runtime.runtime_skip_requested():
        return _fail("skipped")

    admin_email = params.get("admin_email")
    handoff: dict[str, Any] = {
        "generated": False,
        "stored": False,
        "user": "admin",
        "email": admin_email or f"admin@{target}",
    }

    def credentials() -> site_lifecycle.WordPressCredentials:
        resolved = site_lifecycle.resolve_wp_admin_credentials(
            None, admin_email, None, domain=target,
        )
        handoff["generated"] = bool(resolved.password_generated)
        handoff["user"] = resolved.user
        handoff["email"] = resolved.email
        if resolved.password_generated:
            # Persist before provisioning so a failed handoff aborts instead of
            # creating a site whose generated admin password is unknowable.
            site_lifecycle.store_wordpress_admin_credential(
                target,
                user=resolved.user,
                email=resolved.email,
                password=resolved.password,
            )
            handoff["stored"] = True
        return resolved

    recorded: list[str] = []
    try:
        result = site_lifecycle.create_site(
            site_lifecycle.CreateSiteRequest(
                domain=target,
                flavor=params["flavor"],
                page_cache=params.get("page_cache", "none"),
                object_cache=params.get("object_cache", "none"),
                php_version=params["php_version"],
                title=params.get("title"),
            ),
            credentials=credentials,
            progress=recorded.append,
        )
    except (site_lifecycle.SiteLifecycleError, ValueError, OSError, RuntimeError):
        return _fail("failed")

    if result.runtime.skipped or not result.runtime.ran:
        return _fail("skipped" if result.runtime.skipped else "failed")
    if result.exit_code != 0 or not result.created:
        return _fail("failed")

    password_generated = bool(result.generated_password) or bool(handoff["generated"])
    credentials_stored = bool(handoff["stored"])
    if result.generated_password and not credentials_stored:
        try:
            site_lifecycle.store_wordpress_admin_credential(
                target,
                user=str(handoff["user"]),
                email=str(handoff["email"]),
                password=result.generated_password,
            )
        except (OSError, ValueError):
            return _fail("failed")
        credentials_stored = True
    if password_generated and not credentials_stored:
        return _fail("failed")

    outcome: dict[str, Any] = {
        "ok": True,
        "code": "ok",
        "data": {
            "domain": target,
            "flavor": result.spec.flavor,
            "created": True,
            "php_version": result.spec.php_version,
            "steps": _steps(recorded),
            "password_generated": password_generated,
            "credentials_stored": credentials_stored,
        },
    }
    try:
        agent_contract.validate_result(outcome, RESULT)
    except agent_contract.ContractError:
        return _fail("failed")
    return outcome
