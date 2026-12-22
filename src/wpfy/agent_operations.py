"""Safe, allowlisted local operations exposed to the outbound agent."""
from __future__ import annotations

import subprocess
from typing import Any

from . import __version__, agent_contract, agent_features, registry
from .php_runtime import DEFAULT_PHP_VERSION
from .site_paths import site_exists, validate_domain
from .site_runtime import (
    compose_command,
    docker_available,
    site_compose_project,
    site_health,
    start_site_runtime,
    stop_site_runtime,
    runtime_skip_requested,
)

DEFAULT_ALLOWED_OPERATIONS = frozenset({"site.health"})
LEGACY_OPERATIONS = frozenset({"site.health", "site.start", "site.stop", "site.restart"})
SUPPORTED_OPERATIONS = set(LEGACY_OPERATIONS) | set(agent_features.OPERATIONS)
MAX_INVENTORY_SITES = 100


def inventory(version: str = __version__) -> dict[str, Any]:
    """Return only the bounded, nonsecret site projection used by protocol v1."""
    if not isinstance(version, str) or len(version) > 32:
        raise ValueError("invalid agent version")
    rows = registry.list_sites()
    if len(rows) > MAX_INVENTORY_SITES:
        raise ValueError("registered site inventory exceeds protocol limit")
    sites: list[dict[str, str]] = []
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("registered site metadata is invalid")
        domain = row.get("domain")
        flavor = row.get("flavor") or "unknown"
        php_version = row.get("php_version") or DEFAULT_PHP_VERSION
        if not all(isinstance(value, str) for value in (domain, flavor, php_version)):
            raise ValueError("registered site metadata is invalid")
        if (len(domain) > 253 or domain != domain.lower() or not _valid_inventory_domain(domain)
                or not 1 <= len(flavor) <= 32
                or not all(char.isascii() and (char.islower() or char.isdigit() or char in "_-") for char in flavor)
                or len(php_version) > 16
                or not all(char.isascii() and (char.isalnum() or char in "._-") for char in php_version)):
            raise ValueError("registered site metadata is invalid")
        sites.append({"domain": domain, "flavor": flavor, "php_version": php_version})
    return {"wpfy_version": version, "sites": sites}


def _valid_inventory_domain(value: str) -> bool:
    try:
        validate_domain(value)
    except ValueError:
        return False
    return True


def validate_params(operation: str, params: Any, domain: str | None = None) -> dict[str, Any]:
    """Validate typed job parameters against the operation's contract."""
    if operation in LEGACY_OPERATIONS:
        if params is None:
            return {}
        if not isinstance(params, dict) or params:
            raise agent_contract.ContractError("legacy operations take no parameters")
        return {}
    entry = agent_features.OPERATIONS.get(operation)
    if entry is None:
        raise agent_contract.ContractError("unsupported operation")
    _module, spec = entry
    value = {} if params is None else params
    agent_contract.validate(spec["params"], value, "params")
    _validate_action_params(operation, value, domain)
    return value


def _require_confirmation(params: dict[str, Any], action: str, domain: str | None, reject: Any) -> None:
    """Mutations must confirm the exact action and target domain."""
    if not isinstance(domain, str) or not domain or params.get("confirm") != f"{action}:{domain}":
        reject(f"params.confirm: must equal {action}:<domain>")


def _validate_action_params(operation: str, params: dict[str, Any], domain: str | None) -> None:
    """Defense in depth for action-specific requirements and confirmations."""
    def reject(message: str) -> None:
        raise agent_contract.ContractError(message)

    if operation == "sites.delete":
        if domain is not None and (not isinstance(domain, str) or params.get("confirm") != domain):
            reject("params.confirm: must equal the target domain")
    elif operation == "backups.manage":
        if params.get("action") == "restore":
            archive = params.get("archive")
            if not isinstance(archive, str) or not archive or params.get("confirm") != archive:
                reject("params.confirm: must equal the archive name")
    elif operation == "files.manage":
        action = params.get("action")
        if action == "rename" and "to_path" not in params:
            reject("params.to_path: required for rename")
        if action == "write" and "content" not in params:
            reject("params.content: required for write")
        if action == "read_chunk" and ("offset" not in params or "length" not in params):
            reject("params.offset and params.length: required for read_chunk")
        if action == "write_chunk" and ("offset" not in params or "content_b64" not in params):
            reject("params.offset and params.content_b64: required for write_chunk")
        if action == "chmod" and "mode" not in params:
            reject("params.mode: required for chmod")
        if action == "delete":
            path = params.get("path")
            if not isinstance(path, str) or not path or params.get("confirm") != path:
                reject("params.confirm: must equal the path for delete")
    elif operation == "databases.manage":
        action = params.get("action")
        if action in ("create", "drop") and "name" not in params:
            reject("params.name: required")
        if action in ("create_user", "drop_user") and "user" not in params:
            reject("params.user: required")
        if action == "grant" and ("user" not in params or "database" not in params):
            reject("params.user and params.database: required for grant")
        if action == "drop" and params.get("confirm") != params.get("name"):
            reject("params.confirm: must equal the database name")
        if action == "drop_user" and params.get("confirm") != params.get("user"):
            reject("params.confirm: must equal the database user")
    elif operation == "php.manage":
        if params.get("action") == "update":
            _require_confirmation(params, "update", domain, reject)
    elif operation == "ssl.manage":
        if params.get("action") == "renew":
            _require_confirmation(params, "renew", domain, reject)
    elif operation == "wordpress.manage":
        action = params.get("action")
        if action in ("plugin_update", "cache_flush"):
            _require_confirmation(params, action, domain, reject)
    elif operation == "cache.manage":
        action = params.get("action")
        has_plugin = "plugin" in params
        has_backend = "backend" in params
        if action == "set_page_cache" and (not has_plugin or has_backend):
            reject("params: invalid fields for action")
        if action == "set_object_cache" and (not has_backend or has_plugin):
            reject("params: invalid fields for action")
        if action not in ("set_page_cache", "set_object_cache") and (has_plugin or has_backend):
            reject("params: unexpected field for action")
        if action in ("purge", "set_page_cache", "set_object_cache"):
            _require_confirmation(params, action, domain, reject)
    elif operation == "security.manage":
        action = params.get("action")
        if action == "get" and "config" in params:
            reject("params.config: unexpected for get")
        if action == "update" and "config" not in params:
            reject("params.config: required for update")
        if action == "update":
            _require_confirmation(params, "update", domain, reject)


def _execute_legacy(operation: str, domain: str) -> dict[str, Any]:
    try:
        validate_domain(domain)
        registered = registry.get_site(domain)
        if not registered or registered.get("domain") != domain or not site_exists(domain):
            return {"ok": False, "code": "rejected"}
    except (TypeError, ValueError):
        return {"ok": False, "code": "rejected"}

    try:
        if operation == "site.health":
            result = site_health(domain)
            if result.status == "degraded" and not result.runtime_ready:
                return {"ok": False, "code": "skipped"}
            return {"ok": result.status == "ready", "code": "ok" if result.status == "ready" else "failed"}
        if operation == "site.start":
            result = start_site_runtime(domain)
        elif operation == "site.stop":
            result = stop_site_runtime(domain)
        else:
            if runtime_skip_requested() or not docker_available():
                return {"ok": False, "code": "skipped"}
            process = compose_command(
                domain,
                "--project-name",
                site_compose_project(domain),
                "restart",
                timeout=120,
            )
            return {"ok": process.returncode == 0, "code": "ok" if process.returncode == 0 else "failed"}
        if result.skipped:
            return {"ok": False, "code": "skipped"}
        if result.exit_code != 0:
            return {"ok": False, "code": "failed"}
        return {"ok": True, "code": "ok"}
    except subprocess.TimeoutExpired:
        return {"ok": False, "code": "interrupted"}
    except Exception:
        # Local exception text can contain paths, command output, or secrets.
        return {"ok": False, "code": "failed"}


def execute(operation: str, domain: str, allowed_operations: set[str] | frozenset[str],
            params: dict[str, Any] | None = None) -> dict[str, Any]:
    """Execute one validated local operation and return only a sanitized outcome."""
    if not isinstance(operation, str) or operation not in SUPPORTED_OPERATIONS:
        return {"ok": False, "code": "rejected"}
    if operation not in allowed_operations:
        return {"ok": False, "code": "skipped"}
    if operation in LEGACY_OPERATIONS:
        if params not in (None, {}):
            return {"ok": False, "code": "rejected"}
        return _execute_legacy(operation, domain)

    module, spec = agent_features.OPERATIONS[operation]
    try:
        if spec.get("domain_required", True):
            validate_domain(domain)
            if operation != "sites.create":
                registered = registry.get_site(domain)
                if not registered or registered.get("domain") != domain or not site_exists(domain):
                    return {"ok": False, "code": "rejected"}
        elif domain != "":
            return {"ok": False, "code": "rejected"}
    except (TypeError, ValueError):
        return {"ok": False, "code": "rejected"}

    try:
        validated = validate_params(operation, params, domain)
    except (agent_contract.ContractError, TypeError, ValueError):
        return {"ok": False, "code": "rejected"}

    try:
        result = module.execute(operation, domain, validated)
        agent_contract.validate_result(result, spec["result"])
    except subprocess.TimeoutExpired:
        return {"ok": False, "code": "interrupted"}
    except agent_contract.ContractError:
        return {"ok": False, "code": "failed"}
    except Exception:
        # Local exception text can contain paths, command output, or secrets.
        return {"ok": False, "code": "failed"}
    return result
