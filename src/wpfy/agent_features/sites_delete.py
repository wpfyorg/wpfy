"""Feature module: delete one registered WPFY site."""
from __future__ import annotations

import subprocess
from typing import Any

from .. import agent_contract, registry, site_lifecycle, site_paths

PARAMS_SCHEMA: dict[str, Any] = {
    "type": "object",
    "fields": {
        "confirm": {"type": "string", "max": 253},
        "skip_backup": {"type": "boolean"},
    },
    "required": ["confirm"],
}

RESULT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "fields": {
        "domain": {"type": "string", "format": "domain", "max": 253},
        "removed": {"type": "boolean"},
        "backup": {
            "type": "string",
            "max": 40,
            "enum": ["completed", "skipped", "failed"],
        },
    },
    "required": ["domain", "removed", "backup"],
}

OPERATIONS: dict[str, dict[str, Any]] = {
    "sites.delete": {
        "params": PARAMS_SCHEMA,
        "result": RESULT_SCHEMA,
        "domain_required": True,
        "destructive": True,
    },
}


def _backup_status(backup: Any) -> str:
    if getattr(backup, "skipped", False):
        return "skipped"
    if getattr(backup, "exit_code", 1) != 0:
        return "failed"
    return "completed"


def execute(operation: str, domain: str, params: dict[str, Any]) -> dict[str, Any]:
    if operation != "sites.delete":
        return {"ok": False, "code": "rejected"}
    try:
        agent_contract.validate(PARAMS_SCHEMA, params, "params")
    except (agent_contract.ContractError, TypeError, ValueError):
        return {"ok": False, "code": "rejected"}
    if not isinstance(domain, str) or params.get("confirm") != domain:
        return {"ok": False, "code": "rejected"}
    skip_backup = params.get("skip_backup", False)
    if not isinstance(skip_backup, bool):
        return {"ok": False, "code": "rejected"}

    try:
        site_paths.validate_domain(domain)
        registered = registry.get_site(domain)
        if not registered or registered.get("domain") != domain or not site_paths.site_exists(domain):
            return {"ok": False, "code": "rejected"}
    except (TypeError, ValueError, AttributeError):
        return {"ok": False, "code": "rejected"}

    try:
        result = site_lifecycle.delete_site(
            site_lifecycle.DeleteSiteRequest(
                domain=domain,
                force=False,
                skip_backup=skip_backup,
            )
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "code": "interrupted"}
    except Exception:
        # Local exception text can contain paths, command output, or secrets.
        return {"ok": False, "code": "failed"}

    try:
        removed = bool(result.removed)
        data = {
            "domain": domain,
            "removed": removed,
            "backup": _backup_status(result.backup),
        }
        outcome = {
            "ok": removed and result.exit_code == 0,
            "code": "ok" if removed and result.exit_code == 0 else "failed",
            "data": data,
        }
        agent_contract.validate_result(outcome, RESULT_SCHEMA)
        return outcome
    except Exception:
        return {"ok": False, "code": "failed"}
