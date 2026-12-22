"""Feature module: provisioning preflight, dry-run plan, and opt-in bootstrap."""
from __future__ import annotations

import os
import platform
import shutil
from typing import Any

from .. import agent_contract, provisioning as provisioning_core
from ..settings import current_paths
from ..site_runtime import docker_available, runtime_skip_requested

MIN_MEMORY_MB = 1024
MIN_DISK_FREE_MB = 5120
MAX_CHECKS = 20
MAX_STEPS = 20

_CHECK_SCHEMA = {
    "type": "object",
    "fields": {
        "name": {"type": "string", "min": 1, "max": 40},
        "ok": {"type": "boolean"},
        "detail": {"type": "string", "min": 0, "max": 160},
    },
    "required": ["name", "ok", "detail"],
}

_RESULT_SCHEMA = {
    "type": "object",
    "fields": {
        "ready": {"type": "boolean"},
        "checks": {"type": "array", "items": _CHECK_SCHEMA, "max": MAX_CHECKS},
        "provisioning_enabled": {"type": "boolean"},
    },
    "required": ["ready", "checks", "provisioning_enabled"],
}

_STEP_SCHEMA = {
    "type": "object",
    "fields": {
        "name": {"type": "string", "min": 1, "max": 40},
        "status": {"type": "string", "min": 1, "max": 40},
        "detail": {"type": "string", "min": 0, "max": 160},
    },
    "required": ["name", "status", "detail"],
}

_PROVISION_RESULT_SCHEMA = {
    "type": "object",
    "fields": {
        "status": {
            "type": "string",
            "enum": [
                "planned", "disabled", "not_configured", "unsupported",
                "bootstrapped", "existing", "failed", "partial",
            ],
        },
        "provider": {"type": "string", "min": 1, "max": 40},
        "configured": {"type": "boolean"},
        "dry_run": {"type": "boolean"},
        "server_id": {"type": "string", "min": 0, "max": 64},
        "steps": {"type": "array", "items": _STEP_SCHEMA, "max": MAX_STEPS},
        "message": {"type": "string", "min": 0, "max": 300},
    },
    "required": [
        "status", "provider", "configured", "dry_run", "server_id", "steps", "message",
    ],
}

OPERATIONS: dict[str, dict[str, Any]] = {
    "provisioning.preflight": {
        "params": {"type": "object", "fields": {}, "required": []},
        "result": _RESULT_SCHEMA,
        "domain_required": False,
        "destructive": False,
    },
    "provisioning.plan": {
        "params": {"type": "object", "fields": {}, "required": []},
        "result": _PROVISION_RESULT_SCHEMA,
        "domain_required": False,
        "destructive": False,
    },
    "provisioning.bootstrap": {
        "params": {
            "type": "object",
            "fields": {"confirm": {"type": "string", "enum": ["bootstrap"]}},
            "required": ["confirm"],
        },
        "result": _PROVISION_RESULT_SCHEMA,
        "domain_required": False,
        "destructive": True,
    },
}


def _check(name: str, ok: bool, detail: str) -> dict[str, Any]:
    return {
        "name": agent_contract.sanitize_text(name, 40),
        "ok": bool(ok),
        "detail": agent_contract.sanitize_text(detail, 160),
    }


def _privileges_check() -> dict[str, Any]:
    try:
        uid = os.geteuid()
    except (AttributeError, OSError):
        return _check("privileges", False, "unable to determine effective uid")
    if uid == 0:
        return _check("privileges", True, "running as root (uid 0)")
    return _check("privileges", False, f"running as uid {uid}; root required")


def _platform_check() -> dict[str, Any]:
    try:
        system = platform.system()
        release = platform.release()
        machine = platform.machine()
    except Exception:
        return _check("platform", False, "platform information unavailable")
    detail = " ".join(part for part in (system, release, machine) if part)
    if system == "Linux":
        return _check("platform", True, detail)
    return _check("platform", False, f"{detail}; Linux required")


def _memory_total_mb() -> int | None:
    try:
        with open("/proc/meminfo", "r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                if line.startswith("MemTotal:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        return int(parts[1]) // 1024
    except (OSError, ValueError):
        return None
    return None


def _memory_check() -> dict[str, Any]:
    total_mb = _memory_total_mb()
    if total_mb is None:
        return _check("memory", False, "memory information unavailable")
    if total_mb >= MIN_MEMORY_MB:
        return _check("memory", True, f"{total_mb} MiB total (minimum {MIN_MEMORY_MB} MiB)")
    return _check("memory", False, f"{total_mb} MiB total; minimum {MIN_MEMORY_MB} MiB required")


def _disk_check() -> dict[str, Any]:
    try:
        root = current_paths().install_root
    except Exception:
        return _check("disk", False, "install root unavailable")
    try:
        free_mb = shutil.disk_usage(root).free // (1024 * 1024)
    except (OSError, ValueError):
        return _check("disk", False, f"install root unavailable: {root}")
    if free_mb >= MIN_DISK_FREE_MB:
        return _check("disk", True, f"{free_mb} MiB free at {root} (minimum {MIN_DISK_FREE_MB} MiB)")
    return _check(
        "disk", False,
        f"{free_mb} MiB free at {root}; minimum {MIN_DISK_FREE_MB} MiB required",
    )


def _docker_check() -> dict[str, Any]:
    try:
        if runtime_skip_requested():
            return _check("docker", False, "runtime skip requested (WPFY_SKIP_RUNTIME=1)")
        if docker_available():
            return _check("docker", True, "Docker runtime available")
        return _check("docker", False, "Docker runtime unavailable")
    except Exception:
        return _check("docker", False, "Docker runtime check failed")


def _preflight() -> dict[str, Any]:
    checks = [
        _privileges_check(),
        _platform_check(),
        _memory_check(),
        _disk_check(),
        _docker_check(),
    ]
    data = {
        "ready": all(item["ok"] for item in checks),
        "checks": checks,
        # Honest: true only when local opt-in and a provider adapter are configured.
        "provisioning_enabled": provisioning_core.is_enabled(),
    }
    return {"ok": True, "code": "ok", "data": data}


def execute(operation: str, domain: str, params: dict[str, Any]) -> dict[str, Any]:
    spec = OPERATIONS.get(operation)
    if spec is None:
        return {"ok": False, "code": "rejected"}
    if not isinstance(domain, str) or len(domain) > 253:
        return {"ok": False, "code": "rejected"}
    try:
        agent_contract.validate(spec["params"], params)
    except (agent_contract.ContractError, TypeError):
        return {"ok": False, "code": "rejected"}
    try:
        if operation == "provisioning.preflight":
            outcome = _preflight()
        elif operation == "provisioning.plan":
            outcome = provisioning_core.plan()
        else:
            outcome = provisioning_core.bootstrap()
        agent_contract.validate_result(outcome, spec["result"])
        return outcome
    except Exception:
        return {"ok": False, "code": "failed"}
