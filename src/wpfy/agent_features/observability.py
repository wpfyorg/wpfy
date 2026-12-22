"""Feature module: bounded logs, metrics, and diagnostics for one site."""
from __future__ import annotations

import json
import math
import re
from typing import Any

from .. import agent_contract, events, metrics, operational_inspection, site_runtime
from ..redaction import redact_values
from ..site_paths import env_path, read_env, validate_domain

_ACTION_ENUM = ("logs", "metrics", "diagnostics")
_SERVICE_ENUM = tuple(sorted(site_runtime.LOG_SERVICES))
_MAX_LINE_CHARS = 300
_MAX_LINES = 200
_MAX_SAMPLES = 100
_MAX_CHECKS = 50
# Leave headroom for the result envelope under MAX_RESULT_BYTES (16 KiB).
_LINES_BYTES_BUDGET = 12_000
_ITEMS_BYTES_BUDGET = 12_000
_SECRET_KEY = re.compile(r"(?i)(PASSWORD|SECRET|TOKEN|KEY|PWD|PASS|CREDENTIAL|AUTH)")

_PARAMS_SCHEMA: dict[str, Any] = {
    "type": "object",
    "fields": {
        "action": {"type": "string", "enum": list(_ACTION_ENUM)},
        "service": {"type": "string", "enum": list(_SERVICE_ENUM)},
        "lines": {"type": "integer", "min": 1, "max": _MAX_LINES},
    },
    "required": ["action"],
}

_RESULT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "fields": {
        "domain": {"type": "string", "min": 1, "max": 253},
        "action": {"type": "string", "enum": list(_ACTION_ENUM)},
        "lines": {
            "type": "array",
            "items": {"type": "string", "max": _MAX_LINE_CHARS},
            "max": _MAX_LINES,
        },
        "samples": {
            "type": "array",
            "items": {
                "type": "object",
                "fields": {
                    "scope": {"type": "string", "max": 128},
                    "cpu_percent": {"type": "number"},
                    "memory_bytes": {"type": "integer", "min": 0, "max": 10**15},
                    "sampled_at": {"type": "integer"},
                },
                "required": ["scope", "cpu_percent", "memory_bytes", "sampled_at"],
            },
            "max": _MAX_SAMPLES,
        },
        "checks": {
            "type": "array",
            "items": {
                "type": "object",
                "fields": {
                    "name": {"type": "string", "max": 80},
                    "ok": {"type": "boolean"},
                    "detail": {"type": "string", "max": 200},
                },
                "required": ["name", "ok", "detail"],
            },
            "max": _MAX_CHECKS,
        },
    },
    "required": ["domain", "action", "lines", "samples", "checks"],
}

OPERATIONS: dict[str, dict[str, Any]] = {
    "observability.read": {
        "params": _PARAMS_SCHEMA,
        "result": _RESULT_SCHEMA,
        "domain_required": True,
        "destructive": False,
    },
}


def _json_cost(value: Any) -> int:
    return len(json.dumps(value, ensure_ascii=True, separators=(",", ":")))


def _site_secrets(domain: str) -> tuple[str, ...]:
    try:
        env = read_env(env_path(domain))
    except Exception:
        return ()
    values: list[str] = []
    for key, value in env.items():
        if (isinstance(value, str) and 4 <= len(value) <= 512
                and isinstance(key, str) and _SECRET_KEY.search(key)):
            values.append(value)
    return tuple(values[:64])


def _sanitize(value: Any, max_len: int, secrets: tuple[str, ...] = ()) -> str:
    text = events._redact("" if value is None else str(value))
    if secrets:
        text = redact_values(text, secrets)
    return agent_contract.sanitize_text(text, max_len)


def _bounded_lines(output: str, limit: int, secrets: tuple[str, ...]) -> list[str]:
    raw = output.splitlines()
    if limit > 0 and len(raw) > limit:
        raw = raw[-limit:]
    selected: list[str] = []
    total = 2
    for line in reversed(raw):
        clean = _sanitize(line, _MAX_LINE_CHARS, secrets)
        cost = _json_cost(clean) + 1
        if total + cost > _LINES_BYTES_BUDGET:
            break
        selected.append(clean)
        total += cost
    selected.reverse()
    return selected


def _bounded_samples(secrets: tuple[str, ...]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    total = 2
    for sample in metrics.latest_samples() or ():
        if len(rows) >= _MAX_SAMPLES:
            break
        scope = _sanitize(getattr(sample, "scope", ""), 128, secrets)
        cpu = getattr(sample, "cpu_percent", 0.0)
        if isinstance(cpu, bool) or not isinstance(cpu, (int, float)) or not math.isfinite(float(cpu)):
            cpu = 0.0
        cpu = max(-1_000_000_000.0, min(1_000_000_000.0, float(cpu)))
        try:
            memory = int(getattr(sample, "memory_used", 0))
        except (TypeError, ValueError):
            memory = 0
        memory = max(0, min(10**15, memory))
        try:
            sampled_at = int(getattr(sample, "timestamp", 0))
        except (TypeError, ValueError):
            sampled_at = 0
        sampled_at = max(0, min(2**31 - 1, sampled_at))
        item = {
            "scope": scope,
            "cpu_percent": cpu,
            "memory_bytes": memory,
            "sampled_at": sampled_at,
        }
        cost = _json_cost(item) + 1
        if total + cost > _ITEMS_BYTES_BUDGET:
            break
        rows.append(item)
        total += cost
    return rows


def _bounded_checks(items: Any, secrets: tuple[str, ...]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    total = 2
    for check in items or ():
        if len(rows) >= _MAX_CHECKS:
            break
        item = {
            "name": _sanitize(getattr(check, "name", ""), 80, secrets),
            "ok": bool(getattr(check, "ok", False)),
            "detail": _sanitize(getattr(check, "message", ""), 200, secrets),
        }
        cost = _json_cost(item) + 1
        if total + cost > _ITEMS_BYTES_BUDGET:
            break
        rows.append(item)
        total += cost
    return rows


def execute(operation: str, domain: str, params: dict[str, Any]) -> dict[str, Any]:
    if operation != "observability.read":
        return {"ok": False, "code": "rejected"}
    spec = OPERATIONS["observability.read"]
    try:
        if not isinstance(domain, str):
            raise ValueError("invalid domain")
        validate_domain(domain)
        agent_contract.validate(spec["params"], params)
    except Exception:
        return {"ok": False, "code": "rejected"}

    action = params["action"]
    service = params.get("service")
    lines = int(params.get("lines", 50))
    try:
        secrets = _site_secrets(domain)
        data: dict[str, Any] = {
            "domain": domain,
            "action": action,
            "lines": [],
            "samples": [],
            "checks": [],
        }
        if action == "logs":
            result = site_runtime.site_logs(
                domain,
                services=(service,) if service else (),
                lines=lines,
                no_color=True,
            )
            if getattr(result, "skipped", False):
                return {"ok": False, "code": "skipped"}
            output = getattr(result, "stdout", "") or getattr(result, "stderr", "")
            data["lines"] = _bounded_lines(output or "", lines, secrets)
            if getattr(result, "exit_code", 1) != 0:
                outcome = {"ok": False, "code": "failed", "data": data}
                agent_contract.validate_result(outcome, spec["result"])
                return outcome
        elif action == "metrics":
            data["samples"] = _bounded_samples(secrets)
        else:
            checks = tuple(operational_inspection.site_diagnostics(domain)) + tuple(
                operational_inspection.system_diagnostics()
            )
            data["checks"] = _bounded_checks(checks, secrets)
        outcome = {"ok": True, "code": "ok", "data": data}
        agent_contract.validate_result(outcome, spec["result"])
        return outcome
    except Exception:
        return {"ok": False, "code": "failed"}
