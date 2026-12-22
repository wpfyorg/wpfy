"""Feature module: SSL certificate status, preflight, and renewal."""
from __future__ import annotations

from typing import Any

from .. import agent_contract, certificate_lifecycle

_ACTION_SCHEMA = {"type": "string", "enum": ["status", "preflight", "renew"]}
_DOMAIN_SCHEMA = {"type": "string", "format": "domain", "min": 1, "max": 253}

OPERATIONS: dict[str, dict[str, Any]] = {
    "ssl.manage": {
        "params": {
            "type": "object",
            "fields": {
                "action": _ACTION_SCHEMA,
                "confirm": {"type": "string", "max": 300},
            },
            "required": ["action"],
        },
        "result": {
            "type": "object",
            "fields": {
                "domain": {"type": "string", "min": 1, "max": 253},
                "action": _ACTION_SCHEMA,
                "status": {"type": "string", "min": 1, "max": 40},
                "passed": {"type": "boolean"},
                "days_remaining": {"type": "integer", "min": -1, "max": 3650},
                "message": {"type": "string", "min": 0, "max": 300},
            },
            "required": [
                "domain", "action", "status", "passed", "days_remaining", "message",
            ],
        },
        "domain_required": True,
        "destructive": False,
    },
}


def _clean(value: Any, max_len: int) -> str:
    return agent_contract.sanitize_text(value, max_len).strip()


def _data(
    domain: str,
    action: str,
    status: str,
    passed: bool,
    days_remaining: int,
    message: str,
) -> dict[str, Any]:
    status_text = _clean(status, 40) or "unknown"
    message_text = _clean(message, 300)
    if isinstance(days_remaining, bool) or not isinstance(days_remaining, int):
        days = -1
    else:
        days = max(-1, min(3650, days_remaining))
    return {
        "domain": domain,
        "action": action,
        "status": status_text,
        "passed": bool(passed),
        "days_remaining": days,
        "message": message_text,
    }


def _outcome(code: str, data: dict[str, Any] | None = None) -> dict[str, Any]:
    outcome: dict[str, Any] = {"ok": code == "ok", "code": code}
    if data is not None:
        outcome["data"] = data
    return outcome


def _status(domain: str) -> dict[str, Any]:
    info = certificate_lifecycle.get_cert_info(domain)
    raw_status = info.get("status") if isinstance(info, dict) else "unknown"
    if not isinstance(raw_status, str) or not raw_status:
        raw_status = "unknown"
    status = _clean(raw_status, 40) or "unknown"
    passed = status == "issued"
    days = -1
    if passed:
        try:
            days = certificate_lifecycle.cert_expiry_days(domain)
        except Exception:
            days = -1
    if passed:
        message = f"Certificate is issued; {days if isinstance(days, int) and not isinstance(days, bool) and days >= 0 else 'unknown'} days remaining."
    else:
        message = f"Certificate status: {status}."
    return _outcome("ok", _data(domain, "status", status, passed, days, message))


def _preflight(domain: str) -> dict[str, Any]:
    result = certificate_lifecycle.preflight_ssl(domain)
    passed = bool(getattr(result, "passed", False))
    raw_message = getattr(result, "message", "") or (
        f"DNS/IP preflight {'passed' if passed else 'failed'} for {domain}."
    )
    status = "passed" if passed else "failed"
    return _outcome(
        "ok",
        _data(domain, "preflight", status, passed, -1, str(raw_message)),
    )


def _renew(domain: str) -> dict[str, Any]:
    if certificate_lifecycle.runtime_skip_requested():
        return _outcome(
            "skipped",
            _data(domain, "renew", "skipped", False, -1, "Runtime execution is skipped."),
        )
    result = certificate_lifecycle.force_renew_cert(domain)
    if getattr(result, "skipped", False):
        message = getattr(result, "message", "") or "Certificate renewal skipped."
        return _outcome(
            "skipped",
            _data(domain, "renew", "skipped", False, -1, str(message)),
        )
    exit_code = getattr(result, "exit_code", 1)
    message = str(getattr(result, "message", "") or "")
    if exit_code == 0:
        status = "renewed" if getattr(result, "ran", False) else "unchanged"
        if not message:
            message = "Certificate renewal request completed."
        return _outcome("ok", _data(domain, "renew", status, True, -1, message))
    if not message:
        message = "Certificate renewal failed."
    return _outcome("failed", _data(domain, "renew", "failed", False, -1, message))


def execute(operation: str, domain: str, params: dict[str, Any]) -> dict[str, Any]:
    if operation != "ssl.manage":
        return _outcome("rejected")
    try:
        agent_contract.validate(OPERATIONS[operation]["params"], params)
        agent_contract.validate(_DOMAIN_SCHEMA, domain, "domain")
    except agent_contract.ContractError:
        return _outcome("rejected")

    action = params["action"]
    if action == "renew" and params.get("confirm") != f"renew:{domain}":
        return _outcome("rejected")
    try:
        if action == "status":
            outcome = _status(domain)
        elif action == "preflight":
            outcome = _preflight(domain)
        else:
            outcome = _renew(domain)
    except Exception:
        # Local exception text can contain paths, command output, or secrets.
        labels = {
            "status": "Certificate status check failed.",
            "preflight": "Certificate preflight failed.",
            "renew": "Certificate renewal failed.",
        }
        outcome = _outcome(
            "failed",
            _data(domain, action, "failed", False, -1, labels[action]),
        )

    try:
        agent_contract.validate_result(outcome, OPERATIONS[operation]["result"])
    except agent_contract.ContractError:
        return _outcome("failed")
    return outcome
