"""Registry of opt-in remote dashboard feature operations.

Each feature module owns its own typed schemas and executor. The agent's local
allowlist remains the authority: no feature operation is enabled by default.
"""
from __future__ import annotations

from importlib import import_module
from types import ModuleType
from typing import Any

FEATURE_MODULES = (
    "sites_create", "sites_delete", "domains", "ssl", "php", "backups",
    "files", "databases", "cache", "security", "observability", "wordpress",
    "provisioning",
)

MODULES: dict[str, ModuleType] = {
    name: import_module(f"{__name__}.{name}") for name in FEATURE_MODULES
}

OPERATIONS: dict[str, tuple[ModuleType, dict[str, Any]]] = {}
for _name, _module in MODULES.items():
    for _operation, _spec in getattr(_module, "OPERATIONS", {}).items():
        if not isinstance(_operation, str) or not isinstance(_spec, dict):
            raise ValueError("invalid feature operation registry")
        if _operation in OPERATIONS:
            raise ValueError("duplicate feature operation")
        OPERATIONS[_operation] = (_module, _spec)


def operation_names() -> frozenset[str]:
    return frozenset(OPERATIONS)
