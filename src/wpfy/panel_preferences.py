"""Per-account control-panel presentation preferences."""
from __future__ import annotations

import json
import os
import threading
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .settings import current_paths


THEMES = frozenset({"system", "light", "dark"})
DENSITIES = frozenset({"comfortable", "compact"})
LANDINGS = frozenset({"dashboard", "sites", "events"})
_FIELDS = frozenset({"theme", "timezone", "event_density", "default_landing"})
_LOCK = threading.RLock()


@dataclass(frozen=True, slots=True)
class Preferences:
    """Per-account control-panel presentation preferences."""
    theme: str
    timezone: str
    event_density: str
    default_landing: str


def preferences_path() -> Path:
    return Path(current_paths().config_dir) / "panel-preferences.json"


def host_timezone() -> str:
    """Best-effort IANA timezone name for defaults without persisting state."""
    candidates: list[str] = []
    if value := os.environ.get("TZ"):
        candidates.append(value)
    try:
        value = Path("/etc/timezone").read_text(encoding="utf-8").strip()
    except OSError:
        value = ""
    if value:
        candidates.append(value)
    try:
        localtime = Path("/etc/localtime").resolve()
        marker = "/zoneinfo/"
        text = str(localtime)
        if marker in text:
            candidates.append(text.split(marker, 1)[1])
    except OSError:
        pass
    key = getattr(datetime.now().astimezone().tzinfo, "key", None)
    if isinstance(key, str):
        candidates.append(key)
    for candidate in candidates:
        try:
            ZoneInfo(candidate)
        except (ZoneInfoNotFoundError, ValueError):
            continue
        return candidate
    return "UTC"


def default_preferences() -> Preferences:
    return Preferences(
        theme="system",
        timezone=host_timezone(),
        event_density="comfortable",
        default_landing="dashboard",
    )


def get_preferences(username: str) -> Preferences:
    username = _validate_username(username)
    with _LOCK:
        payload = _read_store()
        saved = payload.get("users", {}).get(username)
        if not isinstance(saved, dict):
            return default_preferences()
        defaults = default_preferences()
        result = {field: getattr(defaults, field) for field in _FIELDS}
        for field in _FIELDS:
            value = saved.get(field)
            if isinstance(value, str):
                result[field] = value
        try:
            return _validate(result)
        except ValueError:
            return default_preferences()


def put_preferences(username: str, values: dict) -> Preferences:
    username = _validate_username(username)
    saved = _validate(values)
    with _LOCK:
        payload = _read_store()
        users = payload.setdefault("users", {})
        if not isinstance(users, dict):
            users = {}
            payload["users"] = users
        users[username] = {field: getattr(saved, field) for field in _FIELDS}
        payload["version"] = 1
        _write_store(payload)
    return saved


def _validate(values: dict) -> Preferences:
    if not isinstance(values, dict) or set(values) != _FIELDS:
        raise ValueError("preferences require theme, timezone, event_density, and default_landing")
    if values.get("theme") not in THEMES:
        raise ValueError("theme must be system, light, or dark")
    if values.get("event_density") not in DENSITIES:
        raise ValueError("event_density must be comfortable or compact")
    if values.get("default_landing") not in LANDINGS:
        raise ValueError("default_landing must be dashboard, sites, or events")
    timezone_name = values.get("timezone")
    if not isinstance(timezone_name, str) or not timezone_name:
        raise ValueError("timezone must be an IANA timezone")
    try:
        ZoneInfo(timezone_name)
    except (ZoneInfoNotFoundError, ValueError):
        raise ValueError("timezone must be an IANA timezone") from None
    return Preferences(
        theme=str(values["theme"]),
        timezone=str(values["timezone"]),
        event_density=str(values["event_density"]),
        default_landing=str(values["default_landing"]),
    )


def _validate_username(username: str) -> str:
    if not isinstance(username, str) or not username:
        raise ValueError("authenticated username required")
    return username


def _read_store() -> dict:
    path = preferences_path()
    try:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
    except FileNotFoundError:
        return {"version": 1, "users": {}}
    try:
        with os.fdopen(fd, "r", encoding="utf-8") as source:
            payload = json.load(source)
    except (OSError, json.JSONDecodeError, TypeError, ValueError):
        return {"version": 1, "users": {}}
    return payload if isinstance(payload, dict) else {"version": 1, "users": {}}


def _write_store(payload: dict) -> None:
    path = preferences_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as output:
        os.fchmod(output.fileno(), 0o600)
        json.dump(payload, output, sort_keys=True, separators=(",", ":"))
        output.write("\n")
