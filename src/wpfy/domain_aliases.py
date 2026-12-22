"""Transactional domain alias metadata and Traefik routing updates."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass, replace
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile

from . import registry, site_layout
from .settings import current_paths
from .site_definition import (
    MAX_ALIASES,
    SiteDefinition,
    normalize_aliases,
    router_rule,
    validate_alias_domain,
)
from .site_paths import (
    compose_path,
    domain_to_project,
    env_path,
    read_env,
    site_exists,
    validate_domain,
)
from .site_runtime import compose_command, docker_available, runtime_skip_requested


@dataclass(frozen=True, slots=True)
class AliasMutationResult:
    """Sanitized alias mutation outcome; code is one of ok/skipped/failed/rejected."""
    code: str
    aliases: tuple[str, ...] = ()


@contextmanager
def _site_lock(domain: str):
    root = Path(current_paths().state_dir) / "site-mutation-locks"
    root.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(domain.encode("utf-8")).hexdigest()[:16]
    path = root / f"{digest}.lock"
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def _read_text_no_follow(path: Path) -> str:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    with os.fdopen(fd, "r", encoding="utf-8") as handle:
        return handle.read()


def _atomic_write(path: Path, content: str, mode: int) -> None:
    if path.is_symlink():
        raise OSError(f"refusing symlink: {path}")
    fd, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent, text=True)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, mode)
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def _file_mode(path: Path, default: int) -> int:
    try:
        return stat.S_IMODE(path.stat().st_mode)
    except OSError:
        return default


def _replace_router_rules(content: str, project: str, rule: str) -> str:
    """Rewrite only this site's Traefik rule labels in compose.yaml."""
    markers = (
        f"traefik.http.routers.{project}.rule=",
        f"traefik.http.routers.{project}-http.rule=",
    )
    replaced = 0
    output: list[str] = []
    for line in content.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        newline = line[len(body):]
        updated = body
        for marker in markers:
            if marker not in updated:
                continue
            index = updated.index(marker) + len(marker)
            tail = updated[index:]
            if tail.endswith(("'", '"')):
                updated = updated[:index] + rule + tail[-1]
            else:
                updated = updated[:index] + rule
            replaced += 1
            break
        output.append(updated + newline)
    if replaced == 0:
        raise ValueError("compose routing labels are missing")
    return "".join(output)


def _registered_aliases(domain: str, row: dict[str, object], env_aliases: tuple[str, ...]) -> tuple[str, ...]:
    if "aliases" in row:
        return normalize_aliases(domain, row.get("aliases"))
    return normalize_aliases(domain, env_aliases)


def _collides_with_other_site(domain: str, alias: str) -> bool:
    rows = registry.list_sites()
    if not isinstance(rows, list):
        raise ValueError("invalid registry")
    for row in rows:
        if not isinstance(row, dict):
            continue
        other_domain = row.get("domain")
        if not isinstance(other_domain, str) or other_domain == domain:
            continue
        if alias == other_domain:
            return True
        if alias in normalize_aliases(other_domain, row.get("aliases")):
            return True
        try:
            env_aliases = read_env(env_path(other_domain)).get("ALIASES", "")
        except (OSError, TypeError, ValueError):
            env_aliases = ""
        if alias in normalize_aliases(
            other_domain,
            [item for item in env_aliases.split(",") if item],
        ):
            return True
    return False


def _web_labels_match(domain: str, container: str) -> bool | None:
    """True when the running web container already carries the rendered labels."""
    try:
        rendered = compose_command(domain, "config", "--format", "json")
        if rendered.returncode != 0:
            return None
        expected = json.loads(rendered.stdout)["services"]["web"]["labels"]
        if isinstance(expected, list):
            expected = dict(item.split("=", 1) for item in expected if "=" in item)
        if not isinstance(expected, dict):
            return None
        expected_traefik = {
            key: value for key, value in expected.items()
            if isinstance(key, str) and key.startswith("traefik.")
        }
        inspected = subprocess.run(
            ["docker", "inspect", "--format", "{{json .Config.Labels}}", container],
            check=False,
            capture_output=True,
            text=True,
            timeout=15,
        )
        if inspected.returncode != 0:
            return None
        labels = json.loads(inspected.stdout)
        if not isinstance(labels, dict):
            return False
        running_traefik = {
            key: value for key, value in labels.items()
            if isinstance(key, str) and key.startswith("traefik.")
        }
        return running_traefik == expected_traefik
    except (AttributeError, KeyError, TypeError, ValueError, OSError, subprocess.SubprocessError):
        return None


def _recreate_web(domain: str) -> bool:
    try:
        proc = compose_command(domain, "up", "-d", "--force-recreate", "web")
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0


def _apply_runtime(domain: str, *, rollback_files) -> str:
    if runtime_skip_requested() or not docker_available():
        return "skipped"
    try:
        running = compose_command(domain, "ps", "--status", "running", "-q", "web")
    except (OSError, subprocess.SubprocessError):
        rollback_files()
        return "failed"
    if running.returncode != 0:
        rollback_files()
        return "failed"
    lines = [line.strip() for line in running.stdout.splitlines() if line.strip()]
    if not lines:
        # Compose routing is staged on disk and will apply on the next start.
        return "skipped"
    if _web_labels_match(domain, lines[0]) is True:
        return "ok"
    if _recreate_web(domain):
        return "ok"
    rollback_files()
    # Best effort to put the running container back on the restored labels.
    _recreate_web(domain)
    return "failed"


def mutate_alias(domain: str, alias: str, *, add: bool) -> AliasMutationResult:
    """Add or remove one alias with collision checks and transactional rollback."""
    try:
        validate_domain(domain)
        validate_alias_domain(alias)
    except (TypeError, ValueError):
        return AliasMutationResult("rejected")
    if alias == domain:
        return AliasMutationResult("rejected")

    with _site_lock(domain):
        try:
            registered = registry.get_site(domain)
            if (not isinstance(registered, dict) or registered.get("domain") != domain
                    or not site_exists(domain)):
                return AliasMutationResult("rejected")
            env_file = env_path(domain)
            compose_file = compose_path(domain)
            old_env_text = _read_text_no_follow(env_file)
            old_compose_text = _read_text_no_follow(compose_file)
            existing_env = read_env(env_file)
            spec = SiteDefinition.from_env(domain, existing_env)
            current = _registered_aliases(domain, registered, spec.aliases)
            if _collides_with_other_site(domain, alias):
                return AliasMutationResult("rejected")
        except (OSError, TypeError, ValueError, RuntimeError):
            return AliasMutationResult("failed")

        if add:
            if alias in current:
                updated = current
            elif len(current) >= MAX_ALIASES:
                return AliasMutationResult("rejected")
            else:
                updated = (*current, alias)
        else:
            updated = tuple(item for item in current if item != alias)

        try:
            desired_spec = replace(spec, aliases=updated)
            new_env_text = site_layout.env_content(desired_spec, existing_env)
            project = domain_to_project(domain)
            rule = router_rule(domain, updated, wildcard=spec.letsencrypt == "wildcard")
            new_compose_text = _replace_router_rules(old_compose_text, project, rule)
        except (OSError, TypeError, ValueError):
            return AliasMutationResult("failed")

        env_changed = new_env_text != old_env_text
        compose_changed = new_compose_text != old_compose_text
        old_registered = dict(registered)
        old_aliases = old_registered.get("aliases")
        registry_changed = ("aliases" not in old_registered) or old_aliases != list(updated)

        written_env = False
        written_compose = False
        registry_updated = False

        def rollback_files() -> None:
            nonlocal written_env, written_compose, registry_updated
            if written_env:
                try:
                    _atomic_write(env_file, old_env_text, _file_mode(env_file, 0o600))
                except OSError:
                    pass
                written_env = False
            if written_compose:
                try:
                    _atomic_write(compose_file, old_compose_text, _file_mode(compose_file, 0o644))
                except OSError:
                    pass
                written_compose = False
            if registry_updated:
                try:
                    if old_aliases is None:
                        registry.update_site(domain, {"aliases": []})
                    else:
                        registry.update_site(domain, {"aliases": old_aliases})
                except (OSError, TypeError, ValueError):
                    pass
                registry_updated = False

        try:
            if env_changed:
                _atomic_write(env_file, new_env_text, _file_mode(env_file, 0o600))
                written_env = True
            if compose_changed:
                _atomic_write(compose_file, new_compose_text, _file_mode(compose_file, 0o644))
                written_compose = True
            if registry_changed:
                registry.update_site(domain, {"aliases": list(updated)})
                registry_updated = True
        except (OSError, TypeError, ValueError):
            rollback_files()
            return AliasMutationResult("failed")

        code = _apply_runtime(domain, rollback_files=rollback_files)
        return AliasMutationResult(code, updated if code in ("ok", "skipped") else ())
