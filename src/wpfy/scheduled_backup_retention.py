"""Private retention state for panel-managed scheduled backup archives."""
from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import datetime
import json
import os
from pathlib import Path
import stat
import tempfile
from typing import Final

from .settings import current_paths
from .site_paths import backups_dir, validate_domain


POLICY_FILENAME: Final = "scheduled-backup-retention.json"
INDEX_FILENAME: Final = "scheduled-backup-retention-index.json"
PRUNE_CONFIRMATION: Final = "prune scheduled backups"


@dataclass(frozen=True, slots=True)
class RetentionPolicy:
    """Numbers of local calendar buckets retained for scheduled archives."""
    daily: int
    weekly: int


@dataclass(frozen=True, slots=True)
class ScheduledBackupRetentionPolicy:
    """Panel-owned policy kept apart from per-site definitions."""
    retention: RetentionPolicy


@dataclass(frozen=True, slots=True)
class ScheduledBackupArchive:
    """An archive created by a panel-managed scheduled backup run."""
    domain: str
    path: Path
    completed_at: datetime


@dataclass(frozen=True, slots=True)
class PrunePlan:
    keep: tuple[ScheduledBackupArchive, ...]
    delete: tuple[ScheduledBackupArchive, ...]


@dataclass(frozen=True, slots=True)
class ScheduledBackupCompletion:
    recorded: bool
    deleted: tuple[Path, ...] = ()


class RetentionPolicyError(ValueError):
    """A retention policy is invalid or has not been explicitly confirmed."""


def policy_path() -> Path:
    """Return the owner-only panel policy path."""
    return Path(current_paths().config_dir) / POLICY_FILENAME


def index_path() -> Path:
    """Return the owner-only scheduled archive index path."""
    return Path(current_paths().state_dir) / INDEX_FILENAME


def fresh_policy() -> ScheduledBackupRetentionPolicy:
    """Return panel defaults for a newly configured schedule."""
    return ScheduledBackupRetentionPolicy(retention=RetentionPolicy(daily=7, weekly=4))


def validate_prune_confirmation(value: str) -> bool:
    """Return whether the destructive-retention phrase matches exactly."""
    return value == PRUNE_CONFIRMATION


def save_policy(policy: ScheduledBackupRetentionPolicy, *, confirmation: str | None = None) -> Path:
    """Persist an explicitly confirmed panel retention policy."""
    _validate_policy(policy)
    if _retention_enabled(policy) and not validate_prune_confirmation(confirmation or ""):
        raise RetentionPolicyError(f'confirmation must equal "{PRUNE_CONFIRMATION}"')
    path = policy_path()
    _write_private_json(path, {"retention": {"daily": policy.retention.daily, "weekly": policy.retention.weekly}})
    return path


def delete_policy() -> None:
    """Remove the persisted policy, e.g. to roll back a half-applied schedule.

    A missing policy is already the desired state; any other error (permissions,
    I/O) is raised so the caller can treat a failed rollback as a failure rather
    than leaving stale prune counts on disk.
    """
    try:
        policy_path().unlink()
    except FileNotFoundError:
        pass


def restore_policy(policy: ScheduledBackupRetentionPolicy) -> None:
    """Re-persist a policy that was already accepted once.

    Used to roll back to the prior policy after a failed schedule install, so it
    carries no confirmation gate -- the phrase was checked when it was first
    saved.
    """
    _validate_policy(policy)
    _write_private_json(
        policy_path(),
        {"retention": {"daily": policy.retention.daily, "weekly": policy.retention.weekly}},
    )


def load_policy() -> ScheduledBackupRetentionPolicy | None:
    """Load the policy, returning ``None`` for missing or invalid state."""
    payload = _read_private_json(policy_path())
    if payload is None or set(payload) != {"retention"} or not isinstance(payload["retention"], dict):
        return None
    retention = payload["retention"]
    if set(retention) != {"daily", "weekly"}:
        return None
    try:
        policy = ScheduledBackupRetentionPolicy(RetentionPolicy(retention["daily"], retention["weekly"]))
        _validate_policy(policy)
    except (RetentionPolicyError, TypeError):
        return None
    return policy


def record_scheduled_archive(domain: str, archive: Path, *, completed_at: datetime) -> bool:
    """Append a successful panel-scheduled archive to the separate index."""
    _validate_archive(domain, Path(archive))
    archives = load_index()
    if archives is None:
        return False
    record = ScheduledBackupArchive(domain, Path(archive), completed_at)
    updated = tuple(existing for existing in archives if existing.path != record.path) + (record,)
    try:
        _save_index(updated)
    except OSError:
        return False
    return True


def load_index() -> tuple[ScheduledBackupArchive, ...] | None:
    """Load only panel-recorded archives; invalid state is unsafe to prune."""
    payload = _read_private_json(index_path())
    if payload is None:
        return () if not index_path().exists() else None
    if set(payload) != {"archives"} or not isinstance(payload["archives"], list):
        return None
    archives: list[ScheduledBackupArchive] = []
    try:
        for item in payload["archives"]:
            if set(item) != {"domain", "path", "completed_at"} or not isinstance(item["path"], str):
                return None
            domain = item["domain"]
            if not isinstance(domain, str):
                return None
            validate_domain(domain)
            completed_at = datetime.fromisoformat(item["completed_at"])
            path = Path(item["path"])
            _validate_archive(domain, path)
            archives.append(ScheduledBackupArchive(domain, path, completed_at))
    except (TypeError, ValueError):
        return None
    return tuple(archives)


def plan_prune(policy: ScheduledBackupRetentionPolicy, archives: Iterable[ScheduledBackupArchive]) -> PrunePlan:
    """Keep newest points for the most recent local days and ISO weeks."""
    _validate_policy(policy)
    ordered = tuple(sorted(archives, key=lambda archive: (archive.completed_at, str(archive.path)), reverse=True))
    if not _retention_enabled(policy):
        return PrunePlan(keep=ordered, delete=())
    keep: set[ScheduledBackupArchive] = set()
    if policy.retention.daily:
        keep.update(_newest_by_bucket(ordered, lambda archive: archive.completed_at.date(), policy.retention.daily))
    if policy.retention.weekly:
        keep.update(
            _newest_by_bucket(
                ordered,
                lambda archive: archive.completed_at.date().isocalendar()[:2],
                policy.retention.weekly,
            )
        )
    return PrunePlan(
        keep=tuple(archive for archive in ordered if archive in keep),
        delete=tuple(archive for archive in ordered if archive not in keep),
    )


def complete_scheduled_backup(
    domain: str,
    archive: Path,
    *,
    completed_at: datetime,
    local_succeeded: bool,
    remote_requested: bool = False,
    remote_verified: bool = False,
    delete: Callable[[Path], object] | None = None,
) -> ScheduledBackupCompletion:
    """Record a complete scheduled run and prune only its recorded predecessors."""
    _validate_archive(domain, Path(archive))
    if not local_succeeded or (remote_requested and not remote_verified):
        return ScheduledBackupCompletion(recorded=False)
    policy = load_policy()
    archives = load_index()
    if policy is None or archives is None:
        return ScheduledBackupCompletion(recorded=False)
    record = ScheduledBackupArchive(domain, Path(archive), completed_at)
    updated = tuple(existing for existing in archives if existing.path != record.path) + (record,)
    try:
        _save_index(updated)
    except OSError:
        return ScheduledBackupCompletion(recorded=False)
    same_site = tuple(existing for existing in updated if existing.domain == domain)
    other_sites = tuple(existing for existing in updated if existing.domain != domain)
    plan = plan_prune(policy, same_site)
    remove = delete or _delete_archive
    deleted: list[Path] = []
    remaining = [*other_sites, *plan.keep]
    for candidate in plan.delete:
        try:
            remove(candidate.path)
        except OSError:
            remaining.append(candidate)
        else:
            deleted.append(candidate.path)
    try:
        _save_index(tuple(remaining))
    except OSError:
        pass
    return ScheduledBackupCompletion(recorded=True, deleted=tuple(deleted))


def _newest_by_bucket(
    ordered: tuple[ScheduledBackupArchive, ...],
    bucket: Callable[[ScheduledBackupArchive], object],
    count: int,
) -> tuple[ScheduledBackupArchive, ...]:
    selected: list[ScheduledBackupArchive] = []
    seen: set[object] = set()
    for archive in ordered:
        key = bucket(archive)
        if key not in seen:
            seen.add(key)
            selected.append(archive)
            if len(selected) == count:
                break
    return tuple(selected)


def _validate_policy(policy: ScheduledBackupRetentionPolicy) -> None:
    retention = policy.retention
    if (
        not isinstance(retention.daily, int)
        or isinstance(retention.daily, bool)
        or not isinstance(retention.weekly, int)
        or isinstance(retention.weekly, bool)
        or retention.daily < 0
        or retention.weekly < 0
    ):
        raise RetentionPolicyError("retention daily and weekly values must be non-negative integers")


def _retention_enabled(policy: ScheduledBackupRetentionPolicy) -> bool:
    return bool(policy.retention.daily or policy.retention.weekly)


def _save_index(archives: Iterable[ScheduledBackupArchive]) -> None:
    _write_private_json(
        index_path(),
        {
            "archives": [
                {
                    "domain": archive.domain,
                    "path": str(archive.path),
                    "completed_at": archive.completed_at.isoformat(),
                }
                for archive in archives
            ]
        },
    )


def _read_private_json(path: Path) -> dict[str, object] | None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    except OSError:
        return None
    try:
        file_stat = os.fstat(fd)
        if not stat.S_ISREG(file_stat.st_mode) or stat.S_IMODE(file_stat.st_mode) != 0o600:
            return None
        chunks: list[bytes] = []
        while chunk := os.read(fd, 8192):
            chunks.append(chunk)
        payload = json.loads(b"".join(chunks))
    except (OSError, ValueError, TypeError):
        return None
    finally:
        os.close(fd)
    return payload if isinstance(payload, dict) else None


def _write_private_json(path: Path, payload: dict[str, object]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink():
        raise OSError("retention state path is unsafe")
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n"
    descriptor, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as output:
            os.fchmod(output.fileno(), 0o600)
            output.write(encoded)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        os.chmod(path, 0o600)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise


def _delete_archive(path: Path) -> None:
    path.unlink(missing_ok=True)


def _validate_archive(domain: str, path: Path) -> None:
    """Accept only a local archive in the named site's WPFY backup directory."""
    validate_domain(domain)
    if not isinstance(path, Path) or not path.is_absolute() or path.name in {"", ".", ".."}:
        raise RetentionPolicyError("scheduled backup archive path is invalid")
    expected = backups_dir(domain).resolve(strict=False)
    if path.resolve(strict=False).parent != expected:
        raise RetentionPolicyError("scheduled backup archive must belong to the site's backup directory")
