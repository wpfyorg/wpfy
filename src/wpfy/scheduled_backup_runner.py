"""Private systemd entrypoint for panel-managed scheduled backups."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from . import notifications, scheduled_backup_retention
from .site_layout import backup_site, list_sites


@dataclass(frozen=True, slots=True)
class ScheduledSiteResult:
    domain: str
    exit_code: int
    message: str
    archive: Path | None = None


def run_scheduled_backup(*, destination_dir: str | None = None, upload_s3: bool = False) -> tuple[ScheduledSiteResult, ...]:
    """Back up each managed site and apply retention only to this runner's verified archive."""
    results: list[ScheduledSiteResult] = []
    for site in sorted(list_sites(), key=lambda item: str(item.get("domain", ""))):
        domain = site.get("domain")
        if not isinstance(domain, str) or not domain:
            continue
        created: Path | None = None

        def remember_archive(path: Path) -> None:
            nonlocal created
            created = path

        # A retained scheduled archive becomes a restore point and can prune
        # older complete archives, so a MySQL site whose database could not be
        # dumped (Docker down or skipped) must fail here rather than record a
        # file-only archive as valid.
        result = backup_site(
            domain,
            destination_dir=destination_dir,
            upload_s3=upload_s3,
            require_database=True,
            archive_observer=remember_archive,
        )

        if result.exit_code == 0 and created is not None:
            completion = scheduled_backup_retention.complete_scheduled_backup(
                domain,
                created,
                completed_at=datetime.now(timezone.utc),
                local_succeeded=True,
                remote_requested=upload_s3,
                remote_verified=True,
            )
            if not completion.recorded:
                _enqueue_backup_failure(domain, "scheduled backup retention state unavailable; archive kept")
        else:
            _enqueue_backup_failure(domain, result.message or "scheduled backup failed")

        results.append(ScheduledSiteResult(domain, result.exit_code, result.message, created))
    return tuple(results)


def _enqueue_backup_failure(domain: str, detail: str) -> None:
    try:
        notifications.NotificationStore().enqueue(
            kind="backup",
            action="backup.scheduled",
            domain=domain,
            failure_class="backup_failed",
            detail=detail[: notifications.MAX_DETAIL_LENGTH],
        )
    except Exception:
        # Notification delivery is secondary to preserving the backup runner's result.
        return


def _main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--destination-dir")
    parser.add_argument("--upload-s3", action="store_true")
    args = parser.parse_args(argv)
    results = run_scheduled_backup(destination_dir=args.destination_dir, upload_s3=args.upload_s3)
    return 0 if all(result.exit_code == 0 for result in results) else 1


if __name__ == "__main__":  # pragma: no cover - private process entrypoint
    raise SystemExit(_main())
