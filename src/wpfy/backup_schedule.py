"""Backup schedule management via systemd timers."""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import re
import shlex
import tempfile

from . import systemd
from .settings import current_paths
from .site_runtime import RuntimeResult


SERVICE_NAME = "wpfy-backup.service"
TIMER_NAME = "wpfy-backup.timer"
VALID_WEEKDAYS = {"mon", "tue", "wed", "thu", "fri", "sat", "sun"}
SCHEDULED_RUNNER_MODULE = "wpfy.scheduled_backup_runner"


@dataclass(frozen=True, slots=True)
class BackupSchedule:
    """Backup schedule configuration."""
    cadence: str
    time: str
    destination_dir: str | None = None
    upload_s3: bool = False
    weekday: str | None = None


@dataclass(frozen=True, slots=True)
class ScheduleRead:
    """Read-only view of the installed backup schedule."""
    configured: bool
    schedule: BackupSchedule | None = None
    panel_managed: bool = False
    error: str | None = None


def service_path() -> Path:
    """Return the systemd service file path."""
    return systemd.systemd_dir() / SERVICE_NAME


def timer_path() -> Path:
    """Return the systemd timer file path."""
    return systemd.systemd_dir() / TIMER_NAME


def validate_time(value: str) -> bool:
    """Validate time string in HH:MM format."""
    parts = value.split(":")
    if len(parts) != 2:
        return False
    hour_text, minute_text = parts
    if not (hour_text.isdigit() and minute_text.isdigit()):
        return False
    hour = int(hour_text)
    minute = int(minute_text)
    return 0 <= hour <= 23 and 0 <= minute <= 59 and len(hour_text) == 2 and len(minute_text) == 2


def validate_weekday(value: str) -> bool:
    """Validate weekday abbreviation."""
    return value in VALID_WEEKDAYS


def fresh_schedule() -> BackupSchedule:
    """Return the panel's initial schedule without changing CLI defaults."""
    return BackupSchedule(cadence="daily", time="22:00")


def read_schedule() -> ScheduleRead:
    """Read the existing systemd units without installing or changing them."""
    service = service_path()
    timer = timer_path()
    configured = service.exists() or timer.exists()
    if not configured:
        return ScheduleRead(configured=False)
    if not service.exists() or not timer.exists():
        return ScheduleRead(configured=True, error="backup schedule is incomplete")
    try:
        parsed = _parse_schedule_units(
            service.read_text(encoding="utf-8"),
            timer.read_text(encoding="utf-8"),
        )
    except OSError:
        return ScheduleRead(configured=True, error="backup schedule units could not be read")
    if parsed is None:
        return ScheduleRead(configured=True, error="schedule units could not be parsed")
    schedule, panel_managed = parsed
    return ScheduleRead(configured=True, schedule=schedule, panel_managed=panel_managed)


def destination_problem(destination_dir: str | None) -> str | None:
    """Why this backup destination cannot be written, or None if it can.

    The time and weekday are validated before a schedule is installed; the
    destination was not, so a directory that does not exist or cannot be
    written was accepted and written straight into the systemd unit. The
    operator was told the schedule was enabled and then got a failure every
    night at the scheduled hour, where nobody is looking -- and because the
    archive is created locally before the destination copy is attempted, the
    disk filled with archives while the backups appeared to be going somewhere
    else. A backup that silently does not arrive is the failure this whole
    feature exists to prevent, so it is refused up front.
    """
    if not destination_dir:
        return None
    path = Path(destination_dir)
    if not path.is_absolute():
        return f"backup destination must be an absolute path: {destination_dir}"
    if path.exists() and not path.is_dir():
        return f"backup destination is not a directory: {destination_dir}"
    # Do the operation instead of predicting it. os.access() answers "may root
    # write here" with yes for almost anything -- read-only mounts and virtual
    # filesystems included -- so it accepted /proc/nope on a real host while the
    # scheduled run then failed on it. Creating the directory is what the backup
    # would do at the scheduled hour anyway, and doing it now means the operator
    # can see the destination exists.
    try:
        path.mkdir(parents=True, exist_ok=True)
        # A fixed probe name is a footgun for a check that runs as root: anyone
        # who can write the destination can pre-create `.wpfy-write-probe` as a
        # symlink, and an open-for-write would follow it and truncate whatever
        # it points at. `mkstemp` picks a name nothing has claimed and opens it
        # O_CREAT|O_EXCL|O_NOFOLLOW, so a planted entry is refused rather than
        # followed.
        handle, probe = tempfile.mkstemp(dir=path, prefix=".wpfy-write-probe-")
        try:
            os.close(handle)
        finally:
            os.unlink(probe)
    except OSError as exc:
        return f"backup destination is not writable: {destination_dir} ({exc.strerror or exc})"
    return None


def install_schedule(schedule: BackupSchedule, *, panel_managed: bool = False) -> RuntimeResult:
    """Install systemd timer and service for backup schedule."""
    # Guarded here rather than in the CLI: the panel installs schedules through
    # this same function, and a check in one caller leaves the other broken.
    problem = destination_problem(schedule.destination_dir)
    if problem:
        return RuntimeResult(2, f"schedule: {problem}")
    return systemd.install_units(
        {
            service_path(): _service_content(schedule, panel_managed=panel_managed),
            timer_path(): _timer_content(schedule),
        },
        [TIMER_NAME],
        _schedule_message(schedule),
    )


def disable_schedule() -> RuntimeResult:
    """Disable and remove backup schedule."""
    return systemd.disable_units(
        [TIMER_NAME],
        [timer_path(), service_path()],
        "schedule: disabled",
    )


def schedule_status() -> RuntimeResult:
    """Check backup schedule status."""
    if not timer_path().exists():
        return RuntimeResult(2, "schedule: not configured")
    return RuntimeResult(0, f"schedule: configured at {timer_path()}", ran=True)


def _service_content(schedule: BackupSchedule, *, panel_managed: bool = False) -> str:
    if panel_managed:
        python = str(Path(current_paths().current_link) / "venv" / "bin" / "python")
        command = [python, "-m", SCHEDULED_RUNNER_MODULE]
        if schedule.destination_dir:
            command.extend(["--destination-dir", schedule.destination_dir])
        if schedule.upload_s3:
            command.append("--upload-s3")
    else:
        command = ["/usr/local/bin/wpfy", "backup", "all"]
        if schedule.destination_dir:
            command.extend(["--path", schedule.destination_dir])
        if schedule.upload_s3:
            command.append("--s3")
    return "\n".join([
        "[Unit]",
        "Description=wpfy backup all managed sites",
        "",
        "[Service]",
        "Type=oneshot",
        f"ExecStart={systemd.command_line(command)}",
        "",
    ])


def _timer_content(schedule: BackupSchedule) -> str:
    return "\n".join([
        "[Unit]",
        "Description=Run wpfy backups",
        "",
        "[Timer]",
        f"OnCalendar={_on_calendar(schedule)}",
        "Persistent=true",
        "",
        "[Install]",
        "WantedBy=timers.target",
        "",
    ])


def _on_calendar(schedule: BackupSchedule) -> str:
    if schedule.cadence == "weekly":
        return f"{schedule.weekday} *-*-* {schedule.time}:00"
    return f"*-*-* {schedule.time}:00"


def _schedule_message(schedule: BackupSchedule) -> str:
    if schedule.cadence == "weekly":
        return f"schedule: enabled weekly on {schedule.weekday} at {schedule.time}"
    return f"schedule: enabled daily at {schedule.time}"


def _parse_schedule_units(service_content: str, timer_content: str) -> tuple[BackupSchedule, bool] | None:
    service = _parse_service(service_content)
    timer = _parse_timer(timer_content)
    if service is None or timer is None:
        return None
    cadence, time, weekday = timer
    destination_dir, upload_s3, panel_managed = service
    return BackupSchedule(cadence, time, destination_dir, upload_s3, weekday), panel_managed


def _parse_service(content: str) -> tuple[str | None, bool, bool] | None:
    command_line = _unit_value(content, "ExecStart")
    if command_line is None:
        return None
    try:
        command = shlex.split(command_line)
    except ValueError:
        return None
    if len(command) >= 3 and command[1:3] == ["-m", SCHEDULED_RUNNER_MODULE] and Path(command[0]).name == "python":
        destination_dir: str | None = None
        upload_s3 = False
        index = 3
        while index < len(command):
            argument = command[index]
            if argument == "--upload-s3" and not upload_s3:
                upload_s3 = True
                index += 1
                continue
            if argument == "--destination-dir" and destination_dir is None and index + 1 < len(command):
                destination_dir = command[index + 1]
                index += 2
                continue
            return None
        return destination_dir, upload_s3, True
    if len(command) < 3 or Path(command[0]).name != "wpfy" or command[1:3] != ["backup", "all"]:
        return None
    destination_dir: str | None = None
    upload_s3 = False
    index = 3
    while index < len(command):
        argument = command[index]
        if argument == "--s3" and not upload_s3:
            upload_s3 = True
            index += 1
            continue
        if argument == "--path" and destination_dir is None and index + 1 < len(command):
            destination_dir = command[index + 1]
            index += 2
            continue
        if argument.startswith("--path=") and destination_dir is None:
            destination_dir = argument.removeprefix("--path=")
            if destination_dir:
                index += 1
                continue
        return None
    return destination_dir, upload_s3, False


def _parse_timer(content: str) -> tuple[str, str, str | None] | None:
    calendar = _unit_value(content, "OnCalendar")
    if calendar is None:
        return None
    daily = re.fullmatch(r"\*-\*-\*\s+(\d{2}:\d{2})(?::\d{2})?", calendar)
    if daily and validate_time(daily.group(1)):
        return "daily", daily.group(1), None
    weekly = re.fullmatch(r"([A-Za-z]{3})\s+\*-\*-\*\s+(\d{2}:\d{2})(?::\d{2})?", calendar)
    if weekly:
        weekday = weekly.group(1).lower()
        if validate_weekday(weekday) and validate_time(weekly.group(2)):
            return "weekly", weekly.group(2), weekday
    return None


def _unit_value(content: str, name: str) -> str | None:
    prefix = f"{name}="
    for raw_line in content.splitlines():
        line = raw_line.strip()
        if line.startswith(prefix):
            return line.removeprefix(prefix).strip()
    return None
