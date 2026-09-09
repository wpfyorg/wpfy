"""Systemd unit installation and management."""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
import os
from pathlib import Path
import shlex
import subprocess

from .site_runtime import RuntimeResult


def systemd_dir() -> Path:
    """Return systemd directory."""
    return Path(os.environ.get("WPFY_SYSTEMD_DIR", "/etc/systemd/system"))


def command_line(command: Sequence[str]) -> str:
    """Command line."""
    return " ".join(shlex.quote(part) for part in command)


def run_systemctl(command: list[str]) -> RuntimeResult:
    """Run systemctl."""
    try:
        proc = subprocess.run(command, check=False, capture_output=True, text=True)
    except FileNotFoundError:
        return RuntimeResult(1, "systemctl not found")
    if proc.returncode != 0:
        message = proc.stderr.strip() or proc.stdout.strip() or f"{command[0]} failed"
        return RuntimeResult(proc.returncode, message)
    return RuntimeResult(0, "ok", ran=True)


def _restore_units(previous: Mapping[Path, str | None]) -> None:
    """Put the unit files back the way this call found them.

    Best effort: the caller is already returning a failure, and a
    stale-but-present unit beats one deleted out from under a running timer.
    """
    for path, content in previous.items():
        try:
            if content is None:
                path.unlink(missing_ok=True)
            else:
                path.write_text(content, encoding="utf-8")
        except OSError:
            pass


def install_units(units: Mapping[Path, str], timer_names: Sequence[str], success_message: str) -> RuntimeResult:
    """Install units."""
    if os.environ.get("WPFY_SKIP_RUNTIME") == "1":
        return RuntimeResult(0, "skipped by WPFY_SKIP_RUNTIME", skipped=True)
    # What was on disk before this call, so a failed *update* can be put back.
    # None means the unit did not exist and is ours to remove on rollback.
    previous: dict[Path, str | None] = {}
    try:
        systemd_dir().mkdir(parents=True, exist_ok=True)
        for path, content in units.items():
            try:
                previous[path] = path.read_text(encoding="utf-8")
            except FileNotFoundError:
                previous[path] = None
            path.write_text(content, encoding="utf-8")
    except OSError as exc:
        # A write can fail partway through a multi-unit install, leaving the
        # units it already replaced holding the new definitions while systemd
        # still runs the old ones. Put them all back before reporting.
        _restore_units(previous)
        return RuntimeResult(1, str(exc))
    reload_result = run_systemctl(["systemctl", "daemon-reload"])
    if reload_result.exit_code != 0:
        # systemd never read the new definitions, but they are on disk, and the
        # next reload or reboot would apply an installation this call reported
        # as failed. Put the old ones back and try once more to make systemd
        # forget; the reload failure is still what the operator is told about.
        _restore_units(previous)
        run_systemctl(["systemctl", "daemon-reload"])
        return reload_result
    # Which pre-existing timers were positively *disabled* before this call, so
    # a failed `enable --now` can undo exactly the enablement it caused. A timer
    # this call created cannot have been enabled beforehand, so it needs no
    # query. `is-enabled` returns nonzero both for "disabled" and for "systemd
    # could not answer", and `run_systemctl` flattens the two into the same
    # exit code -- so only the literal state word counts. Anything else (a
    # D-Bus outage, `masked`, `static`) leaves the timer alone: wrongly
    # disabling a working schedule is the failure this rollback exists to
    # prevent, and wrongly keeping one is visible and recoverable.
    was_disabled = set()
    for name in timer_names:
        if previous.get(systemd_dir() / name) is None:
            continue
        query = run_systemctl(["systemctl", "is-enabled", name])
        if query.exit_code != 0 and query.message.strip() == "disabled":
            was_disabled.add(name)
    result = run_systemctl(["systemctl", "enable", "--now", *timer_names])
    if result.exit_code != 0:
        # `enable --now` enables and then starts, so it can create the
        # `*.wants` symlink and still fail on the start. Deleting the unit file
        # alone would leave that symlink pointing at nothing -- an enabled unit
        # with no file, which shows up in `systemctl list-unit-files` and again
        # on the next boot. So undo the enablement, put the units back as they
        # were, and reload.
        #
        # Undo the enablement only where this call caused it. A timer that was
        # already enabled and running stays that way: disabling it would turn a
        # transient failure during an update into a silently cancelled schedule
        # -- exactly the unattended-failure class this guard exists to prevent.
        activated = [
            name for name in timer_names
            if previous.get(systemd_dir() / name) is None or name in was_disabled
        ]
        if activated:
            disabled = run_systemctl(["systemctl", "disable", *activated])
            if disabled.exit_code != 0:
                # The enablement symlinks are still there. Removing the unit
                # files now would leave exactly the dangling enabled unit this
                # rollback exists to prevent, so keep them and say so.
                return RuntimeResult(
                    result.exit_code,
                    f"{result.message}; rollback incomplete: {disabled.message} "
                    f"-- unit files left in place, run: systemctl disable {' '.join(activated)}",
                )
        _restore_units(previous)
        run_systemctl(["systemctl", "daemon-reload"])
        return result
    return RuntimeResult(0, success_message, ran=True)


def disable_units(timer_names: Sequence[str], owned_paths: Iterable[Path], success_message: str) -> RuntimeResult:
    """Disable units."""
    result = run_systemctl(["systemctl", "disable", "--now", *timer_names])
    if result.exit_code != 0:
        return result
    try:
        for path in owned_paths:
            path.unlink(missing_ok=True)
    except OSError as exc:
        return RuntimeResult(1, str(exc))
    reload_result = run_systemctl(["systemctl", "daemon-reload"])
    if reload_result.exit_code != 0:
        return reload_result
    return RuntimeResult(0, success_message, ran=True)
