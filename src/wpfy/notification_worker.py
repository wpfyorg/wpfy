"""Private host-only runner for one durable notification delivery iteration."""
from __future__ import annotations

from email.message import EmailMessage
import hashlib
import json
import os
from pathlib import Path
import smtplib
import ssl
from typing import Any

from . import systemd
from .notifications import NotificationStore, RecipientResolver, Sender, WorkerRun
from .settings import current_paths
from .site_runtime import RuntimeResult


SERVICE_NAME = "wpfy-notification-worker.service"
TIMER_NAME = "wpfy-notification-worker.timer"


def worker_once(
    *,
    store: NotificationStore | None = None,
    recipient_resolver: RecipientResolver,
    sender: Sender,
    transport_fingerprint: str,
    proof_token: str | None = None,
    now: int | None = None,
) -> WorkerRun:
    """Run one deterministic delivery attempt using caller-supplied dependencies."""
    return (store or NotificationStore()).worker_once(
        recipient_resolver=recipient_resolver,
        sender=sender,
        transport_fingerprint=transport_fingerprint,
        proof_token=proof_token,
        now=now,
    )


def service_path() -> Path:
    return systemd.systemd_dir() / SERVICE_NAME


def timer_path() -> Path:
    return systemd.systemd_dir() / TIMER_NAME


def install_worker() -> RuntimeResult:
    """Install the private one-minute delivery worker."""
    return systemd.install_units(
        {service_path(): _service_content(), timer_path(): _timer_content()},
        [TIMER_NAME],
        "notification worker installed",
    )


def disable_worker() -> RuntimeResult:
    """Disable the delivery worker after alerting is turned off."""
    if os.environ.get("WPFY_SKIP_RUNTIME") == "1":
        return RuntimeResult(0, "skipped by WPFY_SKIP_RUNTIME", skipped=True)
    return systemd.disable_units(
        [TIMER_NAME],
        [timer_path(), service_path()],
        "notification worker disabled",
    )


def _main() -> int:
    """Run from a host-only timer without adding a public WPFY CLI command."""
    from . import panel_auth, smtp

    try:
        config = smtp.load_smtp_config()
    except smtp.SMTPConfigError:
        return 0
    fingerprint = transport_fingerprint(config)

    def resolve_recipient(username: str) -> dict[str, Any] | None:
        return panel_auth.get_public_user(username)

    def send(recipient: str, detail: str) -> None:
        message = EmailMessage()
        message["From"] = config.sender
        message["To"] = recipient
        message["Subject"] = "wpfy operational alert"
        message.set_content(detail)
        context = ssl.create_default_context()
        if config.tls == "ssl":
            with smtplib.SMTP_SSL(config.host, config.port, timeout=15, context=context) as client:
                _login(client, config)
                client.send_message(message)
            return
        with smtplib.SMTP(config.host, config.port, timeout=15) as client:
            if config.tls == "starttls":
                client.starttls(context=context)
            _login(client, config)
            client.send_message(message)

    worker_once(
        recipient_resolver=resolve_recipient,
        sender=send,
        transport_fingerprint=fingerprint,
    )
    return 0


def transport_fingerprint(config: Any) -> str:
    """Hash every SMTP transport field without persisting the SMTP secret in plaintext."""
    encoded = json.dumps(
        {
            "host": config.host,
            "port": config.port,
            "sender": config.sender,
            "username": config.username,
            "password": config.password,
            "tls": config.tls,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _service_content() -> str:
    python = str(Path(current_paths().current_link) / "venv" / "bin" / "python")
    return "\n".join([
        "[Unit]",
        "Description=wpfy host notification delivery worker",
        "",
        "[Service]",
        "Type=oneshot",
        f"ExecStart={systemd.command_line([python, '-m', 'wpfy.notification_worker'])}",
        "",
    ])


def _timer_content() -> str:
    return "\n".join([
        "[Unit]",
        "Description=Run wpfy notification delivery worker",
        "",
        "[Timer]",
        "OnCalendar=*-*-* *:*:00",
        "Persistent=true",
        "",
        "[Install]",
        "WantedBy=timers.target",
        "",
    ])


def _login(client: smtplib.SMTP, config: Any) -> None:
    if config.username and config.password:
        client.login(config.username, config.password)


if __name__ == "__main__":  # pragma: no cover - process entrypoint
    raise SystemExit(_main())
