"""Durable, host-only operational notification state and delivery."""
from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass
import os
from pathlib import Path
import re
import sqlite3
import time
from typing import Any, Callable, Final, Mapping

from .settings import current_paths
from .site_paths import validate_domain


DATABASE_FILENAME: Final = "notifications.sqlite3"
RETRY_DELAYS_SECONDS: Final = (0, 60, 5 * 60, 30 * 60, 120 * 60)
STALE_CLAIM_SECONDS: Final = 5 * 60
PAUSE_RETRY_SECONDS: Final = 5 * 60
RETENTION_SECONDS: Final = 90 * 24 * 60 * 60
MAX_HISTORY_ROWS: Final = 10_000
MAX_DETAIL_LENGTH: Final = 8_192
MAX_ERROR_LENGTH: Final = 240
_USERNAME = re.compile(r"^[A-Za-z0-9_.@-]{1,64}$")
_ACTION = re.compile(r"^[a-z][a-z0-9_.-]{0,79}$")
_EMAIL = re.compile(r"^[^\s@]{1,64}@[^\s@]{1,189}$")
_SENSITIVE_ERROR = re.compile(
    r"(?i)\b(password|secret|token|authorization|credential)\b\s*(?:=|:)\s*[^\s,;]+"
)
_EMAIL_IN_TEXT = re.compile(r"(?<![\w.@-])[^\s@]+@[^\s@]+")

ELIGIBLE_FAILURE_CLASSES: Final = frozenset({
    "panel_job_failed",
    "backup_failed",
    "restore_failed",
    "certificate_failed",
    "routing_failed",
    "health_failed",
    "health_recovered",
    "security_degraded",
})
_KIND_FAILURES: Final = {
    "panel_job": frozenset({"panel_job_failed"}),
    "backup": frozenset({"backup_failed"}),
    "restore": frozenset({"restore_failed"}),
    "certificate": frozenset({"certificate_failed"}),
    "routing": frozenset({"routing_failed"}),
    "health": frozenset({"health_failed", "health_recovered"}),
    "security": frozenset({"security_degraded"}),
}


class NotificationStoreError(RuntimeError):
    """Notification durable state could not be read or written safely."""


@dataclass(frozen=True, slots=True)
class AlertSettings:
    enabled: bool
    primary_username: str | None


@dataclass(frozen=True, slots=True)
class ClaimedNotification:
    id: int
    kind: str
    action: str
    domain: str | None
    detail: str
    attempts: int
    created_at: int


@dataclass(frozen=True, slots=True)
class WorkerRun:
    processed: int = 0
    sent: int = 0
    failed: int = 0
    paused: int = 0
    blocked: int = 0


@dataclass(frozen=True, slots=True)
class HealthTransition:
    scope: str
    transition: str
    timestamp: int


RecipientResolver = Callable[[str], Mapping[str, Any] | None]
Sender = Callable[[str, str], None]


def notification_db_path() -> Path:
    """Return the host-only SQLite database path."""
    return Path(current_paths().state_dir) / DATABASE_FILENAME


class NotificationStore:
    """Owner-only notification outbox, ledger, settings, and health state."""

    def __init__(self, path: Path | None = None) -> None:
        self._path = notification_db_path() if path is None else Path(path)

    def configure(self, *, enabled: bool, primary_username: str | None) -> AlertSettings:
        """Persist opt-in state and the one administrator allowed to receive alerts."""
        if not isinstance(enabled, bool):
            raise ValueError("enabled must be a boolean")
        if primary_username is not None and (
            not isinstance(primary_username, str) or not _USERNAME.fullmatch(primary_username)
        ):
            raise ValueError("primary username is invalid")
        if enabled and primary_username is None:
            raise ValueError("enabled alerts require a primary username")
        with closing(self._connect()) as connection, connection:
            connection.execute(
                "INSERT INTO alert_settings (id, enabled, primary_username) VALUES (1, ?, ?) "
                "ON CONFLICT(id) DO UPDATE SET enabled = excluded.enabled, "
                "primary_username = excluded.primary_username",
                (int(enabled), primary_username),
            )
        return AlertSettings(enabled, primary_username)

    def alert_settings(self) -> AlertSettings:
        """Return opt-in alert configuration without resolving a recipient."""
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT enabled, primary_username FROM alert_settings WHERE id = 1"
            ).fetchone()
        if row is None:
            return AlertSettings(False, None)
        return AlertSettings(bool(row["enabled"]), row["primary_username"])

    def record_smtp_test_proof(self, transport_fingerprint: str, proof_token: str) -> None:
        """Record a successful explicit SMTP test for one exact transport state."""
        fingerprint = _validate_proof_value(transport_fingerprint, "transport fingerprint")
        token = _validate_proof_value(proof_token, "proof token")
        now = _now(None)
        with closing(self._connect()) as connection, connection:
            connection.execute(
                "INSERT INTO smtp_test_proof (id, transport_fingerprint, proof_token, tested_at) VALUES (1, ?, ?, ?) "
                "ON CONFLICT(id) DO UPDATE SET transport_fingerprint = excluded.transport_fingerprint, "
                "proof_token = excluded.proof_token, tested_at = excluded.tested_at",
                (fingerprint, token, now),
            )

    def invalidate_smtp_test_proof(self) -> None:
        """Remove SMTP test proof after a transport write or clear."""
        with closing(self._connect()) as connection, connection:
            connection.execute("DELETE FROM smtp_test_proof WHERE id = 1")

    def has_smtp_test_proof(self, transport_fingerprint: str, proof_token: str | None = None) -> bool:
        """Whether current caller-provided transport state has an explicit-test proof."""
        fingerprint = _validate_proof_value(transport_fingerprint, "transport fingerprint")
        if proof_token is not None:
            proof_token = _validate_proof_value(proof_token, "proof token")
        with closing(self._connect()) as connection:
            row = connection.execute(
                "SELECT proof_token FROM smtp_test_proof WHERE id = 1 AND transport_fingerprint = ?",
                (fingerprint,),
            ).fetchone()
        return row is not None and (proof_token is None or row["proof_token"] == proof_token)

    def enqueue(
        self,
        *,
        kind: str,
        action: str,
        domain: str | None,
        failure_class: str,
        detail: str,
        now: int | None = None,
    ) -> int | None:
        """Queue an eligible operational failure, ignoring recursive or unsafe producers."""
        if not _eligible(kind, action, domain, failure_class, detail):
            return None
        timestamp = _now(now)
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                "SELECT id FROM outbox WHERE kind = ? AND action = ? AND failure_class = ? "
                "AND ((domain = ?) OR (domain IS NULL AND ? IS NULL)) "
                "AND state IN ('queued', 'claimed', 'paused') ORDER BY id DESC LIMIT 1",
                (kind, action, failure_class, domain, domain),
            ).fetchone()
            if existing is not None:
                connection.commit()
                return int(existing["id"])
            cursor = connection.execute(
                "INSERT INTO outbox (kind, action, domain, failure_class, detail, state, attempts, "
                "created_at, updated_at, available_at, claimed_at, last_error) "
                "VALUES (?, ?, ?, ?, ?, 'queued', 0, ?, ?, ?, NULL, NULL)",
                (kind, action, domain, failure_class, detail, timestamp, timestamp, timestamp),
            )
            notification_id = int(cursor.lastrowid)
            connection.commit()
        self.prune(now=timestamp)
        return notification_id

    def record_test_attempt(
        self,
        *,
        recipient: str,
        sent: bool,
        error: str | None = None,
        now: int | None = None,
    ) -> int:
        """Persist one explicit SMTP test attempt without storing its message body."""
        if not isinstance(recipient, str) or not _EMAIL.fullmatch(recipient):
            raise ValueError("test recipient is invalid")
        timestamp = _now(now)
        state = "sent" if sent else "failed"
        safe_error = None if sent else _redact_error(error or "delivery failed")
        masked = _mask_recipient(recipient)
        with closing(self._connect()) as connection, connection:
            cursor = connection.execute(
                "INSERT INTO outbox (kind, action, domain, failure_class, detail, state, attempts, "
                "created_at, updated_at, available_at, claimed_at, last_error) "
                "VALUES ('smtp_test', 'notify.smtp.test', NULL, 'smtp_test', '', ?, 1, ?, ?, ?, NULL, ?)",
                (state, timestamp, timestamp, timestamp, safe_error),
            )
            notification_id = int(cursor.lastrowid)
            connection.execute(
                "INSERT INTO delivery_ledger (notification_id, state, attempt, timestamp, recipient, error) "
                "VALUES (?, ?, 1, ?, ?, ?)",
                (notification_id, state, timestamp, masked, safe_error),
            )
        self.prune(now=timestamp)
        return notification_id

    def enqueue_health_transition(
        self,
        scope: str,
        transition: str,
        *,
        domain: str | None = None,
        now: int | None = None,
    ) -> int | None:
        """Queue the one failed/recovered message emitted by health hysteresis."""
        if transition not in {"failed", "recovered"}:
            raise ValueError("health transition is invalid")
        failure_class = "health_failed" if transition == "failed" else "health_recovered"
        detail = f"{scope} {'became unhealthy' if transition == 'failed' else 'recovered'}"
        return self.enqueue(
            kind="health",
            action="health.transition",
            domain=domain,
            failure_class=failure_class,
            detail=detail,
            now=now,
        )

    def claim_due(self, *, now: int | None = None) -> ClaimedNotification | None:
        """Claim one due message, reclaiming a worker claim older than five minutes."""
        timestamp = _now(now)
        with closing(self._connect()) as connection:
            connection.execute("BEGIN IMMEDIATE")
            try:
                connection.execute(
                    "UPDATE outbox SET state = 'queued', claimed_at = NULL, updated_at = ? "
                    "WHERE state = 'claimed' AND claimed_at <= ?",
                    (timestamp, timestamp - STALE_CLAIM_SECONDS),
                )
                row = connection.execute(
                    "SELECT id, kind, action, domain, detail, attempts, created_at FROM outbox "
                    "WHERE state IN ('queued', 'paused') AND available_at <= ? "
                    "ORDER BY available_at ASC, id ASC LIMIT 1",
                    (timestamp,),
                ).fetchone()
                if row is None:
                    connection.commit()
                    return None
                connection.execute(
                    "UPDATE outbox SET state = 'claimed', claimed_at = ?, updated_at = ? WHERE id = ?",
                    (timestamp, timestamp, row["id"]),
                )
                connection.commit()
            except Exception:
                connection.rollback()
                raise
        return ClaimedNotification(
            id=int(row["id"]), kind=row["kind"], action=row["action"], domain=row["domain"],
            detail=row["detail"], attempts=int(row["attempts"]), created_at=int(row["created_at"]),
        )

    def worker_once(
        self,
        *,
        recipient_resolver: RecipientResolver,
        sender: Sender,
        transport_fingerprint: str,
        proof_token: str | None = None,
        now: int | None = None,
    ) -> WorkerRun:
        """Deliver one due notification through caller-injected host dependencies."""
        timestamp = _now(now)
        settings = self.alert_settings()
        if not settings.enabled or settings.primary_username is None:
            return WorkerRun()
        if not self.has_smtp_test_proof(transport_fingerprint, proof_token):
            return WorkerRun(blocked=1)
        claimed = self.claim_due(now=timestamp)
        if claimed is None:
            return WorkerRun()
        try:
            recipient = recipient_email(recipient_resolver(settings.primary_username))
        except (KeyError, OSError, TypeError, ValueError):
            self._pause(claimed, timestamp, "primary recipient unavailable")
            return WorkerRun(processed=1, paused=1)
        try:
            sender(recipient, claimed.detail)
        except Exception as exc:  # Delivery boundaries must persist failures for retry.
            self._fail(claimed, recipient, timestamp, _redact_error(str(exc)))
            return WorkerRun(processed=1, failed=1)
        self._sent(claimed, recipient, timestamp)
        return WorkerRun(processed=1, sent=1)

    def delivery_history(self, *, limit: int = 50) -> list[dict[str, object]]:
        """Render API-safe delivery metadata; message bodies never leave SQLite here."""
        if not isinstance(limit, int) or isinstance(limit, bool) or not 1 <= limit <= 200:
            raise ValueError("limit must be between 1 and 200")
        with closing(self._connect()) as connection:
            rows = connection.execute(
                "SELECT outbox.id, outbox.kind, outbox.action, outbox.domain, outbox.state, outbox.attempts, "
                "outbox.created_at, outbox.updated_at, ledger.recipient, ledger.error "
                "FROM outbox LEFT JOIN delivery_ledger AS ledger ON ledger.id = ("
                "SELECT id FROM delivery_ledger WHERE notification_id = outbox.id ORDER BY id DESC LIMIT 1) "
                "ORDER BY outbox.updated_at DESC, outbox.id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            {
                "id": int(row["id"]), "kind": row["kind"], "action": row["action"], "domain": row["domain"],
                "state": row["state"], "attempts": int(row["attempts"]), "created_at": int(row["created_at"]),
                "updated_at": int(row["updated_at"]), "recipient": row["recipient"], "error": row["error"],
            }
            for row in rows
        ]

    def prune(self, *, now: int | None = None) -> int:
        """Apply the 90-day and 10,000-row retention bounds to durable history."""
        timestamp = _now(now)
        cutoff = timestamp - RETENTION_SECONDS
        with closing(self._connect()) as connection, connection:
            deleted = connection.execute("DELETE FROM outbox WHERE created_at < ?", (cutoff,)).rowcount
            excess = connection.execute("SELECT COUNT(*) AS count FROM outbox").fetchone()["count"] - MAX_HISTORY_ROWS
            if excess > 0:
                ids = connection.execute(
                    "SELECT id FROM outbox ORDER BY created_at ASC, id ASC LIMIT ?", (excess,)
                ).fetchall()
                connection.executemany("DELETE FROM outbox WHERE id = ?", [(row["id"],) for row in ids])
                deleted += len(ids)
        return max(int(deleted), 0)

    def collect_health_transition(
        self, scope: str, *, healthy: bool, now: int | None = None,
    ) -> HealthTransition | None:
        """Emit a transition only after two five-minute-spaced failures and one recovery."""
        if not isinstance(scope, str) or not scope or len(scope) > 253 or any(char.isspace() for char in scope):
            raise ValueError("health scope is invalid")
        if not isinstance(healthy, bool):
            raise ValueError("healthy must be a boolean")
        timestamp = _now(now)
        with closing(self._connect()) as connection, connection:
            row = connection.execute(
                "SELECT failure_count, first_failed_at, failed_active FROM health_state WHERE scope = ?", (scope,)
            ).fetchone()
            count = int(row["failure_count"]) if row is not None else 0
            first_failed_at = (
                int(row["first_failed_at"])
                if row is not None and row["first_failed_at"] is not None
                else None
            )
            active = bool(row["failed_active"]) if row is not None else False
            if healthy:
                connection.execute(
                    "INSERT INTO health_state (scope, failure_count, first_failed_at, last_probe_at, failed_active) "
                    "VALUES (?, 0, NULL, ?, 0) ON CONFLICT(scope) DO UPDATE SET failure_count = 0, "
                    "first_failed_at = NULL, last_probe_at = excluded.last_probe_at, failed_active = 0",
                    (scope, timestamp),
                )
                return HealthTransition(scope, "recovered", timestamp) if active else None
            if first_failed_at is None:
                first_failed_at = timestamp
            count += 1
            becomes_failed = not active and count >= 2 and timestamp - first_failed_at >= 5 * 60
            active = active or becomes_failed
            connection.execute(
                "INSERT INTO health_state (scope, failure_count, first_failed_at, last_probe_at, failed_active) "
                "VALUES (?, ?, ?, ?, ?) ON CONFLICT(scope) DO UPDATE SET failure_count = excluded.failure_count, "
                "first_failed_at = excluded.first_failed_at, last_probe_at = excluded.last_probe_at, "
                "failed_active = excluded.failed_active",
                (scope, count, first_failed_at, timestamp, int(active)),
            )
        return HealthTransition(scope, "failed", timestamp) if becomes_failed else None

    def _sent(self, claimed: ClaimedNotification, recipient: str, timestamp: int) -> None:
        attempts = claimed.attempts + 1
        self._finish(claimed.id, "sent", attempts, timestamp, _mask_recipient(recipient), None, timestamp)

    def _fail(self, claimed: ClaimedNotification, recipient: str, timestamp: int, error: str) -> None:
        attempts = claimed.attempts + 1
        state = "failed" if attempts >= len(RETRY_DELAYS_SECONDS) else "queued"
        available_at = timestamp if state == "failed" else claimed.created_at + RETRY_DELAYS_SECONDS[attempts]
        self._finish(claimed.id, state, attempts, timestamp, _mask_recipient(recipient), error, available_at)

    def _pause(self, claimed: ClaimedNotification, timestamp: int, error: str) -> None:
        self._finish(claimed.id, "paused", claimed.attempts, timestamp, None, error, timestamp + PAUSE_RETRY_SECONDS)

    def _finish(
        self,
        notification_id: int,
        state: str,
        attempts: int,
        timestamp: int,
        recipient: str | None,
        error: str | None,
        available_at: int,
    ) -> None:
        with closing(self._connect()) as connection, connection:
            connection.execute(
                "UPDATE outbox SET state = ?, attempts = ?, updated_at = ?, available_at = ?, claimed_at = NULL, "
                "last_error = ? WHERE id = ?",
                (state, attempts, timestamp, available_at, error, notification_id),
            )
            connection.execute(
                "INSERT INTO delivery_ledger (notification_id, state, attempt, timestamp, recipient, error) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (notification_id, state, attempts, timestamp, recipient, error),
            )

    def _connect(self) -> sqlite3.Connection:
        path = self._path
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        _create_private_database(path)
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise NotificationStoreError("notification database path is unsafe")
        connection = sqlite3.connect(path, timeout=10)
        connection.row_factory = sqlite3.Row
        try:
            connection.execute("PRAGMA busy_timeout = 10000")
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("PRAGMA journal_mode = WAL")
            connection.execute("PRAGMA synchronous = NORMAL")
            connection.executescript(
                "CREATE TABLE IF NOT EXISTS alert_settings ("
                "id INTEGER PRIMARY KEY CHECK (id = 1), enabled INTEGER NOT NULL, primary_username TEXT);"
                "CREATE TABLE IF NOT EXISTS smtp_test_proof ("
                "id INTEGER PRIMARY KEY CHECK (id = 1), transport_fingerprint TEXT NOT NULL, "
                "proof_token TEXT NOT NULL, tested_at INTEGER NOT NULL);"
                "CREATE TABLE IF NOT EXISTS outbox ("
                "id INTEGER PRIMARY KEY, kind TEXT NOT NULL, action TEXT NOT NULL, domain TEXT, "
                "failure_class TEXT NOT NULL, detail TEXT NOT NULL, state TEXT NOT NULL, attempts INTEGER NOT NULL, "
                "created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, available_at INTEGER NOT NULL, "
                "claimed_at INTEGER, last_error TEXT);"
                "CREATE TABLE IF NOT EXISTS delivery_ledger ("
                "id INTEGER PRIMARY KEY, notification_id INTEGER NOT NULL REFERENCES outbox(id) ON DELETE CASCADE, "
                "state TEXT NOT NULL, attempt INTEGER NOT NULL, timestamp INTEGER NOT NULL, "
                "recipient TEXT, error TEXT);"
                "CREATE TABLE IF NOT EXISTS health_state ("
                "scope TEXT PRIMARY KEY, failure_count INTEGER NOT NULL, first_failed_at INTEGER, "
                "last_probe_at INTEGER NOT NULL, failed_active INTEGER NOT NULL);"
                "CREATE INDEX IF NOT EXISTS idx_outbox_due ON outbox(state, available_at, id);"
                "CREATE INDEX IF NOT EXISTS idx_outbox_created ON outbox(created_at, id);"
                "CREATE INDEX IF NOT EXISTS idx_ledger_notification ON delivery_ledger(notification_id, id);"
            )
            connection.commit()
            _tighten_permissions(path)
            return connection
        except Exception:
            connection.close()
            raise


def _eligible(kind: object, action: object, domain: object, failure_class: object, detail: object) -> bool:
    if not isinstance(kind, str) or not isinstance(action, str) or not isinstance(failure_class, str):
        return False
    if kind not in _KIND_FAILURES or failure_class not in ELIGIBLE_FAILURE_CLASSES:
        return False
    if failure_class not in _KIND_FAILURES[kind] or action.startswith("notify.") or not _ACTION.fullmatch(action):
        return False
    if domain is not None:
        if not isinstance(domain, str):
            return False
        try:
            validate_domain(domain)
        except (TypeError, ValueError):
            return False
    return isinstance(detail, str) and bool(detail) and len(detail) <= MAX_DETAIL_LENGTH


def _validate_proof_value(value: object, name: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 512 or any(char.isspace() for char in value):
        raise ValueError(f"{name} is invalid")
    return value


def recipient_email(user: Mapping[str, Any] | None) -> str:
    if user is None or user.get("role") != "admin":
        raise ValueError("primary recipient unavailable")
    email = user.get("email")
    if not isinstance(email, str) or not _EMAIL.fullmatch(email):
        raise ValueError("primary recipient unavailable")
    return email


def _mask_recipient(email: str) -> str:
    local, domain = email.split("@", 1)
    return f"{local[:1]}***@{domain}"


def _redact_error(error: str) -> str:
    value = _SENSITIVE_ERROR.sub(lambda match: f"{match.group(1)}=***REDACTED***", error)
    value = _EMAIL_IN_TEXT.sub(lambda match: _mask_recipient(match.group(0)), value)
    return value[:MAX_ERROR_LENGTH] or "delivery failed"


def _tighten_permissions(path: Path) -> None:
    for candidate in (path, path.with_name(f"{path.name}-wal"), path.with_name(f"{path.name}-shm")):
        if candidate.exists() and not candidate.is_symlink():
            os.chmod(candidate, 0o600)


def _create_private_database(path: Path) -> None:
    if path.exists():
        return
    flags = os.O_RDWR | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags, 0o600)
    except FileExistsError:
        return
    try:
        os.fchmod(descriptor, 0o600)
    finally:
        os.close(descriptor)


def _now(value: int | None) -> int:
    if value is None:
        return int(time.time())
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError("timestamp is invalid")
    return value
