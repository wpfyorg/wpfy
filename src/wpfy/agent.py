"""Outbound HTTPS agent for a WPFY server."""
from __future__ import annotations

import argparse
import base64
import datetime
import email.utils
import fcntl
import getpass
import hashlib
import http.client
import json
import os
import random
import re
import signal
import sqlite3
import stat
import sys
import tempfile
import threading
import time
import urllib.parse
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator, Protocol

from . import __version__, agent_contract, agent_features, agent_operations, settings

PROTOCOL_VERSION = 1
MAX_RESPONSE_BYTES = 65_536
REQUEST_TIMEOUT_SECONDS = 15
MIN_POLL_SECONDS = 60
MAX_BACKOFF_SECONDS = 900
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{43}$")
_RESULT_CODES = {"ok", "failed", "skipped", "interrupted", "expired", "rejected"}


class AgentError(Exception):
    """Safe-to-display agent error without remote or local sensitive data."""


class RetryableAgentError(AgentError):
    """Transient transport error with an optional server retry delay."""
    def __init__(self, retry_after: float | None = None):
        super().__init__("transient control-plane failure")
        self.retry_after = retry_after


class OperationDeadline(BaseException):
    """Internal signal used to abort a timed-out operation past adapter handlers."""


class OperationDeadlineUnavailable(AgentError):
    """The process cannot safely own SIGALRM for the bounded operation."""


class JsonTransport(Protocol):
    def request(self, url: str, payload: dict[str, Any], credential: str | None = None) -> dict[str, Any]: ...


def _uuid(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        parsed = uuid.UUID(value)
        return str(parsed) == value.lower() and parsed.version == 4 and parsed.variant == uuid.RFC_4122
    except (ValueError, AttributeError):
        return False


def _token(value: Any) -> bool:
    if not isinstance(value, str) or not _TOKEN_RE.fullmatch(value):
        return False
    try:
        return len(base64.urlsafe_b64decode(value + "=")) == 32
    except (ValueError, base64.binascii.Error):
        return False


def validate_base_url(url: str) -> str:
    """Require an HTTPS origin with no path, query, fragment, or userinfo."""
    try:
        parsed = urllib.parse.urlsplit(url)
        port = parsed.port
    except (TypeError, ValueError):
        raise AgentError("invalid control-plane origin") from None
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.path != "" or parsed.query or parsed.fragment
            or "?" in url or "#" in url):
        raise AgentError("invalid control-plane origin")
    if port is not None and not 1 <= port <= 65535:
        raise AgentError("invalid control-plane origin")
    if any(char.isspace() or ord(char) < 32 for char in url):
        raise AgentError("invalid control-plane origin")
    return f"https://{parsed.netloc}"


class HTTPSJsonTransport:
    """Small bounded HTTPS JSON transport. Redirects are errors, never followed."""
    def __init__(self, timeout: float = REQUEST_TIMEOUT_SECONDS, connection_factory: Callable[..., Any] | None = None):
        if not isinstance(timeout, (int, float)) or not 0 < timeout <= 120:
            raise ValueError("invalid transport timeout")
        self.timeout = float(timeout)
        self.connection_factory = connection_factory or http.client.HTTPSConnection

    def request(self, url: str, payload: dict[str, Any], credential: str | None = None) -> dict[str, Any]:
        try:
            parsed = urllib.parse.urlsplit(url)
            if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
                    or parsed.password is not None or parsed.query or parsed.fragment
                    or parsed.path not in ("/agent/enroll", "/agent/poll")):
                raise AgentError("invalid request endpoint")
            body = json.dumps(payload, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
            if len(body) > MAX_RESPONSE_BYTES:
                raise AgentError("request exceeds protocol limit")
            headers = {"Content-Type": "application/json", "Accept": "application/json"}
            if credential is not None:
                headers["Authorization"] = f"Bearer {credential}"
            conn = self.connection_factory(parsed.hostname, parsed.port or 443, timeout=self.timeout)
            try:
                target = urllib.parse.urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
                conn.request("POST", target, body=body, headers=headers)
                response = conn.getresponse()
                if 300 <= response.status < 400:
                    raise AgentError("control-plane redirect refused")
                if not 200 <= response.status < 300:
                    if response.status in (400, 401, 403, 409):
                        raise AgentError("control-plane rejected the request")
                    if response.status == 429 or 500 <= response.status <= 599:
                        raise RetryableAgentError(_retry_after(response.getheader("Retry-After")))
                    raise AgentError("control-plane request failed")
                content_length = response.getheader("Content-Length")
                if content_length is not None:
                    try:
                        if int(content_length) > MAX_RESPONSE_BYTES:
                            raise AgentError("control-plane response exceeds protocol limit")
                    except ValueError:
                        raise AgentError("invalid control-plane response") from None
                data = response.read(MAX_RESPONSE_BYTES + 1)
                if len(data) > MAX_RESPONSE_BYTES:
                    raise AgentError("control-plane response exceeds protocol limit")
                parsed_data = json.loads(data.decode("utf-8"))
                if not isinstance(parsed_data, dict):
                    raise AgentError("invalid control-plane response")
                return parsed_data
            finally:
                conn.close()
        except AgentError:
            raise
        except Exception:
            raise RetryableAgentError() from None


def _retry_after(value: str | None, now: float | None = None) -> float | None:
    if not value:
        return None
    try:
        seconds = float(value)
    except ValueError:
        try:
            target = email.utils.parsedate_to_datetime(value)
            if target.tzinfo is None:
                target = target.replace(tzinfo=datetime.timezone.utc)
            seconds = target.timestamp() - (time.time() if now is None else now)
        except (TypeError, ValueError, OverflowError):
            return None
    return min(MAX_BACKOFF_SECONDS, max(MIN_POLL_SECONDS, seconds))


@contextmanager
def _operation_deadline(seconds: int = 120) -> Iterator[None]:
    """Bound one main-thread operation while preserving process signal state."""
    _validate_operation_deadline()
    previous_handler = signal.getsignal(signal.SIGALRM)
    previous_timer = signal.getitimer(signal.ITIMER_REAL)

    def deadline_handler(_signum: int, _frame: Any) -> None:
        raise OperationDeadline()

    signal.signal(signal.SIGALRM, deadline_handler)
    try:
        signal.setitimer(signal.ITIMER_REAL, seconds)
        try:
            yield
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
    finally:
        signal.signal(signal.SIGALRM, previous_handler)


def _validate_operation_deadline() -> None:
    if (threading.current_thread() is not threading.main_thread()
            or not hasattr(signal, "SIGALRM") or not hasattr(signal, "setitimer")):
        raise OperationDeadlineUnavailable("bounded operation timer is unavailable")
    if (signal.getsignal(signal.SIGALRM) != signal.SIG_DFL
            or signal.getitimer(signal.ITIMER_REAL) != (0.0, 0.0)):
        raise OperationDeadlineUnavailable("another process timer already owns SIGALRM")


def _secure_path(path: Path, *, directory: bool) -> None:
    """Resolve safe parent aliases, then enforce a private nonsymlink state root."""
    try:
        parent = path.parent.resolve(strict=True)
    except FileNotFoundError:
        parent = path.parent.resolve(strict=False)
        parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        parent = parent.resolve(strict=True)
    absolute = parent / path.name
    current = Path(absolute.anchor)
    for part in absolute.parts[1:]:
        current = current / part
        try:
            info = current.lstat()
        except FileNotFoundError:
            if current != absolute or not directory:
                continue
            current.mkdir(mode=0o700)
            info = current.lstat()
        if stat.S_ISLNK(info.st_mode):
            raise AgentError("agent state path contains a symlink")
        if current != absolute:
            # A writable parent permits replacement of the entire private root.
            # Root-owned sticky directories such as /tmp protect owned entries.
            trusted_sticky = bool(info.st_mode & stat.S_ISVTX) and info.st_uid == 0
            if info.st_uid not in (0, os.geteuid()) or (info.st_mode & 0o022 and not trusted_sticky):
                raise AgentError("agent state parent ownership or permissions are unsafe")
        if current == absolute:
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
                raise AgentError("agent state directory ownership or type is unsafe")
            if stat.S_IMODE(info.st_mode) != 0o700:
                raise AgentError("agent state directory permissions are unsafe")


def _check_private_file(path: Path, *, create: bool = False) -> None:
    flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    if create:
        flags |= os.O_CREAT
    try:
        fd = os.open(path, flags, 0o600)
    except OSError:
        raise AgentError("agent state file is unavailable or unsafe") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600:
            raise AgentError("agent state file ownership or permissions are unsafe")
    finally:
        os.close(fd)


class AgentState:
    """Private credential/configuration files and durable SQLite job journal."""
    def __init__(self, root: str | Path):
        self.root = Path(root).absolute()
        _secure_path(self.root, directory=True)
        self.credential_path = self.root / "agent.json"
        self.database_path = self.root / "journal.sqlite3"
        self.lock_path = self.root / "agent.lock"
        self._ensure_file(self.credential_path)
        self._ensure_file(self.database_path)
        self._ensure_file(self.lock_path)
        self._init_database()

    def _ensure_file(self, path: Path) -> None:
        if path.exists() or path.is_symlink():
            _check_private_file(path)
        else:
            _check_private_file(path, create=True)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        _check_private_file(self.database_path)
        previous_umask = os.umask(0o077)
        try:
            connection = sqlite3.connect(self.database_path, timeout=5)
        finally:
            os.umask(previous_umask)
        try:
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("PRAGMA journal_mode=DELETE")
            with connection:
                yield connection
        finally:
            connection.close()

    def _init_database(self) -> None:
        with self._connect() as db:
            db.execute("CREATE TABLE IF NOT EXISTS jobs (job_id TEXT PRIMARY KEY, fingerprint TEXT NOT NULL, state TEXT NOT NULL, outcome TEXT)")

    def _read_config_bytes(self) -> bytes:
        _check_private_file(self.credential_path)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(self.credential_path, flags)
        except OSError:
            raise AgentError("agent state file is unavailable or unsafe") from None
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o600):
                raise AgentError("agent state file ownership or permissions are unsafe")
            data = os.read(fd, 8193)
            if len(data) > 8192:
                raise AgentError("agent configuration file is too large")
            return data
        finally:
            os.close(fd)

    @property
    def config(self) -> dict[str, Any]:
        try:
            raw = self._read_config_bytes().decode("utf-8")
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise ValueError
            return data
        except AgentError:
            raise
        except (OSError, UnicodeError, json.JSONDecodeError, ValueError):
            raise AgentError("agent is not configured") from None

    @property
    def credential(self) -> str:
        value = self.config.get("credential")
        if not _token(value):
            raise AgentError("agent credential is missing or invalid")
        return value

    @property
    def server_id(self) -> str:
        value = self.config.get("server_id")
        if not _uuid(value):
            raise AgentError("agent server identity is missing or invalid")
        return value

    @property
    def base_url(self) -> str:
        return validate_base_url(self.config.get("base_url"))

    @property
    def enrolled(self) -> bool:
        return self.config.get("enrolled") is True

    @property
    def allowed_operations(self) -> set[str]:
        values = self.config.get("allowed_operations", ["site.health"])
        if not isinstance(values, list) or any(v not in agent_operations.SUPPORTED_OPERATIONS for v in values):
            raise AgentError("agent operation allowlist is invalid")
        return set(values)

    def _write_config(self, data: dict[str, Any]) -> None:
        encoded = json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")
        _check_private_file(self.credential_path)
        fd, temporary_name = tempfile.mkstemp(prefix=".agent.json.", dir=self.root)
        temporary_path = Path(temporary_name)
        try:
            os.fchmod(fd, 0o600)
            remaining = memoryview(encoded)
            while remaining:
                written = os.write(fd, remaining)
                if written <= 0:
                    raise AgentError("could not persist agent credential file")
                remaining = remaining[written:]
            os.fsync(fd)
            os.close(fd)
            fd = -1
            _check_private_file(temporary_path)
            os.replace(temporary_path, self.credential_path)
            directory_fd = os.open(self.root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        finally:
            if fd >= 0:
                os.close(fd)
            try:
                temporary_path.unlink()
            except FileNotFoundError:
                pass

    def prepare(self, *, server_id: str, base_url: str, credential: str,
                allowed_operations: list[str] | None = None) -> None:
        if not _uuid(server_id) or not _token(credential):
            raise AgentError("invalid server identity or credential")
        origin = validate_base_url(base_url)
        allowed = allowed_operations if allowed_operations is not None else ["site.health"]
        if (not isinstance(allowed, list) or any(not isinstance(item, str) for item in allowed)
                or len(set(allowed)) != len(allowed)
                or any(item not in agent_operations.SUPPORTED_OPERATIONS for item in allowed)):
            raise AgentError("invalid operation allowlist")
        previous = None
        if self._read_config_bytes():
            previous = self.config
        if previous is not None:
            if previous.get("credential") != credential:
                raise AgentError("a different credential is already persisted")
            if previous.get("server_id") != server_id or previous.get("base_url") != origin:
                raise AgentError("agent identity cannot be changed after enrollment setup")
            previous["allowed_operations"] = allowed
            self._write_config(previous)
            return
        self._write_config({"version": 1, "server_id": server_id, "base_url": origin,
                            "credential": credential, "enrolled": False,
                            "allowed_operations": allowed})

    def set_allowed_operations(self, allowed_operations: list[str]) -> None:
        data = self.config
        if not self.enrolled:
            raise AgentError("agent enrollment is required before changing policy")
        if (not isinstance(allowed_operations, list) or not allowed_operations
                or any(not isinstance(item, str) for item in allowed_operations)
                or len(set(allowed_operations)) != len(allowed_operations)
                or any(item not in agent_operations.SUPPORTED_OPERATIONS for item in allowed_operations)):
            raise AgentError("invalid operation allowlist")
        data["allowed_operations"] = allowed_operations
        self._write_config(data)

    def mark_enrolled(self) -> None:
        data = self.config
        data["enrolled"] = True
        self._write_config(data)

    @contextmanager
    def locked(self) -> Iterator[None]:
        _check_private_file(self.lock_path)
        fd = os.open(self.lock_path, os.O_RDWR | getattr(os, "O_NOFOLLOW", 0))
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise AgentError("another agent process holds the state lock") from None
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def record_job(self, job: dict[str, Any]) -> bool:
        encoded = json.dumps(job, sort_keys=True, separators=(",", ":"))
        fingerprint = hashlib.sha256(encoded.encode()).hexdigest()
        with self._connect() as db:
            row = db.execute("SELECT fingerprint,state FROM jobs WHERE job_id=?", (job["id"],)).fetchone()
            if row:
                if row[0] != fingerprint:
                    raise AgentError("repeated job identifier has different payload")
                return False
            db.execute("INSERT INTO jobs(job_id,fingerprint,state,outcome) VALUES(?,?,?,NULL)",
                       (job["id"], fingerprint, "received"))
        return True

    def mark_running(self, job_id: str) -> None:
        with self._connect() as db:
            db.execute("UPDATE jobs SET state='running' WHERE job_id=? AND state='received'", (job_id,))

    def complete(self, job_id: str, outcome: dict[str, Any]) -> None:
        keys = set(outcome) if isinstance(outcome, dict) else set()
        if (keys not in ({"ok", "code"}, {"ok", "code", "data"})
                or not isinstance(outcome.get("ok"), bool)
                or outcome.get("code") not in _RESULT_CODES or outcome["ok"] != (outcome["code"] == "ok")
                or ("data" in outcome and not isinstance(outcome["data"], dict))):
            raise AgentError("invalid local operation result")
        try:
            encoded = json.dumps(outcome, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
        except (TypeError, ValueError):
            raise AgentError("invalid local operation result") from None
        if len(encoded.encode("utf-8")) > agent_contract.MAX_RESULT_BYTES + 256:
            raise AgentError("invalid local operation result")
        with self._connect() as db:
            db.execute("UPDATE jobs SET state='completed',outcome=? WHERE job_id=?",
                       (encoded, job_id))

    def reconcile_interrupted(self) -> dict[str, Any] | None:
        with self._connect() as db:
            rows = db.execute("SELECT job_id FROM jobs WHERE state IN ('received','running')").fetchall()
            for (job_id,) in rows:
                outcome = {"ok": False, "code": "interrupted"}
                db.execute("UPDATE jobs SET state='completed',outcome=? WHERE job_id=?",
                           (json.dumps(outcome, separators=(",", ":")), job_id))
        return self.pending_result()

    def pending_result(self) -> dict[str, Any] | None:
        with self._connect() as db:
            row = db.execute("SELECT job_id,outcome FROM jobs WHERE state='completed' ORDER BY rowid DESC LIMIT 1").fetchone()
        if not row or not row[1]:
            return None
        try:
            outcome = json.loads(row[1])
        except json.JSONDecodeError:
            raise AgentError("agent result journal is corrupt") from None
        return {"job_id": row[0], "outcome": outcome}

    def acknowledge_result(self) -> None:
        with self._connect() as db:
            rows = db.execute("SELECT job_id, outcome FROM jobs WHERE state='completed'").fetchall()
            for job_id, encoded in rows:
                outcome = None
                try:
                    outcome = json.loads(encoded) if encoded else None
                except (TypeError, ValueError):
                    outcome = None
                if isinstance(outcome, dict) and isinstance(outcome.get("data"), dict):
                    data = outcome["data"]
                    if "content" in data or "content_b64" in data:
                        data = {key: value for key, value in data.items() if key not in ("content", "content_b64")}
                        outcome = dict(outcome, data=data)
                        encoded = json.dumps(outcome, separators=(",", ":"), ensure_ascii=True)
                        db.execute("UPDATE jobs SET state='acknowledged', outcome=? WHERE job_id=?", (encoded, job_id))
                        continue
                db.execute("UPDATE jobs SET state='acknowledged' WHERE job_id=?", (job_id,))
            db.execute("DELETE FROM jobs WHERE state='acknowledged' AND rowid NOT IN "
                       "(SELECT rowid FROM jobs WHERE state='acknowledged' ORDER BY rowid DESC LIMIT 500)")

    def restore_result(self, job_id: str) -> None:
        with self._connect() as db:
            db.execute("UPDATE jobs SET state='completed' WHERE job_id=? AND state='acknowledged'", (job_id,))


@dataclass(frozen=True)
class PollResponse:
    poll_interval: int
    job: dict[str, Any] | None


class AgentClient:
    def __init__(self, base_url: str, *, transport: JsonTransport | None = None,
                 clock: Callable[[], float] = time.time):
        self.base_url = validate_base_url(base_url)
        self.transport = transport or HTTPSJsonTransport()
        self.clock = clock

    def enroll(self, state: AgentState, enrollment_token: str) -> None:
        if not _token(enrollment_token):
            raise AgentError("invalid enrollment token")
        if state.base_url != self.base_url:
            raise AgentError("agent origin does not match persisted identity")
        payload = {"version": 1, "server_id": state.server_id,
                   "enrollment_token": enrollment_token, "credential": state.credential}
        response = self.transport.request(f"{self.base_url}/agent/enroll", payload)
        if set(response) != {"version", "enrolled"} or response.get("version") != 1 or response.get("enrolled") is not True:
            raise AgentError("enrollment was not accepted")
        state.mark_enrolled()

    def poll(self, state: AgentState, inventory: dict[str, Any], result: dict[str, Any] | None) -> PollResponse:
        if state.base_url != self.base_url or not state.enrolled:
            raise AgentError("agent is not enrolled for this origin")
        payload = {"version": PROTOCOL_VERSION, "inventory": inventory, "result": result}
        response = self.transport.request(f"{self.base_url}/agent/poll", payload, state.credential)
        if set(response) != {"version", "poll_interval", "job"} or response.get("version") != 1:
            raise AgentError("invalid poll response")
        interval = response.get("poll_interval")
        if isinstance(interval, bool) or not isinstance(interval, int) or interval != MIN_POLL_SECONDS:
            raise AgentError("invalid poll interval")
        job = response.get("job")
        if job is not None:
            job = self._validate_job(state, job)
        return PollResponse(interval, job)

    def _validate_job(self, state: AgentState, value: Any) -> dict[str, Any]:
        base = {"id", "server_id", "operation", "domain", "expires_at"}
        if not isinstance(value, dict) or set(value) not in (base, base | {"params"}):
            raise AgentError("invalid job payload")
        if not _uuid(value["id"]) or value["server_id"] != state.server_id or not _uuid(value["server_id"]):
            raise AgentError("job server identity is invalid")
        if not isinstance(value["operation"], str) or value["operation"] not in agent_operations.SUPPORTED_OPERATIONS:
            raise AgentError("job operation is invalid")
        if not isinstance(value["domain"], str):
            raise AgentError("job domain is invalid")
        spec = agent_features.OPERATIONS.get(value["operation"])
        domain_required = True if spec is None else spec[1].get("domain_required", True)
        if domain_required:
            try:
                from .site_paths import validate_domain
                validate_domain(value["domain"])
            except (TypeError, ValueError):
                raise AgentError("job domain is invalid") from None
        elif value["domain"] != "":
            raise AgentError("job domain is invalid")
        try:
            agent_operations.validate_params(value["operation"], value.get("params"), value["domain"])
        except (agent_contract.ContractError, TypeError, ValueError):
            raise AgentError("job parameters are invalid") from None
        expiry = value["expires_at"]
        if isinstance(expiry, bool) or not isinstance(expiry, int):
            raise AgentError("job expiry is invalid")
        return dict(value)


class AgentRunner:
    def __init__(self, state: AgentState, *, transport: JsonTransport | None = None,
                 operation: Callable[[str, str, set[str]], dict[str, Any]] = agent_operations.execute,
                 clock: Callable[[], float] = time.time, sleeper: Callable[[float], None] = time.sleep,
                 random_value: Callable[[], float] = random.random):
        self.state = state
        self.client = AgentClient(state.base_url, transport=transport, clock=clock)
        self.operation = operation
        self.clock = clock
        self.sleeper = sleeper
        self.random_value = random_value

    def run(self, *, once: bool = False) -> int:
        attempts = 0
        with self.state.locked():
            if not self.state.enrolled:
                raise AgentError("agent enrollment is required")
            self.state.reconcile_interrupted()
            while True:
                try:
                    try:
                        facts = agent_operations.inventory(__version__)
                    except (TypeError, ValueError):
                        raise AgentError("local site inventory is invalid") from None
                    pending = self.state.pending_result()
                    response = self.client.poll(self.state, facts, pending)
                    self.state.acknowledge_result()
                    attempts = 0
                    if response.job is not None:
                        job = response.job
                        if job["expires_at"] <= self.clock():
                            if self.state.record_job(job):
                                self.state.mark_running(job["id"])
                                self.state.complete(job["id"], {"ok": False, "code": "expired"})
                            else:
                                self.state.restore_result(job["id"])
                        else:
                            first_seen = self.state.record_job(job)
                            if first_seen:
                                self.state.mark_running(job["id"])
                                try:
                                    params = job.get("params")
                                    with _operation_deadline(120):
                                        if params:
                                            outcome = self.operation(
                                                job["operation"], job["domain"],
                                                self.state.allowed_operations, params)
                                        else:
                                            outcome = self.operation(
                                                job["operation"], job["domain"], self.state.allowed_operations)
                                except OperationDeadline:
                                    outcome = {"ok": False, "code": "interrupted"}
                                except OperationDeadlineUnavailable:
                                    outcome = {"ok": False, "code": "rejected"}
                                except Exception:
                                    outcome = {"ok": False, "code": "failed"}
                                self.state.complete(job["id"], outcome)
                            else:
                                self.state.restore_result(job["id"])
                    if once:
                        return 0
                    self.sleeper(max(MIN_POLL_SECONDS, response.poll_interval))
                except RetryableAgentError as error:
                    if once:
                        raise
                    delay = min(MAX_BACKOFF_SECONDS, MIN_POLL_SECONDS * (2 ** min(attempts, 4)))
                    attempts += 1
                    jittered = delay * (0.75 + 0.5 * self.random_value())
                    self.sleeper(min(MAX_BACKOFF_SECONDS, max(jittered, error.retry_after or 0)))
                except AgentError:
                    raise
                except Exception:
                    if once:
                        raise AgentError("agent operation failed") from None
                    delay = min(MAX_BACKOFF_SECONDS, MIN_POLL_SECONDS * (2 ** min(attempts, 4)))
                    attempts += 1
                    self.sleeper(delay * (0.75 + 0.5 * self.random_value()))


def _read_token_file(path: str) -> str:
    token_path = Path(path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        try:
            info = token_path.lstat()
        except OSError:
            raise AgentError("token file is unavailable") from None
        if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600):
            raise AgentError("token file ownership or permissions are unsafe")
        try:
            fd = os.open(token_path, flags)
        except OSError:
            raise AgentError("token file ownership or permissions are unsafe") from None
        try:
            opened = os.fstat(fd)
            if (not stat.S_ISREG(opened.st_mode) or opened.st_uid != os.geteuid()
                    or stat.S_IMODE(opened.st_mode) != 0o600
                    or (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino)):
                raise AgentError("token file ownership or permissions are unsafe")
            raw = os.read(fd, 4096)
            if len(raw) >= 4096:
                raise AgentError("token file contains an invalid token")
        finally:
            os.close(fd)
        try:
            value = raw.decode("ascii").strip()
        except UnicodeError:
            raise AgentError("token file contains an invalid token") from None
    except AgentError:
        raise
    except Exception:
        raise AgentError("token file is unavailable") from None
    if not _token(value):
        raise AgentError("token file contains an invalid token")
    return value


def _default_state_dir() -> Path:
    return Path(settings.current_paths().state_dir) / "agent"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m wpfy.agent", description="Run the WPFY outbound HTTPS agent")
    sub = parser.add_subparsers(dest="command", required=True)
    enroll = sub.add_parser("enroll", help="enroll this server")
    enroll.add_argument("--url", required=True)
    enroll.add_argument("--server-id", required=True)
    enroll.add_argument("--state-dir", type=Path, default=_default_state_dir())
    enroll.add_argument("--token-file", type=Path)
    enroll.add_argument("--allow-operation", action="append", dest="allowed_operations")
    run = sub.add_parser("run", help="poll and execute allowed operations")
    run.add_argument("--state-dir", type=Path, default=_default_state_dir())
    run.add_argument("--once", action="store_true")
    policy = sub.add_parser("policy", help="change the local operation allowlist")
    policy.add_argument("--allow-operation", action="append", dest="allowed_operations", required=True)
    policy.add_argument("--state-dir", type=Path, default=_default_state_dir())
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        state = AgentState(args.state_dir)
        if args.command == "enroll":
            token = _read_token_file(str(args.token_file)) if args.token_file else getpass.getpass("Enrollment token: ")
            credential = state.config.get("credential") if state._read_config_bytes() else None
            if credential is None:
                credential = base64.urlsafe_b64encode(os.urandom(32)).decode("ascii").rstrip("=")
            allowed = args.allowed_operations if args.allowed_operations is not None else ["site.health"]
            with state.locked():
                state.prepare(server_id=args.server_id, base_url=args.url, credential=credential,
                              allowed_operations=allowed)
                AgentClient(args.url).enroll(state, token)
            print("agent enrolled")
            return 0
        if args.command == "policy":
            with state.locked():
                state.set_allowed_operations(args.allowed_operations)
            print("agent policy updated")
            return 0
        AgentRunner(state).run(once=args.once)
        return 0
    except RetryableAgentError:
        print("agent request failed; retry later", file=sys.stderr)
        return 1
    except AgentError:
        print("agent request failed or local state is unsafe", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print("agent stopped", file=sys.stderr)
        return 130
    except Exception:
        print("agent request failed or local state is unsafe", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
