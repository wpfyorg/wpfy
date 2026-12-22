"""Opt-in unattended VPS provisioning: provider creation and fixed bootstrap.

This module is disabled by default. It requires an explicit local opt-in
(``WPFY_PROVISIONING_ENABLED=1``) and an explicitly configured provider
adapter; no provider is guessed or selected by default. Provider API calls and
SSH bootstrap steps sit behind injectable runner interfaces so the flow can be
tested without real infrastructure.

Secrets (provider API token, agent enrollment token) are read from owned,
mode-0600 files and are never placed in argv, logs, job params, or results.
The enrollment token is delivered over stdin only.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import shlex
import stat
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Protocol

from .settings import current_paths

ENV_ENABLED = "WPFY_PROVISIONING_ENABLED"
ENV_PROVIDER = "WPFY_PROVISIONING_PROVIDER"
ENV_REGION = "WPFY_PROVISIONING_REGION"
ENV_SIZE = "WPFY_PROVISIONING_SIZE"
ENV_IMAGE = "WPFY_PROVISIONING_IMAGE"
ENV_SSH_USER = "WPFY_PROVISIONING_SSH_USER"
ENV_SSH_KEY_FILE = "WPFY_PROVISIONING_SSH_KEY_FILE"
ENV_PROVIDER_TOKEN_FILE = "WPFY_PROVISIONING_PROVIDER_TOKEN_FILE"
ENV_PROVIDER_SSH_KEY = "WPFY_PROVISIONING_PROVIDER_SSH_KEY"
ENV_ENROLL_URL = "WPFY_PROVISIONING_ENROLL_URL"
ENV_ENROLL_SERVER_ID = "WPFY_PROVISIONING_ENROLL_SERVER_ID"
ENV_ENROLL_TOKEN_FILE = "WPFY_PROVISIONING_ENROLL_TOKEN_FILE"
ENV_ALLOWED_OPERATIONS = "WPFY_PROVISIONING_ALLOW_OPERATIONS"
ENV_ARTIFACT_URL = "WPFY_PROVISIONING_ARTIFACT_URL"
ENV_ARTIFACT_SHA256 = "WPFY_PROVISIONING_ARTIFACT_SHA256"

TRUTHY = frozenset({"1", "true", "yes", "on"})
ENROLL_TOKEN_PATH = "/run/wpfy-enroll.token"
MAX_TOKEN_BYTES = 4096
MAX_PROVIDER_RESPONSE_BYTES = 1_000_000
MAX_ARTIFACT_BYTES = 128 * 1024 * 1024
POLL_ATTEMPTS = 60
POLL_INTERVAL_SECONDS = 5.0

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_USER_RE = re.compile(r"^[a-z_][a-z0-9_-]{0,31}$")
_HOST_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")
_OP_RE = re.compile(r"^[a-z][a-z0-9._-]{0,63}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

# Fixed allowlisted bootstrap scripts. They contain no interpolated input.
SCRIPT_PACKAGES = (
    "set -eu\n"
    "export DEBIAN_FRONTEND=noninteractive\n"
    "apt-get update\n"
    "apt-get install -y ca-certificates curl\n"
)
SCRIPT_INSTALL_WPFY = (
    "set -eu\n"
    "sha=$1\n"
    "tmp=$(mktemp -d)\n"
    "trap 'rm -rf \"$tmp\"' EXIT\n"
    "cat > \"$tmp/artifact.tar.gz\"\n"
    "printf '%s  %s\\n' \"$sha\" \"$tmp/artifact.tar.gz\" | sha256sum -c - >/dev/null\n"
    "if tar -tzf \"$tmp/artifact.tar.gz\" | grep -Eq '(^/|(^|/)\\.\\.(/|$))'; then\n"
    "  echo 'invalid artifact layout' >&2\n"
    "  exit 1\n"
    "fi\n"
    "tar --no-same-owner -xzf \"$tmp/artifact.tar.gz\" -C \"$tmp\"\n"
    "root=\"$tmp/wpfy-agent\"\n"
    "if [ ! -f \"$root/install-agent.sh\" ] || [ ! -f \"$root/pyproject.toml\" ] || "
    "[ ! -f \"$root/deploy/wpfy-agent.service\" ] || [ ! -d \"$root/src/wpfy\" ]; then\n"
    "  echo 'invalid artifact layout' >&2\n"
    "  exit 1\n"
    "fi\n"
    "bash \"$root/install-agent.sh\"\n"
)
SCRIPT_INSTALL_AGENT_UNIT = (
    "set -eu\n"
    "install -m 0644 /opt/wpfy/current/deploy/wpfy-agent.service "
    "/etc/systemd/system/wpfy-agent.service\n"
    "systemctl daemon-reload\n"
)


class ProvisioningError(Exception):
    """Safe, non-secret provisioning failure."""


class ConfigError(ProvisioningError):
    """Provisioning configuration is missing or invalid."""


class LockBusy(ProvisioningError):
    """Another provisioning run holds the lock for this idempotency key."""


@dataclass(frozen=True)
class ProvisioningConfig:
    provider: str
    region: str
    size: str
    image: str
    ssh_user: str
    ssh_key_file: str
    provider_token_file: str
    enroll_url: str
    enroll_server_id: str
    enroll_token_file: str
    allowed_operations: tuple[str, ...]
    provider_ssh_key: str = ""
    artifact_url: str = ""
    artifact_sha256: str = ""

    @property
    def server_name(self) -> str:
        return f"wpfy-{self.enroll_server_id}"

    @property
    def idempotency_key(self) -> str:
        return f"wpfy-{self.enroll_server_id}"


@dataclass(frozen=True)
class Instance:
    instance_id: str
    host: str
    status: str = "active"


@dataclass(frozen=True)
class BootstrapStep:
    name: str
    argv: tuple[str, ...]
    script: str | None = None
    secret_input: bool = False
    artifact_input: bool = False


class ProviderAdapter(Protocol):
    name: str

    def find(self, key: str) -> Instance | None: ...
    def create(self, key: str, config: ProvisioningConfig) -> Instance: ...
    def wait_ready(self, instance: Instance) -> Instance: ...


class BootstrapRunner(Protocol):
    def run(self, target: Instance, step: BootstrapStep, stdin: bytes | None) -> bool: ...


class StateStore(Protocol):
    def load(self, key: str) -> dict[str, Any] | None: ...
    def save(self, key: str, data: dict[str, Any]) -> None: ...


class ArtifactFetcher(Protocol):
    def fetch(self, url: str) -> bytes: ...


@dataclass(frozen=True)
class Runners:
    provider: ProviderAdapter
    bootstrap: BootstrapRunner
    store: StateStore
    artifact_fetcher: ArtifactFetcher | None = None


def _env(env: Mapping[str, str] | None) -> Mapping[str, str]:
    return os.environ if env is None else env


def _clean(value: Any, max_len: int) -> str:
    if not isinstance(value, str):
        value = "" if value is None else str(value)
    cleaned = "".join(char for char in value if ord(char) >= 0x20 and ord(char) != 0x7F)
    return cleaned[:max_len]


def _validate_safe_token(value: str, pattern: re.Pattern[str]) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def _valid_https_origin(value: str) -> bool:
    if not isinstance(value, str) or len(value) > 253 or any(ch.isspace() for ch in value):
        return False
    if not value.startswith("https://") or "?" in value or "#" in value or "@" in value:
        return False
    rest = value[len("https://"):]
    if not rest or "/" in rest:
        return False
    host = rest
    if ":" in rest:
        host, port = rest.rsplit(":", 1)
        if not port.isdigit() or not 1 <= int(port) <= 65535:
            return False
    return _validate_safe_token(host, _HOST_RE) and ".." not in host


def _valid_https_url(value: str) -> bool:
    if not isinstance(value, str) or not 1 <= len(value) <= 2048:
        return False
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in value):
        return False
    if "#" in value:
        return False
    try:
        parts = urllib.parse.urlsplit(value)
        port = parts.port
    except ValueError:
        return False
    if parts.scheme != "https" or not parts.netloc or not parts.path:
        return False
    if parts.username is not None or parts.password is not None:
        return False
    host = parts.hostname
    if not host or ".." in host or not _validate_safe_token(host, _HOST_RE):
        return False
    if port is not None and not 1 <= port <= 65535:
        return False
    return True


def _valid_abs_path(value: str) -> bool:
    return (
        isinstance(value, str)
        and 1 <= len(value) <= 1024
        and value.startswith("/")
        and "\x00" not in value
        and not any(ord(ch) < 0x20 for ch in value)
    )


def _load_config(env: Mapping[str, str] | None) -> ProvisioningConfig:
    source = _env(env)
    raw_ops = source.get(ENV_ALLOWED_OPERATIONS, "site.health")
    allowed = tuple(part.strip() for part in raw_ops.split(",") if part.strip())
    if not allowed or len(allowed) > 32 or any(not _validate_safe_token(op, _OP_RE) for op in allowed):
        raise ConfigError("invalid allowed operations")
    config = ProvisioningConfig(
        provider=(source.get(ENV_PROVIDER) or "").strip(),
        region=(source.get(ENV_REGION) or "").strip(),
        size=(source.get(ENV_SIZE) or "").strip(),
        image=(source.get(ENV_IMAGE) or "").strip(),
        ssh_user=(source.get(ENV_SSH_USER) or "").strip(),
        ssh_key_file=(source.get(ENV_SSH_KEY_FILE) or "").strip(),
        provider_token_file=(source.get(ENV_PROVIDER_TOKEN_FILE) or "").strip(),
        enroll_url=(source.get(ENV_ENROLL_URL) or "").strip(),
        enroll_server_id=(source.get(ENV_ENROLL_SERVER_ID) or "").strip().lower(),
        enroll_token_file=(source.get(ENV_ENROLL_TOKEN_FILE) or "").strip(),
        allowed_operations=allowed,
        provider_ssh_key=(source.get(ENV_PROVIDER_SSH_KEY) or "").strip(),
        artifact_url=(source.get(ENV_ARTIFACT_URL) or "").strip(),
        artifact_sha256=(source.get(ENV_ARTIFACT_SHA256) or "").strip(),
    )
    _validate_config(config)
    return config


def _validate_config(config: ProvisioningConfig) -> None:
    if not _validate_safe_token(config.provider, _NAME_RE):
        raise ConfigError("invalid provider")
    if not all(_validate_safe_token(item, _NAME_RE) for item in (config.region, config.size, config.image)):
        raise ConfigError("invalid provider sizing configuration")
    if not _validate_safe_token(config.ssh_user, _USER_RE):
        raise ConfigError("invalid ssh user")
    if not all(_valid_abs_path(item) for item in (
        config.ssh_key_file, config.provider_token_file, config.enroll_token_file,
    )):
        raise ConfigError("invalid secret or key file path")
    if not _valid_https_origin(config.enroll_url):
        raise ConfigError("invalid enrollment origin")
    if not _validate_safe_token(config.enroll_server_id, _UUID_RE):
        raise ConfigError("invalid enrollment server id")
    if config.provider_ssh_key and not _validate_safe_token(config.provider_ssh_key, _NAME_RE):
        raise ConfigError("invalid provider ssh key reference")
    if not _valid_https_url(config.artifact_url):
        raise ConfigError("invalid provisioning artifact url")
    if not _validate_safe_token(config.artifact_sha256, _SHA256_RE):
        raise ConfigError("invalid provisioning artifact sha256")


# ---------------------------------------------------------------------------
# Provider adapters

def _https_json(method: str, url: str, headers: dict[str, str], payload: dict[str, Any] | None
                ) -> tuple[int, dict[str, Any]]:
    body = None if payload is None else json.dumps(payload, separators=(",", ":")).encode("utf-8")
    request = urllib.request.Request(url, data=body, headers=headers, method=method)

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, hdrs, newurl):  # type: ignore[override]
            raise ProvisioningError("provider redirect refused")

    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=30) as response:
            raw = response.read(MAX_PROVIDER_RESPONSE_BYTES + 1)
            if len(raw) > MAX_PROVIDER_RESPONSE_BYTES:
                raise ProvisioningError("provider response too large")
            data = json.loads(raw.decode("utf-8")) if raw else {}
            return int(response.status), data if isinstance(data, dict) else {}
    except ProvisioningError:
        raise
    except urllib.error.HTTPError as error:
        return int(error.code), {}
    except Exception:
        raise ProvisioningError("provider request failed") from None


class DigitalOceanProvider:
    """Explicit DigitalOcean adapter; never selected unless configured."""

    name = "digitalocean"

    def __init__(self, config: ProvisioningConfig,
                 transport: Callable[[str, str, dict[str, str], dict[str, Any] | None],
                                     tuple[int, dict[str, Any]]] | None = None):
        self.config = config
        self.transport = transport or _https_json
        self._token: str | None = None

    def _credential(self) -> str:
        if self._token is None:
            self._token = read_secret_file(self.config.provider_token_file, "provider token")
        return self._token

    def _request(self, method: str, path: str, payload: dict[str, Any] | None = None
                 ) -> tuple[int, dict[str, Any]]:
        headers = {
            "Authorization": f"Bearer {self._credential()}",
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        return self.transport(method, f"https://api.digitalocean.com/v2{path}", headers, payload)

    def _from_droplet(self, droplet: dict[str, Any]) -> Instance | None:
        try:
            instance_id = str(int(droplet["id"]))
            status = str(droplet.get("status") or "unknown")
        except (KeyError, TypeError, ValueError):
            return None
        host = ""
        networks = droplet.get("networks")
        if isinstance(networks, dict):
            v4 = networks.get("v4")
            if isinstance(v4, list) and v4 and isinstance(v4[0], dict):
                candidate = v4[0].get("ip_address")
                if isinstance(candidate, str) and candidate:
                    if not _validate_safe_token(candidate, _HOST_RE):
                        return None
                    host = candidate
        return Instance(instance_id=instance_id[:64], host=host, status=status)

    def find(self, key: str) -> Instance | None:
        status, data = self._request("GET", f"/droplets?tag_name={key}")
        if status != 200:
            raise ProvisioningError("provider lookup failed")
        droplets = data.get("droplets")
        if not isinstance(droplets, list):
            raise ProvisioningError("provider lookup failed")
        for droplet in droplets:
            if isinstance(droplet, dict) and droplet.get("name") == key:
                instance = self._from_droplet(droplet)
                if instance is not None:
                    return instance
        return None

    def create(self, key: str, config: ProvisioningConfig) -> Instance:
        payload: dict[str, Any] = {
            "name": key,
            "region": config.region,
            "size": config.size,
            "image": config.image,
            "tags": [key],
            "ipv6": False,
            "monitoring": False,
        }
        if config.provider_ssh_key:
            payload["ssh_keys"] = [config.provider_ssh_key]
        status, data = self._request("POST", "/droplets", payload)
        if status != 202 and status != 201:
            raise ProvisioningError("provider create failed")
        droplet = data.get("droplet")
        if not isinstance(droplet, dict):
            raise ProvisioningError("provider create failed")
        instance = self._from_droplet(droplet)
        if instance is None:
            raise ProvisioningError("provider create failed")
        return instance

    def wait_ready(self, instance: Instance) -> Instance:
        current = instance
        for attempt in range(POLL_ATTEMPTS):
            if current.status == "active" and current.host:
                return current
            status, data = self._request("GET", f"/droplets/{current.instance_id}")
            if status != 200:
                raise ProvisioningError("provider status failed")
            droplet = data.get("droplet")
            if not isinstance(droplet, dict):
                raise ProvisioningError("provider status failed")
            updated = self._from_droplet(droplet)
            if updated is None:
                raise ProvisioningError("provider status failed")
            current = updated
            if current.status == "active":
                return current
            if attempt + 1 < POLL_ATTEMPTS:
                time.sleep(POLL_INTERVAL_SECONDS)
        raise ProvisioningError("provider instance did not become ready")


PROVIDER_ADAPTERS: dict[str, Callable[[ProvisioningConfig], ProviderAdapter]] = {
    "digitalocean": DigitalOceanProvider,
}


# ---------------------------------------------------------------------------
# Secret files and state

def read_secret_file(path: str, label: str) -> str:
    """Read an owned, regular, mode-0600 secret file. Never include content in errors."""
    try:
        token_path = Path(path)
        info = token_path.lstat()
        if (stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o600):
            raise ProvisioningError(f"{label} file ownership or permissions are unsafe")
        raw = token_path.read_bytes()
    except ProvisioningError:
        raise
    except Exception:
        raise ProvisioningError(f"{label} file is unavailable") from None
    if len(raw) > MAX_TOKEN_BYTES:
        raise ProvisioningError(f"{label} is invalid")
    try:
        value = raw.decode("ascii").strip()
    except UnicodeDecodeError:
        raise ProvisioningError(f"{label} is invalid") from None
    if not value or any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in value):
        raise ProvisioningError(f"{label} is invalid")
    return value


class _KeyLock:
    """Non-blocking per-key lock backed by flock (released by the OS on crash)."""

    def __init__(self, root: Path, key: str):
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]
        self.path = root / f"{digest}.lock"
        self.fd: int | None = None

    def acquire(self) -> None:
        try:
            import fcntl
        except ImportError:
            raise ProvisioningError("provisioning lock is unavailable") from None
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(self.path, flags, 0o600)
        except OSError:
            raise ProvisioningError("provisioning lock is unavailable") from None
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) & 0o077):
                raise ProvisioningError("provisioning lock is unsafe")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise LockBusy("provisioning already in progress") from None
            except OSError:
                raise ProvisioningError("provisioning lock is unavailable") from None
            self.fd = fd
        except Exception:
            os.close(fd)
            raise

    def release(self) -> None:
        fd = self.fd
        self.fd = None
        if fd is None:
            return
        try:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_UN)
        except Exception:
            pass
        try:
            os.close(fd)
        except OSError:
            pass


class FileStateStore:
    """Local, non-secret provisioning progress keyed by idempotency key."""

    def __init__(self, root: str | Path | None = None):
        base = Path(root) if root is not None else Path(current_paths().state_dir) / "provisioning"
        self.root = base

    def _path(self, key: str) -> Path:
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]
        return self.root / f"{digest}.json"

    def lock(self, key: str) -> _KeyLock:
        self._ensure_dir()
        return _KeyLock(self.root, key)

    def _ensure_dir(self) -> None:
        self.root.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = self.root.lstat()
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise ProvisioningError("provisioning state directory is unsafe")

    def load(self, key: str) -> dict[str, Any] | None:
        path = self._path(key)
        try:
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                raise ProvisioningError("provisioning state is unsafe")
            data = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        except ProvisioningError:
            raise
        except Exception:
            raise ProvisioningError("provisioning state is unreadable") from None
        return data if isinstance(data, dict) else None

    def save(self, key: str, data: dict[str, Any]) -> None:
        self._ensure_dir()
        path = self._path(key)
        encoded = json.dumps(data, separators=(",", ":"), ensure_ascii=True)
        fd, temp_name = tempfile.mkstemp(prefix=".state-", dir=str(self.root))
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(encoded)
            os.replace(temp_name, path)
        except Exception:
            try:
                os.unlink(temp_name)
            except OSError:
                pass
            raise ProvisioningError("provisioning state write failed") from None


class HttpsArtifactFetcher:
    """Download a pinned artifact over HTTPS without redirects. Never logs the URL."""

    def __init__(self, timeout: int = 60, max_bytes: int = MAX_ARTIFACT_BYTES):
        self.timeout = timeout
        self.max_bytes = max_bytes

    def fetch(self, url: str) -> bytes:
        if not _valid_https_url(url):
            raise ProvisioningError("invalid provisioning artifact url")

        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, hdrs, newurl):  # type: ignore[override]
                raise ProvisioningError("artifact redirect refused")

        request = urllib.request.Request(url, headers={"User-Agent": "wpfy-provisioning"})
        opener = urllib.request.build_opener(_NoRedirect)
        try:
            with opener.open(request, timeout=self.timeout) as response:
                raw = response.read(self.max_bytes + 1)
        except ProvisioningError:
            raise
        except Exception:
            raise ProvisioningError("artifact download failed") from None
        if len(raw) > self.max_bytes:
            raise ProvisioningError("artifact too large")
        return bytes(raw)


def verify_artifact_bytes(data: bytes, expected_sha256: str) -> bytes:
    """Verify artifact bytes against the pinned lowercase SHA-256 before use."""
    if not _validate_safe_token(expected_sha256, _SHA256_RE):
        raise ProvisioningError("invalid provisioning artifact sha256")
    if not isinstance(data, (bytes, bytearray)):
        raise ProvisioningError("artifact is invalid")
    digest = hashlib.sha256(data).hexdigest()
    if not hmac.compare_digest(digest, expected_sha256):
        raise ProvisioningError("artifact checksum mismatch")
    return bytes(data)


class SSHCommandRunner:
    """Execute fixed allowlisted steps over SSH via argv; secrets only on stdin."""

    def __init__(self, config: ProvisioningConfig,
                 process_runner: Callable[..., Any] | None = None, timeout: int = 600):
        self.config = config
        self.process_runner = process_runner or subprocess.run
        self.timeout = timeout

    def run(self, target: Instance, step: BootstrapStep, stdin: bytes | None) -> bool:
        if not _validate_safe_token(target.host, _HOST_RE) or ".." in target.host:
            return False
        argv = [
            "ssh",
            "-o", "BatchMode=yes",
            "-o", "StrictHostKeyChecking=accept-new",
            "-o", "ConnectTimeout=15",
            "-i", self.config.ssh_key_file,
            f"{self.config.ssh_user}@{target.host}",
            *(shlex.quote(arg) for arg in step.argv),
        ]
        try:
            process = self.process_runner(
                argv,
                input=stdin,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=self.timeout,
                check=False,
            )
        except Exception:
            return False
        return getattr(process, "returncode", 1) == 0


def bootstrap_steps(config: ProvisioningConfig) -> tuple[BootstrapStep, ...]:
    """Return the fixed allowlisted bootstrap steps (no arbitrary commands)."""
    enroll_argv: list[str] = [
        "/opt/wpfy/current/venv/bin/python", "-m", "wpfy.agent", "enroll",
        "--url", config.enroll_url,
        "--server-id", config.enroll_server_id,
        "--token-file", ENROLL_TOKEN_PATH,
    ]
    for operation in config.allowed_operations:
        enroll_argv.extend(["--allow-operation", operation])
    return (
        BootstrapStep("system_packages", ("bash", "-s"), script=SCRIPT_PACKAGES),
        BootstrapStep(
            "install_wpfy",
            ("bash", "-c", SCRIPT_INSTALL_WPFY, "wpfy-artifact", config.artifact_sha256),
            artifact_input=True,
        ),
        BootstrapStep("install_agent_unit", ("bash", "-s"), script=SCRIPT_INSTALL_AGENT_UNIT),
        BootstrapStep(
            "write_enrollment_token",
            ("install", "-m", "0600", "/dev/stdin", ENROLL_TOKEN_PATH),
            secret_input=True,
        ),
        BootstrapStep("enroll_agent", tuple(enroll_argv)),
        BootstrapStep("remove_enrollment_token", ("rm", "-f", ENROLL_TOKEN_PATH)),
        BootstrapStep("enable_agent", ("systemctl", "enable", "--now", "wpfy-agent.service")),
    )


# ---------------------------------------------------------------------------
# Status, plan, and bootstrap orchestration

def configuration_status(env: Mapping[str, str] | None = None
                         ) -> tuple[str, str, ProvisioningConfig | None]:
    """Return (status, safe_reason, config). status is configured only when usable."""
    source = _env(env)
    enabled = (source.get(ENV_ENABLED) or "").strip().lower() in TRUTHY
    if not enabled:
        return "disabled", "Provisioning is disabled by local opt-in.", None
    provider = (source.get(ENV_PROVIDER) or "").strip()
    if not provider:
        return "not_configured", "No provisioning provider is configured.", None
    if provider not in PROVIDER_ADAPTERS:
        return "unsupported", "Configured provisioning provider is not supported.", None
    try:
        config = _load_config(source)
    except ConfigError:
        return "not_configured", "Provisioning configuration is incomplete or invalid.", None
    return "configured", "Provisioning is explicitly configured.", config


def is_enabled(env: Mapping[str, str] | None = None) -> bool:
    return configuration_status(env)[0] == "configured"


def resolve_runners(config: ProvisioningConfig) -> Runners:
    """Build default real runners. Tests inject their own runners instead."""
    adapter_factory = PROVIDER_ADAPTERS[config.provider]
    return Runners(
        provider=adapter_factory(config),
        bootstrap=SSHCommandRunner(config),
        store=FileStateStore(),
        artifact_fetcher=HttpsArtifactFetcher(),
    )


def _data(status: str, provider: str, configured: bool, dry_run: bool,
          steps: list[dict[str, str]], message: str, server_id: str = "") -> dict[str, Any]:
    return {
        "status": _clean(status, 40) or "failed",
        "provider": _clean(provider, 40) or "none",
        "configured": bool(configured),
        "dry_run": bool(dry_run),
        "server_id": _clean(server_id, 64),
        "steps": [
            {
                "name": _clean(step.get("name", ""), 40),
                "status": _clean(step.get("status", "planned"), 40),
                "detail": _clean(step.get("detail", ""), 160),
            }
            for step in steps[:20]
        ],
        "message": _clean(message, 300),
    }


def _outcome(code: str, data: dict[str, Any]) -> dict[str, Any]:
    return {"ok": code == "ok", "code": code, "data": data}


def _planned_steps(config: ProvisioningConfig) -> list[dict[str, str]]:
    return [
        {"name": step.name, "status": "planned", "detail": "dry-run; not executed"}
        for step in bootstrap_steps(config)
    ]


def plan(env: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Return a dry-run plan; never contacts a provider or runs bootstrap steps."""
    status, reason, config = configuration_status(env)
    provider = config.provider if config is not None else ((_env(env).get(ENV_PROVIDER) or "").strip() or "none")
    if config is None:
        data = _data(status, provider, False, True, [], reason)
        return _outcome("ok", data)
    data = _data(
        "planned", config.provider, True, True, _planned_steps(config),
        "Dry-run plan only; no provider or bootstrap actions were executed.",
    )
    return _outcome("ok", data)


def _step_rows(steps: tuple[BootstrapStep, ...], completed: set[str],
               failed_step: str | None = None) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for step in steps:
        if step.name == failed_step:
            rows.append({"name": step.name, "status": "failed", "detail": "step failed"})
        elif step.name in completed:
            rows.append({"name": step.name, "status": "completed", "detail": "completed"})
        else:
            rows.append({"name": step.name, "status": "skipped", "detail": "not run"})
    return rows


def bootstrap(env: Mapping[str, str] | None = None, *, runners: Runners | None = None) -> dict[str, Any]:
    """Create (if needed) a provider VPS and run fixed bootstrap/enrollment steps."""
    status, reason, config = configuration_status(env)
    provider_name = config.provider if config is not None else ((_env(env).get(ENV_PROVIDER) or "").strip() or "none")
    if config is None:
        data = _data(status, provider_name, False, False, [], reason)
        return _outcome("skipped", data)

    steps = bootstrap_steps(config)
    if runners is None:
        try:
            runners = resolve_runners(config)
        except ProvisioningError as error:
            return _outcome("failed", _data(
                "failed", config.provider, True, False, _step_rows(steps, set()),
                str(error) or "Provisioning runner configuration failed.",
            ))
        except Exception:
            return _outcome("failed", _data(
                "failed", config.provider, True, False, _step_rows(steps, set()),
                "Provisioning runner configuration failed.",
            ))

    try:
        enrollment_token = read_secret_file(config.enroll_token_file, "enrollment token")
    except ProvisioningError as error:
        return _outcome("failed", _data(
            "failed", config.provider, True, False, _step_rows(steps, set()),
            str(error) or "Enrollment token is unavailable.",
        ))

    key = config.idempotency_key
    lock = None
    lock_factory = getattr(runners.store, "lock", None)
    if callable(lock_factory):
        try:
            lock = lock_factory(key)
            lock.acquire()
        except LockBusy:
            return _outcome("in_progress", _data(
                "failed", config.provider, True, False, _step_rows(steps, set()),
                "Provisioning is already in progress for this server.",
            ))
        except ProvisioningError as error:
            return _outcome("failed", _data(
                "failed", config.provider, True, False, _step_rows(steps, set()),
                str(error) or "Provisioning lock is unavailable.",
            ))
    try:
        return _bootstrap_run(config, steps, runners, enrollment_token, key)
    finally:
        if lock is not None:
            lock.release()


def _bootstrap_run(config: ProvisioningConfig, steps: tuple[BootstrapStep, ...],
                   runners: Runners, enrollment_token: str, key: str) -> dict[str, Any]:
    completed: set[str] = set()
    instance: Instance | None = None
    try:
        state = runners.store.load(key)
        if isinstance(state, dict):
            raw_completed = state.get("completed_steps")
            if isinstance(raw_completed, list):
                completed = {name for name in raw_completed if isinstance(name, str) and
                             any(step.name == name for step in steps)}
            raw_instance_id = state.get("instance_id")
            raw_host = state.get("host")
            if isinstance(raw_instance_id, str) and isinstance(raw_host, str) and raw_instance_id and raw_host:
                instance = Instance(instance_id=_clean(raw_instance_id, 64), host=raw_host, status="active")
        if state is not None and state.get("status") == "bootstrapped":
            return _outcome("ok", _data(
                "existing", config.provider, True, False,
                _step_rows(steps, completed), "Provisioning already completed for this server.",
                instance.instance_id if instance is not None else "",
            ))
    except ProvisioningError as error:
        return _outcome("failed", _data(
            "failed", config.provider, True, False, _step_rows(steps, completed),
            str(error) or "Provisioning state is unavailable.",
            instance.instance_id if instance is not None else "",
        ))
    except Exception:
        return _outcome("failed", _data(
            "failed", config.provider, True, False, _step_rows(steps, completed),
            "Provisioning state is unavailable.",
            instance.instance_id if instance is not None else "",
        ))

    artifact_bytes: bytes | None = None
    if "install_wpfy" not in completed:
        fetcher = runners.artifact_fetcher or HttpsArtifactFetcher()
        try:
            raw_artifact = fetcher.fetch(config.artifact_url)
            artifact_bytes = verify_artifact_bytes(raw_artifact, config.artifact_sha256)
        except ProvisioningError as error:
            return _outcome("failed", _data(
                "failed", config.provider, True, False, _step_rows(steps, completed),
                str(error) or "Provisioning artifact verification failed.",
                instance.instance_id if instance is not None else "",
            ))
        except Exception:
            return _outcome("failed", _data(
                "failed", config.provider, True, False, _step_rows(steps, completed),
                "Provisioning artifact verification failed.",
                instance.instance_id if instance is not None else "",
            ))

    try:
        found = runners.provider.find(key)
        if found is not None:
            instance = found
        elif instance is None:
            instance = runners.provider.create(key, config)
        instance = runners.provider.wait_ready(instance)
        runners.store.save(key, {
            "status": "created",
            "provider": config.provider,
            "instance_id": instance.instance_id,
            "host": instance.host,
            "completed_steps": sorted(completed),
        })
    except ProvisioningError as error:
        return _outcome("failed", _data(
            "failed", config.provider, True, False, _step_rows(steps, completed),
            str(error) or "Provider provisioning failed.",
            instance.instance_id if instance is not None else "",
        ))
    except Exception:
        return _outcome("failed", _data(
            "failed", config.provider, True, False, _step_rows(steps, completed),
            "Provider provisioning failed.",
            instance.instance_id if instance is not None else "",
        ))

    failed_step: str | None = None
    for step in steps:
        if step.name in completed:
            continue
        if step.artifact_input:
            if artifact_bytes is None:
                failed_step = step.name
                break
            stdin: bytes | None = artifact_bytes
        elif step.secret_input:
            stdin = enrollment_token.encode("utf-8")
        elif step.script is not None:
            stdin = step.script.encode("utf-8")
        else:
            stdin = None
        try:
            ok = bool(runners.bootstrap.run(instance, step, stdin))
        except Exception:
            ok = False
        if not ok:
            failed_step = step.name
            break
        completed.add(step.name)
        try:
            runners.store.save(key, {
                "status": "bootstrapping",
                "provider": config.provider,
                "instance_id": instance.instance_id,
                "host": instance.host,
                "completed_steps": sorted(completed),
            })
        except ProvisioningError:
            failed_step = step.name
            completed.discard(step.name)
            break

    if failed_step is not None:
        return _outcome("failed", _data(
            "partial" if completed else "failed", config.provider, True, False,
            _step_rows(steps, completed, failed_step),
            "Provisioning did not complete; inspect state and retry.",
            instance.instance_id,
        ))

    try:
        runners.store.save(key, {
            "status": "bootstrapped",
            "provider": config.provider,
            "instance_id": instance.instance_id,
            "host": instance.host,
            "completed_steps": sorted(completed),
        })
    except ProvisioningError:
        return _outcome("failed", _data(
            "partial", config.provider, True, False, _step_rows(steps, completed),
            "Provisioning finished but progress could not be recorded; retry is safe.",
            instance.instance_id,
        ))

    return _outcome("ok", _data(
        "bootstrapped", config.provider, True, False,
        _step_rows(steps, completed), "Provisioning and agent enrollment completed.",
        instance.instance_id,
    ))
