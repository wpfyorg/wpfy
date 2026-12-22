"""Site lifecycle orchestration (create, update, enable SSL, delete)."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, replace
import os
from pathlib import Path
import re
import stat

from . import site_cache
from .php_runtime import DEFAULT_PHP_VERSION, SUPPORTED_PHP_VERSIONS
from .redaction import redact_values
from .site_layout import (
    SiteSpec,
    apply_site_ownership,
    backup_site,
    bootstrap_site_files,
    ensure_site_scaffold,
    generated_secret,
    normalize_site_title,
    provision_wordpress_site,
    remove_site_scaffold,
    site_info,
    wordpress_install_state,
)
from .site_paths import env_path, read_env, site_dir, validate_domain
from .site_runtime import RuntimeResult, compose_command, start_site_runtime, stop_site_runtime, wp_cli_command
from .events import record_event
from .certificate_lifecycle import preflight_ssl
from .dns import DNSConfigError, load_cloudflare_config
from .site_definition import (
    DNS_PROVIDERS,
    LETSENCRYPT_MODES,
    LEGACY_CACHE_FLAVORS,
    MYSQL_FLAVORS,
    WORDPRESS_FLAVORS,
)
from .traefik import acme_email_problem


@dataclass(frozen=True)
class WordPressCredentials:
    """WordPress admin credentials."""
    user: str
    email: str
    password: str
    password_generated: bool = False


def resolve_wp_admin_credentials(
    user: str | None,
    email: str | None,
    password: str | None,
    *,
    domain: str,
) -> WordPressCredentials:
    """Shared CLI/panel credential resolution: blank means generate.

    The panel must not import the CLI (ADR 0010), and both surfaces need the
    same contract -- a caller-supplied password is used exactly as-is and never
    shown again; only None or the empty string means "generate".
    """
    generated = False
    resolved_password = password
    if resolved_password is None or resolved_password == "":
        resolved_password = generated_secret()
        generated = True
    return WordPressCredentials(
        user=(user or "").strip() or "admin",
        email=(email or "").strip() or f"admin@{domain}",
        password=resolved_password,
        password_generated=generated,
    )


CREDENTIALS_DIRNAME = "credentials"
_WORDPRESS_CREDENTIAL_FILE = "wordpress-admin.txt"
_CREDENTIAL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_DATABASE_USER_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")


def wordpress_credential_filename() -> str:
    """Return the fixed filename for generated WordPress admin credentials."""
    return _WORDPRESS_CREDENTIAL_FILE


def database_user_credential_filename(user: str) -> str:
    """Return the fixed filename for a generated database user password."""
    if not isinstance(user, str) or _DATABASE_USER_RE.fullmatch(user) is None:
        raise ValueError("invalid database user for credential handoff")
    return f"database-user-{user}.txt"


def site_credential_path(domain: str, filename: str) -> Path:
    """Return the per-site restricted credential handoff path."""
    validate_domain(domain)
    if not isinstance(filename, str) or _CREDENTIAL_NAME_RE.fullmatch(filename) is None:
        raise ValueError("invalid credential file name")
    return site_dir(domain) / CREDENTIALS_DIRNAME / filename


def store_site_credential(
    domain: str,
    filename: str,
    *,
    kind: str,
    fields: tuple[tuple[str, str], ...],
) -> Path:
    """Write one generated credential to a private, symlink-safe site file.

    The file is created in place with mode 0600 inside a mode-0700 per-site
    credentials directory owned by the current user. Errors never include field
    values (passwords).
    """
    path = site_credential_path(domain, filename)
    for key, value in fields:
        if not isinstance(key, str) or re.fullmatch(r"[a-z][a-z0-9_]*", key) is None:
            raise ValueError("invalid credential field name")
        if not isinstance(value, str) or any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
            raise ValueError("invalid credential field value")
    if not isinstance(kind, str) or not kind or any(ord(char) < 0x20 or ord(char) == 0x7F for char in kind):
        raise ValueError("invalid credential kind")

    root = site_dir(domain)
    try:
        root_info = os.lstat(root)
    except FileNotFoundError:
        raise OSError("site directory not found for credential handoff") from None
    if stat.S_ISLNK(root_info.st_mode) or not stat.S_ISDIR(root_info.st_mode):
        raise OSError("unsafe site directory for credential handoff")

    directory = root / CREDENTIALS_DIRNAME
    try:
        dir_info = os.lstat(directory)
    except FileNotFoundError:
        try:
            os.mkdir(directory, 0o700)
        except FileExistsError:
            pass
        dir_info = os.lstat(directory)
    if stat.S_ISLNK(dir_info.st_mode) or not stat.S_ISDIR(dir_info.st_mode):
        raise OSError("unsafe credentials directory")
    if dir_info.st_uid != os.geteuid():
        raise OSError("credentials directory is not owned by the current user")

    dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        opened = os.fstat(dir_fd)
        if not stat.S_ISDIR(opened.st_mode) or opened.st_uid != os.geteuid():
            raise OSError("unsafe credentials directory")
        os.fchmod(dir_fd, 0o700)
        try:
            existing = os.stat(filename, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            existing = None
        if existing is not None:
            if not stat.S_ISREG(existing.st_mode) or existing.st_uid != os.geteuid():
                raise OSError("unsafe existing credential file")
        try:
            file_fd = os.open(
                filename,
                os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
                0o600,
                dir_fd=dir_fd,
            )
        except OSError:
            raise OSError("failed to open credential file safely") from None
        try:
            file_info = os.fstat(file_fd)
            if not stat.S_ISREG(file_info.st_mode) or file_info.st_uid != os.geteuid():
                raise OSError("unsafe credential file")
            os.fchmod(file_fd, 0o600)
            content = "\n".join([
                f"# WPFY generated {kind} credential for {domain}",
                f"# Owner-only file (mode 0600). Retrieve locally: {path}",
                "# Move the password to a password manager, then delete this file.",
                *(f"{key}={value}" for key, value in fields),
                "",
            ])
            try:
                with os.fdopen(file_fd, "w", encoding="utf-8") as handle:
                    file_fd = -1
                    handle.write(content)
                    handle.flush()
            except OSError:
                raise OSError("failed to write credential file safely") from None
            finally:
                if file_fd >= 0:
                    os.close(file_fd)
        except OSError:
            raise
    finally:
        os.close(dir_fd)
    return path


def store_wordpress_admin_credential(domain: str, *, user: str, email: str, password: str) -> Path:
    """Persist generated WordPress admin credentials for one-time local retrieval."""
    return store_site_credential(
        domain,
        _WORDPRESS_CREDENTIAL_FILE,
        kind="WordPress admin",
        fields=(("user", user), ("email", email), ("password", password)),
    )


def store_database_user_credential(domain: str, *, user: str, password: str) -> Path:
    """Persist a generated database user password for one-time local retrieval."""
    return store_site_credential(
        domain,
        database_user_credential_filename(user),
        kind="database user",
        fields=(("user", user), ("password", password)),
    )


@dataclass(frozen=True)
class CreateSiteRequest:
    """Site creation request."""
    domain: str
    flavor: str
    page_cache: str = "none"
    object_cache: str = "none"
    php_version: str = DEFAULT_PHP_VERSION
    letsencrypt: str | None = None
    dns_provider: str | None = None
    proxied_override: bool | None = None
    wp_version: str | None = None
    multisite: bool = False
    # Carried for contract completeness; resolution stays at the caller via
    # resolve_wp_admin_credentials so the value never needs repr/logging here.
    admin_password: str | None = None
    title: str | None = None


@dataclass(frozen=True)
class UpdateSiteRequest:
    """Site update request."""
    domain: str
    php_version: str | None = None
    flavor: str | None = None
    page_cache: str | None = None
    object_cache: str | None = None
    dry_run: bool = False
    wpfc: bool = False
    wpredis: bool = False
    wpsubdir: bool = False
    wpsubdomain: bool = False
    letsencrypt: str | None = None
    dns_provider: str | None = None
    proxied_override: bool | None = None
    password: str | None = None


@dataclass(frozen=True)
class CreateSiteResult:
    """Site creation result."""
    spec: SiteSpec
    touched: tuple[str, ...]
    bootstrap: RuntimeResult
    runtime: RuntimeResult
    preflight_message: str | None = None
    wordpress_message: str | None = None
    cache_message: str | None = None
    wordpress_admin_user: str | None = None
    generated_password: str | None = None
    exit_code: int = 0

    @property
    def created(self) -> bool:
        """Check if created."""
        return bool(self.touched)


@dataclass(frozen=True)
class UpdateSiteResult:
    """Site update result."""
    spec: SiteSpec
    touched: tuple[str, ...]
    runtime: RuntimeResult
    changes: tuple[str, ...]
    preflight_message: str | None = None
    cache_message: str | None = None
    password_summary: str | None = None
    exit_code: int = 0


@dataclass(frozen=True)
class EnableSSLResult:
    """SSL enablement result."""
    spec: SiteSpec
    touched: tuple[str, ...]
    runtime: RuntimeResult
    preflight_message: str
    wordpress_message: str | None = None
    exit_code: int = 0


@dataclass(frozen=True)
class DeleteSiteRequest:
    """Site deletion request."""
    domain: str
    force: bool = False
    skip_backup: bool = False


@dataclass(frozen=True)
class DeleteSiteResult:
    """Site deletion result."""
    backup: RuntimeResult
    runtime: RuntimeResult
    removed: bool
    exit_code: int = 0


class SiteLifecycleError(Exception):
    """Site lifecycle error."""
    def __init__(self, message: str, *, exit_code: int = 2, preflight: bool = False) -> None:
        super().__init__(message)
        self.exit_code = exit_code
        self.preflight = preflight


def _validate_site_vocabularies(
    *, php_version: str, letsencrypt: str | None, dns_provider: str | None,
) -> None:
    for name, value, allowed in (
        ("php_version", php_version, SUPPORTED_PHP_VERSIONS),
        ("letsencrypt", letsencrypt, LETSENCRYPT_MODES),
        ("dns_provider", dns_provider, DNS_PROVIDERS),
    ):
        if value is not None and value not in allowed:
            raise SiteLifecycleError(f"invalid {name}: {value!r}; accepted values: {', '.join(allowed)}")


def _require_acme_email() -> None:
    problem = acme_email_problem()
    if problem:
        raise SiteLifecycleError(problem, preflight=True)


def _require_wildcard_dns(letsencrypt: str | None, dns_provider: str | None) -> None:
    if letsencrypt != "wildcard":
        return
    if dns_provider != "cloudflare":
        raise SiteLifecycleError("wildcard SSL requires --dns cloudflare", preflight=True)
    try:
        load_cloudflare_config()
    except DNSConfigError as exc:
        raise SiteLifecycleError(str(exc), preflight=True) from exc


def _resolve_admin_user(domain: str) -> str:
    proc = wp_cli_command(domain, "user", "list", "--role=administrator", "--field=user_login", "--allow-root")
    if proc.returncode == 0:
        for line in proc.stdout.splitlines():
            candidate = line.strip()
            if candidate:
                return candidate
    return "admin"


def _resolve_proxied(override: bool | None, detected_mode: str | None) -> bool:
    if override is not None:
        return override
    return detected_mode == "proxied"


def _site_spec(
    *,
    domain: str,
    flavor: str,
    page_cache: str,
    object_cache: str,
    php_version: str,
    letsencrypt: str | None,
    dns_provider: str | None,
    proxied: bool,
    current: SiteSpec | None = None,
) -> SiteSpec:
    legacy_page_cache, legacy_object_cache = LEGACY_CACHE_FLAVORS.get(flavor, ("none", "none"))
    if flavor in LEGACY_CACHE_FLAVORS:
        page_cache = page_cache if page_cache != "none" else legacy_page_cache
        object_cache = object_cache if object_cache != "none" else legacy_object_cache
        flavor = "wp"
    values = {
        "domain": domain,
        "flavor": flavor,
        "use_mysql": flavor in MYSQL_FLAVORS,
        "use_redis": object_cache == "redis",
        "page_cache": page_cache,
        "object_cache": object_cache,
        "letsencrypt": letsencrypt,
        "dns_provider": dns_provider,
        "php_version": php_version,
        "ssl_enabled": bool(letsencrypt),
        "proxied": proxied and bool(letsencrypt),
    }
    if current is not None:
        if not values["use_mysql"]:
            values["adminer_port"] = None
        return replace(current, **values)
    return SiteSpec(**values)


def create_site(
    request: CreateSiteRequest,
    *,
    credentials: Callable[[], WordPressCredentials],
    progress: Callable[[str], None] | None = None,
) -> CreateSiteResult:
    """Create site."""
    _validate_site_vocabularies(
        php_version=request.php_version,
        letsencrypt=request.letsencrypt,
        dns_provider=request.dns_provider,
    )
    try:
        normalize_site_title(request.title, domain=request.domain)
    except ValueError as exc:
        raise SiteLifecycleError(str(exc)) from exc
    report = progress or (lambda message: None)
    proxied = False
    preflight_message: str | None = None
    letsencrypt = None if request.letsencrypt == "off" else request.letsencrypt

    # Multisite selection reuses the existing subdirectory flavor; actual
    # network provisioning is not automated yet (see the TODO at the install
    # call site in site_layout). Legacy cache flavors must collapse to their
    # page/object-cache defaults BEFORE the remap, or wpredis+multisite would
    # silently lose the Redis integration the operator picked.
    flavor = request.flavor
    page_cache = request.page_cache
    object_cache = request.object_cache
    if request.multisite and flavor in WORDPRESS_FLAVORS:
        if flavor in LEGACY_CACHE_FLAVORS:
            legacy_page_cache, legacy_object_cache = LEGACY_CACHE_FLAVORS[flavor]
            page_cache = page_cache if page_cache != "none" else legacy_page_cache
            object_cache = object_cache if object_cache != "none" else legacy_object_cache
        flavor = "wpsubdir"

    if letsencrypt:
        report("preflight")
        _require_acme_email()
        preflight = preflight_ssl(request.domain)
        if not preflight.passed:
            raise SiteLifecycleError(preflight.message, preflight=True)
        proxied = _resolve_proxied(request.proxied_override, preflight.mode)
        preflight_message = preflight.message
        _require_wildcard_dns(letsencrypt, request.dns_provider)

    spec = _site_spec(
        domain=request.domain,
        flavor=flavor,
        page_cache=page_cache,
        object_cache=object_cache,
        php_version=request.php_version,
        letsencrypt=letsencrypt,
        dns_provider=request.dns_provider,
        proxied=proxied,
    )

    report("scaffold")
    try:
        touched = tuple(ensure_site_scaffold(spec))
    except ValueError as exc:
        raise SiteLifecycleError(str(exc)) from exc

    report("bootstrap")
    bootstrap = bootstrap_site_files(request.domain)
    if bootstrap.exit_code != 0:
        return CreateSiteResult(
            spec=spec,
            touched=touched,
            bootstrap=bootstrap,
            runtime=RuntimeResult(
                bootstrap.exit_code,
                "runtime skipped because bootstrap failed",
                skipped=True,
            ),
            preflight_message=preflight_message,
            exit_code=bootstrap.exit_code,
        )
    # Re-own files written during bootstrap (e.g. downloaded WordPress core) with
    # the per-site uid before containers start.
    ownership = apply_site_ownership(request.domain)
    if ownership.exit_code != 0:
        return CreateSiteResult(
            spec=spec,
            touched=touched,
            bootstrap=bootstrap,
            runtime=RuntimeResult(
                ownership.exit_code,
                f"runtime skipped because ownership failed: {ownership.message}",
                skipped=True,
            ),
            preflight_message=preflight_message,
            exit_code=ownership.exit_code,
        )
    report("runtime")
    runtime = start_site_runtime(request.domain)

    wordpress_message: str | None = None
    cache_message: str | None = None
    wordpress_admin_user: str | None = None
    generated_password: str | None = None
    exit_code = runtime.exit_code or 0

    if request.flavor in WORDPRESS_FLAVORS and runtime.ran:
        report("wordpress-state")
        install_state = wordpress_install_state(request.domain)
        if install_state.exit_code == 0 and install_state.ran:
            wordpress_message = install_state.message
        elif install_state.skipped:
            wordpress_message = install_state.message
        else:
            admin = credentials()
            wordpress_admin_user = admin.user
            report("wordpress-provision")
            provision_kwargs: dict[str, object] = {"wp_version": request.wp_version}
            if request.title is not None and request.title.strip():
                provision_kwargs["title"] = normalize_site_title(request.title, domain=request.domain)
            provision = provision_wordpress_site(
                request.domain,
                admin.user,
                admin.email,
                admin.password,
                **provision_kwargs,
            )
            wordpress_message = provision.message
            exit_code = provision.exit_code
            if provision.exit_code == 0 and provision.ran and admin.password_generated:
                generated_password = admin.password

    if request.page_cache != "none" or request.object_cache != "none":
        if runtime.ran and exit_code == 0:
            cache_result = site_cache.configure_site_cache(request.domain)
            cache_message = cache_result.message
            exit_code = cache_result.exit_code
        else:
            cache_stage = site_cache.render_cache_nginx(request.domain)
            cache_message = cache_stage.message + "; plugin activation deferred until runtime is available"
            exit_code = exit_code or cache_stage.exit_code

    result = CreateSiteResult(
        spec=spec,
        touched=touched,
        bootstrap=bootstrap,
        runtime=runtime,
        preflight_message=preflight_message,
        wordpress_message=wordpress_message,
        cache_message=cache_message,
        wordpress_admin_user=wordpress_admin_user,
        generated_password=generated_password,
        exit_code=exit_code,
    )
    record_event(
        "site.create",
        domain=request.domain,
        outcome="ok" if exit_code == 0 else "failed",
        detail="site lifecycle completed",
    )
    return result


def update_site(request: UpdateSiteRequest) -> UpdateSiteResult:
    """Update site."""
    _validate_site_vocabularies(
        php_version=request.php_version if request.php_version is not None else DEFAULT_PHP_VERSION,
        letsencrypt=request.letsencrypt,
        dns_provider=request.dns_provider,
    )
    domain = request.domain
    try:
        site_info(domain)
    except OSError as exc:
        raise SiteLifecycleError(f"unsafe site environment: {exc}") from exc
    except (FileNotFoundError, ValueError) as exc:
        raise SiteLifecycleError(str(exc)) from exc

    try:
        existing_env = read_env(env_path(domain))
    except OSError as exc:
        raise SiteLifecycleError(f"unsafe site environment: {exc}") from exc
    current_spec = SiteSpec.from_env(domain, existing_env)
    _validate_site_vocabularies(
        php_version=current_spec.php_version,
        letsencrypt=current_spec.letsencrypt,
        dns_provider=current_spec.dns_provider,
    )
    current_flavor = current_spec.flavor
    current_page_cache = current_spec.page_cache
    current_object_cache = current_spec.object_cache
    current_php = current_spec.php_version
    current_letsencrypt = current_spec.letsencrypt
    current_dns = current_spec.dns_provider
    new_dns = request.dns_provider or current_dns
    current_proxied = current_spec.proxied

    new_flavor = request.flavor or current_flavor
    if request.wpsubdir:
        new_flavor = "wpsubdir"
    elif request.wpsubdomain:
        new_flavor = "wpsubdomain"
    new_page_cache = request.page_cache or current_page_cache
    new_object_cache = request.object_cache or current_object_cache
    if request.wpfc:
        new_page_cache = "wpfc"
    if request.wpredis:
        new_object_cache = "redis"

    new_php = request.php_version or current_php
    if request.letsencrypt is None:
        new_letsencrypt = current_letsencrypt
    elif request.letsencrypt == "off":
        new_letsencrypt = None
    else:
        new_letsencrypt = request.letsencrypt

    _validate_site_vocabularies(
        php_version=new_php,
        letsencrypt=new_letsencrypt,
        dns_provider=new_dns,
    )

    changes: list[str] = []
    if new_php != current_php:
        changes.append(f"php {current_php}→{new_php}")
    if new_flavor != current_flavor:
        changes.append(f"flavor {current_flavor}→{new_flavor}")
    if new_page_cache != current_page_cache:
        changes.append(f"page cache {current_page_cache}→{new_page_cache}")
    if new_object_cache != current_object_cache:
        changes.append(f"object cache {current_object_cache}→{new_object_cache}")
    if (new_letsencrypt or "") != (current_letsencrypt or ""):
        changes.append(f"ssl enabled ({new_letsencrypt})" if new_letsencrypt else "ssl disabled")
    if (new_dns or "") != (current_dns or ""):
        changes.append(f"dns provider {current_dns or 'none'}→{new_dns}")

    preflight_message: str | None = None
    detected_mode: str | None = None
    if new_letsencrypt and not current_letsencrypt:
        _require_acme_email()
        preflight = preflight_ssl(domain)
        if not preflight.passed:
            raise SiteLifecycleError(preflight.message, preflight=True)
        preflight_message = preflight.message
        detected_mode = preflight.mode
    _require_wildcard_dns(new_letsencrypt, new_dns)

    if request.proxied_override is not None:
        new_proxied = request.proxied_override
    elif detected_mode is not None:
        new_proxied = detected_mode == "proxied"
    else:
        new_proxied = current_proxied

    spec = _site_spec(
        domain=domain,
        flavor=new_flavor,
        page_cache=new_page_cache,
        object_cache=new_object_cache,
        php_version=new_php,
        letsencrypt=new_letsencrypt,
        dns_provider=new_dns,
        proxied=new_proxied,
        current=current_spec,
    )
    if request.dry_run:
        return UpdateSiteResult(
            spec=spec,
            touched=(),
            runtime=RuntimeResult(0, "dry run", skipped=True),
            changes=tuple(changes),
        )

    try:
        touched = tuple(ensure_site_scaffold(spec))
    except ValueError as exc:
        raise SiteLifecycleError(str(exc)) from exc
    runtime = start_site_runtime(domain)

    cache_message: str | None = None
    cache_exit_code = 0
    cache_changed = new_page_cache != current_page_cache or new_object_cache != current_object_cache
    if cache_changed:
        if runtime.ran and runtime.exit_code == 0:
            cache_result = site_cache.configure_site_cache(domain)
            cache_message = cache_result.message
            cache_exit_code = cache_result.exit_code
        else:
            cache_stage = site_cache.render_cache_nginx(domain)
            cache_message = cache_stage.message + "; plugin activation deferred until runtime is available"
            cache_exit_code = cache_stage.exit_code

    password_summary: str | None = None
    if request.password:
        admin_user = _resolve_admin_user(domain)
        # The password travels over stdin (--prompt) so it never appears in
        # process argv on the host or inside the container.
        proc = wp_cli_command(
            domain,
            "user",
            "update",
            admin_user,
            "--skip-email",
            "--prompt=user_pass",
            "--allow-root",
            input_text=request.password + "\n",
        )
        if proc.returncode != 0:
            message = proc.stderr.strip() or proc.stdout.strip() or "wp user update failed"
            password_summary = f"FAIL {redact_values(message, (request.password,))}"
        else:
            password_summary = f"OK password updated for {admin_user}"

    exit_code = runtime.exit_code if runtime.exit_code and not runtime.skipped else cache_exit_code
    if password_summary and password_summary.startswith("FAIL "):
        exit_code = exit_code or 1
    result = UpdateSiteResult(
        spec=spec,
        touched=touched,
        runtime=runtime,
        changes=tuple(changes),
        preflight_message=preflight_message,
        cache_message=cache_message,
        password_summary=password_summary,
        exit_code=exit_code,
    )
    record_event(
        "site.config",
        domain=domain,
        outcome="ok" if exit_code == 0 else "failed",
        detail="site configuration updated",
    )
    return result


def enable_ssl(
    domain: str,
    *,
    letsencrypt: str,
    dns_provider: str | None = None,
    proxied_override: bool | None = None,
) -> EnableSSLResult:
    """Enable ssl."""
    _validate_site_vocabularies(
        php_version=DEFAULT_PHP_VERSION,
        letsencrypt=letsencrypt,
        dns_provider=dns_provider,
    )
    if letsencrypt == "off":
        raise SiteLifecycleError("letsencrypt off is only valid for site create or update")
    _require_acme_email()
    preflight = preflight_ssl(domain)
    if not preflight.passed:
        raise SiteLifecycleError(preflight.message, preflight=True)
    _require_wildcard_dns(letsencrypt, dns_provider)

    try:
        existing_info = site_info(domain)
    except OSError as exc:
        raise SiteLifecycleError(f"unsafe site environment: {exc}") from exc
    except (FileNotFoundError, ValueError) as exc:
        raise SiteLifecycleError(str(exc)) from exc

    try:
        existing_env = read_env(env_path(domain))
    except OSError as exc:
        raise SiteLifecycleError(f"unsafe site environment: {exc}") from exc
    current_spec = SiteSpec.from_env(domain, existing_env)
    _validate_site_vocabularies(
        php_version=current_spec.php_version,
        letsencrypt=current_spec.letsencrypt,
        dns_provider=current_spec.dns_provider,
    )
    flavor = current_spec.flavor
    spec = _site_spec(
        domain=domain,
        flavor=flavor,
        page_cache=current_spec.page_cache,
        object_cache=current_spec.object_cache,
        php_version=current_spec.php_version,
        letsencrypt=letsencrypt,
        dns_provider=dns_provider,
        proxied=_resolve_proxied(proxied_override, preflight.mode),
        current=current_spec,
    )
    try:
        touched = tuple(ensure_site_scaffold(spec))
    except ValueError as exc:
        raise SiteLifecycleError(str(exc)) from exc
    runtime = start_site_runtime(domain)
    wordpress_message: str | None = None
    exit_code = runtime.exit_code or 0
    if flavor in WORDPRESS_FLAVORS and runtime.ran and runtime.exit_code == 0:
        site_url = f"https://{domain}"
        for option in ("home", "siteurl"):
            proc = compose_command(
                domain,
                "--profile",
                "cli",
                "run",
                "--rm",
                "wpcli",
                "option",
                "update",
                option,
                site_url,
                "--allow-root",
            )
            if proc.returncode != 0:
                message = proc.stderr.strip() or proc.stdout.strip() or f"failed to update WordPress {option}"
                wordpress_message = f"FAIL {message}"
                exit_code = proc.returncode or 1
                break
        else:
            wordpress_message = f"OK home and siteurl updated to {site_url}"

    return EnableSSLResult(
        spec=spec,
        touched=touched,
        runtime=runtime,
        preflight_message=preflight.message,
        wordpress_message=wordpress_message,
        exit_code=exit_code,
    )


def delete_site(request: DeleteSiteRequest) -> DeleteSiteResult:
    """Delete site."""
    domain = request.domain
    try:
        site_info(domain)
    except FileNotFoundError as exc:
        raise SiteLifecycleError(str(exc)) from exc
    except OSError as exc:
        raise SiteLifecycleError(f"unsafe site environment: {exc}") from exc
    except ValueError as exc:
        raise SiteLifecycleError(str(exc)) from exc

    if request.skip_backup:
        backup = RuntimeResult(0, "backup skipped by request", skipped=True)
    else:
        backup = backup_site(domain, require_database=True)
        if backup.exit_code != 0 or backup.skipped:
            record_event("site.delete", domain=domain, outcome="failed", detail="backup failed")
            blocked = RuntimeResult(0, "runtime blocked by backup failure", skipped=True)
            return DeleteSiteResult(backup, blocked, False, backup.exit_code or 1)

    runtime = stop_site_runtime(domain, remove_volumes=True)
    if runtime.exit_code != 0 or runtime.skipped:
        record_event("site.delete", domain=domain, outcome="failed", detail="runtime stop failed")
        return DeleteSiteResult(backup, runtime, False, runtime.exit_code or 1)

    removed = remove_site_scaffold(domain)
    exit_code = 0 if removed else 2
    record_event(
        "site.delete",
        domain=domain,
        outcome="ok" if removed else "failed",
        detail="site scaffold removed" if removed else "site scaffold not found",
    )
    return DeleteSiteResult(backup, runtime, removed, exit_code)
