"""ECO-D-113: the ONE resolved configuration of `forgecommand serve`.

Every source of a serve setting (the command line, the FORGECOMMAND_* variables a container or chart sets, and controller.json) is read here, once, into a frozen
``ServeConfig``.  Nothing after ``resolve_serve_config`` reads the process environment for a serve setting: the preflight, ``service.serve`` and the listener's bind all
receive explicit values from this object.  An explicit flag always wins over its variable (a repeatable flag given at all replaces the variable's value).

The TLS rule itself (a non-loopback authenticated listener is the https listener unless plain http was chosen explicitly) is enforced by
``service.build_api_server`` immediately before the socket is bound, on the values held here.
"""
from __future__ import annotations

import argparse
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .config import DEFAULT_RUNTIME_DIR
from .errors import ConductorError

PACKAGED_INSTALL_ENVIRONMENT = "FORGECOMMAND_PACKAGED_INSTALL"       # exactly "1": the image entrypoint marks a packaged install (Compose, Helm, any container start)
UNSPECIFIED_BIND_ENVIRONMENT = "FORGECOMMAND_ALLOW_UNSPECIFIED_BIND"  # exactly "1": --api-allow-unspecified-bind (the image sets it; its network is the container's own)
ALLOW_PLAIN_HTTP_ENVIRONMENT = "FORGECOMMAND_API_ALLOW_PLAIN_HTTP"    # exactly "1": --api-allow-plain-http
SERVICE_UNIT_ENVIRONMENT = "FORGECOMMAND_SERVICE_UNIT"                # exactly "1": a service unit written by `forgecommand setup` (ECO-D-115 S3)
ALLOW_HOST_ENVIRONMENT = "FORGECOMMAND_API_ALLOW_HOST"                # host or host:port, comma-separated: --api-allow-host (Compose: settings.sh --allow-host NAME)

# Every variable that can change what `serve` does.  Read only by resolve_serve_config.
SERVE_ENVIRONMENT = (
    "FORGECOMMAND_API_LISTEN", ALLOW_PLAIN_HTTP_ENVIRONMENT, "FORGECOMMAND_PUBLISHED_PORT", "FORGECOMMAND_API_ALLOW_ORIGIN", "FORGECOMMAND_API_TRUSTED_PROXIES", ALLOW_HOST_ENVIRONMENT,
    "FORGECOMMAND_WORKER_LISTEN", "FORGECOMMAND_WORKER_NAMES", "FORGECOMMAND_WORKER_ALLOW_UNSPECIFIED_BIND", "FORGECOMMAND_CONTROL_SOCKET",
    UNSPECIFIED_BIND_ENVIRONMENT, PACKAGED_INSTALL_ENVIRONMENT, SERVICE_UNIT_ENVIRONMENT,
)

CONTROL_SOCKET_MAX = 100


class ServeUsageError(ConductorError):
    """A serve setting that contradicts another or cannot be used (exit 2, nothing started)."""


@dataclass(frozen=True)
class ServeConfig:
    root: Path
    database_path: str
    host: str
    port: int
    desktop_notifications: bool
    desktop_state_root: str | None
    control_socket: str | None
    control_socket_is_default: bool
    api_listen: str | None
    api_allowed_origins: tuple[str, ...]
    api_saved_origins: tuple[str, ...]      # controller.json api_allow_origins at resolution: the listener's FIRST saved origins (later saves still apply live, NF3e2b)
    api_allowed_hosts: tuple[str, ...]
    api_trusted_proxies: tuple[str, ...]
    api_published_port: int | None
    api_require_tls: bool
    api_allow_plain_http: bool
    api_allow_unspecified: bool
    worker_listen: str | None
    worker_names: tuple[str, ...]
    worker_allow_unspecified: bool
    packaged_install: bool
    service_unit: bool  # a setup-written unit: like a packaged install, a listener refused by the TLS rule stays closed while the controller keeps running
    web_tls: Any       # config.WebTls from controller.json, read once here

    @property
    def web_tls_own(self) -> bool:
        return getattr(self.web_tls, "mode", "off") == "own"

    @property
    def keeps_running_when_refused(self) -> bool:
        """A packaged install or a setup-written service unit keeps running with a refused listener closed; an unmarked hand-run stops (ECO-D-115 S3)."""
        return self.packaged_install or self.service_unit

    def interactive_refusal(self) -> str | None:
        """The preflight of an unmarked hand-run: the same rule the bind applies, so a listener that cannot satisfy it (plain and not loopback, or --api-require-tls without
        web_tls own) fails before the controller opens its database, naming the two fixes.  ``None`` for a packaged install or a setup-written service unit."""
        from .service import HAND_RUN_REQUIRE_TLS, listener_policy_refusal
        if self.keeps_running_when_refused:
            return None
        refusal = listener_policy_refusal(self.api_listen, tls=self.web_tls_own, allow_plain_http=self.api_allow_plain_http, require_tls=self.api_require_tls,
                                          allow_unspecified=self.api_allow_unspecified)
        if refusal is not None and self.api_require_tls:
            return HAND_RUN_REQUIRE_TLS.format(listen=self.api_listen)
        return refusal

    def prepare(self) -> None:
        """The one side effect of the resolved settings: the packaged default control-socket directory exists and is private (a volume re-owned for a pod group can leave it
        group-writable; it is ours).  A path someone chose is only created, never re-permissioned."""
        if self.control_socket:
            parent = Path(self.control_socket).parent
            parent.mkdir(parents=True, exist_ok=True)
            if self.control_socket_is_default:
                parent.chmod(0o700)

    def serve_options(self) -> dict[str, Any]:
        """The explicit keyword values `service.serve` receives (host and port are positional)."""
        return dict(
            desktop_notifications=self.desktop_notifications, desktop_state_root=self.desktop_state_root, control_socket=self.control_socket,
            api_listen=self.api_listen, api_allowed_origins=self.api_allowed_origins, api_saved_origins=self.api_saved_origins, api_allowed_hosts=self.api_allowed_hosts,
            api_trusted_proxies=self.api_trusted_proxies, api_published_port=self.api_published_port, api_require_tls=self.api_require_tls,
            api_allow_plain_http=self.api_allow_plain_http, api_allow_unspecified=self.api_allow_unspecified, worker_listen=self.worker_listen,
            worker_names=self.worker_names, worker_allow_unspecified=self.worker_allow_unspecified, packaged_install=self.packaged_install, service_unit=self.service_unit, web_tls=self.web_tls,
        )


def resolve_serve_config(args: argparse.Namespace, environ: Mapping[str, str], *, root: Path, settings: Any) -> ServeConfig:
    """Build the ServeConfig from the parsed `serve` arguments, a snapshot of the environment and the loaded controller settings.  Raises ``ServeUsageError`` for a
    contradiction (exit 2) and ``ConductorError`` for a value the listener rules refuse."""
    from .service import validate_allowed_hosts, validate_allowed_origins, validate_published_port, validate_trusted_proxy_flags
    from .workstation_setup import default_setup_state_root

    def value(name: str) -> str:
        return str(environ.get(name, ""))

    packaged = value(PACKAGED_INSTALL_ENVIRONMENT) == "1"
    service_unit = value(SERVICE_UNIT_ENVIRONMENT) == "1"
    api_listen = args.api_listen if args.api_listen is not None else (value("FORGECOMMAND_API_LISTEN") or None)
    listening = bool(api_listen)      # the EFFECTIVE listener (variable or flag): the port and proxy settings belong to whichever one is active
    allow_plain_http = bool(args.api_allow_plain_http)
    if value(ALLOW_PLAIN_HTTP_ENVIRONMENT) == "1":
        if args.api_require_tls:
            raise ServeUsageError(f"{ALLOW_PLAIN_HTTP_ENVIRONMENT}=1 (allow a plain-http listener) is not allowed with --api-require-tls (https only): choose one. "
                                  "Unset the variable or drop the flag. Nothing was started.")
        allow_plain_http = True
    allow_unspecified = bool(args.api_allow_unspecified_bind) or value(UNSPECIFIED_BIND_ENVIRONMENT) == "1"
    published = args.api_published_port
    if published is None and listening and value("FORGECOMMAND_PUBLISHED_PORT"):
        published = value("FORGECOMMAND_PUBLISHED_PORT")
    origins = list(args.api_allow_origin) or ([value("FORGECOMMAND_API_ALLOW_ORIGIN")] if value("FORGECOMMAND_API_ALLOW_ORIGIN") else [])
    proxies = list(args.api_trusted_proxy) or (value("FORGECOMMAND_API_TRUSTED_PROXIES").split() if listening else [])
    if args.api_allow_host:
        allowed_hosts = validate_allowed_hosts(list(args.api_allow_host))
    elif listening and value(ALLOW_HOST_ENVIRONMENT).strip():
        names = [item.strip() for item in value(ALLOW_HOST_ENVIRONMENT).split(",") if item.strip()]
        try:
            allowed_hosts = validate_allowed_hosts(names)
        except ConductorError as refused:
            raise ConductorError(f"{ALLOW_HOST_ENVIRONMENT}: {refused} With Compose, set it with: sh deploy/compose/settings.sh plan --allow-host NAME "
                                 "(then the apply command it prints). Nothing was started.") from refused
    else:
        allowed_hosts = ()

    worker_listen = args.worker_listen
    worker_names = list(args.worker_name)
    worker_allow_unspecified = bool(args.worker_allow_unspecified_bind)
    if worker_listen is None and value("FORGECOMMAND_WORKER_LISTEN"):
        names = value("FORGECOMMAND_WORKER_NAMES").split()
        if not names and not worker_names:
            raise ServeUsageError("FORGECOMMAND_WORKER_LISTEN is set but FORGECOMMAND_WORKER_NAMES is empty. The worker listener's certificate must carry the name or address your "
                                  "workers connect to, so list it (separate several with spaces) or unset FORGECOMMAND_WORKER_LISTEN. Nothing was started.")
        worker_listen = value("FORGECOMMAND_WORKER_LISTEN")
        worker_names = worker_names or names
        worker_allow_unspecified = worker_allow_unspecified or value("FORGECOMMAND_WORKER_ALLOW_UNSPECIFIED_BIND") == "1"

    # The control socket lets `docker compose exec ... forgecommand repo add ... --confirm` (or `kubectl exec`) register a repository live.  It is a same-user Unix socket in the
    # state volume, on by default only in a packaged install: FORGECOMMAND_CONTROL_SOCKET=off starts none, an absolute path uses that path, a --control-socket given wins.
    control_socket = args.control_socket
    socket_is_default = False
    if control_socket is None and packaged:
        setting = value("FORGECOMMAND_CONTROL_SOCKET")
        if setting != "off":
            if setting and not setting.startswith("/"):
                raise ServeUsageError(f"FORGECOMMAND_CONTROL_SOCKET must be an absolute path or the word off, not {setting[:120]!r}. Nothing was started.")
            default = str(root / DEFAULT_RUNTIME_DIR / "state" / "control.sock")
            control_socket = setting or default
            socket_is_default = control_socket == default
            if len(control_socket) > CONTROL_SOCKET_MAX:
                raise ServeUsageError(f"the control socket path {control_socket} is longer than {CONTROL_SOCKET_MAX} characters, which the operating system does not allow for a Unix "
                                      "socket. Set FORGECOMMAND_CONTROL_SOCKET to a shorter absolute path, or to off to run without one. Nothing was started.")

    # ECO-D-115 S2: controller.json's trusted_proxies join the flag/variable proxies HERE, once; the bind uses only this resolved tuple, so a later edit of the saved
    # list takes effect at the next start.  The saved origins are snapshotted for the listener's first holder; their later saves still apply live (NF3e2b).
    saved_proxies = tuple(getattr(settings, "trusted_proxies", ()) or ())
    saved_origins = tuple(getattr(settings, "api_allow_origins", ()) or ())
    desktop_state_root = args.desktop_state_root or (str(default_setup_state_root(environ)) if args.desktop_notifications else None)
    return ServeConfig(
        root=root, database_path=str(settings.database), host=args.host, port=int(args.port),
        desktop_notifications=bool(args.desktop_notifications), desktop_state_root=desktop_state_root,
        control_socket=control_socket, control_socket_is_default=socket_is_default,
        api_listen=api_listen, api_allowed_origins=validate_allowed_origins(origins), api_allowed_hosts=allowed_hosts,
        api_saved_origins=validate_allowed_origins(list(saved_origins)) if listening else (),
        api_trusted_proxies=tuple(dict.fromkeys((*validate_trusted_proxy_flags(proxies), *(saved_proxies if listening else ())))), api_published_port=validate_published_port(published),
        api_require_tls=bool(args.api_require_tls), api_allow_plain_http=allow_plain_http, api_allow_unspecified=allow_unspecified,
        worker_listen=worker_listen, worker_names=tuple(worker_names), worker_allow_unspecified=worker_allow_unspecified,
        packaged_install=packaged, service_unit=service_unit, web_tls=getattr(settings, "web_tls", None),
    )
