"""Stdlib-only checks for an external private dashboard proxy.

This module does not run or configure a proxy.  It validates captured
black-box observations so an operator can qualify a separately managed mTLS
proxy without giving it Controller or database authority.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Mapping


STRIPPED_HEADERS = frozenset({
    "authorization", "cookie", "proxy-authorization", "forwarded",
    "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto",
})


def _header_is_forbidden(name: str) -> bool:
    lowered = name.lower()
    return lowered in STRIPPED_HEADERS or lowered.startswith("proxy-") or lowered.startswith("x-forwarded-")


def _path_is_allowed(path: str) -> bool:
    return (path in {"/", "/dashboard", "/work", "/status", "/health", "/assets/dashboard.css", "/assets/dashboard.js", "/assets/shell.js", "/assets/sidebar.js", "/assets/status.js", "/assets/fleet.js", "/assets/review.js", "/assets/theme.js", "/manifest.webmanifest"}
            or re.fullmatch(r"/assets/(?:brand|fonts)/[A-Za-z0-9][A-Za-z0-9._-]*", path) is not None  # Stage 16d: the logo, icons and bundled font
            or path.startswith("/api/v1/") or re.fullmatch(r"/review/rq-[0-9a-f]{16}", path) is not None
            or re.fullmatch(r"/work/[^/]{1,64}", path) is not None      # FC-31.1: one segment under /work (the same static page as /work; the page decides what it opens)
            or re.fullmatch(r"/work/pj-[0-9a-f]{16}/m-[0-9a-f]{16}", path) is not None)      # FC-31.2: a link to one message of a work project (the same page); every other deeper path is refused


@dataclass(frozen=True)
class ProxyObservation:
    method: str
    client_authenticated: bool
    upstream_host: str
    upstream_path: str
    forwarded_headers: Mapping[str, str]
    response_data_boundary: str | None
    request_body_bytes: int = 0
    can_read_database: bool = False
    can_write_database: bool = False
    can_read_controller_config: bool = False
    can_access_controller_socket: bool = False


def validate_proxy_observation(observation: ProxyObservation) -> dict[str, object]:
    """Return a stable pass/fail report for one captured proxy exchange."""
    errors: list[str] = []
    if observation.method not in {"GET", "HEAD"}:
        errors.append("method_not_allowed")
    if not observation.client_authenticated:
        errors.append("client_authentication_missing")
    if observation.upstream_host != "127.0.0.1:8765":
        errors.append("upstream_host_mismatch")
    if not _path_is_allowed(observation.upstream_path):
        errors.append("upstream_path_invalid")
    if observation.request_body_bytes != 0:
        errors.append("request_body_not_allowed")
    present = {str(name).lower() for name in observation.forwarded_headers}
    errors.extend(f"header_not_stripped:{name}" for name in sorted(name for name in present if _header_is_forbidden(name)))
    if observation.response_data_boundary != "private-network":
        errors.append("data_boundary_missing")
    if observation.can_read_database or observation.can_write_database:
        errors.append("database_access_granted")
    if observation.can_read_controller_config:
        errors.append("controller_config_access_granted")
    if observation.can_access_controller_socket:
        errors.append("controller_socket_access_granted")
    return {"valid": not errors, "errors": errors}


def fake_proxy_capture(*, method: str, path: str, headers: Mapping[str, str],
                       authenticated: bool, body_bytes: int = 0) -> dict[str, object]:
    """Capture a deterministic proxy decision without opening a socket."""
    if not authenticated:
        return {"status": 401, "forwarded_headers": {}, "response_boundary": None}
    if method not in {"GET", "HEAD"} or body_bytes:
        return {"status": 405, "forwarded_headers": {}, "response_boundary": "private-network"}
    if not _path_is_allowed(path):
        return {"status": 404, "forwarded_headers": {}, "response_boundary": "private-network"}
    forwarded = {name: value for name, value in headers.items() if not _header_is_forbidden(name)}
    return {"status": 200, "upstream_host": "127.0.0.1:8765", "upstream_path": path,
            "forwarded_headers": forwarded, "response_boundary": "private-network",
            "database_access": False, "config_access": False, "socket_access": False}
