from __future__ import annotations

import json
import shutil
import subprocess
import urllib.error
import urllib.request
from urllib.parse import urlsplit

from .inference_policy import InferenceNetworkPolicy, api_root, checked_opener, direct_opener, is_loopback_host


def _models_url(base_url: str) -> str:
    # A declared URL may already end in /v1 (the usual OpenAI-compatible form); never ask for /v1/v1/models.
    return api_root(base_url) + "/v1/models"


def endpoint_healthy(
    base_url: str, timeout: float = 2.0, expected_model_id: str | None = None, policy: InferenceNetworkPolicy | None = None,
) -> bool:
    try:
        # Loopback keeps the unchanged call.  Off loopback the request is made only under the declared policy, to a checked address,
        # without a proxy or redirect (D-021); with no policy a non-loopback URL is unhealthy rather than fetched.
        if is_loopback_host(urlsplit(base_url).hostname):
            opened = direct_opener().open(_models_url(base_url), timeout=timeout)
        elif policy is None:
            return False
        else:
            opened = checked_opener(policy).open(_models_url(base_url), timeout=timeout)
        with opened as response:
            if response.status != 200:
                return False
            if expected_model_id is None:
                return True
            body = json.loads(response.read().decode("utf-8"))
            models = body.get("data") if isinstance(body, dict) else None
            if not isinstance(models, list):
                return False
            return expected_model_id in {
                item.get("id") for item in models if isinstance(item, dict)
            }
    except (OSError, UnicodeDecodeError, ValueError, urllib.error.URLError):
        return False


def netbird_available() -> bool:
    executable = shutil.which("netbird")
    if executable is None:
        return False
    try:
        completed = subprocess.run(
            [executable, "status", "--json"], text=True, capture_output=True, timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    if completed.returncode != 0:
        return False
    try:
        body = json.loads(completed.stdout)
    except (TypeError, ValueError):
        return False

    def connected(value: object) -> bool:
        if isinstance(value, dict):
            for key, item in value.items():
                normalized = "".join(character for character in str(key).lower() if character.isalnum())
                if normalized == "managementstate" and str(item).lower() == "connected":
                    return True
                if normalized == "management" and isinstance(item, dict) and item.get("connected") is True:
                    return True
                if connected(item):
                    return True
        elif isinstance(value, list):
            return any(connected(item) for item in value)
        return False

    return connected(body)
