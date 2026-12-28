from __future__ import annotations

import json
import subprocess

from .base import ProviderAdapter, ProviderState


class GitHubProvider(ProviderAdapter):
    """GitHub read adapter. Remote writes remain disabled in the initial release."""

    def _api(self, path: str) -> object:
        completed = subprocess.run(["gh", "api", path], text=True, capture_output=True, check=True)
        return json.loads(completed.stdout)

    def get_default_branch_sha(self, repository: str, branch: str) -> str:
        return str(self._api(f"repos/{repository}/git/ref/heads/{branch}")["object"]["sha"])

    def get_branch_sha(self, repository: str, branch: str) -> str | None:
        try:
            return str(self._api(f"repos/{repository}/git/ref/heads/{branch}")["object"]["sha"])
        except subprocess.CalledProcessError:
            return None

    def get_change_request(self, repository: str, reference: str) -> ProviderState:
        data = self._api(f"repos/{repository}/pulls/{reference}")
        return ProviderState(str(data["head"]["sha"]), str(data["html_url"]), ())

