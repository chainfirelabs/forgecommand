from __future__ import annotations

import json
import subprocess
from urllib.parse import quote

from .base import ProviderAdapter, ProviderState


class GitLabProvider(ProviderAdapter):
    """GitLab read adapter. Remote writes remain disabled in the initial release."""

    def _api(self, path: str) -> object:
        completed = subprocess.run(["glab", "api", path], text=True, capture_output=True, check=True)
        return json.loads(completed.stdout)

    def get_default_branch_sha(self, repository: str, branch: str) -> str:
        project = quote(repository, safe="")
        return str(self._api(f"projects/{project}/repository/branches/{quote(branch, safe='')}")["commit"]["id"])

    def get_branch_sha(self, repository: str, branch: str) -> str | None:
        try:
            return self.get_default_branch_sha(repository, branch)
        except subprocess.CalledProcessError:
            return None

    def get_change_request(self, repository: str, reference: str) -> ProviderState:
        project = quote(repository, safe="")
        data = self._api(f"projects/{project}/merge_requests/{reference}")
        return ProviderState(str(data["sha"]), str(data["web_url"]), ())

