from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass(frozen=True)
class ProviderState:
    branch_sha: str | None
    change_request: str | None
    checks: tuple[tuple[str, str], ...]


class ProviderAdapter(ABC):
    def __init__(self, credential_profile: str, *, shadow: bool = True):
        self.credential_profile = credential_profile
        self.shadow = shadow

    @abstractmethod
    def get_default_branch_sha(self, repository: str, branch: str) -> str:
        raise NotImplementedError

    @abstractmethod
    def get_branch_sha(self, repository: str, branch: str) -> str | None:
        raise NotImplementedError

    def push_branch(self, repository: str, branch: str, expected_old_sha: str | None, new_sha: str) -> None:
        if self.shadow:
            raise PermissionError("remote mutation is disabled in SHADOW mode")
        raise NotImplementedError

    def create_change_request(self, repository: str, branch: str, base: str, title: str) -> str:
        if self.shadow:
            raise PermissionError("remote mutation is disabled in SHADOW mode")
        raise NotImplementedError

    @abstractmethod
    def get_change_request(self, repository: str, reference: str) -> ProviderState:
        raise NotImplementedError

    def merge_change_request(self, repository: str, reference: str, expected_sha: str) -> None:
        if self.shadow:
            raise PermissionError("remote mutation is disabled in SHADOW mode")
        raise NotImplementedError

