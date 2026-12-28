"""The two refusals every admin change uses (kept apart so that the admin page's sections can raise them without importing the page's engine)."""
from __future__ import annotations

from .errors import ConductorError


class AdminError(ConductorError):
    """A plain refusal of an admin request; nothing was changed."""


class AdminInvalid(AdminError):
    """The request itself is malformed (the pipeline reports it as an invalid intent)."""
