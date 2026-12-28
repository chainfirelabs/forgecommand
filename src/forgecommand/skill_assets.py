"""The controller's own verified copy of an approved skill script (FC-23.1, D-070).

This module is the controller's, not the agent runtime's: the runtime modules never import the skill store (a structural rule the tests keep), so the supervisor is handed a ``SkillAssetSource`` built
here and the command mediator only calls it.

An approved skill command never runs the file in the working copy: that file is placed for the agent to read, and an agent that could edit it would otherwise be editing what runs.  Instead,
before each run, the controller reads the script from the skill store (every digest in the package checked), compares its digest with the one frozen into the attempt's packet, writes it to a
private temporary file (mode 0400, in a directory only the controller's user can enter, under the attempt's runtime directory) and binds that file read-only at a fixed path inside the command
sandbox (``/opt/skill-assets/<skill id>/<script>``).  The command sandbox is otherwise exactly the one every other worker command gets.  The temporary file is removed when the command ends,
whatever the outcome, and a directory that is left behind goes with the attempt's runtime directory.

Everything here fails closed with a plain reason: a store that cannot be read, a package that is missing or damaged, a script that is not the approved one, or a scratch folder that is not private
refuses the command and nothing runs.  This module never executes, imports or compiles a script.
"""
from __future__ import annotations

import hashlib
import os
import stat
import uuid
from pathlib import Path
from typing import Any

from . import skill_commands
from .skill_command_rules import discard  # noqa: F401 - re-exported
from .errors import PolicyBlocked
from .skill_store import SkillStore, SkillStoreRefused

SCRATCH_NAME = "skill-assets"
_MISSING = "The controller's stored copy of this skill script is missing or damaged, so the command was not run."
_CHANGED = "The controller's stored copy of this skill script is not the script that was approved, so the command was not run. An administrator must approve the current script again."


class SkillAssetSource:
    """Reads an approved script from the skill store and hands out the temporary file the sandbox binds."""

    def __init__(self, store_root: str | Path, scratch: str | Path, database: Any | None = None, *, frozen_only: bool = False) -> None:
        self._store = SkillStore(store_root)
        self._scratch = Path(scratch)
        self._database = database      # the controller's database: the CURRENT settings narrow what the frozen packet allows (production always passes it)
        self._frozen_only = frozen_only      # an explicit opt-out that only tests use: with no database and this set, only the frozen packet decides; with no database and not set, every command is refused
    def still_approved(self, spec: Any) -> None:
        """Revocation takes effect at once: the approval the command was frozen with must still be in the current stored settings, for the same package, and its skill must still be registered with
        that package.  The frozen packet decides what may be asked for; the current settings can only narrow that, never widen it.  Raises ``PolicyBlocked`` (fail closed when the settings cannot be read)."""
        if self._database is None:
            if self._frozen_only:
                return
            raise PolicyBlocked("The controller was not given its settings, so it could not confirm that this skill command is still approved, and the command was not run.")
        from .settings_store import SettingsStore
        try:
            record = SettingsStore(self._database).current()
        except Exception:  # noqa: BLE001 - whatever went wrong, the settings could not be read
            record = None
        if record is None or not record.readable:
            raise PolicyBlocked("The controller could not read its current settings, so it could not confirm that this skill command is still approved, and the command was not run.")
        entry = next((item for item in record.command_approvals if item.get("id") == spec.approval), None)
        skill = next((item for item in record.skills if item.get("id") == spec.skill), None)
        if entry is None or entry.get("package_digest") != spec.package_digest or entry.get("skill") != spec.skill:
            raise PolicyBlocked("This skill command is no longer approved (an administrator revoked the approval), so the command was not run.")
        if skill is None or skill.get("digest") != spec.package_digest:
            raise PolicyBlocked("The skill is no longer registered with the package this command was approved for, so the command was not run.")

    @property
    def scratch(self) -> Path:
        return self._scratch

    def read_verified(self, spec: Any) -> bytes:
        """The script's bytes from the skill store, only if its digest is the one that was approved and frozen (``spec.asset_digest``).  Raises ``PolicyBlocked`` with a plain reason otherwise."""
        try:
            files = self._store.read_package(str(spec.package_digest))
        except SkillStoreRefused:
            raise PolicyBlocked(_MISSING) from None
        except OSError:
            raise PolicyBlocked(_MISSING) from None
        data = files.get(str(spec.asset))
        if data is None:
            raise PolicyBlocked(_MISSING)
        if hashlib.sha256(data).hexdigest() != str(spec.asset_digest):
            raise PolicyBlocked(_CHANGED)
        return data

    def check(self, spec: Any) -> None:
        """Refuse a command that is no longer approved, or whose stored script is not the approved one (used when the request is judged, so the refusal is a persisted denial and nothing is prepared)."""
        self.still_approved(spec)
        self.read_verified(spec)

    def _private_scratch(self) -> Path:
        path = self._scratch
        try:
            os.makedirs(path, mode=0o700, exist_ok=True)
            details = os.lstat(path)
        except OSError:
            raise PolicyBlocked("The controller's scratch folder for skill scripts could not be made, so the command was not run.") from None
        if not stat.S_ISDIR(details.st_mode) or details.st_uid != os.geteuid() or details.st_mode & 0o077:
            raise PolicyBlocked("The controller's scratch folder for skill scripts is not a private folder of the controller's user, so the command was not run.")
        return path

    def materialize(self, spec: Any) -> Path:
        """Write the verified script to a new private file (0400, never a link) and return its path.  The caller removes it when the command ends (``BubblewrapCommand.cleanup``)."""
        self.still_approved(spec)
        data = self.read_verified(spec)
        path = self._private_scratch() / f"{uuid.uuid4().hex}.py"
        try:
            descriptor = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o400)
        except OSError:
            raise PolicyBlocked("The verified copy of the skill script could not be written, so the command was not run.") from None
        try:
            try:
                offset = 0
                while offset < len(data):
                    offset += os.write(descriptor, data[offset:])
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
        except OSError:
            discard((str(path),))
            raise PolicyBlocked("The verified copy of the skill script could not be written, so the command was not run.") from None
        return path

    @staticmethod
    def sandbox_path(spec: Any) -> str:
        return skill_commands.sandbox_path(str(spec.skill), str(spec.asset))

