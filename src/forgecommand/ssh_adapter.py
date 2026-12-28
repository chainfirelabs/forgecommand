"""The SSH adapter: a step on an SSH machine (Stage 18c, D-037, D-046).

It is a thin router between the Kubernetes adapter and the pull adapter (``Kube -> Ssh -> Pull``).  A step on an SSH machine is exactly the pull adapter's step - the packet, the base commit's
bundle and the documents are staged as rows and files, the job is offered, and the worker picks it up over its session - so this adapter changes only what an SSH machine's *session* makes
different:

* nothing is started on a machine that has no open session, or whose newest configuration has not passed its check and its test job (the plain reason is the error);
* reachability is ready only while a session is open (the pull adapter judges by the last contact, which stays fresh for three minutes after a session drops).

Every other machine, and every other call, is the pull adapter's, unchanged.
"""
from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Callable, Mapping

from .errors import ConductorError
from .machines import ReadinessObservation
from .ssh_machines import SshStore
from .ssh_sessions import session_is_live


class SshAdapter:
    """The router.  ``pull`` is the PullAdapter; every attribute this class does not define is the pull adapter's."""

    def __init__(self, pull: Any, *, store: SshStore, clock: Callable[[], datetime] | None = None) -> None:
        self.pull = pull
        self.store = store
        self._ssh_clock = clock or (lambda: datetime.now(UTC))

    def __getattr__(self, name: str) -> Any:
        if name == "pull" or name.startswith("__"):
            raise AttributeError(name)
        return getattr(self.pull, name)

    def is_ssh(self, machine_id: str) -> bool:
        return self.store.is_ssh(machine_id)

    def session_open(self, machine_id: str) -> bool:
        return session_is_live(self.pull.db, machine_id, now=self._ssh_clock())

    def prepare_inputs(self, machine_id: str, *, packet: Mapping[str, Any], capability: Mapping[str, Any]) -> dict[str, Any]:
        if not self.is_ssh(machine_id):
            return self.pull.prepare_inputs(machine_id, packet=packet, capability=capability)
        standing = self.store.standing(machine_id)
        if not standing["ready"]:
            raise ConductorError(f"SSH machine {machine_id} is not ready to run steps: " + "; ".join(standing["reasons"]) + ". Nothing was started.")
        if not self.session_open(machine_id):
            raise ConductorError(f"The controller has no open SSH session to {machine_id} right now, so the step was not started there. The session reconnects by itself; see where it stands: "
                                 f"forgecommand ssh-machine show --machine-id {machine_id}. Nothing was started.")
        return self.pull.prepare_inputs(machine_id, packet=packet, capability=capability)

    def readiness(self, machine_id: str) -> tuple[ReadinessObservation, ...]:
        observations = self.pull.readiness(machine_id)
        if not self.is_ssh(machine_id) or self.session_open(machine_id):
            return observations
        return tuple(ReadinessObservation(item.category, "NOT_READY", {**dict(item.evidence), "session": "no SSH session is open"}) if item.category == "REACHABILITY" else item
                     for item in observations)
