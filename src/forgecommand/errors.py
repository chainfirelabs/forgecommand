class ConductorError(Exception):
    """Base class for safe, operator-facing failures."""


class ConfigurationError(ConductorError):
    pass


class ConfirmationRequired(ConfigurationError):
    """A digest-bound plan must be reviewed and confirmed first; nothing was changed (CLI exit code 4)."""


class FleetIdTaken(ConfigurationError):
    """A different Fleet manifest was imported under the id of the ACTIVE Fleet (D-016); nothing was recorded."""

    code = "FLEET_ID_TAKEN"

    def __init__(self, message: str, *, fleet_id: str, suggested_id: str):
        super().__init__(message)
        self.fleet_id, self.suggested_id = fleet_id, suggested_id


class StateTransitionError(ConductorError):
    pass


class PacketValidationError(ConductorError):
    pass


class AttemptLimitReached(ConductorError):
    """A new attempt was refused because the step already used all its allowed attempts (FC-P6-03): the controller records one final decision and a person decides."""


class PolicyBlocked(ConductorError):
    pass


class PlanDefect(PolicyBlocked):
    """A confirmed plan asks for something the sandbox policy refuses: a check it cannot run, or a scope dispatch cannot use (Stage 16g).

    ``kind`` is ``check`` or ``scope``; ``command`` is the exact refused check (bounded) when there is one."""

    def __init__(self, message: str, *, kind: str = "check", command: str | None = None):
        super().__init__(message)
        self.kind = kind
        self.command = command


class RuntimeUnavailable(ConductorError):
    pass


class RemoteDivergence(ConductorError):
    pass


class ValidationFailure(ConductorError):
    """Immutable input or result evidence failed structural validation."""


class WriteScopeViolation(ConductorError):
    """A candidate changed a path outside its controller-approved scope."""


class DeterministicCheckFailure(ConductorError):
    """A controller-run deterministic check returned a failure."""


class CheckTimedOut(DeterministicCheckFailure):
    """A controller-run check exceeded its time limit (classified as a timeout, not a controller malfunction)."""


class StaleBaseFailure(ConductorError):
    """Persisted Git state no longer matches the expected integration base."""


class MergeConflict(ConductorError):
    """A candidate could not be integrated without a textual or tree conflict."""


class IntegrationHeadMoved(ConductorError):
    """The repository's default branch moved while the joining checks ran, so their result is for a head that is no longer current (ECO-D-071 S4)."""

    def __init__(self, new_head: str) -> None:
        super().__init__("the main branch moved during the joining checks; they run again on the new main branch")
        self.new_head = new_head
