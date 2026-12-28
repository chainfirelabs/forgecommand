"""FC-PX-7 W1: two operations that were command-line only are admin intents with a preview and an apply (ECO-D-073).

``admin.runners.clean`` (target ``runners``) is ``forgecommand runners clean``: the preview is its dry run, the apply is the sweep, and each removal re-proves that no process uses the folder.
``admin.work_projects.backfill_group_links`` (target ``work_projects``) is ``forgecommand work-projects backfill-group-links``: the preview is its dry run, the apply marks links and never unlinks.
Neither takes a field from the browser (no path, no destination); both are admin-session intents without a step-up (neither moves a repository or deletes anything that is not provably gone).
The preview's facts (the runner folders that would go, the links that would be marked) are bound into the precondition digest the page sends back, so a change in between is refused as stale.
"""
from __future__ import annotations

import logging
import re
from typing import Any

from . import __version__, runner_cleanup
from .admin_errors import AdminError, AdminInvalid
from .errors import ConductorError

RUNNERS_INTENT = "admin.runners.clean"
BACKFILL_INTENT = "admin.work_projects.backfill_group_links"
LOG = logging.getLogger(__name__)
NOTICE_INTENT = "admin.project_adds.acknowledge_notice"      # PX1h-2c: noun group "project_adds" (the journal table), verb "acknowledge_notice" (the function it calls); target is the add id
MAINTENANCE_INTENTS = (RUNNERS_INTENT, BACKFILL_INTENT, NOTICE_INTENT)
_ADD_ID = re.compile(r"pa-[0-9a-f]{24}|cw-[0-9]{1,12}")      # an add's id, or the id of a member's cloud-wish notice (ECO-D-616)
NOT_RUNNING = "The controller is not running in this process, so this cannot be done from here. Nothing was changed."
_LISTED = 12


def _plural(count: int, one: str, many: str) -> str:
    return f"{count} {one if count == 1 else many}"


class AdminMaintenanceSections:
    """Mixed into ``AdminService``; expects ``self._certificate_settings`` (the running controller's settings), ``self.db`` and ``self._clock``."""

    db: Any
    _clock: Any

    def _certificate_settings(self) -> Any:      # (AdminMachineSections', which comes first in the order of bases, is used)
        raise NotImplementedError

    def maintenance_intents(self, intent_class: Any) -> list[Any]:
        return [intent_class(RUNNERS_INTENT, self._v_runners, self._f_runners, self._p_runners, self._x_runners),
                intent_class(BACKFILL_INTENT, self._v_backfill, self._f_backfill, self._p_backfill, self._x_backfill),
                intent_class(NOTICE_INTENT, self._v_notice, self._f_notice, self._p_notice, self._x_notice)]

    # ------------------------------------------------------------------------------------------------- shared
    @staticmethod
    def _v_nothing(target: str, wanted: str, params: dict[str, Any]) -> None:
        if target != wanted:
            raise AdminInvalid(f"The target of this change is {wanted!r}.")
        extra = sorted(set(params) - {"actor"})
        if extra:
            raise AdminInvalid(f"params has unsupported field(s): {', '.join(extra)}. This change takes none: the controller decides what to clean, and no path or destination is accepted from the browser.")

    # ------------------------------------------------------------------------------------------------- runners clean
    def _v_runners(self, target: str, params: dict[str, Any]) -> None:
        self._v_nothing(target, "runners", params)

    def _sweep(self, *, dry_run: bool) -> tuple[Any | None, str | None]:
        settings = self._certificate_settings()
        if settings is None:
            return None, NOT_RUNNING
        try:
            return runner_cleanup.sweep_runner_directories(settings, dry_run=dry_run), None
        except (ConductorError, OSError, ValueError) as exc:
            return None, f"The runner folders could not be checked ({type(exc).__name__}: {str(exc)[:300]}). Nothing was changed."

    def _f_runners(self, target: str, params: dict[str, Any]) -> dict[str, Any]:  # noqa: ARG002 - the admin intent interface's signature
        """The runner folders a sweep would remove, by name (never raises): a change in between makes the preview stale."""
        report, problem = self._sweep(dry_run=True)
        if report is None:
            return {"problem": problem}
        return {"would_remove": sorted(str(item["runner_id"]) for item in report.removed)}

    def _p_runners(self, target: str, params: dict[str, Any], _principal: Any) -> dict[str, Any]:  # noqa: ARG002 - the admin intent interface's signature
        from .admin_machines import _view
        title, confirm = "Clean up finished worker folders", "Clean up"
        report, problem = self._sweep(dry_run=True)
        if report is None:
            return _view(title, [], blocked=problem, confirm=confirm)
        names = [str(item["runner_id"]) for item in report.removed]
        if not names:
            changes = ["Nothing would be removed: no worker folder is provably finished."]
        else:
            freed = report.bytes_freed
            changes = [f"{_plural(len(names), 'worker folder', 'worker folders')} of finished workers would be removed ({freed} bytes). Each one is checked again just before it is removed, and kept if anything still uses it.",
                       *[f"Would remove: {name}" for name in names[:_LISTED]]]
            if len(names) > _LISTED:
                changes.append(f"... and {len(names) - _LISTED} more.")
        warnings = []
        if report.kept:
            warnings.append(f"{_plural(len(report.kept), 'folder is', 'folders are')} kept because a worker may still use it or its worker could not be proved gone. They are left alone.")
        return _view(title, changes, warnings=warnings, confirm=confirm)

    def _x_runners(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:  # noqa: ARG002 - the admin intent interface's signature
        report, problem = self._sweep(dry_run=False)
        if report is None:
            raise AdminError(str(problem))
        removed = [str(item["runner_id"]) for item in report.removed]
        kept = [str(item["runner_id"]) for item in report.kept]
        audit_problem: str | None = None
        try:
            with self.db.transaction() as connection:
                self.db.audit(connection, actor=principal.principal_id, event_type="RUNNER_FOLDERS_CLEANED", reason="worker folders of finished workers were removed on the Admin page", controller_version=__version__,
                              policy_version="admin-1", details={"removed_count": len(removed), "kept_count": len(kept), "removed": removed[:100], "kept": kept[:100], "bytes_freed": report.bytes_freed},
                              correlation={"outcome_class": "SUCCEEDED"})
        except Exception as exc:  # noqa: BLE001 - the sweep is done and cannot be undone: keep its outcome and say plainly that the record is missing
            audit_problem = type(exc).__name__
            LOG.warning("runner folders were cleaned (%d removed, %d kept) but the audit record could not be written: %s", len(removed), len(kept), audit_problem)
        words = (f"Removed {_plural(len(removed), 'worker folder', 'worker folders')} of finished workers." if removed else "Nothing was removed: no worker folder was provably finished.")
        if kept:
            words += f" {_plural(len(kept), 'folder was', 'folders were')} kept."
        if audit_problem is not None:
            words += (f" The controller could not write its audit record of this clean-up ({audit_problem}), so the activity history will not show it. "
                      "What was removed stays removed. Check the controller's database with: forgecommand doctor")
        return {"words": words, "removed_count": len(removed), "kept_count": len(kept), "bytes_freed": report.bytes_freed, "removed": removed[:100], "kept": kept[:100],
                "audit_recorded": audit_problem is None}

    # ------------------------------------------------------------------------------------------------- work-projects backfill-group-links
    def _v_backfill(self, target: str, params: dict[str, Any]) -> None:
        self._v_nothing(target, "work_projects", params)

    def _backfill(self, *, apply: bool, actor: str) -> tuple[dict[str, Any] | None, str | None]:
        settings = self._certificate_settings()
        if settings is None:
            return None, NOT_RUNNING
        from .projects import WorkProjects
        from .request_flow import RequestFlow, requests_root
        directory = requests_root(settings)

        def request_record(request_id: str) -> dict[str, Any] | None:      # (the request files, read the way the projector reads them; one that cannot be read is None)
            try:
                return RequestFlow._read(directory / f"{request_id}.json")  # noqa: SLF001 - reads the request file the way the projector does
            except ConductorError:
                return None
        try:
            return WorkProjects(self.db, clock=self._clock).backfill_group_links(actor=actor, apply=apply, requests=request_record), None
        except (ConductorError, OSError, ValueError) as exc:
            return None, f"The projects could not be checked ({type(exc).__name__}: {str(exc)[:300]}). Nothing was changed."

    def _f_backfill(self, target: str, params: dict[str, Any]) -> dict[str, Any]:  # noqa: ARG002 - the admin intent interface's signature
        result, problem = self._backfill(apply=False, actor="admin-preview")
        if result is None:
            return {"problem": problem}
        return {"would_mark": sorted((item["work_project_id"], list(item["mark"])) for item in result["projects"] if item["mark"])}

    def _p_backfill(self, target: str, params: dict[str, Any], _principal: Any) -> dict[str, Any]:  # noqa: ARG002 - the admin intent interface's signature
        from .admin_machines import _view
        title, confirm = "Let older group projects follow their group", "Mark the links"
        result, problem = self._backfill(apply=False, actor="admin-preview")
        if result is None:
            return _view(title, [], blocked=problem, confirm=confirm)
        totals = result["totals"]
        marking = [item for item in result["projects"] if item["mark"]]
        if not marking:
            changes = ["Nothing would change: no project from before the group-follow feature needs its links marked."]
        else:
            one = totals["would_mark"] == 1
            changes = [f"{_plural(totals['would_mark'], 'project', 'projects')} would have {'its' if one else 'their'} links to {'the' if one else 'their'} group's repositories marked as the group's own, so "
                       f"{'it follows its group' if one else 'they follow their groups'} from now on. Nothing is unlinked.",
                       *[f"Project {item['work_project_id']}: {', '.join(item['mark'])}" for item in marking[:_LISTED]]]
            if len(marking) > _LISTED:
                changes.append(f"... and {len(marking) - _LISTED} more.")
        warnings = []
        if totals["skipped"]:
            warnings.append(f"{_plural(totals['skipped'], 'project is', 'projects are')} left alone because {'it' if totals['skipped'] == 1 else 'they'} cannot be judged safely (for example {'its group was' if totals['skipped'] == 1 else 'their groups were'} made again). Link {'it' if totals['skipped'] == 1 else 'them'} by hand if needed.")
        return _view(title, changes, warnings=warnings, confirm=confirm)

    def _x_backfill(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:  # noqa: ARG002 - the admin intent interface's signature
        result, problem = self._backfill(apply=True, actor=principal.principal_id)
        if result is None:
            raise AdminError(str(problem))
        totals = result["totals"]
        marked = int(totals.get("marked", 0))
        words = f"Marked the links of {_plural(marked, 'project', 'projects')}. Nothing was unlinked." if marked else "Nothing was changed: no project needed its links marked."
        return {"words": words, "marked": marked, "skipped": int(totals["skipped"]), "already_following": int(totals["already_following"]),
                "projects": [{"work_project_id": item["work_project_id"], "marked": list(item["mark"]), "applied": bool(item.get("applied"))} for item in result["projects"] if item["mark"]][:100]}

    # ------------------------------------------------------------------------------------------------- project-add notices (PX1h-2c)
    def _v_notice(self, target: str, params: dict[str, Any]) -> None:
        if not _ADD_ID.fullmatch(target):
            raise AdminInvalid("The target is the add's id from the notice (it looks like pa-0123456789abcdef01234567).")
        extra = sorted(set(params) - {"actor"})
        if extra:
            raise AdminInvalid(f"params has unsupported field(s): {', '.join(extra)}. Acknowledging a notice takes none.")

    def _waiting(self, target: str) -> dict[str, Any] | None:
        from . import project_adds
        return next((item for item in project_adds.waiting_notices(self.db) + project_adds.waiting_cloud_wishes(self.db) if item["add_id"] == target), None)

    def _f_notice(self, target: str, params: dict[str, Any]) -> dict[str, Any]:  # noqa: ARG002 - the admin intent interface's signature
        return {"add_id": target, "waiting": self._waiting(target) is not None}

    def _p_notice(self, target: str, params: dict[str, Any], _principal: Any) -> dict[str, Any]:  # noqa: ARG002 - the admin intent interface's signature
        from .admin_machines import _view
        title, confirm = "Acknowledge a project-add notice", "Acknowledge"
        waiting = self._waiting(target)
        if waiting is None:
            return _view(title, [], blocked="There is no notice waiting for that add: it was already acknowledged, or it never had one. Nothing would change.", confirm=confirm)
        if waiting.get("kind") == "cloud_wish":
            return _view("Dismiss a cloud access request", [f"The request for cloud access for {waiting['repository_id']} is closed. Nothing is granted. The project keeps working on this machine only."], confirm="Dismiss")
        return _view(title, [f"The notice about the add of {waiting['repository_id']} leaves the Status page. The notice's text stays in the record. Nothing on disk is touched; check the folder it names first."], confirm=confirm)

    def _x_notice(self, principal: Any, target: str, params: dict[str, Any]) -> dict[str, Any]:  # noqa: ARG002 - the admin intent interface's signature
        from . import project_adds
        if not project_adds.acknowledge_notice(self.db, target, actor=principal.principal_id, controller_version=__version__, policy_version="admin-1"):
            raise AdminError("There is no notice waiting for that add: it was already acknowledged, or it never had one. Nothing was changed.")
        if target.startswith("cw-"):
            return {"words": "The request was dismissed. Nothing was granted.", "add_id": target}
        return {"words": "The notice was acknowledged and leaves the Status page.", "add_id": target}
