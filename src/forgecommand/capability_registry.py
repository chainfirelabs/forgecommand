"""The capability registry C9 (FC-31.3, D-091): what this deployment can do with what a person attaches or asks for, in one deterministic read.

``GET /api/v1/capabilities/deployment`` merges eight sections.  Every one is worked out from stored settings, the adapter allowlist, the controller's own limits and a lookup of a program on the path;
nothing here calls a model, contacts an address, starts a program or writes a record, so the answer is the same for the same deployment and the same reader.

* ``attachments``: whether this reader can attach files and pictures to Work messages (``work_messages``: ``available``, with ``reason`` in plain words when this reader cannot: credentials
  that cannot ask for work), the types accepted (``attachment_types``: ``documents`` and ``images``) and the limits ``documents`` enforces; the start view's upload is the same upload.
* ``parsers``: whether the text of a PDF (``pdf_text``) and of a word-processor file (``docx``) can be read here, each by a program in a sandbox, and that plain text can (``plain_text``).
* ``image_analysis``: whether an image can be read, by a local route (``local``) or in the cloud (``cloud``: ``locked``, ``off``, ``not_configured``, ``available`` or ``unreadable``), with a sentence in
  plain words when neither is possible (``reason``).  A local route is an allowlisted adapter kind that takes images AND that the allowlist marks ``local: true`` (FC-32.3: an explicit statement in
  ``config/adapters.json``, false unless written; ``offline_capable`` is not used for this).  Cloud reading is never silent: it needs the person's consent for each request, and under the air-gapped lock the only choice is to continue without.
* ``cloud``: the stored settings state (``unreadable``, ``locked``, ``on`` or ``off``).
* ``adapters``: counts of the adapter kinds the allowlist loads (``count``, ``accepting_images``, ``offline_capable``, ``local``).  An administrator or the workstation also gets the kind ids in ``kinds`` (each with whether it
  can take images, whether it can run with no network and whether the allowlist marks it local); every other reader gets ``kinds: null``.  Never a command, path, host, key or version.
* ``skills``: the enabled skills this reader may see (name and where it applies).  A reader who is not an administrator sees none that belong to a project the reader may not read.
* ``tool_connections``: how many connections are configured and how many are enabled; no name, address or credential.
* ``directory_grants`` (FC-32.2): whether a work project's owner can allow agents to read a directory (``available``) and how many folders the host allows for it (``roots_configured``); with none, ``available`` is
  false and ``reason`` says why in plain words.  An administrator or the workstation also gets the folders themselves in ``roots``; every other reader gets ``roots: null``.  Directory grants are read-only and
  only for steps the controller runs in its own sandbox on this machine.

A section whose source cannot be read says ``"available": false`` with a reason, and the others are still answered.  The caller (``IntentService``) decides who may read it and what this reader may see
of a project's own skills.  No model, provider or product name appears here.
"""
from __future__ import annotations

import inspect
import os
import shutil
from typing import Any, Callable, Iterable, Mapping

from . import docx_extract, documents
from .capability_views import clean

SCHEMA_VERSION = "1.0"
MAX_SKILLS = 200
UPLOAD_REFUSED_WORDS = {
    "credentials": "These credentials cannot ask for work, so they cannot attach files. Sign in as a person who can ask for work, or ask an administrator for access that can.",
}
IMAGE_WORDS = {
    "locked": ("No local model here can read images, and the air-gapped lock keeps cloud connections off. Images cannot be read on this deployment: continue without them."),
    "off": ("No local model here can read images, and cloud connections are off. Reading an image in the cloud needs your consent for each request, and an administrator must first turn cloud "
            "connections on. Continue without the image, or ask an administrator."),
    "not_configured": ("No local model here can read images, and cloud connections are on but no cloud route is set up. Reading an image in the cloud would need your consent for each "
                       "request. Continue without the image, or ask an administrator to set up a cloud route."),
    "unreadable": "The settings could not be read, so it is not known whether an image can be read. Try again shortly, or continue without the image.",
}
UNREADABLE_WORDS = "This could not be read just now. Try again shortly."
NO_LOCAL_READER_WORDS = ("No local model is set up to read pictures. A local model reads them only when its endpoint sets accepts_images, the Fleet's picture check passed for it, "
                         "and it is on the planner list and qualified (forgecommand jobs show).")


def _unavailable(reason: str) -> dict[str, Any]:
    return {"available": False, "reason": reason}


def adapter_kinds(loaded: Any) -> list[dict[str, Any]]:
    """The adapter kinds an allowlist loaded, sorted, each as ``{kind, profile_type, accepts_images, offline_capable}``.

    ``accepts_images`` is a property of the kind, never of one stored profile: an agent command-line tool kind that hands pictures over as files (``agent_tools.IMAGE_KINDS``), or an implementation that
    declares ``accepts_images = True`` itself.  ``offline_capable`` is the conformance descriptor's ``supports_offline``.  ``local`` is the allowlist entry's explicit ``local`` flag.  Nothing is started and
    no implementation is called."""
    from .agent_tools import IMAGE_KINDS
    kinds: dict[tuple[str, str], dict[str, Any]] = {}
    for item in getattr(loaded, "loaded", {}).values():
        entry, implementation = item.entry, item.implementation
        declares = inspect.getattr_static(implementation, "accepts_images", False) is True
        offline = getattr(getattr(implementation, "descriptor", None), "supports_offline", False) is True
        key = (entry.profile_type, entry.adapter_kind)
        found = kinds.setdefault(key, {"kind": clean(entry.adapter_kind, 48), "profile_type": clean(entry.profile_type, 16), "accepts_images": False, "offline_capable": False, "local": False})
        found["accepts_images"] = found["accepts_images"] or entry.adapter_kind in IMAGE_KINDS or declares
        found["offline_capable"] = found["offline_capable"] or offline
        found["local"] = found["local"] or getattr(entry, "local", False) is True      # (FC-32.3: only what the allowlist says; nothing is inferred)
    return [kinds[key] for key in sorted(kinds)]


def _attachments(upload_refusal: str | None) -> dict[str, Any]:
    document_types = [*documents.TEXT_TYPES, *documents.PACKAGED_TYPES]
    limits = {"max_file_bytes": documents.MAX_DOCUMENT_BYTES, "max_total_bytes": documents.MAX_REQUEST_BYTES, "max_files": documents.MAX_PER_REQUEST}
    return {"available": True, "work_messages": {"available": True, **limits} if upload_refusal is None else _unavailable(upload_refusal),
            "attachment_types": {"documents": document_types, "images": list(documents.IMAGE_TYPES)},
            "start_view": {"available": True, "image_types": list(documents.IMAGE_TYPES), "document_types": document_types, **limits}}


def _parsers(which: Callable[[str], str | None], isfile: Callable[[str], bool]) -> dict[str, Any]:
    """The PDF reader is the same program in the same sandbox ``documents.extract_pdf_text`` uses; it is "available" only when that function could start it."""
    program = which("pdftotext")
    if program is None or not program.startswith("/usr/"):
        pdf = _unavailable("The pdftotext program is not installed on this machine, so the text of a PDF cannot be read; a PDF is listed by name only.")
    elif not (isfile("/usr/bin/bwrap") and isfile("/usr/bin/prlimit")):
        pdf = _unavailable("The sandbox a PDF must be read in is not installed on this machine, so the text of a PDF cannot be read; a PDF is listed by name only.")
    else:
        pdf = {"available": True}
    if not (isfile(docx_extract.PYTHON) and isfile(docx_extract.BWRAP) and isfile(docx_extract.PRLIMIT)):
        docx = _unavailable("The sandbox a word-processor file must be read in (or the program that reads it) is not installed on this machine, so the text of a .docx cannot be read; a .docx is listed by name only.")
    else:
        docx = {"available": True}
    return {"available": True, "pdf_text": pdf, "docx": docx, "plain_text": {"available": True}}


def _cloud_state(record: Any) -> str:
    state = str(getattr(record, "state", "unreadable"))
    return state if state in {"unreadable", "locked", "on", "off"} else "unreadable"


def _image_analysis(record: Any, kinds: Iterable[Mapping[str, Any]], route_configured: Callable[[], bool], local_readers: Callable[[], Any] | None = None,
                    show_ids: bool = False) -> dict[str, Any]:
    state = _cloud_state(record)
    if local_readers is None:       # (no route knowledge: only what the allowlist says, as before FC-32.4)
        flagged = [item for item in kinds if item["accepts_images"] and item["local"]]
        local = bool(flagged)
        local_shown: dict[str, Any] = {"available": local, "count": len(flagged), "ids": [], "reason": None if local else NO_LOCAL_READER_WORDS}
    else:                           # FC-32.4: the same helper the attachment hold uses: qualified, usable, non-cloud planner routes that read pictures
        found = local_readers()
        local = bool(found.available)
        local_shown = {"available": local, "count": len(found.ids), "ids": [clean(item, 120) for item in found.ids] if show_ids else [], "reason": None if local else clean(found.reason, 400)}
    if state == "locked":
        cloud = "locked"
    elif state == "off":
        cloud = "off"
    elif state == "unreadable":
        cloud = "unreadable"
    else:
        cloud = "available" if route_configured() else "not_configured"
    available = local or cloud == "available"
    return {"available": available, "local": local_shown, "cloud": cloud, "reason": None if available else IMAGE_WORDS[cloud]}


def _enabled(items: Any) -> list[Mapping[str, Any]]:
    return [item for item in items if isinstance(item, Mapping) and isinstance(item.get("id"), str) and item.get("status") == "enabled"] if isinstance(items, list) else []


def _scope_words(scope: Any) -> str:
    text = str(scope or "")
    return f"Limited to the project {clean(text[len('project:'):], 120)}" if text.startswith("project:") else "Available to the whole deployment"


def _readable(scope: Any, can_read: Callable[[str], bool] | None) -> bool:
    """The rule ``IntentService._without_unreadable_projects`` applies: an item of a project is shown only to a reader who may read that project (``None``: no limit, an administrator)."""
    return can_read is None or not (isinstance(scope, str) and scope.startswith("project:")) or can_read(scope[len("project:"):])


def _skills(record: Any, can_read: Callable[[str], bool] | None) -> dict[str, Any]:
    if not getattr(record, "readable", False):
        return _unavailable(UNREADABLE_WORDS)
    rows = [{"id": clean(item["id"], 60), "name": clean(item.get("name"), 80) or clean(item["id"], 60), "scope": clean(item.get("scope"), 220), "description": _scope_words(item.get("scope"))}
            for item in sorted(_enabled(record.skills), key=lambda item: str(item["id"])) if _readable(item.get("scope"), can_read)]
    return {"available": True, "items": rows[:MAX_SKILLS], "truncated": len(rows) > MAX_SKILLS}


def _connections(record: Any, can_read: Callable[[str], bool] | None) -> dict[str, Any]:
    if not getattr(record, "readable", False):
        return _unavailable(UNREADABLE_WORDS)
    items = [item for item in record.mcp_connections if isinstance(item, Mapping) and isinstance(item.get("id"), str) and _readable(item.get("scope"), can_read)] if isinstance(record.mcp_connections, list) else []
    return {"available": True, "configured": len(items), "enabled": sum(1 for item in items if item.get("status") == "enabled")}


DIRECTORY_WORDS = ("No directory can be shared with agents on this installation: the administrator has not allowed any folder for it (directory_grant_roots is empty). "
                   "Agents can read only the project's own working copy. An administrator can allow a folder on the host with: forgecommand setup setting directory_grant_roots --add FOLDER.")


def _directory_grants(roots: Callable[[], Iterable[str]] | None, show_roots: bool) -> dict[str, Any]:
    """Whether directories can be shared, and how many folders the host allows; the folders themselves only for ``show_roots`` (administrators and the workstation)."""
    if roots is None:
        return _unavailable(UNREADABLE_WORDS)
    found = tuple(roots())
    shown: dict[str, Any] = {"available": bool(found), "roots_configured": len(found), "read_only": True, "roots": list(found) if show_roots else None}
    if not found:
        shown["reason"] = DIRECTORY_WORDS
    return shown


FOLDER_WORDS = {
    True: ("No folder is set aside for people to receive work in: the administrator has not allowed any (writable_folders is empty). Nothing can be written to a person's folder. "
           "An administrator can add one on the host with: forgecommand setup setting writable_folders --add FOLDER --account ACCOUNT."),
    False: "No folder has been set aside for you to receive work in. Folders for this are chosen by an administrator on the host, so ask an administrator if you need one.",
}


def _writable_folders(folders: Callable[[], Iterable[Any]] | None, account_id: str | None, show_all: bool, local: bool = False) -> dict[str, Any]:
    """The folders where a person may later receive an approved result (FC-37.13a).  Administrators and the workstation (``show_all``) see every entry with the account it names; any other reader sees the count and
    paths of only the entries that name their own account.  Reading only: nothing here lets anything write."""
    if folders is None:
        return _unavailable(UNREADABLE_WORDS)
    entries = tuple(folders())
    if show_all:
        shown_entries = [{"path": item.path, "account": item.account, "mine": bool(local or (account_id is not None and item.account == account_id))} for item in entries]      # ("mine": the viewer may use it, rule 2)
    else:
        shown_entries = [{"path": item.path} for item in entries if account_id is not None and item.account == account_id]
    shown: dict[str, Any] = {"available": bool(shown_entries), "read_only": True, "folders_configured": len(shown_entries), "folders": shown_entries}
    if not shown_entries:
        shown["reason"] = FOLDER_WORDS[bool(show_all)]
    return shown


def build(*, record: Callable[[], Any], loaded: Callable[[], Any], route_configured: Callable[[], bool], can_read: Callable[[str], bool] | None, show_kinds: bool = False,
          which: Callable[[str], str | None] | None = None, isfile: Callable[[str], bool] | None = None,
          directory_roots: Callable[[], Iterable[str]] | None = None, upload_refusal: str | None = None, local_readers: Callable[[], Any] | None = None,
          writable_folders: Callable[[], Iterable[Any]] | None = None, writable_account: str | None = None, writable_local: bool = False) -> dict[str, Any]:
    """The registry.  ``record`` reads the stored settings, ``loaded`` the allowlisted adapters, ``route_configured`` whether the job lists start with a cloud route, and ``can_read`` says whether a
    reader may read a project (``None`` for an administrator).  ``upload_refusal`` (FC-32.3) is the plain-words reason this reader cannot attach files (``None``: they can).  ``local_readers`` (FC-32.4) gives the qualified local picture readers (``job_routes.LocalPictureReaders``); without it only the allowlist's ``local`` flag is read.  ``writable_folders`` (FC-37.13a) gives the list of folders for receiving work and ``writable_account`` the reader's account id; ``show_kinds`` (administrators and the workstation only) adds the adapter kind ids and shows every writable folder; every other reader gets counts and ``kinds: null``.  Each source is read once; one that fails turns only its own sections into ``available: false``."""
    shown: dict[str, Any] = {"schema_version": SCHEMA_VERSION}
    try:
        settings: Any = record()
    except Exception:       # noqa: BLE001 - settings that cannot be read leave the sections that need them unavailable
        settings = None
    try:
        kinds = adapter_kinds(loaded())
        shown_adapters: dict[str, Any] = {"available": True, "kinds": kinds if show_kinds else None, "count": len(kinds),
                                          "accepting_images": sum(1 for item in kinds if item["accepts_images"]), "offline_capable": sum(1 for item in kinds if item["offline_capable"]),
                                          "local": sum(1 for item in kinds if item["local"])}
    except Exception:       # noqa: BLE001 - an allowlist that cannot be loaded leaves no adapter to name
        kinds, shown_adapters = None, _unavailable(UNREADABLE_WORDS)
    shown["attachments"] = _attachments(upload_refusal)
    try:
        shown["parsers"] = _parsers(which or shutil.which, isfile or os.path.isfile)
    except Exception:       # noqa: BLE001
        shown["parsers"] = _unavailable(UNREADABLE_WORDS)
    try:
        if settings is None or kinds is None:
            raise ValueError("a source of image analysis is unreadable")
        shown["image_analysis"] = _image_analysis(settings, kinds, route_configured, local_readers, show_kinds)
    except Exception:       # noqa: BLE001 - never a guess: unreadable sources mean nothing is claimed
        shown["image_analysis"] = {**_unavailable(IMAGE_WORDS["unreadable"]), "local": {"available": False}, "cloud": "unreadable"}
    shown["cloud"] = {"available": True, "state": _cloud_state(settings)} if settings is not None else {**_unavailable(UNREADABLE_WORDS), "state": "unreadable"}
    shown["adapters"] = shown_adapters
    for name, section in (("skills", _skills), ("tool_connections", _connections)):
        try:
            shown[name] = _unavailable(UNREADABLE_WORDS) if settings is None else section(settings, can_read)
        except Exception:       # noqa: BLE001
            shown[name] = _unavailable(UNREADABLE_WORDS)
    try:
        shown["directory_grants"] = _directory_grants(directory_roots, show_kinds)
    except Exception:       # noqa: BLE001
        shown["directory_grants"] = _unavailable(UNREADABLE_WORDS)
    try:
        shown["writable_folders"] = _writable_folders(writable_folders, writable_account, show_kinds, writable_local)
    except Exception:       # noqa: BLE001 - a list that cannot be read is never guessed
        shown["writable_folders"] = _unavailable(UNREADABLE_WORDS)
    return shown
