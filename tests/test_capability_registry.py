"""FC-31.3 (D-091), slice A: the capability registry C9, ``GET /api/v1/capabilities/deployment``.

* Each section: attachments, parsers, image analysis, cloud, adapters, skills and tool connections, worked out without a model call, a network probe or a write.
* The cloud choices of image analysis (locked, off, not configured, available) and the sentence in plain words when neither a local nor a cloud reader exists.
* An adapter kind with and without image input; the PDF program present and absent.
* The skills and connections a reader who is not an administrator may see; an unreadable source degrades only its own sections.
* Who may ask: signed in only, no query option, a blocked viewer and a hub token refused, nothing written, and no model, provider, host or path in the answer.
"""
from __future__ import annotations

import json
import re
import sqlite3
import unittest
from contextlib import closing
from types import SimpleNamespace
from unittest.mock import patch

from forgecommand import capability_registry as registry
from forgecommand import documents
from forgecommand.settings_store import CONNECTIONS, LOCK, MCP_CONNECTIONS, SKILLS_REGISTRY, SettingsRecord, defaults, unreadable_record
from tests import fast_fixtures
from tests.intent_world import REPOSITORY
from tests.test_registry_rights import RightsWorld
from tests.test_settings_cli import SECOND


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def settings(*, lock: bool = False, connections: str = "off", skills: list | None = None, tools: list | None = None) -> SettingsRecord:
    values = defaults()
    values.update({LOCK: lock, CONNECTIONS: connections, SKILLS_REGISTRY: skills or [], MCP_CONNECTIONS: tools or []})
    return SettingsRecord(1, values, "digest", "2026-10-27T00:00:00+00:00", "test", "fixture")


def kind(name: str, *, images: bool = False, offline: bool = False, profile: str = "assistant", implementation: object | None = None, local: bool = False) -> SimpleNamespace:
    """One loaded allowlist entry, as ``adapter_allowlist.LoadedImplementation`` carries it (``local`` is the allowlist's explicit flag, FC-32.3)."""
    entry = SimpleNamespace(adapter_kind=name, profile_type=profile, implementation_id=f"{name}-v1", local=local)
    impl = implementation if implementation is not None else type("Impl", (), {"descriptor": SimpleNamespace(supports_offline=offline), "accepts_images": images})
    return SimpleNamespace(entry=entry, implementation=impl)


def loaded(*items: SimpleNamespace) -> SimpleNamespace:
    return SimpleNamespace(loaded={f"{item.entry.adapter_kind}-v1": item for item in items})


def registry_for(record: SettingsRecord | None = None, adapters: SimpleNamespace | None = None, *, route: bool = False, can_read=None, show_kinds: bool = True, which=lambda name: "/usr/bin/pdftotext",
                 isfile=lambda path: True) -> dict:
    def read_record() -> SettingsRecord:
        if record is None:
            raise RuntimeError("settings cannot be read")
        return record
    return registry.build(record=read_record, loaded=lambda: adapters if adapters is not None else loaded(), route_configured=lambda: route, can_read=can_read, show_kinds=show_kinds, which=which, isfile=isfile)


class SectionTests(unittest.TestCase):
    def test_every_section_is_present_and_the_answer_is_the_same_each_time(self) -> None:
        first = registry_for(settings())
        self.assertEqual({"schema_version", "attachments", "parsers", "image_analysis", "cloud", "adapters", "skills", "tool_connections", "directory_grants", "writable_folders"}, set(first))
        self.assertEqual(first, registry_for(settings()))

    def test_attachments_say_whether_work_messages_take_files_and_what_is_accepted(self) -> None:
        shown = registry_for(settings())["attachments"]
        self.assertEqual({"available": True, "max_file_bytes": documents.MAX_DOCUMENT_BYTES, "max_total_bytes": documents.MAX_REQUEST_BYTES, "max_files": documents.MAX_PER_REQUEST}, shown["work_messages"])
        self.assertEqual({"documents": [*documents.TEXT_TYPES, *documents.PACKAGED_TYPES], "images": list(documents.IMAGE_TYPES)}, shown["attachment_types"])
        refused = registry.build(record=lambda: settings(), loaded=lambda: loaded(), route_configured=lambda: False, can_read=None, upload_refusal="These credentials cannot ask for work.")["attachments"]
        self.assertEqual({"available": False, "reason": "These credentials cannot ask for work."}, refused["work_messages"])
        start = shown["start_view"]
        self.assertTrue(start["available"])
        self.assertEqual(list(documents.IMAGE_TYPES), start["image_types"])
        self.assertIn("application/pdf", start["document_types"])
        self.assertIn(documents.DOCX_TYPE, start["document_types"])
        self.assertEqual((documents.MAX_DOCUMENT_BYTES, documents.MAX_REQUEST_BYTES, documents.MAX_PER_REQUEST), (start["max_file_bytes"], start["max_total_bytes"], start["max_files"]))

    def test_the_pdf_reader_is_available_only_when_the_program_and_its_sandbox_are(self) -> None:
        present = registry_for(settings(), which=lambda name: "/usr/bin/pdftotext", isfile=lambda path: True)["parsers"]
        self.assertEqual(({"available": True}, {"available": True}), (present["pdf_text"], present["plain_text"]))
        asked: list[str] = []
        absent = registry_for(settings(), which=lambda name: asked.append(name))["parsers"]
        self.assertEqual(["pdftotext"], asked)
        self.assertFalse(absent["pdf_text"]["available"])
        self.assertIn("pdftotext program is not installed", absent["pdf_text"]["reason"])
        self.assertTrue(absent["plain_text"]["available"])
        elsewhere = registry_for(settings(), which=lambda name: "/opt/tools/pdftotext")["parsers"]
        self.assertFalse(elsewhere["pdf_text"]["available"])
        no_sandbox = registry_for(settings(), which=lambda name: "/usr/bin/pdftotext", isfile=lambda path: not path.endswith("bwrap"))["parsers"]
        self.assertIn("sandbox", no_sandbox["pdf_text"]["reason"])

    def test_the_cloud_section_is_the_settings_state(self) -> None:
        for expected, record in (("locked", settings(lock=True, connections="on")), ("on", settings(connections="on")), ("off", settings()), ("unreadable", unreadable_record("damaged"))):
            with self.subTest(expected=expected):
                self.assertEqual(expected, registry_for(record)["cloud"]["state"])

    def test_adapters_name_kinds_only_with_their_image_and_offline_properties(self) -> None:
        adapters = loaded(kind("example-tool", images=False), kind("example-local", images=True, offline=True, local=True), kind("example-runtime", profile="runtime", offline=True))
        shown = registry_for(settings(), adapters)["adapters"]
        self.assertEqual([("example-local", "assistant", True, True, True), ("example-tool", "assistant", False, False, False), ("example-runtime", "runtime", False, True, False)],
                         [(item["kind"], item["profile_type"], item["accepts_images"], item["offline_capable"], item["local"]) for item in shown["kinds"]])
        self.assertEqual({"kind", "profile_type", "accepts_images", "offline_capable", "local"}, set(shown["kinds"][0]), "kind ids only: no command, path, host, key or version")
        self.assertEqual((3, 1, 2, 1), (shown["count"], shown["accepting_images"], shown["offline_capable"], shown["local"]))

    def test_another_reader_gets_counts_and_no_kind_id(self) -> None:
        adapters = loaded(kind("example-tool", images=True), kind("example-local", images=True, offline=True))
        shown = registry_for(settings(), adapters, show_kinds=False)["adapters"]
        self.assertEqual({"available": True, "kinds": None, "count": 2, "accepting_images": 2, "offline_capable": 1, "local": 0}, shown)
        self.assertNotIn("example-", json.dumps(registry_for(settings(), adapters, show_kinds=False)))

    def test_a_tool_kind_that_hands_pictures_over_as_files_accepts_images(self) -> None:
        from forgecommand.agent_tools import IMAGE_KINDS
        name = sorted(IMAGE_KINDS)[0]
        shown = registry_for(settings(), loaded(kind(name, images=False)))["adapters"]["kinds"]
        self.assertTrue(shown[0]["accepts_images"])
        plain = type("Plain", (), {"descriptor": SimpleNamespace(supports_offline=False)})
        self.assertFalse(registry_for(settings(), loaded(kind("example-tool", implementation=plain)))["adapters"]["kinds"][0]["accepts_images"])


class ImageAnalysisTests(unittest.TestCase):
    NONE = loaded(kind("example-tool", images=False), kind("example-local", images=False, offline=True))
    LOCAL = loaded(kind("example-local", images=True, offline=True, local=True))
    OFFLINE_NOT_MARKED = loaded(kind("example-offline", images=True, offline=True))      # (FC-32.3: offline-capable is not "local"; only the allowlist's explicit flag says so)
    ONLINE_ONLY = loaded(kind("example-tool", images=True, offline=False))

    def read(self, record, adapters, route=False) -> dict:
        return registry_for(record, adapters, route=route)["image_analysis"]

    def test_under_the_air_gapped_lock_cloud_reading_is_locked_and_only_continuing_without_remains(self) -> None:
        shown = self.read(settings(lock=True, connections="on"), self.NONE, route=True)
        self.assertEqual((False, False, "locked"), (shown["available"], shown["local"]["available"], shown["cloud"]))
        self.assertIn("air-gapped lock", shown["reason"])
        self.assertIn("continue without", shown["reason"])

    def test_with_connections_off_cloud_reading_is_off_and_needs_consent_for_each_request(self) -> None:
        shown = self.read(settings(connections="off"), self.NONE, route=True)
        self.assertEqual((False, "off"), (shown["available"], shown["cloud"]))
        self.assertIn("consent for each request", shown["reason"])
        self.assertIn("turn cloud connections on", shown["reason"])

    def test_with_connections_on_but_no_route_cloud_reading_is_not_configured(self) -> None:
        shown = self.read(settings(connections="on"), self.NONE, route=False)
        self.assertEqual((False, "not_configured"), (shown["available"], shown["cloud"]))
        self.assertIn("no cloud route is set up", shown["reason"])

    def test_with_connections_on_and_a_route_cloud_reading_is_available_with_no_complaint(self) -> None:
        shown = self.read(settings(connections="on"), self.NONE, route=True)
        self.assertEqual((True, False, "available", None), (shown["available"], shown["local"]["available"], shown["cloud"], shown["reason"]))

    def test_a_local_kind_that_accepts_images_makes_it_available_whatever_the_cloud_says(self) -> None:
        for record in (settings(lock=True, connections="on"), settings(connections="off"), settings(connections="on")):
            with self.subTest(state=record.state):
                shown = self.read(record, self.LOCAL)
                self.assertEqual((True, True, None), (shown["available"], shown["local"]["available"], shown["reason"]))
        self.assertEqual("locked", self.read(settings(lock=True), self.LOCAL)["cloud"])

    def test_offline_capable_alone_is_not_a_local_reader_and_the_flag_alone_needs_images(self) -> None:
        shown = self.read(settings(connections="off"), self.OFFLINE_NOT_MARKED)
        self.assertEqual((False, False), (shown["available"], shown["local"]["available"]))
        flagged_without_images = loaded(kind("example-local", images=False, offline=False, local=True))
        self.assertFalse(self.read(settings(connections="off"), flagged_without_images)["local"]["available"])
        flagged_online = loaded(kind("example-local", images=True, offline=False, local=True))
        self.assertTrue(self.read(settings(connections="off"), flagged_online)["local"]["available"], "the flag is the operator's statement; offline_capable is not asked")

    def test_a_kind_that_needs_the_network_is_not_a_local_reader(self) -> None:
        shown = self.read(settings(connections="off"), self.ONLINE_ONLY)
        self.assertEqual((False, False, "off"), (shown["available"], shown["local"]["available"], shown["cloud"]))

    def test_unreadable_settings_claim_nothing_about_the_cloud(self) -> None:
        shown = self.read(unreadable_record("damaged"), self.NONE, route=True)
        self.assertEqual((False, "unreadable"), (shown["available"], shown["cloud"]))
        self.assertIn("could not be read", shown["reason"])


class DegradationTests(unittest.TestCase):
    def test_settings_that_cannot_be_read_degrade_their_sections_and_nothing_else(self) -> None:
        shown = registry_for(None, loaded(kind("example-tool")))
        for section in ("skills", "tool_connections"):
            self.assertFalse(shown[section]["available"], section)
            self.assertIn("could not be read", shown[section]["reason"])
        self.assertFalse(shown["image_analysis"]["available"])
        self.assertEqual("unreadable", shown["image_analysis"]["cloud"])
        self.assertEqual("unreadable", shown["cloud"]["state"])
        self.assertTrue(shown["attachments"]["available"])
        self.assertTrue(shown["parsers"]["available"])
        self.assertEqual(["example-tool"], [item["kind"] for item in shown["adapters"]["kinds"]])

    def test_an_unreadable_record_gives_no_skills_and_no_connections(self) -> None:
        shown = registry_for(unreadable_record("damaged"))
        self.assertFalse(shown["skills"]["available"])
        self.assertFalse(shown["tool_connections"]["available"])

    def test_an_allowlist_that_cannot_be_loaded_degrades_the_adapters_and_the_image_section(self) -> None:
        def broken() -> None:
            raise RuntimeError("allowlist cannot be loaded")
        shown = registry.build(record=lambda: settings(connections="on"), loaded=broken, route_configured=lambda: True, can_read=None)
        self.assertFalse(shown["adapters"]["available"])
        self.assertFalse(shown["image_analysis"]["available"])
        self.assertTrue(shown["skills"]["available"])
        self.assertEqual("on", shown["cloud"]["state"])

    def test_a_route_check_that_fails_degrades_only_the_image_section(self) -> None:
        def broken() -> bool:
            raise RuntimeError("no route")
        shown = registry.build(record=lambda: settings(connections="on"), loaded=lambda: loaded(), route_configured=broken, can_read=None)
        self.assertFalse(shown["image_analysis"]["available"])
        self.assertTrue(shown["adapters"]["available"])


def skill_row(item: str, scope: str = "deployment", status: str = "enabled") -> dict:
    return {"id": item, "name": item.title(), "scope": scope, "status": status}


class SkillAndConnectionTests(unittest.TestCase):
    RECORD = settings(skills=[skill_row("alpha"), skill_row("beta", f"project:{REPOSITORY}"), skill_row("gamma", f"project:{SECOND}"), skill_row("delta", status="registered"), skill_row("eps", status="disabled")],
                      tools=[{"id": "t1", "name": "One", "scope": "deployment", "status": "enabled", "url": "https://tools.example.test/mcp", "auth_key": "k"},
                             {"id": "t2", "name": "Two", "scope": f"project:{SECOND}", "status": "enabled"}, {"id": "t3", "name": "Three", "scope": "deployment", "status": "registered"}])

    def test_an_administrator_sees_every_enabled_skill_and_every_connection_counted(self) -> None:
        shown = registry_for(self.RECORD, can_read=None)
        self.assertEqual(["alpha", "beta", "gamma"], [item["id"] for item in shown["skills"]["items"]])
        self.assertEqual({"available": True, "configured": 3, "enabled": 2}, shown["tool_connections"])

    def test_another_reader_sees_no_skill_or_connection_of_a_project_it_may_not_read(self) -> None:
        shown = registry_for(self.RECORD, can_read=lambda project: project == REPOSITORY)
        self.assertEqual([("alpha", "Available to the whole deployment"), ("beta", f"Limited to the project {REPOSITORY}")], [(item["id"], item["description"]) for item in shown["skills"]["items"]])
        self.assertEqual({"available": True, "configured": 2, "enabled": 1}, shown["tool_connections"])
        self.assertNotIn(SECOND, json.dumps(shown["skills"]) + json.dumps(shown["tool_connections"]))
        nothing = registry_for(self.RECORD, can_read=lambda project: False)
        self.assertEqual(["alpha"], [item["id"] for item in nothing["skills"]["items"]])

    def test_a_connection_is_a_count_and_never_a_name_an_address_or_a_key(self) -> None:
        text = json.dumps(registry_for(self.RECORD, can_read=None)["tool_connections"])
        for leaked in ("One", "tools.example.test", "auth_key", '"k"'):
            self.assertNotIn(leaked, text)

    def test_a_skill_row_is_only_its_id_its_name_and_where_it_applies(self) -> None:
        item = registry_for(self.RECORD)["skills"]["items"][0]
        self.assertEqual({"id", "name", "scope", "description"}, set(item))


# ============================================================================================ through the route
class RouteWorld(RightsWorld):
    """The rights fixture, with every skill and connection enabled: a deployment skill, a skill of REPOSITORY, a skill of the second project."""

    def setUp(self) -> None:
        super().setUp()
        record = self.settings.current()
        self.settings.change({SKILLS_REGISTRY: [{**item, "status": "enabled"} for item in record.skills], MCP_CONNECTIONS: [{**item, "status": "enabled"} for item in record.mcp_connections]},
                             based_on=record.version, actor="test", reason="fixture", may_remove_lock=False)

    def deployment(self, device: str) -> tuple[int, dict]:
        status, _headers, body = self.get("/api/v1/capabilities/deployment", self.people[device])
        return status, body


def shape(value):
    if isinstance(value, dict):
        return {name: shape(item) for name, item in value.items()}
    return [shape(value[0])] if isinstance(value, list) and value else [] if isinstance(value, list) else "scalar"


class RouteTests(RouteWorld):
    def test_the_example_in_the_guide_has_the_shape_of_the_real_answer(self) -> None:
        from pathlib import Path
        guide = (Path(registry.__file__).resolve().parents[2] / "docs" / "capabilities-deployment.md").read_text(encoding="utf-8")
        example = json.loads(re.search(r"```json\n(.*?)\n```", guide, re.S).group(1))
        self.service._lifecycle_provider = lambda: SimpleNamespace(loaded=loaded(kind("example-tool")))
        _, real = self.deployment("alex-phone")
        self.assertEqual(shape(example), shape(real))
        self.assertEqual(example["attachments"]["start_view"], real["attachments"]["start_view"])
        self.assertEqual(example["attachments"]["work_messages"], real["attachments"]["work_messages"])
        mine = registry_for(settings(), loaded(kind("example-tool")))      # (the guide's example is a deployment with connections off and one tool kind)
        for section in ("image_analysis", "cloud", "adapters", "parsers"):
            self.assertEqual(example[section], mine[section], section)
        for word in ("`locked`", "`off`", "`not_configured`", "`available`", "`unreadable`"):
            self.assertIn(word, guide)

    def test_an_administrator_reads_everything_and_an_operator_without_access_reads_no_project_item(self) -> None:
        status, body = self.deployment("alex-phone")
        self.assertEqual(200, status, body)
        self.assertEqual(["dep-skill", "other-skill", "proj-skill"], [item["id"] for item in body["skills"]["items"]])
        self.assertEqual({"available": True, "configured": 3, "enabled": 3}, body["tool_connections"])
        status, body = self.deployment("team-phone")      # (an operator with no grant on either project)
        self.assertEqual(200, status, body)
        self.assertEqual(["dep-skill"], [item["id"] for item in body["skills"]["items"]])
        self.assertEqual({"available": True, "configured": 1, "enabled": 1}, body["tool_connections"])

    def test_an_operator_with_access_to_one_project_sees_its_items_and_not_the_other(self) -> None:
        self.accounts.grant(REPOSITORY, "team-reviewer", "read", actor="test")
        _, body = self.deployment("team-phone")
        self.assertEqual(["dep-skill", "proj-skill"], [item["id"] for item in body["skills"]["items"]])
        self.assertNotIn("other-skill", json.dumps(body))

    def test_only_an_administrator_gets_adapter_kind_ids_and_a_reader_built_from_the_real_allowlist_gets_none(self) -> None:
        from pathlib import Path
        from forgecommand.adapter_allowlist import load_from_root, read_allowlist
        root = Path(registry.__file__).resolve().parents[2]
        entries = read_allowlist(root / "config" / "adapters.json")
        kinds = {entry.adapter_kind for entry in entries}
        self.assertTrue(kinds)
        self.service._lifecycle_provider = lambda: SimpleNamespace(loaded=load_from_root(root))
        self.accounts.grant(REPOSITORY, "team-reviewer", "read", actor="test")
        _, plain = self.deployment("team-phone")
        text = json.dumps(plain)
        for kind_id in kinds:
            self.assertNotIn(kind_id, text)
        self.assertIsNone(plain["adapters"]["kinds"])
        self.assertEqual(len(kinds), plain["adapters"]["count"])
        _, admin = self.deployment("alex-phone")
        self.assertEqual(kinds, {item["kind"] for item in admin["adapters"]["kinds"]})
        self.assertEqual(plain["adapters"]["count"], admin["adapters"]["count"])

    def test_the_answer_names_no_host_path_key_provider_or_model(self) -> None:
        _, body = self.deployment("alex-phone")
        text = json.dumps(body)
        self.assertNotRegex(text, r"https?://|tools\.example\.test|tools-key|/home/|/usr/bin|[A-Za-z]:\\\\")
        for section in ("attachments", "parsers", "image_analysis", "cloud", "adapters", "skills", "tool_connections"):
            self.assertIn(section, body)

    def test_unreadable_settings_degrade_only_their_sections(self) -> None:
        with patch.object(self.service.admin.settings, "current", return_value=unreadable_record("damaged")):
            status, body = self.deployment("alex-phone")
        self.assertEqual(200, status, body)
        self.assertFalse(body["skills"]["available"])
        self.assertTrue(body["attachments"]["available"])
        self.assertEqual("unreadable", body["cloud"]["state"])

    def test_the_read_takes_no_option_and_is_for_a_signed_in_reader_only(self) -> None:
        status, _headers, _body = self.get("/api/v1/capabilities/deployment?detail=1", self.people["alex-phone"])
        self.assertEqual(400, status)
        status, _headers, _body = self.get("/api/v1/capabilities/deployment", "")
        self.assertEqual(401, status)
        hub, _ = self.token_principal("hub-poller", "automation", "hub:read")
        status, _headers, _body = self.get("/api/v1/capabilities/deployment", hub)
        self.assertEqual(403, status)

    def test_a_blocked_viewer_is_refused(self) -> None:
        with patch("forgecommand.request_authority.Viewer.blocked", new=True):
            status, _body = self.deployment("alex-phone")
        self.assertEqual(403, status)

    def test_asking_writes_nothing(self) -> None:
        self.assertEqual(200, self.deployment("alex-phone")[0])      # (the first request of a device may count the visit; that is not the read)
        tables = ("audit_events", "controller_intents", "controller_settings_versions", "tasks", "attempts")
        with closing(sqlite3.connect(self.db.path)) as watcher:      # (data_version moves whenever another connection commits a change)
            counts = lambda: [watcher.execute(f"SELECT count(*) FROM {table}").fetchone()[0] for table in tables]      # noqa: E731
            version, rows = watcher.execute("PRAGMA data_version").fetchone()[0], counts()
            for _ in range(2):
                self.assertEqual(200, self.deployment("alex-phone")[0])
            self.assertEqual((version, rows), (watcher.execute("PRAGMA data_version").fetchone()[0], counts()))

    def test_no_model_call_and_no_network_is_made(self) -> None:
        import socket
        with patch.object(socket.socket, "connect", side_effect=AssertionError("the registry must not connect")), \
                patch("forgecommand.capability_registry.shutil.which", return_value=None):
            body = self.service.capabilities_deployment(self.principal("alex-phone"))
        self.assertFalse(body["parsers"]["pdf_text"]["available"])

    def test_the_source_of_the_module_names_no_provider_or_model(self) -> None:
        from pathlib import Path
        source = Path(registry.__file__).read_text(encoding="utf-8").lower()
        self.assertIsNone(re.search(r"opus|sonnet|haiku|claude|gemini|openai|codex|anthropic", source))


class VerifierProbeTests(RouteWorld):
    """Extra checks added by the FC-31.3 tester: a seeded connection's address, key and command never reach any reader; the query refusal; a blank or repeated option is refused."""

    SECRET = "PROBESECRET-7731"

    def seed_connection(self) -> None:
        record = self.settings.current()
        extra = {"id": "probe-tools", "name": "Probe tools", "scope": "deployment", "status": "enabled", "kind": "external-http",
                 "url": "https://probe-tools.example.test:8443/mcp", "auth_key": "tools-key", "command": None, "owner": "test", "declared_tools": [], "health": None}
        self.settings.change({MCP_CONNECTIONS: [*record.mcp_connections, extra]}, based_on=record.version, actor="test", reason="fixture", may_remove_lock=False)

    def test_a_connection_address_key_and_secret_never_reach_an_administrator_or_another_reader(self) -> None:
        self.seed_connection()
        for device in ("alex-phone", "team-phone"):
            with self.subTest(device=device):
                status, body = self.deployment(device)
                self.assertEqual(200, status, body)
                text = json.dumps(body)
                for leaked in ("probe-tools", "example.test", "8443", self.SECRET, "tools-key", "https://", "/mcp", "key="):
                    self.assertNotIn(leaked, text, f"{leaked!r} reached {device}")

    def test_the_query_is_refused_for_blank_and_repeated_options_too(self) -> None:
        for query in ("?detail=", "?x=1&x=2", "?=1", "?detail=1&detail=1"):
            with self.subTest(query=query):
                status, _headers, body = self.get(f"/api/v1/capabilities/deployment{query}", self.people["alex-phone"])
                self.assertEqual(400, status, body)


if __name__ == "__main__":
    unittest.main()
