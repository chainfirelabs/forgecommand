"""L-WEB-a: low-severity web page findings (text assertions on the shipped templates, like the other template tests)."""
from __future__ import annotations

import re
import unittest
from pathlib import Path

from forgecommand import verification_flow

T = Path(__file__).resolve().parents[1] / "src" / "forgecommand" / "templates"


def _read(name: str) -> str:
    return (T / name).read_text(encoding="utf-8")


class Web04BackticksDrawnAsCode(unittest.TestCase):
    def test_health_row_sentences_go_through_the_shared_code_helper(self) -> None:
        status = _read("status.js")
        put = re.search(r"function hcPut\(.*", status).group(0).split("\n")[0]
        self.assertIn("codeInto", put)


class Web0506Layout(unittest.TestCase):
    def test_scrollbar_gutter_is_reserved_on_every_page(self) -> None:
        self.assertRegex(_read("dashboard.css"), r"(^|\n)html\{[^}]*scrollbar-gutter:stable")

    def test_project_list_reserves_its_height(self) -> None:
        self.assertRegex(_read("dashboard.css"), r"#nav-project-list\{[^}]*min-block-size")

    def test_short_windows_get_tighter_sidebar_items(self) -> None:
        css = _read("dashboard.css")
        self.assertRegex(css, r"@media \(max-height:[^)]*\)[^{]*\{[^@]*\.nav a\{[^}]*min-block-size")


class Web07ActionWeights(unittest.TestCase):
    def test_destructive_buttons_are_danger(self) -> None:
        admin = _read("admin.js")
        self.assertIn("'danger'", re.search(r"function action\(.*", admin).group(0))
        for label in ("End all sign-ins", "Remove account"):
            line = next(part for part in admin.split("\n") if f"action('{label}'" in part)
            self.assertIn(",'danger'));", line, label)
        disable = next(part for part in admin.split("\n") if "'Disable':'Enable'" in part)
        self.assertIn("'danger'", disable)


class Web08TabDoesNotJump(unittest.TestCase):
    def test_pointerdown_and_focus_count_as_touching(self) -> None:
        admin = _read("admin.js")
        for event in ("pointerdown", "focusin"):
            self.assertRegex(admin, r"\$\('admin-sections'\)\.addEventListener\('" + event + r"',\(\)=>\{TAB_STATE\.touched=true;")

    def test_choose_first_never_overrides_or_rearms_after_touch(self) -> None:
        admin = _read("admin.js")
        body = admin.split("function chooseFirst(){", 1)[1].split("\n}\n", 1)[0]
        self.assertIn("if(TAB_STATE.touched)return;", body)
        self.assertNotRegex(body, r"TAB_STATE\.touched=false")


class Web11CloudNote(unittest.TestCase):
    def test_note_hides_when_cloud_is_chosen_and_on_change(self) -> None:
        js = _read("dashboard.js")
        self.assertRegex(js, r"function drawLocalNote\(\)\{[^}]*\$\('cloud-choice-cloud'\)\.checked")
        self.assertRegex(js, r"\$\('cloud-choice-cloud'\)\.addEventListener\('change',\(\)=>\{drawLocalNote\(\)")
        self.assertRegex(js, r"\$\('cloud-choice-local'\)\.addEventListener\('change',\(\)=>\{drawLocalNote\(\)")


class Web12Words(unittest.TestCase):
    def test_needs_choice_has_state_words(self) -> None:
        self.assertRegex(_read("dashboard.js"), r"STATE_WORDS=\{[^}]*NEEDS_CHOICE:'")

    def test_plan_expiry_uses_local_time(self) -> None:
        self.assertIn("['Expires',stampWords(plan.expires_at", _read("dashboard.js"))


class Web14Words(unittest.TestCase):
    def test_documentation_skip_note_does_not_print_the_enum(self) -> None:
        self.assertNotRegex(vars(verification_flow)["_documentation_skip_note"]("DOC_UPDATE_EXISTING"), r"DOC_[A-Z_]+")


if __name__ == "__main__":
    unittest.main()
