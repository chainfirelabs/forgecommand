"""No one-sided coloured edge stripes in the product.

An old build drew a thick stripe down the left edge of the (i) info box.  This test keeps that look out.  It reads every stylesheet under ``templates``, every inline ``style`` in the
templates (HTML and JS) and every ``style=`` string in the Python files that build markup, and fails on a rule that draws an edge on one side only: the left, right, inline-start and
inline-end borders (with their width, colour and style longhands), a width, colour or style shorthand whose values leave one side showing, and an inset box-shadow with a sideways
offset and no vertical offset.  Full four-side borders, a zero or ``none`` edge and a transparent colour on a longhand are fine.

The block axis is not checked.  The one-sided ``border-block-start`` and ``border-block-end`` rules are 1px dividers and underlines (horizontal rules, the tab underline, bars), not side
stripes; the test only counts them as a quiet note.

``ALLOWED_SIDE_EDGES`` lists the two 1px dividers that are allowed, matched on file, selector, property and value, so a change of width or colour fails again.
"""
from __future__ import annotations

import re
import unittest
from importlib.resources import files
from pathlib import Path

SIDE_PROPERTIES = (
    "border-left", "border-right", "border-inline-start", "border-inline-end",
)
SIDE_LONGHANDS = tuple(f"{p}-{part}" for p in SIDE_PROPERTIES for part in ("width", "color", "style"))
SHORTHANDS = ("border-width", "border-color", "border-style")

# (file, selector, property, value): each entry has one sentence saying why it is allowed.
ALLOWED_SIDE_EDGES = {
    # The 1px divider beside the Docs contents list.
    ("dashboard.css", ".toc", "border-inline-start", "1px solid var(--border)"):
        "A 1px divider between the Docs contents list and the text, not a coloured stripe.",
    # The 1px divider beside the sidebar, kept as the second allowance (ECO-D-568).
    ("dashboard.css", ".sidebar", "border-inline-end", "1px solid var(--border)"):
        "A 1px divider between the sidebar and the page, not a coloured stripe.",
    # The 1px divider between Queue and Steer, kept as the third allowance (ECO-D-576 item 5).
    ("dashboard.css", ".mode-wrap .seg button:first-child", "border-inline-end", "1px solid var(--line)"):
        "A 1px divider joining the two halves of the Queue and Steer control, not a colored stripe.",
}

TEMPLATES = files("forgecommand").joinpath("templates")
PACKAGE_DIR = Path(str(files("forgecommand")))


class Finding:
    def __init__(self, filename: str, selector: str, prop: str, value: str) -> None:
        self.filename, self.selector, self.prop, self.value = filename, selector, prop, value

    @property
    def key(self) -> tuple[str, str, str, str]:
        return (self.filename, self.selector, self.prop, self.value)

    def message(self) -> str:
        return (f"{self.filename}: the rule `{self.selector}` draws a stripe on one side only "
                f"({self.prop}: {self.value}). Draw a full border or none.")


def _split_top(text: str, sep: str) -> list[str]:
    parts, depth, cur = [], 0, []
    for ch in text:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        if ch == sep and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return parts


def _tokens(value: str) -> list[str]:
    out, depth, cur = [], 0, []
    for ch in value.strip():
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        if ch.isspace() and depth == 0:
            if cur:
                out.append("".join(cur))
                cur = []
        else:
            cur.append(ch)
    if cur:
        out.append("".join(cur))
    return out


def _is_zero(token: str) -> bool:
    return re.fullmatch(r"[-+]?0*\.?0+(px|rem|em|%)?|0", token) is not None


def _is_length(token: str) -> bool:
    return re.fullmatch(r"[-+]?(\d+\.?\d*|\.\d+)(px|rem|em|vw|vh|pt)?", token) is not None


def _norm(value: str) -> str:
    return re.sub(r"\s+", " ", value.strip().rstrip(";").replace("!important", "")).strip()


def _sides(tokens: list[str]) -> list[str]:
    """Expand one to four values to top, right, bottom, left."""
    if not tokens:
        return []
    t = tokens
    if len(t) == 1:
        return [t[0]] * 4
    if len(t) == 2:
        return [t[0], t[1], t[0], t[1]]
    if len(t) == 3:
        return [t[0], t[1], t[2], t[1]]
    return t[:4]


def _edge_shows(prop: str, value: str) -> bool:
    """True when a side border shorthand or longhand draws something."""
    tokens = _tokens(value.lower())
    if not tokens:
        return False
    if prop.endswith("-width"):
        return not _is_zero(tokens[0])
    if prop.endswith("-style"):
        return tokens[0] not in ("none", "hidden")
    if prop.endswith("-color"):
        return tokens[0] != "transparent"
    # shorthand: width style color
    if any(t in ("none", "hidden") for t in tokens):
        return False
    if tokens[0] == "0" or (_is_length(tokens[0]) and _is_zero(tokens[0])):
        return False
    return True


def _one_side_shows(prop: str, value: str) -> bool:
    sides = _sides(_tokens(value.lower()))
    if len(sides) != 4:
        return False
    if prop == "border-width":
        shown = [not _is_zero(s) for s in sides]
    elif prop == "border-style":
        shown = [s not in ("none", "hidden") for s in sides]
    else:
        shown = [s != "transparent" for s in sides]
    return sum(shown) == 1


def _sideways_inset_shadow(value: str) -> bool:
    for layer in _split_top(value, ","):
        tokens = _tokens(layer.lower())
        if "inset" not in tokens:
            continue
        lengths = [t for t in tokens if _is_length(t)]
        if len(lengths) >= 2 and not _is_zero(lengths[0]) and _is_zero(lengths[1]):
            return True
    return False


EDGE_NAMES = (
    "border-left", "border-right", "border-top", "border-bottom",
    "border-inline-start", "border-inline-end", "border-block-start", "border-block-end",
)


def _is_chevron(declarations: str) -> bool:
    """True for a corner drawn as an arrow: edges on two or more sides plus a rotate transform."""
    sides: set[str] = set()
    rotated = False
    for decl in _split_top(declarations, ";"):
        prop, _, value = decl.partition(":")
        prop, value = prop.strip().lower(), _norm(value)
        if prop == "transform" and "rotate" in value.lower():
            rotated = True
        base = re.sub(r"-(width|color|style)$", "", prop)
        if base in EDGE_NAMES and _edge_shows(prop, value):
            sides.add(base)
    return rotated and len(sides) >= 2


def stripe_declarations(selector: str, declarations: str) -> list[tuple[str, str]]:
    """Return the (property, value) pairs in one declaration block that draw a one-sided edge."""
    found = []
    if _is_chevron(declarations):
        return found
    for decl in _split_top(declarations, ";"):
        if ":" not in decl:
            continue
        prop, _, value = decl.partition(":")
        prop, value = prop.strip().lower(), _norm(value)
        if not prop or not value:
            continue
        if prop in SIDE_PROPERTIES and _edge_shows(prop, value):
            found.append((prop, value))
        elif prop in SIDE_LONGHANDS and _edge_shows(prop, value):
            found.append((prop, value))
        elif prop in SHORTHANDS and _one_side_shows(prop, value):
            found.append((prop, value))
        elif prop == "box-shadow" and _sideways_inset_shadow(value):
            found.append((prop, value))
    return found


def block_axis_edges(declarations: str) -> int:
    count = 0
    for decl in _split_top(declarations, ";"):
        prop, _, value = decl.partition(":")
        prop = prop.strip().lower()
        if prop.startswith(("border-block-start", "border-block-end")) and _edge_shows(prop, _norm(value)):
            count += 1
    return count


def css_rules(text: str):
    """Yield (selector, declarations) for each rule, in @media and other at-rule blocks too."""
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    stack: list[tuple[str, bool]] = []     # (prelude, is_rule)
    buf: list[str] = []
    depth = 0
    for ch in text:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        if ch == "{" and depth == 0:
            prelude = "".join(buf).strip()
            stack.append((prelude, not prelude.startswith("@")))
            buf = []
        elif ch == "}" and depth == 0:
            body = "".join(buf)
            if stack:
                prelude, is_rule = stack.pop()
                if is_rule and body.strip():
                    yield re.sub(r"\s+", " ", prelude), body
            buf = []
        else:
            buf.append(ch)


def scan_css(text: str, filename: str) -> list[Finding]:
    out = []
    for selector, body in css_rules(text):
        for prop, value in stripe_declarations(selector, body):
            out.append(Finding(filename, selector, prop, value))
    return out


INLINE_PATTERNS = (
    re.compile(r"""\bstyle\s*=\s*\\?"([^"]*)\\?\""""),
    re.compile(r"""\bstyle\s*=\s*\\?'([^']*)\\?'"""),
    re.compile(r"""\bcssText\s*\+?=\s*'([^']*)'"""),
    re.compile(r"""\bcssText\s*\+?=\s*"([^"]*)\""""),
)
STYLE_ASSIGN = re.compile(r"""\.style\.(border\w*|boxShadow)\s*=\s*['"]([^'"]*)['"]""")


def _kebab(name: str) -> str:
    return re.sub(r"([A-Z])", lambda m: "-" + m.group(1).lower(), name)


def scan_inline(text: str, filename: str) -> list[Finding]:
    out = []
    for pattern in INLINE_PATTERNS:
        for match in pattern.finditer(text):
            for prop, value in stripe_declarations("inline style", match.group(1)):
                out.append(Finding(filename, "inline style", prop, value))
    for match in STYLE_ASSIGN.finditer(text):
        decl = f"{_kebab(match.group(1))}:{match.group(2)}"
        for prop, value in stripe_declarations("inline style", decl):
            out.append(Finding(filename, "inline style", prop, value))
    return out


def is_allowed(finding: Finding) -> bool:
    return finding.key in ALLOWED_SIDE_EDGES


def product_findings() -> tuple[list[Finding], int, int]:
    """Scan the product; return the findings, the number of files read and the block-axis edge count."""
    found: list[Finding] = []
    block_edges = 0
    scanned = 0
    for entry in sorted(TEMPLATES.iterdir(), key=lambda e: e.name):
        if entry.name.endswith(".css"):
            text = entry.read_text(encoding="utf-8")
            found += scan_css(text, entry.name)
            block_edges += sum(block_axis_edges(body) for _, body in css_rules(text))
            scanned += 1
        elif entry.name.endswith((".html", ".js")):
            found += scan_inline(entry.read_text(encoding="utf-8"), entry.name)
            scanned += 1
    for path in sorted(PACKAGE_DIR.glob("*.py")):
        text = path.read_text(encoding="utf-8")
        if "style=" in text or "cssText" in text or ".style." in text:
            found += scan_inline(text, path.name)
            scanned += 1
    return found, scanned, block_edges


class ProductHasNoSideStripes(unittest.TestCase):
    def test_no_one_sided_stripes(self) -> None:
        found, scanned, block_edges = product_findings()
        self.assertGreater(scanned, 10)
        with self.subTest(f"block-axis edges seen (informational): {block_edges}"):
            pass
        bad = [f for f in found if not is_allowed(f)]
        self.assertEqual([], [f.message() for f in bad])

    def test_the_allowances_are_still_in_use(self) -> None:
        found, _, _ = product_findings()
        used = {f.key for f in found}
        for key in ALLOWED_SIDE_EDGES:
            with self.subTest(key=key):
                self.assertIn(key, used, "this allowance matches no rule any more; remove it")


class DetectorTests(unittest.TestCase):
    def flagged(self, css: str, filename: str = "x.css") -> list[tuple[str, str]]:
        return [(f.prop, f.value) for f in scan_css(css, filename)]

    def test_left_stripe_fails(self) -> None:
        self.assertEqual([("border-left", "4px solid red")], self.flagged(".a{border-left:4px solid red}"))

    def test_inline_start_stripe_fails_and_names_the_rule(self) -> None:
        found = scan_css(".info-text{padding:1px;border-inline-start:4px solid var(--muted)}", "dashboard.css")
        self.assertEqual(
            "dashboard.css: the rule `.info-text` draws a stripe on one side only "
            "(border-inline-start: 4px solid var(--muted)). Draw a full border or none.",
            found[0].message())

    def test_full_border_passes(self) -> None:
        self.assertEqual([], self.flagged(".a{border:1px solid red;border-block-start:1px solid red}"))

    def test_zero_and_none_pass(self) -> None:
        css = ".a{border-left:0}.b{border-right:none}.c{border-left-width:0}.d{border-inline-end-style:none}"
        self.assertEqual([], self.flagged(css))

    def test_transparent_longhand_passes(self) -> None:
        self.assertEqual([], self.flagged(".a{border-left-color:transparent}"))

    def test_width_shorthand_with_one_side_fails(self) -> None:
        self.assertEqual([("border-width", "0 0 0 4px")], self.flagged(".a{border-width:0 0 0 4px}"))

    def test_width_shorthand_on_all_sides_or_on_two_passes(self) -> None:
        self.assertEqual([], self.flagged(".a{border-width:2px}.b{border-width:0 1px}.c{border-width:1px 0}"))

    def test_style_shorthand_with_one_side_fails(self) -> None:
        self.assertEqual([("border-style", "none none none solid")], self.flagged(".a{border-style:none none none solid}"))

    def test_inset_sideways_shadow_fails(self) -> None:
        self.assertEqual([("box-shadow", "inset 4px 0 0 red")], self.flagged(".a{box-shadow:inset 4px 0 0 red}"))

    def test_normal_shadows_pass(self) -> None:
        css = (".a{box-shadow:0 6px 18px var(--shadow)}.b{box-shadow:inset 0 1px 0 red}"
               ".c{box-shadow:0 0 40px color-mix(in srgb,var(--bg) 70%,transparent)}")
        self.assertEqual([], self.flagged(css))

    def test_comments_and_media_blocks(self) -> None:
        css = "/* .a{border-left:4px solid red} */@media (min-width:1px){.b{border-right:3px solid red}}"
        found = scan_css(css, "x.css")
        self.assertEqual([".b"], [f.selector for f in found])

    def test_inline_style_string_fails(self) -> None:
        found = scan_inline('<div style="color:red;border-left:3px solid blue">', "page.html")
        self.assertEqual(["border-left"], [f.prop for f in found])

    def test_block_axis_is_not_a_stripe(self) -> None:
        self.assertEqual([], self.flagged(".a{border-block-start:1px solid red;border-block-end:2px solid red}"))
        self.assertEqual(2, block_axis_edges("border-block-start:1px solid red;border-block-end:2px solid red"))

    def test_chevron_corner_with_rotate_passes(self) -> None:
        css = ".a::before{border-inline-end:2px solid red;border-block-end:2px solid red;transform:rotate(-45deg)}"
        self.assertEqual([], self.flagged(css))

    def test_two_sides_without_rotate_fail(self) -> None:
        css = ".a::before{border-inline-end:2px solid red;border-block-end:2px solid red}"
        self.assertEqual([("border-inline-end", "2px solid red")], self.flagged(css))

    def test_lone_side_with_rotate_fails(self) -> None:
        css = ".a::before{border-inline-start:2px solid red;transform:rotate(-45deg)}"
        self.assertEqual([("border-inline-start", "2px solid red")], self.flagged(css))

    def test_allowance_matches_only_the_exact_rule(self) -> None:
        exact = Finding("dashboard.css", ".toc", "border-inline-start", "1px solid var(--border)")
        self.assertTrue(is_allowed(exact))
        for changed in (
            Finding("dashboard.css", ".toc", "border-inline-start", "4px solid var(--border)"),
            Finding("dashboard.css", ".toc", "border-inline-start", "1px solid var(--muted)"),
            Finding("dashboard.css", ".toc2", "border-inline-start", "1px solid var(--border)"),
            Finding("other.css", ".toc", "border-inline-start", "1px solid var(--border)"),
            Finding("dashboard.css", ".toc", "border-left", "1px solid var(--border)"),
        ):
            with self.subTest(changed=changed.key):
                self.assertFalse(is_allowed(changed))


if __name__ == "__main__":
    unittest.main()
