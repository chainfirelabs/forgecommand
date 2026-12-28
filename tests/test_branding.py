"""Stage 16d (D-025): ChainFire Labs branding on the dashboard, in the docs, and in the licence files.

Deterministic checks only: the assets exist and are what they claim to be; the service hands them out with the right content types and
cache headers, without a token, under a policy that is no weaker than before; the colour tokens meet WCAG AA in the one dark theme (the
ratios are computed from the stylesheet itself); every page carries the sidebar, footer, icon links and manifest; the light theme and its switch
are gone (FC-31.0, D-087) and nothing about a theme is stored; README and the user guide lead with the brand.
The wheel and licence-file checks live in tests/test_packaging.py.
"""
from __future__ import annotations

import colorsys
import http.client
import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

from forgecommand.proxy_conformance import fake_proxy_capture
from forgecommand.service import CONTENT_SECURITY_POLICY
from tests import fast_fixtures
from tests.test_dashboard_actions import ActionWorld
from tests.test_intent_transports import call
from tests.test_request_pages import FAKE_DOM, TEMPLATES, parse
from tests.composed_pages import page_text

SOURCE = Path(__file__).resolve().parents[1]
ASSETS = TEMPLATES / "assets"
PAGES = {"dashboard.html": "ForgeCommand: Work", "status.html": "ForgeCommand: Status", "review.html": "ForgeCommand: Review"}
MONTH = "public, max-age=2592000"
# URL path -> (file under templates/, content type, Cache-Control, the first bytes a real file of that kind starts with)
EXPECTED = {
    "/assets/brand/chainfire-icon.svg": ("assets/brand/chainfire-icon.svg", "image/svg+xml", MONTH, b"<svg"),
    "/assets/brand/favicon.ico": ("assets/brand/favicon.ico", "image/x-icon", MONTH, b"\x00\x00\x01\x00"),
    "/assets/brand/favicon-16.png": ("assets/brand/favicon-16.png", "image/png", MONTH, b"\x89PNG\r\n\x1a\n"),
    "/assets/brand/favicon-32.png": ("assets/brand/favicon-32.png", "image/png", MONTH, b"\x89PNG\r\n\x1a\n"),
    "/assets/brand/favicon-48.png": ("assets/brand/favicon-48.png", "image/png", MONTH, b"\x89PNG\r\n\x1a\n"),
    "/assets/brand/apple-touch-icon.png": ("assets/brand/apple-touch-icon.png", "image/png", MONTH, b"\x89PNG\r\n\x1a\n"),
    "/assets/brand/icon-192.png": ("assets/brand/icon-192.png", "image/png", MONTH, b"\x89PNG\r\n\x1a\n"),
    "/assets/brand/icon-512.png": ("assets/brand/icon-512.png", "image/png", MONTH, b"\x89PNG\r\n\x1a\n"),
    "/assets/brand/icon-maskable-512.png": ("assets/brand/icon-maskable-512.png", "image/png", MONTH, b"\x89PNG\r\n\x1a\n"),
    "/assets/fonts/InterVariable.woff2": ("assets/fonts/InterVariable.woff2", "font/woff2", MONTH, b"wOF2"),
    "/assets/fonts/Inter-OFL.txt": ("assets/fonts/Inter-OFL.txt", "text/plain; charset=utf-8", MONTH, b"Copyright (c) 2016 The Inter Project Authors"),
    "/manifest.webmanifest": ("manifest.webmanifest", "application/manifest+json", "public, max-age=86400", b"{"),
    "/assets/theme.js": ("theme.js", "application/javascript; charset=utf-8", "no-store", b"'use strict'"),
}


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


# ---------------------------------------------------------------------------------------------------- tokens and contrast
def luminance(colour: str) -> float:
    red, green, blue = (int(colour[index:index + 2], 16) / 255 for index in (1, 3, 5))
    return 0.2126 * channel(red) + 0.7152 * channel(green) + 0.0722 * channel(blue)


def channel(value: float) -> float:
    return value / 12.92 if value <= 0.03928 else ((value + 0.055) / 1.055) ** 2.4


def ratio(foreground: str, background: str) -> float:
    high, low = sorted((luminance(foreground), luminance(background)), reverse=True)
    return (high + 0.05) / (low + 0.05)


def hue(colour: str) -> float:
    red, green, blue = (int(colour[index:index + 2], 16) / 255 for index in (1, 3, 5))
    return colorsys.rgb_to_hsv(red, green, blue)[0] * 360


BLOCK_PATTERN = r"(?m)^:root\{color-scheme:dark[^}]*\}"


def token_block() -> dict[str, str]:
    """The one :root block of the stylesheet that holds every color token (FC-31.0: dark is the only theme)."""
    css = (TEMPLATES / "dashboard.css").read_text()
    blocks = re.findall(BLOCK_PATTERN, css)
    assert len(blocks) == 1, "the stylesheet has exactly one token block"
    return dict(re.findall(r"--([a-z0-9-]+):(#[0-9a-f]{6})", blocks[0]))


TEXT_PAIRS = (  # (foreground token, background token): normal text, 4.5:1
    *[(fg, bg) for fg in ("text", "text-2", "accent-text", "ok", "warn", "info", "neutral", "bad-text") for bg in ("bg", "surface", "raised")],   # (FC-31.0: `bad` is for fills and borders only, so the error TEXT token is checked instead)
    ("text", "input-bg"), ("text", "code-bg"), ("on-primary", "primary"), ("on-primary", "primary-hover"),
    ("warn-text", "warn-bg"), ("bad-text", "bad-bg"), ("bad-text", "bad-hover"), ("text", "warn-bg"), ("text-2", "code-bg"),
    ("bg", "state-attention"), *[("state-blocked", bg) for bg in ("bg", "surface", "raised")],   # P2-10: Blocked's own colour, as the words under a card
    *[(token, bg) for token in ("state-active", "state-attention") for bg in ("bg", "surface", "raised")],   # FC-22.4: the plan badge's label on its orange, and the two tokens as text (the legend)
)
UI_PAIRS = (  # (part token, background token): controls, borders that carry meaning, focus rings and status marks, 3:1
    ("primary", "bg"), ("primary", "surface"), ("primary", "input-bg"), ("accent-text", "bg"), ("accent-text", "surface"), ("accent-text", "raised"),
    ("muted", "bg"), ("muted", "surface"), ("muted", "raised"),
    ("line", "bg"), ("line", "surface"), ("line", "raised"), ("line", "input-bg"),   # FC-31.0: the edge of an input, a toggle or a secondary button never relies on the decorative --border
    ("ok", "bg"), ("ok", "surface"), ("warn", "bg"), ("warn", "surface"), ("bad", "bg"), ("bad", "surface"), ("info", "bg"), ("info", "surface"),
    ("warn", "warn-bg"), ("bad", "bad-bg"), ("bad", "bad-hover"),
    *[("state-blocked", bg) for bg in ("bg", "surface", "raised")],   # P2-10: the Blocked outline
    *[(token, bg) for token in ("state-active", "state-attention") for bg in ("bg", "surface", "raised")],   # FC-22.4: the Agent Map's blue (running) and orange (needs a person); the amber, red, green and grey are the tokens above
)


class TokenTests(unittest.TestCase):
    def test_the_tokens_are_the_frozen_brand_values(self) -> None:
        tokens = token_block()
        # FC-31.0 (D-087, ECO-D-019 and ECO-D-020): the ChainFire Labs values.
        self.assertEqual({"bg": "#141414", "surface": "#1a1a1a", "raised": "#252525", "border": "#333333", "text": "#f9fafb", "text-2": "#9ca3af", "primary": "#f7941d", "on-primary": "#141414",
                          "ok": "#5fbf85", "warn": "#e5c84a", "info": "#6ea8f0", "neutral": "#9ca3af", "bad": "#c94e24", "bad-text": "#ee7a55", "ember": "#8b2d1a"},
                         {name: tokens[name] for name in ("bg", "surface", "raised", "border", "text", "text-2", "primary", "on-primary", "ok", "warn", "info", "neutral", "bad", "bad-text", "ember")})
        self.assertEqual(tokens["accent-text"], tokens["primary"])
        self.assertEqual(tokens["state-active"], tokens["info"])      # the working color of the Agent Map is the shared info color

    def test_there_is_one_dark_theme_and_nothing_remembers_a_choice(self) -> None:
        css = (TEMPLATES / "dashboard.css").read_text()
        self.assertEqual(1, len(re.findall(r"(?m)^:root\{color-scheme:dark", css)))
        for gone in ("prefers-color-scheme", "data-theme", "color-scheme:light", "theme-toggle", "theme-icon"):
            self.assertNotIn(gone, css, gone)
        for name in ("dashboard.html", "status.html", "agent-map.html", "review.html", "admin.html", "sign-in.html", "account.html", "skills.html"):
            html = page_text(name)
            self.assertIn('<meta name="color-scheme" content="dark">', html, name)
            for gone in ("theme-toggle", "theme-label", "theme-icon", "data-theme"):
                self.assertNotIn(gone, html, f"{name}: {gone}")
        for name in ("theme.js", "shell.js", "sidebar.js", "sign-in.js"):
            js = (TEMPLATES / name).read_text()
            self.assertNotIn("forgecommand.theme", js, name)
            self.assertNotIn("data-theme", js, name)

    def test_every_text_and_control_pair_meets_wcag_aa(self) -> None:
        tokens = token_block()
        for foreground, background in TEXT_PAIRS:
            with self.subTest(foreground=foreground, background=background):
                self.assertGreaterEqual(ratio(tokens[foreground], tokens[background]), 4.5)
        for part, background in UI_PAIRS:
            with self.subTest(part=part, background=background):
                self.assertGreaterEqual(ratio(tokens[part], tokens[background]), 3.0)

    def test_the_contrast_check_itself_is_right(self) -> None:
        self.assertAlmostEqual(21.0, ratio("#000000", "#ffffff"), places=1)
        self.assertAlmostEqual(1.0, ratio("#777777", "#777777"), places=3)
        self.assertLess(ratio("#f7941d", "#ffffff"), 3.0)  # the flame orange really is too faint for text on white (why it only ever sits on the dark surfaces)

    def test_status_colours_are_not_the_brand_orange(self) -> None:
        tokens = token_block()
        for status in ("ok", "warn", "bad"):
            for brand in ("primary", "line"):
                difference = abs(hue(tokens[status]) - hue(tokens[brand]))
                with self.subTest(status=status, brand=brand):
                    self.assertGreaterEqual(min(difference, 360 - difference), 15.0)

    def test_blocked_has_its_own_colour_that_no_other_state_uses(self) -> None:
        """P2-10 (operator, 2026-11-17): Blocked was the amber of the Controller's paused and draining; it gets a token of its own, kept out of red."""
        tokens = token_block()
        blocked = tokens["state-blocked"]
        for name, value in tokens.items():
            if name != "state-blocked":
                self.assertNotEqual(blocked, value, name)
        for other in ("warn", "bad", "bad-text", "state-attention", "state-active", "ok", "primary"):
            difference = abs(hue(blocked) - hue(tokens[other]))
            with self.subTest(other=other):
                self.assertGreaterEqual(min(difference, 360 - difference), 30.0)
        css = (TEMPLATES / "agent-map.css").read_text()
        users = {selectors.strip() for selectors, body in re.findall(r"([^{}]+)\{([^{}]*)\}", css) if "--state-blocked" in body}
        self.assertEqual({".cond-blocked"}, users)
        self.assertNotIn("--state-blocked", re.search(r"\.ctl-paused,\.ctl-draining\{([^}]*)\}", css).group(1))

    def test_the_stylesheet_uses_tokens_not_loose_colours(self) -> None:
        css = (TEMPLATES / "dashboard.css").read_text()
        body = re.sub(BLOCK_PATTERN, "", css)  # the one token block is where the colours are allowed to be written
        body = re.sub(r"(?m)^:root\{--glow-1[^}]*\}", "", body)  # the ECO-D-567 token rule holds the stage colour
        self.assertEqual([], sorted(set(re.findall(r"#[0-9a-fA-F]{3,8}(?![\w-])", body))))  # (FC-31.0: not even the skip link or a shadow writes a color of its own)
        self.assertIn("@font-face", css)
        self.assertIn("/assets/fonts/InterVariable.woff2", css)
        self.assertNotRegex(css, r"url\(\s*['\"]?(?:https?:)?//")

    def test_status_is_never_colour_alone(self) -> None:
        css = (TEMPLATES / "dashboard.css").read_text()
        for level, shape in (("ok", "2713"), ("amber", "25B2"), ("red", "25A0")):
            self.assertRegex(css, rf'\[data-level={level}\][^{{]*::before\{{content:"\\{shape}')
        script = (TEMPLATES / "shell.js").read_text()
        for word in ("Healthy", "Attention", "Problem"):
            self.assertIn(word, script)


# ---------------------------------------------------------------------------------------------------- files and pages
class AssetFileTests(unittest.TestCase):
    def test_every_asset_is_present_and_is_what_it_claims_to_be(self) -> None:
        for path, (name, _kind, _cache, start) in EXPECTED.items():
            with self.subTest(path):
                data = (TEMPLATES / name).read_bytes()
                self.assertTrue(data.startswith(start), path)
                self.assertGreater(len(data), 100)

    def test_the_icon_is_the_approved_two_layer_trace_and_the_docs_copy_is_identical(self) -> None:
        svg = (ASSETS / "brand" / "chainfire-icon.svg").read_text()
        self.assertEqual({"#B85030", "#E89A3C"}, set(re.findall(r'fill="(#[0-9A-Fa-f]{6})"', svg)))
        self.assertNotRegex(svg, r"(?i)<script|href=|xlink|onload")
        self.assertEqual((ASSETS / "brand" / "chainfire-icon.svg").read_bytes(), (SOURCE / "docs" / "assets" / "chainfire-icon.svg").read_bytes())

    def test_the_font_licence_sits_beside_the_font(self) -> None:
        licence = (ASSETS / "fonts" / "Inter-OFL.txt").read_text()
        self.assertIn("SIL OPEN FONT LICENSE Version 1.1", licence)
        self.assertTrue((ASSETS / "fonts" / "InterVariable.woff2").exists())

    def test_the_manifest_names_the_product_and_every_icon_exists(self) -> None:
        manifest = json.loads((TEMPLATES / "manifest.webmanifest").read_text())
        self.assertEqual(("ForgeCommand", "ForgeCommand"), (manifest["name"], manifest["short_name"]))
        self.assertEqual(("#141414", "#141414", "standalone"), (manifest["theme_color"], manifest["background_color"], manifest["display"]))
        self.assertEqual("/work", manifest["start_url"])
        purposes = {icon["purpose"] for icon in manifest["icons"]}
        self.assertEqual({"any", "maskable"}, purposes)
        self.assertIn("192x192", {icon["sizes"] for icon in manifest["icons"]})
        for icon in manifest["icons"]:
            self.assertIn(icon["src"], EXPECTED, icon)  # served by the service, so the phone can fetch it
            self.assertEqual("image/png", icon["type"])


class PageMarkupTests(unittest.TestCase):
    def test_every_page_has_the_title_icons_manifest_header_and_footer(self) -> None:
        for page, title in PAGES.items():
            with self.subTest(page):
                html, collector = parse(page)
                self.assertIn(f"<title>{title}</title>", html)
                links = [attrs for tag, attrs in collector.tags if tag == "link"]
                rels = {(attrs.get("rel"), attrs.get("href")) for attrs in links}
                self.assertIn(("icon", "/assets/brand/favicon.ico"), rels)
                self.assertIn(("icon", "/assets/brand/favicon-32.png"), rels)
                self.assertIn(("icon", "/assets/brand/favicon-16.png"), rels)
                self.assertIn(("apple-touch-icon", "/assets/brand/apple-touch-icon.png"), rels)
                self.assertIn(("manifest", "/manifest.webmanifest"), rels)
                self.assertIn(("stylesheet", "/assets/dashboard.css"), rels)
                theme = [attrs for tag, attrs in collector.tags if tag == "meta" and attrs.get("name") == "theme-color"]
                self.assertEqual(["#141414"], [attrs["content"] for attrs in theme])
                # The sidebar (FC-31.0): the icon (decorative, the words carry the name), the product with its two-line tagline, the pages, the person; the safety bar sits in the header under it.
                sidebar = re.search(r'<div class="sidebar" id="sidebar">.*?<div class="scrim" id="scrim">', html, re.S).group(0)
                self.assertRegex(sidebar, r'<img class="brand-icon" src="/assets/brand/chainfire-icon.svg" alt=""')
                self.assertIn('<span class="brand-name">ForgeCommand</span>', sidebar)
                self.assertIn('<span class="tagline"><span>Command the Agents ·</span><span>Forge the Product</span></span>', sidebar)
                self.assertIn('<nav class="nav" aria-label="Pages">', sidebar)
                self.assertIn('id="nav-sign-out"', sidebar)
                self.assertIn('id="safety-bar"', re.search(r'<header class="topbar">.*?</header>', html, re.S).group(0))
                # The footer names the maker and links out safely.
                footer = re.search(r"<footer>.*?</footer>", html, re.S).group(0)
                self.assertRegex(footer, r'ForgeCommand by ChainFire Labs · <a href="https://chainfirelabs\.com" target="_blank" rel="noopener noreferrer">chainfirelabs\.com')
                self.assertEqual(1, len(re.findall(r'target="_blank"', html)))
                self.assertEqual(1, len(re.findall(r'https://chainfirelabs\.com', html)))
                # Nothing inline, and the shared helper script (information buttons, collapsible cards) runs first.
                self.assertEqual("/assets/theme.js", [attrs["src"] for tag, attrs in collector.tags if tag == "script"][0])
                self.assertNotRegex(html, r"<script(?![^>]*\bsrc=)[^>]*>")
                self.assertNotIn("<style", html.lower())

    def test_the_readme_header_shows_the_icon_left_of_the_name_from_local_images_only(self) -> None:
        text = (SOURCE / "README.md").read_text()
        header = text.split("</div>", 1)[0]
        self.assertTrue(header.startswith('<div align="center">'))
        self.assertRegex(header, r'<h1><picture><source media="\(prefers-color-scheme: dark\)" srcset="docs/readme/wordmark-dark\.svg"><img alt="ForgeCommand by ChainFire Labs" src="docs/readme/wordmark-light\.svg"')
        for name in ("wordmark-dark.svg", "wordmark-light.svg"):
            svg = (SOURCE / "docs" / "readme" / name).read_text()
            self.assertLess(svg.index("<svg x=\"0\""), svg.index("<path fill="), "the icon comes before the name")
            self.assertNotIn("<text", svg, "the wordmark text is outlined, so no viewer font can clip it")
            self.assertIn("#B85030", svg, "the wordmark carries the ChainFire icon itself")
        for target in re.findall(r'(?:src|srcset|href)="([^"#]+)"', text):
            if target.startswith("docs/readme/"):
                self.assertTrue((SOURCE / target).is_file(), target)
        self.assertNotRegex(text, r'(?:src|srcset)="https?:', "the README renders with no third-party image request")
        for path in sorted((SOURCE / "docs" / "readme").glob("*.svg")):
            self.assertNotRegex(path.read_text(), r"(?:href|src)=\"https?:|url\(\s*['\"]?https?:", path.name)

    def test_the_served_guides_name_no_light_theme_and_the_sign_in_guide_explains_the_home_screen(self) -> None:
        guides = sorted((SOURCE / "docs" / "guides").glob("*.md"))
        self.assertTrue(guides)
        for path in guides:
            self.assertNotIn("light theme", path.read_text(), path.name)
        self.assertIn("## Add it to your phone's home screen\n", (SOURCE / "docs" / "guides" / "sign-in.md").read_text())


# ---------------------------------------------------------------------------------------------------- served by the service
class ServedAssetTests(ActionWorld):
    def fetch(self, path: str, method: str = "GET") -> tuple[int, dict, dict | bytes]:
        return call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), method, path)

    def test_assets_are_served_without_a_token_with_the_right_type_cache_and_policy(self) -> None:
        for path, (name, kind, cache, _start) in EXPECTED.items():
            with self.subTest(path):
                status, headers, body = self.fetch(path)
                self.assertEqual(200, status)
                self.assertEqual(kind, headers["content-type"])
                self.assertEqual(cache, headers["cache-control"])
                self.assertEqual("nosniff", headers["x-content-type-options"])
                self.assertEqual(CONTENT_SECURITY_POLICY, headers["content-security-policy"])
                self.assertEqual("DENY", headers["x-frame-options"])
                self.assertNotIn("set-cookie", headers)
                expected = (TEMPLATES / name).read_bytes()
                self.assertEqual(len(expected), int(headers["content-length"]))
                if isinstance(body, bytes):
                    self.assertEqual(expected, body)
                else:  # the manifest is JSON, which the helper decodes
                    self.assertEqual(json.loads(expected), body)

    def test_the_long_lived_assets_really_are_long_lived(self) -> None:
        for path, (_name, _kind, cache, _start) in EXPECTED.items():
            if path.startswith(("/assets/brand/", "/assets/fonts/")):
                age = int(re.search(r"max-age=(\d+)", cache).group(1))
                self.assertGreaterEqual(age, 86400 * 7, path)
                self.assertTrue(cache.startswith("public"), path)

    def test_assets_answer_head_and_take_no_other_method_or_query(self) -> None:
        for path in ("/assets/brand/icon-192.png", "/assets/fonts/InterVariable.woff2", "/manifest.webmanifest"):
            status, headers, body = self.fetch(path, "HEAD")
            self.assertEqual((200, b""), (status, body), path)
            self.assertGreater(int(headers["content-length"]), 0)
            self.assertIn(call(http.client.HTTPConnection("127.0.0.1", self.port, timeout=10), "POST", path)[0], {404, 405}, path)
            self.assertEqual(400, self.fetch(path + "?x=1")[0], path)

    def test_paths_outside_the_fixed_list_are_never_served(self) -> None:
        secrets = (b"[project]", b"Copyright (c) 2026", b"import ", b"root:")
        for path in ("/assets/brand/", "/assets/brand", "/assets/brand/missing.png", "/assets/brand/../dashboard.css/../../service.py",
                     "/assets/brand/..%2f..%2fservice.py", "/assets/brand/%2e%2e/%2e%2e/pyproject.toml", "/assets/fonts/../../../pyproject.toml",
                     "/assets/Brand/icon-192.png", "/assets/brand/ICON-192.png", "/favicon.ico", "/LICENSE", "/assets//brand/icon-192.png",
                     "/assets/brand/icon-192.png%00.txt", "/assets/theme.js/x"):
            with self.subTest(path):
                status, _headers, body = self.fetch(path)
                self.assertNotEqual(200, status)
                text = body if isinstance(body, bytes) else json.dumps(body).encode()
                for secret in secrets:
                    self.assertNotIn(secret, text)

    def test_the_policy_is_no_weaker_than_before(self) -> None:
        directives = {}
        for part in CONTENT_SECURITY_POLICY.split(";"):
            name, *sources = part.split()
            directives[name] = sources
        # Everything that existed before Stage 16d is unchanged...
        self.assertEqual(["'none'"], directives["default-src"])
        self.assertEqual(["'self'"], directives["script-src"])
        self.assertEqual(["'self'"], directives["style-src"])
        self.assertEqual(["'self'"], directives["connect-src"])
        self.assertEqual(["'self'", "data:"], directives["img-src"])
        self.assertEqual(["'none'"], directives["base-uri"])
        self.assertEqual(["'none'"], directives["form-action"])
        self.assertEqual(["'none'"], directives["frame-ancestors"])
        # ...and the only additions are the font and the manifest, both from this server.
        self.assertEqual({"default-src", "script-src", "style-src", "connect-src", "img-src", "base-uri", "form-action", "frame-ancestors", "font-src", "manifest-src"}, set(directives))
        self.assertEqual(["'self'"], directives["font-src"])
        self.assertEqual(["'self'"], directives["manifest-src"])
        for sources in directives.values():
            for source in sources:
                self.assertIn(source, {"'self'", "'none'", "data:"})  # no inline, eval, wildcard or other host anywhere
        # Every page is served under exactly that policy.
        for path in ("/work", "/status", "/assets/dashboard.css"):
            self.assertEqual(CONTENT_SECURITY_POLICY, self.fetch(path)[1]["content-security-policy"], path)


class ProxyRuleTests(unittest.TestCase):
    def test_the_documented_proxy_allows_the_brand_paths_and_nothing_that_climbs_out(self) -> None:
        def status(path: str) -> int:
            return fake_proxy_capture(method="GET", path=path, headers={}, authenticated=True)["status"]
        for path in EXPECTED:
            self.assertEqual(200, status(path), path)
        self.assertEqual(200, status("/assets/sidebar.js"))   # FC-31.0: the sidebar script of the pages the proxy already allows
        self.assertEqual(404, status("/docs"))                # the Docs page is not on the proxy's list (scope decision 6)
        for path in ("/assets/brand/..", "/assets/brand/../x", "/assets/fonts/.hidden", "/assets/brand/a/b", "/assets/other/x.png", "/assets/"):
            self.assertEqual(404, status(path), path)


# ---------------------------------------------------------------------------------------------------- the shared helper script
class SharedScriptTests(unittest.TestCase):
    def test_the_script_parses_and_holds_nothing_it_should_not(self) -> None:
        js = (TEMPLATES / "theme.js").read_text()
        for forbidden in ("eval(", "new Function", "innerHTML", "document.cookie", "fetch(", "XMLHttpRequest", "sessionStorage", "localStorage", "forgecommand.token", "forgecommand.theme", "data-theme", "matchMedia"):
            self.assertNotIn(forbidden, js, forbidden)      # (FC-31.0: the theme switch and its storage are gone; the script keeps no state of any kind in the browser)
        for kept in ("window.ForgeInfo", "window.ForgeCards", "document.addEventListener('click',flip)", "document.addEventListener('click',flipCard)"):
            self.assertIn(kept, js, kept)
        node = shutil.which("node")
        if node is None:
            self.skipTest("node is not installed")
        done = subprocess.run([node, "--check", str(TEMPLATES / "theme.js")], capture_output=True, text=True, timeout=60)
        self.assertEqual(0, done.returncode, done.stderr)

    def test_a_choice_an_older_release_saved_is_ignored(self) -> None:
        node = shutil.which("node")
        if node is None:
            self.skipTest("node is not installed")
        scenario = FAKE_DOM + r"""
const SRC=fs.readFileSync('THEME','utf8');
const root=new Node_('html');const touched=[];
const d={documentElement:root,readyState:'complete',listeners:{},getElementById(id){return null;},addEventListener(t,f){(this.listeners[t]=this.listeners[t]||[]).push(f);}};
const w={localStorage:{getItem(k){touched.push(k);return 'light';},setItem(k,v){touched.push(k);}}};
new Function('document','window',SRC)(d,w);
console.log(JSON.stringify({theme:root.getAttribute('data-theme')||null,touched:touched,api:[typeof w.ForgeInfo,typeof w.ForgeCards]}));process.exit(0);
"""
        done = subprocess.run([node, "-e", scenario.replace("'THEME'", json.dumps(str(TEMPLATES / "theme.js")))], capture_output=True, text=True, timeout=60)
        self.assertEqual(0, done.returncode, done.stderr[-2500:])
        seen = json.loads(done.stdout.strip().splitlines()[-1])
        self.assertEqual((None, [], ["object", "object"]), (seen["theme"], seen["touched"], seen["api"]))     # nothing set on the page, the old key never read, the helpers still there


if __name__ == "__main__":
    unittest.main()
