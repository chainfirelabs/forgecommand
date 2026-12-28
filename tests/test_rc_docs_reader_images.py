"""RC-DOCS-READER (DOC-19): the images a served document shows.

The route ``GET /docs/images/<name>`` serves a checked name from the images folder of the documents source in use, with the type taken from the name.  The unit tests cover the shape check, the
lint finding for a missing file and the bundle script's copy of the images folder.
"""
from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from forgecommand import user_docs
from tests import fast_fixtures
from tests import test_dashboard_actions as actions

ROOT = Path(__file__).resolve().parents[1]
PNG = b"\x89PNG\r\n\x1a\n" + b"png-example-bytes"
JPG = b"\xff\xd8\xff\xe0" + b"jpg-example-bytes"
WEBP = b"RIFF\x00\x00\x00\x00WEBP" + b"webp-example-bytes"
OUTSIDE = b"outside-the-folder"
IMAGE_LINE = "![A short description](images/{name})\n"


def setUpModule() -> None:
    fast_fixtures.use_scratch_databases()


def load_bundle():
    spec = importlib.util.spec_from_file_location("bundle_user_docs_under_test", ROOT / "scripts" / "bundle_user_docs.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def scratch_tree(base: Path, images: dict[str, bytes]) -> Path:
    """A tiny documents checkout: one listed document that shows ``example-one.png`` and the given files in docs/images."""
    (base / "docs" / "images").mkdir(parents=True)
    (base / "docs" / "guides").mkdir(parents=True)
    (base / "docs" / "USER-DOCS.txt").write_text("docs/guides/example.md\n", encoding="utf-8")
    (base / "docs" / "guides" / "example.md").write_text("# Example\n\nA short summary.\n\n## Section\n\n" + IMAGE_LINE.format(name="example-one.png"), encoding="utf-8")
    for name, data in images.items():
        (base / "docs" / "images" / name).write_bytes(data)
    return base


class ImageRouteTests(actions.ActionWorld):
    def setUp(self) -> None:
        super().setUp()
        self.scratch = tempfile.TemporaryDirectory()
        self.addCleanup(self.scratch.cleanup)
        self.checkout = scratch_tree(Path(self.scratch.name) / "checkout", {"example-one.png": PNG, "photo-two.jpg": JPG, "shot-three.webp": WEBP})
        self.outside = Path(self.scratch.name) / "outside.png"
        self.outside.write_bytes(OUTSIDE)
        (self.checkout / "docs" / "images" / "leak.png").symlink_to(self.outside)
        patcher = patch.object(user_docs, "docs_source", return_value=("checkout", self.checkout, None))
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_each_type_is_served_with_its_own_type_nosniff_and_the_exact_bytes(self) -> None:
        for name, kind, data in (("example-one.png", "image/png", PNG), ("photo-two.jpg", "image/jpeg", JPG), ("shot-three.webp", "image/webp", WEBP)):
            with self.subTest(name):
                status, headers, body = self.get(f"/docs/images/{name}")
                self.assertEqual(200, status)
                self.assertEqual(kind, headers["content-type"])
                self.assertEqual("nosniff", headers["x-content-type-options"])
                self.assertEqual(data, body)

    def test_the_jpeg_extension_is_served_as_jpeg(self) -> None:
        (self.checkout / "docs" / "images" / "photo-four.jpeg").write_bytes(JPG)
        status, headers, body = self.get("/docs/images/photo-four.jpeg")
        self.assertEqual((200, "image/jpeg", JPG), (status, headers["content-type"], body))

    def test_names_that_are_not_served_are_not_found(self) -> None:
        (self.checkout / "docs" / "images" / "drawing.svg").write_bytes(b"<svg/>")
        (self.checkout / "docs" / "images" / "Upper.png").write_bytes(PNG)
        for path in ("/docs/images/drawing.svg", "/docs/images/Upper.png", "/docs/images/EXAMPLE-ONE.PNG", "/docs/images/..", "/docs/images/../example.png", "/docs/images/%2e%2e/USER-DOCS.txt",
                     "/docs/images/a%2fb.png", "/docs/images/sub/example-one.png", "/docs/images/missing.png", "/docs/images/leak.png", "/docs/images/example-one.gif"):
            with self.subTest(path):
                status, _headers, body = self.get(path)
                self.assertEqual(404, status)
                self.assertNotIn(OUTSIDE, body if isinstance(body, bytes) else json.dumps(body).encode())

    def test_a_linked_images_folder_serves_nothing(self) -> None:
        elsewhere = Path(self.scratch.name) / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / "example-one.png").write_bytes(PNG)
        linked = Path(self.scratch.name) / "linked"
        (linked / "docs").mkdir(parents=True)
        (linked / "docs" / "images").symlink_to(elsewhere, target_is_directory=True)
        with patch.object(user_docs, "docs_source", return_value=("checkout", linked, None)):
            status, _headers, _body = self.get("/docs/images/example-one.png")
        self.assertEqual(404, status)

    def test_signed_out_gets_the_answer_the_documents_give(self) -> None:
        document, _h, _b = self.get("/api/v1/docs/sign-in", "")
        status, _headers, body = self.get("/docs/images/example-one.png", "")
        self.assertEqual(document, status)
        self.assertNotEqual(PNG, body)


class ImageUnitTests(unittest.TestCase):
    def test_the_name_shape(self) -> None:
        for good in ("a.png", "a-b-1.jpg", "x.jpeg", "x.webp"):
            self.assertTrue(user_docs.is_image_name(good), good)
        for bad in ("A.png", "a.svg", "a.PNG", "-a.png", "a_b.png", "a/b.png", "..", "a.png.exe", ".png", ""):
            self.assertFalse(user_docs.is_image_name(bad), bad)

    def test_lint_bytes_names_a_missing_file_and_accepts_a_present_one(self) -> None:
        text = ("# Example\n\nA short summary.\n\n## Section\n\n" + IMAGE_LINE.format(name="example-one.png")).encode()
        _doc, missing = user_docs.lint_bytes("docs/guides/example.md", text, None, frozenset())
        self.assertTrue(missing)
        document, present = user_docs.lint_bytes("docs/guides/example.md", text, None, frozenset({"example-one.png"}))
        self.assertEqual([], present)
        self.assertIsNotNone(document)
        self.assertIn('"type": "image"', json.dumps(document))

    def test_lint_bytes_does_not_check_files_when_no_names_are_given(self) -> None:
        text = ("# Example\n\nA short summary.\n\n## Section\n\n" + IMAGE_LINE.format(name="example-one.png")).encode()
        self.assertEqual([], user_docs.lint_bytes("docs/guides/example.md", text)[1])


class BundleImageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.bundle = load_bundle()
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name) / "tree"

    def test_an_image_is_copied_and_listed(self) -> None:
        scratch_tree(self.base, {"example-one.png": PNG})
        files = self.bundle.expected(self.base)
        self.assertEqual(PNG, files["docs/images/example-one.png"])
        index = json.loads(files["index.json"])
        self.assertEqual(["docs/images/example-one.png"], [item["path"] for item in index["images"]])

    def test_no_images_leaves_the_index_without_an_images_key(self) -> None:
        scratch_tree(self.base, {})
        self.assertNotIn("images", json.loads(self.bundle.expected(self.base)["index.json"]))

    def test_a_stray_file_stops_the_bundle(self) -> None:
        for stray in ("notes.txt", "Upper.png", "drawing.svg"):
            with self.subTest(stray):
                tree = scratch_tree(Path(self.temp.name) / ("tree-" + stray), {"example-one.png": PNG, stray: b"x"})
                with self.assertRaises(ValueError):
                    self.bundle.expected(tree)

    def test_a_linked_image_stops_the_bundle(self) -> None:
        tree = scratch_tree(self.base, {"example-one.png": PNG})
        outside = Path(self.temp.name) / "outside.png"
        outside.write_bytes(OUTSIDE)
        (tree / "docs" / "images" / "leak.png").symlink_to(outside)
        with self.assertRaises(ValueError):
            self.bundle.expected(tree)

    def test_the_real_trees_copy_is_current(self) -> None:
        files = self.bundle.expected(ROOT)
        shipped = ROOT / "src" / "forgecommand" / "docs_shipped"
        for rel, data in files.items():
            self.assertEqual(data, (shipped / rel).read_bytes(), rel)


if __name__ == "__main__":
    unittest.main()
