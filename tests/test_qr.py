"""Stage 17a.2: the pure-Python QR encoder (byte mode, level M, versions 1 to 10).

Known-answer vectors were produced by the reference encoder (libqrencode) for the same inputs; when the `qrencode` tool is installed the test also
compares many more inputs against it, matrix for matrix.  The encoder holds no secret and stores nothing.
"""
from __future__ import annotations

import hashlib
import random
import re
import shutil
import subprocess
import unittest

from forgecommand import qr

HELLO = """111111100110001111111
100000100110001000001
101110100100101011101
101110100011001011101
101110100110101011101
100000101001101000001
111111101010101111111
000000000001100000000
100101101100010100000
001011000010001000011
000110111100110001101
111011001001000001011
011010110010101010000
000000001101000110101
111111100010010101110
100000101011110110000
101110100001001110001
101110101101000101111
101110100110100010101
100000100110011000000
111111101111100101010"""

LINK = "https://forge.example.test/#token=fct1.0123456789abcdef." + "0123456789abcdef" * 4
# (text, version, mask, sha256 of the matrix as lines of 0/1)
VECTORS = (
    ("hello", 1, 7, "683921f56b2988dd454e5f08cc85d949682bd846d510fe13aa028a95d1427918"),
    ("ForgeCommand", 1, 6, "c3c0277db4431d407f7db7446dbc8597b311a95f1ffa7a6e2158d580eef77767"),
    (LINK, 7, 2, "0c5ae8249d2626cf9118fba840d4978a46fb4cc0e7a4ff0b0662007bce320827"),
    ("alpha-bravo-charlie-delta-echo-foxtrot-golf-hotel-india", 4, 3, "5a3aed753e3c64307cff0eee96e094a470d34addf0baf155a3ea46b4b488c8a2"),
    ("x" * 213, 10, 0, "f8a692e420006d88c10e55f6fb2f048c68ad07db0d7c3f134adf4ff3fc04aae2"),
    ("A" * 14, 1, 3, "4fb8fa48743067b2b3928126be4dfc196acb950868ed17ec6075808cdecbadf6"),
    ("A" * 15, 2, 1, "74c5ab770e179b377831ba16b99a778277f0dcb09389c175ad4079f87befbc56"),
)


def lines(code: qr.QrCode) -> list[str]:
    return ["".join("1" if module else "0" for module in row) for row in code.modules]


class EncoderTests(unittest.TestCase):
    def test_a_small_code_is_exactly_the_reference_matrix(self) -> None:
        self.assertEqual(HELLO, "\n".join(lines(qr.encode("hello"))))

    def test_known_answer_vectors_for_versions_across_the_range(self) -> None:
        for text, version, mask, digest in VECTORS:
            with self.subTest(text[:24], version=version):
                code = qr.encode(text)
                self.assertEqual((version, mask), (code.version, code.mask))
                self.assertEqual(version * 4 + 17, code.size)
                self.assertEqual(digest, hashlib.sha256("\n".join(lines(code)).encode()).hexdigest())

    def test_the_smallest_version_that_fits_is_used_and_capacity_is_the_documented_one(self) -> None:
        self.assertEqual([14, 26, 42, 62, 84, 106, 122, 152, 180, 213], [qr.capacity_bytes(version) for version in range(1, 11)])
        for version in range(1, 11):
            self.assertEqual(version, qr.encode("a" * qr.capacity_bytes(version)).version)
        self.assertEqual(2, qr.encode("a" * 15).version)

    def test_too_long_text_is_refused_in_plain_words(self) -> None:
        with self.assertRaisesRegex(qr.QrTooLong, "do not fit"):
            qr.encode("a" * 214)

    def test_text_and_bytes_give_the_same_code_and_non_ascii_is_utf8(self) -> None:
        self.assertEqual(qr.encode("café").modules, qr.encode("café".encode("utf-8")).modules)

    def test_the_fixed_patterns_are_where_every_reader_looks_for_them(self) -> None:
        for text in ("hello", LINK, "x" * 213):
            code = qr.encode(text)
            size = code.size
            ring = [(0, 0), (size - 7, 0), (0, size - 7)]
            for ox, oy in ring:
                for dy in range(7):
                    for dx in range(7):
                        expected = max(abs(dx - 3), abs(dy - 3)) != 2
                        self.assertEqual(expected, code.modules[oy + dy][ox + dx], (text[:10], ox, oy, dx, dy))
            for index in range(8, size - 8):
                self.assertEqual(index % 2 == 0, code.modules[6][index])    # timing patterns
                self.assertEqual(index % 2 == 0, code.modules[index][6])
            self.assertTrue(code.modules[size - 8][8])                      # the always-dark module

    def test_the_rendering_is_a_picture_and_never_markup_from_the_text(self) -> None:
        code = qr.encode('<script>alert(1)</script> "&')
        svg = code.svg()
        self.assertTrue(svg.startswith("<svg "))
        self.assertNotIn("script", svg)
        self.assertNotIn("alert", svg)
        self.assertEqual(1, svg.count("<path"))
        self.assertRegex(svg, r'viewBox="0 0 (\d+) \1"')
        picture = code.terminal()
        self.assertEqual({" ", "▀", "▄", "█", "\n"}, set(picture))
        rows = picture.split("\n")
        self.assertEqual((code.size + 4 + 1) // 2, len(rows))
        self.assertTrue(all(len(row) == code.size + 4 for row in rows))

    def test_the_svg_marks_exactly_the_dark_modules(self) -> None:
        code = qr.encode("hello")
        path = re.search(r'<path d="([^"]*)"', code.svg()).group(1)
        dark = set()
        for x, y, width in re.findall(r"M(\d+),(\d+)h(\d+)v1h-\d+z", path):
            for offset in range(int(width)):
                dark.add((int(x) - 4 + offset, int(y) - 4))
        expected = {(x, y) for y, row in enumerate(code.modules) for x, module in enumerate(row) if module}
        self.assertEqual(expected, dark)


@unittest.skipUnless(shutil.which("qrencode"), "the qrencode tool is not installed")
class ReferenceEncoderTests(unittest.TestCase):
    def reference(self, text: str) -> list[str]:
        done = subprocess.run(["qrencode", "-t", "ASCII", "-l", "M", "-m", "0", "-8", "-o", "-", text], capture_output=True, text=True, timeout=30, check=True)
        return ["".join("1" if character == "#" else "0" for character in line[::2]) for line in done.stdout.splitlines()]

    def test_the_matrix_is_identical_to_the_reference_encoders_for_many_inputs(self) -> None:
        random.seed(20261010)
        alphabet = "abcdefghijklmnopqrstuvwxyz0123456789./# :="
        texts = [LINK, "hello", "x" * 213, "x" * 122, "x" * 123, "A" * 14, "A" * 15]
        texts += ["".join(random.choice(alphabet) for _ in range(random.randint(1, 213))).lstrip("-") or "a" for _ in range(60)]
        for text in texts:
            with self.subTest(text[:20] + str(len(text))):
                self.assertEqual(self.reference(text), lines(qr.encode(text)))


if __name__ == "__main__":
    unittest.main()
