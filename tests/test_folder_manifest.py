"""RC-F1a: the shared folder manifest codec (name rules, path bounds, canonical JSON, framing, strict decoding).

The controller's snapshot builder and the worker's placement both import this codec, so these tests stand for both sides.  Nothing here reads a real folder.
"""
from __future__ import annotations

import hashlib
import json
import unittest

from forgecommand import folder_manifest as fm
from forgecommand.folder_manifest import FolderManifestError

BIDI = (0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069)
NOTHING_OMITTED = {"case": 0, "device": 0, "fifo": 0, "link": 0, "mount": 0, "name": 0, "socket": 0}


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canon(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def document(entries: list, omitted: dict | None = None) -> dict:
    return {"entries": entries, "omitted": dict(omitted or NOTHING_OMITTED), "v": 1}


def fentry(path: str, content: bytes = b"x") -> dict:
    return {"h": sha(content), "p": path, "s": len(content), "t": "f"}


def dentry(path: str) -> dict:
    return {"p": path, "t": "d"}


class Refusals(unittest.TestCase):
    def refused(self, code: str, call, *args, **kwargs) -> FolderManifestError:
        with self.assertRaises(FolderManifestError) as caught:
            call(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)
        self.assertEqual(str(caught.exception), fm.REASON_WORDS[code])
        return caught.exception


class NameRuleTests(Refusals):
    def test_accepted_name_comes_back_as_text(self) -> None:
        self.assertEqual(fm.check_name(b"data.csv"), "data.csv")
        self.assertEqual(fm.check_name("résumé 2026.txt"), "résumé 2026.txt")
        self.assertEqual(fm.check_name(".hidden"), ".hidden")
        self.assertEqual(fm.check_name("..."), "...")

    def test_name_refuses_line_feed(self) -> None:
        self.refused(fm.NAME_CONTROL, fm.check_name, b"a\nb")
        self.refused(fm.NAME_CONTROL, fm.check_name, "a\nb")

    def test_name_refuses_carriage_return(self) -> None:
        self.refused(fm.NAME_CONTROL, fm.check_name, b"a\rb")

    def test_name_refuses_tab(self) -> None:
        self.refused(fm.NAME_CONTROL, fm.check_name, b"a\tb")

    def test_name_refuses_escape(self) -> None:
        self.refused(fm.NAME_CONTROL, fm.check_name, b"a\x1b[31mb")

    def test_name_refuses_del_and_c1(self) -> None:
        self.refused(fm.NAME_CONTROL, fm.check_name, b"a\x7fb")
        self.refused(fm.NAME_CONTROL, fm.check_name, "a\u0085b".encode())
        self.refused(fm.NAME_CONTROL, fm.check_name, "a\u009bb")

    def test_name_refuses_every_control(self) -> None:
        for point in [*range(0x00, 0x20), *range(0x7F, 0xA0)]:
            with self.subTest(point=hex(point)):
                self.refused(fm.NAME_CONTROL, fm.check_name, "a" + chr(point) + "b")
                self.refused(fm.NAME_CONTROL, fm.check_name, ("a" + chr(point) + "b").encode())

    def test_name_refuses_bidi_override(self) -> None:
        self.refused(fm.NAME_BIDI, fm.check_name, "invoice‮txt.exe".encode())

    def test_name_refuses_every_bidi_control(self) -> None:
        for point in BIDI:
            with self.subTest(point=hex(point)):
                self.refused(fm.NAME_BIDI, fm.check_name, "a" + chr(point) + "b")
        self.assertEqual(fm.check_name("a⁥b"), "a⁥b")

    def test_name_refuses_invalid_utf8(self) -> None:
        for raw in (b"\xff", b"a\xc3", b"\xc0\xaf", b"\xed\xa0\x80", b"\xf4\x90\x80\x80"):
            with self.subTest(raw=raw):
                self.refused(fm.NAME_NOT_UTF8, fm.check_name, raw)
        self.refused(fm.NAME_NOT_UTF8, fm.check_name, "a\udcffb")

    def test_name_refuses_nfd(self) -> None:
        self.refused(fm.NAME_NOT_NFC, fm.check_name, "caf" + "é")
        self.refused(fm.NAME_NOT_NFC, fm.check_name, ("caf" + "é").encode())
        self.assertEqual(fm.check_name("café"), "café")

    def test_nfc_and_nfd_pair_in_one_folder(self) -> None:
        nfc, nfd = "café".encode(), "café".encode()
        screened = fm.screen_names([nfd, nfc, b"menu.txt"])
        self.assertEqual(screened.accepted, ("café", "menu.txt"))
        self.assertEqual(screened.refused, (nfd,))
        self.assertEqual(screened.collided, ())

    def test_case_pair_both_omitted(self) -> None:
        screened = fm.screen_names(["Report.txt", "notes", "report.TXT"])
        self.assertEqual(screened.accepted, ("notes",))
        self.assertEqual(screened.collided, ("Report.txt", "report.TXT"))
        self.assertEqual(fm.screen_names(["Straße", "STRASSE"]).collided, ("STRASSE", "Straße"))
        self.refused(fm.CASE_COLLISION, fm.encode_manifest, [fm.dir_entry("Data"), fm.dir_entry("data")])
        raw = canon(document([fentry("A"), fentry("a")]))
        self.refused(fm.CASE_COLLISION, fm.decode_manifest, raw)

    def test_case_is_checked_per_directory(self) -> None:
        raw = fm.encode_manifest([fm.dir_entry("one"), fm.dir_entry("two"), fm.file_entry("one/A", b"1"), fm.file_entry("two/a", b"2")])
        self.assertEqual(len(fm.decode_manifest(raw).entries), 4)

    def test_component_255_ok_256_refused(self) -> None:
        self.assertEqual(fm.check_name("a" * 255), "a" * 255)
        self.assertEqual(len(fm.check_name("é" * 127 + "a").encode()), 255)
        self.refused(fm.NAME_LENGTH, fm.check_name, "a" * 256)
        self.refused(fm.NAME_LENGTH, fm.check_name, "é" * 128)

    def test_empty_name_refused(self) -> None:
        self.refused(fm.NAME_LENGTH, fm.check_name, b"")
        self.refused(fm.NAME_LENGTH, fm.check_path, "data//a.csv")
        self.refused(fm.NAME_LENGTH, fm.check_path, "/data")

    def test_path_1024_ok_1025_refused(self) -> None:
        parts = ["a" * 255, "b" * 255, "c" * 255, "d" * 250, "e" * 5]
        path = "/".join(parts)
        self.assertEqual(len(path.encode()), 1024)
        self.assertEqual(fm.check_path(path), tuple(parts))
        self.refused(fm.PATH_LENGTH, fm.check_path, path + "f")
        entries = [fm.dir_entry("/".join(parts[:depth])) for depth in range(1, 5)] + [fm.file_entry(path, b"")]
        self.assertEqual(fm.decode_manifest(fm.encode_manifest(entries)).entries[-1].path, path)

    def test_depth_32_ok_33_refused(self) -> None:
        path = "/".join(["d"] * 32)
        self.assertEqual(len(fm.check_path(path)), 32)
        self.refused(fm.PATH_DEPTH, fm.check_path, path + "/d")

    def test_backslash_refused(self) -> None:
        self.refused(fm.NAME_SEPARATOR, fm.check_name, b"a\\b")
        self.refused(fm.NAME_SEPARATOR, fm.check_name, "a/b")

    def test_dot_and_dotdot_refused(self) -> None:
        self.refused(fm.NAME_DOT, fm.check_name, b".")
        self.refused(fm.NAME_DOT, fm.check_name, b"..")
        self.refused(fm.NAME_DOT, fm.check_path, "data/../secret")
        self.refused(fm.NAME_DOT, fm.check_path, "./data")


class ManifestTests(Refusals):
    def test_encoded_form_is_the_documented_canonical_shape(self) -> None:
        content = b"id,value\n1,2\n"
        raw = fm.encode_manifest([fm.file_entry("data/a.csv", content), fm.dir_entry("data")], {"link": 2})
        expected = ('{"entries":[{"p":"data","t":"d"},{"h":"' + sha(content) + '","p":"data/a.csv","s":' + str(len(content)) + ',"t":"f"}],'
                    '"omitted":{"case":0,"device":0,"fifo":0,"link":2,"mount":0,"name":0,"socket":0},"v":1}')
        self.assertEqual(raw, expected.encode("ascii"))
        self.assertEqual(fm.manifest_digest(raw), sha(raw))
        manifest = fm.decode_manifest(raw, expected_digest=sha(raw))
        self.assertEqual(manifest.raw, raw)
        self.assertEqual(manifest.digest, sha(raw))
        self.assertEqual(manifest.omitted["link"], 2)

    def test_entries_are_sorted_by_utf8_bytes_with_the_parent_first(self) -> None:
        names = ["data/a", "data-x", "\U0001f4c1", "data", "！", "Z"]
        entries = [fm.dir_entry(name) if name == "data" else fm.file_entry(name, name.encode()) for name in names]
        manifest = fm.decode_manifest(fm.encode_manifest(entries))
        self.assertEqual([entry.path for entry in manifest.entries], ["Z", "data", "data-x", "data/a", "！", "\U0001f4c1"])

    def test_duplicate_entry_refused(self) -> None:
        self.refused(fm.DUPLICATE, fm.encode_manifest, [fm.file_entry("a", b"1"), fm.file_entry("a", b"1")])
        self.refused(fm.DUPLICATE, fm.decode_manifest, canon(document([fentry("a"), fentry("a")])))
        self.refused(fm.DUPLICATE, fm.decode_manifest, canon(document([dentry("a"), fentry("a")])))

    def test_unsorted_entries_refused(self) -> None:
        self.refused(fm.UNSORTED, fm.decode_manifest, canon(document([fentry("b"), fentry("a")])))
        self.refused(fm.UNSORTED, fm.decode_manifest, canon(document([dentry("data"), fentry("data/a"), fentry("data-x")])))

    def test_file_whose_parent_is_not_an_earlier_directory_refused(self) -> None:
        self.refused(fm.NO_PARENT, fm.decode_manifest, canon(document([fentry("data/a.csv")])))
        self.refused(fm.NO_PARENT, fm.decode_manifest, canon(document([fentry("data"), fentry("data/a.csv")])))
        self.refused(fm.NO_PARENT, fm.encode_manifest, [fm.dir_entry("data/inner")])

    def test_whitespace_in_manifest_refused(self) -> None:
        spaced = json.dumps(document([fentry("a")]), sort_keys=True, ensure_ascii=True).encode("ascii")
        self.refused(fm.NOT_CANONICAL, fm.decode_manifest, spaced)
        self.refused(fm.NOT_CANONICAL, fm.decode_manifest, canon(document([fentry("a")])) + b"\n")
        self.refused(fm.NOT_CANONICAL, fm.decode_manifest, b" " + canon(document([fentry("a")])))

    def test_raw_non_ascii_in_manifest_refused(self) -> None:
        raw = json.dumps(document([fentry("café")]), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        self.refused(fm.NOT_CANONICAL, fm.decode_manifest, raw)

    def test_non_canonical_encoding_refused(self) -> None:
        good = canon(document([fentry("café")]))
        self.assertIn(b"\\u00e9", good)
        self.assertEqual(fm.decode_manifest(good).entries[0].path, "café")
        self.refused(fm.NOT_CANONICAL, fm.decode_manifest, good.replace(b"\\u00e9", b"\\u00E9"))
        self.refused(fm.NOT_CANONICAL, fm.decode_manifest, canon(document([fentry("a")])).replace(b'"p":"a"', b'"p":"\\u0061"'))
        reordered = {"v": 1, "omitted": NOTHING_OMITTED, "entries": [{"t": "f", "s": 1, "p": "a", "h": sha(b"x")}]}
        unsorted_keys = json.dumps(reordered, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        self.refused(fm.NOT_CANONICAL, fm.decode_manifest, unsorted_keys)
        missing_kind = document([fentry("a")])
        del missing_kind["omitted"]["socket"]
        self.refused(fm.BAD_SHAPE, fm.decode_manifest, canon(missing_kind))

    def test_not_json_or_wrong_shape_refused(self) -> None:
        self.refused(fm.NOT_JSON, fm.decode_manifest, b"{")
        self.refused(fm.NOT_JSON, fm.decode_manifest, b"[" * 100000)
        self.refused(fm.NOT_JSON, fm.decode_manifest, b"")
        self.refused(fm.BAD_SHAPE, fm.decode_manifest, b"[]")
        self.refused(fm.BAD_SHAPE, fm.decode_manifest, b'{"entries":[],"entries":[],"omitted":{},"v":1}')
        self.refused(fm.BAD_VERSION, fm.decode_manifest, canon({**document([]), "v": 2}))
        self.refused(fm.BAD_SHAPE, fm.decode_manifest, canon({**document([]), "v": True}))
        self.refused(fm.BAD_SHAPE, fm.decode_manifest, canon({**document([]), "extra": 1}))
        self.refused(fm.NOT_JSON, fm.decode_manifest, canon(document([{**fentry("a"), "s": 1}])).replace(b'"s":1', b'"s":NaN'))

    def test_bad_file_fields_refused(self) -> None:
        for change in ({"s": True}, {"s": -1}, {"s": 1.0}, {"s": "1"}, {"h": "A" * 64}, {"h": "a" * 63}, {"h": "a" * 64 + "\n"},{"p": 7}, {"extra": 1}):
            with self.subTest(change=change):
                self.refused(fm.BAD_SHAPE, fm.decode_manifest, canon(document([{**fentry("a"), **change}])))
        self.refused(fm.BAD_SHAPE, fm.decode_manifest, canon(document([{**dentry("a"), "s": 0}])))
        self.refused(fm.BAD_SHAPE, fm.decode_manifest, canon(document(["a"])))
        self.refused(fm.BAD_SHAPE, fm.decode_manifest, canon(document([{"p": "a"}])))
        self.refused(fm.BAD_SHAPE, fm.encode_manifest, [fm.FolderEntry("a", "f", size=1, sha256=None)])

    def test_unknown_kind_refused(self) -> None:
        for kind in ("l", "link", "F", ""):
            with self.subTest(kind=kind):
                self.refused(fm.UNKNOWN_KIND, fm.decode_manifest, canon(document([{"p": "a", "t": kind}])))
        self.refused(fm.UNKNOWN_KIND, fm.encode_manifest, [fm.FolderEntry("a", "s")])

    def test_name_rules_hold_inside_the_manifest(self) -> None:
        self.refused(fm.NAME_CONTROL, fm.decode_manifest, canon(document([fentry("a\nb")])))
        self.refused(fm.NAME_BIDI, fm.decode_manifest, canon(document([fentry("a‮b")])))
        self.refused(fm.NAME_NOT_NFC, fm.decode_manifest, canon(document([fentry("café")])))
        self.refused(fm.NAME_NOT_UTF8, fm.decode_manifest, canon(document([fentry("a")])).replace(b'"p":"a"', b'"p":"\\udc80"'))
        self.refused(fm.NAME_SEPARATOR, fm.decode_manifest, canon(document([fentry("a\\b")])))
        self.refused(fm.NAME_DOT, fm.decode_manifest, canon(document([dentry("a"), fentry("a/..")])))
        self.refused(fm.PATH_DEPTH, fm.decode_manifest, canon(document([fentry("/".join(["d"] * 33))])))

    def test_omitted_counts_take_only_the_known_kinds(self) -> None:
        self.assertEqual(fm.OMITTED_KINDS, ("case", "device", "fifo", "link", "mount", "name", "socket"))
        self.refused(fm.BAD_SHAPE, fm.encode_manifest, [], {"hardlink": 1})
        self.refused(fm.BAD_SHAPE, fm.encode_manifest, [], {"link": -1})
        self.refused(fm.BAD_SHAPE, fm.encode_manifest, [], {"link": True})
        self.refused(fm.BAD_SHAPE, fm.decode_manifest, canon(document([], {**NOTHING_OMITTED, "extra": 0})))

    def test_digest_mismatch_refused(self) -> None:
        raw = fm.encode_manifest([fm.file_entry("a", b"1")])
        self.refused(fm.DIGEST_MISMATCH, fm.decode_manifest, raw, expected_digest="0" * 64)

    def test_limits_refuse_more_entries_bytes_or_file_bytes(self) -> None:
        raw = fm.encode_manifest([fm.file_entry("a", b"12345"), fm.file_entry("b", b"123")])
        self.assertEqual(len(fm.decode_manifest(raw, limits=fm.FrameLimits(max_entries=2, max_total_bytes=8, max_file_bytes=5)).entries), 2)
        self.refused(fm.OVER_LIMIT, fm.decode_manifest, raw, limits=fm.FrameLimits(max_entries=1))
        self.refused(fm.OVER_LIMIT, fm.decode_manifest, raw, limits=fm.FrameLimits(max_total_bytes=7))
        self.refused(fm.OVER_LIMIT, fm.decode_manifest, raw, limits=fm.FrameLimits(max_file_bytes=4))

    def test_manifest_over_2_mib_refused(self) -> None:
        self.assertEqual(fm.MAX_MANIFEST_BYTES, 2 * 1024 * 1024)
        entries = [fm.file_entry(f"file-{index:06d}", b"") for index in range(25000)]
        self.refused(fm.MANIFEST_SIZE, fm.encode_manifest, entries)
        self.refused(fm.MANIFEST_SIZE, fm.decode_manifest, b" " * (fm.MAX_MANIFEST_BYTES + 1))
        header = (fm.MAX_MANIFEST_BYTES + 1).to_bytes(8, "big")
        self.refused(fm.MANIFEST_SIZE, fm.read_manifest_length, header)
        self.refused(fm.MANIFEST_SIZE, fm.decode_frame, header + b"{}")


class FrameTests(Refusals):
    def build(self) -> tuple[bytes, bytes]:
        raw = fm.encode_manifest([fm.dir_entry("data"), fm.dir_entry("empty"), fm.file_entry("data/a.csv", b"a,b\n"), fm.file_entry("data/b.bin", b"\x00\xff")])
        return raw, fm.encode_frame(raw, [b"a,b\n", b"\x00\xff"])

    def test_frame_round_trip_with_an_empty_directory(self) -> None:
        raw, frame = self.build()
        self.assertEqual(frame, len(raw).to_bytes(8, "big") + raw + b"a,b\n\x00\xff")
        self.assertEqual(fm.read_manifest_length(frame[:8]), len(raw))
        decoded = fm.decode_frame(frame, expected_digest=sha(raw))
        self.assertEqual([entry.path for entry in decoded.manifest.entries], ["data", "data/a.csv", "data/b.bin", "empty"])
        self.assertEqual([(entry.path, content) for entry, content in decoded.files], [("data/a.csv", b"a,b\n"), ("data/b.bin", b"\x00\xff")])

    def test_astral_name_round_trip(self) -> None:
        name = "\U0001f4c1 notes \U00020000.txt"
        raw = fm.encode_manifest([fm.file_entry(name, b"text")])
        self.assertIn(b"\\ud83d\\udcc1", raw)
        self.assertTrue(raw.isascii())
        decoded = fm.decode_frame(fm.encode_frame(raw, [b"text"]))
        self.assertEqual(decoded.files[0][0].path, name)
        self.assertEqual(decoded.files[0][1], b"text")

    def test_hard_link_pair_copied_twice(self) -> None:
        content = b"same bytes under two names"
        raw = fm.encode_manifest([fm.file_entry("first.txt", content), fm.file_entry("second.txt", content)])
        frame = fm.encode_frame(raw, [content, content])
        self.assertEqual(frame.count(content), 2)
        decoded = fm.decode_frame(frame, limits=fm.FrameLimits(max_entries=2, max_total_bytes=2 * len(content)))
        self.assertEqual([entry.path for entry, _ in decoded.files], ["first.txt", "second.txt"])
        self.refused(fm.OVER_LIMIT, fm.decode_frame, frame, limits=fm.FrameLimits(max_total_bytes=2 * len(content) - 1))

    def test_trailing_bytes_refused(self) -> None:
        _, frame = self.build()
        self.refused(fm.TRAILING, fm.decode_frame, frame + b"\x00")
        empty = fm.encode_frame(fm.encode_manifest([]), [])
        self.refused(fm.TRAILING, fm.decode_frame, empty + b"x")

    def test_truncated_frame_refused(self) -> None:
        raw, frame = self.build()
        for cut in (0, 7, 8, 8 + len(raw) - 1, len(frame) - 1):
            with self.subTest(cut=cut):
                self.refused(fm.TRUNCATED, fm.decode_frame, frame[:cut])
        self.refused(fm.TRUNCATED, fm.read_manifest_length, b"\x00" * 7)

    def test_tampered_frame_refused(self) -> None:
        raw, frame = self.build()
        flipped = bytearray(frame)
        flipped[-1] ^= 0x01
        self.refused(fm.FILE_HASH, fm.decode_frame, bytes(flipped))
        longer = (len(raw) + 1).to_bytes(8, "big") + frame[8:]
        self.refused(fm.NOT_JSON, fm.decode_frame, longer)
        renamed = frame.replace(b'"p":"empty"', b'"p":"emptz"')
        self.assertEqual(len(renamed), len(frame))
        self.assertIsNotNone(fm.decode_frame(renamed))
        self.refused(fm.DIGEST_MISMATCH, fm.decode_frame, renamed, expected_digest=sha(raw))

    def test_encoder_refuses_content_that_does_not_match_the_manifest(self) -> None:
        raw, _ = self.build()
        self.refused(fm.FILE_COUNT, fm.encode_frame, raw, [b"a,b\n"])
        self.refused(fm.FILE_LENGTH, fm.encode_frame, raw, [b"a,b\n", b"\x00"])
        self.refused(fm.FILE_HASH, fm.encode_frame, raw, [b"a,b\n", b"\x00\xfe"])
        self.refused(fm.NOT_CANONICAL, fm.encode_frame, raw + b" ", [b"a,b\n", b"\x00\xff"])


class SendingAndWordsTests(Refusals):
    def test_nothing_omitted_allows_sending(self) -> None:
        self.assertTrue(fm.allows_sending(NOTHING_OMITTED))
        self.assertTrue(fm.allows_sending({}))

    def test_any_omission_keeps_the_step_local_unless_partial_ok_is_true(self) -> None:
        for kind in fm.OMITTED_KINDS:
            with self.subTest(kind=kind):
                counts = {**NOTHING_OMITTED, kind: 1}
                self.assertFalse(fm.allows_sending(counts))
                self.assertFalse(fm.allows_sending(counts, partial_ok=1))
                self.assertFalse(fm.allows_sending(counts, partial_ok="yes"))
                self.assertTrue(fm.allows_sending(counts, partial_ok=True))
        self.refused(fm.BAD_SHAPE, fm.allows_sending, {"other": 0})

    def test_names_are_escaped_for_words(self) -> None:
        self.assertEqual(fm.escape_name(b"a\nb"), "a\\x0ab")
        self.assertEqual(fm.escape_name("a‮b"), "a\\xe2\\x80\\xaeb")
        self.assertEqual(fm.escape_name(b"\xff\\"), "\\xff\\x5c")
        self.assertEqual(fm.escape_name("a\udcffb"), "a\\xffb")
        self.assertEqual(fm.escape_name("plain-name.txt"), "plain-name.txt")
        long_name = fm.escape_name(b"\n" * 300)
        self.assertTrue(long_name.endswith("..."))
        self.assertLessEqual(len(long_name), 4 * fm.MAX_ESCAPED_BYTES + 3)
        shown = fm.shown_names([b"one\n", b"two\r", b"three\t", b"four\x1b"])
        self.assertEqual(shown, ("one\\x0a", "two\\x0d", "three\\x09"))
        for words in shown:
            self.assertTrue(words.isascii() and words.isprintable())

    def test_a_refusal_never_carries_the_hostile_name(self) -> None:
        hostile = "a‮\n\x1bb"
        error = self.refused(fm.NAME_CONTROL, fm.check_name, hostile)
        self.assertNotIn("\n", str(error))
        self.assertTrue(str(error).isascii())
        for code in fm.REASON_CODES:
            with self.subTest(code=code):
                self.assertIn(code, fm.REASON_WORDS)
                self.assertTrue(fm.REASON_WORDS[code].isascii())
        self.assertEqual(len(set(fm.REASON_CODES)), len(fm.REASON_CODES))


if __name__ == "__main__":
    unittest.main()
