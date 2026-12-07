"""Content-Range, verdict, multipart, and exchange tests. This list is complete for the required branches."""

import io
import os
import unittest

from range_resume_check.cli import main

_PINNED = "--abc\nContent-Range: bytes 0-1/10\n\nXY\n--abc--"
_TAG = '"abc"'
_TYPE = "multipart/byteranges; boundary=abc"


def _exchange(pairs):
    return "".join("%s: %s\n" % (key, value) for key, value in pairs)


def _append_ok():
    return _exchange([
        ("method", "GET"), ("length", "10"), ("partial-bytes", "0"),
        ("received-bytes", "2"), ("range", "bytes=0-1"),
        ("etag-first", _TAG), ("etag", _TAG), ("status", "206"),
        ("content-range", "bytes 0-1/10"),
    ])


class ReplyTests(unittest.TestCase):
    def run_cli(self, argv, opener=None):
        out, err = io.StringIO(), io.StringIO()
        code = main(list(argv), out, err, opener)
        self.assertIsInstance(code, int)
        self.assertIn(code, (0, 1, 2))
        return code, out.getvalue(), err.getvalue()

    def verdict(self, opener=None, **flags):
        order = (
            "status", "length", "partial-bytes", "received-bytes", "range",
            "content-range", "content-type", "etag-first", "etag", "body",
        )
        argv = ["verdict"]
        for name in order:
            if name in flags:
                argv.extend(["--" + name, flags[name]])
        return self.run_cli(argv, opener)

    def base(self, **flags):
        values = {
            "status": "206", "length": "10", "partial-bytes": "0",
            "received-bytes": "2", "content-range": "bytes 0-1/10",
            "etag": _TAG, "etag-first": _TAG,
        }
        explicit = "content-range" in flags
        values.update(flags)
        ctype = values.get("content-type") or ""
        if ctype.lower().startswith("multipart/byteranges") and not explicit:
            values.pop("content-range", None)
        return values

    def mp(self, body, ctype=_TYPE, span="bytes=0-1,2-3", **flags):
        def opener(path):
            return body
        flags.update({"content-type": ctype, "range": span, "body": "BODY"})
        return self.verdict(opener=opener, **self.base(**flags))

    def check_text(self, text, tail=None):
        opened = []

        def opener(path):
            if path == "BODY":
                opened.append(path)
                raise AssertionError("body opened")
            if path != "FILE":
                raise AssertionError(path)
            return text

        return self.run_cli(["check", "FILE"] + (tail or []), opener) + (opened,)

    def V(self, code, flags, need=(), absent=(), err="", counts=(), opener=None, opened=None):
        got, out, e = self.verdict(opener=opener, **flags)
        self.assertEqual(got, code)
        if err:
            self.assertIn(err, e)
            self.assertEqual(out, "")
        else:
            self.assertEqual(e, "")
        for item in need:
            self.assertIn(item, out)
        for item in absent:
            self.assertNotIn(item, out)
        for key, count in counts:
            self.assertEqual(out.count(key), count)
        if opened is not None:
            self.assertEqual(opened, [])

    def M(self, code, body="nope", ctype=_TYPE, span="bytes=0-1,2-3", need=(), absent=(), err="", counts=(), **flags):
        got, out, e = self.mp(body, ctype, span, **flags)
        self.assertEqual(got, code)
        if err:
            self.assertIn(err, e)
            self.assertEqual(out, "")
        else:
            self.assertEqual(e, "")
        for item in need:
            self.assertIn(item, out)
        for item in absent:
            self.assertNotIn(item, out)
        for key, count in counts:
            self.assertEqual(out.count(key), count)

    def C(self, text, code, need=(), absent=(), err="", tail=None, empty_open=False):
        got, out, e, opened = self.check_text(text, tail)
        self.assertEqual(got, code)
        if err:
            self.assertIn(err, e)
            self.assertEqual(out, "")
        else:
            self.assertEqual(e, "")
        for item in need:
            self.assertIn(item, out)
        for item in absent:
            self.assertNotIn(item, out)
        if empty_open:
            self.assertEqual(opened, [])

    def blind(self, body="nope"):
        opened = []

        def opener(path):
            opened.append(path)
            return body

        return opener, opened

    def U(self, argv, err, opener):
        got, out, e = self.run_cli(argv, opener)
        self.assertEqual(got, 2)
        self.assertEqual(out, "")
        self.assertIn(err, e)

    def test_append_ok(self):
        self.V(0, self.base(), ("safe to append at byte 0", "verdict: append\n"))

    def test_full_representation(self):
        self.V(0, {
            "status": "200", "length": "10", "partial-bytes": "0", "content-range": "not a range",
        }, ("full-representation", "verdict: replace\n"), ("content-range-invalid",))

    def test_not_partial(self):
        self.V(0, {"status": "416", "length": "10", "partial-bytes": "0"}, ("not-partial", "verdict: discard\n"))

    def test_length_differs(self):
        self.V(0, {
            "status": "416", "length": "10", "partial-bytes": "0", "content-range": "bytes */11",
        }, ("unsatisfied length 11 does not match representation length 10",))

    def test_content_range_invalid(self):
        self.V(1, self.base(**{"content-range": "bytes */10"}), ("content-range-invalid", "verdict: discard\n"))

    def test_complete_length_message(self):
        self.V(1, self.base(length="100", **{"content-range": "bytes 0-9/200", "received-bytes": "10"}), (
            "complete length 200 does not match representation length 100",
        ), ("length-differs", "start-mismatch"))

    def test_c_le_l_one_generic(self):
        self.V(1, self.base(length="100", **{"content-range": "bytes 0-9/5", "received-bytes": "10"}), (
            "invalid Content-Range; do not recombine",
        ), ("complete length",), counts=(("content-range-invalid", 1),))

    def test_start_mismatch(self):
        self.V(1, self.base(**{"partial-bytes": "5"}), ("first byte 0 does not equal partial length 5",), ("append-ok",))

    def test_body_length(self):
        self.V(1, self.base(**{"received-bytes": "3"}), ("received 3 bytes; Content-Range covers 2",))

    def test_etag_missing(self):
        flags = self.base()
        del flags["etag"]
        self.V(1, flags, ("etag-missing",), ("etag-not-strong",), counts=(("etag-missing", 1),))

    def test_etag_not_strong_once(self):
        self.V(1, self.base(etag='W/"abc"', **{"etag-first": 'W/"def"'}), counts=(("etag-not-strong", 1),))

    def test_etag_changed(self):
        self.V(1, self.base(**{"etag-first": '"def"'}), ("etag-changed",))

    def test_status_not_reusable_not_multipart(self):
        opener, opened = self.blind()
        self.V(1, {
            "status": "500", "length": "10", "partial-bytes": "0", "content-type": _TYPE, "body": "BODY",
        }, ("status-not-reusable",), ("no-boundary",), opener=opener, opened=opened)

    def test_no_boundary(self):
        self.M(1, ctype="multipart/byteranges", need=("no-boundary",))

    def test_content_range_in_header_section(self):
        self.M(1, _PINNED, need=("content-range-in-header-section",), absent=("parts-ok",), **{"content-range": "bytes 0-1/10"})

    def test_multipart_for_single_range(self):
        self.M(1, span="bytes=0-1", need=("multipart-for-single-range",))

    def test_items_alpha_multipart_single(self):
        self.M(1, span="items=alpha", need=("multipart-for-single-range",), absent=("invalid-spec",))

    def test_part_missing_content_range(self):
        self.M(1, "--abc\nContent-Type: text/plain\n\nXY\n--abc--", need=("part-missing-content-range",))

    def test_quoted_boundary(self):
        self.M(0, _PINNED, 'multipart/byteranges; boundary="abc"', need=("quoted-boundary", "parts-ok"))

    def test_bad_boundary(self):
        self.M(1, ctype="multipart/byteranges; boundary=ab!", need=("bad-boundary",), absent=("no-boundary",))

    def test_legacy_byteranges(self):
        opener, opened = self.blind()
        self.V(0, self.base(**{"content-type": "multipart/x-byteranges", "body": "BODY"}), (
            "legacy-byteranges", "verdict: discard\n",
        ), opener=opener, opened=opened)

    def test_parts_ok(self):
        self.M(0, _PINNED, need=("this tool does not join them", "verdict: parts-ok\n"))

    def test_unknown_unit_content_range_is_error(self):
        self.V(1, self.base(**{"content-range": "items 0-1/10"}), ("error unknown-unit content-range:", "section 14.4"))

    def test_invalid_range_on_multipart_not_single(self):
        opener, opened = self.blind(_PINNED)
        self.V(1, self.base(**{"content-type": _TYPE, "range": "bytes=", "body": "BODY"}), (
            "invalid-spec",
        ), ("multipart-for-single-range",), opener=opener, opened=opened)

    def test_missing_range_on_multipart_exit_2(self):
        opener, opened = self.blind(_PINNED)
        self.V(2, self.base(**{"content-type": _TYPE, "body": "BODY"}), err="missing --range", opener=opener, opened=opened)

    def test_boundary_name_case(self):
        self.M(0, _PINNED, "multipart/byteranges; Boundary=abc", need=("parts-ok",))

    def test_boundary_unescape(self):
        self.M(0, "--ab\nContent-Range: bytes 0-1/10\n\nXY\n--ab--", 'multipart/byteranges; boundary="a\\b"', need=("quoted-boundary",), absent=("no-boundary",))

    def test_pinned_body_length_2(self):
        self.M(0, _PINNED, need=("parts-ok",), absent=("body-length",))

    def test_l_before_f_no_start_mismatch(self):
        self.V(1, self.base(**{"content-range": "bytes 5-4/10"}), absent=("start-mismatch",), counts=(("content-range-invalid", 1),))

    def test_416_missing_content_range_exit_0(self):
        self.V(0, {"status": "416", "length": "10", "partial-bytes": "0"}, absent=("content-range-invalid", "length-differs"))

    def test_star_c_on_206(self):
        self.V(1, self.base(**{"content-range": "bytes */10"}), ("content-range-invalid",))

    def test_one_part_after_two_specs(self):
        self.M(0, _PINNED, absent=("multipart-for-single-range",))

    def test_preamble_crlf_and_other(self):
        good = "\r\n--abc\r\nContent-Range: bytes 0-1/10\r\n\r\nXY\r\n--abc--"
        self.M(0, good, need=("parts-ok",))
        self.M(1, "\n\n" + _PINNED, need=("no-boundary",))

    def test_duplicate_boundary(self):
        self.M(1, ctype="multipart/byteranges; boundary=aa; boundary=bb", need=("bad-boundary",))

    def test_parameter_missing_equals(self):
        self.M(1, ctype="multipart/byteranges; boundary", need=("bad-boundary",))

    def test_unclosed_quote(self):
        self.M(1, ctype='multipart/byteranges; boundary="abc', need=("bad-boundary",))

    def test_boundary_longer_than_70(self):
        self.M(1, ctype="multipart/byteranges; boundary=" + ("a" * 71), need=("bad-boundary",))

    def test_boundary_bad_character(self):
        self.M(1, ctype="multipart/byteranges; boundary=ab.c", need=("bad-boundary",))

    def test_boundary_quoted_empty_is_no_boundary(self):
        self.M(1, ctype='multipart/byteranges; boundary=""', need=("no-boundary",), absent=("bad-boundary",))

    def test_boundary_unquoted_empty_is_bad(self):
        self.M(1, ctype="multipart/byteranges; boundary=", need=("bad-boundary",), absent=("no-boundary",))

    def test_boundary_space_form(self):
        self.M(1, ctype="multipart/byteranges boundary=x", need=("bad-boundary",), absent=("no-boundary",), counts=(("bad-boundary", 1),))

    def test_other_part_header_exit_2(self):
        self.M(2, "--abc\nX-Other: z\nContent-Range: bytes 0-1/10\n\nXY\n--abc--", err="bad multipart frame")

    def test_second_content_range(self):
        self.M(1, "--abc\nContent-Range: bytes 0-1/10\nContent-Range: bytes 0-1/10\n\nXY\n--abc--", absent=("body-length",), counts=(("content-range-invalid", 1),))

    def test_missing_close(self):
        self.M(1, "--abc\nContent-Range: bytes 0-1/10\n\nXY\n", need=("part-missing-content-range",))

    def test_zero_parts(self):
        self.M(1, "--abc--\n", need=("part-missing-content-range",))

    def test_epilogue_ignored(self):
        self.M(0, _PINNED + "\n\tignored", need=("parts-ok",))

    def test_header_without_colon_exit_2(self):
        self.M(2, "--abc\nNotAHeader\n\nXY\n--abc--", err="bad multipart frame")

    def test_unknown_exchange_key(self):
        self.C(_append_ok() + "host: example.org\n", 2, err="unknown key")

    def test_duplicate_exchange_key(self):
        self.C("method: GET\n" + _append_ok(), 2, err="duplicate key")

    def test_blank_line(self):
        self.C(_append_ok().replace("status: 206\n", "\nstatus: 206\n"), 2, err="blank line")

    def test_missing_required_key(self):
        self.C(_append_ok().replace("method: GET\n", ""), 2, err="missing method")

    def test_bad_held_etag(self):
        self.C(_append_ok() + "held-etag: maybe\n", 2, err="bad held-etag")

    def test_exchange_htab_and_cr(self):
        self.C(_append_ok().replace("GET", "G\tET"), 2, err="bad exchange byte")
        self.C("method: GET\r\nlength: 10\n", 2, err="bad exchange byte")

    def test_trailing_crlf_accepted(self):
        self.C(_append_ok()[:-1] + "\r\n", 0, ("verdict: append\n",))

    def test_missing_received_on_single_part(self):
        self.V(2, {
            "status": "206", "length": "10", "partial-bytes": "0", "content-range": "bytes 0-1/10",
        }, err="missing --received-bytes")

    def test_body_on_single_part_exit_2(self):
        opener, opened = self.blind()
        self.V(2, self.base(body="BODY"), err="unexpected --body", opener=opener, opened=opened)

    def test_missing_body_on_multipart_verdict(self):
        self.V(2, self.base(**{"content-type": _TYPE, "range": "bytes=0-1,2-3"}), err="missing --body")

    def test_missing_body_on_multipart_check(self):
        text = _exchange([
            ("method", "GET"), ("length", "10"), ("partial-bytes", "0"), ("received-bytes", "2"),
            ("range", "bytes=0-1,2-3"), ("status", "206"), ("content-type", _TYPE),
        ])
        self.C(text, 2, err="missing --body", empty_open=True)

    def test_opener_too_large(self):
        self.U(["check", "FILE"], "file too large", lambda path: "x" * 65537)

    def test_opener_oserror(self):
        def opener(path):
            raise OSError("no")
        self.U(["check", "FILE"], "file unreadable", opener)

    def test_opener_decode_error(self):
        def opener(path):
            raise UnicodeDecodeError("utf-8", b"\xff", 0, 1, "bad")
        self.U(["check", "FILE"], "file is not utf-8", opener)

    def test_body_htab_exit_2(self):
        self.M(2, "--abc\nContent-Range: bytes 0-1/10\n\nX\t\n--abc--", err="bad body")

    def test_body_nul_exit_2(self):
        self.M(2, "--abc\nContent-Range: bytes 0-1/10\n\nX\x00\n--abc--", err="bad body")

    def test_body_stray_cr_exit_2(self):
        self.M(2, "--abc\nContent-Range: bytes 0-1/10\n\nX\rY\n--abc--", err="bad body")

    def test_star_c_equal_on_416(self):
        self.V(0, {
            "status": "416", "length": "10", "partial-bytes": "0", "content-range": "bytes */10",
        }, absent=("length-differs", "content-range-invalid"))

    def test_flc_on_416(self):
        self.V(1, {
            "status": "416", "length": "10", "partial-bytes": "0", "content-range": "bytes 0-1/10",
        }, ("content-range-invalid",), ("length-differs",))

    def test_absent_range_means_no_range(self):
        text = _exchange([
            ("method", "GET"), ("length", "10"), ("partial-bytes", "0"), ("received-bytes", "1"),
            ("if-range", _TAG), ("etag-first", _TAG), ("status", "200"),
        ])
        self.C(text, 1, ("if-range-without-range", "expected-status: 200\n", "verdict: replace\n"))

    def test_empty_range_exit_2(self):
        self.C(_append_ok().replace("range: bytes=0-1\n", "range:\n"), 2, err="empty range")

    def test_check_no_range_and_no_if_range_exit_2(self):
        self.C(_append_ok().replace("range: bytes=0-1\n", ""), 2, err="missing --range")

    def test_body_ignored_on_status_200(self):
        opened = []

        def opener(path):
            opened.append(path)
            raise AssertionError(path)

        self.V(0, {
            "status": "200", "length": "10", "body": "BODY", "partial-bytes": "0", "range": "bytes=0-1",
        }, ("verdict: replace\n",), opener=opener, opened=opened)

    def test_x_byteranges_body_not_exit_2(self):
        opener, opened = self.blind()
        self.V(0, {
            "status": "206", "length": "10", "body": "BODY", "partial-bytes": "0",
            "content-type": "multipart/x-byteranges; boundary=abc", "range": "bytes=0-1,2-3",
        }, ("legacy-byteranges",), opener=opener, opened=opened)

    def test_invalid_range_on_x_byteranges(self):
        opener, opened = self.blind()
        self.V(1, {
            "status": "206", "length": "10", "body": "BODY", "partial-bytes": "0",
            "content-type": "Multipart/X-ByteRanges", "range": "bytes=",
        }, ("invalid-spec", "legacy-byteranges", "verdict: discard\n"), opener=opener, opened=opened)

    def test_invalid_range_on_single_part(self):
        self.V(1, self.base(range="bytes="), ("invalid-spec", "verdict: discard\n"), ("append-ok",))

    def test_check_ignores_body_on_non_206(self):
        text = _exchange([
            ("method", "GET"), ("length", "10"), ("partial-bytes", "0"), ("received-bytes", "2"),
            ("range", "bytes=0-1"), ("status", "200"),
        ])
        self.C(text, 0, ("verdict: replace\n", "status-differs-from-rfc"), tail=["--body", "BODY"], empty_open=True)

    def test_check_weak_if_range_discards(self):
        text = _append_ok().replace("range: bytes=0-1\n", 'range: bytes=0-1\nif-range: W/"abc"\n')
        self.C(text, 1, ("weak-if-range", "verdict: discard\n"), ("append-ok",))

    def test_check_sample_files(self):
        root = os.path.join(os.path.dirname(__file__), os.pardir)
        good = os.path.join(root, "samples", "append-ok.exchange")
        bad = os.path.join(root, "samples", "start-mismatch.exchange")
        code, out, err = self.run_cli(["check", good])
        self.assertEqual((code, err), (0, ""))
        self.assertIn("verdict: append\n", out)
        code, out, err = self.run_cli(["check", bad])
        self.assertEqual((code, err), (1, ""))
        self.assertIn("start-mismatch", out)
        self.assertIn("verdict: discard\n", out)
        for path in (good, bad):
            with open(path, "rb") as handle:
                raw = handle.read()
            self.assertNotIn(b"\r", raw)
            self.assertNotIn(b"\x00", raw)
            raw.decode("ascii")

    def test_readme_sections_and_example(self):
        root = os.path.join(os.path.dirname(__file__), os.pardir)
        sample = os.path.join(root, "samples", "append-ok.exchange")
        _code, out, _err = self.run_cli(["check", sample])
        with open(os.path.join(root, "README.md"), "r", encoding="utf-8") as handle:
            text = handle.read()
        self.assertIn(out, text)
        self.assertIn("## What it checks\n", text)
        self.assertIn("## Scope and non-goals\n", text)
        self.assertIn("## Contributing\n", text)
        self.assertIn("RFC 9110 section 8.8.2.2", text)
        self.assertNotIn(chr(64), text)


if __name__ == "__main__":
    unittest.main()
