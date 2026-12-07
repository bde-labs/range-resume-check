"""parse-range and expect tests. This list is complete for the required branches."""

import io
import json
import os
import random
import unittest

from range_resume_check.cli import main

_USAGE = "usage: range-resume-check parse-range|expect|verdict|check\n"


class RangeTests(unittest.TestCase):
    def run_cli(self, argv):
        out = io.StringIO()
        err = io.StringIO()
        code = main(list(argv), out, err, None)
        self.assertIsInstance(code, int)
        self.assertIn(code, (0, 1, 2))
        return code, out.getvalue(), err.getvalue()

    def parse(self, spec, length="10000"):
        return self.run_cli(["parse-range", spec, "--length", str(length)])

    def expect(self, argv):
        return self.run_cli(["expect", "--length", "100"] + list(argv))

    def test_invalid_empty(self):
        for spec in ("", "   ", "\t"):
            code, out, err = self.parse(spec, "10")
            self.assertEqual(code, 1)
            self.assertIn("invalid-spec", out)
            self.assertIn("(empty)", out)
            self.assertEqual(err, "")
            self.assertNotIn("expected-status:", out)

    def test_invalid_missing_equals(self):
        code, out, err = self.parse("bytes", "10")
        self.assertEqual(code, 1)
        self.assertIn("(missing-equals)", out)
        self.assertEqual(err, "")

    def test_invalid_bad_unit(self):
        code, out, _err = self.parse("=0-1", "10")
        self.assertEqual(code, 1)
        self.assertIn("(bad-unit)", out)

    def test_invalid_bad_character(self):
        code, out, _err = self.parse("items=0 1", "10")
        self.assertEqual(code, 1)
        self.assertIn("(bad-character)", out)

    def test_invalid_empty_spec(self):
        code, out, _err = self.parse("bytes=", "10")
        self.assertEqual(code, 1)
        self.assertIn("(empty-spec)", out)

    def test_invalid_trailing_comma(self):
        code, out, _err = self.parse("bytes=,0-1", "10")
        self.assertEqual(code, 1)
        self.assertIn("(trailing-comma)", out)

    def test_invalid_too_many_specs(self):
        ok = "bytes=" + ",".join(["0-0"] * 32)
        code, out, _err = self.parse(ok, "10")
        self.assertEqual(code, 0)
        self.assertNotIn("too-many-specs", out)
        bad = "bytes=" + ",".join(["0-0"] * 33)
        code, out, _err = self.parse(bad, "10")
        self.assertEqual(code, 1)
        self.assertIn("(too-many-specs)", out)

    def test_invalid_numeral_too_long(self):
        code, out, _err = self.parse("bytes=" + ("9" * 40) + "-", "10")
        self.assertEqual(code, 0)
        self.assertNotIn("numeral-too-long", out)
        code, out, _err = self.parse("bytes=" + ("9" * 41) + "-", "10")
        self.assertEqual(code, 1)
        self.assertIn("(numeral-too-long)", out)

    def test_invalid_bad_suffix(self):
        for spec in ("bytes=-", "bytes=--1"):
            code, out, _err = self.parse(spec, "10")
            self.assertEqual(code, 1)
            self.assertIn("(bad-suffix)", out)

    def test_invalid_other_range(self):
        code, out, _err = self.parse("bytes=0-1-2", "10")
        self.assertEqual(code, 1)
        self.assertIn("(other-range)", out)

    def test_invalid_last_before_first(self):
        code, out, _err = self.parse("bytes=5-4", "10")
        self.assertEqual(code, 1)
        self.assertIn("(last-before-first)", out)

    def test_unknown_unit_items_alpha(self):
        code, out, err = self.run_cli(
            ["parse-range", "items=alpha", "--length", "10", "--json"]
        )
        self.assertEqual(code, 0)
        self.assertEqual(err, "")
        payload = json.loads(out)
        self.assertEqual(payload["ranges"], [])
        self.assertEqual(payload["findings"][0]["code"], "unknown-unit")
        self.assertEqual(payload["findings"][0]["where"], "unit")
        self.assertEqual(payload["findings"][0]["severity"], "info")
        self.assertIn("section 14.2", payload["findings"][0]["message"])

    def test_open_range_not_bad_suffix(self):
        code, out, _err = self.parse("bytes=9500-", "10000")
        self.assertEqual(code, 0)
        self.assertIn("range 1: 9500-9999 satisfiable", out)
        self.assertNotIn("bad-suffix", out)

    def test_open_unsatisfiable_last_null(self):
        code, out, _err = self.run_cli(
            ["parse-range", "bytes=500-", "--length", "100", "--json"]
        )
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(
            payload["ranges"],
            [{"first": 500, "last": None, "satisfiable": False}],
        )
        code, out, _err = self.run_cli(
            ["parse-range", "bytes=0-", "--length", "0", "--json"]
        )
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(
            payload["ranges"],
            [{"first": 0, "last": None, "satisfiable": False}],
        )
        code, out, _err = self.run_cli(
            ["parse-range", "bytes=500-999", "--length", "100", "--json"]
        )
        payload = json.loads(out)
        self.assertEqual(
            payload["ranges"],
            [{"first": 500, "last": 999, "satisfiable": False}],
        )

    def test_example_0_499(self):
        code, out, _err = self.parse("bytes=0-499")
        self.assertEqual(code, 0)
        self.assertIn("range 1: 0-499 satisfiable\n", out)

    def test_example_500_999(self):
        code, out, _err = self.parse("bytes=500-999")
        self.assertEqual(code, 0)
        self.assertIn("range 1: 500-999 satisfiable\n", out)

    def test_example_suffix_and_open(self):
        for spec in ("bytes=-500", "bytes=9500-"):
            code, out, _err = self.parse(spec)
            self.assertEqual(code, 0)
            self.assertIn("range 1: 9500-9999 satisfiable\n", out)

    def test_example_first_and_last(self):
        code, out, _err = self.parse("bytes=0-0,-1")
        self.assertEqual(code, 0)
        self.assertIn("range 1: 0-0 satisfiable\n", out)
        self.assertIn("range 2: 9999-9999 satisfiable\n", out)

    def test_example_ows(self):
        code, out, _err = self.parse("bytes= 0-999, 4500-5499, -1000")
        self.assertEqual(code, 0)
        self.assertIn("range 1: 0-999 satisfiable\n", out)
        self.assertIn("range 2: 4500-5499 satisfiable\n", out)
        self.assertIn("range 3: 9000-9999 satisfiable\n", out)

    def test_example_adjacent(self):
        code, out, _err = self.parse("bytes=500-600,601-999")
        self.assertEqual(code, 0)
        self.assertNotIn("overlap-many", out)
        self.assertIn("range 1: 500-600 satisfiable\n", out)
        self.assertIn("range 2: 601-999 satisfiable\n", out)

    def test_overlap_two_silent(self):
        code, out, _err = self.parse("bytes=500-700,601-999")
        self.assertEqual(code, 0)
        self.assertNotIn("overlap-many", out)

    def test_overlap_chain_once(self):
        code, out, _err = self.parse("bytes=0-5,5-10,10-15", "100")
        self.assertEqual(code, 0)
        self.assertEqual(out.count("overlap-many"), 1)
        self.assertIn("summary: errors=0 warnings=1 info=0\n", out)

    def test_overlap_length_600_no_warn(self):
        code, out, _err = self.parse("bytes=0-999,500-1500,900-2000", "600")
        self.assertEqual(code, 0)
        self.assertNotIn("overlap-many", out)
        self.assertIn("range 1: 0-599 satisfiable\n", out)
        self.assertIn("range 2: 500-599 satisfiable\n", out)
        self.assertIn("range 3: unsatisfiable\n", out)

    def test_out_of_order_two_inversions(self):
        code, out, _err = self.parse("bytes=10-20,0-5,1-2", "100")
        self.assertEqual(code, 0)
        self.assertEqual(out.count("out-of-order"), 1)

    def test_out_of_order_equal_starts(self):
        code, out, _err = self.parse("bytes=0-1,0-2", "100")
        self.assertEqual(code, 0)
        self.assertEqual(out.count("out-of-order"), 1)

    def test_zero_length_suffix(self):
        code, out, _err = self.run_cli(
            ["parse-range", "bytes=-1", "--length", "0", "--json"]
        )
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(
            payload["ranges"],
            [{"first": 0, "last": None, "satisfiable": True}],
        )
        code, out, _err = self.run_cli(["parse-range", "bytes=-1", "--length", "0"])
        self.assertIn("range 1: empty satisfiable\n", out)
        code, out, _err = self.run_cli(["parse-range", "bytes=0-0", "--length", "0"])
        self.assertIn("range 1: unsatisfiable\n", out)
        self.assertNotIn("info unsatisfiable", out)

    def test_parse_range_omits_unsatisfiable_info(self):
        code, out, _err = self.parse("bytes=500-600", "100")
        self.assertEqual(code, 0)
        self.assertIn("range 1: unsatisfiable\n", out)
        self.assertNotIn("info unsatisfiable", out)
        self.assertIn("summary: errors=0 warnings=0 info=0\n", out)

    def test_expect_200_206_416_and_none(self):
        code, out, _err = self.run_cli(
            ["expect", "--length", "10", "--method", "POST", "--range", "bytes=0-1"]
        )
        self.assertEqual(code, 0)
        self.assertIn("expected-status: 200\n", out)
        self.assertIn("range-ignored-method", out)
        code, out, _err = self.run_cli(
            ["expect", "--length", "100", "--range", "bytes=0-0,500-600"]
        )
        self.assertEqual(code, 0)
        self.assertIn("expected-status: 206\n", out)
        code, out, _err = self.run_cli(
            ["expect", "--length", "100", "--range", "bytes=500-600,700-800"]
        )
        self.assertEqual(code, 0)
        self.assertIn("expected-status: 416\n", out)
        self.assertIn("info unsatisfiable range:", out)
        code, out, _err = self.run_cli(
            ["expect", "--length", "10", "--range", "bytes=", "--status", "200"]
        )
        self.assertEqual(code, 1)
        self.assertNotIn("expected-status:", out)
        self.assertNotIn("status-differs-from-rfc", out)

    def test_invalid_plus_weak_has_no_status(self):
        code, out, _err = self.run_cli(
            ["expect", "--length", "10", "--range", "bytes=", "--if-range", 'W/"abc"']
        )
        self.assertEqual(code, 1)
        self.assertIn("invalid-spec", out)
        self.assertIn("weak-if-range", out)
        self.assertNotIn("expected-status:", out)

    def test_if_range_without_range_expects_200(self):
        code, out, _err = self.run_cli(
            [
                "expect",
                "--length",
                "10",
                "--if-range",
                '"abc"',
                "--etag-first",
                '"abc"',
            ]
        )
        self.assertEqual(code, 1)
        self.assertIn("if-range-without-range", out)
        self.assertIn("expected-status: 200\n", out)

    def test_invalid_if_range_outranks_post(self):
        code, out, _err = self.run_cli(
            [
                "expect",
                "--method",
                "POST",
                "--length",
                "10",
                "--range",
                "bytes=0-1",
                "--if-range",
                "nope",
            ]
        )
        self.assertEqual(code, 1)
        self.assertIn("invalid-if-range", out)
        self.assertNotIn("range-ignored-method", out)
        self.assertNotIn("expected-status:", out)

    def test_invalid_if_range_outranks_unknown_unit(self):
        code, out, _err = self.run_cli(
            [
                "expect",
                "--length",
                "10",
                "--range",
                "items=alpha",
                "--if-range",
                "nope",
            ]
        )
        self.assertEqual(code, 1)
        self.assertIn("invalid-if-range", out)
        self.assertNotIn("unknown-unit", out)
        self.assertNotIn("expected-status:", out)

    def test_date_omitted_last_modified_is_false(self):
        code, out, _err = self.run_cli(
            [
                "expect",
                "--length",
                "100",
                "--range",
                "bytes=0-1",
                "--if-range",
                "Sun, 06 Nov 1994 08:49:37 GMT",
            ]
        )
        self.assertEqual(code, 0)
        self.assertIn("expected-status: 200\n", out)

    def test_date_spelling_differs(self):
        code, out, _err = self.run_cli(
            [
                "expect",
                "--length",
                "100",
                "--range",
                "bytes=0-1",
                "--if-range",
                "Sun, 06 Nov 1994 08:49:37 GMT",
                "--last-modified",
                "Sunday, 06-Nov-94 08:49:37 GMT",
            ]
        )
        self.assertEqual(code, 0)
        self.assertIn("expected-status: 200\n", out)

    def test_imf_fixdate(self):
        code, out, _err = self.run_cli(
            [
                "expect",
                "--length",
                "100",
                "--range",
                "bytes=0-1",
                "--if-range",
                "Sun, 06 Nov 1994 08:49:37 GMT",
                "--last-modified",
                "Sun, 06 Nov 1994 08:49:37 GMT",
            ]
        )
        self.assertEqual(code, 0)
        self.assertIn("expected-status: 206\n", out)

    def test_rfc850_date(self):
        code, out, _err = self.run_cli(
            [
                "expect",
                "--length",
                "100",
                "--range",
                "bytes=0-1",
                "--if-range",
                "Sunday, 06-Nov-94 08:49:37 GMT",
                "--last-modified",
                "Sunday, 06-Nov-94 08:49:37 GMT",
            ]
        )
        self.assertEqual(code, 0)
        self.assertIn("expected-status: 206\n", out)

    def test_asctime_two_spaces(self):
        code, out, _err = self.run_cli(
            [
                "expect",
                "--length",
                "100",
                "--range",
                "bytes=0-1",
                "--if-range",
                "Sun Nov  6 08:49:37 1994",
                "--last-modified",
                "Sun Nov  6 08:49:37 1994",
            ]
        )
        self.assertEqual(code, 0)
        self.assertIn("expected-status: 206\n", out)
        code, out, _err = self.run_cli(
            [
                "expect",
                "--length",
                "100",
                "--range",
                "bytes=0-1",
                "--if-range",
                "Sun Nov 6 08:49:37 1994",
                "--last-modified",
                "Sun Nov 6 08:49:37 1994",
            ]
        )
        self.assertEqual(code, 1)
        self.assertIn("invalid-if-range", out)

    def test_partial_satisfiable_expects_206(self):
        code, out, _err = self.run_cli(
            ["expect", "--length", "100", "--range", "bytes=0-0,500-600"]
        )
        self.assertEqual(code, 0)
        self.assertIn("expected-status: 206\n", out)
        self.assertNotIn("unsatisfiable", out)

    def test_all_unsatisfiable_expects_416(self):
        code, out, _err = self.run_cli(
            ["expect", "--length", "100", "--range", "bytes=500-600,700-800"]
        )
        self.assertEqual(code, 0)
        self.assertIn("expected-status: 416\n", out)

    def test_clamp_last_byte(self):
        code, out, _err = self.parse("bytes=0-999", "500")
        self.assertEqual(code, 0)
        self.assertIn("range 1: 0-499 satisfiable\n", out)

    def test_trailing_ows_is_interval(self):
        code, out, _err = self.parse("bytes=0-1 ", "10")
        self.assertEqual(code, 0)
        self.assertIn("range 1: 0-1 satisfiable\n", out)
        code, out, _err = self.parse("bytes=0-1\t", "10")
        self.assertEqual(code, 0)
        self.assertIn("range 1: 0-1 satisfiable\n", out)

    def test_warning_does_not_set_exit_1(self):
        code, out, err = self.parse("bytes=0-5,5-10,10-15", "100")
        self.assertEqual(code, 0)
        self.assertIn("warning overlap-many ", out)
        self.assertEqual(err, "")
        code, out, _err = self.run_cli(
            [
                "expect",
                "--length",
                "100",
                "--range",
                "bytes=0-1",
                "--status",
                "200",
            ]
        )
        self.assertEqual(code, 0)
        self.assertIn("status-differs-from-rfc", out)
        self.assertIn("saved status 200; RFC asks for 206", out)

    def test_usage_errors_exit_2(self):
        cases = [
            ["parse-range", "bytes=0-1"],
            ["nope"],
            ["parse-range", "bytes=0-1", "--length", "1", "--length", "2"],
            ["parse-range", "bytes=0-1", "--length", "1", "--foo", "2"],
            ["expect", "extra", "--length", "1", "--range", "bytes=0-1"],
            ["parse-range", "a", "b", "--length", "1"],
            ["expect", "--length", "1"],
            ["parse-range", "bytes=0-1", "--length", "1" * 41],
        ]
        for argv in cases:
            code, out, err = self.run_cli(argv)
            self.assertEqual(code, 2, argv)
            self.assertEqual(out, "", argv)
            self.assertEqual(err.count("\n"), 1, err)
            self.assertTrue(err.startswith("range-resume-check: "), err)

    def test_length_41_digits_exit_2(self):
        code, out, err = self.run_cli(
            ["parse-range", "bytes=0-1", "--length", "1" * 41]
        )
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("bad --length", err)

    def test_json_matches_text(self):
        argv = ["parse-range", "bytes=0-5,5-10,10-15", "--length", "100"]
        code, text, _err = self.run_cli(argv)
        self.assertEqual(code, 0)
        code, raw, _err = self.run_cli(argv + ["--json"])
        self.assertEqual(code, 0)
        self.assertTrue(raw.endswith("\n"))
        payload = json.loads(raw)
        self.assertLess(raw.index("expected_status"), raw.index("findings"))
        self.assertEqual(payload["summary"]["warning"], 1)
        self.assertEqual(payload["summary"]["error"], 0)
        codes = [item["code"] for item in payload["findings"]]
        self.assertEqual(codes, ["overlap-many"])
        self.assertIn("overlap-many", text)
        self.assertEqual(payload["expected_status"], None)
        self.assertEqual(payload["verdict"], None)

    def test_fuzz_non_allowlist(self):
        rng = random.Random(2730)
        alphabet = list("bytes=0123456789,- \titems") + ["\x00", "\x01", "\x7f"]
        for _index in range(40):
            spec = "".join(rng.choice(alphabet) for _n in range(rng.randint(0, 24)))
            code, out, err = self.run_cli(["parse-range", spec, "--length", "100"])
            self.assertIn(code, (0, 1, 2))
            if code == 2:
                self.assertEqual(out, "")
                self.assertEqual(err.count("\n"), 1)
                self.assertTrue(err.startswith("range-resume-check: "))

    def test_main_returns_int(self):
        code, _out, _err = self.run_cli(["parse-range", "bytes=0-1", "--length", "10"])
        self.assertIsInstance(code, int)
        self.assertIn(code, (0, 1, 2))

    def test_help_usage_line(self):
        for argv in ([], ["--help"], ["-h"], ["help"]):
            code, out, err = self.run_cli(argv)
            self.assertEqual(code, 0)
            self.assertEqual(out, _USAGE)
            self.assertEqual(err, "")

    def test_pyproject_text(self):
        root = os.path.join(os.path.dirname(__file__), os.pardir)
        path = os.path.join(root, "pyproject.toml")
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read()
        self.assertIn("[build-system]\n", text)
        self.assertIn('requires = ["setuptools>=77"]\n', text)
        self.assertIn('build-backend = "setuptools.build_meta"\n', text)
        self.assertIn('requires-python = ">=3.9"\n', text)
        self.assertIn('license = "MIT"\n', text)
        self.assertIn("dependencies = []\n", text)
        self.assertIn(
            'range-resume-check = "range_resume_check.cli:main"\n',
            text,
        )
        self.assertIn(
            'Homepage = "https://github.com/bde-labs/range-resume-check"\n',
            text,
        )
        self.assertNotIn("tomllib", text)
        description = [
            line for line in text.splitlines() if line.startswith("description = ")
        ][0]
        self.assertLess(len(description) - len('description = ""'), 140)


if __name__ == "__main__":
    unittest.main()
