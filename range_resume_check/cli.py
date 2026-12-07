"""Command line for range-resume-check."""

import sys

from range_resume_check.findings import Usage, dump_json, exit_code, summary_line
from range_resume_check.grammar import analyze, decide_expect, range_lines

_USAGE = "usage: range-resume-check parse-range|expect|verdict|check\n"
_FLAGS = {
    "parse-range": {"length", "json"},
    "expect": {
        "length",
        "range",
        "method",
        "if-range",
        "held-etag",
        "etag-first",
        "last-modified",
        "status",
        "json",
    },
    "verdict": {
        "status",
        "length",
        "partial-bytes",
        "received-bytes",
        "range",
        "content-range",
        "content-type",
        "etag-first",
        "etag",
        "body",
        "json",
    },
    "check": {"body", "json"},
}


class OpenError(Exception):
    def __init__(self, message):
        Exception.__init__(self, message)
        self.message = message


def _fail(stderr, message):
    safe = []
    for char in message:
        if 0x20 <= ord(char) <= 0x7E:
            safe.append(char)
        else:
            safe.append("?")
    stderr.write("range-resume-check: %s\n" % "".join(safe))
    return 2


def _read(opener, path):
    try:
        text = opener(path)
    except OSError:
        raise OpenError("file unreadable")
    except UnicodeDecodeError:
        raise OpenError("file is not utf-8")
    if not isinstance(text, str):
        raise OpenError("file is not utf-8")
    if len(text.encode("utf-8")) > 65536:
        raise OpenError("file too large")
    return text


def _default_opener(path):
    try:
        handle = open(path, "rb")
    except OSError:
        raise OSError("file unreadable")
    try:
        data = handle.read(65537)
    finally:
        handle.close()
    if len(data) > 65536:
        raise OpenError("file too large")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        raise UnicodeDecodeError("utf-8", b"", 0, 1, "file is not utf-8")


def _usage(message):
    raise Usage(message)


def _digits(text, name):
    if text is None:
        _usage("missing --%s" % name)
    if not text or len(text) > 40 or any(char < "0" or char > "9" for char in text):
        _usage("bad --%s" % name)
    return int(text)


def _status(text, required):
    if text is None:
        if required:
            _usage("missing --status")
        return None
    if len(text) != 3 or any(char < "0" or char > "9" for char in text):
        _usage("bad --status")
    return int(text)


def _parse_cli(argv):
    if not argv or argv[0] in ("--help", "-h", "help"):
        return "help", {}, []
    command = argv[0]
    if command.startswith("-"):
        _usage("missing command")
    flags = {}
    positionals = []
    index = 1
    while index < len(argv):
        item = argv[index]
        if item == "--help":
            return "help", {}, []
        if item == "--json":
            if "json" in flags:
                _usage("duplicate --json")
            flags["json"] = "yes"
            index += 1
            continue
        if item.startswith("--"):
            if "=" in item:
                name, value = item[2:].split("=", 1)
                index += 1
            else:
                name = item[2:]
                index += 1
                if index >= len(argv):
                    _usage("missing --%s" % name)
                value = argv[index]
                index += 1
            if name == "json" or name == "":
                _usage("bad --json" if name == "json" else "unknown flag")
            if name in flags:
                _usage("duplicate --%s" % name)
            flags[name] = value
            continue
        positionals.append(item)
        index += 1
    return command, flags, positionals


def _emit(stdout, findings, ranges, expected, verdict, as_json, lines):
    if as_json:
        stdout.write(dump_json(findings, ranges, expected, verdict))
    else:
        for item in findings:
            stdout.write(item.line() + "\n")
        for line in lines:
            stdout.write(line + "\n")
        stdout.write(summary_line(findings) + "\n")
    return exit_code(findings)


def _expect_from(flags, length, saved):
    spec = flags.get("range")
    if_range = flags.get("if-range")
    if spec is None and if_range is None:
        _usage("missing --range")
    method = flags.get("method", "GET")
    if (
        method is None
        or not method.isascii()
        or not method.isalpha()
        or not (1 <= len(method) <= 20)
    ):
        _usage("bad --method")
    held = flags.get("held-etag", "no")
    if held not in ("yes", "no"):
        _usage("bad --held-etag")
    return decide_expect(
        method,
        spec,
        length,
        if_range,
        held,
        flags.get("etag-first"),
        flags.get("last-modified"),
        saved,
    )


def _load(opener, path):
    if path is None:
        _usage("missing --body")
    return _read(opener, path)


def _verdict_from(flags, opener, include_invalid):
    from range_resume_check.verdict import evaluate, finish, plan_body

    status = _status(flags.get("status"), True)
    length = _digits(flags.get("length"), "length")
    partial = _digits(flags.get("partial-bytes"), "partial-bytes")
    received_text = flags.get("received-bytes")
    received = None if received_text is None else _digits(received_text, "received-bytes")
    body_path = flags.get("body")
    plan = plan_body(status, flags.get("content-type"))
    if plan == "forbid" and body_path is not None:
        _usage("unexpected --body")
    if plan == "forbid" and received is None:
        _usage("missing --received-bytes")
    if plan == "required" and body_path is None:
        _usage("missing --body")

    def load_body():
        return _load(opener, body_path)

    findings, verdict, ranges = evaluate(
        status,
        length,
        partial,
        received,
        flags.get("range"),
        flags.get("content-range"),
        flags.get("content-type"),
        flags.get("etag-first"),
        flags.get("etag"),
        load_body if plan == "required" else None,
        include_invalid,
    )
    findings, verdict = finish(status, findings, verdict)
    return findings, verdict, ranges, status


def main(argv=None, stdout=None, stderr=None, opener=None):
    if argv is None:
        argv = sys.argv[1:]
    if stdout is None:
        stdout = sys.stdout
    if stderr is None:
        stderr = sys.stderr
    if opener is None:
        opener = _default_opener
    try:
        command, flags, positionals = _parse_cli(list(argv))
        if command == "help":
            stdout.write(_USAGE)
            return 0
        if command not in _FLAGS:
            _usage("unknown command")
        for name in flags:
            if name not in _FLAGS[command]:
                _usage("unknown --%s" % name)
        as_json = "json" in flags
        if command == "parse-range":
            if len(positionals) != 1:
                _usage("missing SPEC" if not positionals else "unexpected argument")
            length = _digits(flags.get("length"), "length")
            findings, ranges, rows = analyze(positionals[0], length)
            lines = range_lines(rows) if rows is not None else []
            return _emit(stdout, findings, ranges, None, None, as_json, lines)
        if command == "expect":
            if positionals:
                _usage("unexpected argument")
            length = _digits(flags.get("length"), "length")
            saved = _status(flags.get("status"), False)
            findings, expected, ranges = _expect_from(flags, length, saved)
            lines = [] if expected is None else ["expected-status: %d" % expected]
            return _emit(stdout, findings, ranges, expected, None, as_json, lines)
        if command == "verdict":
            if positionals:
                _usage("unexpected argument")
            findings, verdict, ranges, _status_n = _verdict_from(flags, opener, True)
            return _emit(
                stdout, findings, ranges, None, verdict, as_json, ["verdict: %s" % verdict]
            )
        if command == "check":
            if len(positionals) != 1:
                _usage("missing FILE" if not positionals else "unexpected argument")
            from range_resume_check.exchange import parse_exchange
            from range_resume_check.verdict import finish

            text = _read(opener, positionals[0])
            data, error = parse_exchange(text)
            if error is not None:
                _usage(error)
            length = int(data["length"])
            saved = int(data["status"])
            spec = data.get("range")
            if_range = data.get("if-range")
            if spec is None and if_range is None:
                _usage("missing --range")
            expect_flags = {
                "range": spec,
                "if-range": if_range,
                "method": data["method"],
                "held-etag": data.get("held-etag", "no"),
                "etag-first": data.get("etag-first"),
                "last-modified": data.get("last-modified"),
            }
            expect_findings, expected, ranges = _expect_from(expect_flags, length, saved)
            verdict_flags = {
                "status": data["status"],
                "length": data["length"],
                "partial-bytes": data["partial-bytes"],
                "received-bytes": data["received-bytes"],
                "range": spec,
                "content-range": data.get("content-range"),
                "content-type": data.get("content-type"),
                "etag-first": data.get("etag-first"),
                "etag": data.get("etag"),
                "body": flags.get("body"),
            }
            verdict_findings, verdict, v_ranges, status_n = _verdict_from(
                verdict_flags, opener, False
            )
            combined = expect_findings + verdict_findings
            combined, verdict = finish(status_n, combined, verdict)
            use_ranges = ranges if ranges else v_ranges
            lines = []
            if expected is not None:
                lines.append("expected-status: %d" % expected)
            lines.append("verdict: %s" % verdict)
            return _emit(stdout, combined, use_ranges, expected, verdict, as_json, lines)
        _usage("unknown command")
    except Usage as exc:
        return _fail(stderr, exc.message)
    except OpenError as exc:
        return _fail(stderr, exc.message)
    except Exception as exc:
        if exc.__class__.__name__ == "FrameError":
            return _fail(stderr, exc.message)
        raise


if __name__ == "__main__":
    sys.exit(main())
