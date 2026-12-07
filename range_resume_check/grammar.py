"""Range grammar, HTTP-date, entity-tag, and expected status."""

import re

from range_resume_check.findings import Finding

TCHAR = set("!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
OWS = set(" \t")
BYTES_OK = set("0123456789,- \t")
VCHAR = set(chr(n) for n in range(0x21, 0x7F))
_WK = "Mon|Tue|Wed|Thu|Fri|Sat|Sun"
_WL = "Monday|Tuesday|Wednesday|Thursday|Friday|Saturday|Sunday"
_MO = "Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec"
_TM = r"(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]"
_IMF = re.compile(r"(?:%s), [0-9]{2} (?:%s) [0-9]{4} %s GMT\Z" % (_WK, _MO, _TM))
_R850 = re.compile(r"(?:%s), [0-9]{2}-(?:%s)-[0-9]{2} %s GMT\Z" % (_WL, _MO, _TM))
_ASC = re.compile(r"(?:%s) (?:%s) (?: [1-9]|[0-9]{2}) %s [0-9]{4}\Z" % (_WK, _MO, _TM))


def is_http_date(text):
    return bool(_IMF.match(text) or _R850.match(text) or _ASC.match(text))


def parse_etag(text):
    raw = text
    weak = False
    if raw.startswith("W/"):
        weak = True
        raw = raw[2:]
    if len(raw) < 3 or raw[0] != '"' or raw[-1] != '"':
        return None
    inner = raw[1:-1]
    if not inner:
        return None
    for char in inner:
        code = ord(char)
        if code != 0x21 and not (0x23 <= code <= 0x7E):
            return None
    return ("weak" if weak else "strong", inner)


def _invalid(reason):
    return Finding(
        "error",
        "invalid-spec",
        "spec",
        "range specifier is invalid (%s)" % reason,
    )


def _cores(text):
    """Return element cores after OWS around commas, or None if internal OWS."""
    index = 0
    size = len(text)
    while index < size and text[index] in OWS:
        index += 1
    if index == size:
        return []
    cores = []
    while index <= size:
        start = index
        while index < size and text[index] != ",":
            index += 1
        elem = text[start:index]
        left = 0
        right = len(elem)
        while left < right and elem[left] in OWS:
            left += 1
        while right > left and elem[right - 1] in OWS:
            right -= 1
        core = elem[left:right]
        if any(char in OWS for char in core):
            return None
        cores.append(core)
        if index >= size:
            break
        index += 1
    return cores


def parse_specifier(text):
    """Return ('invalid', Finding) or ('unknown',) or ('bytes', parts)."""
    if text == "" or all(char in OWS for char in text):
        return ("invalid", _invalid("empty"))
    if "=" not in text:
        return ("invalid", _invalid("missing-equals"))
    unit, rest = text.split("=", 1)
    if unit == "" or any(char not in TCHAR for char in unit):
        return ("invalid", _invalid("bad-unit"))
    is_bytes = unit.lower() == "bytes"
    if is_bytes:
        if any(char not in BYTES_OK for char in rest):
            return ("invalid", _invalid("bad-character"))
    else:
        allowed = VCHAR | OWS | set(",")
        if any(char not in allowed for char in rest):
            return ("invalid", _invalid("bad-character"))
    cores = _cores(rest)
    if cores is None:
        return ("invalid", _invalid("bad-character"))
    if not cores:
        return ("invalid", _invalid("empty-spec"))
    if any(core == "" for core in cores):
        return ("invalid", _invalid("trailing-comma"))
    if len(cores) > 32:
        return ("invalid", _invalid("too-many-specs"))
    if not is_bytes:
        for core in cores:
            if any(char not in VCHAR or char == "," for char in core):
                return ("invalid", _invalid("bad-character"))
        return ("unknown",)
    parts = []
    for core in cores:
        run = 0
        too_long = False
        for char in core:
            if char.isdigit():
                run += 1
                if run > 40:
                    too_long = True
            else:
                run = 0
        if too_long:
            return ("invalid", _invalid("numeral-too-long"))
        if core.startswith("-"):
            digits = core[1:]
            if not digits.isdigit() or not (1 <= len(digits) <= 40):
                return ("invalid", _invalid("bad-suffix"))
            parts.append(("suffix", int(digits)))
            continue
        if core.count("-") != 1:
            return ("invalid", _invalid("other-range"))
        left, right = core.split("-", 1)
        if not left.isdigit() or (right != "" and not right.isdigit()):
            return ("invalid", _invalid("other-range"))
        if right != "" and int(right) < int(left):
            return ("invalid", _invalid("last-before-first"))
        if right == "":
            parts.append(("open", int(left)))
        else:
            parts.append(("closed", int(left), int(right)))
    return ("bytes", parts)


def materialize(parts, length):
    rows = []
    for part in parts:
        kind = part[0]
        if kind == "suffix":
            suffix = part[1]
            nominal = length if suffix == 0 else max(0, length - suffix)
            if suffix == 0:
                rows.append(
                    {"first": 0, "last": None, "satisfiable": False, "nominal": nominal, "cover": None, "empty": False}
                )
            elif length == 0:
                rows.append(
                    {"first": 0, "last": None, "satisfiable": True, "nominal": 0, "cover": None, "empty": True}
                )
            else:
                first = max(0, length - suffix)
                last = length - 1
                rows.append(
                    {
                        "first": first,
                        "last": last,
                        "satisfiable": True,
                        "nominal": first,
                        "cover": (first, last),
                        "empty": False,
                    }
                )
            continue
        if kind == "open":
            first = part[1]
            if first >= length:
                rows.append(
                    {
                        "first": first,
                        "last": None,
                        "satisfiable": False,
                        "nominal": first,
                        "cover": None,
                        "empty": False,
                    }
                )
            else:
                last = length - 1
                rows.append(
                    {
                        "first": first,
                        "last": last,
                        "satisfiable": True,
                        "nominal": first,
                        "cover": (first, last),
                        "empty": False,
                    }
                )
            continue
        first = part[1]
        written = part[2]
        if first >= length:
            rows.append(
                {
                    "first": first,
                    "last": written,
                    "satisfiable": False,
                    "nominal": first,
                    "cover": None,
                    "empty": False,
                }
            )
        else:
            last = written if written < length else length - 1
            rows.append(
                {
                    "first": first,
                    "last": last,
                    "satisfiable": True,
                    "nominal": first,
                    "cover": (first, last),
                    "empty": False,
                }
            )
    return rows


def json_ranges(rows):
    return [
        {"first": row["first"], "last": row["last"], "satisfiable": row["satisfiable"]}
        for row in rows
    ]


def range_lines(rows):
    lines = []
    for index, row in enumerate(rows, 1):
        if row["empty"]:
            lines.append("range %d: empty satisfiable" % index)
        elif not row["satisfiable"]:
            lines.append("range %d: unsatisfiable" % index)
        else:
            lines.append("range %d: %d-%d satisfiable" % (index, row["first"], row["last"]))
    return lines


def overlap_many(rows):
    covers = [row["cover"] for row in rows if row["cover"] is not None]
    count = len(covers)
    parent = list(range(count))

    def find(item):
        while parent[item] != item:
            parent[item] = parent[parent[item]]
            item = parent[item]
        return item

    def share(left, right):
        return not (left[1] < right[0] or right[1] < left[0])

    for i in range(count):
        for j in range(i + 1, count):
            if share(covers[i], covers[j]):
                ri, rj = find(i), find(j)
                if ri != rj:
                    parent[rj] = ri
    sizes = {}
    for i in range(count):
        root = find(i)
        sizes[root] = sizes.get(root, 0) + 1
    return any(size > 2 for size in sizes.values())


def out_of_order(rows):
    starts = [row["nominal"] for row in rows]
    for later in range(len(starts)):
        for earlier in range(later):
            if starts[later] <= starts[earlier]:
                return True
    return False


def quality_findings(rows):
    found = []
    if overlap_many(rows):
        found.append(
            Finding(
                "warning",
                "overlap-many",
                "ranges",
                "more than two ranges overlap (RFC 9110 section 14.2)",
            )
        )
    if out_of_order(rows):
        found.append(
            Finding(
                "warning",
                "out-of-order",
                "ranges",
                "ranges are not in ascending order (RFC 9110 section 14.2)",
            )
        )
    return found


def analyze(text, length):
    """Parse one specifier. Return findings, json ranges, rows or None."""
    parsed = parse_specifier(text)
    if parsed[0] == "invalid":
        return [parsed[1]], [], None
    if parsed[0] == "unknown":
        return [
            Finding(
                "info",
                "unknown-unit",
                "unit",
                "range unit is not bytes; the server must ignore Range (RFC 9110 section 14.2)",
            )
        ], [], None
    rows = materialize(parsed[1], length)
    return quality_findings(rows), json_ranges(rows), rows


def _condition(if_range, etag_first, last_modified):
    """Return (true/false/None, extra findings). None means not a tag or date."""
    extra = []
    if if_range is None:
        return True, extra
    etag = parse_etag(if_range)
    if etag is not None:
        if etag[0] == "weak":
            extra.append(
                Finding(
                    "error",
                    "weak-if-range",
                    "if-range",
                    "weak entity tag is not allowed (RFC 9110 section 13.1.5)",
                )
            )
            return False, extra
        if etag_first is None:
            return False, extra
        held = parse_etag(etag_first)
        if held is None or held[0] != "strong" or held[1] != etag[1]:
            return False, extra
        return True, extra
    if is_http_date(if_range):
        return (last_modified is not None and last_modified == if_range), extra
    extra.append(
        Finding(
            "error",
            "invalid-if-range",
            "if-range",
            "value is not an entity-tag or an HTTP-date (RFC 9110 section 13.1.5)",
        )
    )
    return None, extra


def decide_expect(method, spec, length, if_range, held_etag, etag_first, last_modified, saved_status):
    findings = []
    ranges = []
    rows = None
    invalid = False
    unknown = False
    if spec is not None:
        findings, ranges, rows = analyze(spec, length)
        invalid = rows is None and any(item.code == "invalid-spec" for item in findings)
        unknown = rows is None and any(item.code == "unknown-unit" for item in findings)
        if unknown:
            findings = [item for item in findings if item.code == "unknown-unit"]
    if if_range is not None and held_etag == "yes" and is_http_date(if_range):
        findings.append(
            Finding(
                "error",
                "if-range-date-with-etag",
                "if-range",
                "HTTP-date while an entity tag is held (RFC 9110 section 13.1.5)",
            )
        )
    cond, extra = _condition(if_range, etag_first, last_modified)
    for item in extra:
        if item.code != "invalid-if-range" or not any(old.code == "invalid-if-range" for old in findings):
            if item.code == "weak-if-range" or item.code == "invalid-if-range":
                findings.append(item)
    invalid_if = any(item.code == "invalid-if-range" for item in findings)
    expected = None
    if invalid_if:
        expected = None
        if spec is None:
            findings.append(
                Finding(
                    "error",
                    "if-range-without-range",
                    "if-range",
                    "If-Range without Range (RFC 9110 section 13.1.5)",
                )
            )
    elif spec is not None and invalid:
        expected = None
    elif method != "GET":
        expected = 200
        findings.append(
            Finding(
                "info",
                "range-ignored-method",
                "method",
                "range handling is defined only for GET (RFC 9110 section 14.2)",
            )
        )
    elif unknown and method == "GET":
        expected = 200
    elif if_range is not None and spec is None and cond is not None:
        expected = 200
        findings.append(
            Finding(
                "error",
                "if-range-without-range",
                "if-range",
                "If-Range without Range (RFC 9110 section 13.1.5)",
            )
        )
    elif if_range is not None and cond is False:
        expected = 200
    elif rows is not None and any(row["satisfiable"] for row in rows):
        expected = 206
    elif rows is not None:
        expected = 416
        findings.append(
            Finding(
                "info",
                "unsatisfiable",
                "range",
                "no byte range is satisfiable for this length (RFC 9110 section 14.1.2)",
            )
        )
    else:
        expected = None
    if not (unknown and expected == 200 and method == "GET" and not invalid_if and not invalid):
        findings = [item for item in findings if item.code != "unknown-unit"]
    if saved_status is not None and expected is not None and saved_status != expected:
        findings.append(
            Finding(
                "warning",
                "status-differs-from-rfc",
                "status",
                "saved status %d; RFC asks for %d (RFC 9110 section 14.2)" % (saved_status, expected),
            )
        )
    return findings, expected, ranges


def satisfiable_spec(rows):
    return rows is not None and any(row["satisfiable"] for row in rows)
