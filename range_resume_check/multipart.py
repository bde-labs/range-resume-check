"""multipart/byteranges body and Content-Type boundary."""

from range_resume_check.crange import parse_content_range
from range_resume_check.findings import Finding
from range_resume_check.grammar import TCHAR

_ALLOW = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")


class FrameError(Exception):
    def __init__(self, message):
        Exception.__init__(self, message)
        self.message = message


def content_type_prefix(value):
    if not value:
        return None
    index = 0
    size = len(value)
    if value[0] not in TCHAR:
        return None
    while index < size and value[index] in TCHAR:
        index += 1
    type_name = value[:index]
    if index >= size or value[index] != "/":
        return None
    index += 1
    start = index
    if start >= size or value[start] not in TCHAR:
        return None
    while index < size and value[index] in TCHAR:
        index += 1
    return type_name.lower(), value[start:index].lower(), value[index:]


def _quoted(text, pos):
    chars = []
    size = len(text)
    while pos < size:
        char = text[pos]
        if char == '"':
            return "".join(chars), pos + 1, True
        if char == "\\":
            if pos + 1 >= size or not (0x20 <= ord(text[pos + 1]) <= 0x7E):
                return None, pos, False
            chars.append(text[pos + 1])
            pos += 2
            continue
        if not (0x20 <= ord(char) <= 0x7E):
            return None, pos, False
        chars.append(char)
        pos += 1
    return None, pos, False


def boundary_decision(rest):
    """Return ('no', findings), ('bad', findings), or ('ok', boundary, findings)."""
    pos = 0
    size = len(rest)
    found = []
    while pos < size:
        while pos < size and rest[pos] in " \t":
            pos += 1
        if pos >= size:
            break
        if rest[pos] != ";":
            return "bad", [
                Finding(
                    "error",
                    "bad-boundary",
                    "boundary",
                    "boundary is outside the allowlist or longer than 70",
                )
            ]
        pos += 1
        while pos < size and rest[pos] in " \t":
            pos += 1
        if pos >= size or rest[pos] == ";":
            continue
        if rest[pos] not in TCHAR:
            return "bad", [
                Finding(
                    "error",
                    "bad-boundary",
                    "boundary",
                    "boundary is outside the allowlist or longer than 70",
                )
            ]
        start = pos
        while pos < size and rest[pos] in TCHAR:
            pos += 1
        name = rest[start:pos]
        while pos < size and rest[pos] in " \t":
            pos += 1
        if pos >= size or rest[pos] != "=":
            return "bad", [
                Finding(
                    "error",
                    "bad-boundary",
                    "boundary",
                    "boundary is outside the allowlist or longer than 70",
                )
            ]
        pos += 1
        while pos < size and rest[pos] in " \t":
            pos += 1
        if pos >= size:
            return "bad", [
                Finding(
                    "error",
                    "bad-boundary",
                    "boundary",
                    "boundary is outside the allowlist or longer than 70",
                )
            ]
        quoted = False
        if rest[pos] == '"':
            value, pos, closed = _quoted(rest, pos + 1)
            if not closed:
                return "bad", [
                    Finding(
                        "error",
                        "bad-boundary",
                        "boundary",
                        "boundary is outside the allowlist or longer than 70",
                    )
                ]
            quoted = True
        else:
            if rest[pos] not in TCHAR:
                return "bad", [
                    Finding(
                        "error",
                        "bad-boundary",
                        "boundary",
                        "boundary is outside the allowlist or longer than 70",
                    )
                ]
            start = pos
            while pos < size and rest[pos] in TCHAR:
                pos += 1
            value = rest[start:pos]
        if name.lower() == "boundary":
            found.append((value, quoted))
    if not found:
        return "no", [
            Finding(
                "error",
                "no-boundary",
                "content-type",
                "multipart/byteranges requires a boundary (RFC 9110 section 14.6)",
            )
        ]
    if len(found) > 1:
        return "bad", [
            Finding(
                "error",
                "bad-boundary",
                "boundary",
                "boundary is outside the allowlist or longer than 70",
            )
        ]
    value, quoted = found[0]
    if quoted and value == "":
        return "no", [
            Finding(
                "error",
                "no-boundary",
                "content-type",
                "multipart/byteranges requires a boundary (RFC 9110 section 14.6)",
            )
        ]
    if (not quoted and value == "") or len(value) > 70 or any(char not in _ALLOW for char in value):
        return "bad", [
            Finding(
                "error",
                "bad-boundary",
                "boundary",
                "boundary is outside the allowlist or longer than 70",
            )
        ]
    findings = []
    if quoted:
        findings.append(
            Finding(
                "warning",
                "quoted-boundary",
                "boundary",
                "quoted boundary strings are mishandled by some readers (RFC 9110 section 14.6)",
            )
        )
    return "ok", value, findings


def _lines(text):
    index = 0
    size = len(text)
    start = 0
    rows = []
    while index < size:
        if text[index] == "\n":
            rows.append((text[start:index], "\n"))
            index += 1
            start = index
            continue
        if text[index] == "\r" and index + 1 < size and text[index + 1] == "\n":
            rows.append((text[start:index], "\r\n"))
            index += 2
            start = index
            continue
        index += 1
    if start < size:
        rows.append((text[start:], ""))
    return rows


def _body_bytes(chunks, next_is_delim):
    raw = []
    for index, (content, ending) in enumerate(chunks):
        raw.append(content)
        last = index == len(chunks) - 1
        if not (last and next_is_delim):
            raw.append(ending)
    return "".join(raw)


def _check_body_bytes(text):
    if len(text.encode("utf-8")) > 65536:
        raise FrameError("bad body")
    index = 0
    size = len(text)
    while index < size:
        char = text[index]
        if char == "\r":
            if index + 1 >= size or text[index + 1] != "\n":
                raise FrameError("bad body")
            index += 2
            continue
        if char == "\n" or 0x20 <= ord(char) <= 0x7E:
            index += 1
            continue
        raise FrameError("bad body")


def _no_boundary():
    return Finding(
        "error",
        "no-boundary",
        "content-type",
        "multipart/byteranges requires a boundary (RFC 9110 section 14.6)",
    )


def _part_missing():
    return Finding(
        "error",
        "part-missing-content-range",
        "part",
        "a part has no Content-Range (RFC 9110 section 15.3.7.2)",
    )


def parse_parts(text, boundary, length):
    if text.startswith("\r\n"):
        text = text[2:]
    elif text.startswith("\n"):
        text = text[1:]
    if not text.startswith("--"):
        return [_no_boundary()]
    rows = _lines(text)
    open_line = "--" + boundary
    close_line = "--" + boundary + "--"
    if not rows or rows[0][0] != open_line:
        if rows and rows[0][0] == close_line:
            return [_part_missing()]
        return [_no_boundary()]
    findings = []
    index = 1
    saw_part = False
    closed = False
    while index < len(rows):
        if rows[index][0] == close_line:
            closed = True
            break
        headers = []
        while index < len(rows) and rows[index][0] not in ("", open_line, close_line):
            headers.append(rows[index][0])
            index += 1
        if index >= len(rows) or rows[index][0] != "":
            raise FrameError("bad multipart frame")
        index += 1
        chunks = []
        while index < len(rows) and rows[index][0] not in (open_line, close_line):
            chunks.append(rows[index])
            index += 1
        next_delim = index < len(rows) and rows[index][0] in (open_line, close_line)
        body = _body_bytes(chunks, next_delim)
        _check_body_bytes(body)
        saw_part = True
        findings.extend(_one_part(headers, body, length))
        if index < len(rows) and rows[index][0] == close_line:
            closed = True
            break
        if index < len(rows) and rows[index][0] == open_line:
            index += 1
            continue
        break
    if not closed or not saw_part:
        findings.append(_part_missing())
    return findings


def _one_part(headers, body, length):
    found = []
    ranges = []
    for header in headers:
        if ":" not in header:
            raise FrameError("bad multipart frame")
        name, rest = header.split(":", 1)
        if rest.startswith(" "):
            rest = rest[1:]
        key = name.lower()
        if key == "content-type":
            continue
        if key != "content-range":
            raise FrameError("bad multipart frame")
        ranges.append(rest)
    if not ranges:
        return [
            Finding(
                "error",
                "part-missing-content-range",
                "part",
                "a part has no Content-Range (RFC 9110 section 15.3.7.2)",
            )
        ]
    if len(ranges) > 1:
        return [
            Finding("error", "content-range-invalid", "content-range", "invalid Content-Range; do not recombine (RFC 9110 section 14.4)")
        ]
    kind, fields, extra = parse_content_range(ranges[0], length, 206)
    found.extend(extra)
    if kind != "ok":
        return found
    span = fields["last"] - fields["first"] + 1
    if len(body.encode("utf-8")) != span:
        found.append(
            Finding(
                "error",
                "body-length",
                "body",
                "received %d bytes; Content-Range covers %d" % (len(body.encode("utf-8")), span),
            )
        )
    return found
