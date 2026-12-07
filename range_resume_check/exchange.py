"""Fail-closed exchange file parser."""

_KEYS = (
    "method",
    "length",
    "partial-bytes",
    "received-bytes",
    "range",
    "if-range",
    "held-etag",
    "etag-first",
    "etag",
    "last-modified",
    "status",
    "content-range",
    "content-type",
)
_REQUIRED = ("method", "length", "partial-bytes", "received-bytes", "status")
_KEYSET = set(_KEYS)


def parse_exchange(text):
    if not isinstance(text, str):
        return None, "bad exchange file"
    if len(text.encode("utf-8")) > 65536:
        return None, "file too large"
    if text.endswith("\r\n"):
        text = text[:-2] + "\n"
    for char in text:
        code = ord(char)
        if char == "\n":
            continue
        if char == "\r" or char == "\t" or code < 0x20 or code > 0x7E:
            return None, "bad exchange byte"
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines = lines[:-1]
    data = {}
    for line in lines:
        if line == "":
            return None, "blank line"
        if line[0] == " " or ":" not in line:
            return None, "bad exchange line"
        key, rest = line.split(":", 1)
        if key not in _KEYSET:
            return None, "unknown key"
        if key in data:
            return None, "duplicate key"
        if rest.startswith(" "):
            rest = rest[1:]
        data[key] = rest
    for key in _REQUIRED:
        if key not in data:
            return None, "missing %s" % key
    if "range" in data and data["range"] == "":
        return None, "empty range"
    method = data["method"]
    if (
        not method.isascii()
        or not method.isalpha()
        or not (1 <= len(method) <= 20)
    ):
        return None, "bad method"
    for key in ("length", "partial-bytes", "received-bytes"):
        value = data[key]
        if (
            not value
            or len(value) > 40
            or any(char < "0" or char > "9" for char in value)
        ):
            return None, "bad %s" % key
    status = data["status"]
    if len(status) != 3 or any(char < "0" or char > "9" for char in status):
        return None, "bad status"
    if "held-etag" in data and data["held-etag"] not in ("yes", "no"):
        return None, "bad held-etag"
    return data, None
