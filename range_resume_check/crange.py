"""Content-Range grammar for one field value."""

from range_resume_check.findings import Finding
from range_resume_check.grammar import TCHAR

_GENERIC = "invalid Content-Range; do not recombine (RFC 9110 section 14.4)"
_COMPLETE = "complete length %s does not match representation length %s"
_DIFFERS = "unsatisfied length %s does not match representation length %s"
_UNIT = "range unit is not bytes; do not recombine (RFC 9110 section 14.4)"


def _numeral(text):
    if not text or len(text) > 40 or any(char < "0" or char > "9" for char in text):
        return None
    return int(text)


def parse_content_range(value, length, status):
    """Return (kind, fields, findings).

    kind is 'missing', 'ok', or 'bad'.
    fields is a dict with F, L, C (C None means star) for an ok bytes span.
    """
    if value is None:
        return "missing", None, []
    if "\t" in value or "  " in value:
        return "bad", None, [Finding("error", "content-range-invalid", "content-range", _GENERIC)]
    parts = value.split(" ")
    if len(parts) != 2 or parts[0] == "" or parts[1] == "":
        return "bad", None, [Finding("error", "content-range-invalid", "content-range", _GENERIC)]
    unit, body = parts
    if any(char not in TCHAR for char in unit):
        return "bad", None, [Finding("error", "content-range-invalid", "content-range", _GENERIC)]
    if unit.lower() != "bytes":
        return "bad", None, [Finding("error", "unknown-unit", "content-range", _UNIT)]
    if status == 416 and body.startswith("*/"):
        complete = body[2:]
        if "/" in complete or _numeral(complete) is None:
            return "bad", None, [Finding("error", "content-range-invalid", "content-range", _GENERIC)]
        got = _numeral(complete)
        if got != length:
            return (
                "bad",
                None,
                [
                    Finding(
                        "warning",
                        "length-differs",
                        "content-range",
                        _DIFFERS % (str(got), str(length)),
                    )
                ],
            )
        return "ok", {"star": True}, []
    if body.startswith("*/"):
        return "bad", None, [Finding("error", "content-range-invalid", "content-range", _GENERIC)]
    if "/" not in body or body.count("/") != 1:
        return "bad", None, [Finding("error", "content-range-invalid", "content-range", _GENERIC)]
    span, complete = body.split("/", 1)
    if "-" not in span or span.count("-") != 1:
        return "bad", None, [Finding("error", "content-range-invalid", "content-range", _GENERIC)]
    first_text, last_text = span.split("-", 1)
    first = _numeral(first_text)
    last = _numeral(last_text)
    if first is None or last is None:
        return "bad", None, [Finding("error", "content-range-invalid", "content-range", _GENERIC)]
    star = complete == "*"
    complete_n = None if star else _numeral(complete)
    if not star and complete_n is None:
        return "bad", None, [Finding("error", "content-range-invalid", "content-range", _GENERIC)]
    if last < first or (not star and complete_n <= last):
        return "bad", None, [Finding("error", "content-range-invalid", "content-range", _GENERIC)]
    if status != 416 and not star and complete_n != length:
        return (
            "bad",
            None,
            [
                Finding(
                    "error",
                    "content-range-invalid",
                    "content-range",
                    _COMPLETE % (str(complete_n), str(length)),
                )
            ],
        )
    if status == 416:
        return "bad", None, [Finding("error", "content-range-invalid", "content-range", _GENERIC)]
    return "ok", {"first": first, "last": last, "star": star, "complete": complete_n}, []
