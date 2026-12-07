"""Verdict for one saved range-resume reply."""

from range_resume_check.crange import parse_content_range
from range_resume_check.findings import Finding, Usage
from range_resume_check.grammar import analyze, parse_etag
from range_resume_check.multipart import (
    FrameError,
    boundary_decision,
    content_type_prefix,
    parse_parts,
)

_GENERIC = "invalid Content-Range; do not recombine (RFC 9110 section 14.4)"


def _info(code, where, message):
    return Finding("info", code, where, message)


def _err(code, where, message):
    return Finding("error", code, where, message)


def _etag_findings(etag, etag_first):
    if etag is None or etag_first is None:
        return [
            _err(
                "etag-missing",
                "etag",
                "both strong validators are required before append (RFC 9110 section 15.3.7.3)",
            )
        ]
    left = parse_etag(etag)
    right = parse_etag(etag_first)
    if left is None or right is None or left[0] != "strong" or right[0] != "strong":
        return [
            _err(
                "etag-not-strong",
                "etag",
                "validator is weak; do not recombine (RFC 9110 section 8.8.1)",
            )
        ]
    if left[1] != right[1]:
        return [
            _err(
                "etag-changed",
                "etag",
                "reply validator does not strong-match the first response (RFC 9110 section 13.1.5)",
            )
        ]
    return []


def _append(fields, partial, received, etag, etag_first):
    found = []
    if fields["first"] != partial:
        found.append(
            _err(
                "start-mismatch",
                "content-range",
                "first byte %d does not equal partial length %d" % (fields["first"], partial),
            )
        )
    span = fields["last"] - fields["first"] + 1
    if received != span:
        found.append(
            _err(
                "body-length",
                "body",
                "received %d bytes; Content-Range covers %d" % (received, span),
            )
        )
    found.extend(_etag_findings(etag, etag_first))
    if not any(item.severity == "error" for item in found):
        found.append(
            _info(
                "append-ok",
                "verdict",
                "safe to append at byte %d (RFC 9110 section 14.4)" % fields["first"],
            )
        )
    return found


def _range_parse(spec, length):
    if spec is None:
        return [], [], None, False
    findings, ranges, rows = analyze(spec, length)
    invalid = rows is None and any(item.code == "invalid-spec" for item in findings)
    return findings, ranges, rows, invalid


def _prefix(content_type):
    if content_type is None:
        return None
    return content_type_prefix(content_type)


def plan_body(status, content_type):
    """Return forbid, ignore, or required."""
    if status != 206:
        return "ignore"
    prefix = _prefix(content_type)
    if prefix is not None and prefix[0] == "multipart" and prefix[1] == "x-byteranges":
        return "ignore"
    if prefix is not None and prefix[0] == "multipart" and prefix[1] == "byteranges":
        return "required"
    return "forbid"


def evaluate(status, length, partial, received, spec, content_range, content_type, etag_first, etag, load_body, include_invalid=True):
    """Return findings, verdict, ranges.

    load_body() is called only when part bytes are parsed.
    Raises Usage or FrameError when the file or frame is unusable.
    """
    range_findings, ranges, rows, invalid = _range_parse(spec, length)
    prefix = _prefix(content_type)
    multi = (
        status == 206
        and prefix is not None
        and prefix[0] == "multipart"
        and prefix[1] == "byteranges"
    )
    legacy = (
        status == 206
        and prefix is not None
        and prefix[0] == "multipart"
        and prefix[1] == "x-byteranges"
    )
    if status == 200:
        found = [
            _info(
                "full-representation",
                "status",
                "status 200 replaces the partial; do not append (RFC 9110 section 13.1.5)",
            )
        ]
        if invalid and include_invalid:
            found = [item for item in range_findings if item.code == "invalid-spec"] + found
        return found, "replace", ranges
    if status == 416:
        found = [
            _info(
                "not-partial",
                "status",
                "status 416 is not a partial body; discard it (RFC 9110 section 15.5.17)",
            )
        ]
        if invalid and include_invalid:
            found = [item for item in range_findings if item.code == "invalid-spec"] + found
        if content_range is not None:
            _kind, _fields, extra = parse_content_range(content_range, length, 416)
            found.extend(extra)
        return found, "discard", ranges
    if status != 206:
        found = [
            _err(
                "status-not-reusable",
                "status",
                "status %d is not 200, 206, or 416" % status,
            )
        ]
        if invalid and include_invalid:
            found = [item for item in range_findings if item.code == "invalid-spec"] + found
        return found, "discard", ranges
    if legacy:
        found = [
            Finding(
                "warning",
                "legacy-byteranges",
                "content-type",
                "multipart/x-byteranges is not treated as usable (RFC 9110 section 14.6)",
            )
        ]
        if invalid and include_invalid:
            found = [item for item in range_findings if item.code == "invalid-spec"] + found
        return found, "discard", ranges
    if multi:
        found = []
        if content_range is not None:
            found.append(
                _err(
                    "content-range-in-header-section",
                    "header",
                    "Content-Range must not appear in a multipart header section (RFC 9110 section 15.3.7.2)",
                )
            )
        if spec is None:
            raise Usage("missing --range")
        if invalid:
            if include_invalid:
                found.extend(item for item in range_findings if item.code == "invalid-spec")
            return found, "discard", []
        count = 0 if rows is None else len(rows)
        if count < 2:
            found.append(
                _err(
                    "multipart-for-single-range",
                    "content-type",
                    "multipart response without two or more byte ranges (RFC 9110 section 15.3.7.2)",
                )
            )
            return found, "discard", ranges
        kind = boundary_decision(prefix[2])
        if kind[0] == "ok":
            boundary = kind[1]
            found.extend(kind[2])
        elif kind[0] == "no":
            found.extend(kind[1])
            return found, "discard", ranges
        else:
            found.extend(kind[1])
            return found, "discard", ranges
        if load_body is None:
            raise Usage("missing --body")
        found.extend(parse_parts(load_body(), boundary, length))
        found.extend(_etag_findings(etag, etag_first))
        if not any(item.severity == "error" for item in found):
            found.append(
                _info(
                    "parts-ok",
                    "verdict",
                    "multipart parts are well-formed; this tool does not join them",
                )
            )
        verdict = "parts-ok" if not any(item.severity == "error" for item in found) else "discard"
        return found, verdict, ranges
    found = []
    if invalid and include_invalid:
        found.extend(item for item in range_findings if item.code == "invalid-spec")
    kind, fields, extra = parse_content_range(content_range, length, 206)
    found.extend(extra)
    if kind != "ok":
        if not extra:
            found.append(_err("content-range-invalid", "content-range", _GENERIC))
        return found, "discard", ranges
    if received is None:
        raise Usage("missing --received-bytes")
    found.extend(_append(fields, partial, received, etag, etag_first))
    verdict = "append" if any(item.code == "append-ok" for item in found) else "discard"
    return found, verdict, ranges


def finish(status, findings, verdict):
    if status == 206 and any(item.severity == "error" for item in findings):
        findings = [item for item in findings if item.code not in ("append-ok", "parts-ok")]
        return findings, "discard"
    if status == 200:
        return findings, "replace"
    if status == 416:
        return findings, "discard"
    return findings, verdict
