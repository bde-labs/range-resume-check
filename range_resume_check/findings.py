"""Text and JSON rendering for findings."""

import json


class Usage(Exception):
    def __init__(self, message):
        Exception.__init__(self, message)
        self.message = message


class Finding(object):
    def __init__(self, severity, code, where, message):
        self.severity = severity
        self.code = code
        self.where = where
        self.message = message

    def line(self):
        return "%s %s %s: %s" % (self.severity, self.code, self.where, self.message)


def counts(findings):
    error = 0
    warning = 0
    info = 0
    for item in findings:
        if item.severity == "error":
            error += 1
        elif item.severity == "warning":
            warning += 1
        else:
            info += 1
    return error, warning, info


def dump_json(findings, ranges, expected_status, verdict):
    error, warning, info = counts(findings)
    payload = {
        "expected_status": expected_status,
        "findings": [
            {
                "code": item.code,
                "message": item.message,
                "severity": item.severity,
                "where": item.where,
            }
            for item in findings
        ],
        "ranges": ranges,
        "summary": {"error": error, "info": info, "warning": warning},
        "verdict": verdict,
    }
    return json.dumps(payload, indent=2, sort_keys=True) + "\n"


def summary_line(findings):
    error, warning, info = counts(findings)
    return "summary: errors=%d warnings=%d info=%d" % (error, warning, info)


def exit_code(findings):
    for item in findings:
        if item.severity == "error":
            return 1
    return 0
