# range-resume-check

Agent tools retry a dropped download with Range. If the file changed, a server that honors If-Range sends the whole new file as 200. A client that appends that body onto the old partial writes a corrupt file.

[![Checks](https://github.com/bde-labs/range-resume-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/range-resume-check/actions/workflows/checks.yml)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![Zero dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

## Quickstart (30 seconds)

```bash
uvx --from git+https://github.com/bde-labs/range-resume-check range-resume-check parse-range 'bytes=0-499' --length 10000
pipx install git+https://github.com/bde-labs/range-resume-check
python3 -B -m range_resume_check expect --length 100 --range 'bytes=0-1'
```

The tool is offline. It has no dependencies. It does not write a file and it does not open a network connection.

## Example

```console
$ python3 -B -m range_resume_check check samples/append-ok.exchange
info append-ok verdict: safe to append at byte 0 (RFC 9110 section 14.4)
expected-status: 206
verdict: append
summary: errors=0 warnings=0 info=1
```

## What it checks

`parse-range` checks one Range specifier. `expect` prints the status RFC 9110 asks for. `verdict` reads one saved reply and prints `append`, `replace`, `discard`, or `parts-ok`. `check` reads one exchange file and runs both steps. A 206 is `append` only when the byte span, the received count, and both strong validators agree. Multipart parts are checked and are not joined.

## Scope and non-goals

The checker does not test the strong-date rule in RFC 9110 section 8.8.2.2. A date If-Range matches only as the same text. It also does not cover partial PUT, If-Match, a 304, caches, HTTP/2 or HTTP/3 framing, or content-encoding. It does not call the network, and it does not join several responses into one file.

## Contributing

Open an issue, add a fixture, or send a pull request. Keep fixtures on `example.org`, `example.com`, or `example.net`.
