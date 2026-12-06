# lfs-pointer-check

Offline Git LFS pointer and Batch API request/response validator modeling `git lfs pointer --check` and `--strict`.

[![Checks](https://github.com/bde-labs/lfs-pointer-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/lfs-pointer-check/actions/workflows/checks.yml) ![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.12+, zero dependencies):

```sh
# Run without installing
uvx --from git+https://github.com/bde-labs/lfs-pointer-check lfs-pointer-check pointer --strict path/to/file.pointer

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/lfs-pointer-check
lfs-pointer-check pointer --strict path/to/file.pointer

# Or clone the repository and run on bundled samples
git clone https://github.com/bde-labs/lfs-pointer-check.git && cd lfs-pointer-check
python3 -B -m lfs_pointer_check pointer --json samples/valid.pointer
```

The bundled canonical pointer exits 0:

```json
{
  "findings": [],
  "summary": {
    "files": 1,
    "errors": 0,
    "warnings": 0,
    "infos": 0
  }
}
```

## Overview

An offline engineering demo on synthetic data; models `git lfs pointer --check [--strict]` as measured on v3.8.1; does not replace Git LFS. It also checks Batch API request and response JSON structure. It never contacts a server or verifies that an object exists. It does not check object content, credentials, or server behavior.

Run from this directory with Python 3.12 or newer:

```sh
python3 -B -m lfs_pointer_check pointer [--strict] [--no-cutoff] [--json] FILE...
python3 -B -m lfs_pointer_check batch-request [--json] FILE...
python3 -B -m lfs_pointer_check batch-response [--request REQ.json] [--json] FILE...
bash check
```

Pointer files of 1024 bytes or more are rejected by default, matching the repository scanner cutoff. `--no-cutoff` examines the first 1024 bytes, matching the measured pointer parser slice. Empty files are canonical zero-size pointers. Strict mode exits 2 for canonical warnings; errors exit 1. Invalid arguments or input exit 2 before any output. JSON output includes findings and counts. Batch validation accepts unknown success fields but applies a closed key set to top-level error bodies. Action `expires_at` must be an RFC 3339 date-time with whole seconds. Second `60` is accepted only for an announced leap second: the time must map to 23:59:60 UTC on one of the 27 dates in the IERS leap-second table (1972-06-30 to 2016-12-31). No later leap second has been announced.

The measured pointer cases below show normal and strict exit codes with `--no-cutoff` for the two boundary cases noted. A warning means a noncanonical pointer.

| Case | Normal | Strict |
| --- | ---: | ---: |
| Canonical v1 | 0 | 0 |
| CRLF | 0 | 2 |
| No final newline | 0 | 2 |
| Blank line at end | 0 | 2 |
| Blank line in middle | 0 | 2 |
| Leading spaces | 0 | 2 |
| Trailing space after size | 0 | 2 |
| Size 012345 | 0 | 2 |
| Size +5 | 0 | 2 |
| Size 0 | 0 | 2 |
| Hawser URL | 0 | 2 |
| Git-media URL | 0 | 2 |
| Extension between oid and size | 0 | 2 |
| Extension before oid | 0 | 0 |
| Mixed-case extension name before oid | 0 | 0 |
| Maximum size | 0 | 0 |
| Empty file | 0 | 0 |
| Size before oid | 1 | 1 |
| Uppercase digest | 1 | 1 |
| Negative size | 1 | 1 |
| Unknown key after size | 1 | 1 |
| Extension after size | 1 | 1 |
| Two-digit extension priority | 1 | 1 |
| Duplicate extension priority | 1 | 1 |
| SHA-1 oid | 1 | 1 |
| Two spaces after version | 1 | 1 |
| Version v2 | 1 | 1 |
| Uppercase oid key | 1 | 1 |
| Size above maximum | 1 | 1 |
| Invalid UTF-8 byte | 1 | 1 |
| Padded extension, 1023 bytes | 0 | 0 |
| Padded extension, 1024 bytes, no cutoff | 0 | 0 |
| Padded extension, 1025 bytes, no cutoff | 0 | 2 |

## Contributing

Bug reports and sanitized fixtures are welcome. Open an [issue](https://github.com/bde-labs/lfs-pointer-check/issues) or start a [discussion](https://github.com/bde-labs/lfs-pointer-check/discussions). Run `bash check` from the repository root to verify all tests offline.
