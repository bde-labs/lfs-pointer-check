import argparse
import json
import sys
from typing import Any

from . import check_batch_request_data, check_batch_response_data, check_pointer_bytes


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise ValueError(message)


def _check_json_depth(text: str, max_depth: int = 64) -> None:
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == '\\':
                escaped = True
            elif ch == '"':
                in_string = False
        elif ch == '"':
            in_string = True
        elif ch in '{[':
            depth += 1
            if depth > max_depth:
                raise ValueError('JSON nesting too deep')
        elif ch in '}]':
            depth -= 1


def load_json(raw: bytes) -> Any:
    def reject(value: str) -> None:
        raise ValueError(f'invalid JSON constant {value}')
    text = raw.decode('utf-8')
    _check_json_depth(text)
    return json.loads(text, parse_constant=reject)


def main(argv: list[str] | None = None) -> int:
    try:
        parser = Parser(prog='lfs-pointer-check')
        subs = parser.add_subparsers(dest='command', required=True, parser_class=Parser)
        pointer = subs.add_parser('pointer')
        pointer.add_argument('--strict', action='store_true')
        pointer.add_argument('--no-cutoff', action='store_true')
        request = subs.add_parser('batch-request')
        response = subs.add_parser('batch-response')
        response.add_argument('--request')
        for sub in (pointer, request, response):
            sub.add_argument('--json', action='store_true')
            sub.add_argument('files', nargs='+')
        args = parser.parse_args(argv)
        request_data = None
        if args.command == 'batch-response' and args.request is not None:
            if not args.request:
                raise ValueError('request path must not be empty')
            with open(args.request, 'rb') as stream:
                request_data = load_json(stream.read())
            if any(f.severity == 'error' for f in check_batch_request_data(request_data, args.request)):
                raise ValueError('invalid request data')
        inputs = []
        for path in args.files:
            with open(path, 'rb') as stream:
                raw = stream.read()
            inputs.append((path, raw if args.command == 'pointer' else load_json(raw)))
    except (ValueError, OSError, UnicodeError, RecursionError) as exc:
        print(f'lfs-pointer-check: {str(exc).splitlines()[0]}', file=sys.stderr)
        return 2
    findings = []
    for path, data in inputs:
        if args.command == 'pointer':
            findings.extend(check_pointer_bytes(data, path, args.no_cutoff))
        elif args.command == 'batch-request':
            findings.extend(check_batch_request_data(data, path))
        else:
            findings.extend(check_batch_response_data(data, request_data, path))
    if args.json:
        print(json.dumps({'findings': [f.to_dict() for f in findings], 'summary': {'files': len(inputs), 'errors': sum(f.severity == 'error' for f in findings), 'warnings': sum(f.severity == 'warning' for f in findings), 'infos': sum(f.severity == 'info' for f in findings)}}, indent=2))
    else:
        for finding in findings:
            print(finding.format_text())
    if any(f.severity == 'error' for f in findings):
        return 1
    if args.command == 'pointer' and args.strict and any(f.check == 'pointer-canonical' and f.severity == 'warning' for f in findings):
        return 2
    return 0
