import datetime
import re
from typing import Any

from .models import Finding


def _string(value: Any, empty: bool = False) -> bool:
    return isinstance(value, str) and re.fullmatch(r'\A[^\x00-\x1f\x7f]*\Z' if empty else r'\A[^\x00-\x1f\x7f]+\Z', value) is not None


def _integer(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _oid(value: str) -> bool:
    return re.fullmatch(r'\A[0-9a-f]{64}\Z', value) is not None


def _date(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    match = re.fullmatch(r'\A([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:Z|([+-])([0-9]{2}):([0-9]{2}))\Z', value)
    if not match:
        return False
    sign = match.group(7)
    y, m, d, h, minute, sec, oh, om = (int(x) if x is not None else 0 for x in match.group(1, 2, 3, 4, 5, 6, 8, 9))
    try:
        datetime.date(y, m, d)
    except ValueError:
        return False
    if not (h <= 23 and minute <= 59 and sec <= 60 and oh <= 23 and om <= 59):
        return False
    return sec < 60 or _leap_second_slot(y, m, d, h, minute, sign, oh, om)


# UTC dates whose last minute had a positive leap second (23:59:60), from
# the IERS leap-second table (Bulletin C). No leap second has been
# inserted after 2016-12-31, and none has ever been removed.
LEAP_SECOND_DATES = frozenset(datetime.date.fromisoformat(d) for d in (
    '1972-06-30', '1972-12-31', '1973-12-31', '1974-12-31', '1975-12-31',
    '1976-12-31', '1977-12-31', '1978-12-31', '1979-12-31', '1981-06-30',
    '1982-06-30', '1983-06-30', '1985-06-30', '1987-12-31', '1989-12-31',
    '1990-12-31', '1992-06-30', '1993-06-30', '1994-06-30', '1995-12-31',
    '1997-06-30', '1998-12-31', '2005-12-31', '2008-12-31', '2012-06-30',
    '2015-06-30', '2016-12-31',
))


def _leap_second_slot(y: int, m: int, d: int, h: int, minute: int, sign: str | None, oh: int, om: int) -> bool:
    # RFC 3339 section 5.7 allows second 60 only for an actual leap second.
    # The local time must map to 23:59 UTC on a date in the leap-second table.
    offset = datetime.timedelta(hours=oh, minutes=om)
    if sign == '-':
        offset = -offset
    try:
        utc = datetime.datetime(y, m, d, h, minute) - offset
    except OverflowError:
        return False
    return utc.hour == 23 and utc.minute == 59 and utc.date() in LEAP_SECOND_DATES


def check_batch_request_data(data: Any, file_label: str = '<memory>') -> list[Finding]:
    findings: list[Finding] = []
    def add(code: str, message: str, severity: str = 'error') -> None:
        findings.append(Finding(file_label, 'batch-request', severity, code, message))
    if not isinstance(data, dict):
        add('not-object', 'request must be an object')
        return findings
    if data.get('operation') not in ('download', 'upload'):
        add('invalid-operation', 'operation must be download or upload')
    if 'transfers' in data and (not isinstance(data['transfers'], list) or not data['transfers'] or not all(_string(x) for x in data['transfers'])):
        add('invalid-transfers', 'transfers must be a non-empty list of strings')
    ref = data.get('ref')
    if ref is not None:
        if not isinstance(ref, dict):
            add('invalid-ref', 'ref must be an object or null')
        elif not isinstance(ref.get('name'), str) or not re.fullmatch(r'\Arefs/[^\s\x00-\x1f\x7f]+\Z', ref['name']):
            add('invalid-ref-name', 'invalid ref name')
    if 'hash_algo' in data and not _string(data['hash_algo']):
        add('invalid-hash-algo', 'invalid hash algorithm')
    objects = data.get('objects')
    if not isinstance(objects, list):
        add('invalid-objects', 'objects must be a list')
    else:
        for i, obj in enumerate(objects):
            if not isinstance(obj, dict):
                add('invalid-object', f'objects[{i}] must be an object')
                continue
            oid = obj.get('oid')
            if not _string(oid):
                add('invalid-oid', f'objects[{i}] has invalid oid')
            elif not _oid(oid):
                add('non-sha256-oid', f'objects[{i}] oid is not canonical SHA-256', 'warning')
            size = obj.get('size')
            if not _integer(size) or size < 0:
                add('invalid-size', f'objects[{i}] has invalid size')
    return findings


def check_batch_response_data(data: Any, request_data: dict[str, Any] | None = None, file_label: str = '<memory>') -> list[Finding]:
    findings: list[Finding] = []
    def add(code: str, message: str, severity: str = 'error') -> None:
        findings.append(Finding(file_label, 'batch-response', severity, code, message))
    if not isinstance(data, dict):
        add('not-object', 'response must be an object')
        return findings
    if 'message' in data and 'objects' in data:
        add('mixed-error-and-objects', 'response contains both message and objects')
        return findings
    if 'message' not in data and 'objects' not in data:
        add('missing-body', 'response requires message or objects')
        return findings
    if 'message' in data:
        for key, code in (('message', 'invalid-message'), ('request_id', 'invalid-request-id'), ('documentation_url', 'invalid-documentation-url')):
            if (key == 'message' or key in data) and not _string(data.get(key)):
                add(code, f'invalid {key}')
        for key in sorted(set(data) - {'message', 'request_id', 'documentation_url'}):
            add('unexpected-error-key', f'unexpected error key {key!r}')
        return findings
    transfer = data.get('transfer', 'basic')
    valid_transfer = _string(transfer)
    if not valid_transfer:
        add('invalid-transfer', 'invalid transfer')
    if 'hash_algo' in data and not _string(data['hash_algo']):
        add('invalid-hash-algo', 'invalid hash algorithm')
    if request_data is not None and valid_transfer and transfer not in request_data.get('transfers', ['basic']):
        add('transfer-mismatch', 'transfer was not requested')
    objects = data['objects']
    if not isinstance(objects, list):
        add('invalid-objects', 'objects must be a list')
        return findings
    request_oids = {o.get('oid') for o in request_data.get('objects', []) if isinstance(o, dict) and isinstance(o.get('oid'), str)} if request_data is not None else set()
    operation = request_data.get('operation') if request_data is not None else None
    for i, obj in enumerate(objects):
        prefix = f'objects[{i}]'
        if not isinstance(obj, dict):
            add('invalid-object', f'{prefix} must be an object')
            continue
        oid = obj.get('oid')
        if not _string(oid):
            add('invalid-oid', f'{prefix} has invalid oid')
        else:
            if not _oid(oid):
                add('non-sha256-oid', f'{prefix} oid is not canonical SHA-256', 'warning')
            if request_data is not None and oid not in request_oids:
                add('unexpected-oid', f'{prefix} oid was not requested')
        size = obj.get('size')
        if not _integer(size) or size < 0:
            add('invalid-size', f'{prefix} has invalid size')
        if 'authenticated' in obj and not isinstance(obj['authenticated'], bool):
            add('invalid-authenticated', f'{prefix} has invalid authenticated')
        if 'error' in obj and 'actions' in obj:
            add('both-error-and-actions', f'{prefix} has both error and actions')
            continue
        if 'error' in obj:
            err = obj['error']
            if not isinstance(err, dict):
                add('invalid-object-error', f'{prefix} error must be an object')
            else:
                code = err.get('code')
                if not _integer(code) or code not in (404, 409, 410, 422):
                    add('invalid-error-code', f'{prefix} has invalid error code')
                if not _string(err.get('message')):
                    add('invalid-error-message', f'{prefix} has invalid error message')
            continue
        if 'actions' not in obj:
            if operation == 'download':
                add('missing-download-action', f'{prefix} requires download action')
            continue
        actions = obj['actions']
        if not isinstance(actions, dict) or not actions:
            add('invalid-actions', f'{prefix} actions must be a non-empty object')
            continue
        for key in sorted(set(actions) - {'download', 'upload', 'verify'}):
            add('unknown-action', f'{prefix} has unknown action {key!r}')
        if 'download' in actions and ('upload' in actions or 'verify' in actions):
            add('mixed-actions', f'{prefix} mixes download and upload actions')
        if 'verify' in actions and 'upload' not in actions:
            add('verify-without-upload', f'{prefix} has verify without upload')
        if operation == 'download':
            if 'download' not in actions:
                add('missing-download-action', f'{prefix} requires download action')
            if 'upload' in actions or 'verify' in actions:
                add('action-operation-mismatch', f'{prefix} actions do not match download')
        if operation == 'upload' and 'download' in actions:
            add('action-operation-mismatch', f'{prefix} actions do not match upload')
        for name in ('download', 'upload', 'verify'):
            if name not in actions:
                continue
            action = actions[name]
            label = f'{prefix}.actions.{name}'
            if not isinstance(action, dict):
                add('invalid-action', f'{label} must be an object')
                continue
            if not _string(action.get('href')):
                add('invalid-href', f'{label} has invalid href')
            if 'header' in action:
                header = action['header']
                if not isinstance(header, dict):
                    add('invalid-header', f'{label} header must be an object')
                else:
                    for key in sorted(header, key=str):
                        if not _string(key) or not _string(header[key], empty=True):
                            add('invalid-header', f'{label} has invalid header {key!r}')
            if 'expires_in' in action:
                value = action['expires_in']
                if not _integer(value) or not -2147483647 <= value <= 2147483647:
                    add('invalid-expires-in', f'{label} has invalid expires_in')
                elif value < 0:
                    add('expired-action', f'{label} is expired', 'info')
            if 'expires_at' in action and not _date(action['expires_at']):
                add('invalid-expires-at', f'{label} has invalid expires_at')
            if 'expires_in' in action and 'expires_at' in action:
                add('both-expiry-fields', f'{label} has both expiry fields; expires_in is preferred', 'info')
    return findings
