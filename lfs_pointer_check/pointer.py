import re

from .models import Finding

VERSION = 'https://git-lfs.github.com/spec/v1'
OID = r'\Asha256:[0-9a-f]{64}\Z'
EXT = r'\Aext-[0-9]-[0-9A-Za-z_]'
GO_SPACE = (
    '\t\n\v\f\r \x85\xa0'
    '\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a'
    '\u2028\u2029\u202f\u205f\u3000'
)


def check_pointer_bytes(
    raw: bytes,
    file_label: str = '<memory>',
    no_cutoff: bool = False,
    total_size: int | None = None,
    *,
    size_at_least: bool = False,
) -> list[Finding]:
    def error(code: str, message: str) -> list[Finding]:
        return [Finding(file_label, 'pointer-parse', 'error', code, message)]

    actual_size = len(raw) if total_size is None else max(len(raw), total_size)
    if actual_size >= 1024 and not no_cutoff:
        size_text = f'at least {actual_size} bytes' if size_at_least else f'{actual_size} bytes'
        return [Finding(file_label, 'pointer-size', 'error', 'size-cutoff', f'file is {size_text}; spec requires less than 1024 bytes (repository scanner ignores blobs >= 1024 bytes; git lfs pointer --check does not enforce this)')]
    if not raw:
        return []
    try:
        text = raw[:1024].decode('utf-8')
    except UnicodeDecodeError:
        return error('invalid-utf8', 'pointer is not valid UTF-8')
    trimmed = text.strip(GO_SPACE)
    if not re.search(r'git-media|hawser|git-lfs', trimmed):
        return error('invalid-header', 'missing Git LFS header marker')
    keys = ('version', 'oid', 'size')
    kv: dict[str, str] = {}
    extensions: list[tuple[int, str, str]] = []
    idx = 0
    blank = False
    for line in trimmed.split('\n'):
        if line.endswith('\r'):
            line = line[:-1]
        if not line:
            blank = True
            continue
        if ' ' not in line:
            return error('missing-space', 'line has no space separator')
        key, value = line.split(' ', 1)
        if idx >= 3:
            return error('extra-line', 'unexpected line after size')
        if key == keys[idx]:
            kv[key] = value
            idx += 1
        elif re.match(EXT, key):
            extensions.append ( (idx, key, value) )
        else:
            return error('unexpected-key', f"unexpected key '{key}', expected '{keys[idx]}'")
    version = kv.get('version')
    if version not in {VERSION, 'https://hawser.github.com/spec/v1', 'http://git-media.io/v/2'}:
        return error('invalid-version', 'invalid or missing version')
    oid = kv.get('oid', '')
    if not re.fullmatch(OID, oid):
        return error('invalid-oid', 'invalid or missing oid')
    size_raw = kv.get('size', '')
    if not re.fullmatch(r'\A[+-]?[0-9]+\Z', size_raw):
        return error('invalid-size', 'invalid or missing size')
    # Avoid Python's integer conversion digit limit on untrusted input.
    digits = size_raw.lstrip('+-').lstrip('0') or '0'
    if size_raw.startswith('-') and digits != '0' or len(digits) > 19 or (len(digits) == 19 and digits > '9223372036854775807'):
        return error('invalid-size', 'size is out of range')
    size = int(digits)
    priorities: list[int] = []
    for _, key, value in extensions:
        if not re.fullmatch(OID, value):
            return error('invalid-extension-oid', 'invalid extension oid')
        priority = int(key[4])
        if priority in priorities:
            return error('duplicate-extension-priority', 'duplicate extension priority')
        priorities.append(priority)
    canonical = '' if size == 0 else f'version {VERSION}\n' + ''.join(f'{key} {value}\n' for _, key, value in sorted(extensions, key=lambda item: item[1][4])) + f'oid {oid}\nsize {size}\n'
    if text == canonical:
        return []
    leading = text[:len(text) - len(text.lstrip(GO_SPACE))]
    trailing = text[len(text.rstrip(GO_SPACE)):]
    causes = [
        ('crlf', '\r' in text, 'pointer contains CR characters (spec requires LF only)'),
        ('no-final-newline', not text.endswith('\n'), 'pointer lacks a final newline'),
        ('extra-blank-line', blank or '\n' in leading or trailing.count('\n') > 1, 'pointer contains an extra blank line'),
        ('leading-space', any(c not in '\n\r' for c in leading), 'pointer has leading whitespace'),
        ('trailing-space', any(c not in '\n\r' for c in trailing), 'pointer has trailing whitespace'),
        ('size-format', size_raw != str(size), f"non-canonical size literal '{size_raw}'"),
        ('size-zero', size == 0, 'zero-size pointer should be empty'),
        ('old-version-url', version != VERSION, 'pointer uses an old version URL'),
        ('ext-position', any(pos != 1 for pos, _, _ in extensions) or priorities != sorted(priorities), 'extensions are not in canonical order'),
    ]
    return [Finding(file_label, 'pointer-canonical', 'warning', code, f'{code}: {message}') for code, applies, message in causes if applies]
