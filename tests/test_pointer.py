import io
import unittest
from contextlib import redirect_stdout, redirect_stderr
from unittest.mock import patch

from lfs_pointer_check.cli import main
from lfs_pointer_check import check_pointer_bytes

V = 'version https://git-lfs.github.com/spec/v1\n'
O = 'oid sha256:' + 'a'*64 + '\n'
S = 'size 12345\n'
E = 'ext-0-foo sha256:' + 'b'*64 + '\n'


def codes(text, no_cutoff=False):
    return [f.code for f in check_pointer_bytes(text if isinstance(text, bytes) else text.encode(), no_cutoff=no_cutoff)]


class PointerTests(unittest.TestCase):
    def test_pointer_33_measured_v381_cases(self):
        cases = [
            (V+O+S, [], 0, 0), ((V+O+S).replace('\n','\r\n'), ['crlf'], 0, 2), ((V+O+S).rstrip('\n'), ['no-final-newline'], 0, 2),
            (V+O+S+'\n', ['extra-blank-line'], 0, 2), (V+'\n'+O+S, ['extra-blank-line'], 0, 2), (' '+V+O+S, ['leading-space'], 0, 2),
            (V+O+S.rstrip()+' \n', ['trailing-space'], 0, 2), (V+O+'size 012345\n', ['size-format'], 0, 2), (V+O+'size +5\n', ['size-format'], 0, 2),
            (V+O+'size 0\n', ['size-zero'], 0, 2), (V.replace('git-lfs','hawser')+O+S, ['old-version-url'], 0, 2),
            ('version http://git-media.io/v/2\n'+O+S, ['old-version-url'], 0, 2), (V+O+E+S, ['ext-position'], 0, 2),
            (V+E+O+S, [], 0, 0), (V+E.replace('foo','Foo_1')+O+S, [], 0, 0), (V+O+'size 9223372036854775807\n', [], 0, 0), ('', [], 0, 0),
            (V+S+O, ['unexpected-key'], 1, 1), (V+O.replace('a','A')+S, ['invalid-oid'], 1, 1), (V+O+'size -1\n', ['invalid-size'], 1, 1),
            (V+O+S+'foo bar\n', ['extra-line'], 1, 1), (V+O+S+E, ['extra-line'], 1, 1), (V+E.replace('ext-0','ext-12')+O+S, ['unexpected-key'], 1, 1),
            (V+E+E+O+S, ['duplicate-extension-priority'], 1, 1), (V+O.replace('sha256','sha1')+S, ['invalid-oid'], 1, 1),
            (V.replace('version ','version  ')+O+S, ['invalid-version'], 1, 1), (V.replace('spec/v1','spec/v2')+O+S, ['invalid-version'], 1, 1),
            (V+O.replace('oid','OID')+S, ['unexpected-key'], 1, 1), (V+O+'size 99999999999999999999\n', ['invalid-size'], 1, 1),
            ((V+O+S).encode()+b'\xff', ['invalid-utf8'], 1, 1),
        ]
        # An extension name can pad the pointer to each scanner boundary.
        for length, expected, normal, strict in (
            (1023, [], 0, 0), (1024, [], 0, 0),
            (1025, ['no-final-newline'], 0, 2),
        ):
            base = V+'ext-0-'+ 'x' + ' sha256:'+'b'*64+'\n'+O+S
            padded = base.replace('ext-0-x', 'ext-0-'+ 'x'*(length-len(base)+1))
            cases.append((padded, expected, normal, strict))
        self.assertEqual(len(cases), 33)
        for value, expected, normal, strict in cases:
            with self.subTest(value=str(value)[:70], length=len(value)):
                raw = value if isinstance(value, bytes) else value.encode()
                findings = check_pointer_bytes(raw, no_cutoff=True)
                self.assertEqual([f.code for f in findings], expected)
                for flags, expected_exit in (([], normal), (['--strict'], strict)):
                    with patch('builtins.open', return_value=io.BytesIO(raw)), \
                         redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                        self.assertEqual(main(['pointer', '--no-cutoff', *flags, 'input']), expected_exit)

    def test_pointer_cutoff_1024_and_1025_default_error(self):
        for n in (1024, 1025):
            self.assertEqual(codes(b'x'*n), ['size-cutoff'])

    def test_pointer_all_nine_canonical_warning_codes(self):
        examples = [(V+O+S).replace('\n','\r\n'), (V+O+S)[:-1], V+'\n'+O+S, ' '+V+O+S, V+O+S.rstrip()+' ', V+O+'size +5\n', V+O+'size 0\n', V.replace('git-lfs','hawser')+O+S, V+O+E+S]
        names = ['crlf','no-final-newline','extra-blank-line','leading-space','trailing-space','size-format','size-zero','old-version-url','ext-position']
        for value, name in zip(examples, names):
            self.assertIn(name, codes(value))
        found = codes(' '+V.replace('git-lfs','hawser').replace('\n','\r\n')+O.replace('\n','\r\n')+E.replace('\n','\r\n')+'size +0 \r\n\r\n')
        self.assertEqual(found, [n for n in names if n in found])
        self.assertEqual(len(found), len(set(found)))

    def test_pointer_ext_before_version_and_unsorted_ext_order(self):
        self.assertEqual(codes(E+V+O+S), ['ext-position'])
        self.assertEqual(codes(V+E.replace('ext-0-foo','ext-1-bar')+E+O+S), ['ext-position'])

    def test_pointer_ext_punctuation_names(self):
        for name in ('ext-0-foo-bar', 'ext-0-foo.bar', 'ext-0-Foo_1.v2-rc1', 'ext-0-f\u00f6\u00f6', 'ext-0-a_\u00e9-1'):
            with self.subTest(name=name):
                self.assertEqual(codes(V + E.replace('ext-0-foo', name) + O + S), [])
        for bad in ('ext-0-', 'ext-0-.foo', 'ext-0--foo', 'ext-0-\u00f6'):
            with self.subTest(bad=bad):
                self.assertEqual(codes(V + E.replace('ext-0-foo', bad) + O + S), ['unexpected-key'])

    def test_pointer_unicode_boundary_whitespace(self):
        cases = [
            ('\u00a0' + V + O + S, ['leading-space']),
            ('\u3000' + V + O + S, ['leading-space']),
            (V + O + S.rstrip('\n') + '\u00a0\n', ['trailing-space']),
            (V + O + S + '\u00a0', ['no-final-newline', 'trailing-space']),
            ('\u00a0' + V + O + S.rstrip('\n') + '\u2028\n', ['leading-space', 'trailing-space']),
        ]
        for value, expected in cases:
            with self.subTest(value=repr(value[:40])):
                raw = value.encode('utf-8')
                self.assertEqual(codes(raw), expected)
                for flags, expected_exit in (([], 0), (['--strict'], 2)):
                    with patch('builtins.open', return_value=io.BytesIO(raw)), \
                         redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                        self.assertEqual(main(['pointer', *flags, 'input']), expected_exit)
        self.assertEqual(codes(('\x1c' + V + O + S).encode('utf-8')), ['unexpected-key'])

    def test_pointer_fail_closed_edge_cases(self):
        cases = [b'\xef\xbb\xbf'+(V+O+S).encode(), b'\x00'+(V+O+S).encode(), b' \n', (V+O+'size 1_000\n').encode(), (V+O).encode(), (V+'oid\n'+S).encode(), (V+E.replace('b'*64,'bad')+O+S).encode(), (V.rstrip()+' \n'+O+S).encode(), (V+O.rstrip()+' \n'+S).encode()]
        for value in cases:
            with self.subTest(value=value):
                self.assertEqual(check_pointer_bytes(value)[0].severity, 'error')
