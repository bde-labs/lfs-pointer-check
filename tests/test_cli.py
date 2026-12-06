import contextlib
import io
import json
import subprocess
import sys
import unittest
from unittest.mock import patch
from lfs_pointer_check.cli import load_json, main

class CliTests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, '-B', '-m', 'lfs_pointer_check', *args], capture_output=True, text=True, check=False)
    def test_cli_missing_and_invalid_options(self):
        for args in [(), ('unknown',), ('pointer',), ('batch-request',), ('batch-response',), ('pointer','--bad'), ('batch-request','--bad'), ('batch-response','--bad'), ('batch-response','--request'), ('batch-response','--request=','samples/valid-response.json')]:
            result = self.run_cli(*args)
            self.assertEqual(result.returncode, 2, args)
            self.assertEqual(result.stdout, '')
            self.assertTrue(result.stderr)
            self.assertEqual(len(result.stderr.splitlines()), 1)
    def test_cli_input_errors_and_buffering(self):
        for args in [('pointer','missing-file'), ('batch-request','samples/valid.pointer'), ('batch-response','samples/valid.pointer'), ('batch-response','--request','samples/valid-response.json','samples/valid-response.json'), ('pointer','samples/bad.pointer','missing-file')]:
            result = self.run_cli(*args)
            self.assertEqual(result.returncode, 2)
            self.assertEqual(result.stdout, '')
            self.assertTrue(result.stderr)
        for value in (b'NaN', b'Infinity', b'-Infinity'):
            with self.assertRaises(ValueError):
                load_json(value)
        nested = b'[' * 2000 + b'0' + b']' * 2000
        for args in [('batch-request', 'first', 'nested'),
                     ('batch-response', '--request', 'nested', 'first')]:
            def fake_open(path, mode):
                return io.BytesIO(nested if path == 'nested' else b'{}')
            stdout, stderr = io.StringIO(), io.StringIO()
            with patch('builtins.open', fake_open), contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                self.assertEqual(main(list(args)), 2)
            self.assertEqual(stdout.getvalue(), '')
            self.assertEqual(len(stderr.getvalue().splitlines()), 1)
    def test_cli_samples_text_and_json_outputs(self):
        cases = [(('pointer','samples/valid.pointer'),0), (('pointer','--strict','samples/valid.pointer'),0), (('pointer','samples/noncanonical.pointer'),0), (('pointer','--strict','samples/noncanonical.pointer'),2), (('pointer','samples/bad.pointer'),1), (('batch-request','samples/valid-request.json'),0), (('batch-response','--request=samples/valid-request.json','--','samples/valid-response.json'),0)]
        for args, status in cases:
            self.assertEqual(self.run_cli(*args).returncode, status)
        expected = "samples/noncanonical.pointer pointer-canonical warning: crlf: pointer contains CR characters (spec requires LF only)\nsamples/noncanonical.pointer pointer-canonical warning: size-format: non-canonical size literal '012345'\n"
        self.assertEqual(self.run_cli('pointer','samples/noncanonical.pointer').stdout, expected)
        self.assertEqual(self.run_cli('pointer','samples/bad.pointer').stdout, "samples/bad.pointer pointer-parse error: unexpected key 'size', expected 'oid'\n")
        data = json.loads(self.run_cli('pointer','--json','samples/noncanonical.pointer').stdout)
        self.assertEqual(data['summary'], {'files':1,'errors':0,'warnings':2,'infos':0})
        self.assertEqual([f['code'] for f in data['findings']], ['crlf','size-format'])
        req = b'{"operation":"upload","objects":[{"oid":"short","size":1}]}'
        res = b'{"objects":[{"oid":"short","size":1}]}'
        def fake_open(path, mode):
            return io.BytesIO(req if path == 'request' else res)
        output = io.StringIO()
        with patch('builtins.open', fake_open), contextlib.redirect_stdout(output):
            self.assertEqual(main(['batch-response','--request','request','--json','response']), 0)
        data = json.loads(output.getvalue())
        self.assertEqual(data['summary']['files'], 1)
        self.assertEqual(len(data['findings']), 1)
        self.assertEqual(data['findings'][0]['file'], 'response')

    def test_cli_pointer_reads_bounded_prefix(self):
        valid = b'version https://git-lfs.github.com/spec/v1\noid sha256:' + b'a' * 64 + b'\nsize 12345\n'
        padded = valid + b' ' * (1024 - len(valid))

        class BoundedStream:
            def __init__(self, prefix: bytes, total: int, seekable_flag: bool):
                self._prefix = prefix
                self._total = total
                self._pos = 0
                self._seekable = seekable_flag
                self.bytes_read = 0

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def read(self, size: int = -1) -> bytes:
                if size < 0:
                    raise AssertionError('unbounded read() called on pointer input')
                remaining = self._total - self._pos
                take = min(size, remaining)
                if take <= 0:
                    return b''
                if self._pos < len(self._prefix):
                    chunk = self._prefix[self._pos:self._pos + take]
                else:
                    chunk = b'z' * take
                self._pos += len(chunk)
                self.bytes_read += len(chunk)
                return chunk

            def seekable(self) -> bool:
                return self._seekable

            def seek(self, offset: int, whence: int = 0) -> int:
                if not self._seekable:
                    raise io.UnsupportedOperation('not seekable')
                if whence == io.SEEK_END:
                    self._pos = self._total + offset
                    return self._pos
                self._pos = offset
                return self._pos

        huge = 10 * 1024 * 1024 * 1024
        seekable_stream = BoundedStream(padded, huge, True)
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch('builtins.open', return_value=seekable_stream), \
             contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            self.assertEqual(main(['pointer', 'huge.bin']), 1)
        self.assertEqual(seekable_stream.bytes_read, 1024)
        self.assertIn(f'file is {huge} bytes', stdout.getvalue())
        self.assertEqual(stderr.getvalue(), '')

        no_cutoff_stream = BoundedStream(padded, huge, False)
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch('builtins.open', return_value=no_cutoff_stream), \
             contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            self.assertEqual(main(['pointer', '--no-cutoff', 'huge.bin']), 0)
        self.assertEqual(no_cutoff_stream.bytes_read, 1024)
        self.assertEqual(stderr.getvalue(), '')

        pipe_stream = BoundedStream(padded, huge, False)
        stdout, stderr = io.StringIO(), io.StringIO()
        with patch('builtins.open', return_value=pipe_stream), \
             contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            self.assertEqual(main(['pointer', 'pipe.bin']), 1)
        self.assertEqual(pipe_stream.bytes_read, 1025)
        self.assertIn('file is at least 1025 bytes', stdout.getvalue())
        self.assertEqual(stderr.getvalue(), '')
