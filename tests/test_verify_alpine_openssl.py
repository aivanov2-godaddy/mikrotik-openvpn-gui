from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from io import BytesIO, StringIO
import unittest
from unittest.mock import patch

from scripts.verify_alpine_openssl import MAX_DATABASE_BYTES, main, verify_installed_database


class AlpineOpenSSLDatabaseTests(unittest.TestCase):
    def test_exact_package_versions_are_required(self) -> None:
        valid = 'P:libcrypto3\nV:3.5.9-r2\n\nP:libssl3\nV:3.5.9-r2\n\n'
        verify_installed_database(valid)
        for invalid in (
            '',
            'P:libcrypto3\nV:3.5.9-r2\n',
            valid.replace('V:3.5.9-r2', 'V:3.5.9-r0', 1),
            valid + 'P:libssl3\nV:3.5.9-r2\n',
            valid.replace('P:libssl3\nV:', 'P:libssl3\nP:other\nV:'),
            valid.replace('P:libssl3\nV:3.5.9-r2', 'P:libssl3\nV:3.5.9-r2\nV:3.5.9-r0'),
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                verify_installed_database(invalid)

    def test_entry_point_accepts_a_bounded_valid_database(self) -> None:
        database = b'P:libcrypto3\nV:3.5.9-r2\n\nP:libssl3\nV:3.5.9-r2\n\n'
        stdout, stderr = StringIO(), StringIO()
        with patch('scripts.verify_alpine_openssl.Path.open', return_value=BytesIO(database)), \
             redirect_stdout(stdout), redirect_stderr(stderr):
            self.assertEqual(main(), 0)
        self.assertEqual(stdout.getvalue(), 'OpenSSL package versions verified\n')
        self.assertEqual(stderr.getvalue(), '')

    def test_entry_point_rejects_bad_reads_without_exposing_details(self) -> None:
        cases = (
            {'return_value': BytesIO(b'x' * (MAX_DATABASE_BYTES + 1))},
            {'return_value': BytesIO(b'\xff')},
            {'side_effect': OSError('private-file-detail')},
        )
        for kwargs in cases:
            stdout, stderr = StringIO(), StringIO()
            with self.subTest(case=next(iter(kwargs))), \
                 patch('scripts.verify_alpine_openssl.Path.open', **kwargs), \
                 redirect_stdout(stdout), redirect_stderr(stderr):
                self.assertEqual(main(), 1)
            self.assertEqual(stdout.getvalue(), '')
            self.assertEqual(stderr.getvalue(), 'OpenSSL package verification failed\n')


if __name__ == '__main__':
    unittest.main()
