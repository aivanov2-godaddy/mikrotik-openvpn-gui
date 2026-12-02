from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from io import BytesIO, StringIO
import unittest
from unittest.mock import patch

from scripts.verify_alpine_openssl import EXPECTED, MAX_DATABASE_BYTES, main, verify_installed_database


def installed_record(name: str, version: str) -> str:
    return f'P:{name}\nV:{version}\n\n'


VALID_DATABASE = ''.join(installed_record(name, version) for name, version in EXPECTED.items())


class AlpineSecurityPackageDatabaseTests(unittest.TestCase):
    def test_exact_package_versions_are_required(self) -> None:
        verify_installed_database(VALID_DATABASE)
        for invalid in (
            '',
            VALID_DATABASE + installed_record('libssl3', EXPECTED['libssl3']),
            VALID_DATABASE.replace('P:libssl3\nV:', 'P:libssl3\nP:other\nV:'),
            VALID_DATABASE.replace('P:libssl3\nV:', 'P:libssl3\nV:wrong\nV:'),
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                verify_installed_database(invalid)
        for missing_name in EXPECTED:
            missing = ''.join(
                installed_record(name, version)
                for name, version in EXPECTED.items()
                if name != missing_name
            )
            with self.subTest(missing=missing_name), self.assertRaises(ValueError):
                verify_installed_database(missing)
        for name, expected_version in EXPECTED.items():
            stale = VALID_DATABASE.replace(
                installed_record(name, expected_version),
                installed_record(name, 'stale-version'),
            )
            with self.subTest(package=name), self.assertRaises(ValueError):
                verify_installed_database(stale)

    def test_entry_point_accepts_a_bounded_valid_database(self) -> None:
        database = VALID_DATABASE.encode('utf-8')
        stdout, stderr = StringIO(), StringIO()
        with patch('scripts.verify_alpine_openssl.Path.open', return_value=BytesIO(database)), \
             redirect_stdout(stdout), redirect_stderr(stderr):
            self.assertEqual(main(), 0)
        self.assertEqual(stdout.getvalue(), 'Alpine security package versions verified\n')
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
            self.assertEqual(stderr.getvalue(), 'Alpine security package verification failed\n')


if __name__ == '__main__':
    unittest.main()
