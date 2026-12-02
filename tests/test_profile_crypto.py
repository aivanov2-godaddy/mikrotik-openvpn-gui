from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from profile_crypto import (
    ProfileCryptoError,
    _pem_marker,
    decrypt_and_validate_key,
    replace_inline_key,
)


def _run_with_passphrase_fd(args: list[str], passphrase: bytes) -> None:
    read_fd, write_fd = os.pipe()
    try:
        view = memoryview(passphrase)
        while view:
            written = os.write(write_fd, view)
            view = view[written:]
    finally:
        os.close(write_fd)
    try:
        subprocess.run(
            args + ["-passout", f"fd:{read_fd}"],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=30,
            close_fds=True,
            pass_fds=(read_fd,),
        )
    finally:
        os.close(read_fd)


@unittest.skipIf(os.name == "nt", "OpenSSL fd passphrase input is unsupported on Windows")
class ProfileCryptoOpenSSLTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.openssl = shutil.which("openssl")
        if not cls.openssl:
            raise unittest.SkipTest("OpenSSL CLI is unavailable")
        cls.tempdir = tempfile.TemporaryDirectory(prefix="profile-crypto-test-")
        cls.directory = Path(cls.tempdir.name)
        cls.passphrase = b"test-only-random-export-passphrase"
        for index in (1, 2):
            _run_with_passphrase_fd(
                [
                    cls.openssl,
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-keyout",
                    str(cls.directory / f"key-{index}.pem"),
                    "-out",
                    str(cls.directory / f"cert-{index}.pem"),
                    "-days",
                    "1",
                    "-subj",
                    f"/CN=profile-crypto-test-{index}",
                ],
                cls.passphrase,
            )
        cls.encrypted_key = (cls.directory / "key-1.pem").read_bytes()
        cls.certificate = (cls.directory / "cert-1.pem").read_bytes()
        cls.other_certificate = (cls.directory / "cert-2.pem").read_bytes()

    @classmethod
    def tearDownClass(cls) -> None:
        if getattr(cls, "tempdir", None):
            cls.tempdir.cleanup()

    def test_real_encrypted_key_round_trip_and_key_pair_validation(self) -> None:
        result = decrypt_and_validate_key(
            self.encrypted_key,
            self.certificate,
            self.passphrase.decode("ascii"),
        )
        self.assertTrue(result.startswith(_pem_marker("BEGIN", "PRIVATE KEY") + "\n"))
        self.assertNotIn("ENCRYPTED", result)
        self.assertNotIn(self.passphrase.decode("ascii"), result)
        with self.assertRaises(ProfileCryptoError):
            decrypt_and_validate_key(
                self.encrypted_key,
                self.certificate,
                "incorrect-test-passphrase",
            )
        with self.assertRaises(ProfileCryptoError):
            decrypt_and_validate_key(
                self.encrypted_key,
                self.other_certificate,
                self.passphrase.decode("ascii"),
            )

    def test_profile_replacement_requires_exact_matching_encrypted_key_block(self) -> None:
        private_key = (
            f"{_pem_marker('BEGIN', 'PRIVATE KEY')}\n"
            f"fixture\n{_pem_marker('END', 'PRIVATE KEY')}\n"
        )
        encrypted = self.encrypted_key.decode("ascii")
        profile = f"<cert>public cert</cert>\n<key>\n{encrypted}</key>\n"
        output = replace_inline_key(profile, encrypted, private_key)
        self.assertIn("<key>\n" + private_key + "</key>", output)
        with self.assertRaises(ProfileCryptoError):
            replace_inline_key(profile, "different key", private_key)
        with self.assertRaises(ProfileCryptoError):
            replace_inline_key(profile + "<key>duplicate</key>", encrypted, private_key)


if __name__ == "__main__":
    unittest.main()
