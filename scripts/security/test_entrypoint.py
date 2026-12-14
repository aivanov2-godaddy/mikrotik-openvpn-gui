"""Synthetic startup-error regression; never reads an operator key or password."""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ENTRYPOINT = Path(__file__).resolve().parents[2] / "docker-entrypoint.sh"


@unittest.skipUnless(sys.platform == "linux" and shutil.which("openssl"), "requires Linux shell/OpenSSL")
class EntrypointExposureTests(unittest.TestCase):
    def test_bad_encrypted_key_prints_only_generic_error(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            password = root / "password-file-path-marker"
            password.write_text("synthetic-password-marker", encoding="utf-8")
            env = dict(os.environ)
            env.update(
                TLS_ENCRYPTED_KEY_FILE=str(root / "private-key-path-marker"),
                TLS_KEY_PASSWORD_FILE=str(password),
                TLS_CERT_FILE=str(root / "certificate-path-marker"),
            )
            result = subprocess.run(
                ["/bin/sh", str(ENTRYPOINT)],
                env=env,
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, "")
            self.assertEqual(result.stderr.strip(), "Unable to decrypt the configured TLS private key")
            for marker in ("private-key-path-marker", "password-file-path-marker", "synthetic-password-marker", "certificate-path-marker"):
                self.assertNotIn(marker, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
