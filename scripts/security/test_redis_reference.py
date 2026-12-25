import subprocess
import sys
import tempfile
from pathlib import Path
import unittest

SCRIPT = Path(__file__).with_name('redis-reference.py').resolve()
FILES = ('compose.yaml', 'routeros/apps.yaml', '.github/workflows/ci.yml', '.github/workflows/publish-arm64.yml')


class RedisReferenceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='redis-reference-test-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def run_with(self, references):
        for path, ref in zip(FILES, references):
            target = self.root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text('    image: ' + ref + '\n', encoding='utf-8')
        return subprocess.run([sys.executable, str(SCRIPT)], cwd=self.root, capture_output=True, text=True)

    def test_exact_allowed_repositories_require_matching_digests(self):
        for name in ('docker.io/library/redis', 'ghcr.io/aivanov2-godaddy/mikrotik-openvpn-redis'):
            ref = name + '@sha256:' + 'a' * 64
            result = self.run_with([ref] * 4)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(result.stdout.strip(), ref)

    def test_foreign_repositories_tags_and_mismatched_images_fail(self):
        valid = 'ghcr.io/aivanov2-godaddy/mikrotik-openvpn-redis@sha256:' + 'a' * 64
        for references in (
            ['ghcr.io/other/redis@sha256:' + 'a' * 64] * 4,
            ['ghcr.io/aivanov2-godaddy/mikrotik-openvpn-redis:latest'] * 4,
            [valid, valid, valid, valid[:-1] + 'b'],
        ):
            with self.subTest(references=references):
                self.assertNotEqual(self.run_with(references).returncode, 0)


if __name__ == '__main__':
    unittest.main()
