from __future__ import annotations

from pathlib import Path
import re
import unittest


CONTAINERFILE = Path(__file__).resolve().parents[1] / 'Containerfile'
PACKAGES = {
    'busybox': ('1.37.0-r32', 'busybox_sha'),
    'busybox-binsh': ('1.37.0-r32', 'busybox_binsh_sha'),
    'ssl_client': ('1.37.0-r32', 'ssl_client_sha'),
    'libcrypto3': ('3.5.10-r0', 'crypto_sha'),
    'libssl3': ('3.5.10-r0', 'ssl_sha'),
    'openssl': ('3.5.10-r0', 'openssl_sha'),
}
ARCHITECTURES = ('aarch64', 'x86_64')


class AlpineSecurityPackagePinTests(unittest.TestCase):
    def test_every_artifact_is_arch_pinned_hashed_and_installed_offline(self) -> None:
        containerfile = CONTAINERFILE.read_text(encoding='utf-8')
        run_block = containerfile.split('RUN set -eux;', 1)[1].split('\n\n# Runtime code', 1)[0]
        for arch in ARCHITECTURES:
            branch = re.search(
                rf'{arch}\) (?P<assignments>[^\\]+)',
                run_block,
            )
            self.assertIsNotNone(branch, arch)
            assignments = branch.group('assignments')
            for variable in (item[1] for item in PACKAGES.values()):
                self.assertRegex(assignments, rf'{variable}=[0-9a-f]{{64}}')

        for package, (version, variable) in PACKAGES.items():
            artifact = f'{package}-{version}.apk'
            local_path = f'/tmp/{package}.apk'
            with self.subTest(package=package):
                self.assertIn(f'"$base/{artifact}"', run_block)
                self.assertIn(f'"${variable}  {local_path}" | sha256sum -c -', run_block)
                self.assertIn(local_path, run_block.split('apk add --no-cache --no-network', 1)[1])

        self.assertNotRegex(run_block, r'\bapk\s+upgrade\b')
        self.assertIn('FROM scratch', containerfile)


if __name__ == '__main__':
    unittest.main()
