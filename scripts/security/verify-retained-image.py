#!/usr/bin/env python3
"""Verify a retained CI Docker-save image before importing it into a publisher."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import tarfile

if not __debug__:
    raise SystemExit('optimized_python_cannot_verify_image')

SOURCE = 'a89c387439bd49a8bb8318b6c84501ffad4d7bb5'
REPOSITORY = 'https://github.com/aivanov2-godaddy/mikrotik-openvpn-gui'


def sha256(data):
    return 'sha256:' + hashlib.sha256(data).hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('directory', type=Path)
    parser.add_argument('subject', choices=('portal', 'redis'))
    parser.add_argument('architecture', choices=('arm64', 'amd64'))
    parser.add_argument('expected_config', help='Exact independently reviewed image config ID')
    parser.add_argument('expected_archive', help='Independently reviewed compressed archive SHA-256')
    args = parser.parse_args()
    root = args.directory
    assert re.fullmatch(r'sha256:[0-9a-f]{64}', args.expected_config)
    assert re.fullmatch(r'[0-9a-f]{64}', args.expected_archive)
    assert (root / 'source-revision.txt').read_text().strip() == SOURCE
    inspect = json.loads((root / 'image-inspect.json').read_text())
    assert isinstance(inspect, list) and len(inspect) == 1
    inspect = inspect[0]
    assert inspect['Id'] == args.expected_config
    assert inspect['Os'] == 'linux' and inspect['Architecture'] == args.architecture
    config = inspect['Config']
    assert config['Labels']['org.opencontainers.image.source'] == REPOSITORY
    assert config['Labels']['org.opencontainers.image.revision'] == SOURCE
    if args.subject == 'portal':
        assert args.architecture == 'arm64' and config['User'] == '10001:10001'
        assert config['Entrypoint'] == ['/usr/local/bin/docker-entrypoint.sh']
        for name in ('runtime-smoke.json', 'encrypted-tls-smoke.json'):
            receipt = json.loads((root / name).read_text())
            assert receipt['image_config'] == args.expected_config and receipt['passed'] is True
            if name == 'encrypted-tls-smoke.json':
                assert receipt['source_revision'] == SOURCE
        assert json.loads((root / 'runtime-smoke.json').read_text())['cleanup_verified'] is True
    else:
        assert config['Entrypoint'] == ['docker-entrypoint.sh'] and config['Cmd'] == ['redis-server']
        receipt = json.loads((root / 'runtime-tests.json').read_text())
        assert receipt['image_config'] == args.expected_config and receipt['source_revision'] == SOURCE
        assert receipt['auth_restart_and_portal_integration_passed'] is True
    policy = json.loads((root / (args.subject + '.policy.json')).read_text())
    assert policy['subject'] == args.subject and policy['passed'] is True and not policy['blocked']
    assert not policy.get('accepted', [])
    report = json.loads((root / (args.subject + '.trivy.json')).read_text())
    assert report['SchemaVersion'] == 2 and report['Results']
    assert report['Metadata']['ImageID'] == args.expected_config
    assert report['Metadata']['ImageConfig']['architecture'] == args.architecture
    assert report['Metadata']['ImageConfig']['os'] == 'linux' and not report['Metadata']['OS'].get('EOSL')
    assert report['Metadata']['OS']['Family'] == ('ubuntu' if args.subject == 'portal' else 'alpine')
    assert any(item.get('Class') == 'os-pkgs' and item.get('Type') == report['Metadata']['OS']['Family'] and item.get('Packages') for item in report['Results'])
    assert report['Metadata']['ImageConfig']['config']['Entrypoint'] == config['Entrypoint']
    assert report['Metadata']['ImageConfig']['config'].get('User', '') == config.get('User', '')
    assert not [finding for result in report['Results'] for finding in result.get('Vulnerabilities', [])
                if finding.get('Severity') in ('HIGH', 'CRITICAL')]
    archive_path = root / 'image.tar.gz'
    expected_archive = (root / 'image.tar.gz.sha256').read_text().split()[0]
    assert expected_archive == args.expected_archive
    digest = hashlib.sha256()
    with archive_path.open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            digest.update(block)
    assert digest.hexdigest() == expected_archive
    with tarfile.open(archive_path, mode='r:gz') as archive:
        members = archive.getmembers()
        assert len(members) <= 1000 and sum(x.size for x in members) <= 1024 * 1024 * 1024
        names = [entry.name for entry in members]
        assert len(names) == len(set(names))
        assert all((x.isfile() or x.isdir()) and not x.name.startswith('/') and '\\' not in x.name
                   and all(part not in ('', '.', '..') for part in x.name.split('/')) for x in members)
        manifest_entry = archive.getmember('manifest.json')
        assert manifest_entry.isfile() and manifest_entry.size < 1024 * 1024
        manifest = json.load(archive.extractfile(manifest_entry))
        assert len(manifest) == 1
        config_entry = archive.getmember(manifest[0]['Config'])
        assert config_entry.isfile() and config_entry.size < 2 * 1024 * 1024
        raw_config = archive.extractfile(config_entry).read()
        assert sha256(raw_config) == args.expected_config
        saved = json.loads(raw_config)
        assert saved['os'] == 'linux' and saved['architecture'] == args.architecture
        for field in ('Labels', 'Entrypoint', 'Cmd'):
            assert saved['config'].get(field) == config.get(field)
        assert (saved['config'].get('User') or '') == (config.get('User') or '')
        layers = manifest[0]['Layers']
        expected_layers = saved['rootfs']['diff_ids']
        assert len(layers) == len(expected_layers) and expected_layers == inspect['RootFS']['Layers']
        for name, expected in zip(layers, expected_layers):
            member = archive.getmember(name)
            assert member.isfile() and member.size <= 1024 * 1024 * 1024
            layer_digest = hashlib.sha256()
            with archive.extractfile(member) as layer:
                for block in iter(lambda: layer.read(1024 * 1024), b''):
                    layer_digest.update(block)
            assert 'sha256:' + layer_digest.hexdigest() == expected
    print(json.dumps({'result': 'verified', 'subject': args.subject, 'architecture': args.architecture,
                      'image_config': args.expected_config, 'source_revision': SOURCE,
                      'archive_sha256': expected_archive, 'layers': len(layers)}, sort_keys=True))


if __name__ == '__main__':
    main()
