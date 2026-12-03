#!/usr/bin/env python3
"""Verify pinned inputs; unpack and apply the documented provider-name adapter."""
from pathlib import Path
import argparse
import hashlib
import json
import shutil
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]
VENDOR = ROOT / 'vendor' / 'apksig'
ARCHIVE_SHA256 = '720158f646ec10d0f30abe2abcf78a3c841bb10140ef164f43ee15f3eba0dbd1'


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    manifest = json.loads((VENDOR / 'SOURCE.json').read_text())
    archive = VENDOR / manifest['source_archive']['path']
    if sha(archive.read_bytes()) != ARCHIVE_SHA256:
        raise SystemExit('Pinned upstream source archive hash mismatch')
    expected = {x['path'].removeprefix('src/main/java/'): x for x in manifest['source_files']}
    with tarfile.open(archive, 'r:gz') as source:
        members = [m for m in source.getmembers() if m.isfile()]
        if {m.name for m in members} != set(expected):
            raise SystemExit('Unexpected upstream archive files')
        contents = {}
        for member in members:
            if member.name.startswith('/') or '..' in Path(member.name).parts:
                raise SystemExit('Unsafe source archive member')
            data = source.extractfile(member).read()
            item = expected[member.name]
            if len(data) != item['bytes'] or sha(data) != item['sha256']:
                raise SystemExit('Upstream source member hash mismatch: ' + member.name)
            contents[member.name] = data
    for item in manifest['upstream_files']:
        if item['status'] == 'saved':
            if sha((VENDOR / item['path']).read_bytes()) != item['sha256']:
                raise SystemExit('Upstream metadata hash mismatch: ' + item['path'])
    fixture_manifest = json.loads((ROOT / 'fixtures' / 'FIXTURE_MANIFEST.json').read_text())
    for item in fixture_manifest['files']:
        path = ROOT / 'fixtures' / item['name']
        if path.name != item['name'] or not path.is_file():
            raise SystemExit('Missing or unsafe fixture path: ' + item['name'])
        data = path.read_bytes()
        if len(data) != item['size'] or sha(data) != item['sha256']:
            raise SystemExit('Fixture hash mismatch: ' + item['name'])
    if not args.check:
        output = ROOT / 'build' / 'upstream'
        if output.exists(): shutil.rmtree(output)
        for name, data in contents.items():
            path = output / 'src' / 'main' / 'java' / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        patch = ROOT / 'patches' / 'apksig-android-compat.patch'
        if sha(patch.read_bytes()) != '377d2907c71ff1aeac341db85fcffd64ae1cb798c52fbddb1d1637a3809c479e':
            raise SystemExit('Provider compatibility patch hash mismatch')
        subprocess.run(['patch', '--batch', '--fuzz=0', '-s', '-p1', '-d', str(output), '-i', str(patch)], check=True)
    print(f'Verified {len(contents)} upstream files and {len(fixture_manifest["files"])} fixtures.')


if __name__ == '__main__':
    main()
