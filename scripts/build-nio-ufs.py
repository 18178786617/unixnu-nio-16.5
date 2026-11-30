#!/usr/bin/env python3
"""Compile the board's NioUfs driver against the exact 8796 kernel ABI.

The shared XNU build emits a compile record for IOPlatformExpert.cpp. Reusing
that record means the driver sees the same compiler, target, SDK and exported
kernel headers as the kernel it will be linked into.  The 20F66-era Apple
IOStorageFamily headers are pinned in drivers/NioUfs/abi; only
TargetConditionals.h is taken from the selected iPhoneOS SDK, exactly as the
upstream storage-header recipe does.

This script does not claim a runtime ABI verdict.  The resulting archive is
one link input, and the candidate audit still requires real boot evidence.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

from kernel_target import TRIPLE, check_object

TREE = Path(__file__).resolve().parents[1]
DEVICE = Path(os.environ['UNIXNU_DEVICE'])
DRIVER = DEVICE / 'drivers/NioUfs'
RECIPE = TREE / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
OUT = TREE / 'build/nio-ufs'


def run(*args, **kwargs):
    return subprocess.run([str(a) for a in args], capture_output=True, text=True, **kwargs)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    if not RECIPE.is_file():
        raise SystemExit('NioUfs: missing exact 8796 compile record: %s' % RECIPE)
    provenance = json.loads((DRIVER / 'abi/PROVENANCE.json').read_text())
    if (provenance['tag'] != 'IOStorageFamily-302.120.1.0.1' or
            provenance['commit'] != '7c564edbd20b849669875dacc31c99cf23dc72a9' or
            provenance['runtime_abi_qualified'] is not False):
        raise SystemExit('NioUfs: unexpected pinned 20F66 storage header source')
    headers = DRIVER / 'abi/IOKit/storage'
    for name, digest in provenance['headers'].items():
        if sha(headers / name) != digest:
            raise SystemExit('NioUfs: pinned header changed: ' + name)

    OUT.mkdir(parents=True, exist_ok=True)
    include = OUT / 'include'
    if include.exists():
        shutil.rmtree(include)
    storage = include / 'IOKit/storage'
    storage.mkdir(parents=True)
    for path in sorted(headers.glob('*.h')):
        # Canonical blobs are LF. A Windows checkout may materialize CRLF, but
        # the compiler input and the provenance digest must be the same bytes.
        (storage / path.name).write_bytes(path.read_bytes().replace(b'\r\n', b'\n'))
    sdk = run('xcrun', '--sdk', 'iphoneos', '--show-sdk-path')
    if sdk.returncode:
        raise SystemExit('NioUfs: cannot resolve iPhoneOS SDK\n' + sdk.stderr)
    conditionals = Path(sdk.stdout.strip()) / 'usr/include/TargetConditionals.h'
    if not conditionals.is_file():
        raise SystemExit('NioUfs: iPhoneOS SDK has no TargetConditionals.h')
    shutil.copyfile(conditionals, include / 'TargetConditionals.h')

    record = json.loads(RECIPE.read_text().strip().rstrip(','))
    source = DRIVER / 'NioUfs.cpp'
    obj = OUT / 'NioUfs.o'
    command, index = [], 0
    while index < len(record['arguments']):
        value = record['arguments'][index]
        if value == record['file']:
            command.append(str(source))
        elif value == '-o':
            command += ['-o', str(obj)]
            index += 1
        elif value in ('-MF', '-MJ'):
            index += 1
        elif value == '-Xclang' and record['arguments'][index + 1].startswith('-W'):
            index += 1
        elif not value.startswith('-W') and value not in ('-MD', '-MP'):
            command.append(value)
        index += 1
    command += ['-I', str(include), '-I', str(DRIVER),
                '-I', str(TREE / '.cache/xnu-work/osfmk'),
                '-Wall', '-Wextra', '-Werror', '-Wno-unused-parameter',
                '-Wno-deprecated-declarations', '-Wno-c99-designator',
                '-Wno-reorder-init-list', '-Wno-unnecessary-virtual-specifier',
                '-Wno-deprecated-enum-enum-conversion']
    (OUT / 'compile-command.json').write_text(json.dumps(command, indent=2) + '\n')
    result = subprocess.run(command, cwd=record['directory'], capture_output=True, text=True)
    (OUT / 'compile.log').write_text(result.stdout + result.stderr)
    if result.returncode:
        raise SystemExit((result.stdout + result.stderr)[-6000:])
    check_object(obj.read_bytes(), 'NioUfs')

    archive = OUT / 'libNioUfs.a'
    archive.unlink(missing_ok=True)
    ar = run('xcrun', 'ar', 'rcs', archive, obj)
    if ar.returncode:
        raise SystemExit('NioUfs: archive failed\n' + ar.stdout + ar.stderr)
    symbols = run('xcrun', 'nm', '-gP', archive)
    if symbols.returncode:
        raise SystemExit('NioUfs: nm failed\n' + symbols.stderr)
    names = {line.split()[0] for line in symbols.stdout.splitlines() if line.split()}
    # The shared XNU build sees XNU_NATIVE_UFS=1 and unconditionally force-loads
    # build/sheng-ufs/libShengUfs.a. Publish the exact same archive at that path;
    # do not also list it in CONFIG_XNU_EXTRA_LD_ARCHIVES, which would duplicate
    # every strong definition.
    linked = TREE / 'build/sheng-ufs/libShengUfs.a'
    linked.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(archive, linked)
    required = {'_native_ufs_probe_calls', '_native_ufs_root_step', '_native_ufs_store_read',
                '_native_ufs_progress_text', '__ZN9NativeUfs5startEP9IOService'}
    missing = sorted(required - names)
    if missing:
        raise SystemExit('NioUfs: required symbols missing: ' + ', '.join(missing))

    report = {
        'component': 'NioUfs', 'target': TRIPLE, 'source_sha256': sha(source),
        'storage_headers': provenance, 'target_conditionals_sha256': sha(include / 'TargetConditionals.h'),
        'object_sha256': sha(obj), 'archive_sha256': sha(archive), 'archive_bytes': archive.stat().st_size,
        'linked_archive': str(linked.relative_to(TREE)), 'linked_archive_sha256': sha(linked),
        'required_symbols': sorted(required), 'runtime_abi_qualified': False,
        'phone_changed': False,
    }
    (OUT / 'build-report.json').write_text(json.dumps(report, indent=2) + '\n')
    print('NioUfs: %s -Werror build, %s object and archive audit passed'
          % (TRIPLE, archive))


if __name__ == '__main__':
    main()
