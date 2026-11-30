#!/usr/bin/env python3
"""Build the iPhone X iOS16.5/20F66 Data seed from the signed Apple OS volume.

This is the old NIO data-seed builder with the 20F66 identity substituted. It
still requires macOS for hdiutil/diskutil APFS operations. It never modifies
the OS volume, the device, or an existing seed.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import plistlib
import shutil
import stat
import subprocess
import sys
from pathlib import Path

MIB = 1024 * 1024
NIO_TAIL_BYTES = 12 * 1024**3
NIO_ROOT_BYTES = 9382658048
NIO_LOG_RESERVE_BYTES = 1024 * MIB
NIO_GUARD_BYTES = 4 * MIB
NIO_DEFAULT_DATA_MIB = 2048
FILL_LIMIT = 0.85
EMPTY_DIRS = ('keybags', 'mobile/tmp', 'tmp', 'run')
SKIP_DIRS = ('staged_system_apps',)
PROFILE = 'ios-16.5-20F66'
BUILD = '20F66'
VERSION = '16.5'
LAUNCHD_SHA256 = '4c61512d19b9a55a6ddad27e23b88fc5008fbf77d0c0b5e6bdd7c7d90cef3e06'


def fail(message: str) -> None:
    print(f'::error title=build-data-seed::{message}', flush=True)
    raise SystemExit('build-data-seed: ' + message)


def step(message: str) -> None:
    print('build-data-seed: ' + message, flush=True)


def run(*args: str) -> str:
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout


def validate_nio_size(size_mib: int) -> dict:
    if not 32 <= size_mib <= NIO_DEFAULT_DATA_MIB:
        fail('NIO Data size must be 32..2048 MiB; larger sizes need a new layout qualification')
    logical = size_mib * MIB
    pages = logical // 4096
    bitmap = (pages + 32767) // 32768
    store_bytes = (1 + bitmap + pages) * 4096
    remaining = (NIO_TAIL_BYTES - NIO_ROOT_BYTES - NIO_LOG_RESERVE_BYTES
                 - NIO_GUARD_BYTES - store_bytes)
    if remaining < 0:
        fail('Data overlay overlaps the qualified root/guard/log layout')
    return dict(tail_bytes=NIO_TAIL_BYTES, root_bytes=NIO_ROOT_BYTES,
                log_reserve_bytes=NIO_LOG_RESERVE_BYTES, guard_bytes=NIO_GUARD_BYTES,
                logical_bytes=logical, store_bytes=store_bytes, margin_bytes=remaining,
                device_header_verified=False)


def packed_ramdisk(unixnu: Path | None):
    candidates = []
    for root in (unixnu, Path('../UniXNU'), Path('../DarwinBoot'), Path.home() / 'build/UniXNU'):
        if root is None:
            continue
        candidates += [root / 'drivers/DarwinBoot/Test', root / 'Test', root]
    for module in candidates:
        if (module / 'packed_ramdisk.py').is_file():
            sys.path.insert(0, str(module))
            import packed_ramdisk
            return packed_ramdisk
    fail('packed_ramdisk.py not found; initialise UniXNU/drivers/DarwinBoot')


def check_mount(source: Path) -> str:
    launchd = source / 'sbin/launchd'
    var = source / 'private/var'
    version = source / 'System/Library/CoreServices/SystemVersion.plist'
    if not launchd.is_file():
        fail(f'{source} has no sbin/launchd; mount the IPSW OS volume')
    if not var.is_dir():
        fail(f'{source} has no private/var')
    if not version.is_file():
        fail(f'{source} has no SystemVersion.plist')
    system = plistlib.loads(version.read_bytes())
    if (system.get('ProductName'), system.get('ProductVersion'), system.get('ProductBuildVersion')) != (
            'iPhone OS', VERSION, BUILD):
        fail(f'OS volume is {system!r}, not iPhone OS {VERSION}/{BUILD}')
    digest = hashlib.sha256(launchd.read_bytes()).hexdigest()
    if digest != LAUNCHD_SHA256:
        fail(f'launchd SHA256 {digest} does not match 20F66')
    entries = sum(1 for _ in var.rglob('*'))
    if entries < 2:
        fail(f'private/var holds {entries} entries, which is not an initial var tree')
    return digest


def copy_var(source: Path, target: Path) -> tuple[int, int]:
    count = total = 0
    for current, dirs, files in os.walk(source, followlinks=False):
        dirs[:] = [name for name in dirs if name not in SKIP_DIRS]
        destination = target / Path(current).relative_to(source)
        destination.mkdir(parents=True, exist_ok=True)
        os.chmod(destination, stat.S_IMODE(Path(current).stat().st_mode))
        for name in list(dirs) + files:
            here, there = Path(current) / name, destination / name
            if here.is_symlink():
                there.symlink_to(os.readlink(here))
                if name in dirs:
                    dirs.remove(name)
            elif here.is_file():
                shutil.copy2(here, there)
                count += 1
                total += here.stat().st_size
    return count, total


def attached_device(attach: dict) -> str:
    return attach['system-entities'][0]['dev-entry']


def tree_bytes(source: Path) -> int:
    total = 0
    for current, dirs, files in os.walk(source, followlinks=False):
        dirs[:] = [name for name in dirs if name not in SKIP_DIRS]
        for name in files:
            here = Path(current) / name
            if here.is_file() and not here.is_symlink():
                total += here.stat().st_size
    return total


def verify_container(image: Path, size_mib: int) -> int:
    with image.open('rb') as stream:
        header = stream.read(4096)
    if header[32:36] != b'NXSB':
        fail('image does not start with an APFS container')
    block_size = int.from_bytes(header[36:40], 'little')
    blocks = int.from_bytes(header[40:48], 'little')
    target = size_mib * MIB
    if block_size != 4096 or blocks * block_size > target or blocks * block_size < target - 64 * MIB:
        fail(f'container is {blocks * block_size} bytes, not the {target} asked for')
    return blocks * block_size


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--os-mount', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--size-mib', type=int, default=NIO_DEFAULT_DATA_MIB)
    parser.add_argument('--unixnu', type=Path)
    parser.add_argument('--work', type=Path)
    args = parser.parse_args()

    layout = validate_nio_size(args.size_mib)
    if args.output.exists():
        fail('this tool never overwrites a seed')

    source = args.os_mount.resolve()
    if not source.is_dir():
        fail(f'{source} is not a directory')
    step(f'checking {source} is an iPhone OS {VERSION}/{BUILD} volume')
    launchd_hash = check_mount(source)

    tree = source / 'private/var'
    needed = tree_bytes(tree)
    budget = args.size_mib * MIB
    step(f'private/var holds {needed} bytes; the container is {budget} bytes')
    if needed > budget * FILL_LIMIT:
        fail(f'private/var is {needed} bytes and --size-mib {args.size_mib} gives {budget}')

    args.output.parent.mkdir(parents=True, exist_ok=True)
    work = (args.work or args.output.parent / 'data-seed-work').resolve()
    work.mkdir(parents=True, exist_ok=True)
    image = work / 'owner-data.cdr'
    mount = work / 'mount'
    if image.exists():
        fail('scratch image exists; clear the scratch directory first')
    packer = packed_ramdisk(args.unixnu.resolve() if args.unixnu else None)

    step(f'creating a {args.size_mib} MiB APFS OwnerData volume')
    run('hdiutil', 'create', '-size', f'{args.size_mib}m', '-layout', 'NONE', '-fs', 'APFS',
        '-volname', 'OwnerData', '-type', 'UDTO', str(image))
    if not image.is_file():
        fail('hdiutil did not write the scratch image')
    mount.mkdir(exist_ok=True)
    attached = plistlib.loads(subprocess.check_output(
        ['hdiutil', 'attach', '-nobrowse', '-owners', 'off', '-mountpoint', str(mount),
         '-plist', str(image)]))
    device = attached_device(attached)
    volume_uuid = None
    try:
        volumes = [e for e in attached['system-entities'] if e.get('mount-point') == str(mount)]
        if len(volumes) != 1:
            fail('expected exactly one newly formatted scratch volume')
        info = plistlib.loads(subprocess.check_output(
            ['diskutil', 'info', '-plist', volumes[0]['dev-entry']]))
        volume_uuid = info['VolumeUUID']
        step('copying 20F66 private/var into the seed')
        count, total = copy_var(tree, mount)
        for name in EMPTY_DIRS:
            (mount / name).mkdir(parents=True, exist_ok=True)
        os.chmod(mount / 'tmp', 0o1777)
    finally:
        subprocess.run(['hdiutil', 'detach', device], check=True)

    container_bytes = verify_container(image, args.size_mib)
    step('packing the seed')
    metadata = packer.pack(image, args.output)
    report = {
        'profile': PROFILE, 'build': BUILD, 'version': VERSION,
        'os_mount': str(source), 'os_launchd_sha256': launchd_hash,
        'volume_uuid': volume_uuid, 'size_mib': args.size_mib,
        'container_bytes': container_bytes, 'files': count, 'file_bytes': total,
        'skipped_dirs': list(SKIP_DIRS), 'output': str(args.output),
        'output_sha256': hashlib.sha256(args.output.read_bytes()).hexdigest(),
        'output_bytes': args.output.stat().st_size,
        'hardware_tested': False, 'nio_layout': layout,
        'deployment_policy': 'RAM-only with sheng-data-persist=0; no data-reset',
        'old_21h461_seed_reused': False, **metadata,
    }
    report_path = Path(str(args.output) + '.json')
    report_path.write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(report, indent=2))
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except SystemExit:
        raise
    except Exception as error:  # noqa: BLE001 - emit the real CI annotation
        print(f'::error title=build-data-seed::{type(error).__name__}: {error}', flush=True)
        raise
