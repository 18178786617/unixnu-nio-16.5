#!/usr/bin/env python3
"""Audit an external iPhone X iOS16.5/20F66 root without copying it into the repo."""
import argparse
import hashlib
import plistlib
import struct
from pathlib import Path

PROFILE = 'ios-16.5-20F66'
BUILD = '20F66'
VERSION = '16.5'
KEY_HASHES = {
    'sbin/launchd': '4c61512d19b9a55a6ddad27e23b88fc5008fbf77d0c0b5e6bdd7c7d90cef3e06',
    'usr/lib/dyld': 'a453aa234fc9bd440dc4e55bd2e18f9a7eb2bc3fd7ef319d8714a664bc55bf5c',
    'System/Library/CoreServices/SpringBoard.app/SpringBoard':
        '7926a1ba0b115cf45102b2c3d8e4eb7bc9c84bcf70b573d2a798690d9148059c',
    'usr/libexec/backboardd': '686f26a6a7b749fd0ae30acca704022da8cb6f85b5c39a0e0e09e25ffd00d273',
}
DONOR_HASHES = {
    'OS': '64354ba3475d3c34d6fc531f75585a7b24af0fdb7a3a8a2bdf95c7f351a3f290',
    'Cryptex1,SystemOS': '2279bf4'
                         '43856fcb6a3f00b1fa06a32ba02a66fdf6ab6b12019462c7498aafdd3',
    'KernelCache': 'f753edf09be3cf2b21f4dead9deb44809d1f7f0efe8fb94c767ff500dc763fc1',
    'StaticTrustCache':
        'df0f60fd05b7c312ad0fddb5c85d8adf97b487e8500518337bc4cbde3ca73ea7',
    'Cryptex1,SystemTrustCache':
        '501fa23c4620e68e48b91bd2ba8d74251d4fbe37147290650cf717bbef619616',
}


def sha256(path):
    value = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(8 << 20), b''):
            value.update(block)
    return value.hexdigest()


def macho_arm64(path):
    with path.open('rb') as stream:
        header = stream.read(32)
    if len(header) < 32:
        raise ValueError(f'{path}: short Mach-O header')
    magic, cpu, subtype, kind = struct.unpack_from('<4I', header)
    if magic == 0xcafebabe or magic == 0xbebafeca:
        magic, cpu, subtype, kind, count, size = struct.unpack_from('>6I', header)
        if magic != 0xcafebabe or count < 1:
            raise ValueError(f'{path}: invalid fat Mach-O')
        with path.open('rb') as stream:
            entries = stream.read(8 + 20 * count)
        slices = [struct.unpack_from('>5I', entries, 8 + 20 * i) for i in range(count)]
        if not any(cpu == 0x100000c and subtype & 0x00ffffff == 0 for cpu, subtype, _, _, _ in slices):
            raise ValueError(f'{path}: no arm64 slice')
        return 'arm64-fat'
    if (magic, cpu, subtype & 0x00ffffff) != (0xfeedfacf, 0x100000c, 0):
        raise ValueError(f'{path}: not an arm64 Mach-O')
    return 'arm64'


def audit(root, dyld, ipsw, verify_large):
    if not root.is_dir():
        raise ValueError(f'root does not exist: {root}')
    system = plistlib.loads((root / 'System/Library/CoreServices/SystemVersion.plist').read_bytes())
    if (system.get('ProductName'), system.get('ProductVersion'), system.get('ProductBuildVersion')) != (
            'iPhone OS', VERSION, BUILD):
        raise ValueError('root SystemVersion is not iPhone OS 16.5 / 20F66')
    for bad in ('iPadOS', 'iPad7,1', 'J120', '21H461'):
        if bad in str(system):
            raise ValueError('iPadOS identity leaked into the root: ' + bad)
    binaries = {}
    for name, expected in KEY_HASHES.items():
        path = root / name
        if not path.is_file():
            raise ValueError('missing key binary: ' + name)
        actual = sha256(path)
        if actual != expected:
            raise ValueError(f'{name}: SHA256 mismatch {actual} != {expected}')
        binaries[name] = {'bytes': path.stat().st_size, 'sha256': actual, 'architecture': macho_arm64(path)}
    caches = sorted(p for p in dyld.glob('dyld_shared_cache_arm64*') if p.is_file()) if dyld else []
    if dyld and not caches:
        raise ValueError('no arm64 dyld shared cache parts in the supplied directory')
    cache_bytes = sum(p.stat().st_size for p in caches)
    donor = {}
    if ipsw:
        manifest = plistlib.loads((ipsw / 'BuildManifest.plist').read_bytes())
        if (manifest.get('ProductVersion'), manifest.get('ProductBuildVersion')) != (VERSION, BUILD):
            raise ValueError('Apple BuildManifest is not 16.5 / 20F66')
        if 'iPhone10,3' not in manifest.get('SupportedProductTypes', []):
            raise ValueError('Apple BuildManifest does not support iPhone10,3')
        identities = [row for row in manifest['BuildIdentities']
                      if row['Info'].get('DeviceClass') == 'd22ap'
                      and row['Info'].get('RestoreBehavior') == 'Erase']
        if len(identities) != 1:
            raise ValueError('ambiguous d22ap restore identity')
        entries = identities[0]['Manifest']
        for name, expected in DONOR_HASHES.items():
            member = entries[name]['Info']['Path']
            path = ipsw / member
            if not path.is_file():
                raise ValueError('missing donor member: ' + member)
            if path.stat().st_size < (100 << 20) and not verify_large:
                continue
            actual = sha256(path)
            if actual != expected:
                raise ValueError(f'{member}: SHA256 mismatch')
            donor[name] = {'member': member, 'bytes': path.stat().st_size, 'sha256': actual}
    return {'profile': PROFILE, 'build': BUILD, 'version': VERSION,
            'system_version': system, 'binaries': binaries,
            'dyld_cache_parts': len(caches), 'dyld_cache_bytes': cache_bytes,
            'apple_donor_members': donor,
            'root_is_not_committed': True, 'runtime_qualified': False,
            'phone_changed': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, required=True)
    parser.add_argument('--dyld', type=Path, help='external arm64 dyld cache directory; an IPSW OS volume has none')
    parser.add_argument('--ipsw', type=Path)
    parser.add_argument('--verify-large', action='store_true')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    report = audit(args.root.resolve(), args.dyld.resolve() if args.dyld else None,
                   args.ipsw.resolve() if args.ipsw else None, args.verify_large)
    text = __import__('json').dumps(report, indent=2, ensure_ascii=False) + '\n'
    print(text)
    if args.output:
        if args.output.suffix != '.json' or not args.output.parent.is_dir():
            raise ValueError('output must be JSON inside an existing directory')
        args.output.write_text(text, encoding='utf-8')


if __name__ == '__main__':
    main()
