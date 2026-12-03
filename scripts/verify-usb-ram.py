#!/usr/bin/env python3
"""Verify exact local RAM handoff bytes before the single-owner boot chain.

R88's second launcher omitted the local predecessor manifest. This entry now
only validates; it never starts a competing boot or a second USB observer.
Local RAM assembly remains outside CI and the original Image4 errors remain.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import struct
import tomllib

DEVICE = Path(__file__).resolve().parents[1]
PROJECT = DEVICE.parents[1]
DOMAIN = 'NIO.LocalOwner.BootHandoff.v1'
MANIFEST_KEYS = ('boot-manifest-hash', 'owner-boot-manifest-domain',
                 'owner-boot-manifest-algorithm')
INPUT_NAMES = {'SILICIUM_UEFI.fd', 'NIOHELLO.EFI', 'UNIXNU.EFI', 'PAYLOAD.TXT',
               'EFI/UniXNU/unixnu.toml', 'EFI/UniXNU/Payloads/kernel.macho',
               'EFI/UniXNU/Payloads/kernel.macho.adt.manifest-free',
               'EFI/UniXNU/Payloads/kernel.macho.trustcache',
               'EFI/UniXNU/Payloads/scratch-data.img', 'root-container-header.bin'}


def require(value, message):
    if not value:
        raise ValueError('RAM HANDOFF REFUSED: ' + message)


def validate_bootargs(command, *, expected=None):
    encoded = command.encode('ascii')
    require(0 < len(encoded) < 608 and all(32 <= b <= 126 for b in encoded),
            'original8796 arm64 CommandLine capacity is608 bytes including NUL')
    tokens = command.split()
    keys = [token.split('=')[0] for token in tokens]
    require(len(keys) == len(set(keys)), 'duplicated boot argument')
    required = ('native-ufs-root=1', 'j716f-usb=1', 'nio-root-lba=58840832',
                'sheng-data-persist=0', 'sheng-smp=1', 'armcpu-self-ipi=1',
                'armcpu-spi-ipi=1', 'offline-mobile-graphics-load=1',
                'offline-legacy-register=1', 'offline-legacy-phase=4',
                'offline-legacy-gop=1', 'offline-legacy-unit-scale=2',
                'offline-legacy-pm=1', 'offline-legacy-validate=1',
                'offline-legacy-transfer=1', 'offline-legacy-cpu-present=1',
                'sheng-vsync=60', 'nio-zh-cn=1', 'usb-hud=0')
    require(all(token in tokens for token in required), 'required real consumer missing')
    require(not any('data-reset' in t or 'persist=2' in t for t in tokens),
            'persistent Data action is not a RAM control')
    if expected is not None:
        require(tokens == list(expected), 'packed menu differs from reviewed board command line')
    return {'capacity_bytes': 608, 'command_bytes': len(encoded),
            'nul_within_capacity': True, 'required_consumers': list(required)}


def validate_manifest(identity, raw, free_adt, final_adt, actual_files, expected_source):
    """Check a real local recipe digest, never assert Apple authentication."""
    from nio_adt import decode
    require(re.fullmatch(r'[0-9a-f]{40}', expected_source), 'exact source required')
    record = json.loads(raw)
    require(raw == (json.dumps(record, ensure_ascii=True, sort_keys=True,
            separators=(',', ':')) + '\n').encode('ascii'), 'manifest not canonical')
    require(record.get('domain') == DOMAIN and record.get('algorithm') == 'sha2-384' and
            record.get('schema') == 1 and record.get('source') == expected_source and
            identity.get('ci', {}).get('source') == expected_source and
            record.get('ci_kernel_sha256') == identity.get('ci_kernel_sha256') and
            record.get('unique_chip_id') == identity.get('unique_chip_id') == '0x1ffa9334',
            'local predecessor source/kernel/device identity mismatch')
    owner = identity.get('owner_boot_manifest')
    digest = hashlib.sha384(raw).digest()
    require(isinstance(owner, dict) and owner.get('domain') == DOMAIN and
            owner.get('algorithm') == 'sha2-384' and owner.get('digest') == digest.hex() and
            owner.get('apple_authenticated') is False, 'missing real local recipe identity')
    require(set(record.get('inputs', {})) == set(actual_files) == INPUT_NAMES,
            'exact local predecessor input set differs')
    for name, data in actual_files.items():
        require(record['inputs'][name] == {'bytes': len(data),
                'sha384': hashlib.sha384(data).hexdigest()}, 'actual input changed: ' + name)
    require(actual_files['EFI/UniXNU/Payloads/kernel.macho.adt.manifest-free'] == free_adt,
            'manifest-free ADT input differs')
    final = decode(final_adt)
    chosen = final.at('/chosen')
    require(chosen.properties.get(MANIFEST_KEYS[0]) == digest and
            chosen.properties.get(MANIFEST_KEYS[1]) == DOMAIN.encode() + b'\0' and
            chosen.properties.get(MANIFEST_KEYS[2]) == b'sha2-384\0',
            'actual packed /chosen predecessor hash is missing or mismatched')
    require(chosen.properties.get('unique-chip-id') == struct.pack('<Q', 0x1ffa9334) and
            final.at('/chosen/asmb').properties == {'lp-smb0': struct.pack('<I', 1),
                                                    'lp-smb1': struct.pack('<I', 1)},
            'actual NIO local-owner chosen identity differs')
    for key in MANIFEST_KEYS:
        del chosen.properties[key]
    require(final.encode() == free_adt, 'manifest attachment changed unrelated ADT bytes')
    header = actual_files['root-container-header.bin']
    require(len(header) == 4096 and header[:8] == b'SHNGROOT' and
            hashlib.sha256(header).hexdigest() ==
            '7b388c281ebaf520c419e0abcf0cb5aab14157fbd68e9a8eaa340f359d766388',
            'root metadata is not the pinned local20F66 header')
    return {'local_predecessor_bytes': len(digest), 'actual_inputs_checked': len(actual_files),
            'apple_authenticated': False, 'runtime_verified': False}


def verify_local_handoff(directory, kernel_path, expected_source):
    directory, kernel_path = Path(directory), Path(kernel_path)
    identity = json.loads((directory / 'ram-identity.json').read_text())
    kernel = kernel_path.read_bytes()
    expected = hashlib.sha256(kernel).hexdigest()
    require(identity.get('ci_kernel_sha256') == identity.get('ci', {}).get('kernel_sha256') == expected and
            identity.get('ci', {}).get('source') == expected_source and
            identity.get('ci', {}).get('ipsw_build') == '20F66' and
            identity.get('ci', {}).get('source_xnu') == '8796.101.5' and
            identity.get('partition_write') is False, 'exact CI kernel/target mismatch')
    require(isinstance(identity.get('owner_boot_manifest'), dict),
            'R88 missing local predecessor manifest; no device command permitted')
    image = (directory / 'NIO-ios165-ufs-raw.img').read_bytes()
    fat = (directory / 'payload.fat').read_bytes()
    fd = (directory / 'SILICIUM_UEFI.fd').read_bytes()
    shim = (directory / 'BootShim.bin').read_bytes()
    require(image[:8] == b'ANDROID!' and
            hashlib.sha256(image).hexdigest() == identity.get('image_sha256') and
            hashlib.sha256(fd).hexdigest() == identity.get('fd_sha256') and
            image[4096:4096 + struct.unpack_from('<I', image, 8)[0]] == shim + fd + fat,
            'actual RAM image differs from the verified shim/FD/FAT bytes')
    spec = importlib.util.spec_from_file_location('nio_actual_fat_reader',
                                                  PROJECT / 'tools/integrate-data-seed.py')
    reader = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(reader)
    files = {name.lower(): data for name, data in reader.unpack_fat(fat).values()}
    packed_kernel = files['efi/unixnu/payloads/kernel.macho']
    require(packed_kernel == (directory / 'kernel-console.macho').read_bytes() and
            hashlib.sha256(packed_kernel).hexdigest() ==
            identity.get('console_kernel_sha256'), 'actual packed console kernel differs')
    final = files['efi/unixnu/payloads/kernel.macho.adt']
    require(hashlib.sha256(final).hexdigest() == identity.get('adt_sha256') and
            final == (directory / 'kernel.macho.adt').read_bytes(), 'actual packed ADT differs')
    menu = files['efi/unixnu/unixnu.toml']
    require(menu == (directory / 'unixnu.toml').read_bytes().replace(b'\r\n', b'\n'),
            'actual packed menu differs')
    board = tomllib.loads((DEVICE / 'board.toml').read_text())
    command = tomllib.loads(menu.decode())['entry'][0]['args']
    command_report = validate_bootargs(command, expected=board['payload']['kernel_args'])
    require(all(t.split('=')[0].encode() in kernel for t in command.split()),
            'command token has no consumer in the exact linked kernel')
    free = (directory / 'kernel.macho.adt.manifest-free').read_bytes()
    actual = {name: files[name.lower()] for name in INPUT_NAMES if name.lower() in files}
    actual.update({'SILICIUM_UEFI.fd': fd,
                   'EFI/UniXNU/Payloads/kernel.macho.adt.manifest-free': free,
                   'root-container-header.bin': (directory / 'root-container-header.bin').read_bytes()})
    manifest_report = validate_manifest(identity, (directory / 'owner-boot-manifest.json').read_bytes(),
                                        free, final, actual, expected_source)
    return {'source': expected_source, 'kernel_sha256': expected,
            'image_sha256': identity['image_sha256'], 'bootargs': command_report,
            'manifest': manifest_report, 'partition_write': False, 'desktop_verified': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image-dir', type=Path, required=True)
    parser.add_argument('--ci-kernel', type=Path, required=True)
    parser.add_argument('--source', required=True)
    args = parser.parse_args()
    print(json.dumps(verify_local_handoff(args.image_dir, args.ci_kernel, args.source), indent=2))
    print('VALIDATION ONLY: boot and USB ownership remain with the local single-owner chain')


if __name__ == '__main__':
    main()
