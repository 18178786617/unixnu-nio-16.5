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
import os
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
GPU_ADDON_NAME = 'EFI/UniXNU/Payloads/kernel.macho.gpuaddon'
GPU_ADDON_ARG = 'sheng-gpu-addon=1'
GPU_OFFER_ARG = 'sheng-fb-gpu=1'
GPU_ADDON_KINDS = {
    '926693daf5b096cff7116bc2d692c5d8d59f9621702a9508377f3929300093c3':
        'R144-local-ios16-gpu-cached-scanout',
    '936597663ae1d36fcf0af4280ece6b316c22e058dcd50ed6c67f95c1f88bcc90':
        'R145-local-ios16-gpu-cached-scanout-shader-primed',
    'e5c9847797025bef5815171f09d87cef9e4401c82e691be81ab613579a561d1e':
        'R129-hardware-verified-j716f-phase4b-scanout4e',
    '29957dad0bf73257e09e023186a6f2663c3c965af4f391500552cc61c07f0d55':
        'R146-local-ios16-primed-plus-3layer-wallpaper-png',
    'ad14e6d05e5992e5233c0fc426ff008a25c2f68f8bf34219f7dd375e7f0807c3':
        'R217-local-ios16-wifi-userland-launchd-supplicant-sc',
    '198ecd3455ae6137b95f090c289be301d8246903292a28c6d32451f1da619536':
        'R222-local-ios16-wifi-sc-only-overlay',
    '96ecf7ad387a3f1e3e96c903fa6b9d45c68e1691479667f03f77741b7006b657':
        'R223-local-ios16-wifi-sc-direct-write',
    'd2aec4854c192865c5cb1429f516bc8168e0fdcd04964847cb0f69afa6840885':
        'R142-local-ios16-gpu-scanout-plus-j716f-metal-publish',
    '85257dcb2a66d8d3fe6543341796a845d253ce4f9b719ed5320907b347faa395':
        'R133-local-ios16-gpu-scanout-plus-iOS16-wallpaper-png',
    '4a85a8af5b1ac32c1e9199c57cc9164971c64784dc97ee62d9d9a489c4d118fb':
        'R128-local-ios16-gpu-scanout-compute-RGhA-to-BGRX',
    '6821df935753eb715313f1804a107a911d1033fdc2d833071b4b012d6b541d47':
        'R129-local-ios16-scanout4n-shared-MTLDevice',
    '3d06b6fa8e4300fb012a07da6ca71a282404cf14751c86ce3706d18cd2ca3ae8':
        'R129-local-ios16-scanout4n2-metal-library-lifetime',
    '809b5b34a68e15b3897f87c1c7a147571e5c91285f6a6787b1dfd616e8d33348':
        'R128-local-ios16-gpu-scanout-compute-RGhA-to-BGRX',
    '8a3d669177e17fa6b5bed767c3ae279bc9a6c381134031a7cbec5c02e24fde4d':
        'R124-local-ios16-gpu-scanout-hand-off-client',
    '97f19fee7e11df4922b0c0eaa9a69c7fe83344917aee9e64f27b7f8f018d489f':
        'R123-local-ios16-exact-QuartzCore-forced-RGhA-half-frame',
    'e33d55a0544c938e592a35ec08dd3f28ba99bd1299f4ef9f69b6d0bafe32e5ce':
        'R123-local-ios16-exact-QuartzCore-plain-options',
    '298c5804ebbf6ca830e87693259dfbc435ac305122beab6f22953fd1a15cfad1':
        'R123-local-ios16-exact-QuartzCore-cached-sdr-option',
    'fd74281cbd6f14a3fed7ab6653a2db82880ef35357661cf2956c4d9a68a86b63':
        'R123-local-ios16-compositor-sdr-frame-policy',
    'c4fa2b8be31a22f9e9ee349b483174ff4d2cca5ac789624c2a3159e4cb99bded':
        'R123-local-ios16-compositor-plain-frame-policy',
    'ad6a02027ee55bee67763f37664ba04cc33222af7c0bb81a409ab6baa0db43cd':
        'R123-local-ios16-compositor-device-runtime-status',
    '65370b8d698a4ef3d337d5d5693cdcb957be5a1041de2a30ba86f7668e797976':
        'R122-local-ios16-complete-runtime-known-image-selftest',
    'd1a95c062d695bacc38477552dae5ad67c95de458df3c8e6c593484b910b01c8':
        'R122-local-ios16-process-vm-isolation-probe',
    '9f829cda04c3c2328a828c50e87f5097fc6770cc70dc3d875f01e1f7f549780c':
        'R121-local-ios16-task-import-copy-probe',
    '2fce3681139ae775a94f144edc83f8637c6770e0cf2fd70208bc4d75380d361b':
        'R119-local-ios16-native-submit-probe',
    '38ca45d4d62132a8fa1b358a4d4973a6f363c0338242992b4fe96c5648970585':
        'R116-local-ios16-metal-open-probe-rehashed',
    '965a9baffbb6e87cb088f2e2e750a303075c25e7ce71dd3ca3e5de55a34ef039':
        'R116-local-ios16-metal-open-probe',
    '55bed85ede1a6128fecb659b6109a1fef72ade361baa9e5f35f60b8a25dcfcc0':
        'R116-local-addon-handoff-marker',
}


def require(value, message):
    if not value:
        raise ValueError('RAM HANDOFF REFUSED: ' + message)


def validate_bootargs(command, *, expected=None, allow_local_gpu_addon=False):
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
                'alioth-bt=1', 'jw=1', 'owner-staged-apps=1', 'sheng-vsync=90', 'sheng-cpufreq=1', 'nio-fb-bgra=1', 'j716f-gpu=11')
    require(all(token in tokens for token in required), 'required real consumer missing')
    require(not any('data-reset' in t or 'persist=2' in t for t in tokens),
            'persistent Data action is not a RAM control')
    expected_tokens = list(expected) if expected is not None else []
    if allow_local_gpu_addon:
        require(GPU_ADDON_ARG in tokens, 'local GPU addon token missing')
        # sheng-fb-gpu=1 hands every frame to the GPU scanout client. It is
        # opt-in (NIO_GPU_SCANOUT) because a client that cannot complete a
        # frame loses it under sheng-early-retire and freezes the display.
        scanout = os.environ.get('NIO_GPU_SCANOUT') == '1'
        if scanout:
            require(GPU_OFFER_ARG in tokens, 'local GPU offer token missing')
        else:
            require(GPU_OFFER_ARG not in tokens, 'GPU offer requires explicit local-only authorization')
        if expected is not None:
            expected_tokens = list(expected) + ([GPU_ADDON_ARG, GPU_OFFER_ARG] if scanout else [GPU_ADDON_ARG])
    else:
        require(not any(t.split('=')[0] in ('sheng-gpu-addon', 'sheng-fb-gpu') for t in tokens),
                'local GPU addon token requires explicit local-only authorization')
    if expected is not None:
        require(tokens == expected_tokens, 'packed menu differs from reviewed board command line')
    return {'capacity_bytes': 608, 'command_bytes': len(encoded),
            'nul_within_capacity': True, 'required_consumers': list(required),
            'local_gpu_addon_allowed': bool(allow_local_gpu_addon)}


def validate_manifest(identity, raw, free_adt, final_adt, actual_files, expected_source,
                      *, allow_local_gpu_addon=False):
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
    expected_inputs = set(INPUT_NAMES)
    if allow_local_gpu_addon:
        expected_inputs.add(GPU_ADDON_NAME)
        addon_sha = hashlib.sha256(actual_files[GPU_ADDON_NAME]).hexdigest() if GPU_ADDON_NAME in actual_files else None
        require(GPU_ADDON_NAME in actual_files and
                identity.get('gpu_addon_sha256') == addon_sha and
                GPU_ADDON_KINDS.get(addon_sha) is not None and
                identity.get('gpu_addon_kind') == GPU_ADDON_KINDS[addon_sha],
                'local GPU addon identity differs from the packed payload')
    else:
        require(GPU_ADDON_NAME not in record.get('inputs', {}) and
                GPU_ADDON_NAME not in actual_files and
                identity.get('gpu_addon_sha256') is None and
                identity.get('gpu_addon_kind') is None,
                'local GPU addon requires explicit local-only authorization')
    require(set(record.get('inputs', {})) == set(actual_files) == expected_inputs,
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
            'apple_authenticated': False, 'runtime_verified': False,
            'local_gpu_addon_allowed': bool(allow_local_gpu_addon)}


def verify_local_handoff(directory, kernel_path, expected_source, *, allow_local_gpu_addon=False):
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
    trust_name = 'efi/unixnu/payloads/kernel.macho.trustcache'
    require(hashlib.sha256(files[trust_name]).hexdigest() == identity.get('trust_sha256'),
            'actual packed trust bundle differs from identity')
    addon_report = None
    if allow_local_gpu_addon:
        import capstone
        addon = files.get(GPU_ADDON_NAME.lower(), b'')
        provider = identity.get('gpu_addon_provider') or {}
        handoff = identity.get('gpu_addon_handoff') or {}
        mode = provider.get('mode')
        require(mode == handoff.get('mode') and mode in ('kernel-embedded-pc-relative-v1',
                    'kernel-managed-segment-pc-relative-v2') and
                provider.get('fixed_physical_address') is False and
                provider.get('calls_phystokv') is False and
                handoff.get('boot_shim_addon_copy') is False,
                'old fixed-physical addon handoff is unqualified; use mapped embedded probe')
        blob_spec = importlib.util.spec_from_file_location('nio_addon_verify_blob',
                            PROJECT / 'tools/patch-xnu-console-blob.py')
        blob = importlib.util.module_from_spec(blob_spec)
        blob_spec.loader.exec_module(blob)
        segments = blob.macho_segments(packed_kernel)
        symbols = blob.macho_symbols(packed_kernel)
        start = int(provider['branch_target'], 0)
        payload_va = int(provider['payload_va'], 0)
        start_at = blob.file_offset(segments, start)
        payload_at = blob.file_offset(segments, payload_va)
        stub_va = symbols['_native_ram_block_gpu_addon']
        stub_at = blob.file_offset(segments, stub_va)
        word = struct.unpack_from('<I', packed_kernel, stub_at)[0]
        displacement = word & 0x3ffffff
        if displacement & 0x2000000:
            displacement -= 0x4000000
        require(word >> 26 == 5 and stub_va + displacement * 4 == start and
                stub_at == provider['stub_fileoff'] and payload_at == provider['payload_fileoff'] and
                payload_va == int(handoff['payload_va'], 0) and
                len(addon) == provider['bytes'] == handoff['bytes'] and
                packed_kernel[payload_at:payload_at + len(addon)] == addon and
                provider['trampoline_bytes'] == 48,
                'actual provider branch or embedded payload differs')
        managed = mode == 'kernel-managed-segment-pc-relative-v2'
        if managed:
            segment = provider.get('managed_segment') or {}
            require(hashlib.sha256(addon).hexdigest() in (
                    '926693daf5b096cff7116bc2d692c5d8d59f9621702a9508377f3929300093c3',
                    '936597663ae1d36fcf0af4280ece6b316c22e058dcd50ed6c67f95c1f88bcc90',  # R145 shader-primed addon
                    'e5c9847797025bef5815171f09d87cef9e4401c82e691be81ab613579a561d1e',  # R129 hardware-verified scanout4e addon
                    '29957dad0bf73257e09e023186a6f2663c3c965af4f391500552cc61c07f0d55',  # R146 primed + 3-layer wallpaper PNG
                    'ad14e6d05e5992e5233c0fc426ff008a25c2f68f8bf34219f7dd375e7f0807c3',  # R221 Wi-Fi userland launchd/supplicant/SystemConfiguration overlay
                    '198ecd3455ae6137b95f090c289be301d8246903292a28c6d32451f1da619536',  # R222 Wi-Fi SC-only overlay (no launchd cache/supplicant big files)
                    '96ecf7ad387a3f1e3e96c903fa6b9d45c68e1691479667f03f77741b7006b657',  # R223 Wi-Fi SC direct-write (path traversal)
                    'd2aec4854c192865c5cb1429f516bc8168e0fdcd04964847cb0f69afa6840885',
                    '85257dcb2a66d8d3fe6543341796a845d253ce4f9b719ed5320907b347faa395',
                    '4a85a8af5b1ac32c1e9199c57cc9164971c64784dc97ee62d9d9a489c4d118fb',
                    '3d06b6fa8e4300fb012a07da6ca71a282404cf14751c86ce3706d18cd2ca3ae8',
                    '6821df935753eb715313f1804a107a911d1033fdc2d833071b4b012d6b541d47',
                    '809b5b34a68e15b3897f87c1c7a147571e5c91285f6a6787b1dfd616e8d33348',
                    '8a3d669177e17fa6b5bed767c3ae279bc9a6c381134031a7cbec5c02e24fde4d',
                    '65370b8d698a4ef3d337d5d5693cdcb957be5a1041de2a30ba86f7668e797976',
                    'ad6a02027ee55bee67763f37664ba04cc33222af7c0bb81a409ab6baa0db43cd',
                    'c4fa2b8be31a22f9e9ee349b483174ff4d2cca5ac789624c2a3159e4cb99bded',
                    'fd74281cbd6f14a3fed7ab6653a2db82880ef35357661cf2956c4d9a68a86b63',
                    '298c5804ebbf6ca830e87693259dfbc435ac305122beab6f22953fd1a15cfad1',
                    'e33d55a0544c938e592a35ec08dd3f28ba99bd1299f4ef9f69b6d0bafe32e5ce',
                    '97f19fee7e11df4922b0c0eaa9a69c7fe83344917aee9e64f27b7f8f018d489f') and
                    segment.get('segment') == '__PLK_LLVM_COV' and
                    segment.get('payload_fileoff') == payload_at and
                    segment.get('payload_va') == hex(payload_va) and
                    segment.get('mapped_bytes') == (len(addon) + 0x3fff) & ~0x3fff,
                    'unqualified managed runtime segment')
            command_at = segment['command_fileoff']
            original_command = bytes.fromhex(segment['original_command_hex'])
            require(len(original_command) == struct.unpack_from('<I', kernel, command_at + 4)[0] and
                    kernel[command_at:command_at + len(original_command)] == original_command and
                    struct.unpack_from('<4Q', kernel, command_at + 24)[1::2] == (0, 0) and
                    packed_kernel[command_at + 8:command_at + 24].rstrip(b'\0') == b'__PLK_LLVM_COV' and
                    struct.unpack_from('<2i', packed_kernel, command_at + 56) == (3, 3) and
                    struct.unpack_from('<4Q', packed_kernel, command_at + 24) ==
                    (payload_va, segment['mapped_bytes'], payload_at, segment['mapped_bytes']) and
                    payload_at == (len(kernel) + 0x3fff) & ~0x3fff and
                    len(packed_kernel) == payload_at + segment['mapped_bytes'],
                    'managed segment geometry or original zero segment differs')
            require(any(name == '__PLK_TEXT_EXEC' and va <= start and start + 48 <= va + min(vmsize, filesize)
                        for name, va, vmsize, fileoff, filesize in segments) and
                    all(name == '__PLK_LLVM_COV' or not (va < payload_va + segment['mapped_bytes'] and payload_va < va + vmsize)
                        for name, va, vmsize, fileoff, filesize in segments),
                    'managed payload overlaps another mapped kernel extent')
        else:
            require(payload_va - start == 48 and
                    any(name == '__PLK_TEXT_EXEC' and va <= start < payload_va and
                        payload_va + len(addon) <= va + min(vmsize, filesize)
                        for name, va, vmsize, fileoff, filesize in segments),
                    'embedded probe must fit the actual file-backed executable segment')
        stub_original = kernel[stub_at:stub_at + 4]
        require(stub_original == bytes.fromhex('400000b4') and
                hashlib.sha256(packed_kernel[start_at:start_at + 48] if managed else
                    packed_kernel[start_at:payload_at + len(addon)]).hexdigest() ==
                provider['provider_sha256'], 'original stub or provider digest differs')
        instructions = list(capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM).disasm(
            packed_kernel[start_at:start_at + (48 if managed else 44)], start))
        if managed:
            require([i.mnemonic for i in instructions] ==
                    ['cbz', 'cbz', 'adrp', 'add', 'str', 'mov', 'movk', 'str', 'mov', 'ret', 'mov', 'ret'] and
                    instructions[2].op_str == 'x9, #0x%x' % (payload_va & ~4095) and
                    instructions[3].op_str == 'x9, x9, #0',
                    'managed provider must use exact relative address leaf, no physical call')
        else:
            require([i.mnemonic for i in instructions] ==
                    ['cbz', 'cbz', 'adr', 'str', 'mov', 'movk', 'str', 'mov', 'ret', 'mov', 'ret'] and
                    instructions[2].op_str == 'x9, #0x%x' % payload_va and
                    instructions[3].op_str == 'x9, [x0]' and
                    instructions[6].op_str == 'x9, [x1]',
                    'provider must be a bounded leaf with PC-relative payload and no physical-map call')
        trust_spec = importlib.util.spec_from_file_location('nio_probe_trust_verify',
                          DEVICE / 'scripts/prepare-usb-final-local.py')
        trust_builder = importlib.util.module_from_spec(trust_spec)
        trust_spec.loader.exec_module(trust_builder)
        actual_trust = files[trust_name]
        cdhash = trust_builder.addon_executable_cdhash(addon)
        if cdhash is None:
            require(hashlib.sha256(actual_trust).hexdigest() == trust_builder.TRUST_SHA and
                    identity.get('owner_probe_trust') is None,
                    'marker must retain the exact original trust bundle')
        else:
            require(struct.unpack_from('<I', actual_trust)[0] == 3,
                    'Metal probe requires one owner module and both original modules')
            offsets = struct.unpack_from('<3I', actual_trust, 4)
            owner = actual_trust[offsets[0]:offsets[1]]
            original1 = actual_trust[offsets[1]:offsets[2]]
            original2 = actual_trust[offsets[2]:]
            original = struct.pack('<3I', 2, 12, 12 + len(original1)) + original1 + original2
            expected_trust, expected_meta = trust_builder.build_probe_owner_trust(original, addon)
            require(actual_trust == expected_trust and
                    (managed or owner[24:44] == cdhash) and
                    identity.get('owner_probe_trust') == expected_meta,
                    'probe trust hash or byte-exact original modules differ')
        addon_report = {'mode': provider['mode'], 'payload_va': hex(payload_va),
                        'bytes': len(addon), 'branch_verified': True,
                        'payload_matches_pinned_addon': True, 'calls_phystokv': False}
    final = files['efi/unixnu/payloads/kernel.macho.adt']
    require(hashlib.sha256(final).hexdigest() == identity.get('adt_sha256') and
            final == (directory / 'kernel.macho.adt').read_bytes(), 'actual packed ADT differs')
    menu = files['efi/unixnu/unixnu.toml']
    require(menu == (directory / 'unixnu.toml').read_bytes().replace(b'\r\n', b'\n'),
            'actual packed menu differs')
    board = tomllib.loads((DEVICE / 'board.toml').read_text())
    command = tomllib.loads(menu.decode())['entry'][0]['args']
    command_report = validate_bootargs(command, expected=board['payload']['kernel_args'],
                                       allow_local_gpu_addon=allow_local_gpu_addon)
    require(all(t.split('=')[0].encode() in kernel for t in command.split()),
            'command token has no consumer in the exact linked kernel')
    free = (directory / 'kernel.macho.adt.manifest-free').read_bytes()
    expected_inputs = set(INPUT_NAMES)
    if allow_local_gpu_addon:
        expected_inputs.add(GPU_ADDON_NAME)
    actual = {name: files[name.lower()] for name in expected_inputs if name.lower() in files}
    actual.update({'SILICIUM_UEFI.fd': fd,
                   'EFI/UniXNU/Payloads/kernel.macho.adt.manifest-free': free,
                   'root-container-header.bin': (directory / 'root-container-header.bin').read_bytes()})
    manifest_report = validate_manifest(identity, (directory / 'owner-boot-manifest.json').read_bytes(),
                                        free, final, actual, expected_source,
                                        allow_local_gpu_addon=allow_local_gpu_addon)
    return {'source': expected_source, 'kernel_sha256': expected,
            'image_sha256': identity['image_sha256'], 'bootargs': command_report,
            'manifest': manifest_report, 'partition_write': False, 'desktop_verified': False,
            'local_gpu_addon_allowed': bool(allow_local_gpu_addon),
            'local_gpu_addon_provider': addon_report}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image-dir', type=Path, required=True)
    parser.add_argument('--ci-kernel', type=Path, required=True)
    parser.add_argument('--source', required=True)
    parser.add_argument('--allow-local-gpu-addon', action='store_true',
                        help='Local-only RAM control: permit exactly sheng-gpu-addon=1 and its pinned payload')
    args = parser.parse_args()
    print(json.dumps(verify_local_handoff(args.image_dir, args.ci_kernel, args.source,
                                          allow_local_gpu_addon=args.allow_local_gpu_addon), indent=2))
    print('VALIDATION ONLY: boot and USB ownership remain with the local single-owner chain')


if __name__ == '__main__':
    main()
