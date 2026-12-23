#!/usr/bin/env python3
"""Prepare an isolated UFS root-bring-up RAM image, never flash a partition.

Consumes one SHA-verified CI kernel that contains the board UFS transport and
reuses only the measured NIO UEFI loader. Evidence from this image must show
controller access, block reads and the real 20F66 root volume; compilation or
a Booting OKAY message alone is not acceptance.
"""
import argparse
from datetime import datetime
import gzip
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tomllib

DEVICE = Path(__file__).resolve().parents[1]
PROJECT = DEVICE.parents[1]
BASELINE_SHA = '77f09e0b7675c0fdb3abd34293897abdd77ca6a6a7b6e1700daea0eab4166c97'
TRUST_SHA = 'd29198a360894248df37b1aab9c470596903048c7333c732e7d7a7f251dbbd5c'
SEED_SHA = '982e9ea10efeb0146bf5d28e304933ab16a7f2edb741dad6a384d2a5e3dc74f6'
OS_UUID = '97A3EB1A-5218-4936-BC85-9574EC2C8CC9'
SYSTEMOS_UUID = '556915A0-5005-4DE5-B3E4-6B489DBB4C1A'
OLD_UUIDS = ('04769D26-2CA0-4825-B443-E2E5F88300F2',
             '8846FE78-2910-4297-AF97-D59BB6F8FC16',
             '9232A33A-5F8A-4A09-9A43-E7D8BCFCF4BC')
RUNTIME_ADDON_SHA = '65370b8d698a4ef3d337d5d5693cdcb957be5a1041de2a30ba86f7668e797976'
RUNTIME_PUBLISH_ADDON_SHA = 'ad6a02027ee55bee67763f37664ba04cc33222af7c0bb81a409ab6baa0db43cd'
RUNTIME_PLAIN_ADDON_SHA = 'c4fa2b8be31a22f9e9ee349b483174ff4d2cca5ac789624c2a3159e4cb99bded'
RUNTIME_SDR_ADDON_SHA = 'fd74281cbd6f14a3fed7ab6653a2db82880ef35357661cf2956c4d9a68a86b63'
RUNTIME_SDRFLAG_ADDON_SHA = '298c5804ebbf6ca830e87693259dfbc435ac305122beab6f22953fd1a15cfad1'
RUNTIME_PLAINFLAG_ADDON_SHA = 'e33d55a0544c938e592a35ec08dd3f28ba99bd1299f4ef9f69b6d0bafe32e5ce'
RUNTIME_RGHA_ADDON_SHA = '97f19fee7e11df4922b0c0eaa9a69c7fe83344917aee9e64f27b7f8f018d489f'
RUNTIME_SCANOUT_ADDON_SHA = '8a3d669177e17fa6b5bed767c3ae279bc9a6c381134031a7cbec5c02e24fde4d'
RUNTIME_SCANOUT_GPU_ADDON_SHA = '809b5b34a68e15b3897f87c1c7a147571e5c91285f6a6787b1dfd616e8d33348'
RUNTIME_SCANOUT_4N_SHA = '6821df935753eb715313f1804a107a911d1033fdc2d833071b4b012d6b541d47'
RUNTIME_SCANOUT_4N2_SHA = '3d06b6fa8e4300fb012a07da6ca71a282404cf14751c86ce3706d18cd2ca3ae8'
# R129/R130 desktop-verified 4k full-runtime addon (kernel-managed __PLK_LLVM_COV
# segment). It is embedded verbatim; its identity must be registered here.
RUNTIME_SCANOUT_4K_SHA = '4a85a8af5b1ac32c1e9199c57cc9164971c64784dc97ee62d9d9a489c4d118fb'
# R133 wallpaper-overlay addon: the desktop-verified 4k runtime plus the iOS16.5
# WWDC2022 wallpaper overlay (PNG replacements for the HEIC layers the A650 cannot decode).
RUNTIME_WALLPAPER_4K_SHA = '85257dcb2a66d8d3fe6543341796a845d253ce4f9b719ed5320907b347faa395'
# R142 J716F-style publish experiment: the wallpaper addon plus NativeAdrenoMetal.publish/.clients
# (the J716F-verified 60fps trigger that lets backboardd claim the Metal device). Metal bytes unchanged.
RUNTIME_PUBLISH_4K_SHA = 'd2aec4854c192865c5cb1429f516bc8168e0fdcd04964847cb0f69afa6840885'
RUNTIME_PRESENT_144_SHA = '926693daf5b096cff7116bc2d692c5d8d59f9621702a9508377f3929300093c3'
# R145: present144b + iOS16.5 shader primelist (133 metallibs, official J716F pre-warming)
RUNTIME_PRESENT_144_PRIMED_SHA = '936597663ae1d36fcf0af4280ece6b316c22e058dcd50ed6c67f95c1f88bcc90'
# R129 12-18 hardware-verified J716F Phase4b addon (A650-ui c33/0 d33, 30 GPU scanout
# completions, CRC Chinese home screen). NativeAdrenoMetal 73888 bytes is the only code
# delta vs present144b-primed; no wallpaper/primelist overlay.
RUNTIME_SCANOUT_4E_SHA = 'e5c9847797025bef5815171f09d87cef9e4401c82e691be81ab613579a561d1e'
# J716F-aligned addon: same three exact iOS16.5 signed executables as scanout4e,
# plus the J716F gpuaddon metadata set (CodeResources, gpu-build.json, .publish,
# and the 133-path iOS16.5 NativeAdrenoMetal.primelist).
RUNTIME_J716F_ALIGNED_SHA = '386e1f6b2a61c6eee0b9f9a423579444de9a7f9eff94512a107d4aaf9048410d'
# 12-18 20:29 real-Metal capability-answer addon (scanout4k) + J716F metadata set.
RUNTIME_J716F_4K_SHA = '7ae7dbacc3f49b30c666e535544699e401cd811f8438f81940b29ac968772d9a'
# R146: primed addon + all three iOS16.5 WWDC2022 wallpaper layers as PNG (the
# Foreground Body.HEIC and Floating Arm.HEIC overlays the A650 cannot decode).
RUNTIME_PRESENT_144_WALLFULL_SHA = '29957dad0bf73257e09e023186a6f2663c3c965af4f391500552cc61c07f0d55'
RUNTIME_WIFI_ADDON_SHA = 'ad14e6d05e5992e5233c0fc426ff008a25c2f68f8bf34219f7dd375e7f0807c3'
# R222: SC-only overlay. Same Metal probe as wallfull, plus only the two
# SystemConfiguration plists. No launchd cache / supplicant big files, so the
# early addon wire stays at the desktop-verified size and Settings shows Wi-Fi.
RUNTIME_WIFI_SC_ONLY_SHA = '198ecd3455ae6137b95f090c289be301d8246903292a28c6d32451f1da619536'
# R223: SC overlay written directly to the real Data-volume path via addon
# path traversal (/private/var/ngpu/../preferences/SystemConfiguration/...),
# bypassing the bindfs union mount that fails on the writable Data volume.
RUNTIME_WIFI_SC_DIRECT_SHA = '96ecf7ad387a3f1e3e96c903fa6b9d45c68e1691479667f03f77741b7006b657'
WIFI_SUPPLICANT_CDHASH = '0e54c544d3fc36d7584454095e5e0b3364bbe76f'
WIFI_LAUNCHD_CACHE_CDHASH = 'd4b0bdcde918ab6e6e4792ff0421eb17a63b12dd'
RUNTIME_ADDON_PACKS = {
    RUNTIME_PRESENT_144_SHA: (75440, 'f4490fddded62dc09e549662b13ff8f8041ad1243db5a63a91eb6614e55548db',
                              'e723bea8764f62e306f72fa18edd2db6c4c63ea8'),
    RUNTIME_PRESENT_144_PRIMED_SHA: (75440, 'f4490fddded62dc09e549662b13ff8f8041ad1243db5a63a91eb6614e55548db',
                                    'e723bea8764f62e306f72fa18edd2db6c4c63ea8'),
    RUNTIME_SCANOUT_4E_SHA: (73888, 'c8ef3469a5242cdc8bdbf32ed3b90c59c13b288537c64b2ecff2b2501672f3b3',
                             'b5475a28b73d259e3b677106dc37971abc518045'),
    RUNTIME_J716F_ALIGNED_SHA: (73888, 'c8ef3469a5242cdc8bdbf32ed3b90c59c13b288537c64b2ecff2b2501672f3b3',
                                'b5475a28b73d259e3b677106dc37971abc518045'),
    RUNTIME_J716F_4K_SHA: (74496, 'da9546685241178920c590799c3febf1434c5b61e0e088a3483115e9ceee0207',
                           '02ac3cb4f420994365ac7ee547c080d2ed2d76e5'),
    RUNTIME_PRESENT_144_WALLFULL_SHA: (75440, 'f4490fddded62dc09e549662b13ff8f8041ad1243db5a63a91eb6614e55548db',
                                      'e723bea8764f62e306f72fa18edd2db6c4c63ea8'),
    RUNTIME_WIFI_ADDON_SHA: (75440, 'f4490fddded62dc09e549662b13ff8f8041ad1243db5a63a91eb6614e55548db',
                             'e723bea8764f62e306f72fa18edd2db6c4c63ea8'),
    RUNTIME_WIFI_SC_ONLY_SHA: (75440, 'f4490fddded62dc09e549662b13ff8f8041ad1243db5a63a91eb6614e55548db',
                               'e723bea8764f62e306f72fa18edd2db6c4c63ea8'),
    RUNTIME_WIFI_SC_DIRECT_SHA: (75440, 'f4490fddded62dc09e549662b13ff8f8041ad1243db5a63a91eb6614e55548db',
                                 'e723bea8764f62e306f72fa18edd2db6c4c63ea8'),
    RUNTIME_PUBLISH_4K_SHA: (74496, 'da9546685241178920c590799c3febf1434c5b61e0e088a3483115e9ceee0207',
                            '02ac3cb4f420994365ac7ee547c080d2ed2d76e5'),
    RUNTIME_WALLPAPER_4K_SHA: (74496, 'da9546685241178920c590799c3febf1434c5b61e0e088a3483115e9ceee0207',
                              '02ac3cb4f420994365ac7ee547c080d2ed2d76e5'),
    # R129/R130 desktop-verified 4k full runtime (non-r3 companion hashes).
    # (NativeAdrenoMetal unpacked size, its sha256, its CodeDirectory cdhash).
    RUNTIME_SCANOUT_4K_SHA: (74496, 'da9546685241178920c590799c3febf1434c5b61e0e088a3483115e9ceee0207',
                             '02ac3cb4f420994365ac7ee547c080d2ed2d76e5'),
    RUNTIME_SCANOUT_4N2_SHA: (74880, '01b816a632b830100be4b223c0af74a510371494bcd55768b7fac6a92aede27e',
                              '025226c0f5b41abae472953aeac1026eef4b031c'),
    RUNTIME_SCANOUT_4N_SHA: (74880, '0580d704ffe65b8a249d5038987683b846e69676ce305aede976556123534686',
                             'bd7f20ca1acd8b169f582bf173da838152d2d62d'),
    RUNTIME_SCANOUT_GPU_ADDON_SHA: (74496, 'dd4678b3f4112e6cc26a8116cc73bf55cb0b644e535158918eb54859ef2b6e0a',
                                    '0786c3cc6c6b675709c43e07275b6a6fb727b297'),
    RUNTIME_SCANOUT_ADDON_SHA: (56304, '66c4989ea13c384b61285a84926d5d829262f9cc3b70589bf89f75dd210f6aa5',
                                'bbf73f1acb5409540ff8ac7718ce2e094c2e6ee2'),
    RUNTIME_RGHA_ADDON_SHA: (55504, 'cf70b78c07cfef1e8a4ea39289711fe695b73cb1749989b26577b05fc97ad817',
                              '9fe685895dd2b9e07bdabc40b071a92b790d37d6'),
    RUNTIME_PLAINFLAG_ADDON_SHA: (55328, 'f856fee07e66731bac4e8dbf90f7916a134dd9240e6e7d8fb2cf4506a5d8b24f',
                                  '78d290b39a070e045faa51cfc35787f50d8697ba'),
    RUNTIME_SDRFLAG_ADDON_SHA: (55072, '300b1faad97fd2ab35da2ea60f29c0774db98d2ac20d988f8d169095ffd70d1b',
                                '1ba4c110ecdbd4fe09fee424d6cf1fbf501c2dc0'),
    RUNTIME_SDR_ADDON_SHA: (54784, 'f8a27e7410fe63d8a45995125e2a5acf0170d498790627a9a3378e6eb69ac397',
                            'e74e386e86c69bc0756064cde76fee7ac7d39e59'),
    RUNTIME_PLAIN_ADDON_SHA: (54784, '56188f0709003929757e5e9682b7ed2cbc941e5af6fc9bc2dd69bc3964e01fa8',
                              '3eec72a0fd4a6d6b46f3eba2e9c791683ff6936a'),
    RUNTIME_ADDON_SHA: (53504, 'f72d251e18b5ae16efabb323f6562ff0922c587a24d6d7796cf07da4ea19ece6',
                        'b0e4f3404cdc559063d50ae793b03b0d31de0d7c'),
    RUNTIME_PUBLISH_ADDON_SHA: (54672, 'd99cd35d2643e96d5697fdb00db647b2201b782110375ddf4fd46a2a4325488b',
                                'cbda572523953d50c070061aebfe00d3197edebc'),
}
GPU_ADDON_KINDS = {
    RUNTIME_PRESENT_144_SHA: 'R144-local-ios16-gpu-cached-scanout',
    RUNTIME_PRESENT_144_PRIMED_SHA: 'R145-local-ios16-gpu-cached-scanout-shader-primed',
    RUNTIME_SCANOUT_4E_SHA: 'R129-hardware-verified-j716f-phase4b-scanout4e',
    RUNTIME_J716F_ALIGNED_SHA: 'R147-local-ios16-j716f-aligned-addon-primelist-publish',
    RUNTIME_J716F_4K_SHA: 'R148-local-ios16-j716f-4k-capability-answers-primelist',
    RUNTIME_PRESENT_144_WALLFULL_SHA: 'R146-local-ios16-primed-plus-3layer-wallpaper-png',
    RUNTIME_WIFI_ADDON_SHA: 'R217-local-ios16-wifi-userland-launchd-supplicant-sc',
    RUNTIME_WIFI_SC_ONLY_SHA: 'R222-local-ios16-wifi-sc-only-overlay',
    RUNTIME_WIFI_SC_DIRECT_SHA: 'R223-local-ios16-wifi-sc-direct-write',
    RUNTIME_PUBLISH_4K_SHA: 'R142-local-ios16-gpu-scanout-plus-j716f-metal-publish',
    RUNTIME_WALLPAPER_4K_SHA: 'R133-local-ios16-gpu-scanout-plus-iOS16-wallpaper-png',
    RUNTIME_SCANOUT_4K_SHA: 'R128-local-ios16-gpu-scanout-compute-RGhA-to-BGRX',
    RUNTIME_SCANOUT_4N_SHA: 'R129-local-ios16-scanout4n-shared-MTLDevice',
    RUNTIME_SCANOUT_4N2_SHA: 'R129-local-ios16-scanout4n2-metal-library-lifetime',
    RUNTIME_SCANOUT_GPU_ADDON_SHA: 'R128-local-ios16-gpu-scanout-compute-RGhA-to-BGRX',
    RUNTIME_SCANOUT_ADDON_SHA: 'R124-local-ios16-gpu-scanout-hand-off-client',
    RUNTIME_RGHA_ADDON_SHA: 'R123-local-ios16-exact-QuartzCore-forced-RGhA-half-frame',
    RUNTIME_ADDON_SHA: 'R122-local-ios16-complete-runtime-known-image-selftest',
    RUNTIME_PUBLISH_ADDON_SHA: 'R123-local-ios16-compositor-device-runtime-status',
    RUNTIME_PLAIN_ADDON_SHA: 'R123-local-ios16-compositor-plain-frame-policy',
    RUNTIME_SDR_ADDON_SHA: 'R123-local-ios16-compositor-sdr-frame-policy',
    RUNTIME_SDRFLAG_ADDON_SHA: 'R123-local-ios16-exact-QuartzCore-cached-sdr-option',
    RUNTIME_PLAINFLAG_ADDON_SHA: 'R123-local-ios16-exact-QuartzCore-plain-options',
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


def sha(data):
    return hashlib.sha256(data).hexdigest()


def runtime_addon_cdhashes(addon):
    """Validate every byte/signature of an individually pinned runtime control."""
    import zlib
    pack = RUNTIME_ADDON_PACKS.get(sha(addon))
    if pack is None or addon[:8] != b'NGPUADD2':
        raise ValueError('Runtime addon differs from exact locally audited pack')
    count, reserved, total = struct.unpack_from('<IIQ', addon, 8)
    if count < 4 or reserved or total != len(addon):
        raise ValueError('Runtime addon header differs')
    # The rebuilt runtime addon (R3, scanout4m) has new thin-LTO NativeAdrenoRuntime
    # and Turnip bytes. The older pinned packs retain their original companions.
    rebuilt_r3 = sha(addon) in (RUNTIME_SCANOUT_GPU_ADDON_SHA, RUNTIME_SCANOUT_4N_SHA,
                               RUNTIME_SCANOUT_4N2_SHA)
    pinned = {
        'addons/NativeAdrenoMetal.bundle/Info.plist': (0o644, 699, '2a94ced837845454f199f279c961e633192983e453e1b24467f652b23930c1d8'),
        'addons/NativeAdrenoMetal.bundle/NativeAdrenoMetal': (0o755, pack[0], pack[1]),
        'addons/NativeAdrenoMetal.bundle/NativeAdrenoRuntime': ((0o755, 13164688, '908cc28de649948b8c94b16cc15bd9493f8c7d7d10e7f9012b43699ae80558c5')
            if rebuilt_r3 else (0o755, 28463536, 'd4ea40f79db7faa88ff792b495035634428dc3617bc7b8cac578d44224be6488')),
        'addons/NativeAdrenoMetal.bundle/libvulkan_freedreno.dylib': ((0o755, 17328992, '4bc4ec9acb1dd93b411ed111fbcd7f5879854a9137112ab1c3cffa9277de1dc1')
            if rebuilt_r3 else (0o755, 17328976, '7fd68679a4a24210df7d08d2e640b4449d7dd72656ddbe2a3762a62c68666c4b'))}
    at, entries, hashes = 24, {}, []
    for _ in range(count):
        name_size, mode, size, packed_size = struct.unpack_from('<IIQQ', addon, at)
        at += 24
        if not 2 <= name_size <= 160 or packed_size > len(addon) - at:
            raise ValueError('Runtime entry bounds differ')
        raw = addon[at:at + name_size]
        if raw[-1] or b'\0' in raw[:-1]:
            raise ValueError('Runtime entry path differs')
        name = raw[:-1].decode('ascii');at += (name_size + 7) & ~7
        # wallpaper/* overlay files ride along but are not part of the Metal probe's
        # signed identity; skip their content hash, still advance the cursor.
        # J716F-style Metal publish/clients markers are plain config text beside the bundle, not
        # part of the signed Metal identity; skip their content hash like the wallpaper overlay.
        # R146: the foreground/floating layer overlays are the same kind of
        # non-signed wallpaper payload under their own prefixes.
        is_wallpaper = (name.startswith('wallpaper/') or name.startswith('wallpaper-fg/')
                        or name.startswith('wallpaper-fl/')) or name in (
            'addons/NativeAdrenoMetal.publish', 'addons/NativeAdrenoMetal.clients',
            # iOS16.5 shader primelist (133 metallibs) is config consumed by the
            # runtime dylib, not part of the signed Metal executable identity.
            'addons/NativeAdrenoMetal.primelist',
            # J716F gpuaddon bundle metadata: resource seal and pinned build recipe.
            'addons/NativeAdrenoMetal.bundle/_CodeSignature/CodeResources',
            'addons/NativeAdrenoMetal.bundle/gpu-build.json')
        # R221 Wi-Fi userland overlay: launchd cache / supplicant / SystemConfiguration
        # ride along in the same NGPUADD2 but are not part of the Metal probe's signed
        # identity (their own CDHash is pinned separately as WIFI_SUPPLICANT_CDHASH /
        # WIFI_LAUNCHD_CACHE_CDHASH). Skip their content hash like wallpaper.
        if sha(addon) in (RUNTIME_WIFI_ADDON_SHA, RUNTIME_WIFI_SC_ONLY_SHA, RUNTIME_WIFI_SC_DIRECT_SHA) and (
                name.startswith('xpc/') or name.startswith('sc/') or
                name.startswith('wifi-bin/') or name.startswith('etc/wifi/') or
                name.startswith('../preferences/SystemConfiguration/')):
            is_wallpaper = True
        if not is_wallpaper and (name not in pinned or name in entries or (mode, size) != pinned[name][:2]):
            raise ValueError('Unexpected runtime file or metadata')
        inflate = zlib.decompressobj()
        data = inflate.decompress(addon[at:at + packed_size], size + 1)
        if len(data) != size or not inflate.eof or inflate.unused_data or inflate.unconsumed_tail:
            raise ValueError('Runtime file content or decompressed extent differs')
        if not is_wallpaper and sha(data) != pinned[name][2]:
            raise ValueError('Runtime file content or decompressed extent differs')
        at += (packed_size + 7) & ~7
        if is_wallpaper:continue
        entries[name] = data
        if mode != 0o755:continue
        command_at, signature, platform = 32, None, None
        for _ in range(struct.unpack_from('<I', data, 16)[0]):
            command, length = struct.unpack_from('<II', data, command_at)
            if command == 0x1d:signature = struct.unpack_from('<II', data, command_at + 8)
            if command == 0x32:platform = struct.unpack_from('<3I', data, command_at + 8)
            command_at += length
        if platform != (2, 0x100500, 0x100500) or signature is None:
            raise ValueError('Runtime must use exact ordinary iOS16.5 platform')
        base, extent = signature
        magic, length, blocks = struct.unpack_from('>3I', data, base)
        kind, offset = struct.unpack_from('>2I', data, base + 12)
        if magic != 0xfade0cc0 or blocks != 1 or kind or base + extent != len(data) or length > extent:
            raise ValueError('Runtime owner signature shape differs')
        cd = base + offset
        magic, length, version, flags, start, ident, special, pages, limit = struct.unpack_from('>9I', data, cd)
        width, algorithm, _, shift = struct.unpack_from('>4B', data, cd + 36)
        if (magic != 0xfade0c02 or not flags & 2 or special or width != 32 or algorithm != 2 or
                (shift != 12 if not name.endswith('/NativeAdrenoMetal') else shift not in (12, 14)) or
                limit != base or pages != (base + (1 << shift) - 1) >> shift or
                start + pages * 32 > length):
            raise ValueError('Runtime CodeDirectory is not bounded SHA256/4KiB')
        for i in range(pages):
            if hashlib.sha256(data[i << shift:min(base, (i + 1) << shift)]).digest() != data[cd + start + i * 32:cd + start + (i + 1) * 32]:
                raise ValueError('Runtime code page signature mismatch')
        hashes.append(hashlib.sha256(data[cd:cd + length]).digest()[:20])
    if at != len(addon) or set(entries) != set(pinned) or len(hashes) != 3:
        raise ValueError('Runtime addon missing files or trailing data')
    return sorted(hashes)


def addon_executable_cdhash(addon):
    """Verify the pinned local probe's actual code pages and return its CDHash."""
    if sha(addon) in RUNTIME_ADDON_PACKS:
        runtime_addon_cdhashes(addon)
        return bytes.fromhex(RUNTIME_ADDON_PACKS[sha(addon)][2])
    import zlib
    count, reserved, total = struct.unpack_from('<IIQ', addon, 8)
    if addon[:8] != b'NGPUADD2' or reserved or total != len(addon) or not 1 <= count <= 8:
        raise ValueError('Invalid local addon header')
    at, executable = 24, None
    for _ in range(count):
        if at + 24 > len(addon):
            raise ValueError('Truncated local addon entry')
        name_size, mode, size, packed_size = struct.unpack_from('<IIQQ', addon, at)
        at += 24
        if not 2 <= name_size <= 160 or size > (1 << 20) or packed_size > (1 << 20):
            raise ValueError('Local addon entry exceeds probe bounds')
        name = addon[at:at + name_size]
        if len(name) != name_size or name[-1] or b'\0' in name[:-1]:
            raise ValueError('Malformed local addon path')
        at += (name_size + 7) & ~7
        packed = addon[at:at + packed_size]
        if len(packed) != packed_size:
            raise ValueError('Truncated local addon content')
        at += (packed_size + 7) & ~7
        if name == b'addons/NativeAdrenoMetal.bundle/NativeAdrenoMetal\0':
            if executable is not None or mode != 0o755:
                raise ValueError('Duplicate or non-executable Metal probe')
            executable = zlib.decompress(packed)
            if len(executable) != size:
                raise ValueError('Probe decompressed size differs')
    if at != len(addon):
        raise ValueError('Local addon trailing bytes')
    if executable is None:
        if sha(addon) != '55bed85ede1a6128fecb659b6109a1fef72ade361baa9e5f35f60b8a25dcfcc0':
            raise ValueError('Only the pinned marker may omit its executable')
        return None
    if sha(addon) not in (
            'd1a95c062d695bacc38477552dae5ad67c95de458df3c8e6c593484b910b01c8',
            '9f829cda04c3c2328a828c50e87f5097fc6770cc70dc3d875f01e1f7f549780c',
            '38ca45d4d62132a8fa1b358a4d4973a6f363c0338242992b4fe96c5648970585',
            '2fce3681139ae775a94f144edc83f8637c6770e0cf2fd70208bc4d75380d361b'):
        raise ValueError('Unpinned or stale-signature probe is not qualified')
    data = executable
    if struct.unpack_from('<3I', data) != (0xfeedfacf, 0x100000c, 0):
        raise ValueError('Probe must be ordinary arm64')
    pos, signature, platform = 32, None, None
    for _ in range(struct.unpack_from('<I', data, 16)[0]):
        cmd, size = struct.unpack_from('<II', data, pos)
        if size < 8 or pos + size > len(data):
            raise ValueError('Malformed probe Mach-O command')
        if cmd == 0x1d:
            signature = struct.unpack_from('<II', data, pos + 8)
        if cmd == 0x32:
            platform = struct.unpack_from('<III', data, pos + 8)
        pos += size
    if platform != (2, 0x100500, 0x100500) or signature is None:
        raise ValueError('Probe platform/signature is not iOS16.5')
    base, length = signature
    magic, total, count = struct.unpack_from('>III', data, base)
    if magic != 0xfade0cc0 or count != 1 or total > length or base + length != len(data):
        raise ValueError('Malformed probe signature superblob')
    kind, offset = struct.unpack_from('>II', data, base + 12)
    cd = base + offset
    magic, size, version, flags, hashes, ident, special, pages, limit = struct.unpack_from('>9I', data, cd)
    hash_size, hash_type, platform, page_shift = struct.unpack_from('>4B', data, cd + 36)
    if (kind != 0 or magic != 0xfade0c02 or not flags & 2 or special or
            hash_size != 32 or hash_type != 2 or not 12 <= page_shift <= 16 or
            limit != base or pages != (limit + (1 << page_shift) - 1) >> page_shift or
            hashes + pages * hash_size > size or offset + size > total):
        raise ValueError('Malformed probe CodeDirectory')
    for i in range(pages):
        begin = i << page_shift
        if hashlib.sha256(data[begin:min(begin + (1 << page_shift), limit)]).digest() != data[cd + hashes + i * hash_size:cd + hashes + (i + 1) * hash_size]:
            raise ValueError('Probe has a stale code signature page hash')
    return hashlib.sha256(data[cd:cd + size]).digest()[:20]


def build_probe_owner_trust(original, addon):
    """Add only the local probe hash; keep both original Apple modules byte-exact."""
    if sha(original) != TRUST_SHA:
        raise ValueError('Original20F66 trust bundle differs')
    cdhash = addon_executable_cdhash(addon)
    if cdhash is None:
        return original, None
    count = struct.unpack_from('<I', original)[0]
    if count != 2:
        raise ValueError('Expected both original20F66 trust modules')
    offsets = list(struct.unpack_from('<2I', original, 4)) + [len(original)]
    modules = [original[offsets[i]:offsets[i + 1]] for i in range(count)]
    for module in modules:
        version, = struct.unpack_from('<I', module)
        entries, = struct.unpack_from('<I', module, 20)
        if version != 2 or len(module) != 24 + entries * 24:
            raise ValueError('Original20F66 trust module shape changed')
    runtime_test = sha(addon) in RUNTIME_ADDON_PACKS
    cdhashes = runtime_addon_cdhashes(addon) if runtime_test else [cdhash]
    if sha(addon) == RUNTIME_WIFI_ADDON_SHA:
        cdhashes = cdhashes + [bytes.fromhex(WIFI_SUPPLICANT_CDHASH),
                               bytes.fromhex(WIFI_LAUNCHD_CACHE_CDHASH)]
    identifier = hashlib.sha256(b'NIO.local.20F66.MetalOpenProbe.v1:' + b''.join(cdhashes)).digest()[:16]
    owner = struct.pack('<I16sI', 2, identifier, len(cdhashes)) + b''.join(h + bytes([2, 0, 0, 0]) for h in cdhashes)
    starts, cursor = [], 16
    for module in [owner, *modules]:
        starts.append(cursor)
        cursor += len(module)
    bundle = struct.pack('<4I', 3, *starts) + owner + b''.join(modules)
    if [bundle[starts[i + 1]:starts[i + 2] if i + 2 < len(starts) else len(bundle)]
            for i in range(count)] != modules:
        raise ValueError('Original trust module byte preservation failed')
    record = {'purpose': 'local owner trust for one self-built Metal open probe only',
              'cdhash': cdhash.hex(), 'original_bundle_sha256': TRUST_SHA,
              'original_modules_unchanged': True, 'bundle_sha256': sha(bundle),
              'apple_authenticated': False, 'runtime_verified': False}
    if runtime_test:
        record.update(purpose='local owner trust for exact3-executable iOS16.5 known-image runtime test',
                      executable_cdhashes=[value.hex() for value in cdhashes])
    return bundle, record


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def run(command):
    result = subprocess.run(list(map(str, command)), capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError(' '.join(map(str, command)) + '\n' + result.stdout + result.stderr)
    return result.stdout


def attach_owner_boot_manifest(tree, inputs, *, source, kernel_sha256, unique_chip_id,
                               extra_inputs=()):
    """Hash an explicit local predecessor recipe, never assert an Apple manifest.

    The ADT input is the exact manifest-free handoff; hashing the final tree
    would be self-referential. Root-container metadata describes expected read-
    only windows, not a fresh full-window measurement or an authenticated seal.
    The original Image4 consumer/verifier and its error paths are untouched.
    """
    from nio_adt import decode
    chosen = tree.at('/chosen')
    keys = ('boot-manifest-hash', 'owner-boot-manifest-domain', 'owner-boot-manifest-algorithm')
    if any(key in chosen.properties for key in keys):
        raise ValueError('Do not replace a firmware or pre-existing boot-manifest identity')
    if (not re.fullmatch(r'[0-9a-f]{40}', source) or
            not re.fullmatch(r'[0-9a-f]{64}', kernel_sha256) or unique_chip_id <= 0):
        raise ValueError('Owner predecessor manifest requires an exact source/kernel/device identity')
    if tree.at('/chosen/asmb').properties != {'lp-smb0': struct.pack('<I', 1),
                                             'lp-smb1': struct.pack('<I', 1)}:
        raise ValueError('A local predecessor identity requires the explicit local-owner mode')
    required = {'SILICIUM_UEFI.fd', 'NIOHELLO.EFI', 'UNIXNU.EFI',
                'PAYLOAD.TXT', 'EFI/UniXNU/unixnu.toml',
                'EFI/UniXNU/Payloads/kernel.macho',
                'EFI/UniXNU/Payloads/kernel.macho.adt.manifest-free',
                'EFI/UniXNU/Payloads/kernel.macho.trustcache',
                'EFI/UniXNU/Payloads/scratch-data.img', 'root-container-header.bin'}
    required.update(extra_inputs)
    if set(inputs) != required or any(not isinstance(value, bytes) or not value for value in inputs.values()):
        raise ValueError('Local predecessor manifest inputs must be complete exact file bytes')
    adt_key = 'EFI/UniXNU/Payloads/kernel.macho.adt.manifest-free'
    if inputs[adt_key] != tree.encode():
        raise ValueError('Owner manifest-free ADT does not match the actual handoff')
    header = inputs['root-container-header.bin']
    if (len(header) != 4096 or header[:8] != b'SHNGROOT' or
            sha(header) != '7b388c281ebaf520c419e0abcf0cb5aab14157fbd68e9a8eaa340f359d766388' or
            header[4064:] != hashlib.sha256(header[:4064]).digest()):
        raise ValueError('Owner predecessor manifest root metadata is not the pinned deployed20F66 header')
    domain = 'NIO.LocalOwner.BootHandoff.v1'
    record = {'domain': domain, 'schema': 1, 'algorithm': 'sha2-384',
              'source': source, 'ci_kernel_sha256': kernel_sha256,
              'unique_chip_id': hex(unique_chip_id), 'system': 'iOS16.5/20F66/arm64/XNU8796.101.5',
              'security_scope': 'local predecessor recipe identity; NOT an Apple signature, signed LocalPolicy, nonce, fuse or root seal',
              'adt_scope': 'exact manifest-free ADT, excluding the three subsequently attached identity properties',
              'root_scope': 'pinned container-header expectations, NOT a live complete-window authorization',
              'inputs': {name: {'bytes': len(value), 'sha384': hashlib.sha384(value).hexdigest()}
                         for name, value in sorted(inputs.items())}}
    canonical = (json.dumps(record, ensure_ascii=True, sort_keys=True, separators=(',', ':')) + '\n').encode('ascii')
    digest = hashlib.sha384(canonical).digest()
    if len(digest) != 48 or not any(digest):
        raise ValueError('Invalid local predecessor manifest digest')
    chosen.properties.update({'boot-manifest-hash': digest,
                              'owner-boot-manifest-domain': domain.encode('ascii') + b'\0',
                              'owner-boot-manifest-algorithm': b'sha2-384\0'})
    encoded = tree.encode()
    back = decode(encoded)
    if back.at('/chosen').properties['boot-manifest-hash'] != digest:
        raise ValueError('Owner predecessor manifest failed actual ADT byte readback')
    for key in keys:
        del back.at('/chosen').properties[key]
    if back.encode() != inputs[adt_key]:
        raise ValueError('Owner manifest attachment changed unrelated handoff bytes')
    return canonical, digest


def validate_local_bootargs(command, original_kernel):
    """Use the real8796 arm64 handoff capacity, not DarwinBoot's1024-byte field."""
    source = PROJECT / '.tmp/xnu-8796.101.5'
    revision = 'aca3beaa3dfbd42498b42c5e5ce20a938e6554e5'
    header = subprocess.check_output(['git', '-C', str(source), 'show',
                                      revision + ':pexpert/pexpert/arm64/boot.h'])
    entry = subprocess.check_output(['git', '-C', str(source), 'show',
                                     revision + ':osfmk/arm/arm_init.c'])
    if (sha(header) != 'efdfec46319cb147297682a8faebe02873f845261b57f7511ab8e15c13ef3439' or
            sha(entry) != '3a7832e1c08406e1b91e661614d10fd240907c479d5057bc316dbcdbe6ec44c4' or
            b'#define BOOT_LINE_LENGTH        608' not in header or
            b'const_boot_args = *args;' not in entry):
        raise ValueError('Fixed8796 original arm64 boot handoff contract changed')
    encoded = command.encode('ascii')
    if len(encoded) >= 608 or any(value < 32 or value > 126 for value in encoded):
        raise ValueError('Command line must fit the actual8796 608-byte array including NUL')
    required = ('native-ufs-root=1', 'j716f-usb=1', 'nio-root-lba=58840832',
                'sheng-data-persist=0', 'sheng-smp=1', 'armcpu-self-ipi=1', 'armcpu-spi-ipi=1',
                'offline-mobile-graphics-load=1', 'offline-legacy-register=1',
                'offline-legacy-phase=4', 'offline-legacy-gop=1', 'offline-legacy-unit-scale=2',
                'offline-legacy-pm=1', 'offline-legacy-validate=1', 'offline-legacy-transfer=1',
                'offline-legacy-cpu-present=1', 'alioth-bt=1', 'jw=1', 'owner-staged-apps=1', 'sheng-vsync=90', 'sheng-cpufreq=1', 'nio-fb-bgra=1', 'fb-gpu=1', 'dpu-scanout=2', 'sheng-dpu-scanout=2')
    tokens = command.split()
    if any(tokens.count(token) != 1 for token in required):
        raise ValueError('Local command line lost or duplicated an actual required consumer')
    if any(token.split('=')[0].encode() not in original_kernel for token in tokens):
        raise ValueError('A local boot argument has no token in this exact linked kernel')
    keys = [token.split('=')[0] for token in tokens]
    if len(keys) != len(set(keys)):
        raise ValueError('Ambiguous duplicated local boot argument')
    return {'contract': 'original8796.101.5-arm64-CommandLine', 'capacity_bytes': 608,
            'command_bytes': len(encoded), 'nul_within_capacity': True,
            'required_consumers': list(required), 'runtime_consumed': False}


def maximum_window_source():
    """Use the largest real EFI conventional run; never span reserved holes."""
    return r'''STATIC
EFI_STATUS
AllocateWindow (KERNEL *Kernel, UINT64 *WindowSize, EFI_PHYSICAL_ADDRESS *Address)
{
  EFI_MEMORY_DESCRIPTOR *Map, *Descriptor;
  EFI_STATUS Status;
  UINTN Capacity = 0, Size = 0, Key = 0, Stride = 0, Offset;
  UINT64 End, Candidate, Bytes, BestStart = 0, BestBytes = 0;
  const UINT64 Maximum = *WindowSize;
  *Address = 0;
  Map = NULL;
  Status = GetMap (&Map, &Capacity, &Size, &Key, &Stride);
  if (EFI_ERROR (Status)) { if (Map != NULL) { FreePool (Map); } return Status; }
  if ((Stride < sizeof (*Descriptor)) || (Size % Stride) != 0) {
    FreePool (Map); return EFI_COMPROMISED_DATA;
  }
  for (Offset = 0; Offset + Stride <= Size; Offset += Stride) {
    Descriptor = (EFI_MEMORY_DESCRIPTOR *)((UINT8 *)Map + Offset);
    if ((Descriptor->Type != EfiConventionalMemory) || !Descriptor->NumberOfPages ||
        Descriptor->NumberOfPages > (MAX_UINT64 - Descriptor->PhysicalStart) / EFI_PAGE_SIZE ||
        Descriptor->PhysicalStart > MAX_UINT64 - 2 * BLOCK_SIZE) { continue; }
    End = RunEnd (Map, Size, Stride, Descriptor->PhysicalStart,
                  Descriptor->PhysicalStart + EFI_PAGES_TO_SIZE (Descriptor->NumberOfPages));
    Candidate = ALIGN_VALUE (Descriptor->PhysicalStart, BLOCK_SIZE) + (Kernel->Base & (BLOCK_SIZE - 1));
    if (Candidate < Descriptor->PhysicalStart || Candidate >= End) { continue; }
    Bytes = MIN (End - Candidate, Maximum) & ~((UINT64)BLOCK_SIZE - 1);
    if (Bytes > BestBytes) { BestBytes = Bytes; BestStart = Candidate; }
  }
  if (BestBytes < SIZE_256MB) { FreePool (Map); return EFI_OUT_OF_RESOURCES; }
  Candidate = BestStart;
  Status = gBS->AllocatePages (AllocateAddress, EfiLoaderCode, EFI_SIZE_TO_PAGES (BestBytes), &Candidate);
  if (!EFI_ERROR (Status) && Candidate != BestStart) {
    gBS->FreePages (Candidate, EFI_SIZE_TO_PAGES (BestBytes));
    Status = EFI_COMPROMISED_DATA;
  }
  if (!EFI_ERROR (Status)) { *Address = Candidate; *WindowSize = BestBytes; }
  FreePool (Map);
  return Status;
}
'''


def verify_maximum_window_controls():
    """Exercise the actual new allocation routine with bounded firmware peers."""
    import ctypes
    import tempfile
    source = (PROJECT / 'refs/UniXNU/drivers/DarwinBoot/DarwinBootPkg/Driver/DarwinBoot.c').read_text()
    begin = source.index('STATIC\nUINT64\nRunEnd (')
    end = source.index('\n// Large diagnostic', begin)
    prefix = r'''#include <stdint.h>
#include <stddef.h>
typedef uint64_t UINT64; typedef uint64_t UINTN; typedef uint64_t EFI_PHYSICAL_ADDRESS;
typedef int EFI_STATUS; typedef int BOOLEAN; typedef uint8_t UINT8;
#define STATIC static
#define NULL ((void*)0)
#define FALSE 0
#define TRUE 1
#define VOID void
#define EFI_PAGE_SIZE 4096ULL
#define SIZE_256MB 0x10000000ULL
#define BLOCK_SIZE 0x200000ULL
#define MAX_UINT64 UINT64_MAX
#define EFI_SIZE_TO_PAGES(n) ((n)/4096)
#define EFI_PAGES_TO_SIZE(n) ((n)*4096)
#define ALIGN_VALUE(n,a) (((n)+(a)-1)&~((a)-1))
#define MIN(a,b) ((a)<(b)?(a):(b))
#define EFI_ERROR(n) ((n)!=0)
#define EFI_SUCCESS 0
#define EFI_COMPROMISED_DATA 1
#define EFI_OUT_OF_RESOURCES 2
#define AllocateAddress 2
#define EfiLoaderCode 1
#define EfiConventionalMemory 7
struct Kernel{UINT64 Base;};typedef struct Kernel KERNEL;
typedef struct {UINT64 Type,PhysicalStart,NumberOfPages;} EFI_MEMORY_DESCRIPTOR;
static EFI_MEMORY_DESCRIPTOR descriptors[4];
static unsigned scenario,allocations,frees;static UINT64 allocated_base,allocated_pages;
static EFI_STATUS GetMap(EFI_MEMORY_DESCRIPTOR **m,UINTN*c,UINTN*s,UINTN*k,UINTN*t){
 *m=descriptors;*c=*s=sizeof descriptors;*k=1;*t=sizeof descriptors[0];return 0;}
static void FreePool(void*p){(void)p;}
static EFI_STATUS AllocatePages(unsigned how,unsigned type,UINTN pages,UINT64*address){
 if(how!=2 || type!=1)__builtin_trap();++allocations;allocated_base=*address;allocated_pages=pages;
 if(scenario==4)return EFI_OUT_OF_RESOURCES;if(scenario==5)*address+=4096;return 0;}
static EFI_STATUS FreePages(UINT64 address,UINTN pages){(void)address;(void)pages;++frees;return 0;}
static struct {EFI_STATUS(*AllocatePages)(unsigned,unsigned,UINTN,UINT64*);EFI_STATUS(*FreePages)(UINT64,UINTN);} boot={AllocatePages,FreePages},*gBS=&boot;
'''
    suffix = r'''
__declspec(dllexport) int test(unsigned mode) {
 scenario=mode;allocations=frees=0;
 for(unsigned i=0;i<4;++i)descriptors[i]=(EFI_MEMORY_DESCRIPTOR){0};
 descriptors[0]=(EFI_MEMORY_DESCRIPTOR){7,0x100000000ULL,0x40000};
 descriptors[1]=(EFI_MEMORY_DESCRIPTOR){7,0x140000000ULL,0x40000};
 descriptors[2]=(EFI_MEMORY_DESCRIPTOR){0,0x180000000ULL,0x40000};
 descriptors[3]=(EFI_MEMORY_DESCRIPTOR){7,0x1c0000000ULL,0x10000};
 UINT64 size=0x200000000ULL,address=0;KERNEL kernel={0};
 if(mode==1)descriptors[1].Type=0;
 if(mode==2)kernel.Base=0x4000;
 if(mode==3)for(unsigned i=0;i<4;++i)descriptors[i].Type=0;
 if(mode==6)size=0x40000000;
 int rc=AllocateWindow(&kernel,&size,&address);
 if(mode==3)return rc!=2 || allocations || address;
 if(mode==4)return rc!=2 || allocations!=1 || address;
 if(mode==5)return rc!=1 || allocations!=1 || frees!=1 || address;
 UINT64 expected=mode==1?0x40000000ULL:mode==2?0x7fe00000ULL:mode==6?0x40000000ULL:0x80000000ULL;
 return rc || allocations!=1 || frees || address!=(0x100000000ULL+(mode==2?0x4000:0)) || size!=expected || allocated_pages*4096!=expected;
}
'''
    zig = PROJECT / 'toolchain/zig/ziglang/zig.exe'
    with tempfile.TemporaryDirectory(prefix='nio-window-controls-') as temporary:
        p = Path(temporary)
        text = prefix + source[begin:end] + maximum_window_source() + suffix
        (p / 'control.c').write_text(text)
        flags = ['-ffreestanding', '-fno-builtin', '-fno-stack-protector', '-fno-sanitize=all', '-O1']
        run([zig, 'cc', '-target', 'x86_64-windows-gnu', *flags, '-c', p / 'control.c', '-o', p / 'control.obj'])
        run([zig, 'lld-link', '/dll', '/noentry', '/nodefaultlib', '/out:' + str(p / 'control.dll'), p / 'control.obj'])
        lib = ctypes.CDLL(str(p / 'control.dll'))
        try:
            for mode in range(7):
                if lib.test(mode):raise ValueError('Actual largest-window allocation control failed: ' + str(mode))
        finally:
            ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(lib._handle))
        (p / 'control.c').write_text(text.replace('__declspec(dllexport)', ''))
        run([zig, 'cc', '-target', 'aarch64-freestanding', *flags, '-Werror', '-c', p / 'control.c', '-o', p / 'control.o'])
    return {'actual_allocator_host_cases': 7, 'ARM64_compiled': True,
            'reserved_holes_never_allocated': True, 'runtime_verified': False}


def build_maximum_window_loader():
    """Rebuild only the local measured loader with its existing EDK libraries."""
    import tempfile
    source_dir = PROJECT / 'refs/UniXNU/drivers/DarwinBoot/DarwinBootPkg/Driver'
    base = PROJECT / 'build/uefi-umi/Build/nioPkg/NOOPT_CLANGDWARF/AARCH64/DarwinBootPkg/Driver/DarwinBoot'
    original = (base / 'OUTPUT/DarwinBoot.efi').read_bytes()
    if sha(original) != '240d3b4d6877ae3dd252959d7f53e41fdc56ee56efdc6be1436480640a7ff158':
        raise ValueError('Maximum RAM loader requires the exact measured original EDK build')
    source = (source_dir / 'DarwinBoot.c').read_text()
    begin = source.index('STATIC\nEFI_STATUS\nAllocateWindow (')
    end = source.index('\nSTATIC\nEFI_STATUS\nEFIAPI\nBoot (', begin)
    source = source[:begin] + maximum_window_source() + source[end:]
    anchor = 'Status = AllocateWindow (&Kernel, WindowSize, &Address);'
    if source.count(anchor) != 1:
        raise ValueError('Actual loader allocation call changed')
    source = source.replace(anchor, 'Status = AllocateWindow (&Kernel, &WindowSize, &Address);')
    begin = source.index('  Print (L"DARWINBOOT: ARM64 va=')
    end = source.index('  for (Attempt = 0; Attempt < 3; Attempt++) {', begin)
    source = source[:begin] + source[end:]
    source = source.replace('if (gST->ConOut != NULL) {', 'if (FALSE && gST->ConOut != NULL) {')
    anchor = 'DarwinEnter (ArgsAddress, Address + Kernel.Entry - Kernel.Base, Address, WindowSize, Video[0], Video[2] * Video[4]);'
    if source.count(anchor) != 1:
        raise ValueError('Actual final loader cache publication changed')
    # Preserve publication of the entire allocated window and the real cache,
    # MMU shutdown and kernel handoff; only allocation sizing changes here.
    entry = (source_dir / 'Entry.S').read_text()
    if entry.count('  cbz x4, 2f') != 1:
        raise ValueError('Original loader green-paint entry changed')
    entry = entry.replace('  cbz x4, 2f', '  b 2f')
    entry = entry.replace('#include <AsmMacroLib.h>', '')
    entry = re.sub(r'ASM_FUNC\((\w+)\)',
                   lambda match: '.section .text.' + match[1] + ', "ax"\n.global ' + match[1] + '\n' + match[1] + ':', entry)
    zig = PROJECT / 'toolchain/zig/ziglang/zig.exe'
    with tempfile.TemporaryDirectory(prefix='nio-largest-efi-') as temporary:
        dest = Path(temporary)
        (dest / 'DarwinBoot.c').write_text(source)
        (dest / 'Entry.S').write_text(entry)
        includes = [line.strip().replace('\\', '/') for line in (base / 'OUTPUT/inc.lst').read_text().splitlines()]
        flags = ['-target', 'aarch64-freestanding', '-ffreestanding', '-fshort-wchar', '-fno-builtin',
                 '-fno-strict-aliasing', '-fno-common', '-fno-short-enums', '-funsigned-char',
                 '-ffunction-sections', '-fdata-sections', '-fno-asynchronous-unwind-tables',
                 '-fno-unwind-tables', '-fno-pic', '-fno-pie', '-ffixed-x18', '-mno-outline-atomics',
                 '-mcpu=cortex_a77+crypto+rcpc', '-Os', '-Wall', '-Werror', '-Wno-array-bounds',
                 '-Wno-address', '-Wno-parentheses-equality', '-Wno-varargs', '-Wno-unused-function',
                 '-include', str(base / 'DEBUG/AutoGen.h'), *includes]
        run([zig, 'cc', *flags, '-c', dest / 'DarwinBoot.c', '-o', dest / 'DarwinBoot.o'])
        run([zig, 'cc', '-target', 'aarch64-freestanding', '-x', 'assembler-with-cpp',
             *includes, '-c', dest / 'Entry.S', '-o', dest / 'Entry.o'])
        run([zig, 'ar', 'rcs', dest / 'DarwinBoot.a', base / 'OUTPUT/AutoGen.obj',
             dest / 'DarwinBoot.o', dest / 'Entry.o'])
        libraries = [line.strip() for line in (base / 'OUTPUT/static_library_files.lst').read_text().splitlines()]
        libraries = [str(dest / 'DarwinBoot.a') if Path(line).name == 'DarwinBoot.lib' else line for line in libraries]
        linkscript = PROJECT / 'build/uefi-umi/Mu_Basecore/BaseTools/Scripts/GccBase.lds'
        run([zig, 'ld.lld', '--emit-relocs', '--gc-sections', '-u', '_ModuleEntryPoint', '-e', '_ModuleEntryPoint',
             '-z', 'common-page-size=0x1000', '-z', 'notext', '--no-pie', '--no-relax', '--apply-dynamic-relocs',
             '--defsym=PECOFF_HEADER_SIZE=0x228', '--script=' + str(linkscript), '--start-group', *libraries,
             '--end-group', '-o', dest / 'DarwinBoot.dll'])
        genfw = PROJECT / 'build/uefi-umi/Mu_Basecore/BaseTools/Bin/Win32/GenFw.exe'
        run([genfw, '-e', 'UEFI_DRIVER', '-o', dest / 'DarwinBoot.efi', dest / 'DarwinBoot.dll'])
        result = (dest / 'DarwinBoot.efi').read_bytes()
    if len(result) > len(original) or result[:2] != b'MZ':
        raise ValueError('Maximum RAM loader does not fit its original FFS module')
    return result + bytes(len(original) - len(result)), {
        'original_sha256': sha(original), 'rebuilt_padded_sha256': sha(result + bytes(len(original) - len(result))),
        'source_sha256': sha(source.encode()), 'bytes': len(result),
        'allocation': 'largest real aligned EFI Conventional run, no reserved descriptors',
        'cache_publication': 'entire allocated window; original dc civac/MMU shutdown retained',
        'all_discontiguous_ram_verified': False, 'runtime_verified': False}


def quiet_loader_firmware(data, *, maximum_ram=False):
    """Remove only measured old handoff-page calls and the entry's green paint."""
    import lzma
    if sha(data)!='536d7aa47f87bb683d89b38285b141101b29849a7ac9607209cff7d4979cfc34':
        raise ValueError('Unknown loader firmware; refuse guessed diagnostic patch')
    outer,section=0x1c800,0x1c818
    size=int.from_bytes(data[section:section+3],'little')
    if data[section+3]!=2 or struct.unpack_from('<H',data,section+20)[0]!=24:
        raise ValueError('Unknown guided LZMA firmware section')
    expanded=lzma.decompress(data[section+24:section+size],format=lzma.FORMAT_ALONE)
    if sha(expanded)!='0e5686cd7ba4da607ed8bcf6b77fd0c475362e00e7de0977d905a89b3cafc172':
        raise ValueError('Unknown expanded firmware volume')
    file_at,pe_at,pe_end=0x4fc700,0x4fc71c,0x50c71c
    pe=expanded[pe_at:pe_end]
    if sha(pe)!='240d3b4d6877ae3dd252959d7f53e41fdc56ee56efdc6be1436480640a7ff158':
        raise ValueError('Actual bootloader module changed')
    if sha(pe[0x7ce8:0x8560])!='77297c63c5ff05e0f4a43ddd13c1c142f688309c5d0bc72833b232437ee6f846':
        raise ValueError('Old diagnostic page region differs')
    entry=bytes.fromhex('df4f03d5440100b4a9fc44d329f17d920ae09f520ae0bf72eb0304aa6a298128292100f1c8ffff549f3f03d5')
    if pe[0xb670:0xb69c]!=entry:raise ValueError('Green handoff paint differs')
    changed=bytearray(pe);patches=[]
    if sha(pe[0x6b04:0x6b18])!='2520c6efb55f7d25456d0fb7abe2eeec588fabff2c5c27c2fd6c75e4c32f2703':
        raise ValueError('DarwinBoot normal installed-status call differs')
    struct.pack_into('<I',changed,0x6b14,0xd503201f)
    # Skip only old success diagnostics, preserving GetMap/ExitBootServices/errors.
    for at,target in ((0x7ce8,0x8560),(0xb674,0xb69c)):
        before=bytes(changed[at:at+4]);struct.pack_into('<I',changed,at,0x14000000|((target-at)//4))
        patches.append({'PE_fileoff':hex(at),'before':before.hex(),'branch_target':hex(target)})
    maximum_loader = None
    if maximum_ram:
        rebuilt, maximum_loader = build_maximum_window_loader()
        changed = bytearray(rebuilt)
        patches = [{'source': 'rebuilt original loader', 'maximum_conventional_window': True}]
    nested=bytearray(expanded);nested[pe_at:pe_end]=changed
    nio_at,nio_size=0x50c768,0xa5000
    nio=expanded[nio_at:nio_at+nio_size]
    if (expanded[0x50c738+17]!=0xaa or expanded[0x50c738+19]!=0 or
            (sum(expanded[0x50c738:0x50c738+24])-expanded[0x50c738+17]-expanded[0x50c738+23])&255):
        raise ValueError('NioBoot FFS header integrity differs')
    if sha(nio)!='8358985bfc199fc1c8f9792ac12dc24c6b23acfe48809831d1c852ac8b5c8ec3':
        raise ValueError('Unknown actual NioBoot module')
    if sha(nio[0x63bc:0x64a4])!='7c34c98cda04120f83d08e4c1d1614725fabb509397998815168d54505403b1e':
        raise ValueError('NioBoot normal diagnostic page differs')
    # After the real config probe, skip only the obsolete success page. The
    # original loader protocol check, LoadImage, StartImage and failures stay.
    struct.pack_into('<I',nested,nio_at+0x63bc,0x14000000|((0x64a4-0x63bc)//4))
    if sha(nio[0x83c8:0x84e8])!='8750fa779e68f44df8313e1c6fbff4b2b41c7642f0947dc9079fe3fb6b68d776':
        raise ValueError('NioBoot demonstration image load path differs')
    struct.pack_into('<I',nested,nio_at+0x83c8,0x14000000|((0x84e8-0x83c8)//4))
    for call_at,word in ((0x8150,0x94000e1a),(0x8164,0x94000e15),(0x8340,0x94000d9e)):
        if struct.unpack_from('<I',nio,call_at)[0]!=word:raise ValueError('NioBoot normal print call differs')
        struct.pack_into('<I',nested,nio_at+call_at,0xd503201f)
    # PE content checksum is intentionally disabled in this FFS header (0xaa).
    if nested[file_at+17]!=0xaa or nested[file_at+19]!=0:raise ValueError('Unknown FFS integrity mode')
    compressed=lzma.compress(bytes(nested),format=lzma.FORMAT_ALONE,filters=[{
        'id':lzma.FILTER_LZMA1,'dict_size':1<<24,'lc':3,'lp':0,'pb':2,
        'mode':lzma.MODE_NORMAL,'nice_len':128,'mf':lzma.MF_BT4}])
    # EFI's decoder requires a known unpacked-size header, unlike Python's
    # default FORMAT_ALONE header (all ff). Preserve the measured13-byte shape.
    compressed=compressed[:5]+struct.pack('<Q',len(nested))+compressed[13:]
    new_section=bytearray(data[section:section+24]);new_size=24+len(compressed)
    new_section[:3]=new_size.to_bytes(3,'little');new_section+=compressed
    header=bytearray(data[outer:outer+24]);old_size=int.from_bytes(header[20:23],'little')
    file_size=24+len(new_section)
    if file_size>old_size:raise ValueError('Quiet loader exceeds original reserved file space')
    header[20:23]=file_size.to_bytes(3,'little');header[16]=0
    header[16]=(-sum(header)+header[17]+header[23])&255
    result=bytearray(data);result[outer:outer+old_size]=b'\xff'*old_size
    result[outer:outer+file_size]=header+new_section
    if (sum(result[outer:outer+24])-result[outer+17]-result[outer+23])&255:
        raise ValueError('Outer FFS checksum invalid')
    back=lzma.decompress(result[section+24:section+new_size],format=lzma.FORMAT_ALONE)
    if back!=bytes(nested):raise ValueError('Quiet loader LZMA readback mismatch')
    if len(result)!=len(data) or result[:outer]!=data[:outer] or result[outer+old_size:]!=data[outer+old_size:]:
        raise ValueError('Quiet loader changed another firmware file')
    return bytes(result),{'original_fd_sha256':sha(data),'quiet_fd_sha256':sha(result),
        'actual_loader_original_sha256':sha(pe),'actual_loader_quiet_sha256':sha(changed),
        'patches':patches,'maximum_ram_loader':maximum_loader,'NioBoot_original_sha256':sha(nio),
        'normal_NioBoot_page_skipped':True,'NioHello_demo_load_skipped':True,'normal_loader_status_prints_removed':3,
        'FFS_integrity_verified':True,'LZMA_readback_verified':True,'runtime_verified':False}


def build_local_gpu_addon_provider(trampoline_va, addon, dest, mapped_payload_va=None):
    """Embed a bounded probe in the same mapped image as its PC-relative provider.

    No fixed physical address, extra loader allocation, or phystokv call is
    needed. The firmware already copies and publishes this kernel segment.
    This local experiment is neither Apple-authenticated nor runtime-verified.
    """
    zig = PROJECT / 'toolchain/zig/ziglang/zig.exe'
    payload = dest / 'addon-payload.bin'
    payload.write_bytes(addon)
    if mapped_payload_va is None and len(addon) >= (1 << 20):
        raise ValueError('Only a small local probe may use the executable segment tail')
    asm = '''
.globl addon_provider
.globl addon_payload
.section .text.addon_provider,"ax"
addon_provider:
  cbz x0, 1f
  cbz x1, 1f
  adr x9, addon_payload
  str x9, [x0]
  movz x9, #0x{size_lo:x}
  movk x9, #0x{size_hi:x}, lsl #16
  str x9, [x1]
  mov w0, #1
  ret
1:
  mov w0, #0
  ret
  .balign 16
addon_payload:
  .incbin "{payload}"
'''.format(size_lo=len(addon) & 0xffff, size_hi=len(addon) >> 16,
           payload=payload.as_posix())
    if mapped_payload_va is not None:
        asm = asm.replace('  adr x9, addon_payload',
                          '  adrp x9, addon_payload\n  add x9, x9, :lo12:addon_payload')
        asm = asm[:asm.index('  .balign 16')] + '\n'
    source = dest / 'addon-provider.S'
    obj = dest / 'addon-provider.o'
    elf = dest / 'addon-provider.elf'
    script = dest / 'addon-provider.ld'
    source.write_text(asm, encoding='ascii')
    script.write_text(('addon_payload = 0x%x;\n' % mapped_payload_va if mapped_payload_va is not None else '') +
                      'SECTIONS { . = 0x%x; .text : { KEEP(*(.text.addon_provider)) } '
                      '/DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) } }\n' % trampoline_va,
                      encoding='ascii')
    run([zig, 'cc', '-target', 'aarch64-freestanding', '-c', source, '-o', obj])
    run([zig, 'ld.lld', '-T', script, '--gc-sections', '-e', 'addon_provider', obj, '-o', elf])
    blob = load('nio_usb_blob_helpers_addon', PROJECT / 'tools/patch-xnu-console-blob.py')
    code, address = blob.elf_text(elf)
    payload_va = blob.elf_symbols(elf)['addon_payload']
    offset = payload_va - trampoline_va
    if mapped_payload_va is not None:
        if address != trampoline_va or payload_va != mapped_payload_va or len(code) != 48:
            raise ValueError('Managed payload provider address or leaf code differs')
    elif (address != trampoline_va or offset % 16 or code[offset:] != addon or offset != 48):
        raise ValueError('PC-relative GPU addon provider or embedded bytes differ')
    return code, payload_va


def patch_local_gpu_addon_kernel(kernel, addon, dest):
    blob = load('nio_usb_blob_helpers_addon2', PROJECT / 'tools/patch-xnu-console-blob.py')
    segments = blob.macho_segments(kernel)
    symbols = blob.macho_symbols(kernel)
    # The console has already been inserted. Re-scan the remaining zero tail
    # once, rather than counting the console length for a second time.
    trampoline_va, trampoline_at, free = blob.cave(kernel, segments, '__PLK_TEXT_EXEC')
    stub_va = symbols['_native_ram_block_gpu_addon']
    managed = None
    if sha(addon) in RUNTIME_ADDON_PACKS:
        # Reuse an empty segment XNU8796 explicitly maps and keeps as RWNX.
        # Loader allocates/copies it with the kernel; no guessed physical hole.
        command_at, target_at = 32, None
        for _ in range(struct.unpack_from('<I', kernel, 16)[0]):
            command, length = struct.unpack_from('<II', kernel, command_at)
            if command == 0x19 and kernel[command_at + 8:command_at + 24].rstrip(b'\0') == b'__PLK_LLVM_COV':
                target_at = command_at
            command_at += length
        if target_at is None:
            raise ValueError('Need exact empty managed __PLK_LLVM_COV segment')
        command_bytes = struct.unpack_from('<I', kernel, target_at + 4)[0]
        section_count = struct.unpack_from('<I', kernel, target_at + 64)[0]
        if command_bytes != 72 + section_count * 80:
            raise ValueError('Managed segment section structure differs')
        old_segment = bytes(kernel[target_at:target_at + command_bytes])
        if struct.unpack_from('<4Q', kernel, target_at + 24)[1::2] != (0, 0):
            raise ValueError('Managed segment already has bytes')
        for i in range(section_count):
            if struct.unpack_from('<Q', kernel, target_at + 72 + i * 80 + 40)[0]:
                raise ValueError('Managed zero segment contains nonempty section')
        payload_va = (max(va + size for _, va, size, _, _ in segments) + 0x3fff) & ~0x3fff
        payload_at = (len(kernel) + 0x3fff) & ~0x3fff
        payload_bytes = (len(addon) + 0x3fff) & ~0x3fff
        kernel.extend(bytes(payload_at - len(kernel)))
        kernel.extend(addon + bytes(payload_bytes - len(addon)))
        struct.pack_into('<4Q2i', kernel, target_at + 24, payload_va, payload_bytes,
                         payload_at, payload_bytes, 3, 3)
        for i in range(section_count):
            section_at = target_at + 72 + i * 80
            struct.pack_into('<QQI', kernel, section_at + 32, payload_va,
                             payload_bytes if i == 0 else 0, payload_at)
        segments = blob.macho_segments(kernel)
        managed = {'segment': '__PLK_LLVM_COV', 'command_fileoff': target_at,
                   'original_command_hex': old_segment.hex(), 'payload_fileoff': payload_at,
                   'payload_va': hex(payload_va), 'mapped_bytes': payload_bytes,
                   'protection': 'RWNX', 'payload_sha256': sha(addon),
                   'runtime_verified': False}
        code, payload_va = build_local_gpu_addon_provider(trampoline_va, addon, dest, payload_va)
    else:
        code, payload_va = build_local_gpu_addon_provider(trampoline_va, addon, dest)
    if len(code) > free or any(kernel[trampoline_at:trampoline_at + len(code)]):
        raise ValueError('GPU addon provider does not fit the remaining zero tail')
    # Require actual file-backed readable/executable bytes in this exact image.
    command_at = 32
    protections = None
    for _ in range(struct.unpack_from('<I', kernel, 16)[0]):
        command, size = struct.unpack_from('<II', kernel, command_at)
        if command == 0x19 and kernel[command_at + 8:command_at + 24].rstrip(b'\0') == b'__PLK_TEXT_EXEC':
            protections = struct.unpack_from('<ii', kernel, command_at + 56)
        command_at += size
    if protections is None or not all((value & 5) == 5 for value in protections):
        raise ValueError('GPU addon cave lacks real read/execute segment protection')
    kernel[trampoline_at:trampoline_at + len(code)] = code
    delta = trampoline_va - stub_va
    if delta % 4 or not -(1 << 27) <= delta < (1 << 27):
        raise ValueError('GPU addon provider stub is outside the ARM64 branch range')
    stub_at = blob.file_offset(segments, stub_va)
    before = bytes(kernel[stub_at:stub_at + 4])
    if before != bytes.fromhex('400000b4'):
        raise ValueError('Exact addon provider stub bytes differ')
    struct.pack_into('<I', kernel, stub_at, 0x14000000 | ((delta >> 2) & 0x03ffffff))
    return kernel, {
        'source': 'local-only R116 PC-relative embedded probe; no persistent write',
        'mode': 'kernel-managed-segment-pc-relative-v2' if managed else 'kernel-embedded-pc-relative-v1',
        'segment': '__PLK_LLVM_COV' if managed else '__PLK_TEXT_EXEC',
        'managed_segment': managed,
        'stub_symbol': '_native_ram_block_gpu_addon', 'stub_va': hex(stub_va),
        'stub_fileoff': stub_at, 'stub_before': before.hex(),
        'branch_target': hex(trampoline_va), 'cave_va': hex(trampoline_va),
        'payload_va': hex(payload_va),
        'payload_fileoff': managed['payload_fileoff'] if managed else trampoline_at + payload_va - trampoline_va,
        'bytes': len(addon), 'trampoline_bytes': len(code) if managed else payload_va - trampoline_va,
        'provider_sha256': sha(code), 'fixed_physical_address': False,
        'calls_phystokv': False, 'apple_authenticated': False, 'runtime_verified': False}


def direct_xnu_application(data):
    """Exact original MenuRun: no initial key scan, frame, entries or countdown.

    A failed payload still enters the untouched original interactive error menu.
    Only the first Countdown=true/Timeout=0 invocation returns DefaultIndex.
    """
    if sha(data)!='36ba83a1745c18a74ddbdb3d7163281b48a27f21472d7bff4b9afcac94ff8aa7':
        raise ValueError('Unknown actual UniXNU EFI application')
    at,end=0x1b4d8,0x1c614
    if sha(data[at:end])!='d3cd47e69eed55302b65bdd41a2ef777bc8e850df0bdf94964c7f8732ef3da63':
        raise ValueError('Actual UniXNU MenuRun code differs')
    cave=0x1cc40
    if data[cave:cave+40]!=bytes(40):raise ValueError('Direct-XNU code space not empty')
    # tbz w2,#0,original; ldr x8,[x1]; cbnz x8,original;
    # ldr x0,[x1,#8]; ret; original first instruction; b original+4.
    original=struct.unpack_from('<I',data,at)[0]
    tbz=0x36000002|((((cave+20)-cave)//4 & 0x3fff)<<5)
    cbnz=0xb5000008|((((cave+20)-(cave+8))//4 & 0x7ffff)<<5)
    words=[tbz,0xf9400028,cbnz,0xf9400420,0xd65f03c0,original,
           0x14000000|(((at+4)-(cave+24))//4 & 0x3ffffff)]
    code=struct.pack('<7I',*words)
    changed=bytearray(data);changed[cave:cave+len(code)]=code
    struct.pack_into('<I',changed,at,0x14000000|((cave-at)//4))
    allowed=set(range(at,at+4))|set(range(cave,cave+len(code)))
    if len(changed)!=len(data) or any(i not in allowed for i,(a,b) in enumerate(zip(data,changed)) if a!=b):
        raise ValueError('Direct-XNU patch touched unrelated EFI code')
    return bytes(changed),{'original_sha256':sha(data),'direct_sha256':sha(changed),
        'menu_entry':hex(at),'measured_DefaultIndex_offset':8,'initial_zero_timeout_only':True,
        'initial_frame_keyscan_countdown_skipped':True,'failure_menu_original':True,'runtime_verified':False}


def scrolling_console_source(source):
    """Local RAM renderer: only actual putc bytes, writable board ABI, scanout gate."""
    begin = source.index('static void cons_putc_zone (char ch, u32 zone)')
    end = source.index('/* ---- entry points the kernel is redirected to', begin)
    replacement = r'''/* Real bytes enqueue immediately; only the separate kernel worker draws. */
static void cons_putc_zone (char ch, u32 zone)
{
  if (!zone) ((void (*)(unsigned))NIO_CONSOLE_ENQUEUE)((u8)ch);
}

__attribute__((used, section(".text.console_drain"))) void console_drain(void)
{
  volatile u32 *s = (volatile u32 *)NIO_CONSOLE_STATE;
  volatile u32 *q = (volatile u32 *)NIO_CONSOLE_QSTATE;
  u8 *cells = (u8 *)NIO_CONSOLE_CELLS;
  volatile struct vc_info *v = (volatile struct vc_info *)VINFO;
  u8 bytes[512], dirty[90];
  u32 expected = 0, lim, rows, col, line, top, n, all = 0;
  u8 *base;
  if(s[0] != 0x4e434f31u || !__atomic_compare_exchange_n(&s[1],&expected,1u,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE))return;
  base = (u8 *)fb_base();
  if(!base || v->v_depth!=32u || v->v_width!=FB_COLS || v->v_height!=FB_ROWS || v->v_rowbytes!=FB_ROWBYTES)goto release;
  lim = fb_rows(base,FB_ROWBYTES,FB_ROWS);
  if(lim>FB_ROWS)goto release;
  lim = fb_mapped_rows(base,FB_ROWBYTES,lim);
  if(lim<56u || panic_drew(base,FB_ROWBYTES,lim))goto release;
  rows = lim/28u;
  if(rows>90u)goto release;
  for(u32 i=0;i<90u;++i)dirty[i]=0;
  if(q[11]!=rows){for(u32 i=0;i<90u*90u;++i)cells[i]=0;q[8]=q[9]=q[10]=0;q[11]=rows;all=1;}
  n=((unsigned(*)(u8*,unsigned))NIO_CONSOLE_DEQUEUE)(bytes,sizeof(bytes));
  col=q[8];line=q[9];top=q[10];
  if(col>90u || line>=rows || top>=rows)goto release;
  for(u32 i=0;i<n;++i){
    u8 c=bytes[i];
    if(c=='\r')continue;
    if(c=='\n' || col>=90u){
      col=0;
      if(line+1u<rows)++line;
      else{top=(top+1u)%rows;all=1;++s[6];}
      u32 index=(top+line)%rows;
      for(u32 k=0;k<90u;++k)cells[index*90u+k]=0;
      dirty[line]=1;
      if(c=='\n'){++s[5];continue;}
    }
    if(c=='\t'){u32 next=(col+4u)&~3u;col=next<90u?next:89u;continue;}
    if(c<32u || c>126u)continue;
    cells[((top+line)%rows)*90u+col]=c;dirty[line]=1;++col;
  }
  q[8]=col;q[9]=line;q[10]=top;q[13]+=n;s[2]=col*12u;s[3]=line*28u;s[9]=lim;
  if(n || all)++q[12];
  for(u32 y=0;y<rows;++y){
    if(!all && !dirty[y])continue;
    /* Screen ownership is rechecked per row; no full-panel readback/memmove. */
    if(__atomic_load_n(&s[1],__ATOMIC_ACQUIRE)!=1u)goto release;
    u8 *text=cells+((top+y)%rows)*90u;
    for(u32 r=0;r<28u;++r){
      volatile u64 *dst=(volatile u64 *)(base+(u64)(y*28u+r)*FB_ROWBYTES);
      for(u32 x=0;x<90u;++x){
        u8 c=text[x];u64 glyph=c>=32u&&c<=126u?gFont[c-32u]:0;
        u32 gr=r/2u,bits=0;
        if(r<24u)bits=gr<6u?(u32)(glyph>>32)>>(gr*5u):(u32)glyph>>((gr-6u)*5u);
        for(u32 b=0;b<6u;++b)*dst++=b<5u&&((bits>>b)&1u)?~(u64)0:0;
      }
    }
  }
release:
  expected=1u;
  if(!__atomic_compare_exchange_n(&s[1],&expected,0u,0,__ATOMIC_RELEASE,__ATOMIC_RELAXED)&&expected==2u){
    __atomic_fetch_add(&s[8],1u,__ATOMIC_RELAXED);__atomic_store_n(&s[1],3u,__ATOMIC_RELEASE);
  }
}

'''
    source = source[:begin] + replacement + source[end:]
    # Return a row COUNT, not the index of the last row; never probe row h+1.
    old = 'if (va_mapped ((u64)base + (u64)(mid + 1) * rb - 4u))'
    if source.count(old) != 1:
        raise ValueError('Unknown console mapped-row guard')
    return source.replace(old, 'if (va_mapped ((u64)base + (u64)mid * rb - 4u))', 1)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--candidate-dir', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--unique-chip-id', type=lambda value: int(value, 0), required=True)
    parser.add_argument('--usb-startup', choices=('iokit', 'native-ufs'), default='iokit',
                        help='Local RAM-only control: keep early hook or use the proven UFS trigger only')
    parser.add_argument('--ci-sums', type=Path, default=None,
                        help='CI-published SHA256SUMS beside kernel.macho; skips the big ci-result files')
    parser.add_argument('--source', default='unknown', help='Commit the CI built from')
    parser.add_argument('--allow-no-usb', action='store_true',
                        help='Control image: kernel without the USB port, for A/B only')
    parser.add_argument('--run-number', type=int, default=0, help='CI run number for the record')
    parser.add_argument('--maximum-ram', action='store_true',
                        help='Use largest real EFI Conventional allocation, with no fixed3GiB cap')
    parser.add_argument('--owner-boot-manifest', action='store_true', required=True,
                        help='Required real SHA384 local predecessor identity; never Apple authentication')
    parser.add_argument('--gpu-addon', type=Path, default=None,
                        help='Local-only NGPUADD2 plug-in probe; never uploaded to source main')
    args = parser.parse_args()
    if not args.out.parent.is_dir() or args.out.exists():
        raise ValueError('Use a new output directory below an existing parent')
    original = (args.candidate_dir / 'kernel.macho').read_bytes()
    if args.ci_sums:
        # The artifact itself carries the CI-published SHA256SUMS. When the big
        # ci-results branch (inputs.json + candidate-audit.json) is not on disk
        # yet, that published sum is the authenticity gate, and the linkage the
        # audit would prove is re-checked here against the real kernel symbols.
        sums = {}
        for line in args.ci_sums.read_text(encoding='utf-8').splitlines():
            parts = line.split()
            if len(parts) == 2:
                sums[parts[1].lstrip('*')] = parts[0]
        expect = sums.get('kernel.macho')
        if not expect:
            raise ValueError('SHA256SUMS carries no kernel.macho entry')
        if sha(original) != expect:
            raise ValueError('kernel.macho does not match the CI SHA256SUMS')
        required = [b'NativeUfs5startEP9IOService']
        if not args.allow_no_usb:
            required += [b'_native_usb_debug_probe', b'usbDebugThread']
        for needed in required:
            if needed not in original:
                raise ValueError('kernel is missing expected symbol: ' + needed.decode())
        audit_note = 'ci %s artifact SHA256SUMS + local symbol check' % args.source
        meta = {'source': args.source, 'build_result': 'success', 'candidate_present': True,
                'ipsw_build': '20F66', 'source_xnu': '8796.101.5', 'kernel_sha256': expect,
                'run_number': args.run_number, 'audit_source': audit_note}
        audit = {'kernel': {'ufs_linkage_checked': True, 'usb_linkage_checked': True,
                            'audit_source': audit_note}}
    else:
        meta = json.loads((args.candidate_dir / 'inputs.json').read_text())
        audit = json.loads((args.candidate_dir / 'candidate-audit.json').read_text())
        if (meta['build_result'] != 'success' or not meta['candidate_present']
                or not audit['kernel'].get('ufs_linkage_checked')
                or not audit['kernel'].get('usb_linkage_checked')
                or meta['ipsw_build'] != '20F66'
                or meta['source_xnu'] != '8796.101.5' or sha(original) != meta['kernel_sha256']):
            raise ValueError('Candidate source/SHA/UFS qualification mismatch')
    for old in OLD_UUIDS:
        if old.encode() in original:
            raise ValueError('21H461 root UUID leaked into the UFS candidate: ' + old)
    baseline = (PROJECT / 'out/Mu-nio-0-raw.img').read_bytes()
    if sha(baseline) != BASELINE_SHA:
        raise ValueError('Known first 20F66 RAM baseline changed; do not guess firmware')
    size = struct.unpack_from('<I', baseline, 8)[0]
    payload = baseline[4096:4096 + size]
    insn = struct.unpack_from('<I', payload)[0]
    shim_size = ((insn >> 29) & 3) | (((insn >> 5) & 0x7ffff) << 2)
    fd_size = struct.unpack_from('<Q', payload, shim_size + 0x20)[0]
    if fd_size != 0x300000:
        raise ValueError('Unexpected NIO firmware geometry')
    fd = payload[shim_size:shim_size + fd_size]
    fd,quiet_loader = quiet_loader_firmware(fd, maximum_ram=args.maximum_ram)
    baseline_fat = load('nio_usb_fat_reader', PROJECT / 'tools/integrate-data-seed.py')
    files = baseline_fat.unpack_fat(payload[shim_size + fd_size:])
    app_name,app_data=files['unixnu.efi']
    app_data,direct_application=direct_xnu_application(app_data)
    files['unixnu.efi']=(app_name,app_data)
    trust = files['efi/unixnu/payloads/kernel.macho.trustcache'][1]
    seed = (DEVICE / 'out/ci-seed/nio-data20f66-skip.dbr').read_bytes()
    if sha(trust) != TRUST_SHA or sha(seed) != SEED_SHA:
        raise ValueError('Only the verified 20F66 trust bundle and seed are accepted')
    gpu_addon = b''
    gpu_addon_kind = None
    gpu_addon_path = 'EFI/UniXNU/Payloads/kernel.macho.gpuaddon'
    if args.gpu_addon is not None:
        gpu_addon = args.gpu_addon.read_bytes()
        gpu_addon_kind = GPU_ADDON_KINDS.get(sha(gpu_addon))
        if not gpu_addon_kind:
            raise ValueError('Local GPU addon SHA is not a qualified pinned payload')
        if (len(gpu_addon) < 24 or len(gpu_addon) > (64 << 20) or
                gpu_addon[:8] != b'NGPUADD2' or
                struct.unpack_from('<IIQ', gpu_addon, 8)[2] != len(gpu_addon)):
            raise ValueError('Local GPU addon is not a well-formed NGPUADD2 payload')
        if b'sheng-gpu-addon' not in original:
            raise ValueError('Exact kernel has no sheng-gpu-addon consumer')
    owner_probe_trust = None
    if gpu_addon:
        trust, owner_probe_trust = build_probe_owner_trust(trust, gpu_addon)
    args.out.mkdir()
    dest = args.out
    (dest / 'SILICIUM_UEFI.fd').write_bytes(fd)
    (dest / 'inputs.json').write_text(json.dumps(meta, indent=2) + '\n')

    # Recompile the existing console source, correcting its old fixed physmap
    # literals from this exact kernel's symbols. Do not copy old binary hooks.
    blob = load('nio_usb_blob_helpers', PROJECT / 'tools/patch-xnu-console-blob.py')
    segments = blob.macho_segments(original)
    names = blob.macho_symbols(original)
    source = (PROJECT / 'out/ci-repro/unixnu/scripts/xnu-panic-screen.c').read_text()
    source, count = re.subn(r'#define GVPHYS_ADDR[^\n]+',
                           '#define GVPHYS_ADDR 0x%xUL' % names['_gPhysBase'], source)
    if count != 1 or names['_gVirtBase'] != names['_gPhysBase'] + 0x10:
        raise ValueError('Unknown console physmap ABI')
    source, count = re.subn(r'#define KVA_ACTIVE_ADDR[^\n]+',
                           '#define KVA_ACTIVE_ADDR 0x%xUL' % names['_kva_active'], source)
    if count != 1:
        raise ValueError('Unknown console diagnostic source')
    console_scrolling = '_nio_console_state' in names
    if console_scrolling:
        source = scrolling_console_source(source)
    (dest / 'console.c').write_text(source)
    cave_va, cave_at, free = blob.cave(original, segments, '__PLK_TEXT_EXEC')
    zig = PROJECT / 'toolchain/zig/ziglang/zig.exe'
    font = PROJECT / 'build/uefi-umi/Silicon/Silicium/SiliciumPkg/Library/FrameBufferSerialPortLib'
    definitions = ['-D%s=0x%xUL' % (macro, names[name])
                   for macro, name in blob.DEFINES if name in names]
    if console_scrolling:
        state_at = blob.file_offset(segments, names['_nio_console_state'])
        if struct.unpack_from('<16I', original, state_at) != (0x4e434f31,) + (0,) * 15:
            raise ValueError('Console ABI1 requires actual initialized board state')
        definitions.append('-DNIO_CONSOLE_STATE=0x%xUL' % names['_nio_console_state'])
        for macro,name in (('NIO_CONSOLE_ENQUEUE','_nio_console_enqueue'),('NIO_CONSOLE_DEQUEUE','_nio_console_dequeue'),
                           ('NIO_CONSOLE_QSTATE','_nio_console_qstate'),('NIO_CONSOLE_CELLS','_nio_console_cells')):
            if name not in names:raise ValueError('Actual asynchronous console provider missing:'+name)
            definitions.append('-D%s=0x%xUL' % (macro,names[name]))
    run([zig, 'cc', '-target', 'aarch64-freestanding', '-ffreestanding', '-fno-builtin',
         '-fno-stack-protector', '-fno-sanitize=all', '-mgeneral-regs-only', '-fno-pic',
         '-mcmodel=tiny', '-ffunction-sections', '-fdata-sections', '-Oz',
         '-DNO_TOUCH_BRIDGE', '-DNO_FB_CHANNEL', '-I', font, *definitions,
         '-c', dest / 'console.c', '-o', dest / 'console.o'])
    script = ('SECTIONS { . = 0x%x; .text : { KEEP(*(.text.a_entry)) '
              'KEEP(*(.text.a_common)) KEEP(*(.text.console_putc)) KEEP(*(.text.console_drain)) '
              '*(.text*) *(.rodata*) } /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) } }\n') % cave_va
    (dest / 'console.ld').write_text(script)
    run([zig, 'ld.lld', '-T', dest / 'console.ld', '--gc-sections', '-e', 'panic_screen',
         dest / 'console.o', '-o', dest / 'console.elf'])
    code, address = blob.elf_text(dest / 'console.elf')
    entry = blob.elf_symbols(dest / 'console.elf')
    if address != cave_va or len(code) > free:
        raise ValueError('Console blob does not fit verified executable padding')
    for name, va, offset, length in blob.elf_sections(dest / 'console.elf'):
        if name in ('.data', '.bss', '.got') and length:
            raise ValueError('Diagnostic blob must have no writable globals')
    modified = bytearray(original)
    if any(modified[cave_at:cave_at + len(code)]):
        raise ValueError('Console cave is not empty')
    modified[cave_at:cave_at + len(code)] = code
    sites = []
    if console_scrolling:
        at=blob.file_offset(segments,names['_nio_console_renderer'])
        if struct.unpack_from('<Q',original,at)[0]:raise ValueError('Async renderer pointer already initialized')
        struct.pack_into('<Q',modified,at,entry['console_drain'])
        sites.append({'symbol':'_nio_console_renderer','fileoff':at,'before':'0','target':hex(entry['console_drain'])})
    for name, target in (('_panic', 'panic_screen'), ('_panic_trap_to_debugger', 'panic_screen_common')):
        at = blob.file_offset(segments, names[name])
        before = bytes(modified[at:at + 4])
        struct.pack_into('<I', modified, at, blob.b_only(names[name], entry[target]))
        sites.append({'symbol': name, 'fileoff': at, 'before': before.hex(), 'target': hex(entry[target])})
    for index in (0, 1):
        at = blob.file_offset(segments, names['_cons_ops']) + index * 16
        previous = struct.unpack_from('<Q', modified, at)[0]
        if not 0xfffffff000000000 <= previous < 0xffffffff00000000:
            raise ValueError('Invalid existing console function pointer')
        struct.pack_into('<Q', modified, at, entry['console_putc'])
        sites.append({'symbol': 'cons_ops[%d].putc' % index, 'fileoff': at, 'before': hex(previous),
                      'target': hex(entry['console_putc'])})
    startup_control = None
    if args.usb_startup == 'native-ufs':
        # Single-variable RAM experiment, pinned to the already SHA-verified run29.
        # Skip only the extra InitIOKit trigger; leave the original UFS call intact.
        expected = 'b7cf0c356ef9c4dde2b46575aa7708ce9ee19b9d42eefc528dd1be3764353bf7'
        if sha(original) != expected:
            raise ValueError('NativeUfs-only control is qualified for run29 only')
        init_va = names['_InitIOKit']
        site_va = init_va + 0xc0
        target_va = init_va + 0xd8
        site_at = blob.file_offset(segments, site_va)
        before = bytes(modified[site_at:site_at + 4])
        if before != bytes.fromhex('c80000b4'):
            raise ValueError('InitIOKit USB guard differs from disassembled run29')
        call_va = names['__ZN9NativeUfs5startEP9IOService'] + 0x18
        call_at = blob.file_offset(segments, call_va)
        ufs_call = struct.unpack_from('<I', original, call_at)[0]
        if ufs_call != (blob.b_only(call_va, names['_native_usb_debug_probe']) | 0x80000000):
            raise ValueError('Verified NativeUfs USB call missing')
        struct.pack_into('<I', modified, site_at, blob.b_only(site_va, target_va))
        startup_control = {'mode': 'native-ufs-only', 'site': hex(site_va),
                           'target': hex(target_va), 'before': before.hex(),
                           'after': bytes(modified[site_at:site_at + 4]).hex(),
                           'native_ufs_call': hex(call_va), 'runtime_verified': False}
        sites.append({'symbol': 'InitIOKit USB guard RAM control', 'fileoff': site_at,
                      'before': before.hex(), 'target': hex(target_va)})
        print('RAM-only USB trigger control:', json.dumps(startup_control), flush=True)
    kernel = bytes(modified)
    if len(kernel) != len(original):
        raise ValueError('Console patch changed kernel length')
    gpu_addon_provider = None
    if gpu_addon:
        kernel, gpu_addon_provider = patch_local_gpu_addon_kernel(
            bytearray(kernel), gpu_addon, dest)
        kernel = bytes(kernel)
    (dest / 'kernel-console.macho').write_bytes(kernel)

    sys.path.insert(0, str(DEVICE / 'scripts'))
    from nio_adt import build_tree, apply_platform, decode, load_hardware
    adt_cli = load('nio_usb_adt_profile', DEVICE / 'scripts/make-nio-adt.py')
    hardware = load_hardware()
    # The old3GiB allocation is retained only for an explicit baseline. The
    # maximum control is capped by this handset's observed8GiB DRAM variant;
    # the rebuilt loader measures and allocates only real EFI Conventional RAM.
    if args.maximum_ram:
        import copy
        hardware = copy.deepcopy(hardware)
        meminfo = (PROJECT / 'nio-dump/meminfo.txt').read_text()
        observed = re.search(r'^MemTotal:\s+(\d+) kB$', meminfo, re.M)
        if (not observed or not 7 * 1024 * 1024 <= int(observed[1]) < 8 * 1024 * 1024 or
                hardware['memory_banks'][0]['base'] != 0x80000000 or len(hardware['memory_banks']) != 1):
            raise ValueError('Maximum RAM requires the measured NIO8GiB variant and known DRAM base')
        hardware['memory_banks'][0]['size'] = 0x200000000
    window_request = 0x200000000 if args.maximum_ram else 0xc0000000
    tree = build_tree(hardware, dram_size=sum(bank['size'] for bank in hardware['memory_banks']),
                      cpu_regs=tuple(cpu['affinity'] for cpu in hardware['cpus']),
                      owned_memory_size=window_request, unique_chip_id=args.unique_chip_id,
                      chip_id=hardware['platform_chip_id'], root_match_volume_uuid=OS_UUID,
                      packed_data_ramdisk=True, trust_cache=True,
                      gpu_addon=bool(gpu_addon))
    platform, _ = adt_cli.load_platform(None)
    apply_platform(tree, platform)
    adt = tree.encode()
    back = decode(adt)
    if back.encode() != adt or back.properties['model'] != b'iPhone10,3\0':
        raise ValueError('Not the new phone ADT')
    root_match = back.at('/chosen').properties.get('root-matching')
    if not root_match or OS_UUID.encode() not in root_match:
        raise ValueError('ADT root-matching must name the measured 20F66 OS volume')
    if any(old.encode() in root_match for old in OLD_UUIDS):
        raise ValueError('21H461 root UUID leaked into ADT root-matching')
    has_addon_placeholder = 'GpuAddon' in back.at('/chosen/memory-map').properties
    if has_addon_placeholder != bool(gpu_addon):
        raise ValueError('GPU addon payload and ADT GpuAddon placeholder disagree')
    if back.at('/chosen/asmb').properties != {'lp-smb0': struct.pack('<I', 1),
                                              'lp-smb1': struct.pack('<I', 1)}:
        raise ValueError('Actual RAM handoff lost the explicit local-owner Image4 policy')
    menu = '''version = 1
[boot]
timeout = 0
default = "xnu"
[ui]
console = "none"
logo = false
title = "NIO iOS16.5 / 20F66 / UFS root bring-up"
[[entry]]
id = "xnu"
title = "XNU8796 UFS kernel run %s"
type = "xnu"
path = "Payloads/kernel.macho"
initrd = "Payloads/scratch-data.img"
args = "native-ufs-root=1 j716f-usb=1 sheng-data-persist=0 sheng-smp=1 armcpu-self-ipi=1 armcpu-spi-ipi=1 nio-root-lba=58840832 -apfs_shared_datavolume amfi_get_out_of_my_way=1 wdt=-1 offline-mobile-graphics-load=1 offline-legacy-register=1 offline-legacy-phase=4 offline-legacy-gop=1 offline-legacy-unit-scale=2 offline-legacy-pm=1 offline-legacy-validate=1 offline-legacy-transfer=1 offline-legacy-cpu-present=1 alioth-bt=1 jw=1 owner-staged-apps=1 sheng-vsync=90 sheng-cpufreq=1 nio-fb-bgra=1 nio-zh-cn=1 dpu-scanout=2 sheng-dpu-scanout=2 sheng-lite=1 sheng-disable-watchdogd=1"
''' % meta['run_number']
    if gpu_addon:
        # Local-only GPU control, never part of the reviewed board arguments:
        # sheng-gpu-addon=1 selects the local addon provider, and sheng-fb-gpu=1
        # makes the GOP presenter offer each finished frame to the GPU hand-off
        # instead of copying it on the CPU. Without the second one the presenter
        # is never created, so every offer is declined and gpu_offers stays 0.
        # sheng-fb-gpu=1 is opt-in: it makes the presenter hand frames to the
        # GPU scanout client. A client that cannot complete a frame loses it
        # under early-retire, so this must never be the default recovery path.
        scanout = os.environ.get('NIO_GPU_SCANOUT') == '1'
        extra = 'sheng-gpu-addon=1' + (' sheng-fb-gpu=1' if scanout else '')
        menu = menu.replace('sheng-disable-watchdogd=1"', 'sheng-disable-watchdogd=1 ' + extra + '"')
    cfg = tomllib.loads(menu)
    if cfg['boot']!={'timeout':0,'default':'xnu'} or cfg['ui']['console']!='none' or cfg['ui']['logo'] is not False:
        raise ValueError('Actual handoff must boot XNU directly without normal UI/countdown')
    reviewed = tomllib.loads((DEVICE / 'board.toml').read_text())['payload']['kernel_args']
    local_args = cfg['entry'][0]['args'].split()
    scanout = os.environ.get('NIO_GPU_SCANOUT') == '1'
    extra = ['sheng-gpu-addon=1'] + (['sheng-fb-gpu=1'] if scanout else [])
    expected_args = reviewed + (extra if gpu_addon else [])
    if local_args != expected_args:
        raise ValueError('Local menu differs from the reviewed source boot arguments')
    bootargs_contract = validate_local_bootargs(cfg['entry'][0]['args'], original)
    (dest / 'bootargs-contract.json').write_text(json.dumps(bootargs_contract, indent=2) + '\n')
    if any(value in cfg['entry'][0]['args'] for value in ('data-reset', 'persist=2', 'nio-gpu')):
        raise ValueError('Unexpected hardware/persistent-write boot argument')
    for required in ('native-ufs-root=1', 'nio-root-lba=58840832'):
        if required not in cfg['entry'][0]['args']:
            raise ValueError('UFS root argument missing from menu: ' + required)
    owner_record = None
    if args.owner_boot_manifest:
        # Bind the actual already-verified local payload. The known live root
        # header was read independently; no block-device write occurs here.
        with (PROJECT / 'out/userdata/userdata-root-20F66-20261130.img').open('rb') as stream:
            root_header = stream.read(4096)
        manifest_inputs = {files[key][0]: files[key][1]
                           for key in ('unixnu.efi', 'niohello.efi', 'payload.txt')}
        manifest_inputs.update({'SILICIUM_UEFI.fd': fd, 'EFI/UniXNU/unixnu.toml': menu.encode(),
                                'EFI/UniXNU/Payloads/kernel.macho': kernel,
                                'EFI/UniXNU/Payloads/kernel.macho.adt.manifest-free': adt,
                                'EFI/UniXNU/Payloads/kernel.macho.trustcache': trust,
                                'EFI/UniXNU/Payloads/scratch-data.img': seed,
                                'root-container-header.bin': root_header})
        extra_manifest_inputs = ()
        if gpu_addon:
            manifest_inputs[gpu_addon_path] = gpu_addon
            extra_manifest_inputs = (gpu_addon_path,)
        canonical, digest = attach_owner_boot_manifest(tree, manifest_inputs,
            source=meta['source'], kernel_sha256=sha(original), unique_chip_id=args.unique_chip_id,
            extra_inputs=extra_manifest_inputs)
        (dest / 'owner-boot-manifest.json').write_bytes(canonical)
        (dest / 'kernel.macho.adt.manifest-free').write_bytes(adt)
        (dest / 'root-container-header.bin').write_bytes(root_header)
        adt = tree.encode()
        back = decode(adt)
        if (back.encode() != adt or back.at('/chosen').properties['boot-manifest-hash'] !=
                hashlib.sha384((dest / 'owner-boot-manifest.json').read_bytes()).digest()):
            raise ValueError('Actual packed ADT lost its real local predecessor manifest hash')
        owner_record = {'domain': 'NIO.LocalOwner.BootHandoff.v1',
                        'algorithm': 'sha2-384', 'digest': digest.hex(),
                        'manifest_file': 'owner-boot-manifest.json',
                        'apple_authenticated': False, 'runtime_verified': False}
    (dest / 'kernel.macho.adt').write_bytes(adt)
    (dest / 'unixnu.toml').write_text(menu)
    selected = [(files[key][0], files[key][1]) for key in ('unixnu.efi', 'niohello.efi', 'payload.txt')]
    selected += [('EFI/UniXNU/unixnu.toml', menu.encode()),
                 ('EFI/UniXNU/Payloads/kernel.macho', kernel),
                 ('EFI/UniXNU/Payloads/kernel.macho.adt', adt),
                 ('EFI/UniXNU/Payloads/kernel.macho.trustcache', trust),
                 ('EFI/UniXNU/Payloads/scratch-data.img', seed)]
    if gpu_addon:
        selected.append((gpu_addon_path, gpu_addon))
    fat = load('nio_usb_mkfat', PROJECT / 'tools/mkfat.py')
    sectors, spc, fat32, fatsz = fat.auto_size(selected)
    if not fat32:
        raise ValueError('Expected real FAT32 payload')
    volume, _ = fat.build(selected, 'PAYLOADVOL', sectors, spc, fat32, fatsz)
    extracted = baseline_fat.unpack_fat(volume)
    if len(extracted) != len(selected) or any(extracted[path.lower()][1] != content for path, content in selected):
        raise ValueError('Isolated FAT readback mismatch')
    (dest / 'payload.fat').write_bytes(volume)
    boot_shim_source = PROJECT / 'build/uefi-umi/BootShim/BootShim.S'
    boot_shim_defs = []
    gpu_addon_handoff = None
    if gpu_addon:
        gpu_addon_handoff = {
            'mode': gpu_addon_provider['mode'], 'boot_shim_addon_copy': False,
            'payload_va': gpu_addon_provider['payload_va'],
            'bytes': len(gpu_addon), 'runtime_verified': False}
    run([zig, 'cc', '-target', 'aarch64-freestanding', '-c',
         boot_shim_source, '-o', dest / 'BootShim.o',
         '-DREQUIRES_KERNEL_HEADER=1', '-DFD_BASE=0x9fc00000', '-DFD_SIZE=0x300000',
         '-DVOL_BASE=0xa4000000', '-DVOL_SIZE=%d' % len(volume), '-DPAINT_FB=0',
         *boot_shim_defs])
    shim, address = blob.elf_text(dest / 'BootShim.o')
    if address != 0:
        raise ValueError('Unexpected relocatable BootShim origin')
    (dest / 'BootShim.bin').write_bytes(shim)
    print(run([sys.executable, PROJECT / 'tools/muimage.py', '--shim', dest / 'BootShim.bin',
               '--fd', dest / 'SILICIUM_UEFI.fd', '--bakevol', dest / 'payload.fat',
               '--out-dir', dest, '--name', 'NIO-ios165-ufs']), flush=True)
    image = dest / 'NIO-ios165-ufs-raw.img'
    print(run([sys.executable, PROJECT / 'tools/verify_bootimg.py', image]), flush=True)
    raw = image.read_bytes()
    length = struct.unpack_from('<I', raw, 8)[0]
    if raw[4096:4096 + length] != shim + fd + volume:
        raise ValueError('Final boot image payload differs from exact inputs')
    report = {'ci': meta, 'ci_kernel_sha256': sha(original), 'console_kernel_sha256': sha(kernel),
              'image_sha256': sha(raw), 'image_bytes': len(raw), 'fd_sha256': sha(fd),
              'adt_sha256': sha(adt), 'trust_sha256': sha(trust), 'seed_encoded_sha256': sha(seed),
              'console_source_sha256': sha(source.encode()), 'console_cave': hex(cave_va),
              'console_blob_bytes': len(code), 'patched_sites': sites,
              'quiet_loader': quiet_loader, 'direct_xnu_application': direct_application,
              'console_scrolling': console_scrolling,
              'console_async': True,
              'console_handoff': 'board ABI1 nonblocking text-writer/drain/graphics gate' if console_scrolling else 'legacy',
              'console_runtime_verified': False,
              'unique_chip_id': hex(args.unique_chip_id), 'cluster_types': 'EEEEPPPP',
              'diagnostic_owned_window_bytes': None if args.maximum_ram else window_request,
              'owned_window_max_request_bytes': window_request,
              'memory_policy': 'largest-real-EFI-Conventional-window' if args.maximum_ram else 'legacy3GiB-baseline',
              'declared_dram_bytes': sum(bank['size'] for bank in hardware['memory_banks']),
              'full_ram_verified': False,
              'root_match_volume_uuid': OS_UUID, 'systemos_volume_uuid': SYSTEMOS_UUID,
              'ufs_root_bringup_image': True, 'runtime_ufs_verified': False,
              'runtime_usb_verified': False, 'phone_changed': False, 'partition_write': False,
              'usb_startup_control': startup_control, 'owner_boot_manifest': owner_record,
              'owner_probe_trust': owner_probe_trust,
              'gpu_addon_sha256': sha(gpu_addon) if gpu_addon else None,
              'gpu_addon_kind': gpu_addon_kind,
              'gpu_addon_provider': gpu_addon_provider,
              'gpu_addon_handoff': gpu_addon_handoff,
              'bootargs_contract': bootargs_contract,
              'created': datetime.now().astimezone().isoformat()}
    (dest / 'ram-identity.json').write_text(json.dumps(report, indent=2) + '\n')
    if sha((PROJECT / 'out/Mu-nio-0-raw.img').read_bytes()) != BASELINE_SHA:
        raise ValueError('Baseline changed concurrently; do not boot')
    print('PASS isolated UFS root-bring-up RAM image:', image, sha(raw), flush=True)


if __name__ == '__main__':
    main()
