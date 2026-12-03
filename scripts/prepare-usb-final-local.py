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


def sha(data):
    return hashlib.sha256(data).hexdigest()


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


def attach_owner_boot_manifest(tree, inputs, *, source, kernel_sha256, unique_chip_id):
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
    parser.add_argument('--owner-boot-manifest', action='store_true',
                        help='Attach a real SHA384 local predecessor recipe identity; never Apple authentication')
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
    baseline_fat = load('nio_usb_fat_reader', PROJECT / 'tools/integrate-data-seed.py')
    files = baseline_fat.unpack_fat(payload[shim_size + fd_size:])
    trust = files['efi/unixnu/payloads/kernel.macho.trustcache'][1]
    seed = (DEVICE / 'out/ci-seed/nio-data20f66-skip.dbr').read_bytes()
    if sha(trust) != TRUST_SHA or sha(seed) != SEED_SHA:
        raise ValueError('Only the verified 20F66 trust bundle and seed are accepted')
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
    (dest / 'console.c').write_text(source)
    cave_va, cave_at, free = blob.cave(original, segments, '__PLK_TEXT_EXEC')
    zig = PROJECT / 'toolchain/zig/ziglang/zig.exe'
    font = PROJECT / 'build/uefi-umi/Silicon/Silicium/SiliciumPkg/Library/FrameBufferSerialPortLib'
    definitions = ['-D%s=0x%xUL' % (macro, names[name])
                   for macro, name in blob.DEFINES if name in names]
    run([zig, 'cc', '-target', 'aarch64-freestanding', '-ffreestanding', '-fno-builtin',
         '-fno-stack-protector', '-fno-sanitize=all', '-mgeneral-regs-only', '-fno-pic',
         '-mcmodel=tiny', '-ffunction-sections', '-fdata-sections', '-Oz',
         '-DNO_TOUCH_BRIDGE', '-DNO_FB_CHANNEL', '-I', font, *definitions,
         '-c', dest / 'console.c', '-o', dest / 'console.o'])
    script = ('SECTIONS { . = 0x%x; .text : { KEEP(*(.text.a_entry)) '
              'KEEP(*(.text.a_common)) KEEP(*(.text.console_putc)) '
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
    (dest / 'kernel-console.macho').write_bytes(kernel)

    sys.path.insert(0, str(DEVICE / 'scripts'))
    from nio_adt import build_tree, apply_platform, decode, load_hardware
    adt_cli = load('nio_usb_adt_profile', DEVICE / 'scripts/make-nio-adt.py')
    hardware = load_hardware()
    # This explicit window matches the earlier RAM bring-up allocation. It is
    # recorded as diagnostics only, never a claim that full RAM is delivered.
    tree = build_tree(hardware, dram_size=sum(bank['size'] for bank in hardware['memory_banks']),
                      cpu_regs=tuple(cpu['affinity'] for cpu in hardware['cpus']),
                      owned_memory_size=0xc0000000, unique_chip_id=args.unique_chip_id,
                      chip_id=hardware['platform_chip_id'], root_match_volume_uuid=OS_UUID,
                      packed_data_ramdisk=True, trust_cache=True)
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
    if 'GpuAddon' in back.at('/chosen/memory-map').properties:
        raise ValueError('UFS bring-up must not carry the unqualified GPU addon')
    if back.at('/chosen/asmb').properties != {'lp-smb0': struct.pack('<I', 1),
                                              'lp-smb1': struct.pack('<I', 1)}:
        raise ValueError('Actual RAM handoff lost the explicit local-owner Image4 policy')
    menu = '''version = 1
[boot]
timeout = 0
default = "xnu"
[ui]
title = "NIO iOS16.5 / 20F66 / UFS root bring-up"
[[entry]]
id = "xnu"
title = "XNU8796 UFS kernel run %s"
type = "xnu"
path = "Payloads/kernel.macho"
initrd = "Payloads/scratch-data.img"
args = "keepsyms=1 -v vm_compressor=2 kt_fixed_zones=120 native-ufs-root=1 j716f-usb=1 native-ufs-allow-unverified=1 root-unverified=1 sheng-data-persist=0 j716f-skip-setup=1 sheng-smp=1 armcpu-self-ipi=1 armcpu-spi-ipi=1 nio-root-lba=58840832 native-ufs-stream=0xe0 native-ufs-stream2=0x4e0 offline-apfs-load=1 -apfs_shared_datavolume panic_on_crash_disabled=1 amfi_get_out_of_my_way=1 amfi_allow_any_signature=1 nio_skip_security_extensions=1 unentitled_ios_sim_launch=1 ignition_level=1 sheng-disable-watchdogd=1 wdt=-1 offline-mobile-graphics-load=1 offline-legacy-register=1 offline-legacy-phase=4 offline-legacy-gop=1 offline-legacy-unit-scale=2 offline-legacy-pm=1 offline-legacy-validate=1 offline-legacy-transfer=1 offline-legacy-cpu-present=1 offline-key-events=1 aks=1 offline-hid-input=1 sheng-vsync=60 sheng-vsync-fixed=1 nio-zh-cn=1 usb-hud=1"
''' % meta['run_number']
    cfg = tomllib.loads(menu)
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
        canonical, digest = attach_owner_boot_manifest(tree, manifest_inputs,
            source=meta['source'], kernel_sha256=sha(original), unique_chip_id=args.unique_chip_id)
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
    fat = load('nio_usb_mkfat', PROJECT / 'tools/mkfat.py')
    sectors, spc, fat32, fatsz = fat.auto_size(selected)
    if not fat32:
        raise ValueError('Expected real FAT32 payload')
    volume, _ = fat.build(selected, 'PAYLOADVOL', sectors, spc, fat32, fatsz)
    extracted = baseline_fat.unpack_fat(volume)
    if len(extracted) != len(selected) or any(extracted[path.lower()][1] != content for path, content in selected):
        raise ValueError('Isolated FAT readback mismatch')
    (dest / 'payload.fat').write_bytes(volume)
    run([zig, 'cc', '-target', 'aarch64-freestanding', '-c',
         PROJECT / 'build/uefi-umi/BootShim/BootShim.S', '-o', dest / 'BootShim.o',
         '-DREQUIRES_KERNEL_HEADER=1', '-DFD_BASE=0x9fc00000', '-DFD_SIZE=0x300000',
         '-DVOL_BASE=0xa4000000', '-DVOL_SIZE=%d' % len(volume), '-DPAINT_FB=1'])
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
              'unique_chip_id': hex(args.unique_chip_id), 'cluster_types': 'EEEEPPPP',
              'diagnostic_owned_window_bytes': 0xc0000000, 'full_ram_verified': False,
              'root_match_volume_uuid': OS_UUID, 'systemos_volume_uuid': SYSTEMOS_UUID,
              'ufs_root_bringup_image': True, 'runtime_ufs_verified': False,
              'runtime_usb_verified': False, 'phone_changed': False, 'partition_write': False,
              'usb_startup_control': startup_control, 'owner_boot_manifest': owner_record,
              'created': datetime.now().astimezone().isoformat()}
    (dest / 'ram-identity.json').write_text(json.dumps(report, indent=2) + '\n')
    if sha((PROJECT / 'out/Mu-nio-0-raw.img').read_bytes()) != BASELINE_SHA:
        raise ValueError('Baseline changed concurrently; do not boot')
    print('PASS isolated UFS root-bring-up RAM image:', image, sha(raw), flush=True)


if __name__ == '__main__':
    main()
