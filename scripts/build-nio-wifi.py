#!/usr/bin/env python3
"""Build the QCA6390 wireless *hardware probe* for TB-J716F on iOS 16.5.

Diagnostic note: on-device wcn.wifi.fw reaches Stage 4; the in-kernel DMA
arena fallback (32/16/8 MiB) is required because NIO cannot source an external
outside-memory carveout like upstream J716F.

Phase 1 (this script): compile the official J716F wireless probe subset
(J716fWcnProbe.cpp + MHI/QRTR + firmware stubs) into a standalone archive.
Real QCA6390 firmware (amss20/m3/bdwlan) is embedded via .incbin from
vendored NIO modem firmware; the probe runs PCIe0 link training, endpoint
discovery (17cb:1101) and firmware/MHI download via CDC `wcn.wifi`.
The ath11k network stack (en0) is still stubbed in this phase.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

TREE = Path(__file__).resolve().parents[1]
# The kernel tree only stages a whitelist of board sources. The wireless probe
# is read directly from the device repo (like ButtonProbe.cpp in build-nio-gop),
# while the archive is published into the tree build dir for the kernel link.
DEVICE = Path(os.environ.get('UNIXNU_DEVICE', str(TREE))).resolve()
WIRELESS = DEVICE / 'package' / 'wireless'
# Proprietary QCA6390 firmware is materialized from vendored base64 in CI
# (device/vendor/NioWifiFirmware/qca6390/*.b64), never committed as binary.
WIFIFW = DEVICE / 'vendor' / 'NioWifiFirmware' / 'qca6390'
OUT = TREE / 'build' / 'nio-wifi'
OUT.mkdir(parents=True, exist_ok=True)


def need(value, message):
    if not value:
        raise SystemExit('build-nio-wifi: ' + message)


def load_record(rel):
    p = TREE / 'build' / 'xnu' / 'ios-obj' / 'DEVELOPMENT_ARM64_BCM2837' / rel
    need(p.is_file(), f'missing XNU compile record: {p}')
    return json.loads(p.read_text(encoding='utf-8').strip().rstrip(','))


def find_c_record():
    base = TREE / 'build' / 'xnu' / 'ios-obj' / 'DEVELOPMENT_ARM64_BCM2837'
    for rel in ('osfmk/DEVELOPMENT/startup.o.json', 'bsd/DEVELOPMENT/bsd_init.o.json'):
        cand = base / rel
        if cand.is_file():
            return json.loads(cand.read_text(encoding='utf-8').strip().rstrip(','))
    osfmk_dir = base / 'osfmk' / 'DEVELOPMENT'
    if osfmk_dir.is_dir():
        for cand in sorted(osfmk_dir.glob('*.o.json')):
            if not cand.name.endswith('.cpo.json'):
                return json.loads(cand.read_text(encoding='utf-8').strip().rstrip(','))
    return None


def compile_from_record(record, source, obj, extra_inc, allow_warnings=True):
    """Compile source with an XNU compile record, swapping file/-o and include dirs."""
    args = record['arguments']
    cmd = []
    i = 0
    while i < len(args):
        value = args[i]
        if value == record['file']:
            cmd.append(str(source))
        elif value == '-o':
            cmd += ['-o', str(obj)]
            i += 1
        elif value in ('-MF', '-MT', '-MQ', '-MJ'):
            i += 1
        elif value == '-Xclang' and i + 1 < len(args) and args[i + 1].startswith('-W'):
            i += 1
        elif value in ('-MD', '-MMD', '-MP'):
            pass
        elif value.startswith('-W'):
            pass
        else:
            cmd.append(value)
        i += 1
    for inc in extra_inc:
        cmd += ['-I', str(inc)]
    if allow_warnings:
        cmd += ['-Wno-error', '-w']
    result = subprocess.run(cmd, cwd=record['directory'], capture_output=True, text=True)
    (OUT / (source.stem + '.compile.log')).write_text(result.stdout + result.stderr)
    need(result.returncode == 0, f'compile failed for {source.name}:\n' + (result.stdout + result.stderr)[-8000:])
    return obj


def cxx_cmd_from_record(record, source, dest, extra_inc):
    """Build a C++ compile command from an XNU .cpo compile record, swapping
    file/-o and forcing -S when the caller wants assembly output."""
    args = record['arguments']
    cmd = []
    i = 0
    while i < len(args):
        value = args[i]
        if value == record['file']:
            cmd.append(str(source))
        elif value == '-o':
            cmd += ['-o', str(dest)]
            i += 1
        elif value in ('-MF', '-MT', '-MQ', '-MJ'):
            i += 1
        elif value == '-Xclang' and i + 1 < len(args) and args[i + 1].startswith('-W'):
            i += 1
        elif value in ('-MD', '-MMD', '-MP'):
            pass
        elif value.startswith('-W'):
            pass
        else:
            cmd.append(value)
        i += 1
    for inc in extra_inc:
        cmd += ['-I', str(inc)]
    cmd += ['-Wno-error', '-w']
    return cmd


def compile_late_from_record(record, source, obj, extra_inc):
    """Compile a C++ TU with late-init staging: remove the __mod_init_func
    section and globalize __GLOBAL__sub_I_<file> so OSMetaClass constructors
    run only when the code is explicitly activated, never at kmod load.

    This is the exact pattern proven by J716F's build-j716f-display-keystore.py
    for J716fWifiNet.cpp. Without it, OSDefineMetaClassAndStructors registers
    metaclasses twice and panics the kernel (NIO run198/199 lesson)."""
    sym = '__GLOBAL__sub_I_' + source.name
    raw_s = OUT / (source.stem + '.late-raw.s')
    late_s = OUT / (source.stem + '.late.s')
    cmd = cxx_cmd_from_record(record, source, raw_s, extra_inc)
    cmd = ['-S' if a == '-c' else a for a in cmd]
    result = subprocess.run(cmd, cwd=record['directory'], capture_output=True, text=True)
    need(result.returncode == 0, f'-S failed for {source.name}:\n' + (result.stdout + result.stderr)[-8000:])
    lines = raw_s.read_text(encoding='utf-8', errors='replace').splitlines()
    out_lines = []
    in_mod_init = False
    removed_refs = 0
    globalized = 0
    for line in lines:
        stripped = line.strip()
        if stripped.startswith('.section') and '__mod_init_func' in stripped:
            in_mod_init = True
            continue
        if in_mod_init:
            if stripped.startswith(('.section', '.subsections_via_symbols', '.text', '.data', '.const')):
                in_mod_init = False
            else:
                if sym in stripped:
                    removed_refs += 1
                continue
        if stripped.startswith(f'{sym}:'):
            out_lines.append(f'\t.globl\t{sym}')
            globalized += 1
        out_lines.append(line)
    need(removed_refs >= 1 and globalized == 1,
         f'late-init staging failed for {source.name}: removed_refs={removed_refs} globalized={globalized}')
    late_s.write_text('\n'.join(out_lines) + '\n', encoding='utf-8')
    # Reassemble with a clean assembler command. Do NOT reuse the C++ compile
    # record here: it carries -x c++ / -std= flags that make clang parse the
    # .s as C++ (run211: ';DEBUG_VALUE:' -> 'unknown type name' x10000).
    sys.path.insert(0, str(TREE / 'kits' / 'XnuPrelink'))
    from kernel_target import TRIPLE
    asm_cmd = ['xcrun', 'clang', '-target', TRIPLE, '-Wno-incompatible-sysroot',
               '-c', str(late_s), '-o', str(obj)]
    result = subprocess.run(asm_cmd, cwd=record['directory'], capture_output=True, text=True)
    (OUT / (source.stem + '.late.log')).write_text(result.stdout + result.stderr)
    need(result.returncode == 0, f'late assemble failed for {source.name}:\n' + (result.stdout + result.stderr)[-8000:])
    return obj


def emit_firmware_asm():
    """Emit .incbin assembly embedding the real QCA6390 WiFi firmware blobs."""
    sys.path.insert(0, str(TREE / 'kits' / 'XnuPrelink'))
    from kernel_target import TRIPLE
    src = OUT / 'NioWcnWifiFirmware.S'
    obj = OUT / 'NioWcnWifiFirmware.o'
    blobs = [
        ('_j716f_wcn_wifi_amss_fw', 'amss20.bin', 524288, 0x800000),
        ('_j716f_wcn_wifi_m3_fw', 'm3.bin', 4096, 0x100000),
        ('_j716f_wcn_wifi_bdf_fw', 'bdwlan.elf.nio.epa', 4096, 0x40000),
    ]
    lines = ['/* QCA6390 WiFi firmware, embedded from vendored NIO modem firmware. */',
             '.section __DATA_CONST,__const']
    sizes = {}
    for sym, name, lo, hi in blobs:
        path = WIFIFW / name
        need(path.is_file(), f'QCA6390 firmware missing: {path} (CI must materialize vendored .b64)')
        raw = path.read_bytes()
        need(lo <= len(raw) <= hi, f'QCA6390 firmware bad size: {name} {len(raw)}')
        need(raw[:4] == b'\x7fELF', f'QCA6390 firmware not ELF: {name}')
        sizes[sym] = len(raw)
        lines += [f'.globl {sym}', '.p2align 4', f'{sym}:',
                  f'.incbin "{path}"', f'.globl {sym}_size', '.p2align 2',
                  f'{sym}_size:', f'.long {len(raw)}']
    src.write_text('\n'.join(lines) + '\n', encoding='utf-8')
    subprocess.run(['xcrun', 'clang', '-target', TRIPLE, '-Wno-incompatible-sysroot',
                    '-c', str(src), '-o', str(obj)], check=True)
    return obj, sizes


def emit_firmware_stub():
    """Zero-size stubs for the QCA6390 WiFi/BT firmware blobs."""
    src = OUT / 'NioWcnFirmwareStub.c'
    src.write_text(
        '/* build-nio-wifi: BT/DMA/network stubs. WiFi firmware comes from .incbin asm. */\n'
        '#include <stdint.h>\n'
        '#include <stdbool.h>\n'
        'const uint8_t j716f_wcn_bt_tlv_fw[16] __attribute__((aligned(16))) = {0};\n'
        'const uint32_t j716f_wcn_bt_tlv_fw_size = 0u;\n'
        'const uint8_t j716f_wcn_bt_nvm_fw[16] __attribute__((aligned(16))) = {0};\n'
        'const uint32_t j716f_wcn_bt_nvm_fw_size = 0u;\n'
        '/* Probe-only stubs: no BT service, DMA arena or ath11k network stack. */\n'
        'volatile uint32_t qbt_transport_activity[4] = {0};\n'
        'volatile uint64_t qbt_transport_kicks[2] = {0};\n'
        'int qbt_transport_init(const void *ops) { (void)ops; return -1; }\n'
        'void qbt_transport_boot_result(int e, const char *f, uint32_t b) {(void)e;(void)f;(void)b;}\n'
        'void qbt_transport_power_result(bool on, int e, const char *f, uint32_t b) {(void)on;(void)e;(void)f;(void)b;}\n'
        'uint32_t qbt_transport_receive(const uint8_t *d, uint32_t n) {(void)d;(void)n; return 0;}\n'
        'uint32_t qbt_transport_tx_pending(void) { return 0; }\n'
        'uint32_t qbt_transport_tx_take(uint8_t *d, uint32_t n) {(void)d;(void)n; return 0;}\n'
        'bool qbt_transport_active(void) { return false; }\n'
        '/* j716f_wifi_stack_* are provided by the real J716fWifiStack.cpp when\n'
        ' * the vendored ath11k archive is available; see main(). */\n',
        encoding='utf-8', newline='\n')
    return src


def main():
    need(WIRELESS.is_dir(), f'wireless sources missing: {WIRELESS}')
    cpp_record = load_record('iokit/DEVELOPMENT/IOPlatformExpert.cpo.json')
    c_record = find_c_record()
    need(c_record is not None, 'no C compile record found')

    inc = [WIRELESS, DEVICE / 'package']

    objs = []
    # C++ probe (needs IOKit/kern/libkern headers from the C++ record).
    objs.append(compile_from_record(cpp_record, WIRELESS / 'J716fWcnProbe.cpp',
                                    OUT / 'J716fWcnProbe.o', inc))
    # C helpers (MHI boot + QRTR + GENI UART transport).
    for name in ('J716fMhiBoot.c', 'J716fMhiQrtr.c', 'Sm8250GeniUart.c'):
        objs.append(compile_from_record(c_record, WIRELESS / name,
                                        OUT / (name[:-2] + '.o'), inc))
    # Real QCA6390 firmware embedded via .incbin, plus BT/DMA stubs (C).
    fw_obj, fw_sizes = emit_firmware_asm()
    objs.append(fw_obj)
    objs.append(compile_from_record(c_record, emit_firmware_stub(),
                                    OUT / 'NioWcnFirmwareStub.o', inc))

    # Real ath11k network stack (en0 + IO80211Interface + Apple80211 bridge).
    # The vendored prebuilt archive is materialized from base64 in CI and holds
    # 110 Mach-O objects with internal symbols namespaced with _nwk.
    ath11k = WIFIFW / 'libJ716fAth11kWifi.a'
    need(ath11k.is_file(), f'ath11k stack archive missing: {ath11k} (CI must materialize vendored .b64)')
    ATH_SHA = '619acc2d9cebffebe644f39dfd9f6da713b4b666046f655a08feb49794e58ab4'
    need(hashlib.sha256(ath11k.read_bytes()).hexdigest() == ATH_SHA,
         'ath11k stack archive identity mismatch')
    wifi_cxx_inc = [WIRELESS, DEVICE / 'package']
    # WifiNet defines OSMetaClass-backed services: late-init staging is mandatory.
    objs.append(compile_late_from_record(cpp_record, WIRELESS / 'J716fWifiNet.cpp',
                                         OUT / 'J716fWifiNet.late.o', wifi_cxx_inc))
    objs.append(compile_from_record(cpp_record, WIRELESS / 'J716fWifiStack.cpp',
                                    OUT / 'J716fWifiStack.o', wifi_cxx_inc))
    ath_dir = OUT / 'ath11k_objs'
    ath_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(['xcrun', 'ar', 'x', str(ath11k)], cwd=ath_dir, check=True)
    ath_objs = sorted(ath_dir.glob('*.o'))
    need(len(ath_objs) >= 100, f'unexpected ath11k object count: {len(ath_objs)}')
    objs += ath_objs

    archive = OUT / 'libNioWifi.a'
    subprocess.run(['xcrun', 'ar', 'rcs', str(archive), *map(str, objs)], check=True)
    report = {
        'purpose': 'QCA6390 PCIe0 probe + real firmware + ath11k network stack (en0)',
        'source': 'UniXNU-j716f origin/main bb3e147 (hardware-verified on TB-J716F)',
        'archive': str(archive.relative_to(TREE)),
        'archive_sha256': hashlib.sha256(archive.read_bytes()).hexdigest(),
        'objects': [str(o.relative_to(TREE)) for o in objs],
        'symbols': ['j716f_wcn_wifi_probe_now', 'j716f_wcn_snapshot',
                    'j716f_wifi_stack_start', 'j716f_wifi_net_start'],
        'firmware_bytes': fw_sizes,  # real blobs embedded via .incbin
        'network_stack': 'ath11k+mac80211+cfg80211+en0',
        'ath11k_archive_sha256': ATH_SHA,
        'ath11k_object_count': len(ath_objs),
        'wifi_net_late_inited': True,
    }
    (OUT / 'build-report.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
