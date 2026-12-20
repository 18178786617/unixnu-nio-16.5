#!/usr/bin/env python3
"""Build the QCA6390 wireless *hardware probe* for TB-J716F on iOS 16.5.

Phase 1 (this script): compile the official J716F wireless probe subset
(J716fWcnProbe.cpp + MHI/QRTR + firmware stubs) into a standalone archive.
No ath11k network stack, no proprietary firmware: the probe runs PCIe0 link
training and endpoint discovery (17cb:1101) via the CDC `wcn.wifi` command.
Firmware symbols are emitted as zero-size stubs when no local firmware is
supplied, so the probe compiles and reports link state without firmware.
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


def emit_firmware_stub():
    """Zero-size stubs for the QCA6390 WiFi/BT firmware blobs."""
    src = OUT / 'NioWcnFirmwareStub.c'
    src.write_text(
        '/* build-nio-wifi: no proprietary QCA6390 firmware linked; probe-only build. */\n'
        '#include <stdint.h>\n'
        '#include <stdbool.h>\n'
        'const uint8_t j716f_wcn_bt_tlv_fw[16] __attribute__((aligned(16))) = {0};\n'
        'const uint32_t j716f_wcn_bt_tlv_fw_size = 0u;\n'
        'const uint8_t j716f_wcn_bt_nvm_fw[16] __attribute__((aligned(16))) = {0};\n'
        'const uint32_t j716f_wcn_bt_nvm_fw_size = 0u;\n'
        'const uint8_t j716f_wcn_wifi_amss_fw[16] __attribute__((aligned(16))) = {0};\n'
        'const uint32_t j716f_wcn_wifi_amss_fw_size = 0u;\n'
        'const uint8_t j716f_wcn_wifi_m3_fw[16] __attribute__((aligned(16))) = {0};\n'
        'const uint32_t j716f_wcn_wifi_m3_fw_size = 0u;\n'
        'const uint8_t j716f_wcn_wifi_bdf_fw[16] __attribute__((aligned(16))) = {0};\n'
        'const uint32_t j716f_wcn_wifi_bdf_fw_size = 0u;\n'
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
        'bool j716f_wcn_dma_arena(uint64_t *pa, uint64_t *bytes) {(void)pa;(void)bytes; return false;}\n'
        'void j716f_wifi_stack_start_async(void) {}\n'
        'int j716f_wifi_stack_start(void) { return -1; }\n',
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
    # Firmware stubs (C).
    objs.append(compile_from_record(c_record, emit_firmware_stub(),
                                    OUT / 'NioWcnFirmwareStub.o', inc))

    archive = OUT / 'libNioWifi.a'
    subprocess.run(['xcrun', 'ar', 'rcs', str(archive), *map(str, objs)], check=True)
    report = {
        'purpose': 'QCA6390 PCIe0 hardware probe (phase 1), no firmware, no network stack',
        'source': 'UniXNU-j716f origin/main bb3e147 (hardware-verified on TB-J716F)',
        'archive': str(archive.relative_to(TREE)),
        'archive_sha256': hashlib.sha256(archive.read_bytes()).hexdigest(),
        'objects': [str(o.relative_to(TREE)) for o in objs],
        'symbols': ['j716f_wcn_wifi_probe_now', 'j716f_wcn_snapshot'],
        'firmware_stubs': True,  # zero-size; PCIe/link probe works without firmware
        'probe_only': True,      # no ath11k stack, no en0, no bootarg
    }
    (OUT / 'build-report.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
