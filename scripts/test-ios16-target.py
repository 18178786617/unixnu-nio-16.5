#!/usr/bin/env python3
"""Execute real source/input audit refusal controls without editing reference inputs."""
import argparse
import hashlib
import copy
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

DEVICE = Path(__file__).resolve().parents[1]


def synthetic_kernel(version):
    """Build a minimal ARM64 MH_EXECUTE with two exported constants for audit tests."""
    header = struct.pack('<8I', 0xfeedfacf, 0x0100000c, 0, 2, 2, 96, 0, 0)
    segment = struct.pack('<2I16s4Q4I', 0x19, 72, b'__TEXT\0' + b'\0' * 10,
                          0xfffffff007000000, 0x2000, 0, 0x2000, 5, 5, 0, 0)
    version_at = 0x1000
    marker_at = 0x1100
    symbol_at = 0x2000
    string_at = 0x2100
    names = b'\0_version\0_kalloc_sparse_prelink_index_version\0'
    symtab = struct.pack('<6I', 0x2, 24, symbol_at, 2, string_at, len(names))
    header_and_commands = header + segment + symtab
    image = bytearray(0x3000)
    image[:len(header_and_commands)] = header_and_commands
    encoded = version.encode() + b'\0'
    image[version_at:version_at + len(encoded)] = encoded
    struct.pack_into('<I', image, marker_at, 1)
    first = names.index(b'_version')
    second = names.index(b'_kalloc_sparse_prelink_index_version')
    image[symbol_at:symbol_at + 16] = struct.pack('<IBBHQ', first, 0x0f, 1, 0, 0xfffffff007000000 + version_at)
    image[symbol_at + 16:symbol_at + 32] = struct.pack('<IBBHQ', second, 0x0f, 1, 0, 0xfffffff007000000 + marker_at)
    image[string_at:string_at + len(names)] = names
    return bytes(image)


def candidate_controls(audit, framework, refused):
    good = ('Darwin Kernel Version 22.4.0 (xnu-8796.101.5): '
            'Mon Nov 30 04:35:45 UTC 2026; runner:ios-obj/DEVELOPMENT_ARM64_BCM2837')
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / 'kernel.macho'
        path.write_bytes(synthetic_kernel(good))
        result = audit.inspect_kernel(path, framework)
        if result['sparse_prelink_marker'] != 1 or 'xnu-8796.101.5' not in result['version_symbol']:
            raise AssertionError('Valid tagged candidate was not accepted')
        for require_ufs, label in ((False, 'candidate without linked USB startup'),
                                   (True, 'candidate without linked UFS transport')):
            try:
                audit.inspect_kernel(path, framework, require_usb=True, require_ufs=require_ufs)
            except ValueError:
                refused.append(label)
            else:
                raise AssertionError('Incomplete synthetic candidate was accepted: ' + label)
        for name, bad in (
            ('candidate without source tag', good.replace(' (xnu-8796.101.5)', '')),
            ('candidate without ARM64', good.replace('DEVELOPMENT_ARM64_BCM2837', 'DEVELOPMENT')),
        ):
            path.write_bytes(synthetic_kernel(bad))
            try:
                audit.inspect_kernel(path, framework)
            except ValueError:
                refused.append(name)
            else:
                raise AssertionError('Control was incorrectly accepted: ' + name)


def matching_controls(audit, framework, refused):
    """R46: reject a linked driver whose builtin IOClass is a directory name."""
    sys.path.insert(0, str(framework / 'kits/XnuPrelink'))
    import native_prelink as np
    base = 0xfffffff007000000
    table = ("({'IOClass'=NativeUfs;'IOProviderClass'=IOPlatformDevice;},"
             "{'IOClass'=NativeUfs;'IOProviderClass'=IOPlatformExpertDevice;"
             "'IOMatchCategory'=NativeUfsRoot;})")
    symbols = {'_gIOKernelConfigTables': base + 0x1180,
               '__ZN9NativeUfs10gMetaClassE': base + 0x1160,
               '__ZN9NativeUfsC1Ev': base + 0x1120,
               '__ZN9NativeUfs5probeEP9IOServicePi': base + 0x1140}

    def fixture(text):
        data = bytearray(synthetic_kernel('fixture'))
        struct.pack_into('<Q', data, 0x1180, base + 0x1200)
        encoded = text.encode('ascii') + b'\0'
        data[0x1200:0x1200 + len(encoded)] = encoded
        return bytes(data)

    data = fixture(table)
    result = audit.inspect_ufs_matching(data, np.macho(data), symbols, np)
    if result['registered_class'] != 'NativeUfs' or len(result['personalities']) != 2:
        raise AssertionError('Valid linked UFS personalities were not accepted')
    for label, text, exports in (
        ('R46 nonexistent NioUfs IOClass', table.replace('NativeUfs', 'NioUfs'), symbols),
        ('UFS root category missing', table.replace("'IOMatchCategory'=NativeUfsRoot;", ''), symbols),
        ('UFS provider mismatch', table.replace('IOPlatformExpertDevice', 'IOResources'), symbols),
        ('UFS class not linked', table, {k: v for k, v in symbols.items() if 'gMetaClass' not in k}),
    ):
        data = fixture(text)
        try:
            audit.inspect_ufs_matching(data, np.macho(data), exports, np)
        except ValueError:
            refused.append(label)
        else:
            raise AssertionError('Invalid UFS matching accepted: ' + label)


def trust_startup_controls(audit, framework, refused):
    """Exercise actual ARM64 call decoding with private bootstrap symbol semantics."""
    sys.path.insert(0, str(framework / 'kits/XnuPrelink'))
    import native_prelink as np
    base = 0xfffffff007000000
    symbols = (
        ('_kernel_bootstrap_thread', 0x1000, 0x0e),
        ('_after_bootstrap', 0x1100, 0x0e),
        ('_mac_policy_initmach', 0x1200, 0x0f),
        ('_trust_cache_runtime_init', 0x1240, 0x0f),
        ('_load_static_trust_cache', 0x1280, 0x0f),
        ('_machine_lockdown', 0x12c0, 0x0f),
        ('_nio_trust_cache_stage', 0x1300, 0x0f),
    )
    strings, entries = bytearray(b'\0'), bytearray()
    for name, offset, kind in symbols:
        strx = len(strings)
        strings.extend(name.encode() + b'\0')
        entries.extend(struct.pack('<IBBHQ', strx, kind, 1, 0, base + offset))
    data = bytearray(0x3000)
    struct.pack_into('<8I', data, 0, 0xfeedfacf, 0x100000c, 0, 2, 2, 96, 0, 0)
    struct.pack_into('<2I16s4Q4I', data, 32, 0x19, 72, b'__TEXT_EXEC', base,
                     0x2000, 0, 0x2000, 5, 5, 0, 0)
    struct.pack_into('<6I', data, 104, 2, 24, 0x2000, len(symbols), 0x2200, len(strings))
    data[0x2000:0x2000 + len(entries)] = entries
    data[0x2200:0x2200 + len(strings)] = strings
    targets = [0x1200, 0x1240, 0x1280, 0x12c0]
    for index, target in enumerate(targets):
        at = 0x1000 + index * 4
        struct.pack_into('<I', data, at, 0x94000000 | ((target - at) // 4 & 0x03ffffff))
    result = audit.inspect_trust_cache_startup(data, np.macho(data), np)
    if result['mode'] != 'actual-arm64-bootstrap-calls' or len(result['calls']) != 4:
        raise AssertionError('Actual bootstrap initialization calls were not verified')
    controls = []
    for label, words in (
        ('R56 linked trust init but never called', {0x1004: 0xd503201f}),
        ('static cache loader never called', {0x1008: 0xd503201f}),
        ('trust init after machine lockdown', {0x1004: 0x94000000 | ((0x12c0-0x1004)//4 & 0x03ffffff),
                                               0x100c: 0x94000000 | ((0x1240-0x100c)//4 & 0x03ffffff)}),
    ):
        altered = bytearray(data)
        for at, word in words.items():
            struct.pack_into('<I', altered, at, word)
        controls.append((label, altered))
    altered = bytearray(data)
    struct.pack_into('<I', altered, 0x1010, 0x94000000 | ((0x1240-0x1010)//4 & 0x03ffffff))
    controls.append(('trust runtime initialized twice', altered))
    for label, altered in controls:
        try:
            audit.inspect_trust_cache_startup(altered, np.macho(altered), np)
        except ValueError:
            refused.append(label)
        else:
            raise AssertionError('Invalid trust-cache startup accepted: ' + label)


def vm_geometry_controls(audit, framework, refused):
    """Reject R59-like16K initialization in actual ARM64 instruction fixtures."""
    sys.path.insert(0, str(framework / 'kits/XnuPrelink'))
    import native_prelink as np
    base = 0xfffffff007000000
    records = [('_arm_init', base + 0x1000, 0x0e),
               ('_next_function', base + 0x1080, 0x0e),
               ('_PAGE_SHIFT_CONST', base + 0x1800, 0x0f),
               ('_page_shift_user32', base + 0x1804, 0x0f)]
    strings, entries = bytearray(b'\0'), bytearray()
    for name, address, kind in records:
        index = len(strings)
        strings += name.encode() + b'\0'
        entries += struct.pack('<IBBHQ', index, kind, 1, 0, address)
    good = bytearray(0x2400)
    struct.pack_into('<8I', good, 0, 0xfeedfacf, 0x100000c, 0, 2, 2, 96, 0, 0)
    struct.pack_into('<2I16s4Q4I', good, 32, 0x19, 72, b'__TEXT_EXEC', base,
                     0x2000, 0, 0x2000, 5, 5, 0, 0)
    struct.pack_into('<6I', good, 104, 2, 24, 0x2000, len(records), 0x2200, len(strings))
    good[0x2000:0x2000 + len(entries)] = entries
    good[0x2200:0x2200 + len(strings)] = strings
    words = (0x90000008, 0x91000000 | (0x800 << 10) | (8 << 5) | 8,
             0x52800000 | (12 << 5) | 9, 0xb9000000 | (8 << 5) | 9,
             0x91000000 | (4 << 10) | (8 << 5) | 8, 0xb9000000 | (8 << 5) | 9,
             0xd65f03c0)
    struct.pack_into('<' + str(len(words)) + 'I', good, 0x1000, *words)
    report = audit.inspect_native_vm_geometry(good, np.macho(good), np)
    if report['native_page_shift'] != 12 or len(report['stores']) != 2:
        raise AssertionError('Real ARM64 direct12 initialization not accepted')
    for label, changes in (
        ('R59 arm_init selects16K', {0x1008: 0x52800000 | (14 << 5) | 9}),
        ('page initialization absent', {0x100c: 0xd503201f}),
        ('user32 page initialization absent', {0x1014: 0xd503201f}),
        ('ambiguous runtime page selection', {0x1008: 0x1a880129}),
        ('page geometry initialized twice', {0x1018: 0xb9000000 | (8 << 5) | 9}),
    ):
        bad = bytearray(good)
        for offset, word in changes.items():
            struct.pack_into('<I', bad, offset, word)
        try:
            audit.inspect_native_vm_geometry(bad, np.macho(bad), np)
        except ValueError:
            refused.append(label)
        else:
            raise AssertionError('Invalid page geometry candidate accepted: ' + label)


def sandbox_storage_controls(audit, framework, refused):
    """R85 regression against the actual failed kernel and explicit section fixtures."""
    sys.path.insert(0, str(framework / 'kits/XnuPrelink'))
    import native_prelink as np
    base = 0xfffffff007000000
    names = ('_nio_sandbox_load_status', '_nio_sandbox_policy_registered',
             '_nio_sandbox_policy_init_calls', '_nio_sandbox_policy_bsd_calls',
             '_nio_sandbox_policy_error', '_nio_sandbox_policy_ops_version', '_nio_sandbox_policy_ops')
    data = bytearray(0x4000)
    struct.pack_into('<8I', data, 0, 0xfeedfacf, 0x100000c, 0, 2, 3, 328, 0, 0)
    for at, name, address, fileoff in ((32, b'__DATA', base, 0), (184, b'__KLDDATA', base + 0x4000, 0x2000)):
        struct.pack_into('<2I16s4Q4I', data, at, 0x19, 152, name, address, 0x2000, fileoff, 0x2000, 3, 3, 1, 0)
        struct.pack_into('<16s16sQQIIIIIIII', data, at + 72, b'__data', name,
                         address + 0x1000, 0x100, fileoff + 0x1000, 3, 0, 0, 0, 0, 0, 0)
    strings = bytearray(b'\0')
    for index, name in enumerate(names):
        key = len(strings); strings.extend(name.encode() + b'\0')
        struct.pack_into('<IBBHQ', data, 0x2200 + index * 16, key, 0x0f, 1, 0, base + 0x1000 + index * 8)
    struct.pack_into('<6I', data, 336, 2, 24, 0x2200, len(names), 0x2400, len(strings))
    data[0x2400:0x2400 + len(strings)] = strings
    struct.pack_into('<I', data, 0x1000, 0xffffffff)
    struct.pack_into('<I', data, 0x1028, 82)
    report = audit.inspect_sandbox_observation_storage(data, np.macho(data), np)
    if len(report['strong_writable_DATA_definitions']) != 7:
        raise AssertionError('Seven writable strong Sandbox observation definitions were not checked')
    controls = []
    for label, offset, fmt, value in (
        ('Sandbox observation DATA read-only', 32 + 60, '<I', 1),
        ('Sandbox observation DATA cannot be writable', 32 + 56, '<I', 1),
        ('Sandbox status weak definition', 0x2200 + 6, '<H', 0x80),
        ('Sandbox status absolute symbol is not storage', 0x2200 + 4, '<B', 0x03),
        ('Sandbox status unaligned', 0x2200 + 8, '<Q', base + 0x1001),
        ('Sandbox status outside declared section', 0x2200 + 8, '<Q', base + 0x1100),
        ('Sandbox status initial result fabricated', 0x1000, '<I', 0),
        ('Sandbox observation ops-version changed', 0x1028, '<I', 81),
        ('Sandbox status definition missing', 0x2200, '<I', 0),
    ):
        bad = bytearray(data);struct.pack_into(fmt, bad, offset, value);controls.append((label, bad))
    bad = bytearray(data);struct.pack_into('<B', bad, 0x2200 + 5, 2)
    struct.pack_into('<Q', bad, 0x2200 + 8, base + 0x5000)
    controls.append(('R85 writable bootstrap KLDDATA status is forbidden', bad))
    for label, bad in controls:
        try: audit.inspect_sandbox_observation_storage(bad, np.macho(bad), np)
        except ValueError: refused.append(label)
        else: raise AssertionError('Invalid Sandbox observation storage accepted: ' + label)
    old = DEVICE.parents[1] / 'out/cand85-local-c3eabe35/kernel.macho'
    if old.is_file():
        raw = old.read_bytes()
        try: audit.inspect_sandbox_observation_storage(raw, np.macho(raw), np)
        except ValueError as exc:
            if '__KLDDATA' not in str(exc):raise AssertionError('Actual R85 failure was not rejected by its storage root cause: ' + str(exc))
            refused.append('actual R85 photo-confirmed status in bootstrap KLDDATA')
        else: raise AssertionError('Actual R85 panic kernel accepted')


def console_storage_controls(audit, framework, refused):
    sys.path.insert(0, str(framework / 'kits/XnuPrelink'))
    import native_prelink as np
    base=0xfffffff007000000
    data=bytearray(0x3000);strings=b'\0_nio_console_state\0'
    struct.pack_into('<8I',data,0,0xfeedfacf,0x100000c,0,2,2,176,0,0)
    struct.pack_into('<2I16s4Q4I',data,32,0x19,152,b'__DATA',base,0x2000,0,0x2000,3,3,1,0)
    struct.pack_into('<16s16sQQIIIIIIII',data,104,b'__data',b'__DATA',base+0x1000,64,0x1000,2,0,0,0,0,0,0)
    struct.pack_into('<6I',data,184,2,24,0x2200,1,0x2400,len(strings))
    struct.pack_into('<IBBHQ',data,0x2200,1,0x0f,1,0,base+0x1000);data[0x2400:0x2400+len(strings)]=strings
    struct.pack_into('<16I',data,0x1000,0x4e434f31,*([0]*15))
    if audit.inspect_console_state_storage(data,np.macho(data),np)['ABI']!=1:raise AssertionError('Console ABI1 valid DATA refused')
    for label,offset,fmt,value in (
        ('Console read-only state',92,'<I',1),('Console nonwritable maxprot',88,'<I',1),
        ('Console weak state',0x2206,'<H',0x80),('Console absolute state',0x2204,'<B',3),
        ('Console unaligned state',0x2208,'<Q',base+0x1001),('Console outside section',0x2208,'<Q',base+0x1040),
        ('Console incorrect ABI magic',0x1000,'<I',0),('Console fabricated preboot handoff',0x1020,'<I',1),
        ('Console initial gate not text',0x1004,'<I',3)):
        bad=bytearray(data);struct.pack_into(fmt,bad,offset,value)
        try:audit.inspect_console_state_storage(bad,np.macho(bad),np)
        except ValueError:refused.append(label)
        else:raise AssertionError('Bad console state accepted: '+label)


def security_controls(audit, framework, donor, refused):
    """Reject wrong actual-donor bytes/imports rather than accept symbol strings."""
    sys.path.insert(0, str(framework / 'kits/XnuPrelink'))
    import native_prelink as np
    good = donor.read_bytes()
    image = np.macho(good)
    sandbox = audit.inspect_sandbox_provider(good, image, np, donor=True)
    if sandbox['policy_name'] != 'Sandbox' or sandbox['original_init_and_bsd_callback_slots'] != [115, 116]:
        raise AssertionError('Original20F66 Sandbox policy identity/callbacks differ')
    for label, address in (
        ('altered original Sandbox main', 0xfffffff0064bebcc),
        ('altered original Sandbox ordinary-start trampoline', 0xfffffff0064bc258),
        ('wrong Sandbox real main pointer', 0xfffffff007ae3e08),
        ('wrong Sandbox original policy identity', 0xfffffff006ef8d38),
        ('wrong Sandbox original MAC callback table', 0xfffffff006ef8d58),
        ('wrong Sandbox source-kernel registration import', 0xfffffff0064e5de4),
    ):
        bad = bytearray(good)
        at = np.backed_offset(image['segments'], address, 4, len(bad)); bad[at] ^= 1
        try: audit.inspect_sandbox_provider(bad, image, np, donor=True)
        except ValueError: refused.append(label)
        else: raise AssertionError('Invalid original Sandbox input accepted: ' + label)
    old = DEVICE.parents[1] / 'out/cand84-local-7b0d838d/kernel.macho'
    if old.is_file():
        raw = old.read_bytes()
        try: audit.inspect_sandbox_provider(raw, np.macho(raw), np)
        except ValueError: refused.append('actual R84 has uninitialized Sandbox skip')
        else: raise AssertionError('R84 skipped Sandbox accepted by current audit')
    report = audit.inspect_security_registration(good, image, np, donor=True)
    if report['amfi_trustcache_version'] != 3 or len(report['code_ranges']) != 6:
        raise AssertionError('Actual20F66 registration evidence incomplete')
    for label, address in (
        ('altered original AMFI wrapper', 0xfffffff005707320),
        ('altered original AMFI full initializer', 0xfffffff005706c54),
        ('altered original Image4 main', 0xfffffff0056f439c),
        ('wrong Image4 original entry', 0xfffffff007a0c2c8),
        ('wrong real Image4 registration import', 0xfffffff0056fcea8),
        ('wrong real AMFI registration import', 0xfffffff00571b008),
        ('wrong original AMFI TrustCache version', 0xfffffff006cb64b8),
        ('altered original Image4 local-policy selector', 0xfffffff0056f3fd0),
        ('altered original Image4 nonce failure guard', 0xfffffff0056ec9e0),
    ):
        bad = bytearray(good)
        offset = np.backed_offset(image['segments'], address, 4, len(bad))
        bad[offset] ^= 1
        try:
            audit.inspect_security_registration(bad, image, np, donor=True)
        except ValueError:
            refused.append(label)
        else:
            raise AssertionError('Invalid original security input accepted: ' + label)


def image4_policy_controls(audit, framework, donor, config, refused):
    """Replay the hash-pinned original ARM64 branch block; only registry I/O is modeled.

    This is a bounded, strict decoder for the measured selector, NOT a kernel
    emulator. Unknown instructions/branches fail. It never changes donor code,
    creates a nonce, supplies signature success or claims on-device execution.
    """
    sys.path.insert(0, str(framework / 'kits/XnuPrelink'))
    import native_prelink as np
    import hashlib
    data = donor.read_bytes()
    image = np.macho(data)
    begin, end = 0xfffffff0056f4104, 0xfffffff0056f41d8
    offset = np.backed_offset(image['segments'], begin, end - begin, len(data))
    code = data[offset:offset + end - begin]
    if hashlib.sha256(code).hexdigest() != '6c5af5ece005ce942e593c81edc6a24d59b8c786cadf8d3c1d9378421cc47eb2':
        raise AssertionError('Not the measured20F66 original ASMB selector')

    def original(address, size):
        at = np.backed_offset(image['segments'], address, size, len(data))
        return data[at:at + size]

    def signed(value, bits):
        return value - (1 << bits) if value & (1 << (bits - 1)) else value

    def replay(properties, node=True, error=None):
        mask = (1 << 64) - 1
        registers = [0] * 32
        registers[19] = 0xfffffff006cae060  # original sha2-384 AP default
        sp = 0x100000
        memory = {0xfffffff006cab408: 0x200000, 0x200000: 0x300000,
                  0x400000: 0x500000, 0x500028: 0x600000}
        reads, equals, pc = [], False, begin
        def reg(index, stack=False):
            return sp if stack and index == 31 else (registers[index] if index != 31 else 0)
        def load(address, size):
            if address in memory:
                return memory[address] & ((1 << (size * 8)) - 1)
            return int.from_bytes(original(address, size), 'little')
        for _ in range(128):
            if pc == end:
                selected = registers[19]
                return load(selected + 8, 8), reads
            if not begin <= pc < end or pc % 4:
                raise ValueError('Original selector left its measured block: ' + hex(pc))
            word = struct.unpack_from('<I', code, pc - begin)[0]
            next_pc = pc + 4
            rd, rn = word & 31, (word >> 5) & 31
            if word & 0xff800000 == 0x52800000:  # MOVZ Wd
                registers[rd] = ((word >> 5) & 0xffff) << (((word >> 21) & 3) * 16)
            elif word & 0xff800000 == 0xd2800000:  # MOVZ Xd
                registers[rd] = ((word >> 5) & 0xffff) << (((word >> 21) & 3) * 16)
            elif word & 0x9f000000 == 0x90000000:  # ADRP
                imm = ((word >> 29) & 3) | (((word >> 5) & 0x7ffff) << 2)
                registers[rd] = ((pc & ~4095) + (signed(imm, 21) << 12)) & mask
            elif word & 0xffc00000 == 0x91000000:  # ADD Xd, Xn/SP, #imm
                registers[rd] = (reg(rn, True) + ((word >> 10) & 0xfff)) & mask
            elif word & 0xffe0ffe0 == 0xaa0003e0:  # MOV Xd, Xm
                registers[rd] = reg((word >> 16) & 31)
            elif word & 0xffc00000 == 0xf9400000:  # LDR Xt
                registers[rd] = load(reg(rn, True) + ((word >> 10) & 0xfff) * 8, 8)
            elif word & 0xffc00000 == 0xb9400000:  # LDR Wt
                registers[rd] = load(reg(rn, True) + ((word >> 10) & 0xfff) * 4, 4)
            elif word & 0xffc00000 == 0xb9000000:  # STR Wt
                memory[reg(rn, True) + ((word >> 10) & 0xfff) * 4] = reg(rd) & 0xffffffff
            elif word & 0xffc00000 == 0x29000000:  # STP Wt, Wt2
                address = reg(rn, True) + signed((word >> 15) & 0x7f, 7) * 4
                memory[address] = reg(rd) & 0xffffffff
                memory[address + 4] = reg((word >> 10) & 31) & 0xffffffff
            elif word & 0x7f00001f == 0x7100001f:  # CMP Wn, #imm
                equals = (reg(rn) & 0xffffffff) == ((word >> 10) & 0xfff)
            elif word & 0xffe0fc00 == 0x2b000000:  # ADDS Wd, Wn, Wm
                registers[rd] = (reg(rn) + reg((word >> 16) & 31)) & 0xffffffff
                equals = registers[rd] == 0
            elif word & 0xff000010 == 0x54000000:  # B.EQ/B.NE
                condition = word & 15
                if condition not in (0, 1):
                    raise ValueError('Unreviewed selector condition')
                if equals == (condition == 0):
                    next_pc = pc + signed((word >> 5) & 0x7ffff, 19) * 4
            elif word & 0x7e000000 == 0x34000000:  # CBZ/CBNZ
                value = reg(rd) & (mask if word >> 31 else 0xffffffff)
                if (value != 0) == bool(word & 0x01000000):
                    next_pc = pc + signed((word >> 5) & 0x7ffff, 19) * 4
            elif word & 0xfc000000 == 0x14000000:  # B
                next_pc = pc + signed(word & 0x03ffffff, 26) * 4
            elif word & 0xfc000000 == 0x94000000:  # original registry calls only
                target = pc + signed(word & 0x03ffffff, 26) * 4
                if target == 0xfffffff0056fccf8:
                    if original(registers[0], 13) != b'/chosen/asmb\0':
                        raise ValueError('Wrong original registry path')
                    registers[0] = 0x400000 if node else 0
                elif target == 0xfffffff0056f37e8:
                    key = original(registers[1], 8).split(b'\0', 1)[0].decode()
                    if key not in ('lp-smb0', 'lp-smb1'):
                        raise ValueError('Unknown original local-policy key')
                    reads.append(key)
                    value = properties.get(key)
                    if error == key:
                        registers[0] = 0x60
                    elif value is None:
                        registers[0] = 2  # original helper ENOENT
                    elif len(value) > load(registers[3], 4):
                        registers[0] = 0x54
                    else:
                        memory[registers[2]] = int.from_bytes(value, 'little')
                        memory[registers[3]] = len(value)
                        registers[0] = 0
                else:
                    raise ValueError('Unreviewed selector call')
            elif word == 0xd63f0100:  # original OSObject release
                if registers[8] != 0x600000:
                    raise ValueError('Unreviewed selector indirect call')
            else:
                raise ValueError('Unreviewed original selector instruction: ' + hex(word))
            pc = next_pc
        raise ValueError('Original selector did not terminate')

    cases = (({}, False, 0), ({}, True, 0), ({'lp-smb0': bytes(4)}, True, 1),
             ({'lp-smb1': bytes(4)}, True, 1),
             ({'lp-smb0': bytes(4), 'lp-smb1': bytes(4)}, True, 2),
             ({'lp-smb0': bytes.fromhex('01000000'), 'lp-smb1': bytes.fromhex('01000000')}, True, 2))
    for properties, node, expected in cases:
        actual, _ = replay(properties, node)
        if actual != expected:
            raise AssertionError('Original Image4 local-policy selector result mismatch')
    for properties, error in (({'lp-smb0': bytes(8)}, None),
                              ({'lp-smb1': bytes(8)}, None), ({}, 'lp-smb0')):
        try:
            replay(properties, error=error)
        except ValueError:
            pass
        else:
            raise AssertionError('Original selector accepted malformed/error input')
    # Pin the unchanged missing-nonce guard and read the selected mode's name.
    level, _ = replay({key: struct.pack('<I', value) for key, value in
                       config['adt']['chosen']['asmb']['u32'].items()})
    if level != 2 or original(0xfffffff004e2809c, 18) != b'permissive arm ap\0':
        raise AssertionError('Explicit board policy did not select the genuine owner AP environment')
    print(json.dumps({'original_arm64_selector_replay_cases': len(cases),
                      'original_error_paths_refused': 3, 'local_mode': 'permissive arm ap',
                      'level': level, 'zero_value_is_present_not_false': True,
                      'nonce_generated': False, 'on_device_verified': False}))


def adt_policy_controls(framework, config, refused):
    """Exercise actual local and pinned shared ADT encoders, including child handoff."""
    sys.path.insert(0, str(DEVICE / 'scripts'))
    from nio_adt import (apply_platform, build_tree, decode, load_hardware, platform_node)
    adapter = load('r59adtcli', DEVICE / 'scripts/make-nio-adt.py')
    prepare = load('r59prepare', DEVICE / 'scripts/prepare-ios16-ci.py')
    hardware = load_hardware()
    def base():
        return build_tree(hardware, dram_size=sum(b['size'] for b in hardware['memory_banks']),
                          cpu_regs=tuple(c['affinity'] for c in hardware['cpus']),
                          owned_memory_size=0xc0000000, unique_chip_id=0x1ffa9334,
                          chip_id=hardware['platform_chip_id'],
                          root_match_volume_uuid='97A3EB1A-5218-4936-BC85-9574EC2C8CC9',
                          packed_data_ramdisk=True, trust_cache=True)
    platform, _ = adapter.load_platform(None)
    tree = base()
    handoff = tree.at('/chosen/memory-map').encode()
    apply_platform(tree, platform)
    raw = tree.encode()
    chosen_before = tree.at('/chosen').encode()
    apply_platform(tree, platform)
    back = decode(raw)
    if (tree.at('/chosen').encode() != chosen_before or back.encode() != raw or
            back.at('/chosen/memory-map').encode() != handoff or
            back.at('/chosen/asmb').properties != {'lp-smb0': bytes.fromhex('01000000'),
                                                  'lp-smb1': bytes.fromhex('01000000')} or
            back.at('/chosen').properties['unique-chip-id'] != bytes.fromhex('3493fa1f00000000')):
        raise AssertionError('Actual local RAM packing path lost chosen policy/identity/handoff')
    for label, mutate in (
        ('conflicting firmware chosen policy child',
         lambda t, p: t.at('/chosen').children.append(platform_node('asmb', {'u32': {'lp-smb0': 0}}))),
        ('configured loader memory-map overwrite',
         lambda t, p: p['chosen'].update({'memory-map': {'bytes': {'TrustCache': '00'}}})),
    ):
        t, p = base(), copy.deepcopy(platform)
        mutate(t, p)
        try:
            apply_platform(t, p)
        except ValueError:
            refused.append(label)
        else:
            raise AssertionError('Unsafe chosen child accepted: ' + label)
    text = (framework / 'scripts/unixnu/devicetree.py').read_text()
    adapted = prepare.adapt_chosen_children(text)
    if prepare.adapt_chosen_children(adapted) != adapted:
        raise AssertionError('Pinned shared chosen-child adapter is not idempotent')
    # The real shared writer lives in a package; import the exact prepared module.
    from unixnu import devicetree as shared
    parts = [shared.platform_node('asmb', platform['chosen']['asmb'])]
    if decode(shared.node('device-tree', children=[shared.node('chosen', children=parts)])).at('/chosen/asmb').encode() != back.at('/chosen/asmb').encode():
        raise AssertionError('Local/shared typed-child encoding differs')
    # Execute generate(), not merely platform_node(): this caught the old writer
    # accepting chosen properties but never handing off configured child nodes.
    class Fdt:
        def __init__(self, name, properties=None, children=()):
            self.name, self.properties, self.children = name, properties or {}, list(children)
        def strings(self, key):
            raw = self.properties.get(key, b'')
            return [v.decode() for v in raw.rstrip(b'\0').split(b'\0')] if raw else []
        def cells(self, key):
            raw = self.properties[key]
            return list(struct.unpack('>' + str(len(raw) // 4) + 'I', raw))
        def scalar(self, key):
            return self.cells(key)[0]
        def enabled(self):
            return True
        def walk(self):
            yield self
            for child in self.children:
                yield from child.walk()
    memory = Fdt('memory', {'device_type': b'memory\0', 'reg': bytes(16)})
    cpu = Fdt('cpu@0', {'reg': bytes(8), 'compatible': b'arm,armv8\0'})
    cpus = Fdt('cpus', {'timebase-frequency': struct.pack('>I', 19200000)}, [cpu])
    fdt = Fdt('device-tree', {'model': b'nio\0', 'compatible': b'motorola,nio\0'}, [memory, cpus])
    from unittest import mock
    def registers(entry):
        return [(0x80000000, 0x180000000)] if entry is memory else [(0, 0)]
    with tempfile.TemporaryDirectory() as directory:
        dtb = Path(directory) / 'fixture.dtb'
        dtb.write_bytes(b'controlled-FDT-reader-input')
        opts = copy.deepcopy(config)
        opts['payload']['adt']['owned_memory_size'] = '0xc0000000'
        with mock.patch.object(shared, 'read_fdt', return_value=fdt), mock.patch.object(shared, 'registers', side_effect=registers):
            encoded = shared.generate(dtb, opts, unique_chip_id='1ffa9334', data=True, trust=True)
        result = decode(encoded)
        if result.at('/chosen/asmb').encode() != back.at('/chosen/asmb').encode():
            raise AssertionError('Actual shared generate() lost the explicit owner policy child')
    print(json.dumps({'local_ram_adt_roundtrip': True, 'shared_generate_child_handoff': True,
                      'handoff_and_uid_preserved': True, 'adapter_idempotent': True,
                      'runtime_verified': False}))


def storage_controls(audit, framework, donor, refused):
    """Exercise role checks on the real donor; never patch a runtime kernel."""
    sys.path.insert(0, str(framework / 'kits/XnuPrelink'))
    import native_prelink as np
    data = donor.read_bytes()
    image = np.macho(data)
    symbols = {name: value for value, names in np.exports(data, image).items() for name in names}
    pin = json.loads((DEVICE / 'scripts/prelink-storage-bindings-20F66.json').read_text())
    result = audit.inspect_storage_class(data, image, symbols, np, pin, donor=True)
    if not result['class_identity_checked'] or result['constructor_import'] != 'IOService C2':
        raise AssertionError('Valid donor class identity was not accepted')
    controls = (
        ('R47 constructor is mutex unlock', 'protected_constructor', '0xfffffff0045df5dc'),
        ('R47 wrong instance vtable', 'vtable', '0xfffffff005c76bc8'),
        ('R47 metaclass pointer is vtable', 'metaclass_pointer', '0xfffffff005c74568'),
        ('R47 wrong destructor', 'base_destructor', '0xfffffff0045eaa64'),
        ('vtable address point is header', 'vtable_address_point', pin['vtable']),
        ('wrong storage instance size', 'instance_size', pin['instance_size'] + 8),
        ('wrong pure-virtual ABI', 'pure_virtual_slots', pin['pure_virtual_slots'][1:]),
    )
    for label, key, bad in controls:
        changed = copy.deepcopy(pin)
        changed[key] = bad
        try:
            audit.inspect_storage_class(data, image, symbols, np, changed, donor=True)
        except ValueError:
            refused.append(label)
        else:
            raise AssertionError('Invalid donor storage identity accepted: ' + label)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def page_geometry_linkage_controls(source, refused):
    """Compile the real8796 VM header with the production consumer declarations.

    The earlier freestanding geometry test exercised values, but not the actual
    C++ header linkage. Use the immutable public header bytes; do not replace
    the declarations with a guessed test header or a fake page-size provider.
    """
    import hashlib
    import re
    header = source / 'osfmk/mach/arm/vm_param.h'
    if hashlib.sha256(header.read_bytes()).hexdigest() != 'eb24020fe382a83750c2337240ceb5607e05ef68af14390408652f4e4a74e5fb':
        raise AssertionError('Unexpected actual8796 VM header for R60 linkage regression')
    usb = (DEVICE / 'package/UsbDebugCdc.cpp').read_text()
    before_c, after_c = usb.split('extern "C" {', 1)
    if '#include <mach/vm_param.h>' not in before_c or re.search(r'extern\s+int\s+PAGE_SHIFT_CONST\s*;', usb):
        raise AssertionError('PAGE_SHIFT_CONST must come from the actual header, not a conflicting redeclaration')
    declaration = re.search(r'^extern unsigned int page_shift_user32;', after_c, re.M)
    if declaration is None:
        raise AssertionError('Actual user32 page-size consumer declaration absent')
    text = '#define KERNEL 1\n#include "' + header.resolve().as_posix() + '"\n'
    text += 'extern "C" {\n' + declaration[0] + '\n}\n'
    text += 'int actual_vm_shift(void) { return PAGE_SHIFT_CONST; }\n'
    text += 'unsigned int actual_user_shift(void) { return page_shift_user32; }\n'
    if sys.platform == 'win32':
        zig = DEVICE.parents[1] / 'toolchain/zig/ziglang/zig.exe'
        if not zig.is_file():
            raise AssertionError('Existing Zig compiler needed for actual header linkage test')
        compiler = [str(zig), 'c++', '-target', 'aarch64-ios']
    else:
        sdk = subprocess.check_output(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'], text=True).strip()
        compiler = ['xcrun', '--sdk', 'iphoneos', 'clang++', '-target', 'arm64-apple-ios17.0', '-isysroot', sdk]
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / 'actual-vm-consumer.cpp'
        obj = Path(td) / 'actual-vm-consumer.o'
        path.write_text(text)
        command = [*compiler, '-ffreestanding', '-std=c++17', '-Werror', '-c', str(path), '-o', str(obj)]
        good = subprocess.run(command, capture_output=True, text=True)
        if good.returncode:
            raise AssertionError('Actual8796 VM header consumer compilation failed: ' + good.stdout + good.stderr)
        data = obj.read_bytes()
        if struct.unpack_from('<4I', data) != (0xfeedfacf, 0x100000c, 0, 1):
            raise AssertionError('Expected real ARM64 VM consumer object')
        offset, table = 32, None
        for _ in range(struct.unpack_from('<I', data, 16)[0]):
            kind, length = struct.unpack_from('<2I', data, offset)
            if kind == 2:
                table = struct.unpack_from('<4I', data, offset + 8)
            offset += length
        if table is None:
            raise AssertionError('Actual VM consumer object has no symbol table')
        start, count, strings, size = table
        imports = set()
        for index in range(count):
            key, kind, section, _, value = struct.unpack_from('<IBBHQ', data, start + index * 16)
            end = data.find(b'\0', strings + key, strings + size)
            if kind == 1 and section == 0 and value == 0:
                imports.add(data[strings + key:end].decode())
        if imports != {'_PAGE_SHIFT_CONST', '_page_shift_user32'}:
            raise AssertionError('VM consumer changed the real source-kernel symbol ABI: ' + repr(imports))
        # Exact former declaration placement, same real header and compiler.
        bad = text.replace('extern "C" {\n', 'extern "C" {\nextern int PAGE_SHIFT_CONST;\n', 1)
        path.write_text(bad)
        result = subprocess.run(command, capture_output=True, text=True)
        if result.returncode == 0 or 'different language linkage' not in result.stderr or 'PAGE_SHIFT_CONST' not in result.stderr:
            raise AssertionError('R60 real-header language-linkage failure was not reproduced')
        refused.append('R60 actual VM header language-linkage conflict')
    print(json.dumps({'actual_8796_vm_header_compiled': True, 'real_arm64_consumer_imports': sorted(imports),
                      'r60_exact_linkage_error_reproduced': True, 'fake_geometry_provider': False,
                      'runtime_verified': False}))


def gpu_platform_type_controls(source, refused):
    """Compile exact8796 platform declarations, including the real base relation.

    This narrow check reproduces R104's incomplete-type error. The full kernel
    headers and wrapper are still compiled by the real XNU record in CI.
    """
    import hashlib
    import re
    service = (source / 'iokit/IOKit/IOService.h').read_bytes()
    platform = (source / 'iokit/IOKit/IOPlatformExpert.h').read_bytes()
    if (hashlib.sha256(service).hexdigest() != 'f009f09b6e6fdaa6380a024fab56653e114556190b7d92096226e10e21b79203' or
            hashlib.sha256(platform).hexdigest() != '7efd532b5794a815d89c94ce14a10da67564f60c51070a3643691bb6849adae5'):
        raise AssertionError('Actual8796 platform declarations changed')
    production = (DEVICE / 'package/NioGpuHardware.cpp').read_text()
    if '#include <IOKit/IOPlatformExpert.h>' not in production:
        raise AssertionError('R104 platform complete-type header missing from actual GPU wrapper')
    call = 'service->attach(IOService::getPlatform())'
    if production.count(call) != 1:
        raise AssertionError('Actual GPU platform attachment must keep checked implicit base conversion')
    getter = re.search(r'static IOPlatformExpert \* getPlatform\( void \);', service.decode())[0]
    attach = re.search(r'virtual bool attach\( IOService \* provider \);', service.decode())[0]
    inheritance = re.search(r'class IOPlatformExpert : public IOService', platform.decode())[0] + ' {};\n'
    prefix = 'class IOPlatformExpert;\nclass IOService {public:\n' + getter + '\n' + attach + '\n};\n'
    consumer = 'bool actual_gpu_attach(IOService *service){return ' + call + ';}\n'
    if sys.platform == 'win32':
        compiler = [str(DEVICE.parents[1] / 'toolchain/bin/zig.exe'), 'c++', '-target', 'aarch64-ios']
    else:
        sdk = subprocess.check_output(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'], text=True).strip()
        compiler = ['xcrun', '--sdk', 'iphoneos', 'clang++', '-target', 'arm64-apple-ios17.0', '-isysroot', sdk]
    with tempfile.TemporaryDirectory() as td:
        src, obj = Path(td) / 'gpu-platform.cpp', Path(td) / 'gpu-platform.o'
        command = [*compiler, '-ffreestanding', '-std=c++17', '-Werror', '-c', str(src), '-o', str(obj)]
        src.write_text(prefix + inheritance + consumer)
        good = subprocess.run(command, capture_output=True, text=True)
        if good.returncode or obj.read_bytes()[:8] != bytes.fromhex('cffaedfe0c000001'):
            raise AssertionError('Actual8796 GPU platform declaration consumer failed: ' + good.stderr)
        src.write_text(prefix + consumer)
        bad = subprocess.run(command, capture_output=True, text=True)
        if bad.returncode == 0 or 'IOPlatformExpert' not in bad.stderr or 'cannot initialize' not in bad.stderr:
            raise AssertionError('R104 missing complete-type error was not reproduced')
    refused.append('R104 actual8796 incomplete IOPlatformExpert base conversion')
    print(json.dumps({'actual8796_platform_type_declarations_compiled_ARM64': True,
                      'R104_incomplete_type_reproduced': True, 'production_complete_header_required': True,
                      'full_kernel_headers_and_link': 'required in next CI', 'runtime_verified': False}))


def process_snapshot_binary_controls(audit, framework, refused):
    """Reject missing, weak, tiny and non-kernel snapshot providers."""
    sys.path.insert(0, str(framework / 'kits/XnuPrelink'))
    import native_prelink as np
    base = 0xfffffff007000000

    def fixture(*, weak=False, span=256, kernel_text=True, marker=True, duplicate=False,
                sysctl=False, abort=False, exit_state=False, desktop_exit=False, ioclient=False):
        data = bytearray(0x3000)
        text_name = b'__TEXT_EXEC' if kernel_text else b'__FAKE_EXEC'
        segment = struct.pack('<2I16s4Q4I', 0x19, 72, text_name, base, 0x2000, 0, 0x2000, 5, 5, 0, 0)
        provider = (b'_nio_ioclient_snapshot' if ioclient else b'_nio_desktop_exit_snapshot' if desktop_exit else b'_nio_exit_snapshot' if exit_state else
                    b'_nio_abort_snapshot' if abort else b'_nio_sysctl_snapshot' if sysctl else b'_nio_process_thread_snapshot')
        symbols = [(provider, base + 0x1000, 0x80 if weak else 0),
                   (b'_after_process_snapshot', base + 0x1000 + span, 0)]
        if duplicate:
            symbols.append((provider, base + 0x1200, 0))
        strings = bytearray(b'\0')
        entries = bytearray()
        for name, address, desc in symbols:
            index = len(strings)
            strings.extend(name + b'\0')
            entries.extend(struct.pack('<IBBHQ', index, 0x0f, 1, desc, address))
        symtab = struct.pack('<6I', 2, 24, 0x2000, len(symbols), 0x2200, len(strings))
        data[:32] = struct.pack('<8I', 0xfeedfacf, 0x100000c, 0, 2, 2, 96, 0, 0)
        data[32:104] = segment
        data[104:128] = symtab
        data[0x1000:0x1000 + span] = struct.pack('<I', 0xd503201f) * (span // 4)
        data[0x2000:0x2000 + len(entries)] = entries
        data[0x2200:0x2200 + len(strings)] = strings
        if marker:
            text = (b'provider=real-xnu8796-call-lifecycle\0IOCHEAD:\0IOCMAP:\0' if ioclient else
                    b'provider=real-xnu8796-original-exit-context\0DESKROW:\0DESKDESC:\0own-saved-context-not-guaranteed-fault-PC\0' if desktop_exit else
                    b'provider=real-xnu8796-original-exit\0EXITROW:\0EXITMAP:\0' if exit_state else
                    b'provider=real-xnu8796-original-kcdata\0ABORT_DESC:\0ABORT_PAYLOAD:\0' if abort else
                    b'provider=real-xnu8796-sysctl\0SYSCTLMAP:\0malformed-or-unavailable\0' if sysctl else
                    b'provider=real-xnu8796-readonly\0PROCESS: malformed-core-snapshot\0SCHED: tid=\0')
            data[0x1800:0x1800 + len(text)] = text
        return bytes(data)

    good = fixture()
    report = audit.inspect_process_snapshot_provider(good, np.macho(good), np)
    if report['row_capacity'] != 8 or report['body_bytes'] != 256:
        raise AssertionError('Strong bounded process provider positive control failed')
    for label, options in (
        ('weak process snapshot provider', {'weak': True}),
        ('return-only process snapshot stub', {'span': 4}),
        ('process snapshot outside source kernel text', {'kernel_text': False}),
        ('process snapshot consumer not connected', {'marker': False}),
        ('ambiguous process snapshot providers', {'duplicate': True}),
    ):
        data = fixture(**options)
        try:
            audit.inspect_process_snapshot_provider(data, np.macho(data), np)
        except ValueError:
            refused.append(label)
        else:
            raise AssertionError('Invalid process provider was accepted: ' + label)
    def ioclient_inspect(data):
        return audit.inspect_process_snapshot_provider(data, np.macho(data), np, symbol='_nio_ioclient_snapshot',
            markers=(b'provider=real-xnu8796-call-lifecycle', b'IOCHEAD:', b'IOCMAP:'), row_words=24, row_capacity=32)
    report = ioclient_inspect(fixture(ioclient=True))
    if report['row_words'] != 24 or report['row_capacity'] != 32:
        raise AssertionError('Connection lifecycle positive binary control failed')
    for label, options in (('weak connection provider', {'weak': True}),
                           ('tiny connection provider', {'span': 4}),
                           ('connection outside core text', {'kernel_text': False}),
                           ('connection USB consumer absent', {'marker': False}),
                           ('duplicate connection provider', {'duplicate': True})):
        try:
            ioclient_inspect(fixture(ioclient=True, **options))
        except ValueError:
            refused.append(label)
        else:
            raise AssertionError('Invalid connection provider accepted: ' + label)
    actual_r89 = DEVICE.parents[1] / 'out/cand89-local-c1aba09e/kernel.macho'
    if actual_r89.is_file():
        data = actual_r89.read_bytes()
        if hashlib.sha256(data).hexdigest() != '165c1810b92630853007064fbe33ae5c243cb612195244894cb7b2e0ba72effe':
            raise AssertionError('Recorded R89 candidate identity changed')
        try:
            ioclient_inspect(data)
        except ValueError:
            refused.append('actual R89 missing connection lifecycle evidence')
        else:
            raise AssertionError('Actual R89 accepted without lifecycle observer')
    def sysctl_inspect(data):
        return audit.inspect_process_snapshot_provider(data, np.macho(data), np, symbol='_nio_sysctl_snapshot',
            markers=(b'provider=real-xnu8796-sysctl', b'SYSCTLMAP:', b'malformed-or-unavailable'), row_words=32)
    if sysctl_inspect(fixture(sysctl=True))['row_words'] != 32:
        raise AssertionError('Sysctl positive binary control failed')
    for label, options in (('weak sysctl provider', {'weak': True}),
                           ('tiny sysctl provider', {'span': 4}),
                           ('sysctl provider outside kernel text', {'kernel_text': False}),
                           ('sysctl consumer absent', {'marker': False}),
                           ('duplicated sysctl provider', {'duplicate': True})):
        try:
            sysctl_inspect(fixture(sysctl=True, **options))
        except ValueError:
            refused.append(label)
        else:
            raise AssertionError('Invalid sysctl provider accepted: ' + label)
    try:
        sysctl_inspect(fixture())
    except ValueError:
        refused.append('R67 sysctl provider absent')
    else:
        raise AssertionError('Prior kernel without sysctl observer accepted')
    def abort_inspect(data):
        return audit.inspect_process_snapshot_provider(data, np.macho(data), np, symbol='_nio_abort_snapshot',
            markers=(b'provider=real-xnu8796-original-kcdata', b'ABORT_DESC:', b'ABORT_PAYLOAD:'), row_words=208)
    if abort_inspect(fixture(abort=True))['row_words'] != 208:
        raise AssertionError('Abort positive binary control failed')
    for label, options in (('weak abort provider', {'weak': True}),
                           ('tiny abort provider', {'span': 4}),
                           ('abort provider outside core text', {'kernel_text': False}),
                           ('abort consumer absent', {'marker': False}),
                           ('duplicate abort provider', {'duplicate': True})):
        try:
            abort_inspect(fixture(abort=True, **options))
        except ValueError:
            refused.append(label)
        else:
            raise AssertionError('Invalid original-abort provider accepted: ' + label)
    actual_r77 = DEVICE.parents[1] / 'out/cand77-local-76d41343/kernel.macho'
    if actual_r77.is_file():
        data = actual_r77.read_bytes()
        if hashlib.sha256(data).hexdigest() != 'fb3ffa2d7a519dfe5da2cb87db11ff4a0375f6e99fa5c2348753e1c928a55c0c':
            raise AssertionError('Recorded prior R77 input changed')
        try:
            abort_inspect(data)
        except ValueError:
            refused.append('actual R77 has no original abort reason reader')
        else:
            raise AssertionError('Actual R77 incorrectly accepted for missing abort diagnosis')
    def exit_inspect(data):
        return audit.inspect_process_snapshot_provider(data, np.macho(data), np, symbol='_nio_exit_snapshot',
            markers=(b'provider=real-xnu8796-original-exit', b'EXITROW:', b'EXITMAP:'), row_words=24)
    if exit_inspect(fixture(exit_state=True))['row_words'] != 24:
        raise AssertionError('Original exit positive binary control failed')
    for label, options in (('weak exit provider', {'weak': True}),
                           ('tiny exit provider', {'span': 4}),
                           ('exit outside core text', {'kernel_text': False}),
                           ('exit consumer absent', {'marker': False}),
                           ('duplicate exit provider', {'duplicate': True})):
        try:
            exit_inspect(fixture(exit_state=True, **options))
        except ValueError:
            refused.append(label)
        else:
            raise AssertionError('Invalid original-exit provider accepted: ' + label)
    actual_r79 = DEVICE.parents[1] / 'out/cand79-local-fa095d21/kernel.macho'
    if actual_r79.is_file():
        data = actual_r79.read_bytes()
        if hashlib.sha256(data).hexdigest() != '80a4cc495021b41cb41ee14c2cdce22ab01362db3316381f2b467aeadc577598':
            raise AssertionError('Recorded R79 candidate identity changed')
        try:
            exit_inspect(data)
        except ValueError:
            refused.append('actual R79 lacks original exit-stage observer')
        else:
            raise AssertionError('Actual R79 accepted without child exit diagnosis')
    def desktop_inspect(data):
        return audit.inspect_process_snapshot_provider(data, np.macho(data), np, symbol='_nio_desktop_exit_snapshot',
            markers=(b'provider=real-xnu8796-original-exit-context', b'DESKROW:', b'DESKDESC:',
                     b'own-saved-context-not-guaranteed-fault-PC'), row_words=128)
    if desktop_inspect(fixture(desktop_exit=True))['row_words'] != 128:
        raise AssertionError('Named-service exit positive binary control failed')
    for label, options in (('weak desktop exit provider', {'weak': True}),
                           ('tiny desktop exit provider', {'span': 4}),
                           ('desktop exit outside core text', {'kernel_text': False}),
                           ('desktop exit USB consumer absent', {'marker': False}),
                           ('duplicated desktop exit provider', {'duplicate': True})):
        try:
            desktop_inspect(fixture(desktop_exit=True, **options))
        except ValueError:
            refused.append(label)
        else:
            raise AssertionError('Invalid desktop exit provider accepted: ' + label)
    actual_r82 = DEVICE.parents[1] / 'out/cand82-local-5fd3f08f/kernel.macho'
    if actual_r82.is_file():
        data = actual_r82.read_bytes()
        if hashlib.sha256(data).hexdigest() != 'b6ca9cc39db98e306afeb4291ce69fba1c412f49039cb25d47ad826a07226b16':
            raise AssertionError('Recorded prior R82 input changed')
        try:
            desktop_inspect(data)
        except ValueError:
            refused.append('actual R82 lacks named desktop exit context')
        else:
            raise AssertionError('Actual R82 accepted without named desktop exit context')


def execution_snapshot_binary_controls(audit, framework, refused):
    """Require two actual ARM64 entry calls and a strong sleh snapshot provider."""
    sys.path.insert(0, str(framework / 'kits/XnuPrelink'))
    import native_prelink as np
    base = 0xfffffff007000000

    def fixture(*, symbol=True, weak=False, sync=True, irq=True, duplicate=False, marker=True):
        data = bytearray(0x3000)
        segment = struct.pack('<2I16s4Q4I', 0x19, 72, b'__TEXT_EXEC', base, 0x2000, 0, 0x2000, 5, 5, 0, 0)
        records = [('_nio_record_execution', 0x1000, 0x0e, 0), ('_after_record', 0x1100, 0x0e, 0),
                   ('_sleh_synchronous', 0x1200, 0x0f, 0), ('_after_sync', 0x1300, 0x0e, 0),
                   ('_sleh_interrupt_handler_prologue', 0x1400, 0x0e, 0), ('_after_irq', 0x1500, 0x0e, 0),
                   ('_nio_execution_snapshot' if symbol else '_missing_execution_snapshot', 0x1600, 0x0f, 0x80 if weak else 0),
                   ('_after_execution_snapshot', 0x1700, 0x0e, 0)]
        strings, entries = bytearray(b'\0'), bytearray()
        for name, offset, kind, desc in records:
            key = len(strings)
            strings.extend(name.encode() + b'\0')
            entries.extend(struct.pack('<IBBHQ', key, kind, 1, desc, base + offset))
        symtab = struct.pack('<6I', 2, 24, 0x2000, len(records), 0x2200, len(strings))
        data[:32] = struct.pack('<8I', 0xfeedfacf, 0x100000c, 0, 2, 2, 96, 0, 0)
        data[32:104], data[104:128] = segment, symtab
        data[0x1000:0x1800] = struct.pack('<I', 0xd503201f) * (0x800 // 4)
        for offset, enabled in ((0x1200, sync), (0x1400, irq)):
            if enabled:
                struct.pack_into('<I', data, offset, 0x94000000 | (((0x1000 - offset) // 4) & 0x3ffffff))
        if duplicate:
            struct.pack_into('<I', data, 0x1204, 0x94000000 | (((0x1000 - 0x1204) // 4) & 0x3ffffff))
        data[0x2000:0x2000 + len(entries)], data[0x2200:0x2200 + len(strings)] = entries, strings
        if marker:
            text = b'provider=real-xnu8796-exception-entry\0not-live-registers\0'
            data[0x1800:0x1800 + len(text)] = text
        return bytes(data)

    data = fixture()
    report = audit.inspect_execution_snapshot_provider(data, np.macho(data), np)
    if len(report['caller_sites']) != 2 or report['row_words'] != 16:
        raise AssertionError('Actual exception entry positive control failed')
    for label, options in (
        ('missing real sleh execution provider', {'symbol': False}),
        ('weak execution provider', {'weak': True}),
        ('sync entry not connected', {'sync': False}),
        ('irq entry not connected', {'irq': False}),
        ('duplicated sync observer call', {'duplicate': True}),
        ('execution consumer not connected', {'marker': False}),
    ):
        data = fixture(**options)
        try:
            audit.inspect_execution_snapshot_provider(data, np.macho(data), np)
        except ValueError:
            refused.append(label)
        else:
            raise AssertionError('Invalid exception-entry candidate accepted: ' + label)


def process_snapshot_boundary_controls(source, refused):
    """Compile original opaque Mach declarations and reproduce four R63 clashes.

    Every tested typedef/prototype below is extracted from immutable8796 files;
    no replacement task/proc layout or BSD-header suppression is introduced.
    These are declaration tests, not a claim to compile the entire core on Win.
    """
    import re
    def actual(relative, pattern):
        text = (source / relative).read_text()
        match = re.search(pattern, text, re.M)
        if match is None:
            raise AssertionError('Actual8796 boundary declaration absent: ' + relative)
        return match[0]

    patch = (DEVICE / 'patches/xnu-8796/nio-boot-state-observer.patch').read_text()
    prelude = patch.split('diff --git a/osfmk/kern/bsd_kern.c', 1)[1]
    if any(line.startswith('+#include <' + header + '>') for line in prelude.splitlines()
           for header in ('sys/proc.h', 'libkern/libkern.h')):
        raise AssertionError('R63 Mach diagnostic must not include incompatible BSD proc/libkern headers')
    imports = [actual('osfmk/corpses/corpse.c', r'^extern void \*proc_find\(int pid\);'),
               actual('osfmk/kern/task_ident.c', r'^extern int proc_rele\(void\* p\);'),
               actual('osfmk/kern/task_ident.c', r'^extern task_t proc_task\(void\* p\);')]
    norm = lambda text: re.sub(r'\s+', '', text)
    for declaration in imports:
        if norm('+' + declaration) not in norm(prelude):
            raise AssertionError('Snapshot deviates from original8796 opaque process ABI: ' + declaration)
    if '+\tvoid *process = proc_find((int)pid);' not in prelude or '+\tbzero(' in prelude:
        raise AssertionError('Process snapshot gained BSD type/library dependencies')
    task_type = actual('osfmk/mach/mach_types.h', r'^typedef struct task\s+\*task_t[^;]*;')
    proc_type = actual('bsd/sys/kernel_types.h', r'^typedef struct proc \* proc_t;')
    mach_pid = actual('osfmk/kern/bsd_kern.c', r'^extern int proc_pidversion\(void \*p\);')
    mach_cd = actual('osfmk/kern/bsd_kern.c', r'^extern int proc_getcdhash\(void \*p, char \*cdhash\);')
    text = '\n'.join([task_type, *imports, mach_pid, mach_cd])
    text += '\ntask_t actual_process_task(int pid) { void *p = proc_find(pid); task_t t = proc_task(p); proc_rele(p); return t; }\n'
    if sys.platform == 'win32':
        zig = DEVICE.parents[1] / 'toolchain/zig/ziglang/zig.exe'
        compiler = [str(zig), 'cc', '-target', 'aarch64-ios']
    else:
        sdk = subprocess.check_output(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'], text=True).strip()
        compiler = ['xcrun', '--sdk', 'iphoneos', 'clang', '-target', 'arm64-apple-ios17.0', '-isysroot', sdk]
    clashes = [
        ('R63 real Mach/BSD daddr_t clash',
         '#include <stdint.h>\n' + actual('osfmk/libsa/types.h', r'^typedef unsigned int\s+daddr_t;') + '\n' +
         actual('bsd/sys/types.h', r'^typedef int32_t\s+daddr_t;'), 'daddr_t'),
        ('R63 real Mach/BSD clock_t clash',
         actual('osfmk/kern/kern_types.h', r'^typedef\s+struct clock\s+\*clock_t;') + '\n' +
         actual('bsd/arm/_types.h', r'^typedef unsigned long\s+__darwin_clock_t;') + '\n' +
         actual('bsd/sys/_types/_clock_t.h', r'^typedef __darwin_clock_t\s+clock_t;'), 'clock_t'),
        ('R63 real Mach/BSD proc_pidversion clash',
         proc_type + '\n' + mach_pid + '\n' + actual('bsd/sys/proc.h', r'^extern int proc_pidversion\(proc_t\);'), 'proc_pidversion'),
        ('R63 real Mach/BSD proc_getcdhash clash',
         proc_type + '\n' + mach_cd + '\n' + actual('bsd/sys/proc.h', r'^extern int proc_getcdhash\(proc_t, unsigned char \*\);'), 'proc_getcdhash'),
    ]
    with tempfile.TemporaryDirectory() as td:
        path, obj = Path(td) / 'actual-opaque-boundary.c', Path(td) / 'actual-opaque-boundary.o'
        command = [*compiler, '-ffreestanding', '-std=gnu11', '-Werror', '-c', str(path), '-o', str(obj)]
        path.write_text(text)
        result = subprocess.run(command, capture_output=True, text=True)
        if result.returncode:
            raise AssertionError('Original8796 opaque boundary compile failed: ' + result.stderr)
        data = obj.read_bytes()
        if struct.unpack_from('<4I', data) != (0xfeedfacf, 0x100000c, 0, 1):
            raise AssertionError('Opaque boundary test did not compile actual ARM64')
        offset, table = 32, None
        for _ in range(struct.unpack_from('<I', data, 16)[0]):
            kind, length = struct.unpack_from('<II', data, offset)
            if kind == 2:
                table = struct.unpack_from('<4I', data, offset + 8)
            offset += length
        if table is None:
            raise AssertionError('Opaque boundary object missing symbol table')
        start, count, strings, size = table
        undefined = set()
        for index in range(count):
            key, kind, section, _, value = struct.unpack_from('<IBBHQ', data, start + index * 16)
            if kind == 1 and section == 0 and value == 0:
                end = data.find(b'\0', strings + key, strings + size)
                undefined.add(data[strings + key:end].decode())
        if undefined != {'_proc_find', '_proc_task', '_proc_rele'}:
            raise AssertionError('Opaque process ABI changed real kernel imports: ' + repr(undefined))
        for label, bad, token in clashes:
            path.write_text(bad)
            result = subprocess.run(command, capture_output=True, text=True)
            if result.returncode == 0 or token not in result.stderr or not any(
                    word in result.stderr for word in ('conflicting types', 'typedef redefinition')):
                raise AssertionError('Actual R63 declaration clash was not reproduced: ' + label + '\n' + result.stderr)
            refused.append(label)
        # R83 BSD compilation hides struct thread. Compile the actual access
        # expression against the original public declarations, with no layout.
        thread_type = actual('osfmk/mach/mach_types.h', r'^typedef struct thread\s+\*thread_t[^;]*;')
        saved_type = actual('osfmk/mach/arm/thread_status.h', r'^typedef struct arm_saved_state arm_saved_state_t;')
        accessor = actual('osfmk/arm/thread.h', r'^extern struct arm_saved_state\s*\*\s*get_user_regs\(thread_t\);')
        current = actual('osfmk/kern/thread.h', r'^extern thread_t current_thread\(void\) __pure2;')
        desktop = patch.split('+static uint64_t nio_desktop_exit_rows', 1)[1].split('+/* PID1 abort diagnostics:', 1)[0]
        match = re.search(r'^\+\s*(arm_saved_state_t \*saved = [^;]+;)', desktop, re.M)
        if match is None:
            raise AssertionError('Actual desktop saved-state expression absent')
        expression = match[1]
        preface = '\n'.join(['#define __pure2 __attribute__((const))', thread_type, saved_type, accessor, current])
        opaque = preface + '\narm_saved_state_t *actual_desktop_state(void) { ' + expression + ' return saved; }\n'
        path.write_text(opaque)
        result = subprocess.run(command, capture_output=True, text=True)
        if result.returncode:
            raise AssertionError('Actual BSD opaque-thread accessor failed ARM64 compile: ' + result.stderr)
        data = obj.read_bytes()
        if struct.unpack_from('<4I', data) != (0xfeedfacf, 0x100000c, 0, 1):
            raise AssertionError('BSD boundary did not compile actual ARM64')
        offset, table = 32, None
        for _ in range(struct.unpack_from('<I', data, 16)[0]):
            kind, length = struct.unpack_from('<II', data, offset)
            if kind == 2:
                table = struct.unpack_from('<4I', data, offset + 8)
            offset += length
        if table is None:
            raise AssertionError('BSD boundary object missing symbol table')
        start, count, strings, size = table
        thread_imports = set()
        for index in range(count):
            key, kind, section, _, value = struct.unpack_from('<IBBHQ', data, start + index * 16)
            if kind == 1 and section == 0 and value == 0:
                end = data.find(b'\0', strings + key, strings + size)
                thread_imports.add(data[strings + key:end].decode())
        if thread_imports != {'_current_thread', '_get_user_regs'}:
            raise AssertionError('BSD accessor imports changed: ' + repr(thread_imports))
        old = 'arm_saved_state_t *saved = current_thread()->machine.upcb;'
        if expression == old:
            raise AssertionError('R83 private thread dereference returned')
        path.write_text(opaque.replace(expression, old))
        result = subprocess.run(command, capture_output=True, text=True)
        if result.returncode == 0 or "incomplete definition of type 'struct thread'" not in result.stderr:
            raise AssertionError('R83 actual incomplete thread failure not reproduced: ' + result.stderr)
        refused.append('R83 BSD direct private thread field access')
    print(json.dumps({'actual_8796_opaque_boundary_compiled_arm64': True,
                      'BSD_accessor_imports': sorted(thread_imports), 'r83_private_thread_compile_failure_reproduced': True,
                      'actual_core_imports': sorted(undefined), 'r63_actual_declaration_clashes_reproduced': 4,
                      'full_core_compilation': 'requires next macOS CI', 'runtime_verified': False}))


def process_snapshot_source_contract(source):
    """Check actual8796 fields, never promote the host API doubles to a kernel ABI."""
    import re
    patch = (DEVICE / 'patches/xnu-8796/nio-boot-state-observer.patch').read_text()
    if 'a/osfmk/kern/bsd_kern.c' not in patch or 'nio_process_thread_snapshot' not in patch:
        raise AssertionError('Process snapshot missing from actual core compilation unit')
    headers = {
        'thread': (source / 'osfmk/kern/thread.h').read_text(),
        'task': (source / 'osfmk/kern/task.h').read_text(),
        'machine': (source / 'osfmk/arm/thread.h').read_text(),
        'saved': (source / 'osfmk/mach/arm/thread_status.h').read_text(),
        'proc': (source / 'bsd/sys/proc.h').read_text(),
        'processor': (source / 'osfmk/kern/processor.h').read_text(),
        'cpu': (source / 'osfmk/arm/cpu_data_internal.h').read_text(),
    }
    for group, tokens in (
        ('thread', ('thread_id', 'state', 'block_hint', 'wait_event', 'continuation', 'c_switch',
                    'syscalls_unix', 'syscalls_mach', 'sched_pri', 'suspend_count', 'sched_lock',
                    'runq', 'last_processor', 'chosen_processor', 'bound_processor', 'sched_flags',
                    'ast', 'last_run_time', 'last_made_runnable_time', 'wait_result', 'options', 'p_switch')),
        ('task', ('active', 'thread_count', 'suspend_count', 'syscalls_unix', 'syscalls_mach', 'task_lock_try')),
        ('machine', ('arm_saved_state_t', 'upcb')),
        ('saved', ('get_saved_state_pc', 'get_saved_state_lr', 'get_saved_state_sp',
                   'get_saved_state_fp', 'get_saved_state_reg', 'is_saved_state64')),
        ('proc', ('proc_find', 'proc_task', 'proc_rele')),
        ('processor', ('cpu_id', 'state', 'active_thread', 'processor_array')),
        ('cpu', ('cpu_number',)),
    ):
        for token in tokens:
            if not re.search(r'\b' + re.escape(token) + r'\b', headers[group]):
                raise AssertionError('Actual8796 diagnostic API/field absent: ' + group + '/' + token)
    original_sleh = (source / 'osfmk/arm64/sleh.c').read_text()
    for token in ('sleh_synchronous(arm_context_t *context, uint32_t esr, vm_offset_t far)',
                  'sleh_interrupt_handler_prologue(arm_saved_state_t *state, unsigned int type)',
                  'sleh_interrupt_handler_prologue(state, DBG_INTR_TYPE_OTHER);',
                  'sleh_interrupt_handler_prologue(state, type);'):
        if original_sleh.count(token) != 1:
            raise AssertionError('Actual8796 exception-entry anchor changed: ' + token)
    if (patch.count('+\tnio_record_execution(state, 1, esr, far);') != 1 or
            patch.count('+\tnio_record_execution(state, 0, type, 0);') != 1 or
            'unique actual sleh.o' not in (DEVICE / 'scripts/build-usb-debug.py').read_text()):
        raise AssertionError('Execution records must come from two actual entry hooks and sleh.o')
    if 'simple_lock_try(' not in patch or 'task_lock_try(task)' not in patch:
        raise AssertionError('Diagnostic task/scheduler acquisition must remain nonblocking')
    if 'never archive fallbacks' not in (DEVICE / 'scripts/build-usb-debug.py').read_text():
        raise AssertionError('Process provider must be pinned to the actual bsd_kern.o input')
    sysctl_source = (source / 'bsd/kern/kern_newsysctl.c').read_text()
    sysctl_patch = patch.split('diff --git a/bsd/kern/kern_newsysctl.c', 1)[1]
    for stage in range(1, 12):
        if sysctl_patch.count('nio_record_sysctl(' + str(stage) + ',') != 1:
            raise AssertionError('Sysctl stage missing/duplicated: ' + str(stage))
    for field in ('oid_handler', 'oid_kind', 'oid_number'):
        if not re.search(r'\b' + field + r'\b', (source / 'bsd/sys/sysctl.h').read_text()):
            raise AssertionError('Actual8796 sysctl field absent: ' + field)
    for token in ('sysctl(proc_t p, struct sysctl_args *uap,', 'lck_rw_lock_shared(&sysctl_geometry_lock);',
                  'lck_mtx_lock(&sysctl_unlocked_node_lock);', 'error = copyin(uap->name, &name[0], uap->namelen * sizeof(int));',
                  'i = oid_handler(oid, oid->oid_arg1, oid->oid_arg2, req);', 'mac_system_check_sysctlbyname(kauth_cred_get(),'):
        if token not in sysctl_source or '\n-' + token in sysctl_patch:
            raise AssertionError('Actual sysctl execution or lock/policy altered: ' + token)
    if 'unique actual kern_newsysctl.o' not in (DEVICE / 'scripts/build-usb-debug.py').read_text():
        raise AssertionError('Sysctl provider must be the actual BSD compilation unit')
    abort_patch = patch.split('diff --git a/bsd/kern/kern_exit.c', 1)[1]
    original_exit = (source / 'bsd/kern/kern_exit.c').read_text()
    for token in ('int\nabort_with_payload(struct proc *cur_proc, struct abort_with_payload_args *args,',
                  'exit_reason = build_userspace_exit_reason(reason_namespace, reason_code,',
                  'psignal_try_thread_with_reason(p, current_thread(), SIGABRT, exit_reason);'):
        if token not in original_exit:
            raise AssertionError('Original8796 abort anchor absent: ' + token)
    if any(line.startswith('-') and not line.startswith('---') for line in abort_patch.splitlines()):
        raise AssertionError('Abort diagnostics must not remove/change original abort behavior')
    for stage in (1, 2):
        if abort_patch.count('nio_record_abort(' + str(stage) + ',') != 1:
            raise AssertionError('PID1 abort must observe once before/after original kernel copy')
    for field in ('osr_flags', 'osr_bufsize', 'osr_kcd_buf'):
        if field not in (source / 'bsd/sys/reason.h').read_text():
            raise AssertionError('Actual8796 reason field absent: ' + field)
    for name in ('kcdata_iter_valid', 'kcdata_iter_type', 'kcdata_iter_size', 'kcdata_iter_payload', 'kcdata_iter_find_type'):
        if name not in (source / 'osfmk/kern/kcdata.h').read_text():
            raise AssertionError('Original kcdata bound API absent: ' + name)
    if 'unique actual kern_exit.o' not in (DEVICE / 'scripts/build-usb-debug.py').read_text():
        raise AssertionError('Abort provider must come from the actual kern_exit.o input')
    # Every new exit checkpoint must surround the real immutable8796 call,
    # never a replacement function, changed return, skip or policy exception.
    exit_pairs = (
        (2, 3, 'error = proc_transstart(p, 1, (jetsam_flags ? 1 : 0));'),
        (4, 5, 'sig_lock_to_exit(p);'),
        (8, 9, 'proc_handle_critical_exit(p, rv);'),
        (10, 11, 'proc_crash_coredump(p);'),
        (12, 13, 'sync(p, (void *)NULL, (int *)NULL);'),
        (14, 15, '(void)sys_perf_notify(self, proc_getpid(p));'),
        (17, 18, 'task_terminate_internal(task);'))
    added_exit = '\n'.join(line[1:] for line in abort_patch.splitlines() if line.startswith(('+', ' ')))
    for stage in range(1, 20):
        if abort_patch.count('nio_record_exit(' + str(stage) + ',') != 1:
            raise AssertionError('Original exit stage missing or duplicated: ' + str(stage))
    for before, after, call in exit_pairs:
        if call not in original_exit:
            raise AssertionError('Immutable8796 exit call absent: ' + call)
        expression = (r'nio_record_exit\(' + str(before) + r',[^;]+;\s*' + re.escape(call) +
                      r'\s*nio_record_exit\(' + str(after) + r',')
        if not re.search(expression, added_exit):
            raise AssertionError('Original exit call not bracketed without changes: ' + call)
    proc_header = (source / 'bsd/sys/proc_internal.h').read_text()
    for field in ('p_ppid', 'p_name', 'p_stat', 'p_flag', 'p_lflag', 'p_crash_behavior', 'p_xstat', 'exit_thread'):
        if not re.search(r'\b' + field + r'\b', proc_header):
            raise AssertionError('Original8796 process field missing: ' + field)
    mac_patch = (DEVICE / 'patches/xnu-8796/nio-skip-incompatible-security-kexts.patch').read_text()
    if 'OSKext::start' in mac_patch or any(line.startswith('-') and not line.startswith('---') for line in mac_patch.splitlines()):
        raise AssertionError('Sandbox restoration must retain original OSKext and MAC behavior')
    mac_source = (source / 'security/mac_base.c').read_text()
    mac_header = (source / 'security/mac_policy.h').read_text()
    mac_ops = re.findall(r'\*\s*(mpo_\w+)\s*;', mac_header.split('struct mac_policy_ops {', 1)[1].split('\n};', 1)[0])
    if ('#define MAC_POLICY_OPS_VERSION 82' not in mac_header or len(mac_ops) != 335 or
            [mac_ops.index(name) for name in ('mpo_policy_init', 'mpo_policy_initbsd')] != [115, 116]):
        raise AssertionError('Original8796 Sandbox MAC callback layout differs from actual20F66')
    for call, counter, count in (('(*(mpc->mpc_ops->mpo_policy_init))(mpc);', 'nio_sandbox_policy_init_calls', 1),
                                 ('(*(mpc->mpc_ops->mpo_policy_initbsd))(mpc);', 'nio_sandbox_policy_bsd_calls', 2)):
        if mac_source.count(call) != count or mac_patch.count(call) != count or mac_patch.count('++' + counter) != count:
            raise AssertionError('Original MAC callback or post-call count altered: ' + call)
    build_usb = (DEVICE / 'scripts/build-usb-debug.py').read_text()
    if 'unique actual mac_base.o' not in build_usb or "'_nio_sandbox_load_status')" not in build_usb:
        raise AssertionError('Sandbox observations and load status must be the actual MAC provider, never a fallback')
    bootstrap_patch = (DEVICE / 'patches/xnu-8796/nio-skip-security-extensions.patch').read_text()
    bootstrap_added = '\n'.join(line[1:] for line in bootstrap_patch.splitlines()
                                if line.startswith('+') and not line.startswith('+++'))
    if ('extern volatile int nio_sandbox_load_status;' not in bootstrap_added or
            re.search(r'(?m)^volatile int nio_sandbox_load_status\b', bootstrap_added) or
            '+volatile int nio_sandbox_load_status = -1;' not in mac_patch):
        raise AssertionError('R85 load-status storage must reside in mac_base.o, never bootstrap __KLDDATA')
    if "('_nio_abort_snapshot', '_nio_exit_snapshot', '_nio_desktop_exit_snapshot')" not in build_usb:
        raise AssertionError('Exit provider must be the unique real kern_exit.o')
    if abort_patch.count('nio_record_desktop_exit(p, rv, exit_reason);') != 1:
        raise AssertionError('Named desktop context must observe original exit entry exactly once')
    desktop = abort_patch.split('+static uint64_t nio_desktop_exit_rows', 1)[1].split('+/* PID1 abort diagnostics:', 1)[0]
    if ('p == current_proc()' not in desktop or 'get_user_regs(current_thread())' not in desktop or
            'current_thread()->' in desktop or 'MACH_KERNEL_PRIVATE' in abort_patch or
            'proc_uniqueid(p)' not in desktop):
        raise AssertionError('Desktop context must use the original opaque BSD accessor and copy self-thread only')
    if (not re.search(r'^extern struct arm_saved_state\s*\*\s*get_user_regs\(thread_t\);', headers['machine'], re.M) or
            not re.search(r'get_user_regs\(thread_t thread\)\s*\{\s*return thread->machine\.upcb;\s*\}',
                          (source / 'osfmk/arm64/status.c').read_text())):
        raise AssertionError('Original8796 get_user_regs declaration/implementation changed')
    for field in ('proc_uniqueid', 'current_proc'):
        if field not in ((source / 'bsd/sys/proc.h').read_text() + proc_header):
            raise AssertionError('Original8796 desktop identity API absent: ' + field)
    if '#include <arm/thread.h>' not in abort_patch or 'nio_desktop_exit_snapshot' in (DEVICE / 'package/LinkStubs.c').read_text():
        raise AssertionError('Desktop snapshot must compile actual ARM state, never a fallback')
    print(json.dumps({'actual_8796_snapshot_fields_checked': True, 'sysctl_eleven_real_sites_checked': True,
                      'named_desktop_own_thread_and_uniqueid_only': True,
                      'original_exit19_sites_and7_call_pairs_checked': True,
                      'original_abort_and_kcdata_sites_checked': True, 'host_layout_not_used_for_kernel': True,
                      'full_core_compilation': 'required in the next macOS CI, not claimed from Windows',
                      'runtime_verified': False}))


def native_pan_binary_controls(audit, framework, refused):
    """Refuse absent/reordered scopes and disabled CPU/context PAN protection."""
    sys.path.insert(0, str(framework / 'kits/XnuPrelink'))
    import native_prelink as np
    base = 0xfffffff007000000
    pairs = (('_copyin', '__bcopyin'), ('_copyout', '__bcopyout'),
             ('_copyinstr', '__bcopyinstr'), ('_copyin_atomic32', '__copyin_atomic32'),
             ('_copyin_atomic64', '__copyin_atomic64'),
             ('_copyin_atomic32_wait_if_equals', '__copyin_atomic32_wait_if_equals'),
             ('_copyout_atomic32', '__copyout_atomic32'), ('_copyout_atomic64', '__copyout_atomic64'))

    def fixture(*, mutation=''):
        data = bytearray(0x6000)
        segment = struct.pack('<2I16s4Q4I', 0x19, 72, b'__TEXT_EXEC', base, 0x4000, 0, 0x4000, 5, 5, 0, 0)
        data[0x1000:0x4000] = struct.pack('<I', 0xd503201f) * (0x3000 // 4)
        records = []
        for index, (name, target) in enumerate(pairs):
            at = 0x1000 + index * 0x200
            low = at + 0x100
            records += [(name, at), (target, low)]
            words = [0xd500409f, 0x94000000 | ((low - (at + 4)) // 4), 0xd500419f, 0xd65f03c0]
            if index == 0:
                if mutation == 'clear-absent': words[0] = 0xd503201f
                if mutation == 'restore-absent': words[2] = 0xd503201f
                if mutation == 'reversed': words[0], words[2] = words[2], words[0]
                if mutation == 'wrong-copy': words[1] += 1
                if mutation == 'duplicate-clear': words[3] = words[0]
            struct.pack_into('<4I', data, at, *words)
            struct.pack_into('<I', data, low, 0xd65f03c0)
        for index, name in enumerate(('_arm_init_cpu', '_arm_init_idle_cpu', '_machine_switch_context')):
            at = 0x2000 + index * 0x100
            records.append((name, at))
            word = 0xd5384268 if index == 2 else 0xd500419f
            if mutation == 'cpu-protection-absent' and index == 0: word = 0xd503201f
            if mutation == 'context-assert-absent' and index == 2: word = 0xd503201f
            struct.pack_into('<2I', data, at, word, 0xd65f03c0)
        records.append(('_after_pan_functions', 0x2300))
        strings, entries = bytearray(b'\0'), bytearray()
        for name, at in records:
            key = len(strings)
            strings.extend(name.encode() + b'\0')
            entries.extend(struct.pack('<IBBHQ', key, 0x0f, 1, 0, base + at))
        symtab = struct.pack('<6I', 2, 24, 0x4000, len(records), 0x4800, len(strings))
        data[:32] = struct.pack('<8I', 0xfeedfacf, 0x100000c, 0, 2, 2, 96, 0, 0)
        data[32:104], data[104:128] = segment, symtab
        data[0x4000:0x4000 + len(entries)], data[0x4800:0x4800 + len(strings)] = entries, strings
        return bytes(data)

    data = fixture()
    report = audit.inspect_native_pan_scopes(data, np.macho(data), np)
    if len(report['copy_scopes']) != 8 or report['global_pan_disabled']:
        raise AssertionError('Native PAN scoped-copy binary positive control failed')
    for label in ('clear-absent', 'restore-absent', 'reversed', 'wrong-copy', 'duplicate-clear',
                  'cpu-protection-absent', 'context-assert-absent'):
        data = fixture(mutation=label)
        try:
            audit.inspect_native_pan_scopes(data, np.macho(data), np)
        except ValueError:
            refused.append('PAN binary ' + label)
        else:
            raise AssertionError('Invalid native PAN candidate accepted: ' + label)


def console_compile_controls(source, framework, refused):
    """Check actual8796 make rule expansion for all four console/open objects."""
    import re
    import shutil
    prepare=load('actual_console_compiler_adapter',DEVICE/'scripts/prepare-ios16-ci.py')
    raw=subprocess.check_output(['git','-C',str(framework),'show',prepare.FRAMEWORK_COMMIT+':scripts/build-xnu-4k-baseline.sh'],text=True)
    adapted=prepare.adapt_console_compile_flags(raw)
    if prepare.adapt_console_compile_flags(adapted)!=adapted:raise AssertionError('Console compiler adapter not idempotent')
    marker='# NIO real console byte path: actual8796 per-object compiler flags'
    block=adapted[adapted.index(marker):adapted.index('OWNER_CACHE_STAMP=',adapted.index(marker))]
    rules=(source/'makedefs/MakeInc.rule').read_text()
    if '${$@_CFLAGS_ADD}' not in rules or 'P_RULE_1A=' not in rules:raise AssertionError('Actual8796 C/C++ per-file rule absent')
    make=shutil.which('make') or str(DEVICE.parents[1]/'toolchain/bin/make.exe')
    names=('serial_console.o','pe_kprintf.o','printf.o','IOUserClient.cpo')
    with tempfile.TemporaryDirectory() as td:
        path=Path(td)/'Makefile'
        path.write_text('.PHONY: '+ ' '.join(names)+'\n'+ ' '.join(names)+':\n\t@echo NIO_$@=${$@_CFLAGS_ADD}\n')
        for mode in (0,1):
            shell='EXTRA_MAKE_ARGS=(); XNU_NIO_VOLATILE_DATA='+str(mode)+';\n'+block+'\nprintf "%s\\n" "${EXTRA_MAKE_ARGS[@]}"\n'
            args=subprocess.run([shutil.which('bash')or'bash','-s'],input=shell,capture_output=True,text=True,check=True).stdout.splitlines()
            if len(args)!=4:raise AssertionError('Console compiler arguments duplicated/missing')
            result=subprocess.run([make,'-f',str(path),*args,*names],capture_output=True,text=True,check=True)
            for name in names:
                if result.stdout.splitlines().count('NIO_'+name+'=-DXNU_NIO_VOLATILE_DATA='+str(mode))!=1:raise AssertionError('Actual per-file macro not consumed:'+name)
    try:prepare.adapt_console_compile_flags('unrelated shell source')
    except ValueError:refused.append('unrelated console compiler flag anchor refused')
    else:raise AssertionError('Unknown console build source accepted')
    print(json.dumps({'actual8796_perfile_make_flags':list(names),'both0and1_consumed':True,'no_global_extra_flags_enabled':True,'runtime_verified':False}))


def native_pan_source_controls(source, framework, refused):
    """Reproduce R66 using actual8796 make expansion/header/copyio function bytes."""
    import re
    import shutil
    import shlex
    prepare = load('nio_pan_adapter', DEVICE / 'scripts/prepare-ios16-ci.py')
    build = (framework / 'scripts/build-xnu-4k-baseline.sh').read_text()
    # Test from the pinned unadapted entry even after prepare() has run locally.
    adapted = prepare.adapt_native_pan_flags(build)
    if prepare.adapt_native_pan_flags(adapted) != adapted:
        raise AssertionError('PAN make adapter is not idempotent')
    old = '  CFLAGS_EXTRA="$EXTRA_CFLAGS" "${EXTRA_MAKE_ARGS[@]}"'
    new = ('  CFLAGS_EXTRA="$EXTRA_CFLAGS" '
           'RC_NONARCH_CFLAGS="${RC_NONARCH_CFLAGS:-} -DXNU_NATIVE_PAN=$NATIVE_PAN" '
           '"${EXTRA_MAKE_ARGS[@]}"')
    original = adapted.replace(new, old)
    if original == adapted or adapted.count(new) != 1:
        raise AssertionError('Actual PAN argument replacement absent/ambiguous')
    # Execute the actual adapted shell argv line with a read-only fake make
    # capture. Existing flags and the0/1value must reach the8796 carrier once.
    invocation = next(line for line in adapted.splitlines() if new in line).rstrip().removesuffix('\\')
    for mode in (0, 1):
        script = ('make() { printf "%s\\n" "$@"; }; '
                  'EXTRA_CFLAGS="-DXNU_NATIVE_PAN=' + str(mode) + '"; '
                  'RC_NONARCH_CFLAGS="-DNIO_PRESERVE_CALLER=7"; NATIVE_PAN=' + str(mode) + '; '
                  'EXTRA_MAKE_ARGS=(); make ' + invocation + '\n')
        result = subprocess.run([shutil.which('bash') or 'bash', '-s'], input=script,
                                capture_output=True, text=True)
        expected = 'RC_NONARCH_CFLAGS=-DNIO_PRESERVE_CALLER=7 -DXNU_NATIVE_PAN=' + str(mode)
        if result.returncode or result.stdout.splitlines().count(expected) != 1:
            raise AssertionError('Actual PAN shell argv carrier failed: ' + result.stdout + result.stderr)
    for bad in ('unrelated shell source', original + '\n' + old):
        try:
            prepare.adapt_native_pan_flags(bad)
        except ValueError:
            refused.append('unknown/ambiguous PAN make argument refused')
        else:
            raise AssertionError('Unknown PAN build script accepted')
    source_def = (source / 'makedefs/MakeInc.def').read_text()
    make_block = re.search(r'(?m)^ifdef RC_NONARCH_CFLAGS\nOTHER_CFLAGS = .*\nendif', source_def)[0]
    flags_block = re.search(r'(?m)^CFLAGS_GEN = .*?(?=\n\n)', source_def, re.S)[0]
    # Apply only the existing production compatibility deletion to this exact
    # source block, as the real75-patch build does; never invent make flags.
    compatibility = (DEVICE / 'patches/xnu-8796/linux-clang-auto-var-init.patch').read_text()
    removals = [line[1:] for line in compatibility.splitlines() if line.startswith('-') and not line.startswith('---')]
    if len(removals) != 1 or flags_block.count(removals[0]) != 1:
        raise AssertionError('Actual8796 production compiler-compatibility anchor changed')
    flags_block = flags_block.replace(removals[0] + '\n', '', 1)
    if 'CFLAGS_EXTRA' in source_def:
        raise AssertionError('R66 unused8796flag reproduction requires the fixed unadapted source')
    copyio = (source / 'osfmk/arm64/copyio.c').read_text()
    accessors = copyio[copyio.index('static inline void\nuser_access_enable'):copyio.index('/*\n * Copy sizes bigger')]
    names = ('copyin', 'copyout', 'copyinstr', 'copyin_atomic32', 'copyin_atomic64',
             'copyin_atomic32_wait_if_equals', 'copyout_atomic32', 'copyout_atomic64')
    bodies = []
    for name in names:
        start = copyio.index('\nint\n' + name + '(') + 1
        end = copyio.index('\n}\n', start) + 3
        bodies.append(copyio[start:end])
    prefix = '''typedef unsigned long long user_addr_t;
typedef unsigned long vm_size_t;
typedef unsigned long uintptr_t;
typedef unsigned long size_t;
typedef unsigned uint32_t;
typedef unsigned long long uint64_t;
#define __improbable(x) (x)
#define EXDEV 18
#define EFAULT 14
#define ENAMETOOLONG 63
#define COPYIO_IN 1
#define COPYIO_OUT 2
#define COPYIO_ALLOW_KERNEL_TO_KERNEL 4
#define COPYIO_VALIDATE_USER_ONLY 8
#define COPYIO_ATOMIC 16
extern void panic(const char *, ...) __attribute__((noreturn));
#define assert(x) do { if(!(x)) panic("original PAN invariant"); } while(0)
extern int copy_validate(user_addr_t,uintptr_t,vm_size_t,unsigned);
extern int copyin_kern(user_addr_t,void *,vm_size_t),copyout_kern(const void *,user_addr_t,vm_size_t);
extern int _bcopyin(const char *,void *,vm_size_t),_bcopyout(const void *,char *,vm_size_t);
extern int _bcopyinstr(const char *,char *,vm_size_t,vm_size_t *);
extern int _copyin_atomic32(const char *,uint32_t *),_copyin_atomic64(const char *,uint64_t *);
extern int _copyin_atomic32_wait_if_equals(const char *,uint32_t);
extern int _copyout_atomic32(uint32_t,const char *),_copyout_atomic64(uint64_t,const char *);
'''
    patch = (DEVICE / 'patches/xnu-8796/native-arm-pan.patch').read_text()
    macro = '\n'.join(line[1:] for line in patch.splitlines() if line.startswith('+') and not line.startswith('+++'))
    header = (source / 'pexpert/pexpert/arm64/BCM2837.h').read_text()
    anchor = '#define __ARM64_PMAP_SUBPAGE_L1__ 1\n'
    if header.count(anchor) != 1:
        raise AssertionError('Actual8796 BCM2837 header changed')
    header = header.replace(anchor, anchor + '\n' + macro + '\n')
    compiler = ([str(DEVICE.parents[1] / 'toolchain/zig/ziglang/zig.exe'), 'clang',
                 '-target', 'arm64-apple-ios17.0'] if sys.platform == 'win32' else
                ['xcrun', '--sdk', 'iphoneos', 'clang', '-target', 'arm64-apple-ios17.0'])
    make = str(DEVICE.parents[1] / 'toolchain/bin/make.exe') if sys.platform == 'win32' else shutil.which('make')
    if not make or not Path(make).is_file():
        raise AssertionError('Actual GNU make required for the PAN flag-consumption regression')
    modes = (('r66-extra-only', False, 1, False), ('enabled', True, 1, True), ('disabled', True, 0, False))
    with tempfile.TemporaryDirectory() as directory:
        directory = Path(directory)
        h = directory / 'actual-BCM2837.h'
        h.write_text(header)
        c = directory / 'actual-copyio.c'
        c.write_text('#include "' + h.as_posix() + '"\n' + prefix + accessors + '\n'.join(bodies))
        m = directory / 'actual-flags.mk'
        # These are original MakeInc.def definitions, not invented flag wiring.
        m.write_text(make_block + '\n' + flags_block + '\n$(info NIO_FLAGS=$(CFLAGS_GEN))\nall:;\n')
        for label, fixed, mode, enabled in modes:
            args = ['CFLAGS_EXTRA=-DXNU_NATIVE_PAN=' + str(mode)]
            if fixed:
                args.append('RC_NONARCH_CFLAGS=-DNIO_PRESERVE_CALLER=7 -DXNU_NATIVE_PAN=' + str(mode))
            result = subprocess.run([make, '-f', str(m), *args], capture_output=True, text=True)
            if result.returncode:
                raise AssertionError('Actual8796make expansion failed: ' + result.stdout + result.stderr)
            line = next(line for line in result.stdout.splitlines() if line.startswith('NIO_FLAGS='))
            flags = shlex.split(line.partition('=')[2])
            if fixed and '-DNIO_PRESERVE_CALLER=7' not in flags:
                raise AssertionError('Existing make flags were overwritten')
            obj = directory / (label + '.o')
            command = [*compiler, '-O2', '-march=armv8.1-a', '-ffreestanding', '-Werror',
                       *flags, '-c', str(c), '-o', str(obj)]
            result = subprocess.run(command, capture_output=True, text=True)
            if result.returncode:
                raise AssertionError('Actual8796copyio PAN compilation failed: ' + result.stdout + result.stderr)
            data = obj.read_bytes()
            if struct.unpack_from('<4I', data) != (0xfeedfacf, 0x100000c, 0, 1):
                raise AssertionError('PAN test did not produce an actualARM64 MachO')
            at, text, table = 32, None, None
            for _ in range(struct.unpack_from('<I', data, 16)[0]):
                kind, length = struct.unpack_from('<II', data, at)
                if kind == 2:
                    table = struct.unpack_from('<4I', data, at + 8)
                if kind == 0x19:
                    for i in range(struct.unpack_from('<I', data, at + 64)[0]):
                        sec = at + 72 + i * 80
                        if data[sec:sec + 16].split(b'\0')[0] == b'__text':
                            va, size = struct.unpack_from('<QQ', data, sec + 32)
                            offset = struct.unpack_from('<I', data, sec + 48)[0]
                            text = data[offset:offset + size]
                at += length
            if text is None or table is None:
                raise AssertionError('Actual PAN object lacks code/symbol evidence')
            a, n, strings, size = table
            symbols = {}
            for i in range(n):
                key, kind, section, _, value = struct.unpack_from('<IBBHQ', data, a + i * 16)
                if kind & 0x0e == 0x0e and kind & 1:
                    end = data.find(b'\0', strings + key, strings + size)
                    symbols[data[strings + key:end].decode()] = value
            for name in names:
                start = symbols['_' + name]
                end = min([value for value in symbols.values() if value > start] + [len(text)])
                words = struct.unpack('<' + str((end - start) // 4) + 'I', text[start:end])
                clears = [i for i, word in enumerate(words) if word == 0xd500409f]
                restores = [i for i, word in enumerate(words) if word == 0xd500419f]
                if enabled:
                    if len(clears) != 1 or len(restores) != 1 or clears[0] >= restores[0]:
                        raise AssertionError('Original PAN copy scope not generated: ' + label + '/' + name)
                    if not any(word & 0xfc000000 == 0x94000000 for word in words[clears[0] + 1:restores[0]]):
                        raise AssertionError('Original copy call is not inside PAN scope')
                elif clears or restores:
                    raise AssertionError('R66/disabled original macro mode unexpectedly generated PAN')
    refused.append('R66 real8796 CFLAGS_EXTRA leaves all8PAN scopes absent')
    print(json.dumps({'actual_8796_make_definitions_expanded': True, 'actual_BCM2837_header': True,
                      'actual_copyio_functions_compiled': len(names), 'actual_arm64_modes': len(modes),
                      'r66_missing_scope_reproduced': True, 'preserved_existing_RC_NONARCH_CFLAGS': True,
                      'global_pan_disabled': False, 'runtime_verified': False}))


def aes_provider_controls(audit, framework, donor, refused, soc=None, xnu_source=None):
    """Measure the real20F66 table and refuse mutated identities/old candidates."""
    builder = load('nio_aes_controls', DEVICE / 'scripts/build-nio-aes.py')
    sys.path.insert(0, str(framework / 'kits/XnuPrelink'))
    import native_prelink as np
    data = donor.read_bytes()
    image, slots = builder.measure(data, np)
    if len(slots) != 181 or len(builder.OWN) != 19:
        raise AssertionError('Actual20F66 AES measurement changed')
    # Measure the unchanged relocated donor closure too. This proves the
    # rigid slide, not a claim that a software provider has run on the phone.
    for address, label in ((builder.TEXT + 0x18, 'AES wrong real class size'),
                           (builder.TABLE - 16, 'AES wrong metaclass pointer'),
                           (builder.TABLE + 16, 'AES wrong destructor slot'),
                           (builder.TEXT + 0x3e0, 'AES wrong algorithm getter')):
        changed = bytearray(data)
        at = np.backed_offset(image['segments'], address, 1, len(data))
        changed[at] ^= 1
        try:
            builder.measure(changed, np)
        except ValueError:
            refused.append(label)
        else:
            raise AssertionError('Invalid originalAES accepted: ' + label)
    source = Path(os.environ.get('NIO_AES_SOURCE', str(DEVICE.parents[1] / 'tmp/ios16-aes-qualification')))
    if source.is_dir():
        if subprocess.check_output(['git', '-C', str(source), 'rev-parse', 'HEAD'], text=True).strip() != builder.SOURCE:
            raise AssertionError('SoftwareAES local source revision differs')
        for name, digest in (('NativeAES.cpp', builder.SOURCE_HASH), ('OriginalAESABI.h', builder.HEADER_HASH)):
            builder.read_pinned_source(source, name, digest)
    # Execute the real pinned resolver, not a handwritten module fixture.
    from unixnu.cli import parser as source_parser
    from unixnu.config import Context as SourceContext
    from unixnu import feeds as source_feeds
    argv = ['status', '--json', '-D', str(DEVICE), '--out',
            os.environ.get('UNIXNU_OUT', str(DEVICE / 'out/qualification'))]
    for name, variable in (('driver:ArmCpu', 'ARMCPU_SOURCE'),):
        if os.environ.get(variable):
            argv += ['--local-module', name + '=' + os.environ[variable]]
    # Reuse only already-resolved SoC/XNU paths to stay offline.
    for name, path in (('soc:sm8250', soc), ('refer:xnu', xnu_source)):
        if path:
            argv += ['--local-module', name + '=' + str(path)]
    positive_config = source_parser().parse_args(argv + ['--local-module', 'driver:SoftwareAES=' + str(source)])
    for_ref = SourceContext(positive_config)
    actual = source_feeds.resolve(for_ref)
    proof = audit.inspect_aes_source(actual.get(('driver', 'SoftwareAES')), source)
    if Path(proof['path']) != source.resolve() or proof['revision'] != builder.SOURCE:
        raise AssertionError('Real resolver did not retain the exact preflight AES checkout')
    for label, module, expected_path in (
            ('R76 actual resolver without checked AES override',
             source_feeds.resolve(SourceContext(source_parser().parse_args(argv))).get(('driver', 'SoftwareAES')), source),
            ('wrong expected AES path', actual.get(('driver', 'SoftwareAES')), source.parent / 'unselected-aes')):
        try:
            audit.inspect_aes_source(module, expected_path)
        except ValueError:
            refused.append(label)
        else:
            raise AssertionError('Actual AES source mismatch accepted: ' + label)
    old_checkout = source.parent / 'ios16-aes-qualification'
    if old_checkout.is_dir() and old_checkout.resolve() != source.resolve():
        old = source_feeds.resolve(SourceContext(source_parser().parse_args(
            argv + ['--local-module', 'driver:SoftwareAES=' + str(old_checkout)])))
        try:
            audit.inspect_aes_source(old.get(('driver', 'SoftwareAES')))
        except ValueError:
            refused.append('actual old4a45326 AES checkout rejected by resolved-source guard')
        else:
            raise AssertionError('Old actual SoftwareAES checkout accepted by R76 source fix')
    adapter = load('nio_aes_recipe_adapter', DEVICE / 'scripts/prepare-ios16-ci.py')
    catalog = (framework / 'components.toml').read_text()
    if 'build = ["build-nio-aes.py"]' not in catalog or 'build = ["build-arm-driver.py", "SoftwareAES"]' in catalog:
        raise AssertionError('Actual selected AES recipe still consumes17.7 bindings')
    print(json.dumps({'actual20F66AESslots': 181, 'owned': 19, 'ancestors': 162,
                      'size': 0x120, 'actual_recipe_selected': True, 'source_checked': source.is_dir(),
                      'runtime_verified': False}))
    previous = DEVICE.parents[1] / 'out/cand75-local-d9f6038c/kernel.macho'
    if previous.is_file():
        old_data = previous.read_bytes()
        try:
            audit.inspect_aes_provider(old_data, np.macho(old_data), np)
        except ValueError:
            refused.append('actual R75 software-only provider lacks nonce KDF and consumer counters')
        else:
            raise AssertionError('Actual failing R75 AES provider accepted for the nonce fix')


def readonly_systemos_controls(source, framework):
    """Replay the actual mount consumer with bounded API doubles, not an ABI claim."""
    import re
    import ctypes
    import shutil
    prepare = load('readonly_systemos_adapter', DEVICE / 'scripts/prepare-ios16-ci.py')
    raw = subprocess.check_output(['git', '-C', str(framework), 'show',
                                  prepare.FRAMEWORK_COMMIT + ':scripts/build-xnu-4k-baseline.sh'], text=True)
    adapted = prepare.adapt_readonly_systemos_gate(raw)
    if prepare.adapt_readonly_systemos_gate(adapted) != adapted:
        raise AssertionError('Readonly union gate must be idempotent')
    start = adapted.index('if [ "$OWNER_UNION_SYSTEMOS" = 1 ] &&')
    block = adapted[start:adapted.index('\nfi', start) + 3]
    for mount, trust, startup, fallback, good in ((1,1,0,0,True),(0,1,0,0,False),
                                               (1,0,0,0,False),(1,1,1,0,False),(1,1,0,1,False)):
        script = f'OWNER_UNION_SYSTEMOS=1; OWNER_CACHE_MOUNT={mount}; OWNER_ROOT_TRUST={trust}; OWNER_CACHE_STARTUP={startup}; OWNER_CRYPTEX_FILES={fallback};\n' + block
        result = subprocess.run([shutil.which('bash') or 'bash', '-s'], input=script, capture_output=True, text=True)
        if (result.returncode == 0) != good:
            raise AssertionError('Actual readonly union dependency failed: ' + script)
    patch = (DEVICE / 'patches/xnu-8796/offline-owner-systemos-mount.patch').read_text()
    lo, hi = patch.index('+#if defined(XNU_OWNER_CACHE_MOUNT)'), patch.index('+#if defined(XNU_OWNER_DATA_MOUNT)')
    actual = '\n'.join(line[1:] for line in patch[lo:hi].splitlines() if line.startswith('+'))
    if ('native_verified_block_volume_authorized(actual, volume)' not in actual or
            'native_verified_block_root_authorized(root_device)' not in actual or
            'path_bound' not in actual):
        raise AssertionError('Separate root/cache/path binding must remain enforced')
    for token in ('CONFIG_UNION_MOUNTS', 'MNT_UNION', 'rootvnode'):
        if token not in (source / 'bsd/vfs/vfs_syscalls.c').read_text():
            raise AssertionError('Actual8796 native union API absent')
    rule = (source / 'makedefs/MakeInc.rule').read_text()
    if '${$@_CFLAGS_ADD}' not in rule:
        raise AssertionError('Actual8796 per-file flag carrier absent')
    prefix = r'''#include <stdint.h>
#include <stddef.h>
#define XNU_OWNER_CACHE_MOUNT 1
#define XNU_OWNER_UNION_SYSTEMOS 1
#define XNU_OWNER_CACHE_STARTUP 0
#define XNU_OWNER_BOOT_MANIFEST 0
#define XNU_OWNER_DATA_MOUNT 0
#define CONFIG_UNION_MOUNTS 1
#define DEVELOPMENT 1
#define DEBUG 0
#define EINVAL 22
#define ENOENT 2
#define EAUTH 80
#define NODEV (-1)
#define NULLVP ((vnode_t)0)
#define USER_ADDR_NULL 0
#define MNT_RDONLY 1
#define MNT_UNION 32
#define VREG 1
#define VDIR 2
typedef int dev_t;typedef unsigned long long user_addr_t,user64_addr_t;
typedef void *proc_t;
struct fs {const char *f_fstypename;};
typedef struct mount_obj {uint64_t flags;int device;struct fs fs;} *mount_t;
typedef struct vnode {mount_t m;mount_t covered;int type;} *vnode_t;
struct mount_args {user_addr_t type,path;int flags;user_addr_t data;};
static struct mount_obj os_mount={1,10,{"apfs"}},cache_mount={33,20,{"apfs"}};
static struct vnode os_root={&os_mount,&cache_mount,VDIR},cache_root={&cache_mount,0,VDIR},cache_file={&cache_mount,0,VREG};
static vnode_t rootvnode=&os_root;
static unsigned mode,mount_calls,put_calls,root_checks,cache_checks,copy_calls;
static void *memcpy(void*d,const void*s,size_t n){for(size_t i=0;i<n;++i)((volatile char*)d)[i]=((const char*)s)[i];return d;}
static size_t strlen(const char*s){size_t n=0;while(s[n])++n;return n;}
static int strcmp(const char*a,const char*b){while(*a && *a==*b){++a;++b;}return (unsigned char)*a-(unsigned char)*b;}
static size_t strlcpy(char*d,const char*s,size_t n){size_t len=strlen(s);if(n){size_t m=len<n-1?len:n-1;memcpy(d,s,m);d[m]=0;}return len;}
static mount_t vnode_mount(vnode_t v){return v->m;}
static vnode_t vfs_devvp(mount_t m){return m==&os_mount?&os_root:&cache_root;}
static dev_t vnode_specrdev(vnode_t v){return v->m->device;}
static void vnode_put(vnode_t v){(void)v;++put_calls;}
static uint64_t vfs_flags(mount_t m){return m->flags;}
static struct fs *vfs_statfs(mount_t m){return &m->fs;}
static mount_t vnode_mountedhere(vnode_t v){return v->covered;}
static int vnode_vtype(vnode_t v){return v->type;}
static void *vfs_context_current(void){return 0;}
static int copyout(const void*data,user_addr_t at,size_t n){(void)data;(void)at;(void)n;++copy_calls;return mode==3?14:0;}
static int mount(proc_t p,struct mount_args*q,int32_t*r){(void)p;(void)r;++mount_calls;if(q->flags!=33)return 99;if(mode==4)return 5;rootvnode=&cache_root;return 0;}
static int vnode_lookup(const char*path,int flags,vnode_t*out,void*ctx){(void)flags;(void)ctx;
 if(!strcmp(path,"/")){if(mode==5)return 2;*out=&cache_root;return 0;}
 if(mode==9)return 2;*out=mode==10?&os_root:&cache_file;return 0;
}
int native_verified_block_root_authorized(dev_t d){++root_checks;return d==10 && mode!=1 && !(mode==11 && root_checks>=2);}
int native_verified_block_volume_device(const char*u,dev_t*d,char*p,size_t n){if(mode==2 || strcmp(u,"556915A0-5005-4DE5-B3E4-6B489DBB4C1A"))return 0;*d=20;strlcpy(p,"/dev/disk2s1",n);return 1;}
int native_verified_block_volume_authorized(dev_t d,const char*u){++cache_checks;return mode!=8 && d==20 && !strcmp(u,"556915A0-5005-4DE5-B3E4-6B489DBB4C1A");}
'''
    suffix = r'''
static int controls(void){
 for(mode=0;mode<12;++mode){
  mount_calls=put_calls=root_checks=cache_checks=copy_calls=0;rootvnode=&os_root;os_root.covered=&cache_mount;cache_mount.flags=33;cache_mount.device=20;
  native_owner_cache_stage=0;native_owner_cache_path_status=-1;native_owner_cache_path_bound=0;
  if(mode==6)cache_mount.flags=32;if(mode==7)os_root.covered=0;
  user_addr_t env=0xfeed;int result=native_owner_cache_prepare(0,0x1000,&env);
  if(mode==0){if(result || env || native_owner_cache_stage!=6 || native_owner_cache_authorized!=1 || native_owner_cache_root_recheck!=1 || native_owner_cache_path_bound!=1 || mount_calls!=1 || root_checks!=2 || cache_checks!=1)return 1;}
  else if(!result)return 20+mode;
  if((mode==1 || mode==2 || mode==3) && mount_calls)return 40+mode;
  uint64_t row[26];for(unsigned i=0;i<26;++i)row[i]=0xface;
  if(nio_cache_snapshot(row+1,24) || row[0]!=0xface || row[25]!=0xface || row[1]!=1 || row[2]!=(uint64_t)(int64_t)native_owner_cache_stage)return 60+mode;
  if(nio_cache_snapshot(0,24)!=22 || nio_cache_snapshot(row+1,23)!=22 || nio_cache_snapshot(row+1,25)!=22)return 80+mode;
 }
 return 0;
}
'''
    text = prefix + actual + suffix
    if sys.platform == 'win32':
        zig = DEVICE.parents[1] / 'toolchain/bin/zig.exe'; cc = [str(zig), 'cc']; target = ['-target','aarch64-ios']
    else:
        zig = None; sdk = subprocess.check_output(['xcrun','--sdk','iphoneos','--show-sdk-path'],text=True).strip()
        cc = ['xcrun','clang']; target = ['-target','arm64-apple-ios17.0','-isysroot',sdk]
    flags = ['-O1','-std=gnu11','-ffreestanding','-fno-stack-protector','-fno-sanitize=all','-Werror']
    with tempfile.TemporaryDirectory() as td:
        p=Path(td); src=p/'systemos.c'; obj=p/'systemos.o'
        src.write_text(text+'\n__attribute__((used)) int test(void){return controls();}\n')
        r=subprocess.run([*cc,*target,*flags,'-c',str(src),'-o',str(obj)],capture_output=True,text=True)
        if r.returncode:raise AssertionError('Actual SystemOS ARM64 compile failed: '+r.stderr)
        if struct.unpack_from('<4I',obj.read_bytes())!=(0xfeedfacf,0x100000c,0,1):raise AssertionError('Not realARM64')
        if sys.platform=='win32':
            dll=p/'systemos.dll';src.write_text(text+'\n__declspec(dllexport) int test(void){return controls();}\n')
            subprocess.run([*cc,'-target','x86_64-windows-gnu',*flags,'-c',str(src),'-o',str(obj)],check=True)
            subprocess.run([str(zig),'lld-link','/dll','/noentry','/nodefaultlib','/machine:x64','/out:'+str(dll),str(obj)],check=True)
            lib=ctypes.CDLL(str(dll));value=lib.test();ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(lib._handle))
            if value:raise AssertionError('Original SystemOS mount lifecycle control failed: '+str(value))
        else:
            exe=p/'systemos';src.write_text(text+'\nint main(void){return controls();}\n')
            subprocess.run([*cc,*flags,'-fhosted',str(src),'-o',str(exe)],check=True);subprocess.run([str(exe)],check=True)
    print(json.dumps({'original_SystemOS_function_compiled_arm64':True,'mount_path_identity_failure_controls':12,
                      'actual_union_dependency_cases':5,'no_ignition_flag_added':True,'original_abort_preserved':True,
                      'kernel_ABI_qualification':'next macOS CI required','runtime_verified':False}))


def volatile_data_controls(framework):
    """Execute original Data mount body with bounded API fault injection, not APFS."""
    import ctypes
    import shutil
    import re
    prepare=load('volatile_gate_tests',DEVICE/'scripts/prepare-ios16-ci.py')
    original=subprocess.check_output(['git','-C',str(framework),'show',prepare.FRAMEWORK_COMMIT+':scripts/build-xnu-4k-baseline.sh'],text=True)
    changed=prepare.adapt_volatile_data_gate(original)
    if prepare.adapt_volatile_data_gate(changed)!=changed:raise AssertionError('Volatile gate not idempotent')
    a=changed.index('if [ "${XNU_NIO_VOLATILE_DATA:-0}" = 1 ] &&');b=changed.index('OWNER_DATA_HEADER=',a)
    gate=changed[a:b]
    cases=((1,1,1,1,1,0,True),(1,0,1,1,1,0,False),(1,1,0,1,1,0,False),
           (1,1,1,0,1,0,False),(1,1,1,1,0,0,False),(1,1,1,1,1,1,False),(0,1,1,1,1,0,False))
    for local,ram,data,trust,cache,manifest,good in cases:
        prefix=f'XNU_NIO_VOLATILE_DATA={local}; NATIVE_RAM_BLOCK={ram}; OWNER_DATA_MOUNT={data}; OWNER_ROOT_TRUST={trust}; OWNER_CACHE_MOUNT={cache}; OWNER_BOOT_MANIFEST={manifest};\n'
        r=subprocess.run([shutil.which('bash') or 'bash','-s'],input=prefix+gate,capture_output=True,text=True)
        if (r.returncode==0)!=good:raise AssertionError('Actual volatile Data dependency verdict wrong')
    p=(DEVICE/'patches/xnu-8796/offline-owner-systemos-mount.patch').read_text()
    a=p.index('+#if defined(XNU_OWNER_DATA_MOUNT)');b=p.index('+static int\n+load_init_program_at_path',a)
    actual='\n'.join(line[1:] for line in p[a:b].splitlines() if line.startswith('+'))
    actual=actual.replace('native_owner_data_prepare(proc_t p, user_addr_t scratch)','static int native_owner_data_prepare(proc_t p, user_addr_t scratch)',1)
    # The old static-int context line is part of the original declaration. The
    # extracted added-only text explicitly restores it for this host test.
    pre=r'''#include <stdint.h>
#include <stddef.h>
#define XNU_OWNER_DATA_MOUNT 1
#define XNU_NIO_VOLATILE_DATA 1
#define XNU_NATIVE_RAM_BLOCK 1
#define XNU_OWNER_BOOT_MANIFEST 0
#define XNU_OWNER_DATA_VOLUME_UUID "860461EF-E192-4C51-990E-05A1507853D1"
#define NODEV (-1)
#define NULLVP ((vnode_t)0)
#define MNT_RDONLY 1
#define EINVAL 22
#define ENOENT 2
#define EAUTH 80
/* UINT64_C is supplied by stdint.h. */
static int mode,mounts,puts;static uint64_t expected_dev=42;
typedef int dev_t;typedef void*proc_t;typedef uintptr_t user64_addr_t,user_addr_t;
struct fs{const char*f_fstypename;};struct m{int dev;unsigned flags;struct fs fs;};
typedef struct m*mount_t;typedef struct m*vnode_t;
static struct m object={42,0,{"apfs"}};
struct mount_args{uintptr_t type,path;int flags;uintptr_t data;};
static int native_owner_cache_stage=6,native_owner_cache_status=0,native_owner_cache_readonly=1,native_owner_cache_authorized=1,native_owner_cache_root_recheck=1,native_owner_cache_path_bound=1;
static void*memcpy(void*d,const void*s,size_t n){for(size_t i=0;i<n;++i)((volatile char*)d)[i]=((const char*)s)[i];return d;}
static int memcmp(const void*a,const void*b,size_t n){for(size_t i=0;i<n;++i)if(((const unsigned char*)a)[i]!=((const unsigned char*)b)[i])return 1;return 0;}
static size_t strlen(const char*s){size_t n=0;while(s[n])++n;return n;}
static int strcmp(const char*a,const char*b){while(*a && *a==*b){++a;++b;}return (unsigned char)*a-(unsigned char)*b;}
static size_t strlcpy(char*d,const char*s,size_t n){size_t z=strlen(s);if(n){size_t c=z<n-1?z:n-1;memcpy(d,s,c);d[c]=0;}return z;}
int native_ram_block_volume_seed(const char*u,dev_t*d,char*p,size_t n,uint64_t*base,uint64_t*bytes,uint8_t*h){
 if(mode==1 || strcmp(u,XNU_OWNER_DATA_VOLUME_UUID))return 0;*d=42;strlcpy(p,"/dev/disk3s1",n);*base=mode==2?4096:0;*bytes=mode==3?4096:0x80000000ULL;
 const uint8_t hash[32]={0xc0,0x6e,0x16,0xf2,0x3b,0xe5,0x54,0x0f,0x8a,0xa6,0xd2,0xd0,0xe0,0xac,0xe8,0xb9,0x76,0xae,0x59,0x97,0x81,0x44,0x91,0x36,0xd2,0xe1,0xe2,0x91,0xce,0x04,0x91,0x10};memcpy(h,hash,32);if(mode==4)h[0]^=1;return 1;}
static int copyout(const void*p,uintptr_t at,size_t n){(void)p;(void)at;(void)n;return mode==8?14:0;}
static int mount(proc_t p,struct mount_args*a,int32_t*r){(void)p;(void)r;++mounts;if(a->flags)return 99;return mode==9?13:0;}
static void*vfs_context_current(void){return 0;}static int vnode_lookup(const char*p,int f,vnode_t*v,void*c){(void)p;(void)f;(void)c;*v=&object;return mode==10?2:0;}
static mount_t vnode_mount(vnode_t v){return v;}static vnode_t vfs_devvp(mount_t m){return m;}static dev_t vnode_specrdev(vnode_t v){return v->dev;}
static void vnode_put(vnode_t v){(void)v;++puts;}static unsigned vfs_flags(mount_t m){return m->flags;}static struct fs*vfs_statfs(mount_t m){return &m->fs;}
#define EIO 5
#define ENOTSUP 45
#define VREG 1
#define FREAD 1
#define FWRITE 2
#define O_CREAT 0x200
#define O_NOFOLLOW 0x100
#define UIO_WRITE 1
#define UIO_READ 0
#define UIO_SYSSPACE 1
#define IO_UNIT 1
#define MNT_WAIT 1
#define VATTR_INIT(v) (*(v)=(struct vnode_attr){0})
#define VATTR_SET(v,f,x) ((v)->f=(x))
#define VATTR_WANTED(v,f) ((void)(v))
typedef void *vfs_context_t;typedef char *caddr_t;
struct vnode_attr{uint64_t va_data_size;unsigned va_mode,va_uid,va_gid;};
static struct vnode_attr fileattrs;
static unsigned locale_mode,opens,closes,writecalls,readcalls;
static uint8_t filebytes[512];
static const uint8_t blob[]="actual-language-plist";
int nio_chinese_preference_blob(const char**p,const uint8_t**d,unsigned*n){
 *p=locale_mode==2?"/private/var/wrong":"/private/var/mobile/Library/Preferences/.GlobalPreferences.plist";
 *d=blob;*n=locale_mode==3?513:sizeof(blob)-1;return locale_mode!=1;}
static int vnode_open(const char*p,int f,int perm,int z,vnode_t*v,void*c){
 (void)p;(void)f;(void)perm;(void)z;(void)c;++opens;*v=&object;return locale_mode==4?13:0;}
static int vnode_vtype(vnode_t v){(void)v;return locale_mode==5?2:VREG;}
static int vnode_close(vnode_t v,int f,void*c){(void)v;(void)f;(void)c;++closes;return locale_mode==17?5:0;}
static int vnode_setattr(vnode_t v,struct vnode_attr*a,void*c){(void)v;(void)c;fileattrs=*a;return locale_mode==6?13:0;}
static int vnode_getattr(vnode_t v,struct vnode_attr*a,void*c){(void)v;(void)c;*a=fileattrs;if(locale_mode==16)a->va_uid=0;return locale_mode==15?5:0;}
static void*vfs_context_ucred(void*c){return c;}static void*vfs_context_proc(void*c){return c;}
static int VNOP_FSYNC(vnode_t v,int f,void*c){(void)v;(void)f;(void)c;return locale_mode==9?5:0;}
static int vn_rdwr(int rw,vnode_t v,caddr_t bytes,int n,int off,int seg,int flags,void*cred,int*resid,void*p){
 (void)v;(void)off;(void)seg;(void)flags;(void)cred;(void)p;*resid=0;
 if(rw==UIO_WRITE){++writecalls;if(locale_mode==7)return 5;if(locale_mode==8)*resid=1;memcpy(filebytes,bytes,(unsigned)n);fileattrs.va_data_size=(unsigned)n;}
 else{++readcalls;if(locale_mode==10)return 5;if(locale_mode==11)*resid=1;memcpy(bytes,filebytes,(unsigned)n);if(locale_mode==12)bytes[0]^=1;}
 return 0;}
'''
    end=r'''
static int controls(void){
 for(mode=0;mode<14;++mode){
  mounts=puts=0;native_owner_cache_stage=6;native_owner_cache_status=0;native_owner_cache_readonly=1;native_owner_cache_authorized=1;native_owner_cache_root_recheck=1;native_owner_cache_path_bound=1;
  native_owner_data_stage=0;native_owner_data_status=-1;object.dev=42;object.flags=0;object.fs.f_fstypename="apfs";
  if(mode==5)native_owner_cache_stage=5;if(mode==6)native_owner_cache_authorized=0;if(mode==7)native_owner_cache_path_bound=0;
  if(mode==11)object.dev=43;if(mode==12)object.flags=1;if(mode==13)object.fs.f_fstypename="hfs";
  int rc=native_owner_data_prepare(0,0x1000);
  if(mode==0){if(rc || native_owner_data_stage!=4 || native_owner_data_readonly || native_owner_data_device!=42 || mounts!=1)return 1;}
  else if(!rc)return 20+mode;
  if(mode>=1 && mode<=8 && mounts)return 40+mode;
  uint64_t row[18];for(unsigned i=0;i<18;++i)row[i]=0xface;
  if(nio_data_snapshot(row+1,16) || row[0]!=0xface || row[17]!=0xface || row[1]!=1 || row[2]!=(uint64_t)native_owner_data_stage)return 60+mode;
  if(nio_data_snapshot(0,16)!=22 || nio_data_snapshot(row+1,15)!=22 || nio_data_snapshot(row+1,17)!=22)return 80+mode;
 }
 for(locale_mode=0;locale_mode<19;++locale_mode){
  opens=closes=writecalls=readcalls=0;nio_locale_stage=0;nio_locale_bytes=0;
  native_owner_data_stage=4;native_owner_data_readonly=0;native_owner_data_device=42;
  object.dev=42;object.flags=0;object.fs.f_fstypename="apfs";
  if(locale_mode==13)object.dev=43;if(locale_mode==14)object.flags=1;
  if(locale_mode==18)native_owner_data_stage=3;
  int rc=nio_locale_prepare();
  if(!locale_mode){if(rc || nio_locale_stage!=4 || nio_locale_bytes!=sizeof(blob)-1 ||
   opens!=1 || closes!=1 || writecalls!=1 || readcalls!=1)return 100;}
  else if(!rc)return 100+locale_mode;
  if(locale_mode>=1 && locale_mode<=3 && (opens || writecalls))return 130+locale_mode;
  if(locale_mode==18 && (opens || writecalls))return 160;
  if(locale_mode!=4 && locale_mode!=18 && locale_mode>3 && closes!=1)return 170+locale_mode;
  if((locale_mode==5 || locale_mode==13 || locale_mode==14) && writecalls)return 200+locale_mode;
 }
 return 0;
}
'''
    flags=['-O1','-std=gnu11','-ffreestanding','-fno-stack-protector','-fno-sanitize=all','-Werror']
    if sys.platform=='win32':zig=DEVICE.parents[1]/'toolchain/bin/zig.exe';cc=[str(zig),'cc'];target=['-target','aarch64-ios']
    else:zig=None;cc=['xcrun','clang'];target=['-target','arm64-apple-ios17.0','-isysroot',subprocess.check_output(['xcrun','--sdk','iphoneos','--show-sdk-path'],text=True).strip()]
    with tempfile.TemporaryDirectory() as td:
        p=Path(td);src=p/'data.c';obj=p/'data.o';text=pre+actual+end
        src.write_text(text+'\n__attribute__((used)) int test(void){return controls();}\n')
        r=subprocess.run([*cc,*target,*flags,'-c',str(src),'-o',str(obj)],capture_output=True,text=True)
        if r.returncode:raise AssertionError('Actual volatile mount ARM64 compile: '+r.stderr)
        if obj.read_bytes()[:8]!=bytes.fromhex('cffaedfe0c000001'):raise AssertionError('Data mount notARM64')
        if sys.platform=='win32':
            dll=p/'data.dll';src.write_text(text+'\n__declspec(dllexport) int test(void){return controls();}\n')
            subprocess.run([*cc,'-target','x86_64-windows-gnu',*flags,'-c',str(src),'-o',str(obj)],check=True)
            subprocess.run([str(zig),'lld-link','/dll','/noentry','/nodefaultlib','/machine:x64','/out:'+str(dll),str(obj)],check=True)
            lib=ctypes.CDLL(str(dll));v=lib.test();ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(lib._handle))
            if v:raise AssertionError('Actual volatile mount control failed: '+str(v))
        else:
            exe=p/'test';src.write_text(text+'\nint main(void){return controls();}\n');subprocess.run([*cc,*flags,'-fhosted',str(src),'-o',str(exe)],check=True);subprocess.run([str(exe)],check=True)
    print(json.dumps({'actual_Data_mount_arm64_compiled_and_host_executed':True,'original_mount_fault_controls':14,'locale_write_readback_fault_controls':19,'actual_shell_dependency_cases':len(cases),
                      'no_replacement_manifest':True,'seed_hash_uuid_device_enforced':True,'runtime_verified':False}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--framework', type=Path, required=True)
    parser.add_argument('--donor', type=Path, required=True)
    parser.add_argument('--soc', type=Path)
    parser.add_argument('--source', type=Path)
    parser.add_argument('--armcpu', type=Path)
    args = parser.parse_args()
    audit = load('target_audit', DEVICE / 'scripts/check-ios16-target.py')
    config, report = audit.load_shared(args.framework, args.soc, args.source)
    audit.inspect_donor(args.donor.read_bytes(), config, args.framework)
    from unixnu.config import parse_config
    from unixnu import profiles
    # Resolve merged fragments through the exact shared resolver again.
    from unixnu.cli import parser as shared_parser
    from unixnu.config import Context
    options = ['status', '-D', str(DEVICE), '--out', os.environ.get('UNIXNU_OUT', str(DEVICE / 'out/qualification'))]
    for name, path in (('soc:sm8250', args.soc), ('refer:xnu', args.source)):
        if path:
            options += ['--local-module', name + '=' + str(path)]
    if os.environ.get('ARMCPU_SOURCE'):
        options += ['--local-module', 'driver:ArmCpu=' + os.environ['ARMCPU_SOURCE']]
    ctx = Context(shared_parser().parse_args(options))
    switches = {}
    for entry in config['kernel']['config_fragments']:
        switches.update(parse_config(profiles.resolve_path(ctx, entry).read_text()))
    switches.update(parse_config((DEVICE / 'configs/nio_defconfig').read_text()))
    controls = [
        ('wrong OS', lambda c, s: c['board'].update(os_profile='ipados-17.7.11-21H461')),
        ('wrong CPU architecture', lambda c, s: c['os'].update(arch='arm64e')),
        ('wrong source commit', lambda c, s: c['os'].update(xnu_revision='0' * 40)),
        ('wrong donor', lambda c, s: c['kernel']['prelink'].update(kernelcache_sha256='0' * 64)),
        ('old root identity', lambda c, s: c['payload']['adt'].update(root_match_volume_uuid='04769D26-2CA0-4825-B443-E2E5F88300F2')),
        ('UFS switched off', lambda c, s: s.update(XNU_NATIVE_UFS=False)),
        ('trust-cache initialization switched off', lambda c, s: s.update(XNU_TRUST_CACHE_RUNTIME=False)),
        ('native PAN copy scopes switched off', lambda c, s: s.update(XNU_NATIVE_PAN=False)),
        ('R57 missing original AMFI initializer', lambda c, s: c['kernel']['prelink'].pop('early_security_init')),
        ('old21H461 AMFI initializer', lambda c, s: c['kernel']['prelink'].update(early_security_init='com.apple.driver.AppleMobileFileIntegrity=0xfffffff005ab4ae0')),
        ('Image4 actual chosen policy missing', lambda c, s: c['adt']['chosen']['u32'].pop('mix-n-match-prevention-status')),
        ('Image4 AP security mode mismatch', lambda c, s: c['adt']['chosen']['u32'].update({'effective-security-mode-ap': 0})),
        ('R58 missing local-owner policy node', lambda c, s: c['adt']['chosen'].pop('asmb')),
        ('incomplete local-owner policy', lambda c, s: c['adt']['chosen']['asmb']['u32'].pop('lp-smb1')),
        ('local policy encoded with wrong width', lambda c, s: c['adt']['chosen']['asmb'].update(u64=c['adt']['chosen']['asmb'].pop('u32'))),
        ('root binding audit switched off', lambda c, s: s.update(XNU_OWNER_ROOT_AUDIT=False)),
        ('root mounted-media acceptance switched off', lambda c, s: s.update(XNU_OWNER_ROOT_TRUST=False)),
        ('R68 required AES provider disabled', lambda c, s: s.update(XNU_NATIVE_AES=False)),
        ('R78 SystemOS mount disabled', lambda c, s: s.update(XNU_OWNER_CACHE_MOUNT=False)),
        ('R78 native cache union disabled', lambda c, s: s.update(XNU_OWNER_UNION_SYSTEMOS=False)),
        ('R80 volatile Data driver disabled', lambda c, s: s.update(XNU_NATIVE_RAM_BLOCK=False)),
        ('R80 writable RAM mount disabled', lambda c, s: s.update(XNU_OWNER_DATA_MOUNT=False)),
        ('RAM volatile-only policy disabled', lambda c, s: s.update(XNU_NIO_VOLATILE_DATA=False)),
        ('R88 oversized real8796 boot command', lambda c, s: c['payload']['kernel_args'].append('x' * 608)),
        ('R88 lost display power control', lambda c, s: c['payload']['kernel_args'].remove('offline-legacy-pm=1')),
        ('R88 lost swap transfer control', lambda c, s: c['payload']['kernel_args'].remove('offline-legacy-transfer=1')),
        ('R88 lost vsync control', lambda c, s: c['payload']['kernel_args'].remove('sheng-vsync=60')),
        ('R88 duplicate display power control', lambda c, s: c['payload']['kernel_args'].append('offline-legacy-pm=0')),
        ('CPU display archive disabled', lambda c, s: s.update(XNU_NATIVE_LEGACY_DISPLAY=False)),
        ('required A650 hardware backend disabled', lambda c, s: s.update(XNU_NATIVE_ADRENO=False)),
        ('unqualified GPU Metal wrapper selected', lambda c, s: s.update(XNU_NATIVE_OFFLINE_GPU=True)),
        ('GPU hardware stage removed', lambda c, s: c['qualification'].pop('gpu_hardware_stage')),
        ('GPU runtime Metal overclaim', lambda c, s: c['qualification'].update(gpu_metal_ui_qualified=True)),
        ('replacement boot manifest enabled', lambda c, s: s.update(XNU_OWNER_BOOT_MANIFEST=True)),
        ('wrong actual SystemOS cache UUID', lambda c, s: s.update(XNU_OWNER_CACHE_VOLUME_UUID='8846FE78-2910-4297-AF97-D59BB6F8FC16')),
        ('unrelated volume override', lambda c, s: s.update(XNU_OWNER_DATA_VOLUME_UUID='0'*36)),
        ('unjustified no-ignition flag', lambda c, s: s.update(XNU_OWNER_CACHE_STARTUP=True)),
        ('unjustified cache carrier exception', lambda c, s: s.update(XNU_OWNER_CACHE_CARRIER=True)),
        ('unjustified dyld fallback experiment', lambda c, s: s.update(XNU_OWNER_CRYPTEX_FILES=True)),
        ('unqualified second transport', lambda c, s: s.update(XNU_NATIVE_VIRTIO_BLOCK=True)),
        ('missing UFS root arg', lambda c, s: c['payload'].update(kernel_args=[a for a in c['payload']['kernel_args'] if a != 'native-ufs-root=1'])),
        ('UFS ABI overclaim', lambda c, s: c['qualification'].update(storage_abi_qualified=True)),
        ('runtime overclaim', lambda c, s: c['qualification'].update(runtime_qualified=True)),
    ]
    refused = []
    if not report.get('source', {}).get('path'):
        raise AssertionError('Real immutable XNU source required for VM header linkage regression')
    page_geometry_linkage_controls(Path(report['source']['path']), refused)
    gpu_platform_type_controls(Path(report['source']['path']), refused)
    process_snapshot_source_contract(Path(report['source']['path']))
    process_snapshot_boundary_controls(Path(report['source']['path']), refused)
    native_pan_source_controls(Path(report['source']['path']), args.framework, refused)
    console_compile_controls(Path(report['source']['path']), args.framework, refused)
    readonly_systemos_controls(Path(report['source']['path']), args.framework)
    volatile_data_controls(args.framework)
    aes_provider_controls(audit, args.framework, args.donor, refused, args.soc, args.source)
    for name, mutate in controls:
        candidate, test_switches = copy.deepcopy(config), copy.deepcopy(switches)
        mutate(candidate, test_switches)
        try:
            audit.inspect_config(candidate, test_switches)
        except ValueError:
            refused.append(name)
        else:
            raise AssertionError('Control was incorrectly accepted: ' + name)
    corrupted = bytearray(args.donor.read_bytes())
    corrupted[-1] ^= 1
    try:
        audit.inspect_donor(corrupted, config, args.framework)
    except ValueError:
        refused.append('corrupted donor')
    else:
        raise AssertionError('Corrupted donor accepted')
    command = [sys.executable, str(DEVICE / 'scripts/check-ios16-target.py'),
               '--framework', str(args.framework), '--donor', str(args.donor), '--require-runtime']
    for option, path in (('--soc', args.soc), ('--source', args.source)):
        if path:
            command += [option, str(path)]
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode != 3:
        raise AssertionError('Deployment guard did not fail closed: ' + result.stderr)
    refused.append('source-only deployment')
    candidate_controls(audit, args.framework, refused)
    matching_controls(audit, args.framework, refused)
    trust_startup_controls(audit, args.framework, refused)
    vm_geometry_controls(audit, args.framework, refused)
    process_snapshot_binary_controls(audit, args.framework, refused)
    execution_snapshot_binary_controls(audit, args.framework, refused)
    native_pan_binary_controls(audit, args.framework, refused)
    security_controls(audit, args.framework, args.donor, refused)
    sandbox_storage_controls(audit, args.framework, refused)
    console_storage_controls(audit, args.framework, refused)
    image4_policy_controls(audit, args.framework, args.donor, config, refused)
    adt_policy_controls(args.framework, config, refused)
    storage_controls(audit, args.framework, args.donor, refused)
    if args.armcpu:
        adapter = load('armcpu_adapter', DEVICE / 'scripts/build-nio-armcpu.py')
        original = args.armcpu.read_text()
        adapted = adapter.adapt(original)
        if adapted != original or adapter.adapt(adapted) != adapted:
            raise AssertionError('Pinned implemented-range ArmCpu must remain unchanged')
        try:
            adapter.adapt('unrelated source')
        except RuntimeError:
            refused.append('unknown ArmCpu source')
        else:
            raise AssertionError('Unknown ArmCpu source accepted')
    print(json.dumps({'positive': 'shared target + actual donor', 'patches': report['patch_count'],
                      'refusal_controls': refused, 'refusal_count': len(refused),
                      'passed': True, 'runtime_qualified': False}, indent=2))


if __name__ == '__main__':
    main()
