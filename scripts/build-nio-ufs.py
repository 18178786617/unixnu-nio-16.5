#!/usr/bin/env python3
"""Compile NioUfs and bind its inherited storage ABI to the 20F66 prelink kext.

IOBlockStorageDevice lives in com.apple.iokit.IOStorageFamily, not in XNU. The
run-14 experiment compiled Apple's reference source into the kernel archive; it
linked, but the phone then panicked in OSMetaClass::registerClass() because the
kext and the kernel both registered a class named IOBlockStorageDevice.

This recipe keeps that panic from recurring:

* NioUfs.cpp is compiled normally into the kernel archive.
* IOBlockStorageDevice.cpp is compiled only as a reference object, so its
  relocated 190-slot vtable gives the Itanium ABI name for each slot. That
  object is never archived or linked into the kernel.
* scripts/prelink-storage-bindings-20F66.json was measured from the exact
  20F66 donor kernelcache. Its values identify the *prelinked* kext's code,
  gMetaClass object and dispatch table.
* An assembly object exports the inherited symbols as absolute aliases to those
  measured addresses. The kernel links the subclass without registering a
  duplicate base class.

Nothing here claims runtime qualification; the candidate audit and the real
phone logs remain the acceptance authority.
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

from kernel_target import TRIPLE, check_object

TREE = Path(__file__).resolve().parents[1]
DEVICE = Path(os.environ['UNIXNU_DEVICE'])
DRIVER = DEVICE / 'drivers/NioUfs'
RECIPE = TREE / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
PIN = DEVICE / 'scripts/prelink-storage-bindings-20F66.json'
OUT = TREE / 'build/nio-ufs'

CLASS = 'IOBlockStorageDevice'
MANGLED = str(len(CLASS)) + CLASS
VTABLE = '__ZTV' + MANGLED
METACLASS = '__ZN' + MANGLED + '10gMetaClassE'
METACLASS_POINTER = '__ZN' + MANGLED + '9metaClassE'
CONSTRUCTOR = '__ZN' + MANGLED + 'C'
DESTRUCTOR = '__ZN' + MANGLED + 'D2Ev'
SLOTS = 190
PURE_VIRTUAL = '___cxa_pure_virtual'
DONOR_SHA256 = 'e6fa75598f47b5a9460a60913e2ac8e4cd6cd60eb475bb31da65b68ffbcfdad5'


def run(*args, **kwargs):
    return subprocess.run([str(a) for a in args], capture_output=True, text=True, **kwargs)


def probe_warning_flags(compiler, target, candidates, directory):
    """Probe optional suppressions with the real recipe compiler; never hide other errors."""
    directory = Path(directory)
    source, obj = directory / 'warning-probe.cpp', directory / 'warning-probe.o'
    source.write_text('int nio_warning_probe;\n', encoding='utf-8')
    # clang -MJ may normalize '-target value' into '--target=value'. USB
    # replays these exact target arguments; never infer them from the host.
    target_arguments = ['-target', target] if isinstance(target, str) else list(target)
    if not target_arguments:
        raise ValueError('Warning probe has no explicit target arguments')
    command = [*map(str, compiler), *target_arguments, '-x', 'c++', '-ffreestanding',
               '-Werror', '-Werror=unknown-warning-option', '-c', str(source), '-o', str(obj)]
    baseline = subprocess.run(command, capture_output=True, text=True)
    if baseline.returncode:
        raise RuntimeError('Warning probe baseline failed; no option was filtered:\n' +
                           baseline.stdout + baseline.stderr)
    supported, unsupported = [], []
    for flag in candidates:
        if not flag.startswith('-Wno-') or any(c.isspace() for c in flag):
            raise ValueError('Not an individual optional warning suppression: ' + flag)
        result = subprocess.run([*command, flag], capture_output=True, text=True)
        if result.returncode == 0:
            supported.append(flag)
        elif 'unknown warning option' in result.stdout + result.stderr and flag in result.stdout + result.stderr:
            unsupported.append({'flag': flag, 'diagnostic': result.stdout + result.stderr})
        else:
            raise RuntimeError('Warning probe failed for another reason; no option was filtered: ' +
                               flag + '\n' + result.stdout + result.stderr)
    return {'compiler': list(map(str, compiler)), 'target': target,
            'supported': supported, 'unsupported': unsupported, 'strict_probe': True}


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def macho(data):
    """Minimal little-endian 64-bit Mach-O reader for the reference object."""
    if len(data) < 32 or struct.unpack_from('<I', data)[0] != 0xfeedfacf:
        raise SystemExit('NioUfs: reference object is not a 64-bit Mach-O')
    count = struct.unpack_from('<I', data, 16)[0]
    at, commands, segments, symtab = 32, [], [], None
    for _ in range(count):
        command, length = struct.unpack_from('<II', data, at)
        if length < 8 or at + length > len(data) or length % 8:
            raise SystemExit('NioUfs: malformed reference load command')
        commands.append((command, at, length))
        if command == 0x19:
            name, va, size, fileoff, filesize = struct.unpack_from('<16s4Q', data, at + 8)[:5]
            nsects = struct.unpack_from('<I', data, at + 64)[0]
            segment = {'name': name.rstrip(b'\0').decode(), 'va': va, 'size': size,
                       'fileoff': fileoff, 'filesize': filesize, 'command_offset': at,
                       'sections': []}
            for index in range(nsects):
                section_at = at + 72 + index * 80
                sectname, _, address, extent = struct.unpack_from('<16s16sQQ', data, section_at)
                segment['sections'].append({'name': sectname.rstrip(b'\0').decode(),
                                            'va': address, 'size': extent,
                                            'command_offset': section_at})
            segments.append(segment)
        elif command == 0x2:
            symtab = struct.unpack_from('<4I', data, at + 8)
        at += length
    if symtab is None:
        raise SystemExit('NioUfs: reference object has no symbol table')
    return {'commands': commands, 'segments': segments, 'symtab': symtab}


def vtable_names(object_path):
    """Resolve the compiled reference vtable slots in declaration order."""
    data = Path(object_path).read_bytes()
    image = macho(data)
    vtable = None
    symoff, count, stroff, strsize = image['symtab']
    strings = data[stroff:stroff + strsize]
    symbols = []
    for index in range(count):
        strx, kind, _, _, value = struct.unpack_from('<IBBHQ', data, symoff + index * 16)
        end = strings.find(b'\0', strx)
        if strx >= strsize or end < 0:
            raise SystemExit('NioUfs: unterminated reference symbol name')
        name = strings[strx:end].decode()
        symbols.append((name, value, kind))
        if name == VTABLE:
            vtable = value
    if vtable is None:
        raise SystemExit('NioUfs: reference object does not define ' + VTABLE)
    relocations = {}
    for segment in image['segments']:
        for section in segment['sections']:
            if not section['va'] <= vtable < section['va'] + section['size']:
                continue
            reloff, relcount = struct.unpack_from('<II', data, section['command_offset'] + 56)
            for index in range(relcount):
                address, word = struct.unpack_from('<II', data, reloff + index * 8)
                if word >> 27 & 1 and word >> 28 == 0 and word >> 25 & 3 == 3:
                    relocations[section['va'] + address] = symbols[word & 0xFFFFFF][0]
    names = [relocations.get(vtable + 16 + index * 8) for index in range(SLOTS)]
    if not all(names) or vtable + 16 + SLOTS * 8 in relocations:
        raise SystemExit('NioUfs: reference vtable is not %d fully relocated slots' % SLOTS)
    if not (names[0].endswith('D1Ev') and names[1].endswith('D0Ev')):
        raise SystemExit('NioUfs: reference vtable does not start with destructors')
    return names


def validate_pin(pin):
    if pin.get('kext') != 'com.apple.iokit.IOStorageFamily' or \
            pin.get('kernelcache_sha256') != DONOR_SHA256 or \
            pin.get('schema') != 2 or pin.get('slot_count') != SLOTS or \
            pin.get('closure_shift') != '-0x1000000' or \
            pin.get('class_name') != CLASS or pin.get('instance_size') != 144 or \
            pin.get('ancestor_slot_encoding') != 'donor kernel addresses; never bound into the subclass archive':
        raise SystemExit('NioUfs: unexpected 20F66 storage prelink pin')
    slots = [int(value, 16) for value in pin['slots']]
    if len(slots) != SLOTS:
        raise SystemExit('NioUfs: pin slot array changed')
    text_va = int(pin['kext_text']['va'], 16)
    text_size = int(pin['kext_text']['size'])
    owned = [index for index, value in enumerate(slots)
             if text_va <= value < text_va + text_size]
    if owned != pin['kext_owned_slots']:
        raise SystemExit('NioUfs: pin disagrees about kext-owned vtable slots')
    if int(pin['protected_constructor'], 16) != 0xfffffff0045e1d98 or \
            int(pin['base_destructor'], 16) != 0xfffffff0045e1db8 or \
            int(pin['vtable'], 16) != 0xfffffff005c73f50 or \
            int(pin['metaclass_pointer'], 16) != 0xfffffff005c73f40:
        raise SystemExit('NioUfs: pin does not identify the independently measured 20F66 class')
    pure = [index for index, value in enumerate(slots) if value == 0]
    if pure != pin['pure_virtual_slots']:
        raise SystemExit('NioUfs: pin disagrees about pure-virtual vtable slots')
    if slots[0] != int(pin['base_destructor'], 16) + 4 or \
            slots[1] != int(pin['base_destructor'], 16) + 8:
        raise SystemExit('NioUfs: abstract complete/deleting destructors must be the two traps after D2')
    if int(pin['vtable_address_point'], 16) != int(pin['vtable'], 16) + 16 or \
            int(pin['metaclass_pointer'], 16) != int(pin['vtable'], 16) - 16:
        raise SystemExit('NioUfs: vtable header/address point/metaClass roles disagree')
    return slots, text_va, text_size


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
    base = DRIVER / 'abi/IOBlockStorageDevice.cpp'
    if not base.is_file() or sha(base) != provenance.get('base_source_sha256'):
        raise SystemExit('NioUfs: pinned reference IOBlockStorageDevice.cpp changed')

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
    candidates = ['-Wno-unused-parameter', '-Wno-deprecated-declarations',
                  '-Wno-c99-designator', '-Wno-reorder-init-list',
                  '-Wno-unnecessary-virtual-specifier', '-Wno-deprecated-enum-enum-conversion']
    warning_report = probe_warning_flags([record['arguments'][0], '-isysroot', sdk.stdout.strip()],
                                         TRIPLE, candidates, OUT)
    (OUT / 'warning-flags.json').write_text(json.dumps(warning_report, indent=2) + '\n')

    def compile_one(src, out_obj, werror):
        command, index = [], 0
        while index < len(record['arguments']):
            value = record['arguments'][index]
            if value == record['file']:
                command.append(str(src))
            elif value == '-o':
                command += ['-o', str(out_obj)]
                index += 1
            elif value in ('-MF', '-MJ'):
                index += 1
            elif value == '-Xclang' and record['arguments'][index + 1].startswith('-W'):
                index += 1
            elif not value.startswith('-W') and value not in ('MD', '-MD', '-MP'):
                command.append(value)
            index += 1
        command += ['-I', str(include), '-I', str(DRIVER),
                    '-I', str(TREE / '.cache/xnu-work/osfmk'),
                    '-Wall', '-Wextra', *warning_report['supported']]
        if werror:
            command.append('-Werror')
        (OUT / (src.stem + '.command.json')).write_text(json.dumps(command, indent=2) + '\n')
        result = subprocess.run(command, cwd=record['directory'], capture_output=True, text=True)
        (OUT / (src.stem + '.compile.log')).write_text(result.stdout + result.stderr)
        if result.returncode:
            raise SystemExit((result.stdout + result.stderr)[-6000:])
        check_object(out_obj.read_bytes(), src.name)

    obj = OUT / 'NioUfs.o'
    reference = OUT / 'IOBlockStorageDevice.reference.o'
    compile_one(source, obj, True)
    # Reference only: this object supplies vtable slot names, never a class
    # registration or any strong symbol in the kernel archive.
    compile_one(base, reference, False)

    pin = json.loads(PIN.read_text())
    slots, text_va, text_size = validate_pin(pin)
    names = vtable_names(reference)
    expected_pure = [index for index, name in enumerate(names) if name == PURE_VIRTUAL]
    if expected_pure != pin['pure_virtual_slots']:
        raise SystemExit('NioUfs: compiled reference pure-virtual layout differs from the measured class')
    bindings = {
        VTABLE: int(pin['vtable'], 16),
        METACLASS: int(pin['metaclass'], 16),
        METACLASS_POINTER: int(pin['metaclass_pointer'], 16),
        DESTRUCTOR: int(pin['base_destructor'], 16),
    }
    owned = [index for index, value in enumerate(slots)
             if text_va <= value < text_va + text_size]
    # run-15/run-16: an owned-only subset left five base methods undefined
    # (NativeUfsBlock's vtable referenced requestIdle, setProperties,
    # doGetProvisionStatus, doUnmap and getProperty, whose donor slots point
    # into kernel text rather than the kext's __TEXT_EXEC). run-17: binding
    # *every* slot fixed those, but produced 162 duplicate symbols because a
    # 190-slot IOBlockStorageDevice vtable also lists inherited IOService /
    # IORegistryEntry / OSObject methods, which XNU already defines in its own
    # .cpo objects. The correct boundary is the class that actually lives in
    # IOStorageFamily: bind only symbols declared by IOBlockStorageDevice.
    # Ancestor entries are inherited by the subclass directly from the kernel
    # objects and must not be aliased here. The reference object is still never
    # archived, so no duplicate OSMetaClass registration can occur.
    owned_prefixes = ('__ZN' + MANGLED, '__ZNK' + MANGLED)
    bound_indices = []
    for index in range(SLOTS):
        if index in pin['abstract_destructor_slots']:
            continue
        name = names[index]
        if not name or name == PURE_VIRTUAL:
            continue
        if not name.startswith(owned_prefixes):
            continue
        addr = slots[index]
        if addr == 0:
            continue
        bindings.setdefault(name, addr)
        bound_indices.append(index)
    for symbol in (CONSTRUCTOR + '1EPK11OSMetaClass', CONSTRUCTOR + '2EPK11OSMetaClass'):
        bindings.setdefault(symbol, int(pin['protected_constructor'], 16))
    if VTABLE not in bindings or METACLASS not in bindings:
        raise SystemExit('NioUfs: incomplete prelink binding set')
    if any(value == 0 for value in bindings.values()):
        raise SystemExit('NioUfs: refusing to bind a null prelink address')

    assembly = OUT / 'original-bindings.S'
    assembly.write_text(''.join('.globl %s\n.set %s, %#x\n' % (name, name, value)
                                for name, value in sorted(bindings.items())))
    binding_obj = OUT / 'original-bindings.o'
    assembled = run('xcrun', 'clang', '-target', TRIPLE, '-Werror',
                    '-Wno-incompatible-sysroot', '-c', assembly, '-o', binding_obj)
    if assembled.returncode:
        raise SystemExit('NioUfs: prelink binding assembly failed\n' + assembled.stderr)

    archive = OUT / 'libNioUfs.a'
    archive.unlink(missing_ok=True)
    ar = run('xcrun', 'ar', 'rcs', archive, obj, binding_obj)
    if ar.returncode:
        raise SystemExit('NioUfs: archive failed\n' + ar.stdout + ar.stderr)
    members = run('xcrun', 'ar', '-t', archive)
    member_names = members.stdout.split()
    if 'IOBlockStorageDevice.reference.o' in member_names:
        raise SystemExit('NioUfs: duplicate-class reference object leaked into archive')
    symbols = run('xcrun', 'nm', '-gP', archive)
    if symbols.returncode:
        raise SystemExit('NioUfs: nm failed\n' + symbols.stderr)
    records = [line.split() for line in symbols.stdout.splitlines() if line.split()]
    names_in_archive = {parts[0] for parts in records}
    absolute = {parts[0] for parts in records if len(parts) >= 2 and parts[1] in ('a', 'A')}
    missing = sorted(set(bindings) - absolute)
    if missing:
        raise SystemExit('NioUfs: prelink aliases are not absolute: ' + ', '.join(missing[:5]))
    exact = {'_native_ufs_probe_calls', '_native_ufs_root_step', '_native_ufs_store_read',
             '_native_ufs_progress_text', '__ZN9NativeUfs5startEP9IOService', METACLASS,
             '_native_verified_block_root_authorized', '_native_verified_block_volume_authorized',
             '_native_verified_block_volume_device', '_native_ufs_pin_status',
             '_native_ufs_pin_windows', '_native_ufs_pin_bytes'}
    missing = sorted(exact - names_in_archive)
    if missing:
        raise SystemExit('NioUfs: required symbols missing: ' + ', '.join(missing))
    # The shared XNU build sees XNU_NATIVE_UFS=1 and unconditionally force-loads
    # build/sheng-ufs/libShengUfs.a. Publish the exact same archive at that path;
    # do not also list it in CONFIG_XNU_EXTRA_LD_ARCHIVES, which would duplicate
    # every strong definition.
    linked = TREE / 'build/sheng-ufs/libShengUfs.a'
    linked.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(archive, linked)

    report = {
        'component': 'NioUfs', 'target': TRIPLE, 'source_sha256': sha(source),
        'compiler_warning_probe': warning_report,
        'storage_headers': provenance, 'target_conditionals_sha256': sha(include / 'TargetConditionals.h'),
        'prelink_pin': str(PIN.relative_to(DEVICE)), 'prelink_pin_sha256': sha(PIN),
        'reference_source_sha256': sha(base), 'reference_object_sha256': sha(reference),
        'reference_vtable_slots': SLOTS, 'prelink_bindings': len(bindings),
        'kext_owned_slots': len(owned),
        'base_class_slots_bound': bound_indices,
        'ancestor_slots_excluded': [index for index in range(SLOTS)
                                    if index not in bound_indices],
        'inherited_entries_bound': sorted(bindings),
        'base_methods_bound': sorted(name for name in bindings
                                     if name.startswith('__Z') and CLASS in name),
        'vtable_address': pin['vtable'], 'metaclass_address': pin['metaclass'],
        'object_sha256': sha(obj), 'binding_object_sha256': sha(binding_obj),
        'archive_members': member_names,
        'archive_sha256': sha(archive), 'archive_bytes': archive.stat().st_size,
        'linked_archive': str(linked.relative_to(TREE)), 'linked_archive_sha256': sha(linked),
        'required_symbols': sorted(exact),
        'duplicate_class_source_archived': False,
        'runtime_abi_qualified': False, 'phone_changed': False,
    }
    (OUT / 'build-report.json').write_text(json.dumps(report, indent=2) + '\n')
    print('NioUfs: %s -Werror build, %d absolute 20F66 prelink bindings, archive audit passed'
          % (TRIPLE, len(bindings)))


if __name__ == '__main__':
    main()
