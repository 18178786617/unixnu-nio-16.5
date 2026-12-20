#!/usr/bin/env python3
"""Build the DWC3 USB CDC debug console from the J716F SM8250 reference.

DWC3 USB0 and the CDC-ACM protocol are SoC-level (SM8250-AC / Kona is shared
by Lenovo J716F and MOTO nio), so the reference driver is copied here rather
than rewritten. Only the SMMU stream id is board data (UsbDebugCdc.h).

Source lookup mirrors build-adreno650.py: in the assembled tree the device
package appears at kits/<board.kit> (kits/nio), while tree/package is the base
repository's own package. In the device repository itself the files are in
package/. Find either, so the recipe works both locally and in CI.
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import subprocess
import struct
import sys
from pathlib import Path

from kernel_target import TRIPLE


def kernel_definitions(data, *, filetype=2):
    """Read real external/private-external definitions from a linked image or object.

    Bootstrap is allowed to stop at the link before external archives exist.
    Parse the same N_EXT/N_PEXT definitions from its actual link.filelist objects;
    do not require a linked bootstrap image and do not invent kernel providers.
    """
    if len(data) < 32 or struct.unpack_from('<4I', data) != (0xfeedfacf, 0x100000c, 0, filetype):
        raise ValueError('USB closure requires the actual ARM64 Mach-O file type ' + str(filetype))
    offset, table = 32, None
    for _ in range(struct.unpack_from('<I', data, 16)[0]):
        command, length = struct.unpack_from('<II', data, offset)
        if command == 2:
            table = struct.unpack_from('<4I', data, offset + 8)
        offset += length
    if table is None:
        raise ValueError('Bootstrap kernel has no symbol table')
    symoff, count, stroff, strsize = table
    if symoff + count * 16 > len(data) or stroff + strsize > len(data):
        raise ValueError('Bootstrap symbols outside file')
    names = set()
    for index in range(count):
        strx, kind, section, desc, value = struct.unpack_from('<IBBHQ', data, symoff + index * 16)
        concrete = kind & 0x0e in (0x02, 0x0e)
        # MH_OBJECT common/tentative storage has N_UNDF|N_EXT, n_sect=0,
        # n_value=allocation size (not an address). An actual undefined import
        # has n_value=0. Keep only its definition name for the final linker;
        # never export the size as an alias or accept it from an executable.
        common = (filetype == 1 and kind & 0x0e == 0 and kind & 1 and
                  section == 0 and value > 0)
        if kind & 0xe0 or not kind & 0x11 or not (concrete or common):
            continue
        if strx >= strsize:
            raise ValueError('Bootstrap symbol string outside table')
        end = data.find(b'\0', stroff + strx, stroff + strsize)
        if end < 0:
            raise ValueError('Unterminated bootstrap symbol')
        names.add(data[stroff + strx:end].decode())
    return names


def kernel_object_definitions(directory):
    """Audit only the objects named by this build's non-LTO final link input.

    XNU8796 MakeInc.kernel concatenates the component lists to link.filelist
    and adds version/last-data/constructor/nonlto objects explicitly. This board
    uses BUILD_LTO=0. Fail closed on missing, foreign, unlisted or malformed data.
    """
    directory = Path(directory).resolve()
    filelist = directory / 'link.filelist'
    text = filelist.read_text(encoding='utf-8')
    paths, seen = [], set()
    for row in text.splitlines():
        row = row.strip()
        if not row:
            continue
        entry = Path(row)
        path = (entry if entry.is_absolute() else directory / entry).resolve()
        if not path.is_relative_to(directory) or path.suffix not in ('.o', '.cpo'):
            raise ValueError('USB kernel link input is not an in-tree object: ' + row)
        if path not in seen:
            seen.add(path)
            paths.append(path)
    if not paths:
        raise ValueError('USB kernel link.filelist has no objects')
    for filename in ('version.o', 'lastkerneldataconst.o', 'lastkernelconstructor.o', 'nonlto.o'):
        path = directory / filename
        if path not in seen:
            paths.append(path)
            seen.add(path)
    definitions, records = set(), []
    for path in paths:
        data = path.read_bytes()
        definitions.update(kernel_definitions(data, filetype=1))
        records.append({'path': str(path.relative_to(directory)), 'bytes': len(data),
                        'sha256': hashlib.sha256(data).hexdigest()})
    # These are real XNU providers that motivated private-symbol parsing. A
    # random unrelated object directory is not a sufficient kernel closure.
    needed = {'_nprocs', '_initproc', '_nio_boot_stage', '_native_owner_root_trust_enabled'}
    if not needed <= definitions:
        raise ValueError('USB actual XNU link inputs lack providers: ' + ', '.join(sorted(needed - definitions)))
    return definitions, {'mode': 'actual-xnu-link-filelist-objects',
                         'filelist': str(filelist),
                         'filelist_sha256': hashlib.sha256(filelist.read_bytes()).hexdigest(),
                         'object_count': len(paths), 'objects': records}


def warning_probe_recipe(record, expected_target):
    """Retain clang's recorded target/SDK spelling, including normalized -MJ.

    Compare to the selected kernel profile, not the userland version or host.
    Apple -arch plus an explicit deployment is valid; target drift fails.
    """
    expected = re.fullmatch(r'(arm64)-apple-ios(\d+\.\d+)', expected_target)
    if not expected:
        raise ValueError('USB warning probe has invalid selected kernel target')
    architecture, deployment = expected.groups()
    arguments = record['arguments']
    if not arguments or not all(isinstance(value, str) for value in arguments):
        raise ValueError('USB warning probe has invalid record arguments')
    target_arguments, sdk_arguments = [], []
    triples, arches, deployments = [], [], []
    index = 1
    while index < len(arguments):
        value = arguments[index]
        if value in ('-target', '--target', '-arch', '-isysroot', '--sysroot'):
            if index + 1 >= len(arguments) or not arguments[index + 1] or arguments[index + 1].startswith('-'):
                raise ValueError('USB warning probe has incomplete record option: ' + value)
            operand = arguments[index + 1]
            pair = [value, operand]
            if value in ('-isysroot', '--sysroot'):
                sdk_arguments.extend(pair)
            else:
                target_arguments.extend(pair)
                (arches if value == '-arch' else triples).append(operand)
            index += 2
            continue
        if value.startswith(('--target=', '-target=')):
            triples.append(value.split('=', 1)[1])
            target_arguments.append(value)
        elif value.startswith('--sysroot='):
            if not value.split('=', 1)[1]:
                raise ValueError('USB warning probe has empty recorded SDK')
            sdk_arguments.append(value)
        elif value.startswith('-miphoneos-version-min='):
            deployments.append(value.split('=', 1)[1])
            target_arguments.append(value)
        index += 1
    # -MJ can retain the original target and append its normalized triple.
    # Accept repeats only when every value agrees with the selected profile.
    if len(arches) > 1 or len(deployments) > 1:
        raise ValueError('USB warning probe has ambiguous record target')
    if any(not re.fullmatch(re.escape(expected_target) + r'(?:\.0)?', value) for value in triples):
        raise ValueError('USB warning probe record disagrees with selected target: ' + repr(triples))
    if arches and arches != [architecture]:
        raise ValueError('USB warning probe record has foreign architecture: ' + repr(arches))
    if any(not re.fullmatch(re.escape(deployment) + r'(?:\.0)?', value) for value in deployments):
        raise ValueError('USB warning probe record has foreign iOS deployment')
    if not triples and not (arches == [architecture] and deployments):
        raise ValueError('USB warning probe requires an explicit recorded kernel target')
    return [arguments[0], *sdk_arguments], target_arguments


ROOT = Path(__file__).resolve().parents[1]
c_recipe = json.loads((ROOT / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/bsd/DEVELOPMENT/bsd_init.o.json').read_text().strip().rstrip(','))
cxx_recipe = json.loads((ROOT / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IOPlatformExpert.cpo.json').read_text().strip().rstrip(','))

out = ROOT / 'build/usbdebug'
out.mkdir(parents=True, exist_ok=True)

# Same trick build-adreno650.py uses for GpuProbe.cpp: the board's package
# files land in kits/<kit>/ in the assembled tree, package/ in this repo.
USB = next((p.parent for p in sorted((ROOT / 'kits').glob('*/UsbDebugCdc.cpp'))), ROOT / 'package')
KITS = Path(os.environ.get('ADRENO650_KITS', str(ROOT / 'kits')))

sources = [USB / 'QcomRpmh.c', USB / 'NioBatteryObserve.cpp',
           USB / 'NioBatteryPowerSource.cpp', USB / 'UsbDebugCdc.cpp']


# Reuse the exact pure probe from the sibling recipe without running its
# build/main entry. Both device scripts are copied into this assembled tree.
probe_recipe = ast.parse((ROOT / 'scripts/build-nio-ufs.py').read_text(encoding='utf-8'))
probe_definition = next(node for node in probe_recipe.body if isinstance(node, ast.FunctionDef)
                        and node.name == 'probe_warning_flags')
probe_namespace = {'Path': Path, 'subprocess': subprocess}
exec(compile(ast.Module(body=[probe_definition], type_ignores=[]), '<device-warning-probe>', 'exec'), probe_namespace)
candidates = ['-Wno-unused-parameter', '-Wno-unused-variable',
              '-Wno-deprecated-enum-enum-conversion', '-Wno-c99-designator',
              '-Wno-unnecessary-virtual-specifier', '-Wno-reorder-init-list']
probe_compiler, probe_target = warning_probe_recipe(cxx_recipe, TRIPLE)
warning_report = probe_namespace['probe_warning_flags'](probe_compiler, probe_target, candidates, out)
warning_report['record'] = {'file': cxx_recipe['file'], 'directory': cxx_recipe['directory'],
                            'target_arguments': probe_target}
(out / 'warning-flags.json').write_text(json.dumps(warning_report, indent=2) + '\n')
warning_flags = warning_report['supported']
objects: list[Path] = []
failures = []

for source in sources:
    if not source.is_file():
        sys.exit('source missing: %s (looked in kits/* and package/)' % source)
    recipe = c_recipe if source.suffix == '.c' else cxx_recipe
    obj = out / (source.stem + '.o')
    command, i = [], 0
    while i < len(recipe['arguments']):
        value = recipe['arguments'][i]
        if value == recipe['file']:
            command.append(str(source))
        elif value == '-o':
            command += ['-o', str(obj)]
            i += 1
        elif value in ('-MF', '-MJ'):
            i += 1
        elif value == '-Xclang' and i + 1 < len(recipe['arguments']) and recipe['arguments'][i + 1].startswith('-W'):
            i += 1
        elif not value.startswith('-W') and value not in ('-MD', '-MP'):
            command.append(value)
        i += 1
    # XNU's own exported headers emit C99-designator / enum-conversion
    # warnings under this clang; do not promote them to errors. The recipe's
    # own warning flags are already trimmed by the CI step.
    command += ['-I', str(USB), '-I', str(KITS / 'ArmSmmu4K')] + warning_flags
    result = subprocess.run(command, cwd=recipe['directory'], capture_output=True, text=True)
    (out / (source.stem + '.log')).write_text(result.stdout + result.stderr)
    if result.returncode:
        failures.append((source.name, result.stderr))
        continue
    objects.append(obj)

if failures:
    report = []
    for name, stderr in failures:
        errors = [line for line in stderr.splitlines() if re.search(r'\berror\b:', line)]
        report.append('=== %s ===' % name)
        report.extend(errors[:10] if errors else stderr.strip().splitlines()[-10:])
    summary = 'USB debug compile failures:\n' + '\n'.join(report)
    (out / 'compile-errors.log').write_text(summary)
    print(summary)
    sys.exit(1)

archive = out / 'libUsbDebug.a'
archive.unlink(missing_ok=True)
subprocess.run(['xcrun', 'ar', 'rcs', archive, *objects], check=True)
print('PASS: %d USB debug objects archived at %s' % (len(objects), archive))

nm = subprocess.run(['xcrun', 'nm', '-gP', archive], capture_output=True, text=True, check=True).stdout.splitlines()
defined = {f.split()[0] for f in nm if len(f.split()) > 1 and f.split()[1] in 'TSDBC'}
undefined = {f.split()[0] for f in nm if len(f.split()) > 1 and f.split()[1] == 'U'}

# R50: the official first pass legitimately lacks external archive definitions.
# Its executable is therefore absent even though every real XNU object exists.
# Use exactly the objects from the make link input; the final link remains strict.
kernel_objects = ROOT / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837'
kernel_symbols, kernel_report = kernel_object_definitions(kernel_objects)
stubs = ROOT / 'build/link-stubs/libLinkStubs.a'
ufs_provider = ROOT / 'build/sheng-ufs/libShengUfs.a'
providers = (stubs, ROOT / 'build/armcpu/libArmCpu.a',
             ROOT / 'build/armdt-platform/libArmDTPlatform.a', ufs_provider,
             ROOT / 'build/software-aes/libSoftwareAES.a', ROOT / 'build/ram-block/libRamBlock.a',
             ROOT / 'build/native-legacy-display/libNativeLegacyDisplay.late.a',
             ROOT / 'build/adreno740/libAdreno740.a',
             # QCA6390 wireless probe supplies the j716f_wcn_* CDC symbols;
             # built before this archive (see board.toml archive order).
             ROOT / 'build/nio-wifi/libNioWifi.a')
resolved = set(defined) | kernel_symbols
for provider in providers:
    if not provider.is_file():
        sys.exit('USB link provider missing: %s' % provider)
    output = subprocess.run(['xcrun', 'nm', '-gP', str(provider)], capture_output=True,
                            text=True, check=True).stdout
    definitions = {row[0] for line in output.splitlines()
                   if len(row := line.split()) > 1 and row[1] in 'TSDBCA'}
    if provider == ufs_provider and '_native_verified_block_root_authorized' not in definitions:
        sys.exit('USB real UFS root binding provider missing from its actual archive')
    resolved.update(definitions)
snapshot_objects = [row for row in kernel_report['objects']
                    if Path(row['path']).name == 'bsd_kern.o']
if len(snapshot_objects) != 1:
    sys.exit('USB real process snapshot requires the unique actual bsd_kern.o link input')
snapshot_data = (kernel_objects / snapshot_objects[0]['path']).read_bytes()
if '_nio_process_thread_snapshot' not in kernel_definitions(snapshot_data, filetype=1):
    sys.exit('USB real process snapshot must come from bsd_kern.o, never archive fallbacks')
execution_objects = [row for row in kernel_report['objects'] if Path(row['path']).name == 'sleh.o']
if len(execution_objects) != 1:
    sys.exit('USB execution snapshot requires the unique actual sleh.o link input')
execution_data = (kernel_objects / execution_objects[0]['path']).read_bytes()
if '_nio_execution_snapshot' not in kernel_definitions(execution_data, filetype=1):
    sys.exit('USB execution snapshot must come from sleh.o, never archive fallbacks')
sysctl_objects = [row for row in kernel_report['objects'] if Path(row['path']).name == 'kern_newsysctl.o']
if len(sysctl_objects) != 1:
    sys.exit('USB sysctl snapshot requires the unique actual kern_newsysctl.o link input')
sysctl_data = (kernel_objects / sysctl_objects[0]['path']).read_bytes()
if '_nio_sysctl_snapshot' not in kernel_definitions(sysctl_data, filetype=1):
    sys.exit('USB sysctl snapshot must come from kern_newsysctl.o, never archive fallbacks')
abort_objects = [row for row in kernel_report['objects'] if Path(row['path']).name == 'kern_exit.o']
if len(abort_objects) != 1:
    sys.exit('USB abort snapshot requires the unique actual kern_exit.o link input')
abort_data = (kernel_objects / abort_objects[0]['path']).read_bytes()
for symbol in ('_nio_abort_snapshot', '_nio_exit_snapshot', '_nio_desktop_exit_snapshot'):
    if symbol not in kernel_definitions(abort_data, filetype=1):
        sys.exit('USB original exit/abort snapshot must come from kern_exit.o, never archive fallbacks: ' + symbol)
cache_objects = [row for row in kernel_report['objects'] if Path(row['path']).name == 'kern_exec.o']
if len(cache_objects) != 1:
    sys.exit('USB cache snapshot requires the unique actual kern_exec.o link input')
cache_data = (kernel_objects / cache_objects[0]['path']).read_bytes()
for symbol in ('_nio_cache_snapshot','_nio_data_snapshot'):
    if symbol not in kernel_definitions(cache_data, filetype=1):
        sys.exit('USB cache/Data snapshot must come from kern_exec.o, never archive fallbacks: '+symbol)
sandbox_objects = [row for row in kernel_report['objects'] if Path(row['path']).name == 'mac_base.o']
if len(sandbox_objects) != 1:
    sys.exit('USB Sandbox observations require the unique actual mac_base.o link input')
sandbox_data = (kernel_objects / sandbox_objects[0]['path']).read_bytes()
for symbol in ('_nio_sandbox_policy_registered', '_nio_sandbox_policy_init_calls',
               '_nio_sandbox_policy_bsd_calls', '_nio_sandbox_policy_error',
               '_nio_sandbox_policy_ops_version', '_nio_sandbox_policy_ops', '_nio_sandbox_load_status'):
    if symbol not in kernel_definitions(sandbox_data, filetype=1):
        sys.exit('USB original Sandbox observations must come from mac_base.o, never archive fallbacks: ' + symbol)
unresolved = sorted(undefined - resolved)
(out / 'link-closure.json').write_text(json.dumps({
    'undefined_imports': len(undefined), 'unresolved': unresolved,
    'kernel_input': kernel_report, 'compiler_warning_probe': warning_report,
    'providers': [str(provider) for provider in providers], 'runtime_verified': False,
}, indent=2) + '\n')
if unresolved:
    sys.exit('USB static-kernel imports not resolved: ' + ', '.join(unresolved))
print('PASS: %d USB imports resolved by actual kernel/stub definitions' % len(undefined))
