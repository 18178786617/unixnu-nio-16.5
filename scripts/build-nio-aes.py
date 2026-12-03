#!/usr/bin/env python3
"""Build the pinned real SoftwareAES provider against the measured20F66 base.

The reference AES class is compiled for slot names only and never archived.
No17.7 addresses, dummy AES provider, device-key substitute or Image4 changes.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

DEVICE = Path(os.environ.get('UNIXNU_DEVICE', Path(__file__).resolve().parents[1]))
TREE = Path(__file__).resolve().parents[1]
DONOR = 'e6fa75598f47b5a9460a60913e2ac8e4cd6cd60eb475bb31da65b68ffbcfdad5'
SOURCE = 'e060206f9128b40569edf12b46991828fa4633d3'
SOURCE_HASH = '84ff85ab76455324126b7c1e2016c2f9e843a6130426abaecb58de0dbb808a5c'
HEADER_HASH = '2b3f65a6244a20b23429725d16cdff87e36331602b893e863ebc44578a74dcf7'
TABLE = 0xfffffff006ca88f8
TEXT = 0xfffffff0056dc000
TEXT_BYTES = 10852
TEXT_SHA = '3f38ff2d52d157aa28618cafc6d1222489f70a3a71ddeafbcca59f88c44ddeb5'
META = 0xfffffff007a0c050
SHIFT = -0x1000000
OWN = {
    0: '__ZN16IOAESAcceleratorD1Ev', 1: '__ZN16IOAESAcceleratorD0Ev',
    7: '__ZNK16IOAESAccelerator12getMetaClassEv',
    86: '__ZN16IOAESAccelerator5startEP9IOService',
    111: '__ZNK16IOAESAccelerator11getWorkLoopEv',
    117: '__ZN16IOAESAccelerator20callPlatformFunctionEPK8OSSymbolbPvS3_S3_S3_',
    168: '__ZN16IOAESAccelerator16getAlgorithmNameEv',
    169: '__ZN16IOAESAccelerator10performAESEPvS0_P4taskyP7IOAESIV14IOAESOperationP12IOAESKeyDataPFvS0_iES0_',
    170: '__ZN16IOAESAccelerator10performAESEP18IOMemoryDescriptorS1_yP7IOAESIV14IOAESOperationP12IOAESKeyDatayyPFvPviES7_',
    171: '__ZN16IOAESAccelerator14isKeySupportedEj',
    172: '__ZN16IOAESAccelerator19getSupportedOptionsEv',
    173: '__ZN16IOAESAccelerator17performAESQuantumEP23IOAESAcceleratorCommand',
    174: '__ZN16IOAESAccelerator18completeAESQuantumEP23IOAESAcceleratorCommand',
    175: '__ZN16IOAESAccelerator19performImmediateAESEP23IOAESAcceleratorCommand',
    176: '__ZN16IOAESAccelerator18disableHardwareKeyEj',
    177: '__ZN16IOAESAccelerator17createSpecialKeysEv',
    178: '__ZN16IOAESAccelerator12_queueLockedEP23IOAESAcceleratorCommand',
    179: '__ZN16IOAESAccelerator13_startCommandEv',
    180: '__ZN16IOAESAccelerator12_completeAESEP23IOAESAcceleratorCommand',
}

REFERENCE = '''#include "OriginalAESABI.h"
OSDefineMetaClassAndStructors(IOAESAccelerator, IOCryptoAccelerator)
bool IOAESAccelerator::start(IOService *p) { return IOService::start(p); }
IOWorkLoop *IOAESAccelerator::getWorkLoop() const { return IOService::getWorkLoop(); }
IOReturn IOAESAccelerator::callPlatformFunction(const OSSymbol *n,bool w,void*a,void*b,void*c,void*d) { return IOService::callPlatformFunction(n,w,a,b,c,d); }
const char *IOAESAccelerator::getAlgorithmName() { return "AES-CBC"; }
IOReturn IOAESAccelerator::performAES(void*,void*,task_t,unsigned long long,IOAESIV*,IOAESOperation,IOAESKeyData*,IOAESCompletion,void*) { return kIOReturnUnsupported; }
IOReturn IOAESAccelerator::performAES(IOMemoryDescriptor*,IOMemoryDescriptor*,unsigned long long,IOAESIV*,IOAESOperation,IOAESKeyData*,unsigned long long,unsigned long long,IOAESCompletion,void*) { return kIOReturnUnsupported; }
bool IOAESAccelerator::isKeySupported(unsigned) { return false; }
unsigned IOAESAccelerator::getSupportedOptions() { return 0; }
IOReturn IOAESAccelerator::performAESQuantum(IOAESAcceleratorCommand*) { return kIOReturnUnsupported; }
void IOAESAccelerator::completeAESQuantum(IOAESAcceleratorCommand*) {}
IOReturn IOAESAccelerator::performImmediateAES(IOAESAcceleratorCommand*) { return kIOReturnUnsupported; }
void IOAESAccelerator::disableHardwareKey(unsigned) {}
void IOAESAccelerator::createSpecialKeys() {}
IOReturn IOAESAccelerator::_queueLocked(IOAESAcceleratorCommand*) { return kIOReturnUnsupported; }
void IOAESAccelerator::_startCommand() {}
void IOAESAccelerator::_completeAES(IOAESAcceleratorCommand*) {}
'''


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check(value, message):
    if not value:
        raise ValueError('20F66 AES refused: ' + message)


def canonical_source(data, digest):
    """Allow checkout CRLF only; every other source byte must match the Git blob."""
    normalized = data.replace(b'\r\n', b'\n')
    check(hashlib.sha256(normalized).hexdigest() == digest, 'canonical source bytes changed')
    return normalized


def read_pinned_source(source, name, digest):
    canonical = canonical_source((source / name).read_bytes(), digest)
    original = subprocess.check_output(['git', '-C', str(source), 'show', SOURCE + ':' + name])
    check(hashlib.sha256(original).hexdigest() == digest and original == canonical,
          'source differs from the fixed Git blob: ' + name)
    return canonical


def verify_archive(data, expected):
    """Check actual Darwin/BSD members and bytes, not tool-specific ar -t output.

    Apple ar lists its ranlib member while LLVM ar hides it. The symbol index
    is metadata, never a third object. Every non-index member must exactly be
    one of the compiled inputs, once each; a reference class is forbidden.
    Darwin ar/ranlib may count up to seven trailing newline bytes inside a
    member to align its Mach-O data to eight bytes. Every original object byte
    must remain identical; only that exact, length-derived padding is allowed.
    """
    check(data[:8] == b'!<arch>\n', 'not a regular archive')
    index_names = {'__.SYMDEF', '__.SYMDEF SORTED', '__.SYMDEF_64', '__.SYMDEF_64 SORTED'}
    members, indices, names, at = {}, [], [], 8
    while at < len(data):
        header_at = at
        check(at + 60 <= len(data), 'truncated archive header')
        header = data[at:at + 60]
        check(header[58:60] == b'`\n', 'invalid archive header')
        size_text = header[48:58].strip()
        check(size_text.isdigit(), 'invalid archive member size')
        size = int(size_text)
        at += 60
        check(at + size <= len(data), 'archive member outside file')
        body = data[at:at + size]
        name = header[:16].decode('ascii').rstrip(' ')
        if name.startswith('#1/'):
            check(name[3:].isdigit(), 'invalid BSD extended name')
            width = int(name[3:])
            check(0 < width <= len(body), 'BSD name outside member')
            raw = body[:width]
            clean = raw.rstrip(b'\0')
            check(b'\0' not in clean, 'embedded NUL in member name')
            name, body = clean.decode('ascii'), body[width:]
        elif name.endswith('/'):
            name = name[:-1]
        check(name and name not in names, 'duplicate or empty archive member: ' + name)
        names.append(name)
        if name in index_names:
            check(not indices and not members, 'misplaced/duplicate archive symbol index')
            indices.append((name, body))
        else:
            check(name in expected, 'unexpected archive object: ' + name)
            original = expected[name]
            padding = (-len(original)) % 8
            aligned = (padding and len(body) == len(original) + padding and
                       body[:len(original)] == original and
                       body[len(original):] == b'\n' * padding)
            check(body == original or aligned,
                  'archive object differs from compiled input: ' + name +
                  ' (input=' + str(len(original)) + ', member=' + str(len(body)) + ')')
            members[name] = {'offset': header_at, 'bytes': len(original),
                             'archive_bytes': len(body), 'darwin_padding_bytes': len(body) - len(original),
                             'sha256': hashlib.sha256(original).hexdigest()}
        at += size
        if size & 1:
            check(at < len(data) and data[at:at + 1] == b'\n', 'invalid archive padding')
            at += 1
    check(set(members) == set(expected), 'missing compiled AES archive input')
    check(len(indices) == 1, 'missing archive symbol index')
    name, body = indices[0]
    width, code = (8, 'Q') if '_64' in name else (4, 'I')
    check(len(body) >= width * 2, 'truncated archive symbol index')
    table_bytes = struct.unpack_from('<' + code, body)[0]
    check(table_bytes % (width * 2) == 0 and table_bytes <= len(body) - width * 2,
          'invalid archive ranlib extent')
    end = width + table_bytes
    string_bytes = struct.unpack_from('<' + code, body, end)[0]
    start = end + width
    check(start + string_bytes <= len(body) and len(body) - start - string_bytes < 8 and
          not any(body[start + string_bytes:]), 'invalid archive symbol strings/padding')
    strings = body[start:start + string_bytes]
    offsets = {entry['offset'] for entry in members.values()}
    for pos in range(width, end, width * 2):
        strx, member_at = struct.unpack_from('<2' + code, body, pos)
        check(strx < len(strings) and strings.find(b'\0', strx) >= 0 and member_at in offsets,
              'archive symbol index does not refer to actual AES input')
    return {'members': members, 'symbol_index': name,
            'reference_is_not_archived': True, 'compiled_input_bytes_identical': True}


def measure(data, np, *, linked=False):
    """Derive class identity from this donor's code/data, not nearby symbols."""
    image = np.macho(data)
    check(hashlib.sha256(data).hexdigest() == DONOR if not linked else True, 'wrong original donor')
    delta = SHIFT if linked else 0
    def read(address, size):
        at = np.backed_offset(image['segments'], address + delta, size, len(data))
        return data[at:at + size]
    def address_return(address, expected):
        a, add, ret = struct.unpack('<3I', read(address, 12))
        check(a & 0x9f00001f == 0x90000000 and add & 0xffc003ff == 0x91000000 and ret == 0xd65f03c0,
              'class identity is not an original ADRP/ADD/RET')
        imm = ((a >> 29) & 3) | (((a >> 5) & 0x7ffff) << 2)
        if imm & (1 << 20):
            imm -= 1 << 21
        actual = ((address + delta) & ~4095) + (imm << 12) + ((add >> 10) & 4095)
        check(actual == expected + delta, 'class identity pointer differs')
    check(hashlib.sha256(read(TEXT, TEXT_BYTES)).hexdigest() == TEXT_SHA, 'original AES executable bytes altered')
    check(read(TABLE, 16) == bytes(16) and read(TABLE + 16 + 181 * 8, 24) == bytes(24), '181-slot table boundary')
    check(struct.unpack('<Q', read(TABLE - 16, 8))[0] == META + delta, 'AES metaClass pointer')
    address_return(TEXT + 0xc4, META)
    address_return(TEXT + 0x3e0, 0xfffffff004e1cec4)
    check(read(0xfffffff004e1cec4, 8) == b'AES-CBC\0', 'algorithm identity')
    check(read(TEXT + 0x18, 4) == struct.pack('<I', 0x52802403), 'original class size is not0x120')
    slots = list(struct.unpack('<181Q', read(TABLE + 16, 181 * 8)))
    owned = [i for i, value in enumerate(slots) if TEXT + delta <= value < TEXT + delta + TEXT_BYTES]
    check(owned == sorted(OWN), 'original19owned slot layout changed')
    check(slots[0] == TEXT + delta + 0x7c and slots[1] == TEXT + delta + 0x80,
          'complete/deleting destructor identity')
    check(read(TEXT + 0x38, 32)[0:8] == read(TEXT + 0x58, 32)[0:8] and
          struct.unpack('<I', read(TEXT + 0x38 + 8, 4))[0] & 0xfc000000 == 0x94000000,
          'two original protected constructor forms')
    return image, slots


def main():
    sys.path.insert(0, str(TREE / 'kits/XnuPrelink'))
    import native_prelink as np
    sys.path.insert(0, str(TREE / 'scripts'))
    from kernel_target import TRIPLE, check_object
    source = TREE / 'drivers/SoftwareAES'
    revision = subprocess.check_output(['git', '-C', str(source), 'rev-parse', 'HEAD'], text=True).strip()
    check(revision == SOURCE, 'software source revision: actual=' + revision +
          ' expected=' + SOURCE + ' path=' + str(source.resolve()))
    source_files = {name: read_pinned_source(source, name, digest)
                    for name, digest in (('NativeAES.cpp', SOURCE_HASH), ('OriginalAESABI.h', HEADER_HASH))}
    donor = Path(os.environ['UNIXNU_OUT']) / 'ipsw/20F66/kernelcache.decompressed'
    original = donor.read_bytes()
    image, slots = measure(original, np)
    recipe = TREE / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    record = json.loads(recipe.read_text().strip().rstrip(','))
    out = TREE / 'build/software-aes'
    out.mkdir(parents=True, exist_ok=True)
    for name, data in source_files.items():
        (out / name).write_bytes(data)
    helper = load('nio_aes_storage_compile_helpers', TREE / 'scripts/build-nio-ufs.py')
    sdk = subprocess.check_output(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'], text=True).strip()
    probe = helper.probe_warning_flags([record['arguments'][0], '-isysroot', sdk], TRIPLE,
        ['-Wno-unused-parameter', '-Wno-deprecated-declarations', '-Wno-c99-designator',
         '-Wno-reorder-init-list', '-Wno-unnecessary-virtual-specifier', '-Wno-deprecated-enum-enum-conversion'], out)
    def compile_one(src, dest):
        command, index = [], 0
        while index < len(record['arguments']):
            value = record['arguments'][index]
            if value == record['file']:
                command.append(str(src))
            elif value == '-o':
                command += ['-o', str(dest)]; index += 1
            elif value in ('-MF', '-MT', '-MQ', '-MJ'):
                index += 1
            elif value == '-Xclang' and record['arguments'][index + 1].startswith('-W'):
                index += 1
            elif value not in ('-MD', '-MMD', '-MP') and not value.startswith('-W'):
                command.append(value)
            index += 1
        command += ['-I', str(out), '-I', str(TREE / '.cache/xnu-work/osfmk'),
                    '-Wall', '-Wextra', '-Werror', *probe['supported'], '-mgeneral-regs-only',
                    '-DNATIVE_AES_DARWIN26=0']
        (out / (src.stem + '.command.json')).write_text(json.dumps(command, indent=2) + '\n')
        result = subprocess.run(command, cwd=record['directory'], capture_output=True, text=True)
        (out / (src.stem + '.compile.log')).write_text(result.stdout + result.stderr)
        check(result.returncode == 0, result.stdout + result.stderr)
        check_object(dest.read_bytes(), src.name)
    obj, reference = out / 'NativeAES.o', out / 'IOAESAccelerator.reference.cpp'
    reference.write_text(REFERENCE)
    compile_one(out / 'NativeAES.cpp', obj)
    compile_one(reference, out / 'IOAESAccelerator.reference.o')
    # These globals affect the reference name decoder only, never storage code.
    helper.VTABLE, helper.SLOTS = '__ZTV16IOAESAccelerator', 181
    names = helper.vtable_names(out / 'IOAESAccelerator.reference.o')
    exports = np.exports(original, image)
    for index, name in enumerate(names):
        if index in OWN:
            check(name == OWN[index], 'compiled own-slot signature/index: ' + str(index))
        else:
            check(name in exports.get(slots[index], []), 'compiled ancestor ABI/index: ' + str(index))
    bindings = {name: slots[index] + SHIFT for index, name in OWN.items()}
    bindings.update({'__ZN16IOAESAccelerator10gMetaClassE': META + SHIFT,
                     '__ZN16IOAESAccelerator9metaClassE': TABLE - 16 + SHIFT,
                     '__ZTV16IOAESAccelerator': TABLE + SHIFT,
                     '__ZN16IOAESAcceleratorC1EPK11OSMetaClass': TEXT + 0x38 + SHIFT,
                     '__ZN16IOAESAcceleratorC2EPK11OSMetaClass': TEXT + 0x38 + SHIFT,
                     '__ZN16IOAESAcceleratorD2Ev': TEXT + 0x78 + SHIFT})
    assembly, bound = out / 'original-bindings.S', out / 'original-bindings.o'
    assembly.write_text(''.join('.globl %s\n.set %s, %#x\n' % (name, name, value)
                                for name, value in sorted(bindings.items())))
    subprocess.run(['xcrun', 'clang', '-target', TRIPLE, '-Werror', '-Wno-incompatible-sysroot',
                    '-c', str(assembly), '-o', str(bound)], check=True)
    archive = out / 'libSoftwareAES.a'
    archive.unlink(missing_ok=True)
    subprocess.run(['xcrun', 'ar', 'rcs', str(archive), str(obj), str(bound)], check=True)
    listing = subprocess.check_output(['xcrun', 'ar', '-t', str(archive)], text=True)
    (out / 'archive-members.txt').write_text(listing, encoding='utf-8')
    try:
        archive_report = verify_archive(archive.read_bytes(),
                                        {'NativeAES.o': obj.read_bytes(), 'original-bindings.o': bound.read_bytes()})
    except ValueError as error:
        # This text survives into the small CI first-error file even if the
        # full build stops before the separate archive audit is produced.
        raise ValueError(str(error) + '; actual ar -t: ' + repr(listing)) from error
    archive_report['actual_ar_listing'] = listing.splitlines()
    (out / 'archive-audit.json').write_text(json.dumps(archive_report, indent=2) + '\n', encoding='utf-8')
    report = {'source': SOURCE, 'target': TRIPLE, 'donor': DONOR, 'original_class_slots': 181,
              'own_slots': sorted(OWN), 'ancestor_slots_checked': 162, 'instance_size': 0x120,
              'bindings': {name: hex(value) for name, value in bindings.items()},
              'reference_is_not_archived': True, 'archive': archive_report, 'software_keys_only': True,
              'kat_and_interface_required_before_register': True,
              'darwin26_abi_enabled': False,
              'local_software_selectors': ['0x8a4', '0x899'],
              'key_scope': 'official domain-separated UID-derived local software keys; not Apple UID/GID keys or a hardware security guarantee',
              'runtime_verified': False, 'phone_changed': False}
    (out / 'build-report.json').write_text(json.dumps(report, indent=2) + '\n')
    print('PASS measured20F66 AES181slots/162ancestors/19owned, original base aliases, real provider compiled with-Werror')


if __name__ == '__main__':
    main()
