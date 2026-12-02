#!/usr/bin/env python3
"""Build pinned official RamBlock as volatile-only, on measured20F66 storage ABI."""
import hashlib
import importlib.util
import json
import os
import re
from pathlib import Path
import struct
import subprocess
import sys

SOURCE = '4be2d7eb05ef5a98126c91e0302c149140c0e3e1'
HASHES = {
    'NativeRamBlock.cpp': '17dcb4bac69e46346d5b100ac64a9371ec61281a4f84504e4d2f74f9e123a2e1',
    'SparseDisk.h': '5ab6516488b7daaef88e788fffef17195e7d2f74746da2206c6d9ed3a63c8c74',
    'SeedDisk.h': 'd8a654529b5d56703bcf491c3834b407590995eebcb7a26004448990c200e4a0',
    'PersistOverlay.h': 'd3de39a34bfeae5b2235a7bdde8653b658b395cd869300190c690e8b4f13616b',
    'DirectDisk.h': '5ff2dd31787553182dc02ff7b8ff3478c8a268c2979763b52b72ca206a9d3f8c',
}
SEED_BYTES = 2147483648
SEED_SHA = 'c06e16f23be5540f8aa6d2d0e0ace8b976ae599781449136d2e1e291ce049110'
SEED_UUID = '860461EF-E192-4C51-990E-05A1507853D1'


def need(ok, message):
    if not ok:
        raise ValueError('NIO volatile RamBlock: ' + message)


def read_source(path):
    path = Path(path).resolve()
    need(subprocess.check_output(['git', '-C', str(path), 'rev-parse', 'HEAD'], text=True).strip() == SOURCE,
         'fixed source revision mismatch')
    need(not subprocess.check_output(['git', '-C', str(path), 'status', '--porcelain', '--', '.'], text=True),
         'source checkout dirty')
    data = {}
    for name, expected in HASHES.items():
        blob = subprocess.check_output(['git', '-C', str(path), 'show', SOURCE + ':' + name])
        actual = (path / name).read_bytes().replace(b'\r\n', b'\n')
        need(hashlib.sha256(blob).hexdigest() == expected and actual == blob, 'source bytes differ: ' + name)
        data[name] = blob.decode('utf-8')
    return data


def replace_one(text, old, new):
    need(text.count(old) == 1, 'adapter anchor not unique: ' + old[:70])
    return text.replace(old, new, 1)


def between(text, begin, end, replacement):
    need(text.count(begin) == 1 and text.count(end) == 1, 'adapter range ambiguous')
    a, b = text.index(begin), text.index(end)
    need(a < b, 'adapter range reversed')
    return text[:a] + replacement + text[b:]


def adapt(text):
    """Remove persistence execution, not emulate successful persistence callbacks.

    Actual sparse import/IO/descriptor completion remain the official code.
    Only a fixed2GiB packed local seed is accepted; root/UFS cannot be written.
    """
    text = replace_one(text, '#include "PersistOverlay.h"\n#include "DirectDisk.h"\n', '')
    text = text.replace('    // Every changed page is on the medium, with its bitmap bit, before its write completed (PersistOverlay.h): nothing to flush.',
                        '    // Volatile-only: completed writes are already in RAM; no persistent flush exists.')
    text = between(text, '// The GPU addon the loader placed after the trust caches',
                   'extern "C" int native_ram_block_volume_seed', '')
    text = between(text, '// Optional persistence of the changed pages', '\n}\n\nclass NativeRamBlock',
                   'volatile uint32_t native_ram_volatile_only = 1;\n')
    text = between(text, '  // A disk above 2 GiB keeps only', '  bool available() const',
                   '  uint8_t seedHash[32] = {};\npublic:\n')
    text = replace_one(text, '(memory || sparse.pages || isBig)', '(memory || sparse.pages)')
    text = replace_one(text, '(sparse.pages||isBig)?0:', 'sparse.pages?0:')
    need('#include "SeedDisk.h"' not in text, 'unexpected large persistent seed include')
    text = between(text, '    if(logical>0x80000000ULL){', '\n  capacity = logical / 512;', '''    if(logical != 0x80000000ULL)return false;
    sparse.bytes=logical;
    sparse.pages=static_cast<uint8_t **>(IOMallocZero((logical/4096)*sizeof(uint8_t *)));
    if(!ramSparseImport(sparse,memory,bytes,ops))return false;
  }
''')
    text = between(text, '  if(isBig){\n    seedIdentity', '  if(sparse.pages){\n    static const uint8_t zero', '')
    text = replace_one(text, '  }\n  memcpy(native_ram_block_seed_sha256,seedHash,32);',
                       '''  static const uint8_t expected[32] = {''' + ','.join('0x' + SEED_SHA[i:i+2] for i in range(0,64,2)) + '''};
  if(logical != 0x80000000ULL || memcmp(seedHash,expected,32))return false;
  memcpy(native_ram_block_seed_sha256,seedHash,32);''')
    text = replace_one(text, 'native_ram_block_sparse=(sparse.pages||isBig)?1:0;', 'native_ram_block_sparse=sparse.pages?1:0;')
    text = text.replace('isBig?big.resident:sparse.pages?sparse.resident:logical', 'sparse.pages?sparse.resident:logical')
    text = between(text, '  if(isBig && !direct) {', '  if(sparse.pages||isBig){', '')
    text = replace_one(text, '  if(sparse.pages||isBig){', '  if(sparse.pages){')
    text = between(text, '    if(direct){', '    if(write)__atomic_fetch_add(&native_ram_block_writes,1,__ATOMIC_RELAXED);',
                   '    actual=ramSparseIO(sparse,write,block*512,bytes,ops,noMemory);\n')
    text = replace_one(text, 'native_ram_block_resident_bytes=isBig?big.resident:sparse.resident;',
                       'native_ram_block_resident_bytes=sparse.resident;')
    text = between(text, '  if (overlayBits)', '  if (gate) { IOLockFree(gate); gate = nullptr; }', '')
    text = replace_one(text, '      ram->attachStore();\n', '')
    text = replace_one(text, '  if (!uuid || strlen(uuid) != 36 || !device || !path || size < 6) return 0;',
                       '  if (!uuid || strcmp(uuid,"' + SEED_UUID + '") || !device || !path || size < 6) return 0;')
    # Never accept a dense RAM handoff or a nonzero persistence/reset request.
    text = replace_one(text, '  bool packedInput=packed!=nullptr;', '''  bool packedInput=packed!=nullptr;
  unsigned persist=0, reset=0;
  PE_parse_boot_argn("sheng-data-persist",&persist,sizeof(persist));
  PE_parse_boot_argn("sheng-data-reset",&reset,sizeof(reset));
  if(!packedInput || persist || reset){map->release();return false;}''')
    for forbidden in ('native_ufs_store_', 'PersistOverlay', 'DirectDisk', 'overlay.', 'directDiskIO', 'isBig', 'attachStore'):
        need(forbidden not in text, 'persistent execution remains: ' + forbidden)
    need('actual=ramSparseIO(sparse,write,block*512,bytes,ops,noMemory);' in text and
         'completion->action(completion->target, completion->parameter, status, actual);' in text,
         'original sparse IO/completion changed')
    return text


PURE_OVERRIDES = {
    168: '__ZN14NativeRamBlock12doEjectMediaEv',
    169: '__ZN14NativeRamBlock13doFormatMediaEy',
    170: '__ZNK14NativeRamBlock21doGetFormatCapacitiesEPyj',
    172: '__ZN14NativeRamBlock15getVendorStringEv',
    173: '__ZN14NativeRamBlock16getProductStringEv',
    174: '__ZN14NativeRamBlock17getRevisionStringEv',
    175: '__ZN14NativeRamBlock29getAdditionalDeviceInfoStringEv',
    176: '__ZN14NativeRamBlock15reportBlockSizeEPy',
    177: '__ZN14NativeRamBlock18reportEjectabilityEPb',
    178: '__ZN14NativeRamBlock19reportMaxValidBlockEPy',
    179: '__ZN14NativeRamBlock16reportMediaStateEPbS0_',
    180: '__ZN14NativeRamBlock18reportRemovabilityEPb',
    181: '__ZN14NativeRamBlock21reportWriteProtectionEPb',
    184: '__ZN14NativeRamBlock16doAsyncReadWriteEP18IOMemoryDescriptoryyP19IOStorageAttributesP19IOStorageCompletion',
}


def inherited_signature_matches(wanted, actual):
    """Compare method encodings without losing their substitution context.

    R81 slot86 is IOService::start(IOService*) encoded as startEPS_. In a
    NativeRamBlock override the identical parameter is startEP9IOService.
    S_ refers to the original enclosing class, not the class after stripping
    it. Expand only this exact start/stop form; do not erase substitutions,
    qualifiers, pointer types or other signature differences globally.
    """
    def suffix(symbol):
        m = re.match(r'__ZN(K?)([0-9]+)', symbol)
        need(m is not None, 'invalid method mangling: ' + symbol)
        end = m.end() + int(m[2])
        owner, method = symbol[m.end():end], symbol[end:]
        need(len(owner) == int(m[2]) and bool(method), 'truncated method mangling: ' + symbol)
        if method in ('5startEPS_', '4stopEPS_'):
            method = method[:-2] + str(len(owner)) + owner
        return m[1] + method
    return suffix(actual) == suffix(wanted)


def verify_vtable(base, concrete):
    need(len(base) == len(concrete) == 190, 'expected complete190 base and concrete slots')
    pure = {index for index, name in enumerate(base) if name == '___cxa_pure_virtual'}
    need(pure == set(PURE_OVERRIDES), 'reference pure-slot layout differs from pinned20F66')
    overrides = []
    for index, (wanted, actual) in enumerate(zip(base, concrete)):
        own = actual.startswith(('__ZN14NativeRamBlock', '__ZNK14NativeRamBlock'))
        detail = 'slot=' + str(index) + ' expected=' + repr(wanted) + ' actual=' + repr(actual)
        need(actual != '___cxa_pure_virtual' and (own or actual == wanted), 'concrete190 slot mismatch: ' + detail)
        if index in (0, 1):
            need(actual == '__ZN14NativeRamBlockD' + ('1' if index == 0 else '0') + 'Ev',
                 'concrete destructor differs: ' + detail)
        elif index in PURE_OVERRIDES:
            need(actual == PURE_OVERRIDES[index], 'pure override signature/slot differs: ' + detail)
        elif own:
            need(inherited_signature_matches(wanted, actual), 'override signature/slot differs: ' + detail)
        if own:
            overrides.append({'slot': index, 'base': wanted, 'concrete': actual})
    return overrides


def main():
    tree = Path(__file__).resolve().parents[1]
    device = Path(os.environ['UNIXNU_DEVICE']).resolve()
    source = (tree / 'drivers/RamBlock').resolve()
    need(source==Path(os.environ['NIO_RAM_SOURCE']).resolve(),'production tree selected a different RAM checkout')
    inputs = read_source(source)
    out = tree / 'build/ram-block'
    out.mkdir(parents=True, exist_ok=True)
    spec = importlib.util.spec_from_file_location('nio_storage_recipe', device / 'scripts/build-nio-ufs.py')
    ufs = importlib.util.module_from_spec(spec); spec.loader.exec_module(ufs)
    from kernel_target import TRIPLE, check_object
    ufs_out = tree / 'build/nio-ufs'
    report = json.loads((ufs_out / 'build-report.json').read_text())
    need(report['target'] == TRIPLE and not report['duplicate_class_source_archived'], 'UFS current storage audit missing')
    need(hashlib.sha256((ufs_out / 'original-bindings.o').read_bytes()).hexdigest() == report['binding_object_sha256'],
         'shared20F66 base alias object changed')
    record = json.loads((tree / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IOPlatformExpert.cpo.json').read_text().strip().rstrip(','))
    adapted = out / 'NativeRamBlock.cpp'
    adapted.write_text(adapt(inputs['NativeRamBlock.cpp']), encoding='utf-8', newline='\n')
    for name in ('SparseDisk.h',):
        (out / name).write_text(inputs[name], encoding='utf-8', newline='\n')
    obj = out / 'NativeRamBlock.o'
    command, index = [], 0
    while index < len(record['arguments']):
        value=record['arguments'][index]
        if value==record['file']:command.append(str(adapted))
        elif value=='-o':command += ['-o',str(obj)];index+=1
        elif value in ('-MF','-MJ'):index+=1
        elif value=='-Xclang' and record['arguments'][index+1].startswith('-W'):index+=1
        elif not value.startswith('-W') and value not in ('-MD','-MP'):command.append(value)
        index+=1
    command += ['-I',str(ufs_out/'include'),'-I',str(out),'-I',str(tree/'.cache/xnu-work/osfmk'),
                '-Wall','-Wextra','-Werror',*report['compiler_warning_probe']['supported']]
    result=subprocess.run(command,cwd=record['directory'],capture_output=True,text=True)
    (out/'compile.log').write_text(result.stdout+result.stderr)
    need(result.returncode==0,'actual driver compile failed\n'+(result.stdout+result.stderr)[-6000:])
    check_object(obj.read_bytes(),'NativeRamBlock')
    # Use the measured donor190 base slots and compiled reference names already
    # used by UFS. The RAM archive adds NO aliases or base class registration.
    saved=ufs.VTABLE;ufs.VTABLE='__ZTV14NativeRamBlock'
    try:concrete=ufs.vtable_names(obj)
    finally:ufs.VTABLE=saved
    base=ufs.vtable_names(ufs_out/'IOBlockStorageDevice.reference.o')
    overrides = verify_vtable(base, concrete)
    nm=subprocess.check_output(['xcrun','nm','-gP',str(obj)],text=True)
    undefined={r[0] for line in nm.splitlines() if len(r:=line.split())>1 and r[1]=='U'}
    aliases=set(report['inherited_entries_bound'])
    need(all(name in aliases for name in undefined if 'IOBlockStorageDevice' in name), 'RAM imported an unmeasured base method')
    need(not any('native_ufs_store_' in name for name in undefined), 'persistent storage import in actual object')
    need('_native_ram_block_volume_seed' in nm and '_native_ram_volatile_only' in nm, 'real volatile provider absent')
    archive=out/'libRamBlock.a';need(not archive.exists(),'archive already exists')
    subprocess.run(['xcrun','ar','rcs',str(archive),str(obj)],check=True)
    aes_spec=importlib.util.spec_from_file_location('actual_darwin_archive',device/'scripts/build-nio-aes.py')
    aes=importlib.util.module_from_spec(aes_spec);aes_spec.loader.exec_module(aes)
    aes.verify_archive(archive.read_bytes(),{'NativeRamBlock.o':obj.read_bytes()})
    output={'source':SOURCE,'actual_fixed_git_blobs':HASHES,'target':TRIPLE,'compiled_object_sha256':hashlib.sha256(obj.read_bytes()).hexdigest(),
            'virtual_methods_checked':190,'actual_override_slots':overrides,
            'base_alias_provider':'only already-linked audited libNioUfs.a',
            'persistent_store_imports':False,'volatile_only':True,'seed_bytes':SEED_BYTES,'seed_sha256':SEED_SHA,'seed_uuid':SEED_UUID,
            'adapted_source_sha256':hashlib.sha256(adapted.read_bytes()).hexdigest(),'runtime_verified':False}
    (out/'bindings.json').write_text(json.dumps(output,indent=2)+'\n')
    print(json.dumps(output,indent=2))


if __name__=='__main__':
    main()
