#!/usr/bin/env python3
"""Build the pinned NIO A650 hardware backend against actual8796 kernel records.

No Apple accelerator base or historical21H461 binding is linked here. The board
can request modes1/3/7/9/11 through USB; mode11 publishes the backend and exercises
its own BO/IB/fence path. Metal UI integration is a separate measured20F66 stage.
Firmware remains an external fixed-source input, never a new repository asset.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess

GPU_REV = '18384cb4f5ed73538c05c16ee5e66b8015f39028'
BOARD_REV = '76508c6db3d374c0c8ca4c50ee2e949464204a04'
BOARD_HASHES = {
    'GpuProbe.cpp': '246bc28dd037fe74ad2fb2229fc92157a0c8c82b58de148b765b6326f96f28ba',
    'GpuPowerBoard.h': '5f93516e58e51d12818abec8b2245f82aafd035aa230bb18921374f06fe6dba4',
    'pipa/A650Gmu.c': 'be556a4c22f680d76efbf50fc9e1ad7e8da30f5601c64091a9a2408cd3a749b6',
    'pipa/A650Gmu.h': '1b4ed3fdffc5e9442f3915ef15a24e825aae8ce18dba61f1872e3248135f7423',
}
KIT_REVISIONS = {'ArmSmmu4K': '83969cd874503e65997ff7639f7dcf3d0a92cd17',
                 'AdrenoFirmware': '20ad3d7aca14bd46aecab6335c780f5413fa054b',
                 'AdrenoPM4': '282606b528b2595bc4274ea7490b62b323f35a5f'}
GPU_OBJECTS = ('NativeAdrenoGpuContext', 'NativeAdrenoSmmuContext', 'NativeAdrenoSmmuMemory',
               'NativeAdrenoMemory', 'NativeAdrenoCpu', 'NativeAdrenoVm', 'NativeAdrenoRing',
               'NativeAdrenoSubmit', 'NativeAdrenoTimer', 'NativeAdrenoUserClient',
               'NativeAdrenoCpInit', 'NativeAdrenoIrq',
               'NativeAdrenoGmuContext', 'NativeAdrenoGmuMemory',
               'NativeAdrenoPool', 'NativeAdrenoClient', 'NativeAdrenoPreempt',
               'NativeAdrenoSha256')


def need(value, message):
    if not value:
        raise ValueError(message)


def run(args, **kw):
    result = subprocess.run(list(map(str, args)), capture_output=True, text=True, **kw)
    if result.returncode:
        raise RuntimeError(result.stdout + result.stderr)
    return result.stdout


def fixed_source(path, revision):
    path = Path(path).resolve()
    need((path / '.git').exists(), 'GPU dependency must be an independent checked checkout: ' + str(path))
    need(run(['git', '-C', path, 'rev-parse', 'HEAD']).strip() == revision, 'GPU dependency revision differs: ' + str(path))
    need(not run(['git', '-C', path, 'status', '--porcelain']).strip(), 'GPU dependency checkout dirty: ' + str(path))
    return path


def once(text, old, new):
    need(text.count(old) == 1, 'GPU adaptation anchor absent/ambiguous: ' + old[:90])
    return text.replace(old, new, 1)


def adapt_probe(text):
    # No synthetic memory benchmark or startup delay on the user's boot path.
    text = once(text, '    IOSleep(5000);\n    memBench();', '    // Explicit USB hardware request; no boot-path delay or memory benchmark.')
    begin = text.index('void memBench() {')
    end = text.index('void gpuThread(', begin)
    text = text[:begin] + text[end:]
    start = text.index('extern "C" void native_gpu_probe(void) {')
    text = text[:start] + request_source()
    # Adreno740 18384cb (J716F verified) board API: one GMU slot/SID pair and
    # two GPU slot/SID pairs, NativeAdrenoIrq::mask(), one-shot CpInit.
    text = once(text,
        'NativeAdrenoGmuContextBringupRoutes(reinterpret_cast<volatile uint8_t *>(gSmmuMap->getVirtualAddress()),\n        kSmmuWindow, kGmuBank, kGmuAsid, kGmuSlots, kGmuSids, 2, contextProgress, &g)',
        'NativeAdrenoGmuContextBringup(reinterpret_cast<volatile uint8_t *>(gSmmuMap->getVirtualAddress()),\n        kSmmuWindow, kGmuBank, kGmuAsid, kGmuSlots[0], kGmuSids[0], contextProgress, &g)')
    text = once(text,
        'NativeAdrenoGpuContextBringupRoutes(reinterpret_cast<volatile uint8_t *>(gSmmuMap->getVirtualAddress()),\n        kSmmuWindow, kGpuBank, kGpuAsid, kGpuSlots, kGpuSids, 4, naProgress, &g)',
        'NativeAdrenoGpuContextBringup(reinterpret_cast<volatile uint8_t *>(gSmmuMap->getVirtualAddress()),\n        kSmmuWindow, kGpuBank, kGpuAsid, kGpuSlots[0], kGpuSids[0], kGpuSlots[1], kGpuSids[1], naProgress, &g)')
    text = once(text, 'NativeAdrenoIrq::maskA6xx()', 'NativeAdrenoIrq::mask()')
    text = once(text, 'extern "C" volatile uint64_t native_adreno_submit_phase[7] __attribute__((weak_import));',
                     'extern "C" volatile uint64_t native_adreno_submit_phase[7];')
    text = once(text, '    if (!&native_adreno_submit_phase) return;\n', '')
    text = once(text, 'if (!gRing || !gCpInit || gRing->setGeneration(6))', 'if (!gRing || !gCpInit)')
    need(text.count('    config.generation = 6;\n') == 2, 'Adreno740 CpInit generation removal anchors changed')
    text = text.replace('    config.generation = 6;\n', '')
    text = once(text, '    gCpInit->reopen();\n',
        '    /* Adreno740 CpInit is one-shot; ring restart is handled by NativeAdrenoRing::restart(). */\n')
    # Adreno740 defines native_adreno_fences in NativeAdrenoPublish.cpp, which
    # must not enter the hardware-only archive. Provide the same fence-progress
    # bridge from this board's own gSubmit instance for NativeLegacyDisplay and
    # NativeAdrenoSubmit without pulling in user-space publication.
    text += r'''
extern "C" bool native_adreno_fences_detail(uint32_t *submitted,uint32_t *retired,uint32_t *detail) {
    if(detail){detail[0]=detail[1]=detail[2]=0;}
    if(!gSubmit || !submitted || !retired)return false;
    const bool known=gSubmit->fenceProgress(submitted,retired,detail);
    if(detail)detail[2]=known?2:3;
    return known;
}
extern "C" bool native_adreno_fences(uint32_t *submitted,uint32_t *retired) {
    return native_adreno_fences_detail(submitted,retired,nullptr);
}
extern "C" uint64_t native_adreno_now_us(void) {
    return gClock.now_us ? gClock.now_us(gClock.cookie) : 0;
}
extern "C" volatile uint64_t native_adreno_submit_phase[7] = {};
extern "C" volatile uint64_t native_adreno_submit_rejections[16][12] = {};
extern "C" volatile uint32_t native_adreno_submit_rejection_count = 0;
extern "C" void native_adreno_submit_rejected(uint32_t stage,uint32_t index,
    uint32_t status,uint64_t handle,uint64_t iova,uint64_t bytes,
    uint64_t mapped_iova,uint64_t mapped_bytes,uint64_t detail) {
    const uint32_t slot=native_adreno_submit_rejection_count;
    if(slot>=16)return;
    const uint64_t words[12]={0u,stage,index,status,handle,iova,
        bytes,mapped_iova,mapped_bytes,detail,0,0};
    for(unsigned i=0;i<12;++i)native_adreno_submit_rejections[slot][i]=words[i];
    __atomic_store_n(&native_adreno_submit_rejection_count,slot+1,__ATOMIC_RELEASE);
}
extern "C" int native_gpu_trace_enabled(void) { return 0; }
extern "C" void native_gpu_trace_record(uint32_t event,uint32_t pid,const uint64_t *values,uint32_t count) {
    (void)event;(void)pid;(void)values;(void)count;
}
'''
    return text


def request_source():
    return r'''extern "C" void nio_gpu_static_init(void);
extern "C" void sheng_cpufreq_probe(void);
extern "C" int nio_gpu_request(unsigned mode) {
    if(mode!=1 && mode!=3 && mode!=7 && mode!=9 && mode!=11 && mode!=12)return kIOReturnBadArgument;
    static unsigned claimed;
    if(__atomic_exchange_n(&claimed,1u,__ATOMIC_ACQ_REL))return kIOReturnExclusiveAccess;
    void *handle=OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if(!handle)return kIOReturnNoMemory;
    nio_gpu_static_init();
    const int meta=OSMetaClass::postModLoad(handle);
    if(meta)return meta;
    native_adreno_dram_read32=dramRead32;
    // Vote EPSS/L3 CPU frequencies before the render threads start. The board
    // GpuProbe defines sheng_cpufreq_probe() in this same translation unit
    // (adapt_probe keeps it; it is the display archive's dead-code call that
    // never ran). Calling it here, on the real GPU-start path, makes the
    // sheng-cpufreq=1 bootarg actually take effect and lifts the caller-side
    // little-core frames the UMI/J716F reference identifies as the bottleneck.
    sheng_cpufreq_probe();
    gMode=mode;native_gpu_step=1;
    snprintf(native_gpu_rows[kRowCpErr],sizeof native_gpu_rows[0],"NIO A650 exact8796 explicitUSBmode=%u",mode);
    thread_t thread=nullptr;
    const int rc=kernel_thread_start(gpuThread,nullptr,&thread);
    if(!rc)thread_deallocate(thread);
    // Constructors and hardware resources are single-use until the next RAM boot.
    else {gMode=0;}
    return rc;
}
extern "C" void native_gpu_probe(void) {
    // Linked by the board archive, but never starts from boot without a request.
    // The read-only panel timing probe is started independently by the CDC 'panel.probe' command,
    // which calls nio_panel_probe_start() defined in the board GpuProbe.cpp (outside this source).
}
'''


def adapt_j716f_probe(text):
    """Stage the complete J716F A650 KMD probe against the 8796 archive.

    j716f_wcn_dma_arena() is owned by the verified wireless archive; keeping a
    second strong definition would break the final kernel link.
    """
    begin = text.index('extern "C" bool j716f_wcn_dma_arena(uint64_t *outPa, uint64_t *outBytes) {')
    end = text.index('extern volatile uint32_t native_adreno_pool_state[12]', begin)
    text = text[:begin] + '/* j716f_wcn_dma_arena is provided by the wireless archive. */\n' + text[end:]
    return text


def j716f_firmware_stub_source():
    """Optional firmware symbols: the J716F upstream recipe emits zero-length stubs
    when no local GMU/SQE/ZAP firmware blobs are provided."""
    parts = ['/* Generated J716F optional GPU firmware stubs (no local blobs). */', '#include <stdint.h>']
    for name in ('j716f_gpu_gmu_firmware', 'j716f_gpu_sqe_firmware', 'j716f_gpu_zap_firmware'):
        parts.append('const uint8_t %s[16] __attribute__((aligned(16))) = {0};' % name)
        parts.append('const uint32_t %s_size = 0u;' % name)
    # Static Mach-O link closure for J716fGpuProbe.cpp weak declarations whose
    # defining archives are not selected in this 8796 kernel (input/wifi/accelerator).
    parts += [
        'uint64_t j716f_outside_wcn_dma_base = 0ULL;',
        'uint64_t j716f_outside_wcn_dma_size = 0ULL;',
        'volatile uint32_t native_touch_seq = 0u;',
        'void nio_noop_accelerator_static_init(void) __asm__("__GLOBAL__sub_I_NativeAdrenoAccelerator.cpp");',
        'void nio_noop_accelerator_static_init(void) {}',
        'void *native_adreno_accelerator_allocate(void) { return 0; }',
        'unsigned native_adreno_accelerator_instance_size(void) { return 0u; }',
        'uint32_t ml_outside_memory_pages = 0u;',
        'volatile uint32_t native_adreno_cp_aperture[4] = {0, 0, 0, 0};',
        'volatile uint32_t native_adreno_cp_check[6] = {0, 0, 0, 0, 0, 0};',
        'volatile uint64_t native_adreno_fence_wake[8] = {0};',
        'void native_adreno_gpu_interrupt(uint32_t status) { (void)status; }',
        'volatile uint32_t native_adreno_import_rw_coherent = 0u;',
        'char native_adreno_metal_rows[48][96] = {{0}};',
        'volatile uint64_t native_adreno_wait_outer[5] = {0};',
        'uint32_t native_gpu_trace_snapshot(void *out, uint32_t bytes) { (void)out; (void)bytes; return 0u; }',
    ]
    return '\n'.join(parts) + '\n'


def late_init_source(initializers):
    """Call only constructors measured in this build's actual Mach-O objects."""
    names = ('GpuProbe.cpp', 'NioGpuHardware.cpp')
    need(set(initializers) == set(names), 'GPU constructor measurements incomplete')
    declarations, calls = [], []
    for index, name in enumerate(names):
        symbol = initializers[name]
        if symbol is None:
            need(name == 'GpuProbe.cpp', 'GPU hardware metaclass constructor missing')
            continue
        need(symbol == '__GLOBAL__sub_I_' + name, 'Unexpected GPU constructor symbol: ' + str(symbol))
        alias = 'nio_gpu_measured_init_' + str(index)
        declarations.append('extern "C" void ' + alias + '(void) __asm__("' + symbol + '");')
        calls.append('    ' + alias + '();')
    return ('// Generated from actual staged Mach-O constructor measurements.\n' +
            '\n'.join(declarations) + '\nextern "C" void nio_gpu_static_init(void) {\n' +
            '\n'.join(calls) + '\n}\n')


def object_symbols(data):
    """Read the ARM64 object symbol table before framework kits are fetched."""
    need(len(data) >= 32, 'GPU closure object header truncated')
    magic, cpu, subtype, kind, count, commands_size = struct.unpack_from('<6I', data)
    need((magic, cpu, subtype, kind) == (0xfeedfacf, 0x100000c, 0, 1),
         'GPU closure requires an ordinary ARM64 relocatable object')
    end = 32 + commands_size
    need(end <= len(data) and count <= commands_size // 8, 'GPU closure load commands outside object')
    at, tables = 32, []
    for _ in range(count):
        need(at + 8 <= end, 'GPU closure load command header truncated')
        command, length = struct.unpack_from('<2I', data, at)
        need(length >= 8 and length % 8 == 0 and at + length <= end,
             'GPU closure invalid load command size')
        if command == 2:
            need(length == 24, 'GPU closure symbol command size differs')
            tables.append(at)
        at += length
    need(at == end and len(tables) == 1, 'GPU closure requires one complete symbol table command')
    start, count, strings, size = struct.unpack_from('<4I', data, tables[0] + 8)
    need(start >= end and strings >= end and size > 0 and
         start + count * 16 <= len(data) and strings + size <= len(data),
         'GPU symbol table outside object')
    result = []
    for index in range(count):
        key, kind, section, desc, value = struct.unpack_from('<IBBHQ', data, start + index * 16)
        if kind & 0xe0 or not kind & 1:
            continue
        end = data.find(b'\0', strings + key, strings + size)
        need(key < size and end >= 0, 'GPU closure symbol string malformed')
        result.append((data[strings + key:end].decode(), kind, section, desc, value))
    return result


def verify_initializer_closure(objects, initializers):
    late_init_source(initializers)  # Validate exact constructor identities too.
    symbols = [symbol for path in objects for symbol in object_symbols(path.read_bytes())]
    wanted = {'_nio_gpu_static_init': True,
              '__GLOBAL__sub_I_GpuProbe.cpp': initializers['GpuProbe.cpp'] is not None,
              '__GLOBAL__sub_I_NioGpuHardware.cpp': True}
    measured = {}
    for name, present in wanted.items():
        definitions = [s for s in symbols if s[0] == name and s[1] & 0x0e == 0x0e and s[2]]
        imports = [s for s in symbols if s[0] == name and not s[1] & 0x0e]
        need(len(definitions) == int(present), 'GPU constructor definition count differs: ' + name)
        need(bool(imports) == present, 'GPU constructor call/definition closure differs: ' + name)
        need(not any(s[3] & 0xc0 for s in definitions + imports), 'GPU constructor must not use weak linkage: ' + name)
        measured[name] = {'definitions': len(definitions), 'imports': len(imports)}
    return measured


def adapt_driver(name, text):
    text = text.replace('#define NATIVE_GPU_TRACE_OPTIONAL\n', '')
    if name == 'NativeAdrenoSubmit':
        # The pinned driver's phase[4..5] is a diagnostic IB dump. On NIO
        # each system BO word can require its own uncached map/read/unmap.
        # Keep every default-VM self-test record for replay, and use the
        # existing coherence sampling cadence for process VMs. The separate
        # stalled-fence snapshot and all publication/barrier logic stay intact.
        record = '        const uint32_t slot=native_adreno_ib_log_count&3;uint32_t head[28]={};'
        # The IB peek reads back 208 words per submission (96 cached + 96
        # uncached + 16 tail + 80 mid), with several peekWordsUncached calls
        # that on NIO map/read/unmap each system BO word separately. On the
        # board the render server submits through the default VM, so the old
        # `vm == defaultVm() || sample` guard ran this diagnostic EVERY frame
        # (SUBT tlb=127us/frame). Only the stalled-fence snapshot and the
        # coherence sampling need a real record; keep those, but make the IB
        # dump pure sparse sampling so a normal frame never pays for it.
        text = once(text, '    {\n' + record,
                    '    if (sample) {\n' + record)
    if name == 'NativeAdrenoGmuMemory':
        text = once(text, 'return {0xffc000,0x4000,0x7000,0x4000,0x4000};',
                    'return {0x160000,0x4000,0x7000,0x4000,0x4000};')
    if name == 'NativeAdrenoSmmuContext':
        text = once(text, '.coherent_walk=1,', '.coherent_walk=0,')
    if name == 'NativeAdrenoUserClient':
        # XNU 8796.101.5 has no task_get_gpu_role / PRIO_DARWIN_GPU_*; use the
        # client-supplied priority directly without an unavailable kernel query.
        text = once(text, '    const int32_t role=task_get_gpu_role(current_task());\n', '')
        text = once(text,
            'role==PRIO_DARWIN_GPU_DENY || role==PRIO_DARWIN_GPU_BACKGROUND || role==PRIO_DARWIN_GPU_UTILITY',
            'false')
        need('task_get_gpu_role(current_task())' in text,
             'UserClient 8796 role adaptation anchors changed')
        text = text.replace('task_get_gpu_role(current_task())', '0')
        need('task_get_gpu_role' not in text, 'UserClient 8796 role query remained')
    return text


FIRMWARE_SHA = 'b496200b2412ed50ab3c02cb6df19e2d45e610e53f041a37aa540e625ae150e8'
FIRMWARE_ARRAYS = {
    'gmu': (41548,'df79fa8482fcc7587bb239b9c9e2b24bce4729893b990fe3f82b30da8175b01c'),
    'sqe': (31632,'b4c27420fd6a5c6b511b254cc0fad8cdd40eea38ceb3418f895a1084f4460487'),
    'zap': (13964,'7d385be108f748060f1c3ef19808242008b3eb1fdb967aaaa99cd7f2bd9d42b5'),
}


def read_firmware(path):
    data=Path(path).read_bytes().replace(b'\r\n',b'\n')
    need(hashlib.sha256(data).hexdigest()==FIRMWARE_SHA,'External A650 firmware source bytes changed')
    text=data.decode('ascii');measured={}
    for name,(size,digest) in FIRMWARE_ARRAYS.items():
        match=re.search(r'native_gpu_'+name+r'_firmware\[\]\s*=\s*\{([^}]+)\}',text)
        need(match is not None,'Firmware array absent:'+name)
        values=bytes(int(x.strip(),0) for x in match[1].split(',') if x.strip())
        need(len(values)==size and hashlib.sha256(values).hexdigest()==digest,'Firmware array identity differs:'+name)
        measured[name]={'bytes':size,'sha256':digest}
    return data,measured


def main():
    tree = Path(__file__).resolve().parents[1]
    device = Path(os.environ['UNIXNU_DEVICE']).resolve()
    out = tree / 'build/adreno740'
    out.mkdir(parents=True, exist_ok=True)
    driver = fixed_source(os.environ['NIO_GPU_SOURCE'], GPU_REV)
    kits = {name: fixed_source(os.environ['NIO_GPU_' + name.upper()], rev) for name, rev in KIT_REVISIONS.items()}
    firmware_path = Path(os.environ['NIO_GPU_FIRMWARE']).resolve()
    firmware,firmware_arrays=read_firmware(firmware_path)
    # GMU/SQE are fixed A650 historical inputs; ZAP matches the saved Motorola
    # OEM-signed13964-byte mdt/segment reconstruction. Hardware ACKs still rule.
    from kernel_target import TRIPLE, check_object
    spec = importlib.util.spec_from_file_location('gpu_recipe_helpers', device / 'scripts/build-nio-ufs.py')
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    spec = importlib.util.spec_from_file_location('gpu_late_helpers', device / 'scripts/build-nio-gop.py')
    late_helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(late_helper)
    import sys
    sys.path.insert(0, str(tree / 'kits/XnuPrelink'))
    import native_prelink as np
    records = {}
    base = tree / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837'
    for lang, name in (('c', 'bsd/DEVELOPMENT/bsd_init.o.json'), ('c++', 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json')):
        records[lang] = json.loads((base / name).read_text().strip().rstrip(','))
    sdk = run(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path']).strip()
    warnings = helper.probe_warning_flags([records['c++']['arguments'][0], '-isysroot', sdk], TRIPLE,
                ['-Wno-unused-parameter', '-Wno-incompatible-sysroot', '-Wno-c99-designator',
                 '-Wno-missing-field-initializers', '-Wno-missing-designated-field-initializers',
                 '-Wno-reorder-init-list', '-Wno-deprecated-enum-enum-conversion',
                 '-Wno-unnecessary-virtual-specifier', '-Wno-deprecated-declarations'], out)
    sources = []
    board = tree / 'kits/nio'
    for name, digest in BOARD_HASHES.items():
        data = (device / 'package' / name).read_bytes().replace(b'\r\n', b'\n')
        need(hashlib.sha256(data).hexdigest() == digest, 'Fixed NIO GPU board source changed: ' + name)
        # Hash the actual resolved package too: a preflight-only copy is insufficient.
        need((board / name).read_bytes().replace(b'\r\n', b'\n') == data, 'GPU actual board source resolver differs: ' + name)
    probe = out / 'GpuProbe.cpp'
    probe.write_text(adapt_probe((board / 'GpuProbe.cpp').read_text()), encoding='utf-8')
    # J716F A650 v2.0 GMU replaces the generic pipa A650Gmu.c: both define the
    # same 6 symbols, and J716fGpuProbe.cpp needs the 4-arg A650GmuSetFreq.
    sources += [probe, j716f / 'J716fA650Gmu.c', firmware_path, board / 'NioGpuHardware.cpp']
    policy = out / 'BootWatchdogPolicy.c'
    policy.write_bytes((Path(__file__).resolve().parent / 'BootWatchdogPolicy.c').read_bytes())
    vm_kick = out / 'BootVmSwapKick.c'
    vm_kick.write_bytes((Path(__file__).resolve().parent / 'BootVmSwapKick.c').read_bytes())
    sources += [policy, vm_kick]
    sources += sorted(kits['ArmSmmu4K'].glob('ArmSmmu4K*.c'))
    sources += [kits['AdrenoPM4'] / 'AdrenoPM4.c']
    sources += [kits['AdrenoFirmware'] / (name + '.c') for name in ('AdrenoFirmware', 'AdrenoHfi', 'AdrenoHfiStartup', 'AdrenoHfiVotes')]
    j716f = device / 'package/j716f/gpu'
    # J716F SM8250 A650 board-level objects replace the generic upstream A740
    # Ring/IRQ/GpuContext implementations; all share the pinned Adreno740 ABI.
    J716F_OBJECTS = {
        'NativeAdrenoRing': ('J716fA650Ring.cpp', 'c++'),
        'NativeAdrenoIrq': ('J716fA650Irq.cpp', 'c++'),
        'NativeAdrenoGpuContext': ('J716fA650GpuContext.cpp', 'c++'),
    }
    for name in GPU_OBJECTS:
        if name in J716F_OBJECTS:
            fname, lang = J716F_OBJECTS[name]
            path = j716f / fname
            text = path.read_text(encoding='utf-8')
        else:
            fname, lang = name + '.cpp', 'c++'
            path = out / fname
            text = adapt_driver(name, (driver / fname).read_text(encoding='utf-8'))
            path.write_text(text, encoding='utf-8')
        sources.append(path)
    # Full J716F A650 KMD core: GMU/CP/SMMU/ZAP bring-up units plus the
    # j716f-gpu=<mode> opt-in probe. Default boot (no j716f-gpu) stays dormant.
    J716F_CORE_C = ('J716fA650Cp.c', 'J716fA650GmuContext.c', 'J716fA650Zap.c')
    for fname in J716F_CORE_C:
        path = j716f / fname
        need(path.is_file(), 'J716F GPU core source missing: ' + fname)
        sources.append(path)
    probe_j716f = out / 'J716fGpuProbe.cpp'
    probe_j716f.write_text(adapt_j716f_probe(
        (j716f / 'J716fGpuProbe.cpp').read_text(encoding='utf-8')), encoding='utf-8')
    sources.append(probe_j716f)
    fw_stub = out / 'J716fGpuFirmware.c'
    fw_stub.write_text(j716f_firmware_stub_source(), encoding='utf-8')
    sources.append(fw_stub)
    # Initializer publication must happen late, after the kernel registry exists.
    # These hardware objects use original8796 IOService/IOUserClient directly;
    # no original Apple base source, absolute alias or Apple GPU driver is built.
    includes = [out, board, board / 'pipa', j716f, driver, *kits.values(), tree / '.cache/xnu-work/osfmk']
    objects, failures, initializers = [], [], {}
    glue = out / 'NioGpuLateInit.cpp'
    sources.append(glue)
    for source in sources:
        if source == glue:
            need(not failures, 'A650 real8796 compile failures:\n' + '\n'.join(failures))
            glue.write_text(late_init_source(initializers), encoding='utf-8')
        need(source.is_file(), 'GPU source missing: ' + str(source))
        record = records['c' if source.suffix == '.c' else 'c++']
        obj = out / (source.stem + '.gpu.o')
        cmd, i = [], 0
        while i < len(record['arguments']):
            value = record['arguments'][i]
            if value == record['file']:cmd.append(str(source))
            elif value == '-o':cmd += ['-o', str(obj)];i += 1
            elif value in ('-MF', '-MT', '-MQ', '-MJ'):i += 1
            elif value == '-Xclang' and record['arguments'][i+1].startswith('-W'):i += 1
            elif value not in ('-MD', '-MMD', '-MP') and not value.startswith('-W'):cmd.append(value)
            i += 1
        cmd += ['-I' + str(path) for path in includes]
        cmd += ['-DPIPA_GPU_ACCELERATOR=1', '-mgeneral-regs-only', '-Wall', '-Wextra', '-Werror', *warnings['supported']]
        result = subprocess.run(cmd, cwd=record['directory'], capture_output=True, text=True)
        (out / (source.stem + '.compile.log')).write_text(result.stdout + result.stderr)
        if result.returncode:failures.append(source.name + '\n' + result.stderr[-5500:])
        else:
            check_object(obj.read_bytes(), source.name)
            original = obj.read_bytes()
            sections = [s for seg in np.macho(original)['segments'] for s in seg['sections']]
            constructors = [s for s in sections if s['name'] == '__mod_init_func']
            if source.stem in ('GpuProbe', 'NioGpuHardware') and constructors:
                need(len(constructors) == 1, 'GPU explicit late constructor ambiguous: ' + source.name)
                late = obj.with_name(obj.stem + '.late.o')
                run(['llvm-objcopy', '--remove-section=__DATA,__mod_init_func', obj, late])
                symbol = '__GLOBAL__sub_I_' + source.name
                late_helper.globalize(late, symbol, np)
                def code(blob):
                    return b''.join(blob[s['fileoff']:s['fileoff']+s['size']] for seg in np.macho(blob)['segments']
                                    for s in seg['sections'] if s['name'] == '__text')
                need(code(original) == code(late.read_bytes()), 'GPU code changed while staging constructor')
                initializers[source.name] = symbol
                obj = late
            else:
                need(source.stem != 'NioGpuHardware', 'GPU hardware metaclass constructor missing')
                need(not constructors, 'Unstaged GPU dependency constructor: ' + source.name)
                if source.stem == 'GpuProbe':
                    # Its globals are zero-initialized. Kernel clang may omit a
                    # destructor-only init with -fno-c++-static-destructors.
                    initializers[source.name] = None
            need(not any(s['name'] == '__mod_init_func' for seg in np.macho(obj.read_bytes())['segments']
                         for s in seg['sections']), 'GPU early constructor remained')
            objects.append(obj)
    need(not failures, 'A650 real8796 compile failures:\n' + '\n'.join(failures))
    initializer_closure = verify_initializer_closure(objects, initializers)
    listing = run(['xcrun', 'nm', '-gP', *objects])
    need('IOAcceleratorES' not in listing and 'AGXDeviceUserClient' not in listing,
         'Unqualified Apple accelerator or historical user-client leaked into hardware backend')
    archive = out / 'libAdreno740.a'
    need(not archive.exists(), 'GPU archive already exists; refuse stale build')
    run(['xcrun', 'ar', 'rcs', archive, *objects])
    spec = importlib.util.spec_from_file_location('gpu_archive_verifier', device / 'scripts/build-nio-aes.py')
    verifier = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(verifier)
    verifier.verify_archive(archive.read_bytes(), {p.name: p.read_bytes() for p in objects})
    report = {'driver_revision': GPU_REV, 'board_revision': BOARD_REV, 'kit_revisions': KIT_REVISIONS,
              'mode': 'A650-native-method-submission-probe', 'target': TRIPLE, 'Apple_accelerator_bound': False,
              'Measured_IOAcceleratorES_superclass_patch': True,
              'minimum_owner_user_client': True,
              'Metal_UI_verified': False, 'runtime_verified': False,
              'firmware_source': {'sha256': hashlib.sha256(firmware).hexdigest(), 'bytes': len(firmware), 'arrays':firmware_arrays},
              'objects': [p.name for p in objects], 'late_initializers': initializers,
              'initializer_closure': initializer_closure,
              'userspace_clients_allowed': 'calling-task-per-connection-VM-and-queue-with-growing-CPU-views', 'historical_publish_compiled': False,
              'archive_sha256': hashlib.sha256(archive.read_bytes()).hexdigest()}
    (out / 'nio-gpu-build.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
