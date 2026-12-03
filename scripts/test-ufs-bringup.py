#!/usr/bin/env python3
"""Fail early on any UFS stage input that is not the measured 20F66 target."""
import argparse
import ast
import ctypes
import hashlib
import json
from pathlib import Path
import plistlib
import re
import shlex
import struct
import subprocess
import sys
import tempfile
import tomllib
from unittest import mock

DEVICE = Path(__file__).resolve().parents[1]
OS_UUID = '97A3EB1A-5218-4936-BC85-9574EC2C8CC9'
SYSTEMOS_UUID = '556915A0-5005-4DE5-B3E4-6B489DBB4C1A'
OLD_UUIDS = ('04769D26-2CA0-4825-B443-E2E5F88300F2',
             '8846FE78-2910-4297-AF97-D59BB6F8FC16',
             '9232A33A-5F8A-4A09-9A43-E7D8BCFCF4BC')


def require(condition, message):
    if not condition:
        raise SystemExit('UFS BRING-UP REFUSED: ' + message)


def checked_command(command):
    """Do not lose the compiler's stderr behind CalledProcessError (R49)."""
    command = list(map(str, command))
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError('UFS test command failed (exit %d): %s\n%s%s' %
                           (result.returncode, shlex.join(command), result.stdout, result.stderr))
    return result.stdout.strip()


def command_failure_controls():
    # Execute the failure path itself; a command-only traceback is not evidence
    # of a compiler diagnosis. Preserve both output streams even without ':N:N:'.
    result = subprocess.CompletedProcess(['compiler', 'test.cpp'], 1,
                                         'compiler stdout sentinel\n',
                                         'test.cpp:1:1: error: stderr sentinel\n')
    with mock.patch.object(subprocess, 'run', return_value=result):
        try:
            checked_command(['compiler', 'test.cpp'])
        except RuntimeError as exc:
            require(all(value in str(exc) for value in
                        ('exit 1', 'compiler test.cpp', 'stdout sentinel', 'error: stderr sentinel')),
                    'compiler failure lost command/exit/stdout/stderr')
        else:
            raise AssertionError('a failed compiler command was accepted')


def warning_flag_controls(zig=None):
    """Execute the production probe on real ARM64 clang and replay R53's error."""
    recipe = ast.parse((DEVICE / 'scripts/build-nio-ufs.py').read_text(encoding='utf-8'))
    definition = next(node for node in recipe.body if isinstance(node, ast.FunctionDef)
                      and node.name == 'probe_warning_flags')
    namespace = {'Path': Path, 'subprocess': subprocess}
    exec(compile(ast.Module(body=[definition], type_ignores=[]), '<actual-warning-probe>', 'exec'), namespace)
    probe = namespace['probe_warning_flags']
    if zig:
        compiler, target = [str(zig), 'c++'], 'aarch64-ios'
    else:
        sdk = checked_command(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'])
        compiler = ['xcrun', '--sdk', 'iphoneos', 'clang++', '-isysroot', sdk]
        target = 'arm64-apple-ios16.5'
    supported = '-Wno-unused-parameter'
    historical = '-Wno-unnecessary-virtual-specifier'
    invalid = '-Wno-nio-deliberately-unsupported-diagnostic'
    with tempfile.TemporaryDirectory() as td:
        report = probe(compiler, target, [supported, historical, invalid], td)
        require(supported in report['supported'] and
                invalid in [row['flag'] for row in report['unsupported']],
                'production warning probe lost supported/unsupported distinction')
        # A rejected clang invocation may truncate its output path. Rebuild
        # the accepted option before checking actual object bytes.
        probe(compiler, target, [supported], td)
        require(struct.unpack_from('<4I', (Path(td) / 'warning-probe.o').read_bytes()) ==
                (0xfeedfacf, 0x100000c, 0, 1), 'warning probe was not actual ARM64')
        good = subprocess.CompletedProcess(['clang'], 0, '', '')
        r53 = subprocess.CompletedProcess(['clang'], 1, '',
            "error: unknown warning option '-Wno-unnecessary-virtual-specifier'; "
            "did you mean '-Wno-duplicate-decl-specifier'? [-Werror,-Wunknown-warning-option]\n")
        with mock.patch.object(subprocess, 'run', side_effect=[good, r53]):
            replay = probe(['clang'], target, [historical], td)
        require(not replay['supported'] and replay['unsupported'][0]['diagnostic'] == r53.stderr,
                'R53 unknown-warning error was not preserved and filtered precisely')
        unrelated = subprocess.CompletedProcess(['clang'], 1, '', 'error: unrelated SDK or compiler failure\n')
        for replies in ([unrelated], [good, unrelated]):
            with mock.patch.object(subprocess, 'run', side_effect=replies):
                try:
                    probe(['clang'], target, [historical], td)
                except RuntimeError as exc:
                    require('unrelated SDK or compiler failure' in str(exc), 'lost real probe failure')
                else:
                    raise AssertionError('A non-option compiler failure was silently filtered')
    return {'real_arm64_probe': True, 'supported': report['supported'],
            'unsupported': [row['flag'] for row in report['unsupported']],
            'r53_diagnostic_replayed': True, 'unrelated_failures_refused': 2,
            'werror_retained': True}


def pinned_content_controls(zig=None):
    """Compile real ARM64 code and execute real SHA256/I/O controls on this host."""
    if zig:
        cc = [str(zig), 'c++']
        arm64 = ['-target', 'aarch64-ios']
    else:
        # R49's independent test omitted the target SDK, unlike the successful
        # USB preflight. Select iphoneos explicitly; do not borrow macOS headers.
        sdk = checked_command(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'])
        require(bool(sdk), 'iPhoneOS SDK path missing')
        cc = ['xcrun', '--sdk', 'iphoneos', 'clang++']
        arm64 = ['-target', 'arm64-apple-ios16.5', '-isysroot', sdk]
    source = r'''
#include <stdint.h>
#include <stddef.h>
#if defined(_WIN32)
#define PIN_EXPORT __declspec(dllexport)
#else
#define PIN_EXPORT __attribute__((visibility("default")))
#endif
extern "C" int strcmp(const char *a, const char *b) {
    while (*a && *a == *b) { ++a; ++b; }
    return (unsigned char)*a - (unsigned char)*b;
}
extern "C" int memcmp(const void *a, const void *b, size_t n) {
    const unsigned char *x=(const unsigned char *)a, *y=(const unsigned char *)b;
    for(size_t i=0;i<n;++i) if(x[i]!=y[i]) return x[i]-y[i];
    return 0;
}
extern "C" void *memcpy(void *d, const void *s, size_t n) {
    for(size_t i=0;i<n;++i) ((volatile unsigned char *)d)[i]=((const unsigned char *)s)[i];
    return d;
}
#include "RootPublication.h"
struct Ops {
    void (*init)(); int (*reader)(uint64_t,uint32_t,void *);
    void (*hash)(const void *,size_t); void (*final)(void *);
    void begin(){init();}
    bool read(uint64_t at,uint32_t n,void *p){return reader(at,n,p)!=0;}
    void update(const void *p,size_t n){hash(p,n);}
    void finish(uint8_t p[32]){final(p);}
    void progress(uint64_t){}
};
extern "C" PIN_EXPORT int pin_test(unsigned mode, const uint8_t digest[32],
    void (*init)(), int (*read)(uint64_t,uint32_t,void *),
    void (*hash)(const void *,size_t), void (*final)(void *)) {
    UfsPinnedRoot p = *ufsPinnedRoot("OS");
    p.bytes=8192;
    for(unsigned i=0;i<32;++i)p.sha256[i]=digest[i];
    uint64_t base=kNioRootBase+p.offset;
    if(mode==3) return ufsPinnedBinding(&p,"556915A0-5005-4DE5-B3E4-6B489DBB4C1A",base,p.bytes,true);
    if(mode==4) return ufsPinnedBinding(&p,p.uuid,base+4096,p.bytes,true);
    if(mode==5) return ufsPinnedBinding(&p,p.uuid,base,p.bytes,false);
    static uint8_t buffer[4096]; Ops ops={init,read,hash,final};
    auto r=ufsHashPinnedWindow(ops,p,base,p.bytes,buffer,mode==6?1:sizeof(buffer));
    return (int)r.status;
}
'''
    with tempfile.TemporaryDirectory() as td:
        td = Path(td)
        cpp = td / 'actual-pinned-window.cpp'
        cpp.write_text(source, encoding='utf-8')
        includes = ['-I', str(DEVICE / 'drivers/NioUfs')]
        flags = ['-std=c++17', '-O1', '-Werror', '-ffreestanding',
                 '-fno-stack-protector', '-fno-sanitize=all']
        arm_obj = td / 'actual-pinned-window-arm64.o'
        checked_command([*cc, *arm64, *flags, *includes,
                         '-c', cpp, '-o', arm_obj])
        require(struct.unpack_from('<4I', arm_obj.read_bytes()) ==
                (0xfeedfacf, 0x100000c, 0, 1),
                'content test did not produce a real ARM64 Mach-O object')
        if sys.platform == 'win32':
            require(zig is not None, 'Windows content checks require the existing Zig compiler')
            obj, library = td / 'actual-pinned-window.obj', td / 'actual-pinned-window.dll'
            checked_command([*cc, '-target', 'x86_64-windows-gnu', *flags, *includes,
                             '-c', cpp, '-o', obj])
            checked_command([str(zig), 'lld-link', '/dll', '/noentry', '/nodefaultlib',
                             '/machine:x64', '/out:' + str(library), obj])
        elif sys.platform == 'darwin':
            # Execute all seven controls in CI too, rather than returning after
            # compilation and citing the separate Windows run as this run's test.
            host_sdk = checked_command(['xcrun', '--sdk', 'macosx', '--show-sdk-path'])
            library = td / 'actual-pinned-window.dylib'
            checked_command(['xcrun', '--sdk', 'macosx', 'clang++',
                             '-isysroot', host_sdk, *flags, *includes, '-dynamiclib',
                             cpp, '-o', library])
        else:
            require(zig is not None, 'non-Apple host requires an explicit compiler')
            library = td / 'actual-pinned-window.so'
            checked_command([*cc, *flags, *includes, '-shared', '-fPIC', cpp, '-o', library])
        lib = ctypes.CDLL(str(library))
        init_t = ctypes.CFUNCTYPE(None)
        read_t = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_uint64, ctypes.c_uint32, ctypes.c_void_p)
        hash_t = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_size_t)
        final_t = ctypes.CFUNCTYPE(None, ctypes.c_void_p)
        state = {}
        payload = bytes((i * 17 + 3) & 255 for i in range(8192))
        origin = 58840832 + 1048576 // 4096
        def begin(): state.update(hash=hashlib.sha256(), reads=0)
        def read(at, count, dest):
            state['reads'] += 1
            if state.get('fail') and state['reads'] == 2: return 0
            block = payload[(at - origin) * 4096:(at - origin + count) * 4096]
            if len(block) != count * 4096: return 0
            if state.get('corrupt') and state['reads'] == 2:
                block = bytes([block[0] ^ 1]) + block[1:]
            ctypes.memmove(dest, block, len(block))
            return 1
        def update(data, size): state['hash'].update(ctypes.string_at(data, size))
        def final(dest): ctypes.memmove(dest, state['hash'].digest(), 32)
        callbacks = init_t(begin), read_t(read), hash_t(update), final_t(final)
        digest = ctypes.create_string_buffer(hashlib.sha256(payload).digest())
        lib.pin_test.argtypes = [ctypes.c_uint, ctypes.c_void_p, init_t, read_t, hash_t, final_t]
        lib.pin_test.restype = ctypes.c_int
        try:
            for label, mode, corrupt, fail, expected in (
                ('real SHA256 full content', 0, False, False, 0),
                ('corrupt last data block', 1, True, False, 3),
                ('read failure', 2, False, True, 2),
                ('unrelated same-shape UUID', 3, False, False, 0),
                ('wrong physical window', 4, False, False, 0),
                ('offline window', 5, False, False, 0),
                ('bad bounce geometry', 6, False, False, 1),
            ):
                state.update(corrupt=corrupt, fail=fail)
                code = lib.pin_test(mode, digest, *callbacks)
                require(code == expected, label + ': unexpected production result ' + str(code))
        finally:
            if sys.platform == 'win32':
                ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(lib._handle))
    return {'compiled': 'real ARM64 Mach-O production header', 'executed': 7,
            'host': sys.platform, 'sha256': 'real hashlib callbacks, production loop',
            'compiler_failure_streams_checked': True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--zig', type=Path, help='Existing Zig compiler for local Windows checks')
    options = parser.parse_args()
    board = tomllib.loads((DEVICE / 'board.toml').read_text())
    require(board['board']['os_profile'] == 'ios-16.5-20F66', 'wrong OS profile')
    require('build-nio-ufs.py' in board['kernel']['archives'], 'UFS archive recipe missing')
    args = board['payload']['kernel_args']
    for value in ('native-ufs-root=1', 'nio-root-lba=58840832', 'sheng-data-persist=0'):
        require(value in args, 'missing boot argument: ' + value)
    require(board['payload']['adt']['root_match_volume_uuid'] == OS_UUID, 'wrong root volume UUID')
    storage = board['acceptance']['storage']
    require(storage['os_volume_uuid'] == OS_UUID and storage['systemos_volume_uuid'] == SYSTEMOS_UUID,
            'measured volume identity missing')
    require(storage['root_image_lba'] == 58840832 and
            storage['root_image_sha256'] == '818e4e37bc9061ac8f5a2103234adb1c1b945fa1f2f4255ac148731b9ebf2631',
            'deployed 20F66 root window not pinned')
    require(board['qualification'].get('ufs_bringup_stage') is True and
            board['qualification']['storage_abi_qualified'] is False and
            board['qualification']['phone_write_allowed'] is False,
            'UFS stage must not claim qualified ABI or a new write window')

    defconfig = (DEVICE / 'configs/nio_defconfig').read_text()
    require('CONFIG_XNU_NATIVE_UFS=y' in defconfig, 'UFS switch not enabled')
    require('CONFIG_XNU_OWNER_ROOT_AUDIT=y' in defconfig and
            'CONFIG_XNU_OWNER_ROOT_TRUST=y' in defconfig,
            'R48 mounted root needs the real local-content media binding')
    require('build/nio-ufs/libNioUfs.a' not in defconfig,
            'UFS archive force-loaded twice; shared XNU build already adds the sheng path')
    builder = (DEVICE / 'scripts/build-nio-ufs.py').read_text()
    require('build/sheng-ufs/libShengUfs.a' in builder,
            'NioUfs archive not published at the shared UFS link path')
    require("*warning_report['supported']" in builder and
            "command.append('-Werror')" in builder,
            'UFS compile must keep Werror and consume only actually supported suppressions')
    usb_builder = (DEVICE / 'scripts/build-usb-debug.py').read_text()
    require("node.name == 'probe_warning_flags'" in usb_builder and
            "warning_flags = warning_report['supported']" in usb_builder and
            "] + warning_flags" in usb_builder,
            'USB must reuse the actual compiler probe, not re-add hardcoded warning options')
    for symbol in ('_native_ufs_probe_calls', '_native_ufs_root_step', '_native_ufs_store_read',
                   '_native_ufs_progress_text', '__ZN9NativeUfs5startEP9IOService'):
        require(symbol in builder, 'UFS archive symbol check lost: ' + symbol)
    require('CONFIG_XNU_NATIVE_AES=y' in defconfig and 'component:SoftwareAES' in board['kernel']['archives'],
            'R68 realImage4 AES dependency must use the measured20F66 provider')
    require('CONFIG_XNU_NATIVE_RAM_BLOCK=y' in defconfig and 'CONFIG_XNU_NIO_VOLATILE_DATA=y' in defconfig,
            'R80 requires pinned volatile Data without changing the UFS persistent store')
    require('CONFIG_XNU_NATIVE_LEGACY_DISPLAY=y' in defconfig and
            'component:AppleKeyStoreState' in board['kernel']['archives'] and 'GopFramebuffer' in board['components']['include'],
            'CPU display stage must use the explicit measured20F66 archive')
    for name in ('NATIVE_IOSTORAGE', 'NATIVE_VIRTIO_BLOCK', 'NATIVE_MOBILE_DISPLAY'):
        require('CONFIG_XNU_%s=n' % name in defconfig, 'unqualified transport enabled: ' + name)
    require('CONFIG_XNU_NATIVE_ADRENO=y' in defconfig and
            'CONFIG_XNU_NATIVE_OFFLINE_GPU=n' in defconfig and
            board['qualification'].get('gpu_hardware_stage') is True and
            board['qualification'].get('gpu_metal_ui_qualified') is False and
            'build-nio-gpu.py' in board['kernel']['archives'],
            'Only the explicit A650 hardware-stage recipe may accompany the qualified UFS path')

    patches = DEVICE / 'patches/xnu-8796'
    names = [line.strip() for line in (patches / 'series').read_text().splitlines()
             if line.strip() and not line.startswith('#')]
    require(len(names) == 75 and len(set(names)) == 75, 'unexpected patch series count')
    require('nio-skip-security-extensions.patch' in names,
            'security extensions must be skippable: img4 policy panics first')
    require('nio-skip-the-armcpu-probe-and-publish-the-cpu-count.patch' not in names,
            'R45 declining ArmCpu selects AppleARMCPU and panics; keep the real CPU driver')
    require('nio-boot-state-observer.patch' in names,
            'missing real startup/probe/start observation provider')
    observer = (patches / 'nio-boot-state-observer.patch').read_text()
    for token in ('nio_boot_stage', 'nio_boot_startup_function', 'nio_match_probe_enter',
                  'nio_match_probe_return', 'nio_match_start_enter', 'nio_match_start_return'):
        require(token in observer, 'boot observer lost: ' + token)
    require('ml_set_max_cpus(' not in observer and 'nio_dc_puts' not in observer,
            'observer must not fake CPU readiness or reference historical private console helpers')
    driver = (DEVICE / 'drivers/NioUfs/NioUfs.cpp').read_text()
    # R46: the directory/bundle is NioUfs, but the compiled OSMetaClass is
    # NativeUfs. A linked archive is useless if IOKit tries to allocate a
    # nonexistent class; the working 892 kernel names NativeUfs in both rows.
    classes = re.findall(r'OSDefineMetaClassAndStructors\s*\(\s*(\w+)\s*,\s*IOService\s*\)', driver)
    require(classes == ['NativeUfs'], 'unexpected UFS registered service class')
    personality = (patches / 'native-aes-personality.patch').read_text()
    ufs = personality.split('+#if defined(XNU_NATIVE_UFS) && XNU_NATIVE_UFS', 1)[1].split('+#endif', 1)[0]
    require(re.findall(r"'IOClass'\s*=\s*(\w+);", ufs) == classes * 2,
            'UFS builtin IOClass does not name the actual C++ service class')
    require(re.findall(r"'IOProviderClass'\s*=\s*(\w+);", ufs) ==
            ['IOPlatformDevice', 'IOPlatformExpertDevice'] and
            "'IOMatchCategory' = NativeUfsRoot;" in ufs,
            'UFS platform/root personalities or root matching category changed')
    info = plistlib.loads((DEVICE / 'drivers/NioUfs/Info.plist').read_bytes())['IOKitPersonalities']
    require(len(info) == 2 and all(row['IOClass'] == classes[0] for row in info.values()),
            'UFS plist IOClass differs from the actual C++ service class')
    require(sorted(row['IOProviderClass'] for row in info.values()) ==
            ['IOPlatformDevice', 'IOPlatformExpertDevice'] and
            info['NioUfsRoot'].get('IOMatchCategory') == 'NativeUfsRoot',
            'UFS plist lost its independent root match category')
    for value in (OS_UUID, SYSTEMOS_UUID, 'NIO_UFS_USERDATA_LUN'):
        require(value in driver, 'UFS source lost: ' + value)
    # j716f_skip_setup_plist() is compiled on every target and consumes the
    # NioSkipSetupData.h table. That include must be unconditional: gating it
    # behind NATIVE_VERIFIED_BLOCK broke the CI compile on run-12.
    inc = driver.index('#include "NioSkipSetupData.h"')
    gate = driver.index('#if defined(NATIVE_VERIFIED_BLOCK)')
    endif = driver.index('#endif', gate)
    require(inc < gate or inc > endif,
            'NioSkipSetupData.h include must be outside the NATIVE_VERIFIED_BLOCK gate')
    consts = (DEVICE / 'drivers/NioUfs/NioSkipSetupData.h').read_text()
    for symbol in ('kJ716fSkipSetupPlists', 'kNioChinesePreferences'):
        require(symbol in consts and symbol in driver, 'UFS skip-setup symbol unresolved: ' + symbol)
    for token in ('ufsHashPinnedWindow', 'authenticatesPinnedVolume',
                  'provider->getProvider', 'SHA256_Final'):
        require(token in driver, 'local root identity/content provider missing: ' + token)
    require('memset(digest, 0x5a' not in driver and 'memset(manifestDigest, 0x5a' not in driver and
            'Fallback for known valid UUIDs' not in driver,
            'never invent a manifest digest or accept an unrelated same-UUID media')
    binding = (patches / 'offline-owner-root-binding-audit.patch').read_text()
    require('readonly && device_vnode && device == rootdev &&' in binding and
            'VNOP_IOCTL(rootvnode, FSIOC_KERNEL_ROOTAUTH' in binding and
            'if (autherr && !owner_authorized)' in binding,
            'root decision must preserve Apple result and bind actual read-only selected media')
    layout = (DEVICE / 'drivers/NioUfs/RootLayout.h').read_text()
    require('0x474e4853U' in layout and '0x544f4f52U' in layout,
            'SHNGROOT manifest magic parser missing')
    for value in OLD_UUIDS:
        require(value not in driver, '21H461 root UUID still in UFS source: ' + value)

    abi = DEVICE / 'drivers/NioUfs/abi'
    provenance = json.loads((abi / 'PROVENANCE.json').read_text())
    require(provenance['tag'] == 'IOStorageFamily-302.120.1.0.1' and
            provenance['commit'] == '7c564edbd20b849669875dacc31c99cf23dc72a9' and
            provenance['runtime_abi_qualified'] is False,
            'unexpected 20F66 storage header provenance')
    for name, digest in provenance['headers'].items():
        path = abi / 'IOKit/storage' / name
        canonical = path.read_bytes().replace(b'\r\n', b'\n') if path.is_file() else b''
        require(hashlib.sha256(canonical).hexdigest() == digest,
                'pinned storage header changed: ' + name)
    # run-14 proved that archiving IOBlockStorageDevice.cpp links but panics with
    # a duplicate OSMetaClass registration. The source is now compiled only as
    # a reference vtable, and inherited symbols are absolute aliases to the
    # measured 20F66 prelink kext. Those addresses must come from the exact donor.
    base = abi / 'IOBlockStorageDevice.cpp'
    require(provenance.get('base_source') == 'IOBlockStorageDevice.cpp' and
            base.is_file() and
            hashlib.sha256(base.read_bytes().replace(b'\r\n', b'\n')).hexdigest() ==
            provenance.get('base_source_sha256'),
            'pinned IOBlockStorageDevice reference source missing/changed')
    pin_path = DEVICE / 'scripts/prelink-storage-bindings-20F66.json'
    pin = json.loads(pin_path.read_text())
    require(pin['kext'] == 'com.apple.iokit.IOStorageFamily' and
            pin['kernelcache_sha256'] ==
            'e6fa75598f47b5a9460a60913e2ac8e4cd6cd60eb475bb31da65b68ffbcfdad5' and
            pin['closure_shift'] == '-0x1000000' and pin['slot_count'] == 190,
            'unexpected 20F66 prelink storage pin')
    require(pin.get('schema') == 2 and pin.get('class_name') == 'IOBlockStorageDevice' and
            pin.get('instance_size') == 144 and 'kernel_text_shift' not in pin and
            pin['vtable'] == '0xfffffff005c73f50' and
            pin['vtable_address_point'] == '0xfffffff005c73f60' and
            pin['metaclass'] == '0xfffffff006a051d0' and
            pin['metaclass_pointer'] == '0xfffffff005c73f40' and
            pin['protected_constructor'] == '0xfffffff0045e1d98' and
            pin['base_destructor'] == '0xfffffff0045e1db8',
            'storage pin must identify the measured 20F66 class, not R47 mutex/vtable aliases')
    require(pin['kext_owned_slots'] == [0, 1, 7, 21, 33, 44, 171, 182, 183, 185, 186, 187, 188, 189] and
            pin['pure_virtual_slots'] == [168, 169, 170, 172, 173, 174, 175, 176, 177, 178, 179, 180, 181, 184],
            'wrong donor vtable/pure layout; compare with compiled reference before linking')
    slots = [int(value, 16) for value in pin['slots']]
    require(len(slots) == 190 and
            [i for i, value in enumerate(slots) if value == 0] == pin['pure_virtual_slots'],
            'storage pin vtable slots changed')
    builder_src = (DEVICE / 'scripts/build-nio-ufs.py').read_text()
    require('prelink-storage-bindings-20F66.json' in builder_src and
            'IOBlockStorageDevice.reference.o' in builder_src and
            'original-bindings.o' in builder_src,
            'UFS builder lost the 20F66 prelink binding path')
    require('duplicate_class_source_archived' in builder_src and
            "'IOBlockStorageDevice.reference.o' in member_names" in builder_src,
            'UFS builder no longer rejects the duplicate-class reference object')
    # run-15/run-16: owned-only subset left five IOBlockStorageDevice methods
    # undefined. run-17: binding all 190 slots duplicated 162 ancestor class
    # methods already defined in XNU's IORegistryEntry/IOService .cpo objects.
    # The builder must therefore alias only IOBlockStorageDevice's own methods
    # (including kernel-text slots), and must record the boundary for audit.
    require('expected_pure != pin[\'pure_virtual_slots\']' in builder_src,
            'UFS builder must compare compiled reference pure slots to the actual donor class')
    require('for index in range(SLOTS):' in builder_src and
            "owned_prefixes = ('__ZN' + MANGLED, '__ZNK' + MANGLED)" in builder_src and
            'if not name.startswith(owned_prefixes):' in builder_src and
            'bindings.setdefault(name, addr)' in builder_src and
            "'base_class_slots_bound': bound_indices" in builder_src and
            "'inherited_entries_bound': sorted(bindings)" in builder_src,
            'UFS builder binds the wrong vtable-slot subset')
    builder_report = DEVICE / 'build/nio-ufs/build-report.json'
    # The 5 methods named by the real run-16 linker error must be covered once
    # the reference object is compiled in CI; check the source names so the
    # gate stays meaningful on a machine without xcrun.
    reference_src = (abi / 'IOBlockStorageDevice.cpp').read_text()
    for method in ('requestIdle', 'setProperties', 'doGetProvisionStatus',
                   'doUnmap', 'getProperty'):
        require(method in reference_src,
                'pinned base source lost inherited method ' + method)

    for script in ('build-nio-ufs.py', 'check-ios16-target.py', 'prepare-ufs-ram.py',
                   'verify-ufs-ram.py'):
        ast.parse((DEVICE / 'scripts' / script).read_text())
    ram = (DEVICE / 'scripts/prepare-ufs-ram.py').read_text()
    for token in (OS_UUID, 'native-ufs-root=1', 'nio-root-lba=58840832',
                  'j716f-usb=1', 'ufs_linkage_checked'):
        require(token in ram, 'UFS RAM image recipe lost: ' + token)
    require('root_match_volume_uuid=OS_UUID' in ram, 'RAM image does not set measured root UUID')
    command_failure_controls()
    warning_tests = warning_flag_controls(options.zig)
    content_tests = pinned_content_controls(options.zig)
    print(json.dumps({'compiler_warning_tests': warning_tests, 'pinned_content_tests': content_tests,
                      'profile': 'ios-16.5-20F66', 'stage': 'UFS-only bring-up',
                      'patch_count': len(names), 'storage_headers': len(provenance['headers']),
                      'root_volume': OS_UUID, 'systemos_volume': SYSTEMOS_UUID,
                      'runtime_qualified': False, 'partition_write': False, 'passed': True},
                     indent=2))


if __name__ == '__main__':
    main()
