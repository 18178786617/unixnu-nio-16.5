#!/usr/bin/env python3
"""Compile actual USB fallback/startup code before the expensive XNU build.

No replacement struct layouts or edited code fragments are accepted. This is
source/host validation only; USB enumeration and kernel ABI require CI/phone.
"""
import argparse
import ast
import ctypes
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import tomllib
from unittest import mock

DEVICE = Path(__file__).resolve().parents[1]


def run(command):
    result = subprocess.run(list(map(str, command)), capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError(' '.join(map(str, command)) + '\n' + result.stdout + result.stderr)
    return result.stdout.strip()


def check_arm64(path):
    data = path.read_bytes()
    if struct.unpack_from('<4I', data) != (0xfeedfacf, 0x100000c, 0, 1):
        raise AssertionError('Expected actual ARM64 Mach-O object: ' + str(path))


def object_closure_controls(namespace, directory):
    """Run the exact filelist parser on real compiled ARM64 object bytes."""
    exports, measured = namespace['kernel_object_definitions'](directory)
    required = {'_nprocs', '_initproc', '_nio_boot_stage', '_native_owner_root_trust_enabled'}
    if not required <= exports or measured['mode'] != 'actual-xnu-link-filelist-objects':
        raise AssertionError('Actual ARM64 object providers were not retained')
    if {'_static_only', '_local', '_import_only'} & exports:
        raise AssertionError('Local statics or unresolved imports must not resolve external imports')
    filelist = directory / 'link.filelist'
    original = filelist.read_bytes()
    (directory / 'unlisted.o').write_bytes((directory / 'kernel-providers.o').read_bytes())
    for label, content in (
        ('missing object', b'missing.o\n'),
        ('outside object tree', b'../outside.o\n'),
        ('empty filelist', b'\n'),
        ('symbol exists only in unlisted object', b'nonlto.o\n'),
        ('non ARM64 data', b'bad.o\n'),
    ):
        (directory / 'bad.o').write_bytes(b'not a kernel object')
        filelist.write_bytes(content)
        try:
            namespace['kernel_object_definitions'](directory)
        except (ValueError, OSError):
            pass
        else:
            raise AssertionError('Malformed link-object closure accepted: ' + label)
    filelist.write_bytes(original)
    if namespace['kernel_object_definitions'](directory)[0] != exports:
        raise AssertionError('Object closure changed after rejection controls')
    return 5


def warning_record_driver(zig, sdk):
    """Make both MJ generation and direct replay independent of the host SDK."""
    if zig:
        return [str(zig), 'clang']
    if not sdk:
        raise ValueError('The macOS MJ test requires the explicit iPhoneOS SDK')
    # xcrun's SDK selection alone is not retained by a direct compiler replay.
    # Record -isysroot explicitly so the parser and strict probe retain it.
    return ['xcrun', '--sdk', 'iphoneos', 'clang++', '-isysroot', str(sdk)]


def warning_recipe_controls(namespace, zig=None, sdk=None):
    """Replay R54's -MJ spelling without falling back to this host's target."""
    profile = tomllib.loads((DEVICE / 'os-profiles/ios-16.5-20F66/profile.toml').read_text())['os']
    deployment = profile['ios_version']
    triple = profile['arch'] + '-apple-ios' + deployment
    def parse(record):
        return namespace['warning_probe_recipe'](record, triple)
    actual_sdk = sdk
    sdk = '/recorded/iPhoneOS.sdk'
    # Windows lacks Xcode: check the exact macOS selection command here too.
    expected_driver = ['xcrun', '--sdk', 'iphoneos', 'clang++', '-isysroot', sdk]
    if warning_record_driver(None, sdk) != expected_driver:
        raise AssertionError('R55 MJ generation lost the explicit iPhoneOS SDK')
    try:
        warning_record_driver(None, None)
    except ValueError:
        pass
    else:
        raise AssertionError('MacOS host SDK fallback was accepted')
    accepted = (
        (['-target', triple], ['-isysroot', sdk]),
        (['--target=' + triple], ['-isysroot', sdk]),
        (['--target', triple], ['--sysroot=' + sdk]),
        (['-target=' + triple + '.0'], []),
        (['--target=' + triple, '--target=' + triple + '.0'], []),
        (['-arch', 'arm64', '-miphoneos-version-min=' + deployment], ['-isysroot', sdk]),
    )
    for target_arguments, sdk_arguments in accepted:
        command = ['recorded-clang++', '-c', 'actual.cpp', *sdk_arguments,
                   *target_arguments, '-O2', '-o', 'actual.o']
        compiler, target = parse({'arguments': command})
        if compiler != ['recorded-clang++', *sdk_arguments] or target != target_arguments:
            raise AssertionError('Recorded target/SDK spelling was not retained: ' + repr(command))
    refused = (
        [], ['-target'], ['--target', '-isysroot', sdk], ['--target='],
        ['--target=' + triple.replace('arm64-', 'arm64e-')], ['--target=x86_64-apple-macosx16.5'],
        ['--target=arm64-apple-ios99.0'], ['-arch', 'arm64'],
        ['-arch', 'x86_64', '-miphoneos-version-min=' + deployment],
        ['--target=' + triple, '-target', 'arm64-apple-ios99.0'],
        ['--target=' + triple, '-miphoneos-version-min=99.0'],
        ['--target=' + triple, '-isysroot'],
    )
    for target_arguments in refused:
        try:
            parse({'arguments': ['recorded-clang++', *target_arguments]})
        except ValueError:
            pass
        else:
            raise AssertionError('Missing/foreign/ambiguous target was accepted: ' + repr(target_arguments))
    # Execute the same production warning probe on the exact joined target.
    # No real SDK/compiler is invented: inspect the subprocess argument vector.
    recipe = ast.parse((DEVICE / 'scripts/build-nio-ufs.py').read_text(encoding='utf-8'))
    definition = next(node for node in recipe.body if isinstance(node, ast.FunctionDef)
                      and node.name == 'probe_warning_flags')
    probe_namespace = {'Path': Path, 'subprocess': subprocess}
    exec(compile(ast.Module(body=[definition], type_ignores=[]), '<actual-warning-probe>', 'exec'), probe_namespace)
    compiler, target = parse({'arguments': ['recorded-clang++', '--target=' + triple, '-isysroot', sdk]})
    with tempfile.TemporaryDirectory() as td:
        with mock.patch.object(subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, '', '')) as invoke:
            probe_namespace['probe_warning_flags'](compiler, target, ['-Wno-unused-parameter'], td)
        for call in invoke.call_args_list:
            command = call.args[0]
            if '--target=' + triple not in command or '-target' in command or command[:3] != compiler:
                raise AssertionError('Probe lost the joined record target/SDK: ' + repr(command))
        # Generate an actual -MJ record with clang, then feed its untouched
        # arguments to the production parser and compile a real ARM64 probe.
        directory = Path(td)
        source, obj, record_file = directory / 'mj.cpp', directory / 'mj.o', directory / 'mj.json'
        source.write_text('int actual_mj_target;\n', encoding='utf-8')
        driver = warning_record_driver(zig, actual_sdk)
        run([*driver, '-target', triple, '-ffreestanding', '-c', source,
             '-o', obj, '-MJ', record_file])
        record = json.loads(record_file.read_text().strip().rstrip(','))
        compiler, target = parse(record)
        if zig:
            compiler = [str(zig), 'clang', *compiler[1:]]
        elif compiler[1:] != ['-isysroot', str(actual_sdk)]:
            raise AssertionError('Actual MJ record lost the explicit iPhoneOS SDK')
        probe_namespace['probe_warning_flags'](compiler, target, ['-Wno-unused-parameter'], td)
        check_arm64(directory / 'warning-probe.o')
        r55 = subprocess.CompletedProcess([], 1, '',
            "clang: error: using sysroot for 'MacOSX' but targeting 'iPhone' "
            "[-Werror,-Wincompatible-sysroot]\n")
        with mock.patch.object(subprocess, 'run', return_value=r55):
            try:
                probe_namespace['probe_warning_flags'](compiler, target, ['-Wno-unused-parameter'], td)
            except RuntimeError as exc:
                if r55.stderr not in str(exc):
                    raise AssertionError('R55 SDK mismatch diagnostic was lost')
            else:
                raise AssertionError('An incompatible SDK was silently accepted')
    return {'accepted_record_forms': len(accepted), 'invalid_targets_refused': len(refused),
            'real_mj_record_and_arm64_probe': True,
            'r54_joined_target_replayed': True, 'expected_kernel_target': triple,
            'macos_mj_iphoneos_sdk_selected': True, 'r55_sdk_mismatch_refused': True,
            'host_target_fallback': False}


def trust_cache_gate_controls(cc, target):
    """Compile the production patch's conditional block, including its real calls."""
    patch = (DEVICE / 'patches/xnu-8796/native-trust-cache-runtime.patch').read_text()
    start = patch.index('+#if !defined(BCM2837)')
    lines = []
    for line in patch[start:].splitlines():
        if line.startswith(('+', ' ')):
            lines.append(line[1:])
        if line == ' #endif':
            break
    block = '\n'.join(lines)
    prefix = ('extern void trust_cache_runtime_init(void), load_static_trust_cache(void);\n'
              'extern void kernel_bootstrap_log(const char *);\n'
              'volatile unsigned int nio_trust_cache_stage;\n'
              'void actual_trust_cache_startup(void) {\n')
    with tempfile.TemporaryDirectory() as td:
        directory = Path(td)
        source, obj = directory / 'actual-trust-startup.c', directory / 'actual-trust-startup.o'
        source.write_text(prefix + block + '\n}\n', encoding='utf-8')
        modes = ((['-DBCM2837=1', '-DXNU_NATIVE_TRUST_CACHE=1'], True),
                 (['-DBCM2837=1', '-DXNU_NATIVE_TRUST_CACHE=0'], False),
                 (['-DBCM2837=1'], False),
                 (['-DXNU_NATIVE_TRUST_CACHE=0'], True))
        for definitions, enabled in modes:
            text = run([*cc, *target, '-ffreestanding', *definitions, '-E', '-P', source])
            body = text.split('void actual_trust_cache_startup(void) {', 1)[1]
            expected = ('nio_trust_cache_stage = 1;', 'trust_cache_runtime_init();',
                        'nio_trust_cache_stage = 2;', 'load_static_trust_cache();',
                        'nio_trust_cache_stage = 3;')
            if enabled:
                if any(body.count(token) != 1 for token in expected):
                    raise AssertionError('Real trust init/static loader missing under ' + repr(definitions))
                order = [body.index(token) for token in expected]
                if order != sorted(order):
                    raise AssertionError('Trust-cache execution checkpoint order changed')
            elif any(token in body for token in expected):
                raise AssertionError('Disabled board gate was ignored')
            run([*cc, *target, '-ffreestanding', '-Werror', *definitions, '-c', source, '-o', obj])
            check_arm64(obj)
    return {'production_gate_modes': len(modes), 'actual_arm64_compiled': True,
            'real_calls_preserved': True, 'runtime_verified': False}


def security_provider_controls(cxx, target, zig=None):
    """Compile and execute the exact ordered provider block with failure controls."""
    patch = (DEVICE / 'patches/xnu-8796/nio-skip-security-extensions.patch').read_text()
    chunks = patch.split('@@')
    added = '\n'.join(line[1:] for line in chunks[-1].splitlines() if line.startswith('+'))
    if ('nio_skip_security_extensions' in added or 'return;' in added or
            'AppleImage4' not in added or 'amfi->TrustCache.version < 2' not in added):
        raise AssertionError('R57 provider loading must not short-circuit or fake an interface')
    deferred = (DEVICE / 'patches/xnu-8796/nio-skip-incompatible-security-kexts.patch').read_text()
    deferred_added = '\n'.join(line[1:] for line in deferred.splitlines() if line.startswith('+') and not line.startswith('+++'))
    if ('OSKext::start' in deferred or 'kOSReturnSuccess' in deferred_added or
            'goto finish;' in deferred_added or 'return error;' in deferred_added):
        raise AssertionError('Original Sandbox/Image4/AMFI starts and MAC results must not be skipped')
    prefix = '''#include <stddef.h>
static int mode, calls, panics, order_errors;
static unsigned owner_chip, wrong_chip;
static const void *select_effective() { return mode == 5 ? &wrong_chip : &owner_chip; }
struct image4 {
 unsigned i4if_version;
 struct { const void *(*chip_select_effective_ap)(); } i4if_v7;
 struct { const void *chip_ap_permissive; } i4if_v8;
} img4 = {18, {select_effective}, {&owner_chip}};
struct integrity { struct { unsigned version; } TrustCache; } integrity = {{3}};
static image4 *img4if;
static struct integrity *amfi;
volatile unsigned int nio_security_stage, nio_security_img4_version, nio_security_amfi_version;
volatile unsigned int nio_security_owner_mode;
volatile unsigned int nio_sandbox_policy_registered, nio_sandbox_policy_init_calls, nio_sandbox_policy_bsd_calls;
volatile int nio_sandbox_policy_error, nio_sandbox_load_status;
static const int kOSReturnSuccess = 0;
static int printf(const char *, ...) { return 0; }
struct OSKext {
 static int loadKextWithIdentifier(const char *name, bool defer) {
  if (defer || !name) { ++order_errors; return 5; }
  if (++calls == 1) {
   if (nio_security_stage != 1) { ++order_errors; return 5; }
   img4.i4if_version = mode == 8 ? 7 : 18;
   img4.i4if_v7.chip_select_effective_ap = mode == 6 ? NULL : select_effective;
   img4.i4if_v8.chip_ap_permissive = mode == 7 ? NULL : &owner_chip;
   if (mode != 1) img4if = &img4;
   return mode == 4 ? 5 : 0;
  }
  if (calls == 2) {
   if (!img4if || nio_security_stage != 3) { ++order_errors; return 5; }
   if (mode != 2) amfi = &integrity;
   integrity.TrustCache.version = mode == 3 ? 1 : 3;
   return 0;
  }
  if (calls != 3 || !amfi || nio_security_stage != 4 || nio_sandbox_policy_registered) {
   ++order_errors; return 5;
  }
  nio_sandbox_policy_registered = mode == 10 ? 0 : 1;
  nio_sandbox_policy_init_calls = mode == 12 ? 0 : 1;
  nio_sandbox_policy_error = mode == 11 ? 12 : 0;
  return mode == 9 ? 5 : 0;
 }
};
// Unit-test panic sink exits this void block; no production panic is changed.
#define panic(...) do { ++panics; return; } while (0)
static void actual_security_startup() {
'''
    suffix = '''
}
static int controls() {
 for (mode = 0; mode < 13; ++mode) {
  calls = panics = order_errors = 0; img4if = NULL; amfi = NULL;
  nio_security_stage = nio_security_img4_version = nio_security_amfi_version = nio_security_owner_mode = 0;
  nio_sandbox_policy_registered = nio_sandbox_policy_init_calls = nio_sandbox_policy_bsd_calls = 0;
  nio_sandbox_policy_error = nio_sandbox_load_status = -1;
  actual_security_startup();
  if (order_errors) return 30 + mode;
  if (mode == 0) {
   if (panics || calls != 3 || nio_security_stage != 4 || nio_sandbox_load_status ||
       nio_sandbox_policy_registered != 1 || nio_sandbox_policy_init_calls != 1 ||
       nio_sandbox_policy_error || nio_sandbox_policy_bsd_calls ||
       nio_security_img4_version != 18 || nio_security_amfi_version != 3 || nio_security_owner_mode != 1) return 10;
  } else if (mode >= 9) {
   if (panics != 1 || calls != 3 || nio_security_stage != 4) return 40 + mode;
  } else if (panics != 1 || nio_security_stage == 4 ||
             ((mode == 2 || mode == 3) ? calls != 2 : calls != 1)) return 20 + mode;
 }
 return 0;
}
'''
    with tempfile.TemporaryDirectory() as td:
        directory = Path(td)
        source, obj = directory / 'actual-security.cpp', directory / 'actual-security.o'
        source.write_text(prefix + added + suffix + '\nint main() { return controls(); }\n', encoding='utf-8')
        run([*cxx, *target, '-std=c++17', '-ffreestanding', '-Werror', '-c', source, '-o', obj])
        check_arm64(obj)
        if sys.platform == 'win32':
            host = directory / 'actual-security.obj'
            dll = directory / 'actual-security.dll'
            source.write_text(prefix + added + suffix + '\nextern "C" __declspec(dllexport) int security_test() { return controls(); }\n', encoding='utf-8')
            run([*cxx, '-target', 'x86_64-windows-gnu', '-std=c++17', '-ffreestanding',
                 '-fno-stack-protector', '-fno-sanitize=all', '-c', source, '-o', host])
            linker = [str(zig), 'lld-link'] if zig else ['lld-link']
            run([*linker, '/dll', '/noentry', '/nodefaultlib', '/machine:x64', '/out:' + str(dll), host])
            library = ctypes.CDLL(str(dll))
            library.security_test.restype = ctypes.c_int
            code = library.security_test()
            ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(library._handle))
            if code:
                raise AssertionError('Original ordered provider control failed: ' + str(code))
        else:
            exe = directory / 'actual-security'
            run([*cxx, '-std=c++17', source, '-o', exe])
            run([exe])
    return {'original_provider_order': 'Image4->AMFI->Sandbox', 'actual_arm64_compiled': True,
            'missing_image4_refused': True, 'missing_amfi_refused': True,
            'stale_interface_refused': True, 'load_failure_refused': True,
            'wrong_selected_owner_mode_refused': True, 'null_mode_selector_refused': True,
            'null_permissive_environment_refused': True, 'stale_image4_mode_api_refused': True,
            'sandbox_load_and_real_policy_required': True,
            'sandbox_missing_registration_init_and_error_refused': True,
            'executed_modes': 13, 'runtime_verified': False}


def sandbox_policy_controls(cc, target, zig=None):
    """Compile/execute the actual MAC observation hunks, preserving each callback."""
    patch = (DEVICE / 'patches/xnu-8796/nio-skip-incompatible-security-kexts.patch').read_text()
    chunks = re.split(r'^@@[^\n]*\n', patch, flags=re.M)[1:]
    blocks = ['\n'.join(line[1:] for line in chunk.splitlines()
                        if line.startswith(('+', ' '))) for chunk in chunks]
    if len(blocks) != 5 or any(line.startswith('-') and not line.startswith('---') for line in patch.splitlines()):
        raise AssertionError('Sandbox observation must preserve original MAC code')
    declarations = blocks[0].split('SYSCTL_NODE', 1)[0].removeprefix('#if CONFIG_MACF\n')
    prefix = r'''#include <stdint.h>
#include <stddef.h>
#define MAC_POLICY_OPS_VERSION 82
struct mac_policy_conf;
struct mac_policy_ops {void(*mpo_policy_init)(struct mac_policy_conf*);void(*mpo_policy_initbsd)(struct mac_policy_conf*);};
struct mac_policy_conf {const char*mpc_name;const char*mpc_fullname;const struct mac_policy_ops*mpc_ops;};
static int mac_late,init_calls,bsd_calls,callback_order_error,unlocks;
static struct mac_policy_conf*active_policy;
static int strcmp(const char*a,const char*b){while(*a && *a==*b){++a;++b;}return (unsigned char)*a-(unsigned char)*b;}
static int printf(const char*,...){return 0;}
static struct mac_policy_conf*mac_get_mpc(unsigned i){(void)i;return active_policy;}
static void mac_policy_addto_labellist(unsigned handle,int stat){(void)handle;(void)stat;}
static void mac_policy_release_exclusive(void){++unlocks;}
'''
    callbacks = '\nstatic void actual_callbacks(struct mac_policy_conf*mpc) {\n' + blocks[2] + '\n}\n'
    complete = ('\nstatic void actual_registered(struct mac_policy_conf*mpc) {\n'
                'unsigned handle=0,*handlep=&handle;int static_entry=1;\n' + blocks[3] + '\n}\n')
    bsd = ('\nstatic void actual_bsd(void) { struct mac_policy_conf*mpc; for(unsigned i=0;i<1;++i) {\n'
           + blocks[1] + '\n}\n')
    error = '\nstatic int actual_error(struct mac_policy_conf*mpc,int error) {\n' + blocks[4] + '\n'
    suffix = r'''
static void init_cb(struct mac_policy_conf*p){(void)p;if(nio_sandbox_policy_init_calls || nio_sandbox_policy_registered)++callback_order_error;++init_calls;}
static void bsd_cb(struct mac_policy_conf*p){(void)p;if(nio_sandbox_policy_bsd_calls)++callback_order_error;++bsd_calls;}
static void clear(void){nio_sandbox_policy_registered=nio_sandbox_policy_init_calls=nio_sandbox_policy_bsd_calls=0;nio_sandbox_policy_ops=0;nio_sandbox_policy_error=-1;init_calls=bsd_calls=callback_order_error=unlocks=0;}
static int controls(void){
 struct mac_policy_ops ops={init_cb,bsd_cb},none={0,0};
 struct mac_policy_conf policy={"Sandbox","Seatbelt sandbox policy",&ops},other={"Other","other",&ops};
 clear();if(nio_is_original_sandbox(0) || nio_is_original_sandbox(&other))return 1;
 struct mac_policy_conf near=policy;near.mpc_name="SandboxExtra";if(nio_is_original_sandbox(&near))return 2;
 near.mpc_name=0;if(nio_is_original_sandbox(&near))return 3;
 mac_late=0;actual_callbacks(&policy);
 if(init_calls!=1 || bsd_calls || callback_order_error || nio_sandbox_policy_init_calls!=1 || nio_sandbox_policy_registered)return 4;
 actual_registered(&policy);if(nio_sandbox_policy_registered!=1 || nio_sandbox_policy_error || nio_sandbox_policy_ops!=(uintptr_t)&ops)return 5;
 active_policy=&policy;actual_bsd();if(bsd_calls!=1 || nio_sandbox_policy_bsd_calls!=1 || callback_order_error)return 6;
 clear();mac_late=1;actual_callbacks(&policy);
 if(init_calls!=1 || bsd_calls!=1 || nio_sandbox_policy_init_calls!=1 || nio_sandbox_policy_bsd_calls!=1 || callback_order_error)return 7;
 actual_registered(&policy);if(nio_sandbox_policy_registered!=1)return 8;
 clear();mac_late=0;actual_callbacks(&other);actual_registered(&other);active_policy=&other;actual_bsd();
 if(init_calls!=1 || bsd_calls!=1 || nio_sandbox_policy_registered || nio_sandbox_policy_ops || nio_sandbox_policy_init_calls || nio_sandbox_policy_bsd_calls || nio_sandbox_policy_error!=-1)return 9;
 clear();mac_late=1;if(actual_error(&policy,17)!=17 || nio_sandbox_policy_error!=17 || unlocks!=1 || nio_sandbox_policy_registered)return 10;
 clear();mac_late=0;if(actual_error(&other,23)!=23 || nio_sandbox_policy_error!=-1 || unlocks)return 11;
 clear();policy.mpc_ops=&none;active_policy=&policy;actual_callbacks(&policy);actual_registered(&policy);actual_bsd();
 if(init_calls || bsd_calls || nio_sandbox_policy_init_calls || nio_sandbox_policy_bsd_calls || nio_sandbox_policy_registered!=1)return 12;
 clear();active_policy=0;actual_bsd();if(bsd_calls || nio_sandbox_policy_bsd_calls)return 13;
 return 0;
}
'''
    text = prefix + declarations + callbacks + complete + bsd + error + suffix
    cxx = [*cc[:-1], 'c++'] if cc[-1] in ('cc', 'clang') else list(cc)
    flags = ['-O2', '-std=c++17', '-ffreestanding', '-fno-stack-protector', '-fno-sanitize=all', '-Werror']
    with tempfile.TemporaryDirectory() as td:
        root=Path(td);src=root/'actual-sandbox.cpp';obj=root/'actual-sandbox.o'
        src.write_text(text+'\n__attribute__((used)) int test(void){return controls();}\n')
        run([*cxx,*target,*flags,'-c',src,'-o',obj]);check_arm64(obj)
        # Compile the actual ownership boundary too. A host execution fixture
        # with all globals in one file did not expose R85's bootstrap storage.
        recipe = ast.parse((DEVICE / 'scripts/build-usb-debug.py').read_text())
        definition = next(node for node in recipe.body if isinstance(node, ast.FunctionDef)
                          and node.name == 'kernel_definitions')
        namespace = {'struct': struct}
        exec(compile(ast.Module(body=[definition], type_ignores=[]), '<actual-symbol-parser>', 'exec'), namespace)
        definitions = namespace['kernel_definitions']
        if '_nio_sandbox_load_status' not in definitions(obj.read_bytes(), filetype=1):
            raise AssertionError('Sandbox load-status storage must be defined by the actual MAC declaration hunk')
        bootstrap = (DEVICE / 'patches/xnu-8796/nio-skip-security-extensions.patch').read_text()
        chunks = re.split(r'^@@[^\n]*\n', bootstrap, flags=re.M)[1:]
        declarations = '\n'.join(line[1:] for line in chunks[0].splitlines()
                                 if line.startswith('+') and not line.startswith('+#include'))
        source = 'extern "C" {\n' + declarations + '\nvoid status_store(int result) {nio_sandbox_load_status=result;}\n}\n'
        src.write_text(source);run([*cxx,*target,*flags,'-c',src,'-o',obj]);check_arm64(obj)
        if '_nio_sandbox_load_status' in definitions(obj.read_bytes(), filetype=1):
            raise AssertionError('R85 bootstrap must import load status, not define data in __KLDDATA')
        old = source.replace('extern volatile int nio_sandbox_load_status;', 'volatile int nio_sandbox_load_status = -1;')
        if old == source:raise AssertionError('R85 boundary control cannot find the real extern declaration')
        src.write_text(old);run([*cxx,*target,*flags,'-c',src,'-o',obj]);check_arm64(obj)
        if '_nio_sandbox_load_status' not in definitions(obj.read_bytes(), filetype=1):
            raise AssertionError('R85 old bootstrap storage error did not reproduce in the actual ARM64 object')
        if sys.platform=='win32':
            dll=root/'actual-sandbox.dll';src.write_text(text+'\nextern "C" __declspec(dllexport) int test(void){return controls();}\n')
            # Zig injects its own unused rtlib flag for this host-only C++ DLL;
            # retain Werror for source diagnostics and the full ARM64 compile.
            run([*cxx,'-target','x86_64-windows-gnu',*flags,'-Wno-unused-command-line-argument','-c',src,'-o',obj])
            run([str(zig),'lld-link','/dll','/noentry','/nodefaultlib','/machine:x64','/out:'+str(dll),obj])
            lib=ctypes.CDLL(str(dll));result=lib.test();ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(lib._handle))
            if result:raise AssertionError('Actual Sandbox MAC observation control: '+str(result))
        else:
            exe=root/'actual-sandbox';src.write_text(text+'\nint main(void){return controls();}\n')
            run([*cxx,*flags,'-fhosted',src,'-o',exe]);run([exe])
    return {'actual_MAC_observation_hunks_arm64_and_host': True, 'executed_controls': 13,
            'actual_arm64_MAC_definition_bootstrap_import_and_R85_bad_definition_checked': True,
            'original_callback_then_count': True, 'original_error_and_other_policies_unchanged': True,
            'registration_is_not_profile_runtime_acceptance': True, 'runtime_verified': False}


def native_page_geometry_controls(cc, target, zig=None):
    """Compile the actual added guards, including the R59 polluted-header case."""
    patch = (DEVICE / 'patches/xnu-8796/native-4k-user-abi.patch').read_text()
    guards = [line[1:] for line in patch.splitlines() if line.startswith('+#if ')]
    expected = '#if (defined(ARM64_BOARD_CONFIG_BCM2837) || !defined(APPLE_ARM64_ARCH_FAMILY)) && !__ARM_16K_PG__'
    if guards != [expected] * 5:
        raise AssertionError('Native4K geometry must use the real board config consistently in all5sites')
    context = next(chunk for chunk in patch.split('diff --git ') if '+++ b/osfmk/arm/arm_init.c' in chunk)
    added = '\n'.join(line[1:] for line in context.splitlines() if line.startswith('+') and not line.startswith('+++'))
    first = added.index('#if ')
    end = added.index('#else', first)
    actual_native = added[first:end] + '#else\n' + 'PAGE_SHIFT_CONST = mem > (1ULL << 30) ? 14 : ARM_PGSHIFT;\n#endif\n'
    if 'PAGE_SHIFT_CONST = ARM_PGSHIFT;' not in actual_native:
        raise AssertionError('Native4K production assignment disappeared')
    source = '''typedef unsigned long long u64;
unsigned PAGE_SHIFT_CONST;
static unsigned decide(u64 mem) {
''' + actual_native + '''return PAGE_SHIFT_CONST;
}
__attribute__((used)) int geometry_test(void) {
 if (decide(0x20000000ULL) != EXPECT_SMALL) return 1;
 if (decide(0x40000000ULL) != EXPECT_SMALL) return 2;
 if (decide(0xc0000000ULL) != EXPECT_LARGE) return 3;
 if (decide(0x180000000ULL) != EXPECT_LARGE) return 4;
 return 0;
}
'''
    old_guard = expected.replace('(defined(ARM64_BOARD_CONFIG_BCM2837) || !defined(APPLE_ARM64_ARCH_FAMILY))',
                                 '!defined(APPLE_ARM64_ARCH_FAMILY)')
    modes = (
        ('bcm4k', ['-DARM64_BOARD_CONFIG_BCM2837=1', '-DARM_PGSHIFT=12'], 12, 12),
        ('r59-bcm4k-with-apple-common', ['-DARM64_BOARD_CONFIG_BCM2837=1', '-DAPPLE_ARM64_ARCH_FAMILY=1', '-DARM_PGSHIFT=12'], 12, 12),
        ('other-native4k', ['-DARM_PGSHIFT=12'], 12, 12),
        ('apple4k-retains-native-policy', ['-DAPPLE_ARM64_ARCH_FAMILY=1', '-DARM_PGSHIFT=12'], 12, 14),
        ('apple16k', ['-DAPPLE_ARM64_ARCH_FAMILY=1', '-D__ARM_16K_PG__=1', '-DARM_PGSHIFT=14'], 14, 14),
        ('bcm-explicit16k-not-forced', ['-DARM64_BOARD_CONFIG_BCM2837=1', '-DAPPLE_ARM64_ARCH_FAMILY=1', '-D__ARM_16K_PG__=1', '-DARM_PGSHIFT=14'], 14, 14),
        ('r59-old-guard-reproduces16k', ['-DARM64_BOARD_CONFIG_BCM2837=1', '-DAPPLE_ARM64_ARCH_FAMILY=1', '-DARM_PGSHIFT=12'], 12, 14),
    )
    with tempfile.TemporaryDirectory() as td:
        directory = Path(td)
        path = directory / 'page-geometry.c'
        for label, definitions, small, large in modes:
            text = source.replace(expected, old_guard) if label == 'r59-old-guard-reproduces16k' else source
            flags = [*definitions, '-DEXPECT_SMALL=' + str(small), '-DEXPECT_LARGE=' + str(large)]
            path.write_text(text, encoding='utf-8')
            obj = directory / (label + '.o')
            run([*cc, *target, '-O2', '-ffreestanding', '-Werror', *flags, '-c', path, '-o', obj])
            check_arm64(obj)
            if sys.platform == 'win32':
                path.write_text(text.replace('__attribute__((used)) int geometry_test',
                                             '__declspec(dllexport) int geometry_test'), encoding='utf-8')
                host = directory / (label + '.obj')
                dll = directory / (label + '.dll')
                run([*cc, '-target', 'x86_64-windows-gnu', '-ffreestanding', '-fno-stack-protector',
                     '-fno-sanitize=all', '-O2', *flags, '-c', path, '-o', host])
                run([str(zig), 'lld-link', '/dll', '/noentry', '/nodefaultlib', '/machine:x64', '/out:' + str(dll), host])
                lib = ctypes.CDLL(str(dll))
                code = lib.geometry_test()
                ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(lib._handle))
                if code:
                    raise AssertionError(label + ' actual page geometry mismatch ' + str(code))
            else:
                path.write_text(text + '\nint main(void) { return geometry_test(); }\n', encoding='utf-8')
                exe = directory / label
                run([*cc, '-O2', *flags, path, '-o', exe])
                run([exe])
    # The seventh compiled/executed mode reproduced the prior guard defect.
    if old_guard == expected:
        raise AssertionError('R59 negative control did not alter the real guard')
    return {'actual_arm64_modes': len(modes), 'executed_host_modes': len(modes),
            'ram_sizes_per_mode': 4, 'r59_apple_common_case_covered': True,
            'apple_and_explicit16k_semantics_preserved': True, 'pte_alignment_guard_unchanged': True,
            'runtime_verified': False}


def process_snapshot_controls(cc, target, zig):
    """Execute the exact added C function with lifecycle/lock API test doubles.

    These controls test bounded writes, errors and read-only behavior, not an
    invented kernel ABI. The real field declarations are checked against the
    fixed source in test-ios16-target; CI compiles bsd_kern.c with real headers.
    """
    patch = (DEVICE / 'patches/xnu-8796/nio-boot-state-observer.patch').read_text()
    start = patch.index('+int nio_process_thread_snapshot(')
    end = patch.index('\n int\n fill_taskthreadlist', start)
    added = '\n'.join(line[1:] for line in patch[start:end].splitlines() if line.startswith('+'))
    for forbidden in ('copyin(', 'copyout(', 'vm_map_read', 'thread_resume(', 'thread_suspend(',
                      'task_suspend(', 'task_lock(task)', 'thread_lock(thread)'):
        if forbidden in added:
            raise AssertionError('Process diagnostics gained a blocking/mutating path: ' + forbidden)
    usb = (DEVICE / 'package/UsbDebugCdc.cpp').read_text()
    if ('int nio_process_thread_snapshot(unsigned int, uint64_t *, unsigned int);' not in usb or
            re.search(r'nio_process_thread_snapshot[^\n]*weak', usb) or
            'nio_process_thread_snapshot' in (DEVICE / 'package/LinkStubs.c').read_text()):
        raise AssertionError('Core process snapshot must be a strong import without a fallback')
    prefix = r'''#include <stdint.h>
#include <stddef.h>
#define EINVAL 22
#define ESRCH 3
#define EBUSY 16
#define TH_WAIT 1
#define TH_RUN 4
#define MAX_SCHED_CPUS 8
#define relaxed 0
#define os_atomic_load(p, order) (*(p))
struct row;
typedef struct processor { int cpu_id, state; struct row *active_thread; } *processor_t;
static struct processor processors[8];
static processor_t processor_array[8];
/* Intentional API doubles: no XNU layout or ABI claim. */
typedef struct saved { int valid; uint64_t pc, lr, sp, fp, regs[17]; } arm_saved_state_t;
typedef struct row {
 struct row *next;
 uint64_t thread_id, state, block_hint, wait_event;
 void (*continuation)(void);
 unsigned c_switch, syscalls_unix, syscalls_mach;
 int sched_pri, suspend_count, sched_lock;
 processor_t runq, last_processor, chosen_processor, bound_processor;
 uint64_t sched_flags, ast, last_run_time, last_made_runnable_time, wait_result, options, p_switch;
 struct { arm_saved_state_t *upcb; } machine;
} *thread_t;
typedef struct task {
 int active, thread_count, suspend_count, lock;
 unsigned syscalls_unix, syscalls_mach;
 thread_t threads;
} *task_t;
typedef struct process { task_t task; } *proc_t;
static struct saved saved;
static struct row rows[12];
static struct task testtask;
static struct process process;
static unsigned mode, proc_refs, task_refs, task_locks, sched_locks, irq, errors, touched;
static int thread_lck_grp;
static void continuation(void) {}
static void bzero(void *p, size_t n) { unsigned char *b=p; while(n--) *b++=0; }
static void *proc_find(int pid) { if(pid!=1 || mode==1) return NULL; ++proc_refs; return &process; }
static task_t proc_task(void *p) { return mode==2 ? NULL : ((proc_t)p)->task; }
static int proc_rele(void *p) { if(!p || !proc_refs) ++errors; else --proc_refs; return 0; }
static void task_reference(task_t t) { if(!t || !proc_refs) ++errors; ++task_refs; }
static void task_deallocate(task_t t) { if(!t || !task_refs || task_locks || sched_locks || irq) ++errors; else --task_refs; }
static int task_lock_try(task_t t) { if(mode==3) return 0; if(!t || task_locks || !task_refs) ++errors; ++task_locks; return 1; }
static void task_unlock(task_t t) { if(!t || task_locks!=1 || sched_locks || irq) ++errors; else --task_locks; }
typedef unsigned spl_t;
static spl_t splsched(void) { if(!task_locks || irq) ++errors; irq=1; return 0; }
static void splx(spl_t level) { if(level || !irq || sched_locks) ++errors; irq=0; }
static int simple_lock_try(int *lock, int *group) {
 ++touched; if(!irq || !task_locks || sched_locks || group!=&thread_lck_grp) ++errors;
 if(mode==5) return 0; if(!lock) ++errors; ++sched_locks; return 1;
}
static void thread_unlock(thread_t t) { if(!t || sched_locks!=1 || !irq) ++errors; else --sched_locks; }
#define queue_iterate(head, thread, type, link) for((thread)=*(head);(thread);(thread)=(thread)->next)
static int is_saved_state64(const arm_saved_state_t *s) { return s->valid; }
static uint64_t get_saved_state_pc(const arm_saved_state_t *s) { return s->pc; }
static uint64_t get_saved_state_lr(const arm_saved_state_t *s) { return s->lr; }
static uint64_t get_saved_state_sp(const arm_saved_state_t *s) { return s->sp; }
static uint64_t get_saved_state_fp(const arm_saved_state_t *s) { return s->fp; }
static uint64_t get_saved_state_reg(const arm_saved_state_t *s, unsigned r) { return s->regs[r]; }
'''
    suffix = r'''
static int controls(void) {
 for(mode=0; mode<11; ++mode) {
  bzero(&saved,sizeof(saved)); bzero(rows,sizeof(rows)); bzero(&testtask,sizeof(testtask));
  proc_refs=task_refs=task_locks=sched_locks=irq=errors=touched=0;
  saved.valid=mode!=8; saved.pc=0x100002000; saved.lr=0x100001000; saved.sp=0x100008000; saved.fp=0x100007000;
  for(unsigned r=0;r<17;++r) saved.regs[r]=0x100+r;
  for(unsigned i=0;i<12;++i) {
   rows[i].next=i<11?&rows[i+1]:NULL; rows[i].thread_id=i+7; rows[i].state=mode==6?TH_RUN:TH_WAIT;
   rows[i].continuation=continuation; rows[i].sched_pri=31; rows[i].machine.upcb=mode==7?NULL:&saved;
   if(i==0) {
    for(unsigned c=0;c<8;++c) { processors[c].cpu_id=c; processors[c].state=6; processors[c].active_thread=c==3?rows:NULL; processor_array[c]=processors+c; }
    rows[i].runq=mode==6?NULL:processors+2;rows[i].last_processor=processors+3;rows[i].chosen_processor=processors+4;
    rows[i].ast=0x40;rows[i].last_run_time=55;rows[i].last_made_runnable_time=44;rows[i].wait_result=7;rows[i].options=9;
   }
  }
  testtask.active=mode!=4;testtask.thread_count=12;testtask.threads=rows;process.task=&testtask;
  uint64_t guarded[330];for(unsigned i=0;i<330;++i)guarded[i]=0xfeedface;
  unsigned count=mode==9?47:mode==10?8:328;
  int rc=nio_process_thread_snapshot(1,guarded+1,count);
  if(guarded[0]!=0xfeedface || guarded[count+1]!=0xfeedface || proc_refs || task_refs || task_locks || sched_locks || irq || errors) return 100+mode;
  if(mode==1 || mode==2 || mode==4) { if(rc!=ESRCH) return 200+mode; continue; }
  if(mode==3) { if(rc!=EBUSY) return 210; continue; }
  if(rc || guarded[1]!=2 || guarded[8]!=1) return 220+mode;
  if(mode==5) { if(guarded[2] || guarded[4]!=8 || touched!=8) return 230; continue; }
  if(mode==9 || mode==10) { if(guarded[2] || touched) return 240+mode; continue; }
  if(guarded[2]!=8 || touched!=8) return 250+mode;
  uint64_t *row=guarded+1+8;
  if(row[0]!=7 || row[4]!=(uintptr_t)continuation) return 260+mode;
  if(row[24]!=(mode==6?~0ULL:2) || row[25]!=3 || row[26]!=4 || row[27]!=~0ULL || row[28]!=6 || row[29]!=1 || row[34]!=8 || row[31]!=0x40 || row[32]!=55 || row[33]!=44 || row[35]!=7 || row[36]!=9) return 290+mode;
  if(mode>=6 && mode<=8) { if(row[10]!=EBUSY || row[11]) return 270+mode; }
  else if(row[10] || row[11]!=saved.pc || row[15]!=saved.regs[16] || row[23]!=saved.regs[7]) return 280+mode;
 }
 uint64_t guard[330];for(unsigned i=0;i<330;++i)guard[i]=0xface;
 if(nio_process_thread_snapshot(0,guard+1,328)!=EINVAL || nio_process_thread_snapshot(2049,guard+1,328)!=EINVAL ||
    nio_process_thread_snapshot(1,NULL,328)!=EINVAL || nio_process_thread_snapshot(1,guard+1,7)!=EINVAL ||
    nio_process_thread_snapshot(1,guard+1,329)!=EINVAL) return 301;
 for(unsigned i=0;i<330;++i)if(guard[i]!=0xface)return 302;
 return 0;
}
'''
    source = prefix + '\n' + added + '\n' + suffix
    flags = ['-O2', '-ffreestanding', '-fno-stack-protector', '-fno-sanitize=all', '-std=gnu11', '-Werror']
    with tempfile.TemporaryDirectory() as td:
        directory = Path(td)
        path, obj = directory / 'core-snapshot.c', directory / 'core-snapshot.o'
        path.write_text(source + '\n__attribute__((used)) int snapshot_test(void) { return controls(); }\n')
        run([*cc, *target, *flags, '-c', path, '-o', obj])
        check_arm64(obj)
        if sys.platform == 'win32':
            path.write_text(source + '\n__declspec(dllexport) int snapshot_test(void) { return controls(); }\n')
            obj, dll = directory / 'core-snapshot.obj', directory / 'core-snapshot.dll'
            run([*cc, '-target', 'x86_64-windows-gnu', '-D__arm64__=1', *flags, '-c', path, '-o', obj])
            run([str(zig), 'lld-link', '/dll', '/noentry', '/nodefaultlib', '/machine:x64', '/out:' + str(dll), obj])
            library = ctypes.CDLL(str(dll))
            result = library.snapshot_test()
            ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(library._handle))
            if result:
                raise AssertionError('Actual snapshot function lifecycle/lock test failed: ' + str(result))
        else:
            path.write_text(source + '\nint main(void) { return controls(); }\n')
            exe = directory / 'core-snapshot'
            run([*cc, '-D__arm64__=1', *flags, path, '-o', exe])
            run([exe])
    # Compile the exact USB command block too; check width/format declarations
    # and that malformed/failed providers never expose a stale row as success.
    lo = usb.index('    } else if (strEq(raw, "process.state")')
    hi = usb.index('    } else if (strEq(raw, "execution.state"))', lo)
    consumer = r'''#include <stdint.h>
#include <stddef.h>
static unsigned mode, allocations, releases, provider_calls, headers, user_rows;
static uint64_t storage[328];
static bool strEq(const char *a,const char *b) { while(*a && *a==*b) {++a;++b;} return *a==*b; }
static bool strStarts(const char *a,const char *b) { while(*b) {if(*a++!=*b++)return false;}return true; }
struct Reply { void writeStr(const char *) {} };
struct Session { Reply reply; };
static void *IOMallocZero(size_t n) { ++allocations; if(mode==1)return nullptr; if(n!=sizeof(storage))return nullptr; for(unsigned i=0;i<328;++i)storage[i]=0;return storage; }
static void IOFree(void *p,size_t n) { if(p==storage && n==sizeof(storage))++releases; }
__attribute__((format(printf,3,4)))
static int snprintf(char *out,size_t size,const char *format,...) {
 if(size)out[0]=0;
 if(strStarts(format,"[usb] PROCESS: pid="))++headers;
 if(strStarts(format,"[usb] USER:"))++user_rows;
 return 0;
}
extern "C" int nio_process_thread_snapshot(unsigned int pid,uint64_t *out,unsigned int count) {
 ++provider_calls;if(pid!=1 || count!=328)return 3;
 if(mode==2)return 16;
 out[0]=mode==3?1:2;out[1]=mode==4?9:1;out[7]=pid;
 out[8+10]=mode==5?16:0;
 return 0;
}
static void command(Session &s,const char *raw) { char buf[512]; if(false) {
''' + usb[lo:hi] + r'''
} }
static int consumer_controls(void) {
 Session s;
 for(mode=0;mode<6;++mode) {
  allocations=releases=provider_calls=headers=user_rows=0;
  command(s,"process.state");
  if(allocations!=1 || releases!=(mode==1?0u:1u) || provider_calls!=(mode==1?0u:1u))return 10+mode;
  if(user_rows!=(mode==0?1u:0u))return 20+mode;
 }
 const char *bad[]={"process.state 0","process.state 2049","process.state -1","process.state 1x","process.state 12345","process.state "};
 for(unsigned i=0;i<sizeof(bad)/sizeof(bad[0]);++i) {
  allocations=releases=provider_calls=0;command(s,bad[i]);if(allocations||releases||provider_calls)return 30+i;
 }
 return 0;
}
'''
    cxx = [*cc[:-1], 'c++'] if cc[-1] in ('cc', 'clang') else [*cc]
    cxx_flags = ['-O2', '-ffreestanding', '-fno-stack-protector', '-fno-sanitize=all', '-std=c++17', '-Werror', '-Wformat']
    with tempfile.TemporaryDirectory() as td:
        path, obj = Path(td) / 'actual-consumer.cpp', Path(td) / 'actual-consumer.o'
        path.write_text(consumer + '\n__attribute__((used)) int test(void) { return consumer_controls(); }\n')
        run([*cxx, *target, *cxx_flags, '-c', path, '-o', obj])
        check_arm64(obj)
        if sys.platform == 'win32':
            path.write_text(consumer + '\nextern "C" __declspec(dllexport) int test(void) { return consumer_controls(); }\n')
            dll, obj = Path(td) / 'consumer.dll', Path(td) / 'consumer.obj'
            run([*cxx, '-target', 'x86_64-windows-gnu', *cxx_flags, '-c', path, '-o', obj])
            run([str(zig), 'lld-link', '/dll', '/noentry', '/nodefaultlib', '/machine:x64', '/out:' + str(dll), obj])
            library = ctypes.CDLL(str(dll))
            result = library.test()
            ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(library._handle))
            if result:
                raise AssertionError('Actual USB process command test failed: ' + str(result))
        else:
            path.write_text(consumer + '\nint main(void) { return consumer_controls(); }\n')
            exe = Path(td) / 'consumer'
            # R62: freestanding C++ mangles main as __Z4mainv. Only the host
            # executable needs hosted entry semantics; kernel/DLL checks above
            # keep their freestanding flags and explicit exported test entry.
            run([*cxx, *cxx_flags, '-fhosted', path, '-o', exe])
            run([exe])
        # Compile this exact generated consumer for Darwin on every host. A
        # Windows DLL test alone cannot catch Darwin's required _main symbol.
        path.write_text(consumer + '\nint main(void) { return consumer_controls(); }\n')
        darwin_driver = [str(zig), 'clang'] if zig else ['xcrun', '--sdk', 'macosx', 'clang++']
        if zig:
            # The direct clang entry does not locate Zig's relocated resource
            # headers. Use the real installed builtin headers, no host SDK or
            # handwritten standard-type declarations in this Darwin check.
            builtin_headers = Path(zig).resolve().parent / 'lib/include'
            if not all((builtin_headers / name).is_file() for name in ('stdint.h', 'stddef.h')):
                raise AssertionError('Actual Zig builtin headers missing for Darwin entry test')
            darwin_driver += ['-nostdinc', '-isystem', str(builtin_headers)]
        else:
            macos_sdk = run(['xcrun', '--sdk', 'macosx', '--show-sdk-path'])
            darwin_driver += ['-isysroot', macos_sdk]
        for hosted in (False, True):
            obj = Path(td) / ('darwin-hosted.o' if hosted else 'darwin-r62.o')
            mode = ['-fhosted'] if hosted else []
            run([*darwin_driver, '-target', 'arm64-apple-macosx12.0', *cxx_flags,
                 *mode, '-c', path, '-o', obj])
            check_arm64(obj)
            data = obj.read_bytes()
            offset, table = 32, None
            for _ in range(struct.unpack_from('<I', data, 16)[0]):
                kind, length = struct.unpack_from('<II', data, offset)
                if kind == 2:
                    table = struct.unpack_from('<4I', data, offset + 8)
                offset += length
            if table is None:
                raise AssertionError('Actual Darwin consumer object has no symbol table')
            start, count, strings, size = table
            definitions = set()
            for index in range(count):
                key, kind, section, _, value = struct.unpack_from('<IBBHQ', data, start + index * 16)
                end = data.find(b'\0', strings + key, strings + size)
                if kind & 1 and kind & 0x0e == 0x0e:
                    definitions.add(data[strings + key:end].decode())
            expected, absent = ('_main', '__Z4mainv') if hosted else ('__Z4mainv', '_main')
            if expected not in definitions or absent in definitions:
                raise AssertionError('R62 Darwin host entry regression: ' + repr(sorted(definitions)))
    return {'production_core_function_tested': True, 'actual_usb_command_tested': True,
            'r62_actual_darwin_freestanding_main_mangling_reproduced': True,
            'actual_darwin_hosted_main_definition_checked': True,
            'consumer_modes': 6, 'consumer_invalid_pid_refusals': 6, 'api_test_double_modes': 11,
            'invalid_argument_refusals': 5, 'bounded_rows': 8, 'lock_and_reference_balanced': True,
            'arm64_object': True, 'kernel_abi_qualified': False, 'runtime_verified': False}


def execution_snapshot_controls(cc, target, zig):
    """Compile/execute the actual exception writer, stable reader and USB consumer."""
    patch = (DEVICE / 'patches/xnu-8796/nio-boot-state-observer.patch').read_text()
    lo = patch.index('+static uint64_t nio_execution_rows')
    hi = patch.index('\n static void sleh_interrupt_handler_prologue', lo)
    actual = '\n'.join(line[1:] for line in patch[lo:hi].splitlines() if line.startswith('+'))
    for token in ('copyin(', 'copyout(', 'IOMalloc', 'lck_', 'cpu_signal(', 'thread_resume(', 'thread_suspend('):
        if token in actual:
            raise AssertionError('Exception observer gained an intrusive operation: ' + token)
    prefix = r'''#include <stdint.h>
#include <stddef.h>
#define EINVAL 22
#define ENOENT 2
#define EBUSY 16
#define FALSE 0
typedef struct { int valid; uint64_t pc,lr,sp,fp,cpsr,x[17]; } arm_saved_state_t;
typedef struct { uint64_t thread_id,state,syscalls_unix,syscalls_mach; } *thread_t;
static struct { uint64_t thread_id,state,syscalls_unix,syscalls_mach; } owner;
static struct { int cpu_number; } testcpu;
static unsigned present=1;
#define getCpuDatap() (&testcpu)
#define current_thread() (present ? (thread_t)&owner : NULL)
#define is_saved_state64(s) ((s)->valid)
#define get_saved_state_pc(s) ((s)->pc)
#define get_saved_state_lr(s) ((s)->lr)
#define get_saved_state_sp(s) ((s)->sp)
#define get_saved_state_fp(s) ((s)->fp)
#define get_saved_state_cpsr(s) ((s)->cpsr)
#define get_saved_state_reg(s,n) ((s)->x[n])
static uint64_t mach_absolute_time(void) { return 1234567; }
'''
    suffix = r'''
static int execution_test(void) {
 arm_saved_state_t state={0}; state.valid=1;state.pc=0x1004;state.lr=0x2008;state.sp=0x3000;state.fp=0x4000;state.cpsr=0x600003c5;state.x[16]=0x77;state.x[0]=3;state.x[1]=4;
 owner.thread_id=238;owner.state=4;owner.syscalls_unix=3;owner.syscalls_mach=3;
 uint64_t out[18];for(unsigned i=0;i<18;++i)out[i]=0xfeed;
 if(nio_execution_snapshot(0,0,out+1,16)!=ENOENT || out[0]!=0xfeed || out[17]!=0xfeed)return 1;
 for(unsigned c=0;c<8;++c)for(unsigned k=0;k<2;++k) {
  testcpu.cpu_number=c;nio_record_execution(&state,k,0x99+k,0x123+k);
  if(nio_execution_snapshot(c,k,out+1,16) || out[0]!=0xfeed || out[17]!=0xfeed)return 2;
  uint64_t *r=out+1;
  if(r[0]!=2 || r[1]!=238 || r[2]!=state.pc || r[3]!=state.lr || r[4]!=state.sp || r[5]!=state.fp || r[6]!=state.cpsr || r[7]!=0x77 || r[8]!=3 || r[9]!=4 || r[10]!=1234567 || r[11]!=0x99+k || r[12]!=0x123+k || r[13]!=4 || r[14]!=3 || r[15]!=3)return 3;
  nio_execution_rows[c][k][0]=3;state.pc=0x9999;nio_record_execution(&state,k,0,0);
  if(nio_execution_rows[c][k][0]!=3 || nio_execution_rows[c][k][2]!=0x1004 || nio_execution_snapshot(c,k,out+1,16)!=EBUSY)return 4;
  nio_execution_rows[c][k][0]=2;state.pc=0x1004;
 }
 testcpu.cpu_number=-1;nio_record_execution(&state,0,0,0);testcpu.cpu_number=8;nio_record_execution(&state,0,0,0);testcpu.cpu_number=0;
 present=0;nio_record_execution(&state,0,0,0);present=1;state.valid=0;nio_record_execution(&state,0,0,0);state.valid=1;
 nio_record_execution(NULL,0,0,0);nio_record_execution(&state,2,0,0);
 if(nio_execution_rows[0][0][0]!=2)return 5;
 if(nio_execution_snapshot(8,0,out+1,16)!=EINVAL || nio_execution_snapshot(0,2,out+1,16)!=EINVAL || nio_execution_snapshot(0,0,NULL,16)!=EINVAL || nio_execution_snapshot(0,0,out+1,15)!=EINVAL || nio_execution_snapshot(0,0,out+1,17)!=EINVAL)return 6;
 return 0;
}
'''
    flags = ['-O2', '-ffreestanding', '-fno-stack-protector', '-fno-sanitize=all', '-std=gnu11', '-Werror']
    with tempfile.TemporaryDirectory() as td:
        path, obj = Path(td) / 'actual-execution.c', Path(td) / 'actual-execution.o'
        path.write_text(prefix + actual + suffix + '\n__attribute__((used)) int test(void) { return execution_test(); }\n')
        run([*cc, *target, *flags, '-c', path, '-o', obj])
        check_arm64(obj)
        if sys.platform == 'win32':
            path.write_text(prefix + actual + suffix + '\n__declspec(dllexport) int test(void) { return execution_test(); }\n')
            dll, obj = Path(td) / 'execution.dll', Path(td) / 'execution.obj'
            run([*cc, '-target', 'x86_64-windows-gnu', *flags, '-c', path, '-o', obj])
            run([str(zig), 'lld-link', '/dll', '/noentry', '/nodefaultlib', '/machine:x64', '/out:' + str(dll), obj])
            library = ctypes.CDLL(str(dll))
            result = library.test()
            ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(library._handle))
            if result:
                raise AssertionError('Actual exception snapshot controls failed: ' + str(result))
        else:
            path.write_text(prefix + actual + suffix + '\nint main(void) { return execution_test(); }\n')
            exe = Path(td) / 'execution'
            run([*cc, *flags, path, '-o', exe])
            run([exe])
    usb = (DEVICE / 'package/UsbDebugCdc.cpp').read_text()
    lo = usb.index('    } else if (strEq(raw, "execution.state"))')
    hi = usb.index('    } else if (strEq(raw, "exit.state"))', lo)
    consumer = r'''#include <stdint.h>
#include <stddef.h>
static unsigned mode,calls,rows;
static bool strEq(const char *a,const char *b) {while(*a && *a==*b){++a;++b;}return *a==*b;}
struct Reply {void writeStr(const char *) {}};struct Session {Reply reply;};
__attribute__((format(printf,3,4))) static int snprintf(char *out,size_t n,const char *fmt,...) {if(n)*out=0;if(strEq(fmt,"[usb] EXEC: cpu=%u kind=%u rc=%d stable=0\r\n"))return 0;++rows;return 0;}
extern "C" int nio_execution_snapshot(unsigned c,unsigned k,uint64_t *out,unsigned n) {++calls;if(c>=8 || k>=2 || n!=16)return 22;if(mode==1)return 2;if(mode==2)return 16;out[0]=mode==3?3:mode==4?0:2;return 0;}
static void command(Session &s,const char *raw){char buf[512];if(false){
''' + usb[lo:hi] + r'''} }
static int controls(){Session s;for(mode=0;mode<5;++mode){calls=rows=0;command(s,"execution.state");if(calls!=16 || rows!=(mode==0?16u:0u))return 10+mode;}return 0;}
'''
    cxx = [*cc[:-1], 'c++'] if cc[-1] in ('cc', 'clang') else [*cc]
    with tempfile.TemporaryDirectory() as td:
        path, obj = Path(td) / 'execution-consumer.cpp', Path(td) / 'execution-consumer.o'
        flags = ['-O2', '-ffreestanding', '-fno-stack-protector', '-fno-sanitize=all', '-std=c++17', '-Werror', '-Wformat']
        path.write_text(consumer + '\n__attribute__((used)) int test(){return controls();}\n')
        run([*cxx, *target, *flags, '-c', path, '-o', obj])
        check_arm64(obj)
        if sys.platform == 'win32':
            path.write_text(consumer + '\nextern "C" __declspec(dllexport) int test(){return controls();}\n')
            dll, obj = Path(td) / 'consumer.dll', Path(td) / 'consumer.obj'
            run([*cxx, '-target', 'x86_64-windows-gnu', *flags, '-c', path, '-o', obj])
            run([str(zig), 'lld-link', '/dll', '/noentry', '/nodefaultlib', '/machine:x64', '/out:' + str(dll), obj])
            library = ctypes.CDLL(str(dll))
            result = library.test()
            ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(library._handle))
            if result:
                raise AssertionError('Execution USB consumer refused control: ' + str(result))
        else:
            path.write_text(consumer + '\nint main(){return controls();}\n')
            exe = Path(td) / 'consumer'
            run([*cxx, *flags, '-fhosted', path, '-o', exe])
            run([exe])
    return {'actual_writer_and_reader_arm64': True, 'all_16_cpu_kind_rows_executed': True,
            'nested_writer_and_unstable_reader_refused': True, 'bad_inputs_refused': True,
            'actual_usb_consumer_modes': 5, 'no_scheduler_or_user_memory_change': True, 'runtime_verified': False}


def sysctl_snapshot_controls(cc, target, zig):
    """Compile/execute the production PID1 writer, bounded reader and USB block."""
    patch = (DEVICE / 'patches/xnu-8796/nio-boot-state-observer.patch').read_text()
    section = patch.split('diff --git a/bsd/kern/kern_newsysctl.c', 1)[1]
    lo, hi = section.index('+static uint64_t nio_sysctl_row'), section.index('\n /*\n  * Conditionally allow')
    actual = '\n'.join(line[1:] for line in section[lo:hi].splitlines() if line.startswith('+'))
    for token in ('copyin(', 'copyout(', 'lck_', 'IOMalloc', 'thread_resume(', 'thread_suspend(', 'vm_map_read'):
        if token in actual:
            raise AssertionError('Sysctl diagnostics must not acquire locks/read user VM/change execution: ' + token)
    prefix = r'''#include <stdint.h>
#include <stddef.h>
#define EINVAL 22
#define ENOENT 2
#define EBUSY 16
#define FALSE 0
typedef struct process { int pid; } *proc_t;
static int proc_pid(proc_t p) { return p->pid; }
struct sysctl_oid { int (*oid_handler)(void); int oid_number; unsigned oid_kind; };
static int handler(void) { return 0; }
'''
    suffix = r'''
static int controls(void) {
 struct process init={1},other={99}; int mib[32];for(unsigned i=0;i<32;++i)mib[i]=(int)i-3;
 struct sysctl_oid oid={handler,-7,0x80000004}; uint64_t out[34];for(unsigned i=0;i<34;++i)out[i]=0xfeed;
 if(nio_sysctl_snapshot(out+1,32)!=ENOENT || out[0]!=0xfeed || out[33]!=0xfeed)return 1;
 nio_record_sysctl(1,NULL,NULL,0,NULL,0);nio_record_sysctl(1,&other,NULL,0,NULL,0);
 if(nio_sysctl_row[0])return 2;
 for(unsigned stage=1;stage<=11;++stage) {
  nio_record_sysctl(stage,&init,(stage==2 || stage==3)?mib:NULL,(stage==2 || stage==3)?32:0,stage==5?&oid:NULL,stage==10?-42:0);
  if(nio_sysctl_snapshot(out+1,32) || out[0]!=0xfeed || out[33]!=0xfeed)return 3;
  uint64_t *r=out+1;
  if(r[0]!=stage*2 || r[1]!=1 || r[2]!=stage || r[3]!=1)return 4;
  if(stage>=2 && (r[4]!=32 || r[5]!=(uint64_t)(int64_t)-3 || r[12]!=4))return 5;
  if(stage>=5 && (r[13]!=(uintptr_t)handler || r[14]!=(uint64_t)(int64_t)-7 || r[15]!=0x80000004))return 6;
  if(stage==10 && r[16]!=(uint64_t)(int64_t)-42)return 7;
 }
 nio_record_sysctl(1,&init,NULL,0,NULL,0);if(nio_sysctl_row[4] || nio_sysctl_row[13])return 8;
 nio_record_sysctl(2,&init,mib,2,NULL,0);if(nio_sysctl_row[7] || nio_sysctl_row[12])return 9;
 nio_record_sysctl(3,&init,NULL,0,NULL,0);if(nio_sysctl_row[4] || nio_sysctl_row[5])return 10;
 nio_sysctl_row[0]=101;nio_record_sysctl(9,&init,mib,8,&oid,0);
 if(nio_sysctl_row[0]!=101 || nio_sysctl_snapshot(out+1,32)!=EBUSY)return 11;
 for(unsigned i=0;i<34;++i)out[i]=0xface;
 if(nio_sysctl_snapshot(NULL,32)!=EINVAL || nio_sysctl_snapshot(out+1,31)!=EINVAL || nio_sysctl_snapshot(out+1,33)!=EINVAL)return 12;
 for(unsigned i=0;i<34;++i)if(out[i]!=0xface)return 13;
 return 0;
}
'''
    flags = ['-O2', '-ffreestanding', '-fno-stack-protector', '-fno-sanitize=all', '-std=gnu11', '-Werror']
    with tempfile.TemporaryDirectory() as directory:
        path, obj = Path(directory) / 'sysctl.c', Path(directory) / 'sysctl.o'
        text = prefix + actual + suffix
        path.write_text(text + '\n__attribute__((used)) int test(void){return controls();}\n')
        run([*cc, *target, *flags, '-c', path, '-o', obj])
        check_arm64(obj)
        if sys.platform == 'win32':
            path.write_text(text + '\n__declspec(dllexport) int test(void){return controls();}\n')
            obj, dll = Path(directory) / 'sysctl.obj', Path(directory) / 'sysctl.dll'
            run([*cc, '-target', 'x86_64-windows-gnu', *flags, '-c', path, '-o', obj])
            run([str(zig), 'lld-link', '/dll', '/noentry', '/nodefaultlib', '/machine:x64', '/out:' + str(dll), obj])
            library = ctypes.CDLL(str(dll))
            result = library.test()
            ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(library._handle))
            if result:
                raise AssertionError('Actual sysctl scalar controls failed: ' + str(result))
        else:
            path.write_text(text + '\nint main(void){return controls();}\n')
            exe = Path(directory) / 'sysctl-test'
            run([*cc, *flags, '-fhosted', path, '-o', exe])
            run([exe])
    usb = (DEVICE / 'package/UsbDebugCdc.cpp').read_text()
    lo = usb.index('    } else if (strEq(raw, "sysctl.state"))')
    hi = usb.index('    } else if (strEq(raw, "display2"))', lo)
    consumer = r'''#include <stdint.h>
#include <stddef.h>
static unsigned mode,calls,rows;
static bool strEq(const char*a,const char*b){while(*a && *a==*b){++a;++b;}return *a==*b;}
struct Reply{void writeStr(const char*){}};struct Session{Reply reply;};
__attribute__((format(printf,3,4))) static int snprintf(char*out,size_t n,const char*fmt,...){if(n)*out=0;if(strEq(fmt,"[usb] SYSCTL: rc=%d stable=0 malformed-or-unavailable\r\n"))return 0;++rows;return 0;}
extern "C" int nio_sysctl_snapshot(uint64_t*r,unsigned n){++calls;if(n!=32)return 22;if(mode==1)return 16;r[0]=mode==2?3:mode==3?0:2;r[1]=mode==4?2:1;r[3]=mode==5?99:1;r[2]=mode==6?0:mode==7?12:9;return 0;}
static void command(Session&s,const char*raw){char buf[512];if(false){
''' + usb[lo:hi] + r'''} }
static int controls(){Session s;for(mode=0;mode<8;++mode){calls=rows=0;command(s,"sysctl.state");if(calls!=1 || rows!=(mode==0?2u:0u))return 10+mode;}return 0;}
'''
    cxx = [*cc[:-1], 'c++'] if cc[-1] in ('cc', 'clang') else [*cc]
    flags = ['-O2', '-ffreestanding', '-fno-stack-protector', '-fno-sanitize=all', '-std=c++17', '-Werror', '-Wformat']
    with tempfile.TemporaryDirectory() as directory:
        path, obj = Path(directory) / 'sysctl-usb.cpp', Path(directory) / 'sysctl-usb.o'
        path.write_text(consumer + '\n__attribute__((used)) int test(){return controls();}\n')
        run([*cxx, *target, *flags, '-c', path, '-o', obj])
        check_arm64(obj)
        if sys.platform == 'win32':
            path.write_text(consumer + '\nextern "C" __declspec(dllexport) int test(){return controls();}\n')
            obj, dll = Path(directory) / 'sysctl-usb.obj', Path(directory) / 'sysctl-usb.dll'
            run([*cxx, '-target', 'x86_64-windows-gnu', *flags, '-c', path, '-o', obj])
            run([str(zig), 'lld-link', '/dll', '/noentry', '/nodefaultlib', '/machine:x64', '/out:' + str(dll), obj])
            library = ctypes.CDLL(str(dll))
            result = library.test()
            ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(library._handle))
            if result:
                raise AssertionError('Actual sysctl USB consumer failed: ' + str(result))
        else:
            path.write_text(consumer + '\nint main(){return controls();}\n')
            exe = Path(directory) / 'sysctl-usb-test'
            run([*cxx, *flags, '-fhosted', path, '-o', exe])
            run([exe])
    return {'actual_writer_reader_arm64': True, 'pid1_only': True, 'eleven_stages_executed': True,
            'bounded8_mib_words': True, 'nested_writer_unstable_reader_refused': True,
            'usb_consumer_modes': 8, 'kernel_abi_qualified': False, 'runtime_verified': False}


def abort_snapshot_controls(cc, target, zig):
    """Execute the actual copied-kcdata writer/reader and escaping USB consumer."""
    patch = (DEVICE / 'patches/xnu-8796/nio-boot-state-observer.patch').read_text()
    section = patch.split('diff --git a/bsd/kern/kern_exit.c', 1)[1]
    lo, hi = section.index('+static uint64_t nio_abort_row'), section.index('\n #define OS_REASON_IFLAG_USER_FAULT')
    actual = '\n'.join(line[1:] for line in section[lo:hi].splitlines() if line.startswith('+'))
    for token in ('copyin(', 'copyout(', 'copyinstr(', 'kalloc', 'lck_', 'thread_resume(',
                  'thread_suspend(', 'vm_map_read', 'psignal_'):
        if token in actual:
            raise AssertionError('Abort diagnostic must only consume original kernel kcdata: ' + token)
    usb = (DEVICE / 'package/UsbDebugCdc.cpp').read_text()
    if ('int nio_abort_snapshot(uint64_t *, unsigned int);' not in usb or
            re.search(r'nio_abort_snapshot[^\n]*weak', usb) or
            'nio_abort_snapshot' in (DEVICE / 'package/LinkStubs.c').read_text()):
        raise AssertionError('Original abort reader must be a strong core import')
    prefix = r'''#include <stdint.h>
#include <stddef.h>
#define EINVAL 22
#define ENOENT 2
#define EBUSY 16
#define FALSE 0
#define KCDATA_BUFFER_BEGIN_OS_REASON 0x53a20900U
#define EXIT_REASON_USER_DESC 0x1002U
#define EXIT_REASON_USER_PAYLOAD 0x1003U
typedef struct process { int pid; } *proc_t;
static int proc_getpid(proc_t p){return p->pid;}
struct item {int valid;uint32_t type,size;const unsigned char *data;};
struct kcbuf {struct item begin,desc,payload;};
typedef const struct item *kcdata_iter_t;
static kcdata_iter_t kcdata_iter(void*p,unsigned n){(void)n;return &((struct kcbuf*)p)->begin;}
static int kcdata_iter_valid(kcdata_iter_t p){return p && p->valid;}
static unsigned kcdata_iter_type(kcdata_iter_t p){return p->type;}
static unsigned kcdata_iter_size(kcdata_iter_t p){return p->size;}
static const void *kcdata_iter_payload(kcdata_iter_t p){return p->data;}
static kcdata_iter_t kcdata_iter_find_type(kcdata_iter_t begin,unsigned type){
 const struct kcbuf*b=(const struct kcbuf*)begin;
 return type==EXIT_REASON_USER_DESC?&b->desc:&b->payload;
}
typedef struct reason {uint64_t osr_flags;void*osr_kcd_buf;unsigned osr_bufsize;} *os_reason_t;
'''
    suffix = r'''
static int controls(void){
 struct process init={1},other={3};uint64_t out[210];for(unsigned i=0;i<210;++i)out[i]=0xface;
 if(nio_abort_snapshot(out+1,208)!=ENOENT || out[0]!=0xface || out[209]!=0xface)return 1;
 nio_record_abort(1,0,0,6,1,0,0);nio_record_abort(1,&other,0,6,1,0,0);
 nio_record_abort(0,&init,0,6,1,0,0);nio_record_abort(3,&init,0,6,1,0,0);
 if(nio_abort_row[0])return 2;
 nio_record_abort(1,&init,0,6,1,99,4);
 if(nio_abort_snapshot(out+1,208) || out[2]!=1 || out[3]!=1 || out[4]!=1 || out[5]!=6 || out[6]!=1 || out[7]!=4 || out[8]!=99 || out[12]!=1)return 3;
 unsigned char text[1200],payload[600];for(unsigned i=0;i<1200;++i)text[i]='a';for(unsigned i=0;i<600;++i)payload[i]=(unsigned char)i;
 const unsigned char msg[]="Library not loaded: /test/missing.dylib";
 struct kcbuf b={{1,KCDATA_BUFFER_BEGIN_OS_REASON,0,0},{1,EXIT_REASON_USER_DESC,sizeof(msg),msg},{1,EXIT_REASON_USER_PAYLOAD,16,payload}};
 struct reason r={0x800,&b,128};
 nio_record_abort(2,&init,&r,6,1,16,4);
 if(nio_abort_snapshot(out+1,208) || out[3]!=2 || out[9]!=0x800 || out[10]!=sizeof(msg)-1 || out[11] || out[12]!=3 || out[13]!=16 || out[14])return 4;
 for(unsigned i=0;i<sizeof(msg)-1;++i)if(((out[17+i/8]>>((i%8)*8))&255)!=msg[i])return 5;
 for(unsigned i=0;i<16;++i)if(((out[145+i/8]>>((i%8)*8))&255)!=i)return 6;
 b.desc.size=1200;b.desc.data=text;b.payload.size=600;
 nio_record_abort(2,&init,&r,6,1,600,0);if(nio_abort_snapshot(out+1,208) || out[10]!=1023 || out[11]!=1 || out[13]!=512 || out[14]!=1)return 7;
 text[1023]=0;nio_record_abort(2,&init,&r,6,1,600,0);if(nio_abort_snapshot(out+1,208) || out[11])return 8;
 b.desc.valid=0;b.payload.valid=0;nio_record_abort(2,&init,&r,6,1,0,0);
 if(nio_abort_snapshot(out+1,208) || out[10] || out[13] || out[17] || out[145])return 9;
 b.begin.type=0;nio_record_abort(2,&init,&r,6,1,0,0);if(nio_abort_snapshot(out+1,208) || out[12]!=2)return 10;
 b.begin.type=KCDATA_BUFFER_BEGIN_OS_REASON;b.begin.valid=0;nio_record_abort(2,&init,&r,6,1,0,0);if(nio_abort_snapshot(out+1,208) || out[12]!=2)return 11;
 r.osr_bufsize=8193;nio_record_abort(2,&init,&r,6,1,0,0);if(nio_abort_snapshot(out+1,208) || out[12]!=2)return 12;
 r.osr_bufsize=0;r.osr_kcd_buf=0;nio_record_abort(2,&init,&r,6,1,0,0);if(nio_abort_snapshot(out+1,208) || out[12]!=1)return 13;
 nio_abort_row[0]=99;nio_record_abort(2,&init,&r,6,1,0,0);if(nio_abort_row[0]!=99 || nio_abort_snapshot(out+1,208)!=EBUSY)return 14;
 for(unsigned i=0;i<210;++i)out[i]=0xface;
 if(nio_abort_snapshot(0,208)!=EINVAL || nio_abort_snapshot(out+1,207)!=EINVAL || nio_abort_snapshot(out+1,209)!=EINVAL)return 15;
 for(unsigned i=0;i<210;++i)if(out[i]!=0xface)return 16;
 return 0;
}
'''
    def execute(text, stem, compiler, flags, cpp=False):
        with tempfile.TemporaryDirectory() as td:
            path, obj = Path(td) / (stem + ('.cpp' if cpp else '.c')), Path(td) / (stem + '.o')
            path.write_text(text + '\n__attribute__((used)) int test(void){return controls();}\n')
            run([*compiler, *target, *flags, '-c', path, '-o', obj]); check_arm64(obj)
            if sys.platform == 'win32':
                path.write_text(text + ('\nextern "C" ' if cpp else '\n') + '__declspec(dllexport) int test(void){return controls();}\n')
                dll = Path(td) / (stem + '.dll')
                run([*compiler, '-target', 'x86_64-windows-gnu', *flags, '-c', path, '-o', obj])
                run([str(zig), 'lld-link', '/dll', '/noentry', '/nodefaultlib', '/machine:x64', '/out:' + str(dll), obj])
                library = ctypes.CDLL(str(dll)); result = library.test()
                ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(library._handle))
                if result: raise AssertionError(stem + ' actual-source control failed: ' + str(result))
            else:
                path.write_text(text + '\nint main(void){return controls();}\n')
                exe = Path(td) / stem; run([*compiler, *flags, '-fhosted', path, '-o', exe]); run([exe])
    execute(prefix + actual + suffix, 'abort-core', cc,
            ['-O2', '-ffreestanding', '-fno-stack-protector', '-fno-sanitize=all', '-std=gnu11', '-Werror'])
    lo = usb.index('    } else if (strEq(raw, "abort.state"))')
    hi = usb.index('    } else if (strEq(raw, "sysctl.state"))', lo)
    consumer = r'''#include <stdint.h>
#include <stddef.h>
static unsigned mode,calls,allocated,frees;static uint64_t storage[208];static char output[8192];static unsigned used;
static bool strEq(const char*a,const char*b){while(*a && *a==*b){++a;++b;}return *a==*b;}
static void *IOMallocZero(size_t n){++allocated;if(mode==10)return nullptr;if(n!=sizeof(storage))return nullptr;for(auto&x:storage)x=0;return storage;}
static void IOFree(void*p,size_t n){if(p==storage && n==sizeof(storage))++frees;}
struct Reply{void writeStr(const char*p){while(*p && used+1<sizeof(output))output[used++]=*p++;output[used]=0;}};struct Session{Reply reply;};
__attribute__((format(printf,3,4))) static int snprintf(char*out,size_t n,const char*fmt,...){
 if(!n)return 0;out[0]=0;
 bool escape=strEq(fmt,"\\x%02x"),hex=strEq(fmt,"%02x");
 if(escape || hex){__builtin_va_list ap;__builtin_va_start(ap,fmt);unsigned v=__builtin_va_arg(ap,unsigned);__builtin_va_end(ap);const char*digits="0123456789abcdef";unsigned k=0;if(escape && n>2){out[k++]=92;out[k++]='x';}if(k+2<n){out[k++]=digits[(v>>4)&15];out[k++]=digits[v&15];out[k]=0;}}
 return 0;
}
extern "C" int nio_abort_snapshot(uint64_t*r,unsigned n){++calls;if(n!=208)return 22;if(mode==1)return 16;r[0]=mode==2?3:mode==3?0:2;r[1]=mode==4?2:1;r[2]=mode==5?3:2;r[3]=mode==6?2:1;r[9]=mode==7?1024:3;r[11]=mode==8?4:3;r[12]=mode==9?513:1;r[16]='A'|(uint64_t(10)<<8)|(uint64_t(92)<<16);r[144]=255;return 0;}
static void command(Session&s,const char*raw){char buf[512];if(false){
''' + usb[lo:hi] + r'''} }
static bool contains(const char*s){for(unsigned i=0;i<used;++i){unsigned j=0;while(s[j] && output[i+j] && s[j]==output[i+j])++j;if(!s[j])return true;}return false;}
static int controls(){Session s;for(mode=0;mode<11;++mode){calls=allocated=frees=used=0;output[0]=0;command(s,"abort.state");if(allocated!=1 || calls!=(mode==10?0U:1U) || frees!=(mode==10?0U:1U))return 20+mode;if(mode==0){if(!contains("ABORT_DESC: A\\x0a\\x5c") || !contains("ABORT_PAYLOAD: ff"))return 40;}else if(contains("ABORT_DESC:"))return 50+mode;}return 0;}
'''
    cxx = [*cc[:-1], 'c++'] if cc[-1] in ('cc', 'clang') else [*cc]
    execute(consumer, 'abort-usb', cxx,
            ['-O2', '-ffreestanding', '-fno-stack-protector', '-fno-sanitize=all', '-std=c++17', '-Werror', '-Wformat'], cpp=True)
    return {'actual_core_arm64_and_host_executed': True, 'core_controls': 16,
            'usb_consumer_modes': 11, 'desc_cap': 1023, 'payload_cap': 512,
            'only_original_kernel_copied_bytes': True, 'controls_escaped': True,
            'original_abort_signal_preserved': True, 'runtime_verified': False}


def exit_snapshot_controls(cc, target, zig):
    """Execute production exit writer/reader and the exact USB parser block."""
    patch = (DEVICE / 'patches/xnu-8796/nio-boot-state-observer.patch').read_text()
    section = patch.split('diff --git a/bsd/kern/kern_exit.c', 1)[1]
    lo, hi = section.index('+static uint64_t nio_exit_rows'), section.index('+/* Named desktop failures:')
    actual = '\n'.join(line[1:] for line in section[lo:hi].splitlines() if line.startswith('+'))
    for token in ('copyin(', 'copyout(', 'copyinstr(', 'kalloc', 'lck_', 'task_hold', 'task_suspend',
                  'thread_resume(', 'thread_suspend(', 'vm_map_read', 'psignal_', 'panic('):
        if token in actual:
            raise AssertionError('Exit observation must not change original behavior: ' + token)
    usb = (DEVICE / 'package/UsbDebugCdc.cpp').read_text()
    if ('int nio_exit_snapshot(uint64_t *, unsigned int);' not in usb or
            re.search(r'nio_exit_snapshot[^\n]*weak', usb) or
            'nio_exit_snapshot' in (DEVICE / 'package/LinkStubs.c').read_text()):
        raise AssertionError('Exit snapshot must be a strong kern_exit provider')
    prefix = r'''#include <stdint.h>
#include <stddef.h>
#define EINVAL 22
#define FALSE 0
struct reason {uint32_t osr_namespace;uint64_t osr_code,osr_flags;};typedef struct reason *os_reason_t;
struct process {int pid,p_ppid;char p_stat;unsigned p_flag,p_lflag,p_crash_behavior;void*exit_thread;int p_xstat;char p_name[32];};typedef struct process *proc_t;
static int proc_getpid(proc_t p){return p->pid;}
static char self;static uint64_t tick;
static void *current_thread(void){return &self;}
static uint64_t thread_tid(void*p){(void)p;return 263;}
static uint64_t mach_absolute_time(void){return ++tick;}
'''
    suffix = r'''
static int controls(void){
 uint64_t out[202];for(unsigned i=0;i<202;++i)out[i]=0xface;
 if(nio_exit_snapshot(out+1,200) || out[1]!=1 || out[2]!=8 || out[3] || out[4] || out[0]!=0xface || out[201]!=0xface)return 1;
 struct process child={17,1,2,0x11,0x22,3,&self,0x1e00,"tzinit"};
 struct process init={1,0,2,0,0,0,0,0,"launchd"};struct process foreign={18,2,2,0,0,0,0,0,"foreign"};
 nio_record_exit(1,0,0,0,0);nio_record_exit(0,&child,0,0,0);nio_record_exit(20,&child,0,0,0);nio_record_exit(1,&foreign,0,0,0);
 child.pid=2049;nio_record_exit(1,&child,0,0,0);child.pid=0;nio_record_exit(1,&child,0,0,0);child.pid=17;
 if(nio_exit_snapshot(out+1,200) || out[3])return 2;
 struct reason reason={6,0x123456789ULL,0x800};
 for(unsigned stage=1;stage<=19;++stage){
  nio_record_exit(stage,&child,0x1e00,-16,&reason);
  if(nio_exit_snapshot(out+1,200))return 3;uint64_t*r=out+1+8+24;
  if(out[3]!=1 || out[4] || r[0]!=(uint64_t)stage*2 || r[1]!=1 || r[2]!=stage || r[3]!=17 || r[4]!=1 || r[5]!=263 || r[6]!=0x1e00 || r[7]!=2 || r[8]!=0x11 || r[9]!=0x22 || r[10]!=3 || r[11]!=stage || (int64_t)r[12]!=-16 || r[13]!=6 || r[14]!=0x123456789ULL || r[15]!=0x800 || r[16]!=1 || r[17]!=0x1e00 || r[20]!=0x74696e697a74ULL)return 4;
 }
 for(unsigned i=0;i<32;++i)child.p_name[i]='Z';nio_record_exit(6,&child,0,0,0);if(nio_exit_snapshot(out+1,200))return 5;
 uint64_t*r=out+1+8+24;if(r[23]!=0x005a5a5a5a5a5a5aULL || r[13] || r[14] || r[15])return 6;
 uint64_t before=nio_exit_rows[1][0];nio_exit_rows[1][0]=before+1;nio_record_exit(7,&child,0,0,0);
 if(nio_exit_rows[1][0]!=before+1 || nio_exit_snapshot(out+1,200) || out[3] || out[4]!=1)return 7;
 for(unsigned i=0;i<24;++i)if(out[1+8+24+i])return 8;
 nio_exit_rows[1][0]=before;child.pid=25;nio_record_exit(1,&child,0,0,0);if(nio_exit_snapshot(out+1,200) || out[1+8+24+3]!=25 || out[3]!=1)return 9;
 nio_record_exit(1,&init,0,0,0);if(nio_exit_snapshot(out+1,200) || out[1+8+24+3]!=1)return 10;
 for(unsigned i=0;i<8;++i){child.pid=(int)i+16;nio_record_exit(1,&child,0,0,0);}
 if(nio_exit_snapshot(out+1,200) || out[3]!=8 || out[4])return 11;
 for(unsigned i=0;i<202;++i)out[i]=0xface;
 if(nio_exit_snapshot(0,200)!=EINVAL || nio_exit_snapshot(out+1,199)!=EINVAL || nio_exit_snapshot(out+1,201)!=EINVAL)return 12;
 for(unsigned i=0;i<202;++i)if(out[i]!=0xface)return 13;
 return 0;
}
'''
    def execute(text, stem, compiler, flags, cpp=False):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td);src=p/(stem+('.cpp' if cpp else '.c'));obj=p/(stem+'.o')
            src.write_text(text+'\n__attribute__((used)) int test(void){return controls();}\n')
            run([*compiler,*target,*flags,'-c',src,'-o',obj]);check_arm64(obj)
            if sys.platform=='win32':
                dll=p/(stem+'.dll');src.write_text(text+('\nextern "C" ' if cpp else '\n')+'__declspec(dllexport) int test(void){return controls();}\n')
                run([*compiler,'-target','x86_64-windows-gnu',*flags,'-c',src,'-o',obj])
                run([str(zig),'lld-link','/dll','/noentry','/nodefaultlib','/machine:x64','/out:'+str(dll),obj])
                lib=ctypes.CDLL(str(dll));value=lib.test();ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(lib._handle))
                if value:raise AssertionError(stem+' actual-source failed: '+str(value))
            else:
                exe=p/stem;src.write_text(text+'\nint main(void){return controls();}\n')
                run([*compiler,*flags,'-fhosted',src,'-o',exe]);run([exe])
    flags=['-O2','-ffreestanding','-fno-stack-protector','-fno-sanitize=all','-Werror']
    execute(prefix+actual+suffix,'exit-core',cc,[*flags,'-std=gnu11'])
    lo=usb.index('    } else if (strEq(raw, "exit.state"))')
    hi=usb.index('    } else if (strEq(raw, "desktop.exit"))',lo)
    consumer = r'''#include <stdint.h>
#include <stddef.h>
static unsigned mode,calls,allocated,frees,rows,maps;static uint64_t storage[200];
static bool strEq(const char*a,const char*b){while(*a && *a==*b){++a;++b;}return *a==*b;}
static void *IOMallocZero(size_t n){++allocated;if(mode==11)return nullptr;if(n!=sizeof(storage))return nullptr;for(auto&v:storage)v=0;return storage;}
static void IOFree(void*p,size_t n){if(p==storage && n==sizeof(storage))++frees;}
struct Reply{void writeStr(const char*p){if(strEq(p,"[usb] EXITMAP: 1=exit-enter 2/3=transaction 4/5=signal-lock 6/7=prepare 8/9=critical 10/11=coredump 12/13=sync 14/15=perf 16=prepare-return 17/18=task-terminate 19=proc-exit\r\n"))++maps;}};struct Session{Reply reply;};
__attribute__((format(printf,3,4))) static int snprintf(char*out,size_t n,const char*fmt,...){if(n)*out=0;if(fmt[6]=='E' && fmt[10]=='R')++rows;return 0;}
extern "C" int nio_exit_snapshot(uint64_t*r,unsigned n){++calls;if(n!=200)return 22;if(mode==1)return 16;r[0]=mode==2?2:1;r[1]=mode==3?7:8;r[2]=mode==12?0:1;r[3]=mode==13?8:0;auto*p=r+8+24;p[0]=mode==4?3:2;p[1]=1;p[2]=mode==5?20:10;p[3]=mode==6?2049:mode==7?18:17;p[4]=mode==8?2:1;p[20]='t';if(mode==9)p[1]=2;if(mode==10)r[2]=9;return 0;}
static void command(Session&s,const char*raw){char buf[512];if(false){
''' + usb[lo:hi] + r'''} }
static int controls(){Session s;for(mode=0;mode<14;++mode){calls=allocated=frees=rows=maps=0;command(s,"exit.state");if(allocated!=1 || calls!=(mode==11?0U:1U) || frees!=(mode==11?0U:1U))return 20+mode;if(rows!=(mode==0?1U:0U) || maps!=(mode==0?1U:0U))return 40+mode;}return 0;}
'''
    cxx=[*cc[:-1],'c++'] if cc[-1] in ('cc','clang') else [*cc]
    execute(consumer,'exit-usb',cxx,[*flags,'-std=c++17','-Wformat'],cpp=True)
    return {'actual_core_arm64_and_host_executed':True,'all19_stages':True,'core_controls':13,
            'actual_usb_modes':14,'slots':8,'words_per_slot':24,'collision_overwrite_explicit':True,
            'nested_writer_busy_refused':True,'original_exit_behavior_preserved':True,'runtime_verified':False}


def cache_usb_controls(cc, target, zig):
    """Compile and execute the exact new read-only SystemOS command block."""
    usb = (DEVICE / 'package/UsbDebugCdc.cpp').read_text()
    lo = usb.index('    } else if (strEq(raw, "cache.state"))')
    hi = usb.index('    } else if (strEq(raw, "ramdata.state"))', lo)
    if ('int nio_cache_snapshot(uint64_t *, unsigned int);' not in usb or
            re.search(r'nio_cache_snapshot[^\n]*weak', usb) or
            'nio_cache_snapshot' in (DEVICE / 'package/LinkStubs.c').read_text()):
        raise AssertionError('Cache diagnostics must be strong original-core imports')
    text = r'''#include <stdint.h>
#include <stddef.h>
static unsigned mode,calls,rows;
static bool strEq(const char*a,const char*b){while(*a && *a==*b){++a;++b;}return *a==*b;}
struct Reply{void writeStr(const char*){}};struct Session{Reply reply;};
__attribute__((format(printf,3,4))) static int snprintf(char*out,size_t n,const char*fmt,...){if(n)*out=0;if(!strEq(fmt,"[usb] CACHE: rc=%d unavailable\r\n"))++rows;return 0;}
extern "C" int nio_cache_snapshot(uint64_t*out,unsigned n){++calls;if(n!=24)return 22;if(mode==1)return 16;out[0]=mode==2?0:mode==3?2:1;return 0;}
static void command(Session&s,const char*raw){char buf[512];if(false){
''' + usb[lo:hi] + r'''} }
static int controls(){Session s;for(mode=0;mode<4;++mode){calls=rows=0;command(s,"cache.state");if(calls!=1 || rows!=(mode==0?1U:0U))return 10+mode;}return 0;}
'''
    cxx = [*cc[:-1], 'c++'] if cc[-1] in ('cc', 'clang') else [*cc]
    flags = ['-O2', '-ffreestanding', '-fno-stack-protector', '-fno-sanitize=all', '-std=c++17', '-Werror', '-Wformat']
    with tempfile.TemporaryDirectory() as td:
        p=Path(td);src=p/'cache-usb.cpp';obj=p/'cache-usb.o'
        src.write_text(text+'\n__attribute__((used)) int test(){return controls();}\n')
        run([*cxx,*target,*flags,'-c',src,'-o',obj]);check_arm64(obj)
        if sys.platform=='win32':
            dll=p/'cache-usb.dll';src.write_text(text+'\nextern "C" __declspec(dllexport) int test(){return controls();}\n')
            run([*cxx,'-target','x86_64-windows-gnu',*flags,'-c',src,'-o',obj])
            run([str(zig),'lld-link','/dll','/noentry','/nodefaultlib','/machine:x64','/out:'+str(dll),obj])
            lib=ctypes.CDLL(str(dll));value=lib.test();ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(lib._handle))
            if value:raise AssertionError('Actual cache USB consumer failed: '+str(value))
        else:
            exe=p/'cache-usb';src.write_text(text+'\nint main(){return controls();}\n')
            run([*cxx,*flags,'-fhosted',src,'-o',exe]);run([exe])
    return {'actual_cache_usb_modes':4,'strong_original_core_import':True,'sample_racy_explicit':True,'runtime_verified':False}


def ramdata_usb_controls(cc, target, zig):
    """Compile/execute the exact bounded Data reader command, no fake counters."""
    usb=(DEVICE/'package/UsbDebugCdc.cpp').read_text()
    a=usb.index('    } else if (strEq(raw, "ramdata.state"))');b=usb.index('    } else if (strEq(raw, "aes.state"))',a)
    text=r'''#include <stdint.h>
#include <stddef.h>
static unsigned mode,calls,rows;
extern "C" {volatile uint32_t native_ram_block_ready=1,native_ram_block_sparse=1,native_ram_volatile_only=1;volatile uint64_t native_ram_block_reads=3,native_ram_block_writes=4,native_ram_block_failures=0,native_ram_block_resident_bytes=4096;}
static bool strEq(const char*a,const char*b){while(*a && *a==*b){++a;++b;}return *a==*b;}
struct Reply{void writeStr(const char*){}};struct Session{Reply reply;};
__attribute__((format(printf,3,4))) static int snprintf(char*out,size_t n,const char*fmt,...){if(n)*out=0;if(fmt[15]=='p')++rows;return 0;}
extern "C" int nio_data_snapshot(uint64_t*r,unsigned n){++calls;if(n!=16)return 22;if(mode==1)return 16;r[0]=mode==2?0:mode==3?2:1;return 0;}
static void command(Session&s,const char*raw){char buf[512];if(false){
'''+usb[a:b]+r'''} }
static int controls(){Session s;for(mode=0;mode<4;++mode){calls=rows=0;command(s,"ramdata.state");if(calls!=1 || rows!=(mode==0?1U:0U))return 10+mode;}return 0;}
'''
    cxx=[*cc[:-1],'c++'] if cc[-1] in ('cc','clang') else [*cc]
    flags=['-O2','-ffreestanding','-fno-stack-protector','-fno-sanitize=all','-std=c++17','-Werror','-Wformat']
    with tempfile.TemporaryDirectory() as td:
        p=Path(td);src=p/'ramdata.cpp';obj=p/'ramdata.o';src.write_text(text+'\n__attribute__((used)) int test(){return controls();}\n')
        run([*cxx,*target,*flags,'-c',src,'-o',obj]);check_arm64(obj)
        if sys.platform=='win32':
            dll=p/'ramdata.dll';src.write_text(text+'\nextern "C" __declspec(dllexport) int test(){return controls();}\n')
            run([*cxx,'-target','x86_64-windows-gnu',*flags,'-c',src,'-o',obj]);run([str(zig),'lld-link','/dll','/noentry','/nodefaultlib','/machine:x64','/out:'+str(dll),obj])
            lib=ctypes.CDLL(str(dll));v=lib.test();ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(lib._handle))
            if v:raise AssertionError('Actual Data USB consumer failed: '+str(v))
        else:
            exe=p/'test';src.write_text(text+'\nint main(){return controls();}\n');run([*cxx,*flags,'-fhosted',src,'-o',exe]);run([exe])
    return {'actual_RAM_Data_USB_modes':4,'counter_values_from_real_provider':True,'runtime_verified':False}


def desktop_exit_controls(cc, target, zig):
    """Execute the actual named-service kernel writer and bounded USB consumer."""
    patch = (DEVICE / 'patches/xnu-8796/nio-boot-state-observer.patch').read_text()
    lo, hi = patch.index('+static uint64_t nio_desktop_exit_rows'), patch.index('+/* PID1 abort diagnostics:')
    actual = '\n'.join(line[1:] for line in patch[lo:hi].splitlines() if line.startswith('+'))
    for token in ('copyin(', 'copyout(', 'copyinstr(', 'kalloc', 'lck_', 'task_hold', 'task_suspend',
                  'thread_suspend(', 'thread_resume(', 'psignal_', 'vm_map_read', 'panic('):
        if token in actual:
            raise AssertionError('Desktop exit observation changed behavior: ' + token)
    usb = (DEVICE / 'package/UsbDebugCdc.cpp').read_text()
    if ('int nio_desktop_exit_snapshot(unsigned int, uint64_t *, unsigned int);' not in usb or
            re.search(r'nio_desktop_exit_snapshot[^\n]*weak', usb) or
            'nio_desktop_exit_snapshot' in (DEVICE / 'package/LinkStubs.c').read_text()):
        raise AssertionError('Desktop exit context requires the real strong kern_exit.o provider')
    prefix = r'''#include <stdint.h>
#include <stddef.h>
#define EINVAL 22
#define ENOENT 2
#define EBUSY 16
#define FALSE 0
#define KCDATA_BUFFER_BEGIN_OS_REASON 0x53a20900U
#define EXIT_REASON_USER_DESC 0x1002U
typedef struct {unsigned valid;uint64_t pc,lr,sp,fp,cpsr,x[17];} arm_saved_state_t;
struct process {int pid,p_ppid;uint64_t unique;char p_name[32];};typedef struct process*proc_t;
static proc_t active_process;
struct thread;typedef struct thread*thread_t;
static char active_thread_token;
static arm_saved_state_t*active_saved;
static unsigned saved_reads;
static int proc_getpid(proc_t p){return p->pid;}
static uint64_t proc_uniqueid(proc_t p){return p->unique;}
static proc_t current_proc(void){return active_process;}
static thread_t current_thread(void){return (thread_t)&active_thread_token;}
static arm_saved_state_t*get_user_regs(thread_t thread){if(thread!=current_thread())return 0;++saved_reads;return active_saved;}
static uint64_t thread_tid(thread_t p){(void)p;return 1309;}
static uint64_t mach_absolute_time(void){return 2829395940ULL;}
#define is_saved_state64(p) ((p)->valid)
#define get_saved_state_pc(p) ((p)->pc)
#define get_saved_state_lr(p) ((p)->lr)
#define get_saved_state_sp(p) ((p)->sp)
#define get_saved_state_fp(p) ((p)->fp)
#define get_saved_state_cpsr(p) ((p)->cpsr)
#define get_saved_state_reg(p,i) ((p)->x[i])
struct item {unsigned valid,type,size;const unsigned char*data;};struct kcbuf {struct item begin,desc;};
typedef const struct item*kcdata_iter_t;
static kcdata_iter_t kcdata_iter(void*p,unsigned n){(void)n;return &((struct kcbuf*)p)->begin;}
static int kcdata_iter_valid(kcdata_iter_t p){return p && p->valid;}
static unsigned kcdata_iter_type(kcdata_iter_t p){return p->type;}
static unsigned kcdata_iter_size(kcdata_iter_t p){return p->size;}
static const void*kcdata_iter_payload(kcdata_iter_t p){return p->data;}
static kcdata_iter_t kcdata_iter_find_type(kcdata_iter_t p,unsigned t){(void)t;return &((const struct kcbuf*)p)->desc;}
struct reason {uint32_t osr_namespace;uint64_t osr_code,osr_flags;void*osr_kcd_buf;unsigned osr_bufsize;};typedef struct reason*os_reason_t;
'''
    suffix = r'''
static int controls(void){
 uint64_t out[130];for(unsigned i=0;i<130;++i)out[i]=0xface;
 if(nio_desktop_exit_snapshot(0,out+1,128)!=ENOENT || out[0]!=0xface || out[129]!=0xface)return 1;
 struct process spring={183,1,123,"SpringBoard"},other={17,1,124,"Other"};active_process=&spring;
 nio_record_desktop_exit(0,0,0);nio_record_desktop_exit(&other,0,0);
 other.pid=0;nio_record_desktop_exit(&other,0,0);other=spring;other.p_ppid=2;nio_record_desktop_exit(&other,0,0);
 if(nio_desktop_exit_rows[0][0])return 2;
 arm_saved_state_t regs={0};regs.valid=1;regs.pc=0x1d9001000;regs.lr=0x1e9003000;regs.sp=0x16f100000;regs.fp=regs.sp+32;regs.cpsr=0x60000000;regs.x[16]=0xabc;
 for(unsigned i=0;i<4;++i)regs.x[i]=100+i;active_saved=&regs;
 const unsigned char text[]="actual framework failed\n\\end";
 struct kcbuf b={{1,KCDATA_BUFFER_BEGIN_OS_REASON,0,0},{1,EXIT_REASON_USER_DESC,sizeof(text),text}};
 struct reason reason={25,5,0x246,&b,128};
 nio_record_desktop_exit(&spring,5,&reason);
 if(nio_desktop_exit_snapshot(0,out+1,128))return 3;uint64_t*r=out+1;
 if(r[0]!=2 || r[1]!=1 || r[2] || r[3]!=183 || r[4]!=1 || r[5]!=123 || r[6]!=1309 || r[7]!=5 || r[8]!=25 || r[9]!=5 || r[10]!=0x246 || r[11]!=2829395940ULL || r[12]!=1 || r[13]!=regs.pc || r[14]!=regs.lr || r[15]!=regs.sp || r[16]!=regs.fp || r[17]!=regs.cpsr || r[18]!=0xabc || r[19]!=100 || r[20]!=101 || r[21]!=102 || r[22]!=103 || r[23]!=3 || r[24]!=sizeof(text)-1 || r[25] || r[26]!=128 || r[27]!=1)return 4;
 for(unsigned i=0;i<sizeof(text)-1;++i)if(((r[32+i/8]>>((i%8)*8))&255)!=text[i])return 5;
 spring.pid=2183;spring.unique=999;nio_record_desktop_exit(&spring,5,0);
 if(nio_desktop_exit_snapshot(0,out+1,128) || r[3]!=2183 || r[5]!=999 || r[8] || r[24] || r[32])return 6;
 unsigned own_reads=saved_reads;active_process=&other;nio_record_desktop_exit(&spring,5,0);
 if(nio_desktop_exit_snapshot(0,out+1,128) || r[12] || r[13] || r[27] || saved_reads!=own_reads)return 7;
 active_process=&spring;active_saved=0;nio_record_desktop_exit(&spring,5,0);
 if(nio_desktop_exit_snapshot(0,out+1,128) || r[12] || r[13] || r[27]!=1 || saved_reads!=own_reads+1)return 8;
 active_saved=&regs;regs.valid=0;nio_record_desktop_exit(&spring,5,0);
 if(nio_desktop_exit_snapshot(0,out+1,128) || r[12])return 9;regs.valid=1;
 unsigned char longtext[600];for(unsigned i=0;i<600;++i)longtext[i]='a';b.desc.data=longtext;b.desc.size=600;
 nio_record_desktop_exit(&spring,5,&reason);if(nio_desktop_exit_snapshot(0,out+1,128) || r[24]!=511 || r[25]!=1)return 10;
 longtext[511]=0;nio_record_desktop_exit(&spring,5,&reason);if(nio_desktop_exit_snapshot(0,out+1,128) || r[25])return 11;
 b.desc.valid=0;nio_record_desktop_exit(&spring,5,&reason);if(nio_desktop_exit_snapshot(0,out+1,128) || r[24] || r[32] || r[23]!=3)return 12;
 b.begin.valid=0;nio_record_desktop_exit(&spring,5,&reason);if(nio_desktop_exit_snapshot(0,out+1,128) || r[23]!=2)return 13;
 reason.osr_bufsize=8193;nio_record_desktop_exit(&spring,5,&reason);if(nio_desktop_exit_snapshot(0,out+1,128) || r[23]!=2)return 14;
 reason.osr_bufsize=0;nio_record_desktop_exit(&spring,5,&reason);if(nio_desktop_exit_snapshot(0,out+1,128) || r[23]!=1)return 15;
 static const char*names[8]={"SpringBoard","backboardd","lsd","securityd","mobileassetd","tccd","keybagd","tzinit"};
 for(unsigned slot=0;slot<8;++slot){for(unsigned i=0;i<32;++i)spring.p_name[i]=0;unsigned k=0;while(names[slot][k]){spring.p_name[k]=names[slot][k];++k;}nio_record_desktop_exit(&spring,5,0);if(nio_desktop_exit_snapshot(slot,out+1,128) || r[2]!=slot || r[3]!=2183)return 16;}
 for(unsigned i=0;i<32;++i)spring.p_name[i]='Z';if(nio_desktop_exit_slot(&spring)!=-1)return 17;
 for(unsigned i=0;i<32;++i)spring.p_name[i]=0;for(unsigned i=0;names[0][i];++i)spring.p_name[i]=names[0][i];
 uint64_t before=nio_desktop_exit_rows[0][0],old_pid=nio_desktop_exit_rows[0][3];nio_desktop_exit_rows[0][0]=before+1;
 spring.pid=999;nio_record_desktop_exit(&spring,6,0);
 if(nio_desktop_exit_rows[0][0]!=before+1 || nio_desktop_exit_rows[0][3]!=old_pid || nio_desktop_exit_snapshot(0,out+1,128)!=EBUSY)return 18;
 nio_desktop_exit_rows[0][0]=before;
 for(unsigned i=0;i<130;++i)out[i]=0xface;
 if(nio_desktop_exit_snapshot(8,out+1,128)!=EINVAL || nio_desktop_exit_snapshot(0,0,128)!=EINVAL || nio_desktop_exit_snapshot(0,out+1,127)!=EINVAL || nio_desktop_exit_snapshot(0,out+1,129)!=EINVAL)return 19;
 for(unsigned i=0;i<130;++i)if(out[i]!=0xface)return 20;
 return 0;
}
'''
    def execute(text, stem, compiler, flags, cpp=False):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td);src=root/(stem+('.cpp' if cpp else '.c'));obj=root/(stem+'.o')
            src.write_text(text+'\n__attribute__((used)) int test(void){return controls();}\n')
            run([*compiler,*target,*flags,'-c',src,'-o',obj]);check_arm64(obj)
            if sys.platform=='win32':
                dll=root/(stem+'.dll');src.write_text(text+('\nextern "C" ' if cpp else '\n')+'__declspec(dllexport) int test(void){return controls();}\n')
                run([*compiler,'-target','x86_64-windows-gnu',*flags,'-c',src,'-o',obj])
                run([str(zig),'lld-link','/dll','/noentry','/nodefaultlib','/machine:x64','/out:'+str(dll),obj])
                lib=ctypes.CDLL(str(dll));value=lib.test();ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(lib._handle))
                if value:raise AssertionError(stem+' actual-source control failed: '+str(value))
            else:
                exe=root/stem;src.write_text(text+'\nint main(void){return controls();}\n')
                run([*compiler,*flags,'-fhosted',src,'-o',exe]);run([exe])
    flags=['-O2','-ffreestanding','-fno-stack-protector','-fno-sanitize=all','-Werror']
    execute(prefix+actual+suffix,'desktop-exit-core',cc,[*flags,'-std=gnu11'])
    lo=usb.index('    } else if (strEq(raw, "desktop.exit"))')
    hi=usb.index('    } else if (strEq(raw, "abort.state"))',lo)
    consumer = r'''#include <stdint.h>
#include <stddef.h>
static unsigned mode,calls,allocated,frees,descs;static uint64_t storage[128];static char output[8192];static unsigned used;
static bool strEq(const char*a,const char*b){while(*a && *a==*b){++a;++b;}return *a==*b;}
static void*IOMallocZero(size_t n){++allocated;if(mode==14 || n!=sizeof(storage))return nullptr;return storage;}
static void IOFree(void*p,size_t n){if(p==storage && n==sizeof(storage))++frees;}
struct Reply{void writeStr(const char*p){while(*p && used+1<sizeof(output))output[used++]=*p++;output[used]=0;}};struct Session{Reply reply;};
__attribute__((format(printf,3,4))) static int snprintf(char*out,size_t n,const char*fmt,...){
 if(n)*out=0;if(strEq(fmt,"[usb] DESKDESC: slot=%u name=%s "))++descs;
 if(strEq(fmt,"\\x%02x")){__builtin_va_list ap;__builtin_va_start(ap,fmt);unsigned ch=__builtin_va_arg(ap,unsigned);__builtin_va_end(ap);const char*h="0123456789abcdef";if(n>=5){out[0]=92;out[1]='x';out[2]=h[(ch>>4)&15];out[3]=h[ch&15];out[4]=0;}}
 return 0;
}
extern "C" int nio_desktop_exit_snapshot(unsigned slot,uint64_t*r,unsigned count){
 ++calls;for(unsigned i=0;i<count;++i)r[i]=0;if(count!=128 || slot>=8)return 22;if(slot || mode==1)return 2;
 r[0]=mode==2?3:2;r[1]=mode==3?2:1;r[2]=mode==4?1:0;r[3]=mode==5?0:mode==6?0x80000000ULL:183;r[4]=mode==7?2:1;
 r[12]=mode==8?2:mode==15?1:0;r[23]=mode==9?4:3;r[24]=mode==10?512:3;r[25]=mode==11?2:0;r[27]=mode==12?2:0;
 const char*name=mode==13?"Wrong":"SpringBoard";for(unsigned i=0;name[i];++i)r[28+i/8]|=(uint64_t)(unsigned char)name[i]<<((i%8)*8);
 r[32]='A'|(uint64_t(10)<<8)|(uint64_t(92)<<16);return 0;
}
static void command(Session&s,const char*raw){char buf[512];if(false){
''' + usb[lo:hi] + r'''} }
static bool contains(const char*s){for(unsigned i=0;i<used;++i){unsigned j=0;while(s[j] && output[i+j] && s[j]==output[i+j])++j;if(!s[j])return true;}return false;}
static int controls(){Session s;for(mode=0;mode<16;++mode){calls=allocated=frees=used=descs=0;command(s,"desktop.exit");if(allocated!=1 || calls!=(mode==14?0U:8U) || frees!=(mode==14?0U:1U))return 30+mode;if(mode==0){if(descs!=1 || !contains("A\\x0a\\x5c"))return 50;}else if(descs)return 60+mode;}return 0;}
'''
    cxx=[*cc[:-1],'c++'] if cc[-1] in ('cc','clang') else [*cc]
    execute(consumer,'desktop-exit-usb',cxx,[*flags,'-std=c++17','-Wformat'],cpp=True)
    return {'actual_core_arm64_and_host_executed': True, 'core_controls': 20, 'USB_modes': 16,
            'fixed_named_slots': 8, 'description_cap': 511, 'original_reason_only': True,
            'foreign_task_saved_state_refused': True, 'PID_reuse_uniqueid_retained': True,
            'BSD_thread_layout_opaque': True, 'saved_state_accessor_self_only': True,
            'original_signal_and_exit_unchanged': True, 'runtime_verified': False}


def ioclient_lifecycle_controls(cc, target, zig):
    """Execute the actual fixed ring and no-fault snapshots with API doubles."""
    patch = (DEVICE / 'patches/xnu-8796/nio-boot-state-observer.patch').read_text()
    lo = patch.index('+static uint64_t nio_ioclient_rows')
    hi = patch.index('\n void\n iokit_remove_connect_reference', lo)
    actual = '\n'.join(line[1:] for line in patch[lo:hi].splitlines() if line.startswith('+'))
    for token in ('->', 'IOMalloc', 'IOLock', 'thread_suspend(', 'thread_resume(', '->release(', '->retain('):
        if token in actual:
            raise AssertionError('Connection observer gained unsafe dereference/mutation: ' + token)
    for stage, call in ((1, 'this, selector, 0'), (2, 'this, selector, ret'),
                        (3, 'obj, ~0U, 0'), (4, 'this, ~0U, when')):
        token = 'nio_ioclient_record(' + str(stage) + ', ' + call + ', (uintptr_t)__builtin_return_address(0));'
        if patch.count(token) != 1:
            raise AssertionError('Real call/free boundary missing: ' + token)
    prefix = r'''#include <stdint.h>
#include <stddef.h>
#define EINVAL 22
#define ENOENT 2
#define EBUSY 16
typedef uintptr_t vm_offset_t;
typedef size_t vm_size_t;
static unsigned mode, reads;
static void proc_selfname(char *p,int n) {const char*s=mode==1?"other":mode==2?"SpringBoard":"backboardd";for(int i=0;i<n;++i){p[i]=s[i];if(!s[i])break;}}
static int proc_selfpid() {return 57;}
static void *current_thread() {return (void*)1;}
static uint64_t thread_tid(void *) {return 373;}
static uint64_t mach_absolute_time() {return 123456;}
static int strcmp(const char*a,const char*b) {while(*a && *a==*b){++a;++b;}return (unsigned char)*a-(unsigned char)*b;}
static vm_size_t ml_nofault_copy(vm_offset_t s,vm_offset_t d,vm_size_t n) {++reads;if(mode==3)return 0;for(size_t i=0;i<n;++i)((volatile unsigned char*)d)[i]=((const unsigned char*)s)[i];return n;}
extern "C" {
'''
    suffix = r'''
static uint64_t object[27];
static void reset() {for(unsigned i=0;i<32;++i)for(unsigned j=0;j<24;++j)nio_ioclient_rows[i][j]=0;nio_ioclient_ticket=nio_ioclient_frozen=reads=mode=0;for(unsigned j=0;j<27;++j)object[j]=0x100+j;object[0]=0xfffffff004debde8ULL;object[1]=5;}
static int controls() {
 uint64_t out[26];reset();for(unsigned i=0;i<26;++i)out[i]=0xface;
 if(nio_ioclient_snapshot(0,out+1,24)!=ENOENT)return 1;
 if(nio_ioclient_snapshot(32,out+1,24)!=EINVAL || nio_ioclient_snapshot(0,0,24)!=EINVAL || nio_ioclient_snapshot(0,out+1,23)!=EINVAL || nio_ioclient_snapshot(0,out+1,25)!=EINVAL)return 2;
 for(unsigned i=0;i<26;++i)if(out[i]!=0xface)return 3;
 mode=1;nio_ioclient_record(1,object,6,0,0x111);if(reads || nio_ioclient_ticket)return 4;
 mode=0;nio_ioclient_record(0,object,6,0,0);nio_ioclient_record(5,object,6,0,0);nio_ioclient_record(1,0,6,0,0);nio_ioclient_record(3,object,6,0,0);if(reads || nio_ioclient_ticket)return 5;
 nio_ioclient_record(1,object,6,0,0x111);if(nio_ioclient_snapshot(0,out+1,24) || out[0]!=0xface || out[25]!=0xface)return 6;
 uint64_t*r=out+1;if(r[1]!=1 || r[2]!=1 || r[3]!=1 || r[4]!=57 || r[5]!=373 || r[6]!=(uintptr_t)object || r[7]!=object[0] || r[8]!=5 || r[9]!=6 || r[10] || r[11]!=123456 || r[12]!=216 || r[13]!=0x111)return 7;
 for(unsigned i=0;i<10;++i)if(r[14+i]!=object[17+i])return 8;
 object[1]=4;nio_ioclient_record(2,object,6,-7,0x222);if(nio_ioclient_snapshot(1,out+1,24) || out[9]!=4 || out[11]!=(uint64_t)(int64_t)-7)return 9;
 mode=1;nio_ioclient_record(4,object,~0U,1,0x444);if(nio_ioclient_snapshot(2,out+1,24) || out[4]!=4 || out[14]!=0x444)return 10;
 nio_ioclient_record(3,object,~0U,0,0x333);if(nio_ioclient_snapshot(3,out+1,24) || out[4]!=3)return 11;
 reset();for(unsigned i=0;i<40;++i)nio_ioclient_record(1,object,i,0,0);if(nio_ioclient_snapshot(0,out+1,24) || out[3]!=33 || out[10]!=32)return 12;
 nio_ioclient_rows[0][0]|=1;if(nio_ioclient_snapshot(0,out+1,24)!=EBUSY)return 13;
 reset();nio_ioclient_rows[0][0]=1;nio_ioclient_record(1,object,0,0,0);if(nio_ioclient_rows[0][0]!=1 || nio_ioclient_rows[0][2])return 14;
 reset();nio_ioclient_record(1,object,6,0,0);object[0]=0xfffffff000000000ULL;nio_ioclient_record(2,object,6,0,0);if(!nio_ioclient_frozen)return 15;
 uint64_t ticket=nio_ioclient_ticket;nio_ioclient_record(3,object,0,0,0);if(nio_ioclient_ticket!=ticket)return 16;
 reset();mode=3;nio_ioclient_record(1,object,0,0,0);if(nio_ioclient_snapshot(0,out+1,24) || out[13] || !nio_ioclient_frozen)return 17;
 reset();mode=2;nio_ioclient_record(1,object,0,0,0);if(nio_ioclient_snapshot(0,out+1,24))return 18;
 return 0;
}
'''
    flags = ['-std=c++17', '-O2', '-ffreestanding', '-fno-stack-protector', '-fno-sanitize=all', '-Werror']
    cxx = [*cc[:-1], 'c++'] if cc[-1] in ('cc', 'clang') else list(cc)
    usb = (DEVICE / 'package/UsbDebugCdc.cpp').read_text()
    lo = usb.index('    } else if (strEq(raw, "ioclient.state"))')
    hi = usb.index('    } else if (strEq(raw, "console.state"))', lo)
    consumer = r'''#include <stdint.h>
#include <stddef.h>
static unsigned mode,calls,headers,rows;
static bool strEq(const char*a,const char*b){while(*a && *a==*b){++a;++b;}return *a==*b;}
struct Reply{void writeStr(const char*){}};struct Session{Reply reply;};
__attribute__((format(printf,3,4))) static int snprintf(char*p,size_t n,const char*f,...){if(n)*p=0;if(f[6]=='I' && f[7]=='O' && f[8]=='C'){if(f[9]==':')++rows;else if(f[9]=='H')++headers;}return 0;}
extern "C" int nio_ioclient_snapshot(unsigned slot,uint64_t*r,unsigned n){++calls;if(n!=24 || slot || mode==1)return 2;for(unsigned i=0;i<n;++i)r[i]=0;r[0]=mode==2?3:mode==3?0:2;r[1]=mode==4?2:1;r[2]=mode==5?0:1;r[3]=mode==6?0:mode==7?5:1;r[4]=mode==8?0x80000000ULL:57;r[12]=mode==9?217:216;return 0;}
static void command(Session&s,const char*raw){char buf[512];if(false){
''' + usb[lo:hi] + r'''} }
static int controls(){Session s;for(mode=0;mode<10;++mode){calls=headers=rows=0;command(s,"ioclient.state");if(calls!=32 || rows!=(mode==0?1U:0U) || headers!=(mode==0?1U:0U))return 30+mode;}return 0;}
'''
    with tempfile.TemporaryDirectory() as td:
        directory = Path(td)
        for stem, text in (('ioclient-core', prefix + actual + suffix), ('ioclient-usb', consumer)):
            path, obj = directory / (stem + '.cpp'), directory / (stem + '.o')
            path.write_text(text + '\n__attribute__((used)) int test(){return controls();}\n')
            run([*cxx, *target, *flags, '-Wformat', '-c', path, '-o', obj])
            check_arm64(obj)
            if sys.platform == 'win32':
                path.write_text(text + '\nextern "C" __declspec(dllexport) int lifecycle_test(){return controls();}\n')
                host, dll = directory / (stem + '.obj'), directory / (stem + '.dll')
                run([*cxx, '-target', 'x86_64-windows-gnu', *flags, '-Wformat', '-c', path, '-o', host])
                run([str(zig), 'lld-link', '/dll', '/noentry', '/nodefaultlib', '/machine:x64', '/out:' + str(dll), host])
                lib = ctypes.CDLL(str(dll)); rc = lib.lifecycle_test()
                ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(lib._handle))
                if rc: raise AssertionError(stem + ' control failed: ' + str(rc))
            else:
                path.write_text(text + '\nint main(){return controls();}\n')
                run(['xcrun', '--sdk', 'macosx', 'clang++', '-std=c++17', '-O2', '-Werror', path, '-o', directory / stem])
                run([directory / stem])
    return {'actual_writer_reader_ARM64': True, 'core_controls': 18, 'USB_modes': 10,
            'no_fault_copy_only': True, 'call_return_free_outcomes_unchanged': True, 'runtime_verified': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--zig', type=Path, help='Existing Zig compiler for local Windows checks')
    args = parser.parse_args()
    sdk = None
    if args.zig:
        cc, cxx = [str(args.zig), 'cc'], [str(args.zig), 'c++']
        target = ['-target', 'aarch64-ios']
    else:
        cc, cxx = ['xcrun', 'clang'], ['xcrun', 'clang++']
        sdk = run(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'])
        target = ['-target', 'arm64-apple-ios17.0', '-isysroot', sdk]
    # Execute the real closure parser without running the build recipe.
    recipe = ast.parse((DEVICE / 'scripts/build-usb-debug.py').read_text(encoding='utf-8'))
    functions = [node for node in recipe.body if isinstance(node, ast.FunctionDef)
                 and node.name in ('kernel_definitions', 'kernel_object_definitions', 'warning_probe_recipe')]
    namespace = {'struct': struct, 'Path': Path, 'hashlib': hashlib, 're': re}
    exec(compile(ast.Module(body=functions, type_ignores=[]), '<actual-usb-closure>', 'exec'), namespace)
    warning_controls = warning_recipe_controls(namespace, args.zig, sdk)
    trust_controls = trust_cache_gate_controls(cc, target)
    security_controls = security_provider_controls(cxx, target, args.zig)
    sandbox_controls = sandbox_policy_controls(cc, target, args.zig)
    geometry_controls = native_page_geometry_controls(cc, target, args.zig)
    process_controls = process_snapshot_controls(cc, target, args.zig)
    execution_controls = execution_snapshot_controls(cc, target, args.zig)
    sysctl_controls = sysctl_snapshot_controls(cc, target, args.zig)
    abort_controls = abort_snapshot_controls(cc, target, args.zig)
    exit_controls = exit_snapshot_controls(cc, target, args.zig)
    desktop_controls = desktop_exit_controls(cc, target, args.zig)
    ioclient_controls = ioclient_lifecycle_controls(cc, target, args.zig)
    cache_controls = cache_usb_controls(cc, target, args.zig)
    ramdata_controls = ramdata_usb_controls(cc, target, args.zig)
    records = [('_external', 0x0f), ('_private', 0x1e), ('_static', 0x0e),
               ('_debug', 0x24), ('_missing', 0x01)]
    strings = bytearray(b'\0')
    entries = bytearray()
    for name, kind in records:
        index = len(strings)
        strings.extend(name.encode() + b'\0')
        entries.extend(struct.pack('<IBBHQ', index, kind, 1, 0, 0x1000))
    fixture = (struct.pack('<8I', 0xfeedfacf, 0x100000c, 0, 2, 1, 24, 0, 0)
               + struct.pack('<6I', 2, 24, 56, len(records), 56 + len(entries), len(strings))
               + entries + strings)
    if namespace['kernel_definitions'](fixture) != {'_external', '_private'}:
        raise AssertionError('Closure must keep N_PEXT but refuse static/debug/undefined symbols')
    # N_UNDF with a nonzero value in a linked executable is not evidence of a
    # usable definition. The new common case is restricted to MH_OBJECT.
    common_fixture = bytearray(fixture)
    struct.pack_into('<Q', common_fixture, 56 + 4 * 16 + 8, 4)
    if namespace['kernel_definitions'](common_fixture) != {'_external', '_private'}:
        raise AssertionError('Common storage was incorrectly accepted from an executable')
    flags = ['-O2', '-Wall', '-Wextra', '-Werror', '-ferror-limit=0']
    cflags = ['-std=gnu11', '-Wstrict-prototypes', *flags]
    package = DEVICE / 'package'
    stubs = (package / 'LinkStubs.c').read_text(encoding='utf-8')
    usb = (package / 'UsbDebugCdc.cpp').read_text(encoding='utf-8')
    patch = (DEVICE / 'patches/xnu-8796/nio-iokit-registry-trace.patch').read_text(encoding='utf-8')
    series = (DEVICE / 'patches/xnu-8796/series').read_text(encoding='utf-8')
    if 'nio-skip-the-armcpu-probe-and-publish-the-cpu-count.patch' in series:
        raise AssertionError('R45 ArmCpu skip must not return to the active series')
    observer = (DEVICE / 'patches/xnu-8796/nio-boot-state-observer.patch').read_text(encoding='utf-8')
    trust_patch = (DEVICE / 'patches/xnu-8796/native-trust-cache-runtime.patch').read_text(encoding='utf-8')
    if ('nio_trust_cache_stage' not in trust_patch or 'nio_trust_cache_stage' not in usb or
            'nio_trust_cache_stage' in stubs or 'TRUSTCACHE: stage=' not in usb):
        raise AssertionError('Trust-cache execution stage must come from real XNU startup, not a stub')
    for symbol in ('nio_security_stage', 'nio_security_img4_version', 'nio_security_amfi_version',
                   'nio_security_owner_mode'):
        if symbol not in trust_patch or symbol not in usb or symbol in stubs:
            raise AssertionError('Security stage/version must have a real XNU provider: ' + symbol)
    for symbol in ('nio_boot_stage', 'nio_boot_startup_phase', 'nio_boot_startup_function',
                   'nio_match_probe_enter', 'nio_match_probe_return',
                   'nio_match_start_enter', 'nio_match_start_return'):
        if symbol not in observer or symbol not in usb or symbol in stubs:
            raise AssertionError('Boot diagnostic must have a real XNU provider, not a stub: ' + symbol)
    if 'boot.state' not in usb or 'build/sheng-ufs/libShengUfs.a' not in (DEVICE / 'scripts/build-usb-debug.py').read_text():
        raise AssertionError('Boot state command or real UFS diagnostic closure missing')
    for token in ('native_owner_root_apple_autherr', 'native_owner_root_decision',
                  'native_owner_root_accepted', 'native_ufs_pin_status',
                  'native_ufs_pin_windows', 'native_ufs_pin_bytes',
                  'trust=local-content-not-apple-seal'):
        if token not in usb:
            raise AssertionError('Real root binding observation lost: ' + token)
    # Compare the real struct bodies, not same-named dummy byte arrays.
    layouts = re.findall(r'struct (nio_(?:metal_\w+|exit_rec)_usb)\s*\{[^}]*\};', usb)
    for name in layouts:
        pattern = r'struct ' + re.escape(name) + r'\s*\{[^}]*\};'
        left, right = re.search(pattern, usb), re.search(pattern, stubs)
        if not right or re.sub(r'\s+', '', left[0]) != re.sub(r'\s+', '', right[0]):
            raise AssertionError('Diagnostic layout mismatch: ' + name)
    # Compile consumer declarations together with the actual definitions. This
    # catches wrong array bounds/types as well as incomplete structs and C23.
    imports = re.findall(r'^extern(?: "C")? ([^\n;]+?) __attribute__\(\(weak_import\)\);', usb, re.M)
    declarations = '\n'.join('extern ' + row + ';' for row in imports)
    reports = re.findall(r'__attribute__\(\(weak\)\) void (\w+_report|native_ufs_progress_text)\(char \*out, size_t size([^)]*)\)', stubs)
    calls = []
    for name, suffix in reports:
        extra = ', true' if 'bool' in suffix else (', 17u' if 'unsigned' in suffix else '')
        calls.append(f'CHECK_REPORT({name}(out, REPORT_CAP{extra}));')
    if len(calls) != 17:
        raise AssertionError('Expected all 17 callable diagnostic fallbacks')
    if not any('nio_buttons_hid_report' in call for call in calls):
        raise AssertionError('Physical button HID diagnostic fallback missing')
    harness = '''#include "LinkStubs.c"
#if __STDC_HOSTED__
#include <string.h>
#else
void *memset(void *, int, size_t);
void *memchr(const void *, int, size_t);
char *strstr(const char *, const char *);
#endif
struct proc;
''' + declarations + '''
#define CHECK_REPORT(call) do { \\
    memset(guard, 0x55, sizeof(guard)); \\
    call; \\
    if (guard[0] != 0x55 || guard[sizeof(guard)-1] != 0x55 || \\
        !strstr(out, "unavailable") || !memchr(out, 0, REPORT_CAP)) return __LINE__; \\
} while (0)
int main(void) {
    enum { REPORT_CAP = 128 };
    char guard[REPORT_CAP + 2];
    char *out = guard + 1;
    ''' + '\n    '.join(calls) + '''
    char tiny[3] = {'A', 'B', 'C'};
    nio_diagnostic_unavailable(tiny + 1, 1);
    if (tiny[0] != 'A' || tiny[1] != 0 || tiny[2] != 'C') return 1;
    nio_diagnostic_unavailable(NULL, 128);
    nio_diagnostic_unavailable(tiny, 0);
    const uint8_t *data = (const uint8_t *)(uintptr_t)1;
    uint64_t bytes = 42;
    if (native_ram_block_gpu_addon(&data, &bytes) || data || bytes) return 2;
    if (native_ufs_store_mode() != 0) return 3;
    if (sizeof(native_gpu_rows) != 34 * 256) return 4;
    return 0;
}
'''
    # Use the actual probe/registration tail, with API mocks only. The hardware
    # worker is never run in this host test and no kernel ABI is claimed.
    tail = usb[usb.index('extern "C" void native_usb_debug_probe(void) {'):]
    startup_harness = '''#include <stdint.h>
#include <stddef.h>
using thread_t = void *;
using kern_return_t = int;
static constexpr int KERN_SUCCESS = 0;
static unsigned enabled, starts, releases, rpmh_votes;
static int thread_rc = -1;
extern "C" { void (*nio_usb_debug_startup)(void) = nullptr; }
static void usbDebugThread(void *, int) {}
static void usbVoteRpmhRailsOnce() { ++rpmh_votes; }
static int PE_parse_boot_argn(const char *, void *out, size_t size) {
    if (size != sizeof(unsigned)) return 0;
    *static_cast<unsigned *>(out) = enabled;
    return 1;
}
static int kernel_thread_start(void (*worker)(void *, int), void *, thread_t *out) {
    if (worker != usbDebugThread) return -2;
    ++starts;
    *out = thread_rc == KERN_SUCCESS ? reinterpret_cast<void *>(uintptr_t(1)) : nullptr;
    return thread_rc;
}
static void thread_deallocate(thread_t thread) { if (thread) ++releases; }
static void IOLog(const char *format, ...) { (void)format; }
''' + tail + '''
int main() {
    if (nio_usb_debug_startup != native_usb_debug_probe) return 1;
    nio_usb_debug_startup();
    if (starts) return 2; // disabled by default
    enabled = 1;
    nio_usb_debug_startup();
    if (starts != 1 || releases) return 3; // real failure, no release
    thread_rc = KERN_SUCCESS;
    nio_usb_debug_startup();
    if (starts != 2 || releases != 1) return 4; // failure is retryable
    nio_usb_debug_startup();
    if (starts != 2 || releases != 1) return 5; // success is idempotent
    if (rpmh_votes != 2) return 6; // each successful probe attempt votes once
    return 0;
}
'''
    if 'nio_usb_debug_startup();' not in patch or '+void (*nio_usb_debug_startup)(void) = NULL;' not in patch:
        raise AssertionError('Independent IOKit startup slot/call missing')
    if patch.index('+\t\tnio_usb_debug_startup();') > patch.index(' \t/* If the bootstrap segment set up a function to record startup'):
        raise AssertionError('USB entry must precede extension loading')
    # Proven J716F condition (old repository d353bbcc, COM4 verified): the
    # probe votes xo/cx/LDO rails synchronously before the worker's 200ms PHY
    # settle. The 8796 port had moved this to the worker, which left DWC3
    # unclocked during early enumeration; require the original ordering.
    call = 'usbVoteRpmhRailsOnce();'
    probe_at = usb.index('extern "C" void native_usb_debug_probe(void) {')
    worker_part = usb[:probe_at]
    if call not in tail:
        raise AssertionError('Startup probe must vote RPMh rails synchronously')
    if call in worker_part:
        raise AssertionError('Worker must not vote RPMh rails twice')
    if usb.count(call) != 1:
        raise AssertionError('RPMh rail vote must happen exactly once')
    build = DEVICE / 'out'
    build.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='usb-preflight-', dir=build) as directory:
        temp = Path(directory)
        # Use actual clang output, not a hand-built symbol-name fixture, for
        # the missing-bootstrap cycle introduced by enabling real owner-root.
        closure = temp / 'closure-objects'
        closure.mkdir()
        provider_source = closure / 'kernel-providers.c'
        provider_source.write_text('int nprocs, initproc, nio_boot_stage;\n'
                                   'int native_owner_root_trust_enabled = 1;\n'
                                   'static int static_only __attribute__((used));\n'
                                   'extern int import_only;\n'
                                   'int read_import(void) { return import_only; }\n', encoding='utf-8')
        provider_obj = closure / 'kernel-providers.o'
        empty = closure / 'empty.c'
        empty.write_text('static int local __attribute__((used));\n', encoding='utf-8')
        for name in ('version.o', 'lastkerneldataconst.o', 'lastkernelconstructor.o', 'nonlto.o'):
            run([*cc, *target, '-ffreestanding', '-c', empty, '-o', closure / name])
        (closure / 'link.filelist').write_text(str(provider_obj.resolve()) + '\n', encoding='utf-8')
        object_refusals = 0
        common_modes = []
        for mode in ('-fcommon', '-fno-common'):
            # Apple clang and Zig disagree on the default. Force both actual
            # object encodings on every host instead of relying on a default.
            run([*cc, *target, '-ffreestanding', mode,
                 '-c', provider_source, '-o', provider_obj])
            object_refusals += object_closure_controls(namespace, closure)
            common_modes.append(mode)
        source = temp / 'fallbacks.c'
        source.write_text(harness, encoding='utf-8')
        startup = temp / 'startup.cpp'
        startup.write_text(startup_harness, encoding='utf-8')
        obj = temp / 'fallbacks.o'
        run([*cc, *target, '-ffreestanding', '-mkernel', *cflags, '-I', package, '-c', source, '-o', obj])
        check_arm64(obj)
        # Compile the exact standalone C file too; this is what run-6 missed.
        run([*cc, *target, '-ffreestanding', '-mkernel', *cflags, '-c', package / 'LinkStubs.c', '-o', obj])
        check_arm64(obj)
        startup_obj = temp / 'startup.o'
        run([*cxx, *target, '-ffreestanding', '-mkernel', '-std=c++17', *flags, '-c', startup, '-o', startup_obj])
        check_arm64(startup_obj)
        for compiler, options, path, name in (
            (cc, cflags, source, 'fallbacks'),
            (cxx, ['-std=c++17', *flags], startup, 'startup'),
        ):
            if sys.platform == 'win32':
                # No dependency on a stale MinGW CRT cache: load a freestanding
                # host DLL and call its exported test. Startup constructors are
                # invoked explicitly because a no-entry DLL has no CRT launcher.
                text = path.read_text(encoding='utf-8')
                if name == 'fallbacks':
                    text = text.replace('#if __STDC_HOSTED__', '#if 0')
                    text += '''
void *memcpy(void *dst, const void *src, size_t n) {
    volatile unsigned char *d = (volatile unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}
void *memset(void *dst, int c, size_t n) {
    volatile unsigned char *p = (volatile unsigned char *)dst;
    for (size_t i = 0; i < n; ++i) p[i] = (unsigned char)c;
    return dst;
}
void *memchr(const void *src, int c, size_t n) {
    const unsigned char *p = (const unsigned char *)src;
    for (size_t i = 0; i < n; ++i) if (p[i] == (unsigned char)c) return (void *)(p + i);
    return NULL;
}
char *strstr(const char *s, const char *needle) {
    for (; *s; ++s) {
        size_t i = 0;
        while (needle[i] && s[i] == needle[i]) ++i;
        if (!needle[i]) return (char *)s;
    }
    return NULL;
}
'''
                    text = text.replace('int main(void) {', '__declspec(dllexport) int usb_test(void) {')
                else:
                    text = text.replace('int main() {', 'extern "C" __declspec(dllexport) int usb_test() {\n    nio_usb_debug_register();')
                path.write_text(text, encoding='utf-8')
                dll = temp / (name + '.dll')
                host_obj = temp / (name + '.obj')
                run([*compiler, '-target', 'x86_64-windows-gnu', '-ffreestanding',
                     '-fno-stack-protector', '-fno-sanitize=all', *options,
                     '-I', package, '-c', path, '-o', host_obj])
                linker = [str(args.zig), 'lld-link'] if args.zig else ['lld-link']
                run([*linker, '/dll', '/noentry', '/nodefaultlib', '/machine:x64',
                     '/out:' + str(dll), host_obj])
                library = ctypes.CDLL(str(dll))
                library.usb_test.restype = ctypes.c_int
                code = library.usb_test()
                ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(library._handle))
                if code:
                    raise AssertionError(name + ' actual-source host test failed: ' + str(code))
            else:
                exe = temp / name
                run([*compiler, *options, '-I', package, path, '-o', exe])
                run([exe])
    print(json.dumps({'passed': True, 'exact_struct_layouts': len(layouts),
                      'consumer_declarations_checked': len(imports), 'report_fallbacks_executed': len(calls),
                      'arm64_objects_compiled': 3, 'startup_failure_retry_and_once': True,
                      'closure_private_vs_static_control': True,
                      'actual_arm64_object_closure_refusals': object_refusals,
                      'actual_arm64_common_modes': common_modes,
                      'executable_common_and_true_imports_refused': True,
                      'warning_recipe_controls': warning_controls,
                      'trust_cache_gate_controls': trust_controls,
                      'security_provider_controls': security_controls,
                      'sandbox_policy_controls': sandbox_controls,
                      'native_vm_geometry_controls': geometry_controls,
                      'process_snapshot_controls': process_controls,
                      'execution_snapshot_controls': execution_controls,
                      'sysctl_snapshot_controls': sysctl_controls,
                      'abort_snapshot_controls': abort_controls,
                      'exit_snapshot_controls': exit_controls,
                      'desktop_exit_context_controls': desktop_controls,
                      'ioclient_lifecycle_controls': ioclient_controls,
                      'cache_usb_controls': cache_controls,
                      'ramdata_usb_controls': ramdata_controls,
                      'runtime_usb_verified': False}, indent=2))


if __name__ == '__main__':
    main()
