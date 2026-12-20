#!/usr/bin/env python3
"""Audit the NIO phone iOS16 arm64 target; never authorize deployment by compilation alone."""
import argparse
import os
import hashlib
import importlib.util
import json
from pathlib import Path
import plistlib
import re
import struct
import subprocess
import sys
import tomllib

DEVICE = Path(__file__).resolve().parents[1]
PROFILE = 'ios-16.5-20F66'
XNU = 'aca3beaa3dfbd42498b42c5e5ce20a938e6554e5'
DONOR = 'e6fa75598f47b5a9460a60913e2ac8e4cd6cd60eb475bb31da65b68ffbcfdad5'
UFS_OS_UUID = '97A3EB1A-5218-4936-BC85-9574EC2C8CC9'
UFS_SYSTEMOS_UUID = '556915A0-5005-4DE5-B3E4-6B489DBB4C1A'
UFS_ROOT_LBA = 58840832
OLD_ROOT_UUIDS = ('04769D26-2CA0-4825-B443-E2E5F88300F2',
                  '8846FE78-2910-4297-AF97-D59BB6F8FC16',
                  '9232A33A-5F8A-4A09-9A43-E7D8BCFCF4BC')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_toml(path):
    return tomllib.loads(Path(path).read_text(encoding='utf-8'))


def inspect_config(config, switches):
    require(config['board']['os_profile'] == PROFILE, 'Wrong OS profile')
    require((config['os']['arch'], config['os']['xnu_version'], config['os']['xnu_revision']) ==
            ('arm64', '8796.101.5', XNU), 'Expected the selected arm64 public8796 source')
    require((config['ipsw']['product'], config['ipsw']['version'], config['ipsw']['build'],
             config['ipsw']['device_class'], config['ipsw']['chip_id'], config['ipsw']['board_id']) ==
            ('iPhone10,3', '16.5', '20F66', 'd22ap', 0x8015, 6), 'Wrong iPhone donor identity')
    require(config['kernel']['prelink']['kernelcache_sha256'] == DONOR, 'Wrong donor pin')
    require(config['kernel']['prelink']['tool'] == 'scripts/emit-prelink-nio.py', 'Wrong prelink entry')
    require(config['kernel']['prelink']['kernel'].endswith('.unstripped'), '8796 has no .unstripped.noctf output')
    require(config['kernel']['patch_series'] == ['device:patches/xnu-8796/series'], 'Darwin23 patch leakage')
    spec = importlib.util.spec_from_file_location('nio_ram_handoff_guard', DEVICE / 'scripts/verify-usb-ram.py')
    handoff = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(handoff)
    handoff.validate_bootargs(' '.join(config['payload']['kernel_args']))
    require(set(config['components']['include']) == {'ArmDTPlatform', 'ArmCpu', 'SoftwareAES', 'RamBlock', 'GopFramebuffer', 'AppleKeyStoreState', 'XnuPrelink'},
            'Unqualified original-driver wrapper selected in source stage')
    # The USB CDC diagnostic console is a user-authorized bring-up transport:
    # j716f-usb=1 hands live kernel logs to a CDC-ACM port so boots are read
    # over USB instead of photographed off the panel. Its two archives are
    # board data (SM8250/kona): libLinkStubs covers absent diagnostics and
    # libUsbDebug is the shared DWC3 console. Both are linked
    # by CONFIG_XNU_EXTRA_LD_ARCHIVES. They add no storage/display/HID ABI.
    require(config['kernel']['archives'] == ['build-corecrypto-14.py', 'build-corecrypto-14.py --namespace',
            'component:ArmDTPlatform', 'component:ArmCpu', 'component:SoftwareAES', 'build-libpthread-kernel.py',
            'build-nio-ufs.py', 'component:RamBlock', 'component:AppleKeyStoreState', 'build-link-stubs.py', 'build-nio-gpu.py', 'build-usb-debug.py', 'build-nio-wifi.py'], 'Unexpected archive plan')
    require(bool(os.environ.get('NIO_RAM_SOURCE')) and switches.get('XNU_NATIVE_RAM_BLOCK') is True,
            'RAM source/driver must be explicit')
    require('component:RamBlock' in config['kernel']['archives'], 'RAM archive must have an actual build step')
    require(not config.get('root') and
            config['payload']['adt'].get('root_match_volume_uuid') == UFS_OS_UUID, 'Old root UUID leaked')
    require(config['kernel']['prelink'].get('early_security_init') ==
            'com.apple.driver.AppleMobileFileIntegrity=0xfffffff005707320',
            'R57 requires the measured original20F66 AMFI initializer, never an old/header address')
    chosen = config['adt']['chosen']['u32']
    require(chosen.get('mix-n-match-prevention-status') == 0 and
            chosen.get('effective-security-mode-ap') == chosen.get('certificate-security-mode') == 1,
            'Missing or conflicting measured20F66 Image4 /chosen inputs')
    require(config['adt']['chosen'].get('asmb') == {'u32': {'lp-smb0': 1, 'lp-smb1': 1}},
            'R58 requires explicit local-owner Image4 policy, not the default Apple-personalized chain')
    require(config['adt']['root']['string']['model'] == 'iPhone10,3' and
            config['adt']['product']['string']['artwork-device-idiom'] == 'phone', 'Wrong phone ADT identity')
    require(switches.get('XNU_NATIVE_UFS') is True, 'Board UFS transport not enabled for this stage')
    require(switches.get('XNU_TRUST_CACHE_RUNTIME') is True, 'R56 requires the real trust-cache runtime and lock before exec')
    require(switches.get('XNU_NATIVE_PAN') is True, 'R66 requires native PAN scopes for kernel user-memory copies')
    require(switches.get('XNU_OWNER_ROOT_AUDIT') is True and
            switches.get('XNU_OWNER_ROOT_TRUST') is True,
            'R48 needs local pinned-content mounted-media binding, not an unused boot argument')
    require(switches.get('XNU_NATIVE_AES') is True, 'R68 Image4 requires the measured20F66 real AES provider')
    lock = tomllib.loads((DEVICE / 'unixnu.lock').read_text())
    require(lock['source']['SoftwareAES']['commit'] == 'e060206f9128b40569edf12b46991828fa4633d3',
            'SoftwareAES source must be pinned to the audited implementation')
    require(switches.get('XNU_NATIVE_LEGACY_DISPLAY') is True and bool(os.environ.get('NIO_GOP_SOURCE')),
            'R86 main-CADisplay failure requires the explicit measured20F66 CPU GOP archive')
    require(lock['source']['GopFramebuffer']['commit'] == '19ef3a75ad2c53da85b8d923553d922716fce377',
            'GOP source not fixed')
    require(lock['source']['AppleKeyStoreState']['commit']=='42ff83e08b2265fe741d4adaf084bebe003452ba' and
            bool(os.environ.get('NIO_KEYEVENTS_SOURCE')), 'R91 MKB event source must be explicit and fixed')
    for name in ('NATIVE_IOSTORAGE', 'NATIVE_MOBILE_DISPLAY',
                 'NATIVE_VIRTIO_BLOCK',
                 'OWNER_BOOT_MANIFEST', 'OWNER_CACHE_STARTUP',
                 'OWNER_CACHE_CARRIER', 'OWNER_CRYPTEX_FILES'):
        require(switches.get('XNU_' + name) is False, 'Unqualified source-stage switch: ' + name)
    require(switches.get('XNU_NATIVE_ADRENO') is True and
            config['qualification'].get('gpu_hardware_stage') is True and
            config['qualification'].get('gpu_metal_ui_qualified') is False and
            switches.get('XNU_NATIVE_OFFLINE_GPU') is False,
            'Only the explicit A650 hardware stage may be selected; Metal UI remains unqualified')
    require(all(os.environ.get(key) for key in ('NIO_GPU_SOURCE','NIO_GPU_ARMSMMU4K',
            'NIO_GPU_ADRENOFIRMWARE','NIO_GPU_ADRENOPM4','NIO_GPU_FIRMWARE')),
            'Actual A650 driver/kits/firmware must be explicit')
    require(switches.get('XNU_OWNER_CACHE_MOUNT') is True and
            switches.get('XNU_OWNER_UNION_SYSTEMOS') is True,
            'R78 needs the original read-only SystemOS cache union before launchd')
    require(all(switches.get(key) is True for key in ('XNU_NATIVE_RAM_BLOCK','XNU_OWNER_DATA_MOUNT','XNU_NIO_VOLATILE_DATA')),
            'R80 EROFS requires the pinned volatile-only RAM Data consumer')
    require(lock['source']['RamBlock']['commit'] == '4be2d7eb05ef5a98126c91e0302c149140c0e3e1', 'RamBlock source not fixed')
    require(switches.get('XNU_OWNER_CACHE_VOLUME_UUID') == UFS_SYSTEMOS_UUID and
            switches.get('XNU_OWNER_DATA_VOLUME_UUID') == '860461EF-E192-4C51-990E-05A1507853D1' and
            {key for key in switches if 'VOLUME_UUID' in key} == {'XNU_OWNER_CACHE_VOLUME_UUID','XNU_OWNER_DATA_VOLUME_UUID'},
            'Cache/Data must name only the measured20F66 identities')
    for arg in ('sheng-data-persist=0', 'native-ufs-root=1', 'nio-root-lba=%d' % UFS_ROOT_LBA,
                'j716f-usb=1'):
        require(arg in config['payload']['kernel_args'], 'Required bring-up argument missing: ' + arg)
    require(config['qualification'].get('ufs_bringup_stage') is True and
            config['qualification']['storage_abi_qualified'] is False,
            'UFS stage must not overclaim a runtime ABI verdict')
    # A declared archive plan is not an enabled one: the scripts must exist
    # and the defconfig must actually force-load the board-data archives into
    # the link. The WiFi probe archive adds no storage/display/HID ABI: it is a
    # CDC-triggered QCA6390 hardware probe (no bootarg, no network stack).
    for script in ('build-nio-ufs.py', 'build-link-stubs.py', 'build-usb-debug.py', 'build-nio-wifi.py'):
        require((DEVICE / 'scripts' / script).is_file(), 'Bring-up archive script missing: ' + script)
    provenance = DEVICE / 'drivers/NioUfs/abi/PROVENANCE.json'
    require(provenance.is_file(), 'Pinned 20F66 storage header provenance missing')
    ld = switches.get('XNU_EXTRA_LD_ARCHIVES', '')
    for archive in ('build/link-stubs/libLinkStubs.a', 'build/usbdebug/libUsbDebug.a',
                    'build/nio-wifi/libNioWifi.a'):
        require(archive in ld, 'Archive not linked by CONFIG_XNU_EXTRA_LD_ARCHIVES: ' + archive)
    # With XNU_NATIVE_UFS=y the shared XNU build force-loads build/sheng-ufs/libShengUfs.a
    # itself. The board builder must publish the exact NioUfs archive there, and
    # the defconfig must not force-load the same archive a second time.
    require('build/nio-ufs/libNioUfs.a' not in ld,
            'UFS archive force-loaded twice (shared XNU build already adds it)')
    require('build/sheng-ufs/libShengUfs.a' in (DEVICE / 'scripts/build-nio-ufs.py').read_text(),
            'NioUfs archive not published at the shared UFS link path')
    require(config['payload']['adt']['chip_id'] == '0x164' and
            config['payload']['adt']['unique_chip_id'] == 'required', 'Local NIO identity contract missing')
    require(not config['qualification']['runtime_qualified'] and
            not config['qualification']['phone_write_allowed'], 'Input qualification is not a runtime verdict')
    require('owned_memory_size' not in config['payload']['adt'], 'A fixed legacy memory ceiling must not be a production default')
    memory, storage = config['acceptance']['memory'], config['acceptance']['storage']
    require(not memory['fixed_2gib_limit_allowed'] and not memory['runtime_verified'], 'Full RAM requires current VM evidence')
    require(storage['requested_capacity_gb'] == 128 and storage['permanent_required'] and
            not storage['android_free_space_is_priority'], 'User storage acceptance contract changed')
    require(storage.get('root_image_lba') == UFS_ROOT_LBA and
            storage.get('os_volume_uuid') == UFS_OS_UUID and
            storage.get('systemos_volume_uuid') == UFS_SYSTEMOS_UUID,
            'Measured 20F66 root window / volume identity missing')


def inspect_source(path):
    def git(*args):
        return subprocess.check_output(['git', '-C', str(path), *args], text=True).strip()
    require(git('rev-parse', 'HEAD') == XNU, 'Local XNU commit mismatch')
    require(not git('status', '--porcelain'), 'The reference XNU source must remain immutable')
    header = (path / 'pexpert/pexpert/arm64/boot.h').read_text()
    entry = (path / 'osfmk/arm/arm_init.c').read_text()
    require(re.search(r'#define\s+BOOT_LINE_LENGTH\s+608\b', header) and
            'const_boot_args = *args;' in entry,
            'R88 handoff guard must match original8796 arm64 array and real const-copy')
    return {'path': str(path), 'commit': XNU, 'clean': True,
            'master_version': (path / 'config/MasterVersion').read_text().splitlines()[0]}


def inspect_aes_source(module, expected_path=None):
    """Check the real resolved build module, not a separate preflight checkout.

    R76 checked the new source during preflight but the assembled tree used
    the pinned framework's old submodule. A lock entry does not override an
    existing base directory in this framework; verify the actual resolver.
    """
    require(module is not None and module.path is not None, 'Resolved SoftwareAES source path absent')
    path = Path(module.path).resolve()
    if expected_path is not None:
        require(path == Path(expected_path).resolve(), 'Resolved SoftwareAES differs from the checked checkout')
    spec = importlib.util.spec_from_file_location('nio_aes_source_contract', DEVICE / 'scripts/build-nio-aes.py')
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)
    revision = subprocess.check_output(['git', '-C', str(path), 'rev-parse', 'HEAD'], text=True).strip()
    require(revision == builder.SOURCE, 'Resolved SoftwareAES revision differs from fixed preflight source: ' + revision)
    require(not subprocess.check_output(['git', '-C', str(path), 'status', '--porcelain', '--', '.'], text=True),
            'Resolved SoftwareAES source is dirty')
    for name, digest in (('NativeAES.cpp', builder.SOURCE_HASH), ('OriginalAESABI.h', builder.HEADER_HASH)):
        builder.read_pinned_source(path, name, digest)
    return {'path': str(path), 'revision': revision, 'origin': module.origin,
            'actual_fixed_git_blobs_checked': 2, 'runtime_verified': False}


def load_shared(framework, soc=None, source=None):
    sys.path.insert(0, str(framework / 'scripts'))
    from unixnu.cli import parser
    from unixnu.config import Context, parse_config
    from unixnu import components, feeds, kernel, patches, profiles
    out = Path(os.environ.get('UNIXNU_OUT', str(DEVICE / 'out/qualification')))
    args = ['status', '--json', '-D', str(DEVICE), '--out', str(out)]
    if soc:
        args += ['--local-module', 'soc:sm8250=' + str(soc)]
    if source:
        args += ['--local-module', 'refer:xnu=' + str(source)]
    armcpu = os.environ.get('ARMCPU_SOURCE')
    if armcpu:
        require(subprocess.check_output(['git', '-C', armcpu, 'rev-parse', 'HEAD'], text=True).strip() ==
                'a9c4585dbb1b75b8594dd0ae54962cc59969d98f', 'ArmCpu override commit mismatch')
        args += ['--local-module', 'driver:ArmCpu=' + armcpu]
    aes = os.environ.get('NIO_AES_SOURCE')
    if aes:
        args += ['--local-module', 'driver:SoftwareAES=' + aes]
    ram = os.environ.get('NIO_RAM_SOURCE')
    if ram:
        args += ['--local-module', 'driver:RamBlock=' + ram]
    gop = os.environ.get('NIO_GOP_SOURCE')
    if gop:
        args += ['--local-module', 'driver:GopFramebuffer=' + gop]
    keyevents = os.environ.get('NIO_KEYEVENTS_SOURCE')
    if keyevents:
        args += ['--local-module','driver:AppleKeyStoreState='+keyevents]
    ctx = Context(parser().parse_args(args))
    modules = feeds.resolve(ctx)
    ram_module = modules.get(('driver','RamBlock'))
    require(ram_module is not None and ram_module.path is not None, 'Actual resolved RAM source missing')
    if ram:require(Path(ram_module.path).resolve()==Path(ram).resolve(), 'RAM build source differs from verified checkout')
    ram_spec=importlib.util.spec_from_file_location('ram_source_contract',DEVICE/'scripts/build-nio-ram-block.py')
    ram_builder=importlib.util.module_from_spec(ram_spec);ram_spec.loader.exec_module(ram_builder)
    ram_builder.read_source(Path(ram_module.path))
    gop_module = modules.get(('driver','GopFramebuffer'))
    require(gop_module is not None and gop_module.path is not None and gop and
            Path(gop_module.path).resolve()==Path(gop).resolve(), 'Actual resolved GOP source mismatch')
    spec=importlib.util.spec_from_file_location('resolved_gop_source',DEVICE/'scripts/build-nio-gop.py')
    gop_builder=importlib.util.module_from_spec(spec);spec.loader.exec_module(gop_builder)
    gop_builder.read_source(Path(gop_module.path))
    key = os.environ.get('NIO_KEYEVENTS_SOURCE')
    key_module = modules.get(('driver','AppleKeyStoreState'))
    require(key and key_module is not None and key_module.path is not None and
            Path(key_module.path).resolve()==Path(key).resolve(),'Actual event-only source resolver mismatch')
    gop_builder.read_keyevents_source(Path(key_module.path))
    gpu_spec=importlib.util.spec_from_file_location('actual_gpu_source_contract',DEVICE/'scripts/build-nio-gpu.py')
    gpu=importlib.util.module_from_spec(gpu_spec);gpu_spec.loader.exec_module(gpu)
    gpu.fixed_source(os.environ['NIO_GPU_SOURCE'],gpu.GPU_REV)
    for name,revision in gpu.KIT_REVISIONS.items():gpu.fixed_source(os.environ['NIO_GPU_'+name.upper()],revision)
    gpu.read_firmware(Path(os.environ['NIO_GPU_FIRMWARE']))
    aes_source = inspect_aes_source(modules.get(('driver', 'SoftwareAES')), aes)
    ctx.component_specs = components.selected(ctx, modules)
    switches = {}
    for entry in ctx.board['kernel']['config_fragments']:
        switches.update(parse_config(profiles.resolve_path(ctx, entry).read_text()))
    switches.update(parse_config((DEVICE / 'configs' / ctx.board['kernel']['defconfig']).read_text()))
    inspect_config(ctx.board, switches)
    order = patches.plan(ctx, modules)
    require(len(order) == 75 and len(set(order)) == 75, 'Expected75 unique active8796 patches')
    names = {path.name for path in order}
    env = kernel.version_env(modules, ctx)
    require(env['UNIXNU_XNU_ARCH'] == 'arm64' and env['UNIXNU_XNU_COMMIT'] == XNU and
            env['UNIXNU_XNU_TAG'] == 'xnu-8796.101.5' and env['UNIXNU_IPSW_BUILD'] == '20F66',
            'Shared build environment disagrees with selected target')
    for key in ('UNIXNU_DRIVERKIT_TAG', 'UNIXNU_TRUSTCACHE_TAG'):
        require(env[key] == 'xnu-8796.101.5', 'Header source mismatch: ' + key)
    sources, _ = feeds.read_sources(ctx)
    require(sources[('refer', 'xnu')]['commit'] == XNU, 'Shared feed/source-lock override mismatch')
    lock = feeds.lock_read(ctx)
    for name in ('xnu', 'xnu-driverkit', 'xnu-trustcache'):
        require(lock.get(name) == XNU, 'Stale committed source lock: ' + name)
    selected_source = source or getattr(modules.get(('refer', 'xnu')), 'path', None)
    report = {'profile': PROFILE, 'architecture': 'arm64', 'build_environment': env,
              'resolved_gop_source': {'path':str(Path(gop_module.path).resolve()),'revision':gop_builder.SOURCE,'fixed_git_blobs':len(gop_builder.HASHES)},
              'resolved_ram_source': {'path':str(Path(ram_module.path).resolve()),'revision':ram_builder.SOURCE,'fixed_git_blobs':len(ram_builder.HASHES)},
              'resolved_aes_source': aes_source, 'patch_count': len(order), 'patches': [{'name': p.name, 'sha256': hashlib.sha256(p.read_bytes()).hexdigest()} for p in order],
              'archives': [entry if kind == 'script' else entry['id'] for kind, entry in kernel.archive_plan(ctx)],
              'source_inspected': bool(selected_source), 'runtime_qualified': False}
    if selected_source:
        report['source'] = inspect_source(Path(selected_source))
    return ctx.board, report


def inspect_storage_class(data, image, symbols, np, pin, *, donor=False, linked=False):
    """Prove class identity from code/data roles; R47 aliased a mutex unlock as C2."""
    require(pin.get('schema') == 2 and pin.get('class_name') == 'IOBlockStorageDevice',
            'Storage pin must carry measured class identity')
    shift = -int(pin['closure_shift'], 0) if donor else 0

    def address(key):
        return int(pin[key], 16) + shift

    def read(at, size):
        offset = np.backed_offset(image['segments'], at, size, len(data))
        return data[offset:offset + size]

    def word(at):
        return struct.unpack('<I', read(at, 4))[0]

    def qword(at):
        return struct.unpack('<Q', read(at, 8))[0]

    def sign(value, bits):
        return value - (1 << bits) if value & (1 << (bits - 1)) else value

    def page(at, register):
        insn = word(at)
        require(insn & 0x9f00001f == 0x90000000 | register, 'Storage identity expected ADRP')
        immediate = ((insn >> 29) & 3) | (((insn >> 5) & 0x7ffff) << 2)
        return (at & ~4095) + (sign(immediate, 21) << 12)

    def pointer_pair(at, register):
        base = page(at, register)
        insn = word(at + 4)
        require(insn & 0xffc003ff == 0x91000000 | (register << 5) | register,
                'Storage identity expected ADD address pair')
        return base + ((insn >> 10) & 0xfff)

    def branch(at, link):
        insn = word(at)
        require(insn & 0xfc000000 == (0x94000000 if link else 0x14000000),
                'Storage identity expected direct branch')
        return at + (sign(insn & 0x3ffffff, 26) << 2)

    def import_target(at):
        base = page(at, 16)
        insn = word(at + 4)
        require(insn & 0xffc003ff == 0xf9400210 and word(at + 8) == 0xd61f0200,
                'Storage identity expected ADRP/LDR/BR import thunk')
        return qword(base + (((insn >> 10) & 0xfff) * 8))

    vt, meta = address('vtable'), address('metaclass')
    require(address('vtable_address_point') == vt + 16 and read(vt, 16) == bytes(16),
            'Storage vtable pin must start at its two-word ABI header')
    require(address('metaclass_pointer') == vt - 16 and qword(vt - 16) == meta,
            'Storage metaClass pointer must contain gMetaClass, not a metaclass vtable')
    slots = list(struct.unpack('<190Q', read(vt + 16, 190 * 8)))
    getmeta = slots[7]
    require(pointer_pair(getmeta, 0) == meta and word(getmeta + 8) == 0xd65f03c0,
            'Storage vtable getMetaClass does not return this gMetaClass')
    pure = symbols.get('___cxa_pure_virtual')
    require(pure is not None and [i for i, value in enumerate(slots) if value == pure] ==
            pin['pure_virtual_slots'], 'Storage pure-virtual slot layout differs from measured class')
    own = pin['kext_owned_slots']
    for index, value in enumerate(pin['slots']):
        expected = int(value, 16)
        if index in pin['pure_virtual_slots']:
            require(expected == 0, 'Storage pure-virtual pin must use zero as an unbound sentinel')
        elif index in own:
            require(slots[index] == expected + shift, 'Storage class-owned vtable slot mismatch: ' + str(index))
        elif donor:
            require(slots[index] == expected, 'Storage donor ancestor slot mismatch: ' + str(index))
    ctor = address('protected_constructor')
    require(read(ctor, 8) == bytes.fromhex('fd7bbfa9fd030091') and
            pointer_pair(ctor + 12, 8) == vt + 16 and word(ctor + 20) == 0xf9000008,
            'Storage protected constructor must construct IOService then install the correct class vptr')
    require(import_target(branch(ctor + 8, True)) == symbols['__ZN9IOServiceC2EPK11OSMetaClass'],
            'Storage protected constructor imports something other than IOService C2')
    destructor = address('base_destructor')
    require(import_target(branch(destructor, False)) == symbols['__ZN9IOServiceD2Ev'] and
            read(destructor + 4, 8) == bytes.fromhex('200020d4200020d4'),
            'Storage D2 must tail-call IOService D2; complete/deleting abstract destructors are traps')
    meta_ctor = address('metaclass_constructor')
    name_address = pointer_pair(meta_ctor + 8, 1)
    require(read(name_address, 21) == b'IOBlockStorageDevice\0' and
            word(meta_ctor + 24) == 0x52800003 | (pin['instance_size'] << 5) and
            pointer_pair(meta_ctor + 32, 8) == address('metaclass_vtable') + 16,
            'Storage metaclass constructor class name, instance size or vtable identity mismatch')
    require(import_target(branch(meta_ctor + 28, True)) == symbols['__ZN11OSMetaClassC2EPKcPKS_j'],
            'Storage metaclass constructor must import OSMetaClass C2')
    if linked:
        aliases = {'__ZTV20IOBlockStorageDevice': 'vtable',
                   '__ZN20IOBlockStorageDevice10gMetaClassE': 'metaclass',
                   '__ZN20IOBlockStorageDevice9metaClassE': 'metaclass_pointer',
                   '__ZN20IOBlockStorageDeviceC1EPK11OSMetaClass': 'protected_constructor',
                   '__ZN20IOBlockStorageDeviceC2EPK11OSMetaClass': 'protected_constructor',
                   '__ZN20IOBlockStorageDeviceD2Ev': 'base_destructor'}
        for name, key in aliases.items():
            require(symbols.get(name) == address(key), 'Linked storage alias is not the measured role: ' + name)
    return {'class': pin['class_name'], 'instance_size': pin['instance_size'], 'slots': len(slots),
            'vtable_header': hex(vt), 'metaclass_pointer': hex(vt - 16),
            'protected_constructor': hex(ctor), 'constructor_import': 'IOService C2',
            'base_destructor': hex(destructor), 'class_identity_checked': True,
            'linked_aliases_checked': linked, 'runtime_qualified': False}


def inspect_donor(data, config, framework):
    require(hashlib.sha256(data).hexdigest() == DONOR, 'Actual arm64 donor SHA256 mismatch')
    require(struct.unpack_from('<4I', data) == (0xfeedfacf, 0x100000c, 0, 2), 'Expected arm64 MH_EXECUTE donor')
    sys.path.insert(0, str(framework / 'kits/XnuPrelink'))
    import native_prelink as np
    image = np.macho(data)
    seg = next(s for s in image['segments'] if s['name'] == '__PRELINK_INFO')
    at = np.backed_offset(image['segments'], seg['va'], seg['filesize'], len(data))
    entries = {e['CFBundleIdentifier']: e for e in np.unserialize_xml(data[at:at + seg['filesize']])['_PrelinkInfoDictionary']}
    require(set(config['kernel']['prelink']['roots']) <= entries.keys(), 'Selected root absent from actual20F66 metadata')
    event = entries['com.apple.iokit.IOHIDEventDriver']
    require(event.get('IOKitPersonalities') and not event.get('_PrelinkExecutableLoadAddr'), 'Expected codeless event-driver bundle')
    spec = importlib.util.spec_from_file_location('nio_ios16_prelink', DEVICE / 'scripts/emit-prelink-nio.py')
    adapter = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(adapter)
    adapter.verify_pool(data, np)
    symbols = {name: address for address, names in np.exports(data, image).items() for name in names}
    pin = json.loads((DEVICE / 'scripts/prelink-storage-bindings-20F66.json').read_text())
    storage = inspect_storage_class(data, image, symbols, np, pin, donor=True)
    security = inspect_security_registration(data, image, np, donor=True)
    sandbox = inspect_sandbox_provider(data, image, np, donor=True)
    return {'sandbox_provider': sandbox, 'security_registration': security, 'storage_class_identity': storage, 'sha256': DONOR, 'architecture': 'arm64', 'format': 'MH_EXECUTE', 'bytes': len(data),
            'selected_roots': len(config['kernel']['prelink']['roots']), 'libm_pool_verified': True,
            'hid_event_driver': 'codeless-personality-bundle',
            'families': {name: entries[name].get('CFBundleVersion') for name in (
                'com.apple.iokit.IOHIDFamily', 'com.apple.iokit.IOStorageFamily',
                'com.apple.iokit.IOMobileGraphicsFamily', 'com.apple.iokit.IOSurface', 'com.apple.iokit.IOGPUFamily')}}


def inspect_inputs(directory, config, verify_large):
    raw = (directory / 'BuildManifest.plist').read_bytes()
    manifest = plistlib.loads(raw)
    require((manifest['ProductVersion'], manifest['ProductBuildVersion']) == ('16.5', '20F66') and
            'iPhone10,3' in manifest['SupportedProductTypes'], 'Wrong actual Apple manifest')
    rows = [r for r in manifest['BuildIdentities'] if r['Info'].get('DeviceClass') == 'd22ap' and
            r['Info'].get('RestoreBehavior') == 'Erase' and int(r['ApChipID'], 16) == 0x8015 and int(r['ApBoardID'], 16) == 6]
    require(len(rows) == 1, 'Ambiguous Apple donor identity')
    result = {}
    for name in ('KernelCache', 'DeviceTree', 'StaticTrustCache', 'Cryptex1,SystemTrustCache', 'OS', 'Cryptex1,SystemOS'):
        entry = rows[0]['Manifest'][name]
        member = entry['Info']['Path']
        path = directory / member
        require(path.is_file(), 'Missing actual input: ' + member)
        checked = path.stat().st_size < (100 << 20) or verify_large
        result[name] = {'member': member, 'bytes': path.stat().st_size, 'digest_checked': checked}
        if checked:
            sha256, sha384 = hashlib.sha256(), hashlib.sha384()
            with path.open('rb') as stream:
                for block in iter(lambda: stream.read(16 << 20), b''):
                    sha256.update(block)
                    sha384.update(block)
            require(sha384.digest() == entry['Digest'], 'Apple manifest digest mismatch: ' + member)
            require(sha256.hexdigest() == config['ipsw']['sha256'][Path(member).name], 'Immutable input pin mismatch: ' + member)
            result[name]['sha256'] = sha256.hexdigest()
    return {'manifest_sha256': hashlib.sha256(raw).hexdigest(), 'components': result}


def inspect_ufs_matching(data, image, symbols, np):
    """Read the actual linked table, not source strings or an archive plan."""
    for name in ('_gIOKernelConfigTables', '__ZN9NativeUfs10gMetaClassE',
                 '__ZN9NativeUfsC1Ev', '__ZN9NativeUfs5probeEP9IOServicePi'):
        require(name in symbols, 'UFS matching missing registered class/table symbol: ' + name)
    pointer_at = np.backed_offset(image['segments'], symbols['_gIOKernelConfigTables'], 8, len(data))
    address = struct.unpack_from('<Q', data, pointer_at)[0]
    table_at = np.backed_offset(image['segments'], address, 1, len(data))
    end = data.find(b'\0', table_at, min(len(data), table_at + 65536))
    require(end > table_at, 'UFS builtin matching table is not a bounded C string')
    np.backed_offset(image['segments'], address, end - table_at + 1, len(data))
    table = data[table_at:end].decode('ascii')
    rows = []
    for body in re.findall(r'\{([^{}]*)\}', table):
        klass = re.search(r"'IOClass'\s*=\s*(\w+)\s*;", body)
        if klass and klass.group(1) in ('NativeUfs', 'NioUfs'):
            require(klass.group(1) == 'NativeUfs',
                    'UFS builtin IOClass names nonexistent NioUfs; the linked C++ class is NativeUfs')
            provider = re.search(r"'IOProviderClass'\s*=\s*(\w+)\s*;", body)
            category = re.search(r"'IOMatchCategory'\s*=\s*(\w+)\s*;", body)
            require(provider is not None, 'UFS builtin personality has no provider')
            rows.append({'class': klass.group(1), 'provider': provider.group(1),
                         'category': category.group(1) if category else None})
    require(len(rows) == 2 and sorted(row['provider'] for row in rows) ==
            ['IOPlatformDevice', 'IOPlatformExpertDevice'], 'Expected both real UFS platform/root personalities')
    root = next(row for row in rows if row['provider'] == 'IOPlatformExpertDevice')
    require(root['category'] == 'NativeUfsRoot', 'UFS root must have an independent matching category')
    return {'table_address': hex(address), 'registered_class': 'NativeUfs',
            'personalities': rows, 'runtime_qualified': False}


def inspect_security_registration(data, image, np, *, donor=False):
    """Verify unchanged20F66 registration code, metadata and real import bindings.

    This is static provider qualification only. The USB security/trust stages
    must still prove that these routines actually returned on this phone.
    """
    shift = 0 if donor else -0x1000000
    info = next(s for s in image['segments'] if s['name'] == '__PRELINK_INFO')
    at = np.backed_offset(image['segments'], info['va'], info['filesize'], len(data))
    entries = {e['CFBundleIdentifier']: e for e in
               np.unserialize_xml(data[at:at + info['filesize']])['_PrelinkInfoDictionary']}
    symbols = {name: address for address, names in np.exports(data, image).items() for name in names}

    def read(address, size):
        offset = np.backed_offset(image['segments'], address, size, len(data))
        return data[offset:offset + size]

    def pointer(address):
        return struct.unpack('<Q', read(address, 8))[0]

    def import_target(address):
        first, second, third = struct.unpack('<3I', read(address, 12))
        require(first & 0x9f00001f == 0x90000010 and
                second & 0xffc003ff == 0xf9400210 and third == 0xd61f0200,
                'Security registration import is not the original ARM64 stub')
        imm = ((first >> 29) & 3) | (((first >> 5) & 0x7ffff) << 2)
        if imm & (1 << 20):
            imm -= 1 << 21
        got = (address & ~4095) + (imm << 12) + ((second >> 10) & 0xfff) * 8
        return pointer(got)

    measured = (
        ('com.apple.security.AppleImage4', 0xfffffff0056f439c, 0x4dc,
         '717a162876575d604df7893648af49d548be4cca0e0b81e39bc7a29095b84a65'),
        ('com.apple.driver.AppleMobileFileIntegrity', 0xfffffff005707320, 24,
         '7941fd053303f9b11a84f9f7522e756e993dcde19edcf500bdaea286b38c3d31'),
        ('com.apple.driver.AppleMobileFileIntegrity', 0xfffffff005706c54, 0x420,
         '79e9dbebcd90581887257a9e6ac72fcf1a9a0bc239a748a0e2f423733e67c1d5'),
        ('com.apple.driver.AppleMobileFileIntegrity', 0xfffffff0057033f0, 0x98,
         '5ce7447420a89ec9268c9c45fa42892ba54e4d1b277a659938f5724a0c6000ee'),
        ('com.apple.security.AppleImage4', 0xfffffff0056f3fd0, 0x29c,
         'd6f2783bfee9fef1403e43f6cf5ae0c02990ea3ab0ba84d5a34826827da0132a'),
        ('com.apple.security.AppleImage4', 0xfffffff0056ec9e0, 0xdc,
         '44e71a1e43fcdcff74dfdb3f417f313b8ce8c2c041fde41599737e14c4420a63'),
    )
    modules, checked = {}, []
    for identifier, original, length, digest in measured:
        entry = entries.get(identifier)
        require(entry is not None and entry.get('AppleSecurityExtension') is True,
                'Missing original security extension: ' + identifier)
        if identifier not in modules:
            header = np.backed_offset(image['segments'], entry['_PrelinkExecutableLoadAddr'], 32, len(data))
            modules[identifier] = np.macho(data, header)
        address = original + shift
        require(any(s['name'] == '__TEXT_EXEC' and s['initprot'] == 5 and not s['maxprot'] & 2 and
                    s['va'] <= address and address + length <= s['va'] + s['filesize']
                    for s in modules[identifier]['segments']), 'Security initializer outside original module code')
        require(hashlib.sha256(read(address, length)).hexdigest() == digest,
                'Original20F66 security initializer bytes changed: ' + hex(original))
        checked.append(hex(address))
    amfi = entries['com.apple.driver.AppleMobileFileIntegrity']
    require('com.apple.security.AppleImage4' in amfi['OSBundleLibraries'],
            'Original AMFI dependency on Image4 missing')
    if not donor:
        require(amfi.get('_NativePrelinkEarlySecurityInit') == 0xfffffff005707320 + shift,
                'R57 missing measured20F66 original AMFI early initializer metadata')
        for marker in (b'NIOSEC: loading original AppleImage4', b'NIOSEC: AMFI registered trustcache=',
                       b'NIOSEC: loading original Sandbox', b'SANDBOX: provider=original20F66'):
            require(marker in data, 'Genuine ordered security startup/check missing')
    # These slots/stubs are measured in the actual donor, never copied17.7 pins.
    require(pointer(0xfffffff007a0c2c8 + shift) == 0xfffffff0056f439c + shift,
            'Image4 kmod start no longer reaches its real original main')
    require(pointer(0xfffffff007a0ca60 + shift) == 0,
            'AMFI donor no longer has the measured NULL ordinary-start trampoline')
    for stub, name in ((0xfffffff0056fcea8, '_img4_interface_register'),
                       (0xfffffff00571b008, '_amfi_interface_register')):
        require(name in symbols and import_target(stub + shift) == symbols[name],
                'Security interface registration is not bound to the actual source-kernel provider: ' + name)
    require(struct.unpack('<I', read(0xfffffff006cb0f78 + shift, 4))[0] == 18 and
            struct.unpack('<I', read(0xfffffff006cb64b8 + shift, 4))[0] == 3,
            'Original20F66 Image4/AMFI TrustCache interface version mismatch')
    return {'mode': 'unchanged20F66-real-provider-registration', 'code_ranges': checked,
            'image4_version': 18, 'amfi_trustcache_version': 3,
            'ordinary_amfi_start_is_null': True, 'runtime_verified': False}


def inspect_sandbox_observation_storage(data, image, np):
    """R85: bootstrap data may be discarded; observations need real writable DATA."""
    expected = {'_nio_sandbox_load_status': 4, '_nio_sandbox_policy_registered': 4,
                '_nio_sandbox_policy_init_calls': 4, '_nio_sandbox_policy_bsd_calls': 4,
                '_nio_sandbox_policy_error': 4, '_nio_sandbox_policy_ops_version': 4,
                '_nio_sandbox_policy_ops': 8}
    sections = [(segment, section) for segment in image['segments'] for section in segment['sections']]
    table = next(at for cmd, at, _ in image['commands'] if cmd == 2)
    symoff, count, stroff, strsize = struct.unpack_from('<4I', data, table + 8)
    require(symoff + count * 16 <= len(data) and stroff + strsize <= len(data),
            'Sandbox observation symbols outside image')
    found = {}
    for index in range(count):
        key, kind, section, desc, address = struct.unpack_from('<IBBHQ', data, symoff + index * 16)
        if kind & 0xe0:
            continue
        require(key < strsize, 'Sandbox observation symbol string outside image')
        end = data.find(b'\0', stroff + key, stroff + strsize)
        require(end >= 0, 'Sandbox observation symbol unterminated')
        name = data[stroff + key:end].decode()
        if name not in expected:
            continue
        require(name not in found and kind & 0x0e == 0x0e and kind & 0x11 and not desc & 0xc0,
                'Sandbox observation must be a unique strong section definition: ' + name)
        require(1 <= section <= len(sections), 'Sandbox observation section absent: ' + name)
        segment, region = sections[section - 1]
        width = expected[name]
        require(segment['name'] == '__DATA' and segment['initprot'] & 2 and segment['maxprot'] & 2,
                'Sandbox observation storage must be writable __DATA, never bootstrap __KLDDATA: ' + name)
        require(region['name'] in ('__data', '__bss', '__common') and address % width == 0 and
                region['va'] <= address and address + width <= region['va'] + region['size'] and
                segment['va'] <= address and address + width <= segment['va'] + segment['size'],
                'Sandbox observation storage outside real data section: ' + name)
        found[name] = {'address': hex(address), 'segment': segment['name'], 'section': region['name']}
    require(set(found) == set(expected), 'Actual Sandbox observation storage definitions missing')
    for name, value in (('_nio_sandbox_load_status', 0xffffffff), ('_nio_sandbox_policy_ops_version', 82)):
        at = np.backed_offset(image['segments'], int(found[name]['address'], 16), 4, len(data))
        require(struct.unpack_from('<I', data, at)[0] == value, 'Sandbox observation initial value differs: ' + name)
    return {'strong_writable_DATA_definitions': found, 'bootstrap_data_storage_refused': True,
            'runtime_verified': False}


def inspect_console_state_storage(data, image, np):
    """Real putc/scanout shared state must survive in writable source-kernel DATA."""
    sections = [(seg, sec) for seg in image['segments'] for sec in seg['sections']]
    table = next(at for cmd, at, _ in image['commands'] if cmd == 2)
    symoff, count, stroff, strsize = struct.unpack_from('<4I', data, table + 8)
    require(symoff + count * 16 <= len(data) and stroff + strsize <= len(data), 'Console symbol table outside image')
    found = []
    for i in range(count):
        key, kind, section, desc, address = struct.unpack_from('<IBBHQ', data, symoff + i * 16)
        if kind & 0xe0: continue
        require(key < strsize, 'Console symbol name outside image')
        end = data.find(b'\0', stroff + key, stroff + strsize)
        require(end >= 0, 'Console symbol name unterminated')
        if data[stroff + key:end] != b'_nio_console_state': continue
        require(kind & 0x0e == 0x0e and kind & 0x11 and not desc & 0xc0 and 1 <= section <= len(sections),
                'Console state must be a strong section definition')
        segment, region = sections[section - 1]
        require(segment['name'] == '__DATA' and segment['initprot'] & 2 and segment['maxprot'] & 2 and
                region['name'] == '__data' and address % 4 == 0 and
                region['va'] <= address and address + 64 <= region['va'] + region['size'],
                'Console state must be64B initialized writable DATA, never text/bootstrap')
        at = np.backed_offset(image['segments'], address, 64, len(data))
        require(struct.unpack_from('<16I', data, at) == (0x4e434f31,) + (0,) * 15, 'Console ABI1 initial state differs')
        found.append(address)
    require(len(found) == 1, 'Console writable state missing or duplicate')
    return {'ABI': 1, 'address': hex(found[0]), 'bytes': 64, 'strong_writable_DATA': True, 'runtime_verified': False}


def inspect_sandbox_provider(data, image, np, *, donor=False):
    """Check the genuine20F66 policy, ordinary kmod entry and original imports."""
    shift = 0 if donor else -0x1000000
    info = next(s for s in image['segments'] if s['name'] == '__PRELINK_INFO')
    at = np.backed_offset(image['segments'], info['va'], info['filesize'], len(data))
    entries = {e['CFBundleIdentifier']: e for e in
               np.unserialize_xml(data[at:at + info['filesize']])['_PrelinkInfoDictionary']}
    entry = entries.get('com.apple.security.sandbox')
    require(entry and entry.get('AppleSecurityExtension') is True and
            'com.apple.driver.AppleMobileFileIntegrity' in entry['OSBundleLibraries'],
            'Original20F66 Sandbox metadata/dependency missing')
    module = np.macho(data, np.backed_offset(image['segments'], entry['_PrelinkExecutableLoadAddr'], 32, len(data)))
    def read(address, size):
        offset = np.backed_offset(image['segments'], address + shift, size, len(data))
        return data[offset:offset + size]
    def pointer(address):
        return struct.unpack('<Q', read(address, 8))[0]
    text = next(s for s in module['segments'] if s['name'] == '__TEXT_EXEC')
    require(text['va'] == 0xfffffff0064bb000 + shift and text['filesize'] == 177424 and
            hashlib.sha256(read(0xfffffff0064bb000, 177424)).hexdigest() ==
            '56bd24e4a438746efa965ad6b04feb5ac43e304e90fcb1cb017af15ea7a86c52',
            'Original20F66 Sandbox instructions changed')
    kmod_at = np.backed_offset(image['segments'], entry['_PrelinkKmodInfo'] + 180, 8, len(data))
    require(struct.unpack_from('<Q', data, kmod_at)[0] == 0xfffffff0064bc258 + shift,
            'Original Sandbox kmod start changed')
    require(pointer(0xfffffff007ae3e08) == 0xfffffff0064bebcc + shift,
            'Original Sandbox ordinary start no longer invokes its real main')
    require(pointer(0xfffffff006ef8d38) == 0xfffffff005379565 + shift and
            read(0xfffffff005379565, 8) == b'Sandbox\0', 'Original Sandbox MAC identity changed')
    require(pointer(0xfffffff006ef8d58) == 0xfffffff006ef8d98 + shift and
            pointer(0xfffffff006ef8d98 + 115 * 8) == 0xfffffff0064bfe9c + shift and
            pointer(0xfffffff006ef8d98 + 116 * 8) == 0xfffffff0064c07d8 + shift,
            'Original Sandbox MAC init/BSD callback ABI changed')
    first, second, third = struct.unpack('<3I', read(0xfffffff0064e5de4, 12))
    require(first & 0x9f00001f == 0x90000010 and second & 0xffc003ff == 0xf9400210 and
            third == 0xd61f0200, 'Original Sandbox MAC import stub changed')
    imm = ((first >> 29) & 3) | (((first >> 5) & 0x7ffff) << 2)
    if imm & (1 << 20): imm -= 1 << 21
    got = ((0xfffffff0064e5de4 + shift) & ~4095) + (imm << 12) + ((second >> 10) & 4095) * 8
    address = struct.unpack_from('<Q', data, np.backed_offset(image['segments'], got, 8, len(data)))[0]
    symbols = {name: address for address, names in np.exports(data, image).items() for name in names}
    require(address == symbols.get('_mac_policy_register'), 'Sandbox MAC import does not bind the actual source kernel')
    storage = None
    if not donor:
        storage = inspect_sandbox_observation_storage(data, image, np)
        require(not entry.get('_NativePrelinkEarlySecurityInit'), 'Ordinary Sandbox start must not initialize twice')
        require(b'deferred unqualified Sandbox start' not in data, 'R84 Sandbox early-success skip returned')
        for name in ('_nio_sandbox_policy_registered', '_nio_sandbox_policy_init_calls',
                     '_nio_sandbox_policy_bsd_calls', '_nio_sandbox_policy_error',
                     '_nio_sandbox_policy_ops_version', '_nio_sandbox_policy_ops', '_nio_sandbox_load_status'):
            require(name in symbols, 'Actual original Sandbox observation missing: ' + name)
        version_at = np.backed_offset(image['segments'], symbols['_nio_sandbox_policy_ops_version'], 4, len(data))
        require(struct.unpack_from('<I', data, version_at)[0] == 82, 'Sandbox policy ops must match original8796 version82')
        for marker in (b'NIOSEC: loading original Sandbox', b'SANDBOX: provider=original20F66',
                       b'NIOSEC: original Sandbox policy did not initialize:'):
            require(marker in data, 'Original Sandbox load/check/USB consumer missing')
    return {'ordinary_start_calls_real_main': True, 'original_instructions_unchanged': True,
            'actual_mac_policy_register_import': True, 'source_ops_version': 82,
            'policy_name': 'Sandbox', 'original_init_and_bsd_callback_slots': [115, 116],
            'observation_storage': storage, 'runtime_verified': False}


def inspect_trust_cache_startup(data, image, np):
    """Check real bootstrap BL calls, not just an enabled switch or linked symbol.

    kernel_bootstrap_thread is local/private in this build. Inspect its actual
    N_SECT symbol and bounded __TEXT_EXEC body without promoting it to a provider.
    """
    table = next(offset for command, offset, length in image['commands'] if command == 2)
    symoff, count, stroff, strsize = struct.unpack_from('<4I', data, table + 8)
    require(symoff + count * 16 <= len(data) and stroff + strsize <= len(data),
            'Trust-cache startup symbols outside image')
    names, entries = {}, []
    for index in range(count):
        strx, kind, section, _, address = struct.unpack_from('<IBBHQ', data, symoff + index * 16)
        if kind & 0xe0 or kind & 0x0e != 0x0e or not address:
            continue
        require(strx < strsize, 'Trust-cache startup symbol name outside strings')
        end = data.find(b'\0', stroff + strx, stroff + strsize)
        require(end >= 0, 'Trust-cache startup symbol name unterminated')
        name = data[stroff + strx:end].decode()
        names.setdefault(name, set()).add((address, section))
        entries.append((address, section))
    required = ('_kernel_bootstrap_thread', '_mac_policy_initmach', '_trust_cache_runtime_init',
                '_load_static_trust_cache', '_machine_lockdown', '_nio_trust_cache_stage')
    for name in required[:-1]:
        require(len(names.get(name, ())) == 1, 'Real trust-cache startup symbol missing/ambiguous: ' + name)
    resolved = {name: next(iter(names[name])) for name in required[:-1]}
    start, section = resolved['_kernel_bootstrap_thread']
    ends = [address for address, sect in entries if sect == section and address > start]
    require(bool(ends), 'Trust-cache bootstrap body has no upper bound')
    end = min(ends)
    require(0 < end - start <= 0x2000 and (end - start) % 4 == 0,
            'Trust-cache bootstrap body has invalid bounds')
    text = next(s for s in image['segments'] if s['name'] == '__TEXT_EXEC')
    require(text['initprot'] & 4 and text['va'] <= start < end <= text['va'] + text['filesize'],
            'Trust-cache bootstrap body is not backed executable kernel text')
    at = np.backed_offset(image['segments'], start, end - start, len(data))
    calls = {name: [] for name in required[1:-1]}
    for offset in range(0, end - start, 4):
        word = struct.unpack_from('<I', data, at + offset)[0]
        if word & 0xfc000000 != 0x94000000:
            continue
        immediate = word & 0x03ffffff
        if immediate & 0x02000000:
            immediate -= 0x04000000
        target = (start + offset + immediate * 4) & ((1 << 64) - 1)
        for name in calls:
            if target == resolved[name][0]:
                calls[name].append(start + offset)
    for name, sites in calls.items():
        require(len(sites) == 1, 'Bootstrap must call real trust-cache path exactly once: ' + name)
    order = [calls[name][0] for name in required[1:-1]]
    require(order == sorted(order), 'Trust-cache runtime/static load must follow MAC policy and precede lockdown')
    require(len(names.get(required[-1], ())) == 1, 'Real trust-cache execution stage symbol missing/ambiguous')
    resolved[required[-1]] = next(iter(names[required[-1]]))
    return {'mode': 'actual-arm64-bootstrap-calls',
            'bootstrap': hex(start), 'body_bytes': end - start,
            'calls': {name: hex(sites[0]) for name, sites in calls.items()},
            'runtime_stage_symbol': hex(resolved['_nio_trust_cache_stage'][0]),
            'runtime_verified': False}


def inspect_native_vm_geometry(data, image, np):
    """Verify real arm_init stores, not a patch name or linked-only constant.

    R59's arm_init unconditionally includes apple_arm64_common.h. That header
    defines APPLE_ARM64_ARCH_FAMILY even for BCM2837, defeating the old guard
    and selecting16K above1GiB while native user maps are4K. Reject that binary
    without removing the real pmap PTE-group alignment checks.
    """
    table = next(offset for command, offset, _ in image['commands'] if command == 2)
    symoff, count, stroff, strsize = struct.unpack_from('<4I', data, table + 8)
    require(symoff + count * 16 <= len(data) and stroff + strsize <= len(data),
            'VM geometry symbols outside candidate')
    symbols, entries = {}, []
    for index in range(count):
        key, kind, section, _, address = struct.unpack_from('<IBBHQ', data, symoff + index * 16)
        if kind & 0xe0 or kind & 0x0e != 0x0e or not address:
            continue
        require(key < strsize, 'VM geometry symbol name outside table')
        end = data.find(b'\0', stroff + key, stroff + strsize)
        require(end >= 0, 'Unterminated VM geometry symbol')
        name = data[stroff + key:end].decode()
        symbols.setdefault(name, set()).add((address, section))
        entries.append((address, section))
    names = ('_arm_init', '_PAGE_SHIFT_CONST', '_page_shift_user32')
    for name in names:
        require(len(symbols.get(name, ())) == 1, 'VM geometry real definition absent/ambiguous: ' + name)
    resolved = {name: next(iter(symbols[name])) for name in names}
    begin, section = resolved['_arm_init']
    bounds = [address for address, sect in entries if sect == section and address > begin]
    require(bool(bounds), 'VM geometry arm_init has no function bound')
    end = min(bounds)
    require(0 < end - begin <= 0x6000 and (end - begin) % 4 == 0, 'Invalid arm_init bounds')
    text = next(segment for segment in image['segments'] if segment['name'] == '__TEXT_EXEC')
    require(text['initprot'] & 4 and text['va'] <= begin < end <= text['va'] + text['filesize'],
            'VM geometry arm_init is not backed executable text')
    at = np.backed_offset(image['segments'], begin, end - begin, len(data))
    targets = {resolved[name][0]: name for name in names[1:]}
    stores = {name: [] for name in names[1:]}
    registers = {}
    mask = (1 << 64) - 1
    for offset in range(0, end - begin, 4):
        pc = begin + offset
        word = struct.unpack_from('<I', data, at + offset)[0]
        rd, rn = word & 31, (word >> 5) & 31
        if word & 0x9f000000 == 0x90000000:  # ADRP
            immediate = ((word >> 29) & 3) | (((word >> 5) & 0x7ffff) << 2)
            if immediate & (1 << 20):
                immediate -= 1 << 21
            registers[rd] = (pc & ~4095) + (immediate << 12)
        elif word & 0xffc00000 == 0x91000000:  # ADD Xd,Xn,#imm
            value = registers.get(rn)
            registers.pop(rd, None)
            if value is not None and not word & (1 << 22):
                registers[rd] = (value + ((word >> 10) & 0xfff)) & mask
        elif word & 0x7f800000 == 0x52800000:  # MOVZ W/X
            registers[rd] = ((word >> 5) & 0xffff) << (((word >> 21) & 3) * 16)
        elif word & 0x7f800000 == 0x72800000:  # MOVK W/X
            old = registers.get(rd)
            registers.pop(rd, None)
            if old is not None:
                shift = ((word >> 21) & 3) * 16
                registers[rd] = (old & ~(0xffff << shift)) | (((word >> 5) & 0xffff) << shift)
        elif word & 0xffe0ffe0 in (0xaa0003e0, 0x2a0003e0):  # MOV X/W register
            value = registers.get((word >> 16) & 31)
            registers.pop(rd, None)
            if value is not None:
                registers[rd] = value & (mask if word >> 31 else 0xffffffff)
        elif word & 0xffc00000 == 0xb9000000:  # STR Wt,[Xn,#imm]
            base = registers.get(rn)
            address = None if base is None else base + ((word >> 10) & 0xfff) * 4
            if address in targets:
                value = registers.get(rd)
                require(value == 12, 'R59 native4K arm_init must directly store page shift12: ' + targets[address])
                stores[targets[address]].append(pc)
        elif word & 0xfc000000 == 0x94000000 or word & 0xfffffc1f == 0xd63f0000:
            for register in range(19):
                registers.pop(register, None)
        elif (word & 0x7c000000 == 0x14000000 or word & 0xff000010 == 0x54000000 or
              word & 0x7e000000 in (0x34000000, 0x36000000)):
            registers.clear()
        else:
            # Unknown register producers (notably R59 CSEL12/14) can never be
            # promoted to a proven constant or an address. Fail closed at STR.
            registers.pop(rd, None)
    for name, sites in stores.items():
        require(len(sites) == 1, 'arm_init must initialize native4K geometry exactly once: ' + name)
    return {'mode': 'actual-arm64-arm_init-stores', 'native_page_shift': 12,
            'user32_page_shift': 12, 'stores': {name: hex(sites[0]) for name, sites in stores.items()},
            'alignment_check_bypassed': False, 'runtime_verified': False}


def inspect_process_snapshot_provider(data, image, np, *, symbol='_nio_process_thread_snapshot',
                                     markers=(b'provider=real-xnu8796-readonly', b'PROCESS: malformed-core-snapshot', b'SCHED: tid='),
                                     row_words=40, row_capacity=8):
    """Require the actual strong core code and USB consumer, not a weak report."""
    table = next(offset for command, offset, _ in image['commands'] if command == 2)
    symoff, count, stroff, strsize = struct.unpack_from('<4I', data, table + 8)
    require(symoff + count * 16 <= len(data) and stroff + strsize <= len(data),
            'Process snapshot symbol table outside candidate')
    found, entries = [], []
    for index in range(count):
        strx, kind, section, desc, address = struct.unpack_from('<IBBHQ', data, symoff + index * 16)
        if kind & 0xe0 or kind & 0x0e != 0x0e or not address:
            continue
        require(strx < strsize, 'Process snapshot symbol name outside image')
        end = data.find(b'\0', stroff + strx, stroff + strsize)
        require(end >= 0, 'Process snapshot symbol name is unterminated')
        name = data[stroff + strx:end].decode()
        entries.append((address, section))
        if name == symbol:
            require(kind & 1 and not desc & 0x80, 'Process snapshot provider is not a strong external core definition')
            found.append((address, section))
    require(len(found) == 1, 'Real process snapshot provider missing/ambiguous')
    start, section = found[0]
    ends = [address for address, sect in entries if sect == section and address > start]
    require(bool(ends), 'Process snapshot provider has no bounded body')
    length = min(ends) - start
    require(128 <= length <= 0x2000 and length % 4 == 0, 'Process snapshot provider is a stub or has invalid bounds')
    require(any(s['name'] == '__TEXT_EXEC' and s['initprot'] & 4 and
                s['va'] <= start and start + length <= s['va'] + s['filesize']
                for s in image['segments']), 'Process snapshot provider is not source-kernel executable code')
    np.backed_offset(image['segments'], start, length, len(data))
    require(all(marker in data for marker in markers), 'Actual USB snapshot consumer/check absent')
    return {'mode': 'strong-core8796-readonly', 'symbol': symbol, 'address': hex(start), 'body_bytes': length,
            'row_capacity': row_capacity, 'row_words': row_words, 'runtime_verified': False}


def inspect_execution_snapshot_provider(data, image, np):
    report = inspect_process_snapshot_provider(data, image, np, symbol='_nio_execution_snapshot',
        markers=(b'provider=real-xnu8796-exception-entry', b'not-live-registers'), row_words=16)
    table = next(offset for command, offset, _ in image['commands'] if command == 2)
    symoff, count, stroff, strsize = struct.unpack_from('<4I', data, table + 8)
    names, entries = {}, []
    for index in range(count):
        key, kind, section, _, address = struct.unpack_from('<IBBHQ', data, symoff + index * 16)
        if kind & 0xe0 or kind & 0x0e != 0x0e or not address:
            continue
        end = data.find(b'\0', stroff + key, stroff + strsize)
        require(key < strsize and end >= 0, 'Exception observer symbol bounds')
        name = data[stroff + key:end].decode()
        names.setdefault(name, set()).add((address, section))
        entries.append((address, section))
    required = ('_nio_record_execution', '_sleh_synchronous', '_sleh_interrupt_handler_prologue')
    for name in required:
        require(len(names.get(name, ())) == 1, 'Exception observer missing/ambiguous: ' + name)
    target = next(iter(names[required[0]]))[0]
    sites = {}
    for name in required[1:]:
        start, section = next(iter(names[name]))
        ends = [address for address, sect in entries if sect == section and address > start]
        require(bool(ends), 'Exception observer caller has no body bound: ' + name)
        length = min(ends) - start
        require(4 <= length <= 0x10000 and length % 4 == 0, 'Exception observer caller bounds: ' + name)
        at = np.backed_offset(image['segments'], start, length, len(data))
        calls = []
        for offset in range(0, length, 4):
            word = struct.unpack_from('<I', data, at + offset)[0]
            if word & 0xfc000000 != 0x94000000:
                continue
            immediate = word & 0x3ffffff
            if immediate & 0x2000000:
                immediate -= 0x4000000
            if start + offset + immediate * 4 == target:
                calls.append(hex(start + offset))
        require(len(calls) == 1, 'Real exception entry must call observer exactly once: ' + name)
        sites[name] = calls[0]
    report.update(caller_sites=sites, latest_per_cpu=True, live_remote_read=False)
    return report


def inspect_native_pan_scopes(data, image, np):
    """Require actual PAN clear -> original copy -> PAN restore instructions."""
    exported = {name: address for address, names in np.exports(data, image).items() for name in names}
    pairs = (('_copyin', '__bcopyin'), ('_copyout', '__bcopyout'),
             ('_copyinstr', '__bcopyinstr'), ('_copyin_atomic32', '__copyin_atomic32'),
             ('_copyin_atomic64', '__copyin_atomic64'),
             ('_copyin_atomic32_wait_if_equals', '__copyin_atomic32_wait_if_equals'),
             ('_copyout_atomic32', '__copyout_atomic32'), ('_copyout_atomic64', '__copyout_atomic64'))
    table = next(offset for command, offset, _ in image['commands'] if command == 2)
    symoff, count, _, _ = struct.unpack_from('<4I', data, table + 8)
    bounds = []
    for index in range(count):
        _, kind, section, _, address = struct.unpack_from('<IBBHQ', data, symoff + index * 16)
        if not kind & 0xe0 and kind & 0x0e == 0x0e and address:
            bounds.append((address, section))

    def body(name):
        require(name in exported, 'Native PAN scope missing real symbol: ' + name)
        start = exported[name]
        sections = {section for address, section in bounds if address == start}
        require(len(sections) == 1, 'Ambiguous native PAN function section: ' + name)
        section = next(iter(sections))
        ends = [address for address, sect in bounds if sect == section and address > start]
        require(bool(ends), 'Unbounded native PAN function: ' + name)
        length = min(ends) - start
        require(4 <= length <= 0x10000 and length % 4 == 0, 'Invalid native PAN body: ' + name)
        require(any(s['name'] == '__TEXT_EXEC' and s['initprot'] & 4 and
                    s['va'] <= start and start + length <= s['va'] + s['filesize']
                    for s in image['segments']), 'Native PAN scope outside kernel text: ' + name)
        offset = np.backed_offset(image['segments'], start, length, len(data))
        return start, struct.unpack_from('<' + str(length // 4) + 'I', data, offset)

    checked = {}
    for name, target_name in pairs:
        require(target_name in exported, 'Missing original PAN copy target: ' + target_name)
        start, words = body(name)
        clears = [i for i, word in enumerate(words) if word == 0xd500409f]
        restores = [i for i, word in enumerate(words) if word == 0xd500419f]
        calls = []
        for index, word in enumerate(words):
            if word & 0xfc000000 != 0x94000000:
                continue
            immediate = word & 0x3ffffff
            if immediate & 0x2000000:
                immediate -= 0x4000000
            if start + index * 4 + immediate * 4 == exported[target_name]:
                calls.append(index)
        require(len(clears) == len(restores) == len(calls) == 1 and clears[0] < calls[0] < restores[0],
                'R66 missing or unordered native PAN clear/original-copy/restore: ' + name)
        checked[name] = {'clear': hex(start + clears[0] * 4), 'copy': hex(start + calls[0] * 4),
                         'restore': hex(start + restores[0] * 4), 'target': target_name}
    for name in ('_arm_init_cpu', '_arm_init_idle_cpu'):
        _, words = body(name)
        require(0xd500419f in words and 0xd500409f not in words,
                'Native PAN must remain enabled on CPU entry: ' + name)
    _, switch_words = body('_machine_switch_context')
    require(any(word & 0xffffffe0 == 0xd5384260 for word in switch_words),
            'Original context-switch PAN safety assertion absent')
    return {'mode': 'actual-arm64-native-PAN-scopes', 'copy_scopes': checked,
            'cpu_entries_pan_enabled': True, 'context_switch_check_retained': True,
            'global_pan_disabled': False, 'runtime_verified': False}


def inspect_aes_provider(data, image, np):
    spec = importlib.util.spec_from_file_location('nio_aes_build_gate', DEVICE / 'scripts/build-nio-aes.py')
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)
    builder.measure(data, np, linked=True)
    exports = {name: address for address, names in np.exports(data, image).items() for name in names}
    expected = {'__ZN16IOAESAccelerator10gMetaClassE': builder.META + builder.SHIFT,
                '__ZTV16IOAESAccelerator': builder.TABLE + builder.SHIFT,
                '__ZN16IOAESAcceleratorC2EPK11OSMetaClass': builder.TEXT + 0x38 + builder.SHIFT,
                '__ZN16IOAESAcceleratorD2Ev': builder.TEXT + 0x78 + builder.SHIFT}
    for name, value in expected.items():
        require(exports.get(name) == value, 'Actual20F66 AES base alias missing/wrong: ' + name)
    for name in ('__ZN9NativeAES5startEP9IOService', '__ZTV9NativeAES',
                 '_native_aes_kat_status', '_native_aes_interface_status', '_native_aes_registered',
                 '_native_aes_completed', '_native_aes_unsupported_key',
                 '_native_aes_last_unsupported_selector', '_native_aes_nonce_key_uses',
                 '_native_aes_fairplay_key_uses', '_native_aes_bytes', '_native_aes_ticks'):
        require(name in exports, 'Actual SoftwareAES provider absent: ' + name)
    for marker in (b'NativeAESSoftwareKeysOnly', b'provider=real-SoftwareAES20F66',
                   b'UniXNU software AES key 0x8a4\0', b'UniXNU software AES key 0x899\0',
                   b'/chosen\0', b'unique-chip-id\0', b'nonce_uses=', b'last_selector=',
                   b'apple-hardware-key=0'):
        require(marker in data, 'AES provider/consumer not connected')
    table = exports['__ZTV9NativeAES']
    start = np.backed_offset(image['segments'], table + 16, 181 * 8, len(data))
    slots = struct.unpack_from('<181Q', data, start)
    require(slots[86] == exports['__ZN9NativeAES5startEP9IOService'], 'Actual AES start vtable dispatch differs')
    for index, name in ((169, '__ZN9NativeAES10performAESEPvS0_P4taskyP7IOAESIV14IOAESOperationP12IOAESKeyDataPFvS0_iES0_'),
                        (170, '__ZN9NativeAES10performAESEP18IOMemoryDescriptorS1_yP7IOAESIV14IOAESOperationP12IOAESKeyDatayyPFvPviES7_')):
        require(name in exports and slots[index] == exports[name], 'Actual20F66 AES request dispatch differs')
    for name in ('_SHA256_Init', '_SHA256_Update', '_SHA256_Final'):
        require(name in exports, 'Real SHA256 provider missing for local AES KDF: ' + name)
    return {'mode': 'real-SoftwareAES-measured20F66', 'original_slots': 181,
            'base_instance_size': 0x120, 'software_keys_only': True,
            'fixed_software_source': builder.SOURCE, 'local_selectors': ['0x8a4', '0x899'],
            'key_scope': 'public UID-derived local software keys, not Apple hardware keys or protected secrets',
            'darwin26_abi_enabled': False, 'runtime_verified': False}


def inspect_kernel(path, framework, require_usb=False, require_ufs=False):
    data = path.read_bytes()
    require(struct.unpack_from('<4I', data) == (0xfeedfacf, 0x100000c, 0, 2), 'Candidate is not arm64 MH_EXECUTE')
    sys.path.insert(0, str(framework / 'kits/XnuPrelink'))
    import native_prelink as np
    image = np.macho(data)
    symbols = {name: address for address, names in np.exports(data, image).items() for name in names}
    address = symbols['_version']
    at = np.backed_offset(image['segments'], address, 1, len(data))
    end = data.find(b'\0', at, at + 512)
    require(end > at, 'Kernel version symbol bounds')
    version = data[at:end].decode('ascii')
    require('xnu-8796.101.5' in version and 'ARM64' in version, 'Candidate _version is not the current public8796 build')
    marker = symbols['_kalloc_sparse_prelink_index_version']
    at = np.backed_offset(image['segments'], marker, 4, len(data))
    require(struct.unpack_from('<I', data, at)[0] == 1, 'Missing source sparse-prelink implementation')
    process_report, execution_report, sysctl_report, abort_report, exit_report, desktop_exit_report, ioclient_report = (None,) * 7
    if require_usb:
        process_report = inspect_process_snapshot_provider(data, image, np)
        execution_report = inspect_execution_snapshot_provider(data, image, np)
        sysctl_report = inspect_process_snapshot_provider(data, image, np, symbol='_nio_sysctl_snapshot',
            markers=(b'provider=real-xnu8796-sysctl', b'SYSCTLMAP:', b'malformed-or-unavailable'), row_words=32)
        abort_report = inspect_process_snapshot_provider(data, image, np, symbol='_nio_abort_snapshot',
            markers=(b'provider=real-xnu8796-original-kcdata', b'ABORT_DESC:', b'ABORT_PAYLOAD:'), row_words=208)
        exit_report = inspect_process_snapshot_provider(data, image, np, symbol='_nio_exit_snapshot',
            markers=(b'provider=real-xnu8796-original-exit', b'EXITROW:', b'EXITMAP:'), row_words=24)
        desktop_exit_report = inspect_process_snapshot_provider(data, image, np, symbol='_nio_desktop_exit_snapshot',
            markers=(b'provider=real-xnu8796-original-exit-context', b'DESKROW:', b'DESKDESC:',
                     b'own-saved-context-not-guaranteed-fault-PC'), row_words=128)
        ioclient_report = inspect_process_snapshot_provider(data, image, np, symbol='_nio_ioclient_snapshot',
            markers=(b'provider=real-xnu8796-call-lifecycle', b'IOCHEAD:', b'IOCMAP:'), row_words=24, row_capacity=32)
        require('_nio_ioclient_record' in symbols, 'Real connection lifecycle recorder missing')
        for name in ('_nio_data_snapshot', '_native_ram_block_volume_seed', '_native_ram_volatile_only',
                     '_native_owner_data_stage', '_native_owner_data_status',
                     '__ZTV14NativeRamBlock', '_nio_cache_snapshot',
                     '_native_owner_cache_stage', '_native_owner_cache_status',
                     '_native_owner_cache_authorized', '_native_owner_cache_path_bound',
                     '_native_verified_block_volume_authorized'):
            require(name in symbols, 'R78 actual SystemOS consumer/provider absent: ' + name)
        for marker in (b'provider=real-kern_exec-SystemOS',
                       b'/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64',
                       b'offline owner SystemOS mount failed: %d'):
            require(marker in data, 'R78 actual SystemOS mount/path consumer absent')
        require(b'provider=real20F66-volatile-only' in data and b'860461EF-E192-4C51-990E-05A1507853D1' in data,
                'Actual volatile Data provider and consumer missing')
        v=np.backed_offset(image['segments'],symbols['_native_ram_volatile_only'],4,len(data))
        require(struct.unpack_from('<I',data,v)[0]==1,'RAM persistence boundary compiled out')
        require('_native_owner_cache_dyld_flags' not in symbols and
                '_native_owner_cache_carrier_accepts' not in symbols,
                'SystemOS mounting must not introduce no-ignition/carrier experiments')
        for name in ('_native_usb_debug_probe', '_nio_usb_debug_startup', '_nio_usb_debug_register'):
            require(name in symbols, 'USB candidate missing linked symbol: ' + name)
        for marker in (b'NIOUSB InitIOKit hook', b'NIOUSB probe enable=', b'j716f-usb', b'J716FDBG01'):
            require(marker in data, 'USB candidate missing code/descriptor: ' + marker.decode())
    matching_report, storage_report, trust_report, security_report, vm_report, pan_report, aes_report, sandbox_report, gop_report = (None,) * 9
    if require_ufs:
        for name in ('_nio_gpu_request','_native_gpu_probe','_native_gpu_rows','_native_gpu_step',
                     '_native_adreno_publish','_native_adreno_published_service',
                     '__ZTV20NioGpuHardwareClient','__ZTV21NioGpuHardwareService'):
            require(name in symbols,'Actual A650 hardware provider absent:'+name)
        for marker in (b'provider=real-A650-hardware-only',b'NioKernelHardwareTestOnly',b'NioA650HardwareTest'):
            require(marker in data,'Actual A650 request/status boundary missing')
        require('__ZTV19AGXDeviceUserClient' not in symbols and '__ZTV14AGXAccelerator' not in symbols,
                'Historical Apple accelerator ABI must not leak into A650 hardware stage')
        aes_report = inspect_aes_provider(data, image, np)
        pan_report = inspect_native_pan_scopes(data, image, np)
        vm_report = inspect_native_vm_geometry(data, image, np)
        security_report = inspect_security_registration(data, image, np)
        sandbox_report = inspect_sandbox_provider(data, image, np)
        gop_spec=importlib.util.spec_from_file_location('linked_gop_contract',DEVICE/'scripts/build-nio-gop.py')
        gop=importlib.util.module_from_spec(gop_spec);gop_spec.loader.exec_module(gop)
        _, display_slots=gop.measure(data,np,linked=True)
        for name in ('_native_legacy_display_probe','_native_legacy_display_late_probe',
                     '_native_legacy_display_allocate','__ZTV19NativeLegacyDisplay',
                     '_native_legacy_gop_mapping_observed','_native_legacy_registration_observed',
                     '_native_legacy_transfer_observed','_native_legacy_retirement_observed'):
            require(name in symbols,'Actual CPU GOP display missing: '+name)
        owned_at=np.backed_offset(image['segments'],symbols['__ZTV19NativeLegacyDisplay']+16,338*8,len(data))
        owned_slots=struct.unpack_from('<338Q',data,owned_at)
        text=next(s for s in image['segments']if s['name']=='__TEXT_EXEC')
        for i in gop.PURE:
            require(text['va']<=owned_slots[i]<text['va']+text['filesize'], 'GOP pure backend slot unresolved: '+str(i))
        frame_info = gop.inspect_frame_info_backend(data, np)
        console_state = inspect_console_state_storage(data, image, np)
        for name in ('_nio_console_enqueue','_nio_console_dequeue','_nio_console_async_start','_nio_console_renderer',
                     '_nio_console_cells','_nio_console_qstate','_nio_console_queue'):
            require(name in symbols,'Actual asynchronous console provider missing:'+name)
        require('_nio_console_text_phase' in symbols and '_nio_volatile_open_result' in symbols,
                'Actual console printf gate and final state-open observer must be compiled, not just configured')
        for caller,callee in (('_conslog_putc','_nio_console_text_phase'),('_cons_putc_locked','_nio_console_text_phase'),
                              ('_is_io_service_open_extended','_nio_volatile_open_result')):
            a=symbols.get(caller);require(a is not None,'Actual producer absent:'+caller)
            ends=[v for v in symbols.values() if v>a and v<a+0x10000]
            n=min(ends)-a if ends else 0
            require(n>0,'Actual producer range absent:'+caller)
            at=np.backed_offset(image['segments'],a,n,len(data));calls=[]
            for i in range(0,n-3,4):
                w=struct.unpack_from('<I',data,at+i)[0]
                if w&0xfc000000 not in (0x14000000,0x94000000):continue
                imm=w&0x3ffffff
                if imm&0x2000000:imm-=0x4000000
                if a+i+imm*4==symbols[callee]:calls.append(a+i)
            require(calls,'Actual producer did not compile its consumer call:'+caller+' -> '+callee)
        require(b'CONSOLE: abi=' in data and '_native_legacy_prepare_scanout' in symbols,
                'Actual console status/scanout consumer missing')
        hid_slots = gop.measure_hid(data,np,linked=True)
        gop.measure_edge(data,np,linked=True)
        require('_nio_touch_edge_report' in symbols and b'source=real20F66-physical-only' in data and b'touch.edge.status' in data,
                'Actual20F66 physical edge metadata provider/USB consumer missing')
        for name in ('__ZTV16NioHidInput20F66','_nio_virtual_home_report','_nio_physical_hid_report',
                     '_nio_nvt_copy_touch','_nio_nvt_report','_native_touch_stage'):
            require(name in symbols,'Actual20F66 input/sensor provider missing: '+name)
        hid_at=np.backed_offset(image['segments'],symbols['__ZTV16NioHidInput20F66']+16,207*8,len(data))
        hid_owned=struct.unpack_from('<207Q',data,hid_at)
        require(hid_owned[181]==hid_slots[181] and
                text['va']<=hid_owned[180]<text['va']+text['filesize'],
                'Input must use original20F66 handleReport and concrete report descriptor')
        for name in ('__ZTV13AppleKeyStore','_native_keyevents_allocate','_native_keystore_probe',
                     '_nio_keyevents_event','_nio_keyevents_interests','_nio_keyevents_general_interests',
                     '_native_hid_input_probe','_nio_hid_stage','_nio_hid_family_status','_nio_hid_event_status',
                     '_nio_chinese_preference_blob','_nio_locale_stage','_nio_locale_status',
                     '__ZTV23AppleKeyStoreUserClient','_nio_volatile_no_passcode_environment',
                     '_nio_volatile_state_event','_nio_state_opens','_nio_state_calls','_nio_state_queries',
                     '_nio_state_refusals','_nio_state_last_selector','_nio_state_last_status','_nio_state_environment_status'):
            require(name in symbols,'Actual bounded volatile-state/notification lifecycle absent: '+name)
        require('_native_aks_device_id' not in symbols and b'NioVerifiedBlankVolatileReadOnly' in data,
                'Only bounded readonly client under original Sandbox class identity may be linked')
        require('_native_aks_encode_state' in symbols and b'provider=official42ff83e-notify-volatile-state' in data and
                b'StateQueriesAvailable' in data and b'VOLATILESTATE:' in data,
                'Actual verified-volatile state consumer/properties missing')
        gop_report={'mode':'measured20F66CPU-GOP','virtual_entries':338,'instance_bytes':0x1660,
                    'frame_info_slot212':frame_info,'console_handoff_state':console_state,
                    'original_family_instructions_unchanged':True,'original_IOSurface_instructions_unchanged':True,
                    'actual_boot_call_sites':{},'runtime_verified':False}
        for name in ('_native_legacy_display_probe','_native_legacy_display_late_probe'):
            target=symbols[name];sites=[]
            for section in (v for seg in image['segments']for v in seg['sections']if v['name']=='__text'and seg['name']=='__TEXT_EXEC'):
                code_at=np.backed_offset(image['segments'],section['va'],section['size'],len(data))
                code=data[code_at:code_at+section['size']]
                for offset in range(0,len(code)-3,4):
                    word=struct.unpack_from('<I',code,offset)[0]
                    if word&0xfc000000!=0x94000000:continue
                    imm=word&0x3ffffff
                    if imm&(1<<25):imm-=1<<26
                    if section['va']+offset+4*imm==target:sites.append(hex(section['va']+offset))
            require(sites,'CPU GOP boot hook has no actual source call: '+name)
            gop_report['actual_boot_call_sites'][name]=sites
        trust_report = inspect_trust_cache_startup(data, image, np)
        matching_report = inspect_ufs_matching(data, image, symbols, np)
        pin = json.loads((DEVICE / 'scripts/prelink-storage-bindings-20F66.json').read_text())
        storage_report = inspect_storage_class(data, image, symbols, np, pin, linked=True)
        for name in ('_native_ufs_probe_calls', '_native_ufs_root_step', '_native_ufs_store_read',
                     '_native_ufs_progress_text', '__ZN9NativeUfs5startEP9IOService',
                     '_nio_security_stage', '_nio_security_img4_version', '_nio_security_amfi_version',
                     '_nio_security_owner_mode', '_PAGE_SHIFT_CONST', '_page_shift_user32'):
            require(name in symbols, 'UFS candidate missing linked symbol: ' + name)
        for marker in (b'NATIVE_UFS', b'NativeUfs: published',
                       UFS_OS_UUID.encode(), UFS_SYSTEMOS_UUID.encode(), b'native-ufs-root'):
            require(marker in data, 'UFS candidate missing code/root identity: ' + marker.decode())
        for old in OLD_ROOT_UUIDS:
            require(old.encode() not in data, '21H461 root UUID leaked into UFS candidate: ' + old)
        for name in ('_native_owner_root_trust_enabled', '_native_owner_root_apple_autherr',
                     '_native_owner_root_checkpoint', '_native_owner_root_accepted',
                     '_native_verified_block_root_authorized', '_native_ufs_pin_status',
                     '_native_ufs_pin_windows', '_native_ufs_pin_bytes'):
            require(name in symbols, 'Real mounted-media/content provider absent: ' + name)
        at = np.backed_offset(image['segments'], symbols['_native_owner_root_trust_enabled'], 4, len(data))
        require(struct.unpack_from('<I', data, at)[0] == 1, 'Mounted-media acceptance was compiled out')
        for marker in (b'NIO20F66-local-readonly-content', b'ROOTBIND: apple_autherr=',
                       b'local-content-not-apple-seal', b'full pinned window SHA256'):
            require(marker in data, 'Root content/binding observation absent: ' + marker.decode())
    return {'sha256': hashlib.sha256(data).hexdigest(), 'bytes': len(data), 'version_symbol': version,
            'sparse_prelink_marker': 1, 'usb_linkage_checked': require_usb,
            'ufs_linkage_checked': require_ufs, 'ufs_matching': matching_report,
            'storage_class_identity': storage_report, 'trust_cache_startup': trust_report,
            'security_registration': security_report, 'sandbox_provider': sandbox_report, 'CPU_GOP_display': gop_report,
            'native_vm_geometry': vm_report,
            'native_pan_scopes': pan_report, 'aes_provider': aes_report,
            'process_snapshot_provider': process_report, 'execution_snapshot_provider': execution_report,
            'sysctl_snapshot_provider': sysctl_report, 'abort_snapshot_provider': abort_report,
            'exit_snapshot_provider': exit_report, 'desktop_exit_snapshot_provider': desktop_exit_report,
            'ioclient_lifecycle_provider': ioclient_report,
            'runtime_qualified': False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--framework', type=Path, required=True)
    parser.add_argument('--soc', type=Path)
    parser.add_argument('--source', type=Path)
    parser.add_argument('--inputs', type=Path)
    parser.add_argument('--donor', type=Path, help='External, decoded Apple20F66 arm64 input; never committed')
    parser.add_argument('--verify-large', action='store_true')
    parser.add_argument('--kernel', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--require-runtime', action='store_true')
    args = parser.parse_args(argv)
    config, report = load_shared(args.framework.resolve(), args.soc, args.source)
    donor_path = args.donor or (Path(os.environ['UNIXNU_KERNELCACHE']) if os.environ.get('UNIXNU_KERNELCACHE') else None)
    require(donor_path is not None and donor_path.is_file(), 'Pass --donor or UNIXNU_KERNELCACHE; proprietary inputs are external')
    report['donor'] = inspect_donor(donor_path.read_bytes(), config, args.framework)
    if args.inputs:
        report['inputs'] = inspect_inputs(args.inputs, config, args.verify_large)
    if args.kernel:
        report['kernel'] = inspect_kernel(args.kernel, args.framework, require_usb=True,
                                          require_ufs=config['qualification'].get('ufs_bringup_stage') is True)
    report['phone_changed'] = False
    report['runtime_blockers'] = ['20F66 UFS archive linked; runtime controller/DMA/block-read/root-mount evidence still pending',
                                  'display/HID/AES ABI migration pending',
                                  '20F66 permanent Data and safe 128GB deployment range not yet qualified',
                                  'No current iOS16 USB/CRC-screen runtime evidence']
    text = json.dumps(report, indent=2, ensure_ascii=False) + '\n'
    print(text)
    if args.output:
        require(args.output.suffix == '.json' and args.output.parent.is_dir(), 'Output must be an existing-parent JSON audit path')
        args.output.write_text(text, encoding='utf-8')
    if args.require_runtime:
        print('BLOCKED: source/input qualification is not authorization to deploy or reuse the892 root.', file=sys.stderr)
        return 3
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (ValueError, KeyError, OSError, struct.error, subprocess.CalledProcessError) as error:
        print('iOS16 TARGET AUDIT FAILED: ' + str(error), file=sys.stderr)
        raise SystemExit(2)
