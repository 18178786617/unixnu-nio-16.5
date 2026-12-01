#!/usr/bin/env python3
"""Fail early on any UFS stage input that is not the measured 20F66 target."""
import ast
import hashlib
import json
from pathlib import Path
import plistlib
import re
import tomllib

DEVICE = Path(__file__).resolve().parents[1]
OS_UUID = '97A3EB1A-5218-4936-BC85-9574EC2C8CC9'
SYSTEMOS_UUID = '556915A0-5005-4DE5-B3E4-6B489DBB4C1A'
OLD_UUIDS = ('04769D26-2CA0-4825-B443-E2E5F88300F2',
             '8846FE78-2910-4297-AF97-D59BB6F8FC16',
             '9232A33A-5F8A-4A09-9A43-E7D8BCFCF4BC')


def require(condition, message):
    if not condition:
        raise SystemExit('UFS BRING-UP REFUSED: ' + message)


def main():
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
    require('build/nio-ufs/libNioUfs.a' not in defconfig,
            'UFS archive force-loaded twice; shared XNU build already adds the sheng path')
    builder = (DEVICE / 'scripts/build-nio-ufs.py').read_text()
    require('build/sheng-ufs/libShengUfs.a' in builder,
            'NioUfs archive not published at the shared UFS link path')
    for symbol in ('_native_ufs_probe_calls', '_native_ufs_root_step', '_native_ufs_store_read',
                   '_native_ufs_progress_text', '__ZN9NativeUfs5startEP9IOService'):
        require(symbol in builder, 'UFS archive symbol check lost: ' + symbol)
    for name in ('NATIVE_AES', 'NATIVE_IOSTORAGE', 'NATIVE_VIRTIO_BLOCK', 'NATIVE_RAM_BLOCK',
                 'NATIVE_LEGACY_DISPLAY', 'NATIVE_MOBILE_DISPLAY', 'NATIVE_ADRENO'):
        require('CONFIG_XNU_%s=n' % name in defconfig, 'unqualified transport enabled: ' + name)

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
    print(json.dumps({'profile': 'ios-16.5-20F66', 'stage': 'UFS-only bring-up',
                      'patch_count': len(names), 'storage_headers': len(provenance['headers']),
                      'root_volume': OS_UUID, 'systemos_volume': SYSTEMOS_UUID,
                      'runtime_qualified': False, 'partition_write': False, 'passed': True},
                     indent=2))


if __name__ == '__main__':
    main()
