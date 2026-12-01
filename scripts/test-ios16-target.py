#!/usr/bin/env python3
"""Execute real source/input audit refusal controls without editing reference inputs."""
import argparse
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


def security_controls(audit, framework, donor, refused):
    """Reject wrong actual-donor bytes/imports rather than accept symbol strings."""
    sys.path.insert(0, str(framework / 'kits/XnuPrelink'))
    import native_prelink as np
    good = donor.read_bytes()
    image = np.macho(good)
    report = audit.inspect_security_registration(good, image, np, donor=True)
    if report['amfi_trustcache_version'] != 3 or len(report['code_ranges']) != 4:
        raise AssertionError('Actual20F66 registration evidence incomplete')
    for label, address in (
        ('altered original AMFI wrapper', 0xfffffff005707320),
        ('altered original AMFI full initializer', 0xfffffff005706c54),
        ('altered original Image4 main', 0xfffffff0056f439c),
        ('wrong Image4 original entry', 0xfffffff007a0c2c8),
        ('wrong real Image4 registration import', 0xfffffff0056fcea8),
        ('wrong real AMFI registration import', 0xfffffff00571b008),
        ('wrong original AMFI TrustCache version', 0xfffffff006cb64b8),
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
        ('R57 missing original AMFI initializer', lambda c, s: c['kernel']['prelink'].pop('early_security_init')),
        ('old21H461 AMFI initializer', lambda c, s: c['kernel']['prelink'].update(early_security_init='com.apple.driver.AppleMobileFileIntegrity=0xfffffff005ab4ae0')),
        ('Image4 actual chosen policy missing', lambda c, s: c['adt']['chosen']['u32'].pop('mix-n-match-prevention-status')),
        ('Image4 AP security mode mismatch', lambda c, s: c['adt']['chosen']['u32'].update({'effective-security-mode-ap': 0})),
        ('root binding audit switched off', lambda c, s: s.update(XNU_OWNER_ROOT_AUDIT=False)),
        ('root mounted-media acceptance switched off', lambda c, s: s.update(XNU_OWNER_ROOT_TRUST=False)),
        ('unqualified second transport', lambda c, s: s.update(XNU_NATIVE_AES=True)),
        ('missing UFS root arg', lambda c, s: c['payload'].update(kernel_args=[a for a in c['payload']['kernel_args'] if a != 'native-ufs-root=1'])),
        ('UFS ABI overclaim', lambda c, s: c['qualification'].update(storage_abi_qualified=True)),
        ('runtime overclaim', lambda c, s: c['qualification'].update(runtime_qualified=True)),
    ]
    refused = []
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
    security_controls(audit, args.framework, args.donor, refused)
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
                      'refusal_controls': refused, 'passed': True, 'runtime_qualified': False}, indent=2))


if __name__ == '__main__':
    main()
