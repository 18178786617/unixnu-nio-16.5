#!/usr/bin/env python3
"""Install only explicit source-stage adapters into a pinned UniXNU checkout."""
import argparse
import ast
import hashlib
import json
from pathlib import Path
import shutil
import subprocess

DEVICE = Path(__file__).resolve().parents[1]
FRAMEWORK_COMMIT = '04573c510c5fd4892ca6948739389141cc9e05f5'


def adapt_ufs_root_gates(text):
    """Allow only this pinned UFS content provider at the two mounted-media gates.

    This is the same two transport clauses used by the actual892 workflow,
    now paired with full20F66 window SHA verification instead of UUID-only
    acceptance. No optional probe, source-storage or second transport is faked.
    """
    edits = (
        ('[ "$OWNER_ROOT_PROBE" != 1 ] && [ "${XNU_SOURCE_STORAGE:-0}" != 1 ]; then',
         '[ "$OWNER_ROOT_PROBE" != 1 ] && [ "${XNU_SOURCE_STORAGE:-0}" != 1 ] && [ "${XNU_NATIVE_UFS:-0}" != 1 ]; then'),
        ('{ [ "${XNU_NATIVE_VIRTIO_BLOCK:-0}" != 1 ] && [ "${XNU_SOURCE_STORAGE:-0}" != 1 ]; }; }; then',
         '{ [ "${XNU_NATIVE_VIRTIO_BLOCK:-0}" != 1 ] && [ "${XNU_SOURCE_STORAGE:-0}" != 1 ] && [ "${XNU_NATIVE_UFS:-0}" != 1 ]; }; }; then'),
    )
    for old, new in edits:
        if text.count(new) == 1 and old not in text:
            continue
        if text.count(old) != 1:
            raise ValueError('Pinned UFS mounted-media gate anchor mismatch')
        text = text.replace(old, new, 1)
    return text


def adapt_readonly_systemos_gate(text):
    """Mount only the pinned native union, without no-ignition commpage changes.

    The upstream union dependency on CACHE_STARTUP would otherwise enable a
    separate dyld flag experiment. R78 justifies mounting existing SystemOS,
    not changing original dyld selection or disabling its failure paths.
    """
    old = ('if [ "$OWNER_UNION_SYSTEMOS" = 1 ] && { [ "$OWNER_CACHE_STARTUP" != 1 ] || [ "$OWNER_CRYPTEX_FILES" != 0 ]; }; then\n'
           "  echo 'Owner union composition requires authenticated startup and no fallback-path experiment' >&2")
    new = ('if [ "$OWNER_UNION_SYSTEMOS" = 1 ] && { [ "$OWNER_CACHE_MOUNT" != 1 ] || [ "$OWNER_ROOT_TRUST" != 1 ] || [ "$OWNER_CACHE_STARTUP" != 0 ] || [ "$OWNER_CRYPTEX_FILES" != 0 ]; }; then\n'
           "  echo 'NIO native union requires exact read-only root/cache binding, no dyld flag or fallback experiment' >&2")
    if text.count(new) == 1 and old not in text:
        return text
    if text.count(old) != 1:
        raise ValueError('Pinned readonly SystemOS union gate anchor mismatch')
    return text.replace(old, new, 1)


def adapt_volatile_data_gate(text):
    """Explicit NIO volatile-only gate; do not enable or replace boot manifests."""
    old = 'if [ "$OWNER_DATA_MOUNT" = 1 ] && [ "$OWNER_BOOT_MANIFEST" != 1 ]; then'
    new = ('if [ "${XNU_NIO_VOLATILE_DATA:-0}" = 1 ] && { [ "$NATIVE_RAM_BLOCK" != 1 ] || [ "$OWNER_DATA_MOUNT" != 1 ] || '
           '[ "$OWNER_ROOT_TRUST" != 1 ] || [ "$OWNER_CACHE_MOUNT" != 1 ] || [ "$OWNER_BOOT_MANIFEST" != 0 ]; }; then\n'
           "  echo 'NIO volatile Data requires original pinned root/cache and RAM-only provider, no replacement manifest' >&2\n"
           '  exit 1\nfi\n'
           'if [ "$OWNER_DATA_MOUNT" = 1 ] && [ "$OWNER_BOOT_MANIFEST" != 1 ] && [ "${XNU_NIO_VOLATILE_DATA:-0}" != 1 ]; then')
    if text.count(new)==1 and old not in text:return text
    if text.count(old)!=1:raise ValueError('Pinned volatile Data gate anchor mismatch')
    text=text.replace(old,new,1)
    oldflag='-DXNU_OWNER_DATA_MOUNT=$OWNER_DATA_MOUNT -DXNU_NATIVE_RAM_BLOCK=$NATIVE_RAM_BLOCK'
    newflag=oldflag+' -DXNU_NIO_VOLATILE_DATA=${XNU_NIO_VOLATILE_DATA:-0}'
    if text.count(oldflag)!=1:raise ValueError('Pinned volatile Data compiler flag anchor mismatch')
    return text.replace(oldflag,newflag,1)


def adapt_console_compile_flags(text):
    """8796 per-file CFLAGS reach the three actual console translation units."""
    marker = '# NIO real console byte path: actual8796 per-object compiler flags'
    names = ('serial_console.o', 'pe_kprintf.o', 'printf.o', 'IOUserClient.cpo')
    lines = '\n'.join('EXTRA_MAKE_ARGS+=("'+name+'_CFLAGS_ADD=-DXNU_NIO_VOLATILE_DATA=${XNU_NIO_VOLATILE_DATA:-0}")' for name in names)
    block = marker + '\n' + lines + '\n'
    if marker in text:
        if text.count(block) != 1:raise ValueError('Ambiguous NIO console compiler flags')
        return text
    anchor = 'OWNER_CACHE_STAMP=$ROOT/build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/.owner-cache-mount-mode'
    if text.count(anchor) != 1:raise ValueError('Pinned NIO console make-site anchor mismatch')
    return text.replace(anchor,block+anchor,1)


def adapt_chosen_children(text):
    """Preserve explicit typed /chosen children in the pinned shared ADT writer."""
    old_properties = "    chosen += typed_properties(platform.get('chosen', {}))"
    new_properties = """    # NIO explicit chosen-child handoff (R58 original Image4 policy input).
    chosen_config = platform.get('chosen', {})
    chosen += typed_properties({kind: value for kind, value in chosen_config.items() if kind in PROPERTY_TYPES})"""
    old_children = "    children = [node('chosen', chosen, [node('memory-map', mappings), node('manifest-properties')])]"
    new_children = """    chosen_children = [node('memory-map', mappings), node('manifest-properties')]
    for name, table in chosen_config.items():
        if name in PROPERTY_TYPES:
            continue
        if name in ('memory-map', 'manifest-properties') or not isinstance(table, dict):
            raise Error('Refuse configured reserved/invalid chosen child: ' + name)
        chosen_children.append(platform_node(name, table))
    children = [node('chosen', chosen, chosen_children)]"""
    for old, new in ((old_properties, new_properties), (old_children, new_children)):
        if text.count(new) == 1 and old not in text:
            continue
        if text.count(old) != 1:
            raise ValueError('Pinned chosen-child adapter anchor mismatch')
        text = text.replace(old, new, 1)
    ast.parse(text)
    return text


def adapt_native_pan_flags(text):
    """8796 consumes RC_NONARCH_CFLAGS, not the later CFLAGS_EXTRA variable.

    Connect only PAN: enabling every dormant extra flag would also change the
    crypto/boot-progress paths without current-runtime qualification. Preserve
    any existing RC_NONARCH_CFLAGS, native guards and original copyio recovery.
    """
    old = '  CFLAGS_EXTRA="$EXTRA_CFLAGS" "${EXTRA_MAKE_ARGS[@]}"'
    new = ('  CFLAGS_EXTRA="$EXTRA_CFLAGS" '
           'RC_NONARCH_CFLAGS="${RC_NONARCH_CFLAGS:-} -DXNU_NATIVE_PAN=$NATIVE_PAN" '
           '"${EXTRA_MAKE_ARGS[@]}"')
    if text.count(new) == 1 and old not in text:
        return text
    if text.count(old) != 1:
        raise ValueError('Pinned8796 PAN make-argument anchor mismatch')
    return text.replace(old, new, 1)


def prepare(framework):
    framework = framework.resolve()
    revision = subprocess.check_output(['git', '-C', str(framework), 'rev-parse', 'HEAD'], text=True).strip()
    if revision != FRAMEWORK_COMMIT:
        raise ValueError('Unexpected UniXNU revision')
    profile = framework / 'profiles/os/ios-16.5-20F66'
    shutil.copytree(DEVICE / 'os-profiles/ios-16.5-20F66', profile, dirs_exist_ok=True)
    # ArmCpu is selected as a component so the shared dependency audit remains
    # intact. Its board adapter must run at the actual component compile site.
    script = framework / 'scripts/build-arm-driver.py'
    text = script.read_text(encoding='utf-8')
    marker = '# NIO iOS16 ArmCpu implemented-range adapter'
    if marker not in text:
        anchor = "destination = out / (component + '.o')"
        if text.count(anchor) != 1:
            raise ValueError('ArmCpu compile-site anchor mismatch')
        hook = '''# NIO iOS16 ArmCpu implemented-range adapter
if identifier == 'ArmCpu':
    import importlib.util
    adapter = ROOT / 'scripts/build-nio-armcpu.py'
    spec = importlib.util.spec_from_file_location('nio_armcpu_adapter', adapter)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    original = source.read_text()
    adapted = module.adapt(original)
    if adapted != original:
        local = out / 'ArmCpu-nio.cpp'
        local.write_text(adapted)
        source = local
'''
        text = text.replace(anchor, hook + '\n' + anchor)
        ast.parse(text)
        script.write_text(text, encoding='utf-8', newline='\n')
    gate = framework / 'scripts/build-xnu-4k-baseline.sh'
    original = gate.read_text(encoding='utf-8')
    adapted = adapt_console_compile_flags(adapt_volatile_data_gate(adapt_readonly_systemos_gate(adapt_native_pan_flags(adapt_ufs_root_gates(original)))))
    if adapted != original:
        subprocess.run([shutil.which('bash') or 'bash', '-n'], input=adapted.encode('utf-8'), check=True)
        gate.write_text(adapted, encoding='utf-8', newline='\n')
    adt = framework / 'scripts/unixnu/devicetree.py'
    original_adt = adt.read_text(encoding='utf-8')
    adapted_adt = adapt_chosen_children(original_adt)
    if adapted_adt != original_adt:
        adt.write_text(adapted_adt, encoding='utf-8', newline='\n')
    # Use the selected, pinned SoftwareAES source, but never its recorded17.7
    # binding recipe: the board recipe derives all181slots from the real20F66.
    catalog = framework / 'components.toml'
    catalog_text = catalog.read_text(encoding='utf-8')
    source_build = 'build = ["build-arm-driver.py", "SoftwareAES"]'
    board_build = 'build = ["build-nio-aes.py"]'
    if source_build in catalog_text:
        if catalog_text.count(source_build) != 1:
            raise ValueError('Pinned SoftwareAES component recipe is ambiguous')
        catalog_text = catalog_text.replace(source_build, board_build, 1)
        catalog.write_text(catalog_text, encoding='utf-8', newline='\n')
    elif catalog_text.count(board_build) != 1:
        raise ValueError('Pinned SoftwareAES component recipe anchor mismatch')
    ram_source = 'build = ["build-arm-driver.py", "RamBlock"]'
    ram_board = 'build = ["build-nio-ram-block.py"]'
    catalog_text = catalog.read_text(encoding='utf-8')
    if ram_source in catalog_text:
        if catalog_text.count(ram_source)!=1:raise ValueError('Pinned RamBlock recipe ambiguous')
        catalog.write_text(catalog_text.replace(ram_source,ram_board,1),encoding='utf-8',newline='\n')
    elif catalog_text.count(ram_board)!=1:raise ValueError('Pinned RamBlock recipe anchor mismatch')
    key_source = 'build = ["build-arm-driver.py", "AppleKeyStoreState"]'
    key_board = 'build = ["build-nio-gop.py"]'
    catalog_text = catalog.read_text(encoding='utf-8')
    if key_source in catalog_text:
        if catalog_text.count(key_source)!=1:raise ValueError('Pinned event-only component recipe ambiguous')
        catalog.write_text(catalog_text.replace(key_source,key_board,1),encoding='utf-8',newline='\n')
    elif catalog_text.count(key_board)!=1:raise ValueError('Pinned event-only component recipe missing')
    # No source reset, old binary cache, DriverKit23 substitution, fake probe
    # provider, old symbol-name fixture or CI retry is installed here.
    return {'framework_commit': revision, 'adapter': marker,
            'chosen_children_adapter_sha256': hashlib.sha256(adapted_adt.encode()).hexdigest(),
            'ufs_mounted_media_gate_sha256': hashlib.sha256(adapted.encode()).hexdigest(),
            'native_pan_flag_carrier': 'actual8796 RC_NONARCH_CFLAGS, original PAN scopes retained',
            'build_arm_driver_sha256': hashlib.sha256(script.read_bytes()).hexdigest(),
            'proprietary_inputs_committed': False, 'runtime_qualified': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--framework', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(prepare(args.framework), indent=2))


if __name__ == '__main__':
    main()
