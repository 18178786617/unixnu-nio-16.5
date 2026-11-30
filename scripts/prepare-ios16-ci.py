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
    # No source reset, old binary cache, DriverKit23 substitution, storage-gate
    # bypass, old symbol-name fixture or CI retry is installed here.
    return {'framework_commit': revision, 'adapter': marker,
            'build_arm_driver_sha256': hashlib.sha256(script.read_bytes()).hexdigest(),
            'proprietary_inputs_committed': False, 'runtime_qualified': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--framework', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(prepare(args.framework), indent=2))


if __name__ == '__main__':
    main()
