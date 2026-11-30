#!/usr/bin/env python3
"""Execute real source/input audit refusal controls without editing reference inputs."""
import argparse
import copy
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

DEVICE = Path(__file__).resolve().parents[1]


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
        ('old root identity', lambda c, s: c.update(root={'os_volume_uuid': 'old'})),
        ('unqualified transport', lambda c, s: s.update(XNU_NATIVE_UFS=True)),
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
