#!/usr/bin/env python3
"""Collect one exact-source CI result; build success is never a runtime verdict."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import tarfile


def digest(path):
    value = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b''):
            value.update(chunk)
    return value.hexdigest()


def collect(out, stage):
    stage = stage / 'ci-result'
    stage.mkdir(parents=True, exist_ok=True)
    result = {key.removeprefix('GITHUB_').lower(): os.environ.get(key) for key in (
        'GITHUB_REPOSITORY', 'GITHUB_SHA', 'GITHUB_RUN_ID', 'GITHUB_RUN_NUMBER', 'GITHUB_RUN_ATTEMPT')}
    result.update(source=result.pop('sha'), os_profile='ios-16.5-20F66', ipsw_build='20F66',
                  architecture='arm64', source_xnu='8796.101.5',
                  source_xnu_commit='aca3beaa3dfbd42498b42c5e5ce20a938e6554e5',
                  donor_sha256='e6fa75598f47b5a9460a60913e2ac8e4cd6cd60eb475bb31da65b68ffbcfdad5',
                  build_result=os.environ.get('BUILD_RESULT', 'unknown'), runtime_qualified=False,
                  phone_changed=False, collected_at=datetime.now(timezone.utc).isoformat())
    candidate = out / 'nio/ios-16.5-20F66/nio/kernel/kernel.macho'
    audit = out / 'ci/candidate-audit.json'
    qualified = result['build_result'] == 'success' and candidate.is_file() and audit.is_file()
    if qualified:
        record = json.loads(audit.read_text())
        qualified = record.get('kernel', {}).get('sha256') == digest(candidate)
    result['candidate_present'] = qualified
    result['stage'] = 'source-and-prelink-only-not-bootable-delivery'
    if qualified:
        # This artifact includes original Apple prelink components. Keep it on
        # this run's result channel only, never in source history.
        target = stage / 'kernel.macho'
        shutil.copy2(candidate, target)
        result['kernel_sha256'] = digest(target)
        result['kernel_bytes'] = target.stat().st_size
        for path in candidate.parent.glob('*.json'):
            shutil.copy2(path, stage / path.name)
        shutil.copy2(audit, stage / 'candidate-audit.json')
        (stage / 'SHA256SUMS').write_text(result['kernel_sha256'] + '  kernel.macho\n')
    logs = sorted({*out.glob('ci/*.log'), *out.glob('ci/*.json'),
                   *out.glob('nio/*/*/logs/*'), *out.glob('nio/*/*/tree/build/*/compile.log'),
                   *out.glob('nio/*/*/tree/build/*/compile-errors.log'),
                   *out.glob('nio/*/*/tree/build/*/report.json'),
                   *out.glob('nio/*/*/tree/build/usbdebug/link-closure.json'),
                   *out.glob('nio/*/*/kernel/*.failed.json')})
    with tarfile.open(stage / 'logs.tar.gz', 'w:gz') as archive:
        for path in logs:
            if path.is_file():
                archive.add(path, arcname=path.relative_to(out), recursive=False)
    (stage / 'inputs.json').write_text(json.dumps(result, indent=2) + '\n')
    label = 'source/prelink verified' if qualified else 'failed or incomplete; inspect full logs'
    summary = ('NIO iOS16.5 / 20F66 / arm64\n'
               + 'Source: ' + str(result['source']) + '\n'
               + 'Run: ' + str(result['run_id']) + ' / ' + str(result['run_number']) + '\n'
               + 'Result: ' + label + '\n'
               + 'Runtime: NOT VERIFIED; no phone or partition changes\n'
               + 'Next: 20F66 storage/display/HID/AES and root/Data qualification\n')
    (stage / 'summary.txt').write_text(summary)
    print(summary)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--stage', type=Path, required=True)
    args = parser.parse_args()
    collect(args.out, args.stage)


if __name__ == '__main__':
    main()
