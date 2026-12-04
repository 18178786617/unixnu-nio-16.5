#!/usr/bin/env python3
"""Collect one exact-source CI result; build success is never a runtime verdict."""
import argparse
from collections import deque
from datetime import datetime, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import tarfile
import zipfile


KERNEL_PART_BYTES = 512 * 1024


def write_kernel_transport(candidate, stage, kernel_sha256):
    """Publish only the compressed bare kernel over the existing SSH result ref.

    Fixed-size parts allow independent read-only SSH transfers without fetching
    the expanded kernel or the diagnostic archive. This is not an image packer.
    Actions still upload their two existing artifacts only.
    """
    if digest(candidate) != kernel_sha256:
        raise ValueError('Bare kernel changed before SSH transport compression')
    packed = io.BytesIO()
    with zipfile.ZipFile(packed, 'w', zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        for name, content in (
                ('kernel.macho', candidate.read_bytes()),
                ('SHA256SUMS', (kernel_sha256 + '  kernel.macho\n').encode('ascii'))):
            entry = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            entry.compress_type = zipfile.ZIP_DEFLATED
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, content)
    payload = packed.getvalue()
    if not 0 < len(payload) <= 24 * 1024 * 1024:
        raise ValueError('Compressed bare kernel exceeds the small SSH transport budget')
    records = []
    for offset in range(0, len(payload), KERNEL_PART_BYTES):
        chunk = payload[offset:offset + KERNEL_PART_BYTES]
        name = 'kernel-zip-part-%03d.bin' % len(records)
        (stage / name).write_bytes(chunk)
        records.append({'name': name, 'bytes': len(chunk),
                        'sha256': hashlib.sha256(chunk).hexdigest()})
    return {'format': 'nio-bare-kernel-zip-parts-v1', 'archive_name': 'nio-kernel.zip',
            'archive_bytes': len(payload), 'archive_sha256': hashlib.sha256(payload).hexdigest(),
            'kernel_bytes': candidate.stat().st_size, 'kernel_sha256': kernel_sha256,
            'part_bytes': KERNEL_PART_BYTES, 'parts': records,
            'contains': ['kernel.macho', 'SHA256SUMS'], 'images': False}


def digest(path):
    value = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1 << 20), b''):
            value.update(chunk)
    return value.hexdigest()


# Bootstrap can fail long before kernel.log exists. Parallel clang output may
# interleave source locations, so retain nearby raw lines and scan the entire
# log rather than only its final warning-heavy megabytes.
PRIMARY_ERROR = re.compile(
    r'conflicting types|use of undeclared identifier|call to undeclared function|'
    r'Undefined symbols|undefined reference|fatal error:|ld: (?:error|symbol)|REFUSED|'
    r'(?:^|\s)(?:clang(?:\+\+)?(?:\.exe)?|xcrun|lld-link):\s*error:|^error:|'
    r'USB (?:link provider|real UFS root binding provider) missing|'
    r'USB static-kernel imports not resolved|'
    r'USB warning probe (?:requires|has|record)|'
    r'(?:ValueError|RuntimeError|FileNotFoundError|AssertionError):')
LOCATED_ERROR = re.compile(r':\d+:\d+:\s*error:')
MAKE_ERROR = re.compile(r'\*\*\*.*(?:Error [0-9]+|failed)|Traceback \(most recent call last\)')


def failure_digest(paths, *, max_matches=12, max_chars=24000):
    """Stream source logs and return a small, source-labelled failure digest."""
    blocks, fallback = [], []
    any_primary = False
    for path, label in paths:
        if not path.is_file():
            continue
        before, tail = deque(maxlen=2), deque(maxlen=12)
        emitted = set()
        picked, following, count, strong = [], 0, 0, False
        with path.open(encoding='utf-8', errors='replace') as stream:
            for number, line in enumerate(stream, 1):
                line = line.rstrip()[:1600]
                row = (number, line)
                tail.append(row)
                semantic = PRIMARY_ERROR.search(line) is not None
                primary = semantic or LOCATED_ERROR.search(line) is not None
                # Parallel stderr can splice an error into a source snippet.
                # Explicit diagnostic phrases must survive that prefix too.
                if not semantic and re.match(r'^\s*\d+\s*\|', line):
                    primary = False
                hit = primary or MAKE_ERROR.search(line) is not None
                if primary and not strong:
                    # Do not let early cascading make errors crowd out the
                    # actual compiler diagnostic later in the same file.
                    picked, emitted, count = [], set(), 0
                    strong = True
                if hit and (primary or not strong) and count < max_matches:
                    for n, text in (*before, row):
                        if n not in emitted:
                            picked.append(f'{n}: {text}')
                            emitted.add(n)
                    count += 1
                    following = 3
                elif following:
                    if number not in emitted:
                        picked.append(f'{number}: {line}')
                        emitted.add(number)
                    following -= 1
                before.append(row)
        if picked:
            blocks.append((strong, '--- ' + label + ' ---\n' + '\n'.join(picked)))
            any_primary = any_primary or strong
        fallback.append('--- ' + label + ' (raw tail) ---\n' +
                        '\n'.join(f'{n}: {text}' for n, text in tail))
    if any_primary:
        # A first-pass link may fail intentionally before archive builders run.
        # Put their later fatal errors before the tolerated bootstrap digest.
        # Do not hide a small archive check failure behind2.8M bootstrap lines.
        blocks.sort(key=lambda item: 'kernel-bootstrap.log' in item[1])
        text = '\n\n'.join(body for strong, body in blocks if strong)
    else:
        text = '\n\n'.join([body for _, body in blocks] + fallback[:4])
    encoded = text.encode('utf-8')
    if len(encoded) > max_chars:
        text = encoded[:max_chars].decode('utf-8', 'ignore') + '\n[diagnostic byte limit]\n'
    return text.rstrip() + '\n'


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
    # R65 never acquired a macos-26 runner, so this collector did not run and
    # no SSH result branch could exist. Record actual host evidence when it
    # does execute; absence of these results must not imply an active build.
    result['runner_execution'] = {key: os.environ.get(key) for key in (
        'RUNNER_OS', 'RUNNER_ARCH', 'RUNNER_NAME', 'ImageOS', 'ImageVersion')}
    result['collector_executed'] = True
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
        result['kernel_transport'] = write_kernel_transport(target, stage, result['kernel_sha256'])
        for path in candidate.parent.glob('*.json'):
            shutil.copy2(path, stage / path.name)
        shutil.copy2(audit, stage / 'candidate-audit.json')
        (stage / 'SHA256SUMS').write_text(result['kernel_sha256'] + '  kernel.macho\n')
    logs = sorted({*out.glob('ci/*.log'), *out.glob('ci/*.json'),
                   *out.glob('nio/*/*/logs/*'), *out.glob('nio/*/*/tree/build/*/compile.log'),
                   *out.glob('nio/*/*/tree/build/*/compile-errors.log'),
                   *out.glob('nio/*/*/tree/build/*/report.json'),
                   *out.glob('nio/*/*/tree/build/*/warning-flags.json'),
                   *out.glob('nio/*/*/tree/build/usbdebug/link-closure.json'),
                   *out.glob('nio/*/*/kernel/*.failed.json')})
    with tarfile.open(stage / 'logs.tar.gz', 'w:gz') as archive:
        for path in logs:
            if path.is_file():
                archive.add(path, arcname=path.relative_to(out), recursive=False)
    # Only these four small texts go to nio-kernel-logs. The complete logs
    # stay on the SSH result branch; scan them here while they are local.
    console = out / 'ci/build-console.log'
    if console.is_file():
        shutil.copy2(console, stage / 'build-console.log')
    else:
        (stage / 'build-console.log').write_text('No build console was produced.\n')
    build_logs = out / 'nio/ios-16.5-20F66/nio/logs'
    ordered = [build_logs / 'kernel-bootstrap.log', build_logs / 'kernel.log']
    ordered.extend(sorted(build_logs.glob('*.log')))
    ordered.extend([path for path in logs if path.name.endswith('.log')])
    ordered.append(console)
    selected, seen = [], set()
    for path in ordered:
        if path not in seen:
            seen.add(path)
            selected.append((path, path.relative_to(out).as_posix()))
    digest_text = '\n' if qualified else failure_digest(selected)
    (stage / 'first-error.txt').write_text(digest_text, encoding='utf-8')
    (stage / 'inputs.json').write_text(json.dumps(result, indent=2) + '\n')
    label = 'source/prelink verified' if qualified else 'failed or incomplete; inspect full logs'
    summary = ('NIO iOS16.5 / 20F66 / arm64\n'
               + 'Source: ' + str(result['source']) + '\n'
               + 'Run: ' + str(result['run_id']) + ' / ' + str(result['run_number']) + '\n'
               + 'Result: ' + label + '\n'
               + 'Runtime: NOT VERIFIED; no phone or partition changes\n'
               + 'Next: 20F66 storage/display/HID/AES and root/Data qualification\n')
    if not qualified:
        # R103 lost both SSH publication and artifact upload during runner DNS
        # failure. Keep the bounded real error visible in the job log/summary
        # without depending on either external upload finishing.
        excerpt = digest_text[:24000].replace('```', '` ` `').rstrip()
        summary += '\nExact-source failure digest:\n```text\n' + excerpt + '\n```\n'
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
