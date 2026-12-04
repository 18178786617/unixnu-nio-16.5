#!/usr/bin/env python3
"""Verify CI publishes the kernel and diagnostics as separate artifacts."""
from pathlib import Path
import importlib.util
import contextlib
import io
import json
import os
import re
import sys
import tempfile
import textwrap
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / '.github/workflows/kernel.yml'
PUBLISH = ROOT / 'scripts/publish-ci-result.py'

text = WORKFLOW.read_text(encoding='utf-8')
step_starts = [m.start() for m in re.finditer(r'(?m)^      - name: ', text)]
step_starts.append(len(text))
uploads = []
for start, end in zip(step_starts, step_starts[1:]):
    block = text[start:end]
    if 'uses: actions/upload-artifact@' not in block:
        continue
    name = re.search(r'(?m)^          name: (\S+)$', block)
    path = re.search(r'(?m)^          path: \|?\n((?:            .+\n)+)', block)
    if name and path:
        uploads.append((name.group(1), path.group(1)))

errors = []
if len(uploads) != 2:
    errors.append(f'expected exactly two artifact uploads, found {len(uploads)}')
names = [name for name, _ in uploads]
if names != ['nio-kernel', 'nio-kernel-logs']:
    errors.append(f'unexpected artifact names: {names}')
if 'path: result/ci-result/' in text:
    errors.append('the whole ci-result directory is still uploaded as one artifact')

for name, paths in uploads:
    if name == 'nio-kernel':
        if 'result/ci-result/kernel.macho' not in paths:
            errors.append('kernel artifact does not contain kernel.macho')
        for unwanted in ('logs.tar.gz', 'candidate-audit.json', 'build-console.log',
                         'first-error.txt', 'inputs.json'):
            if unwanted in paths:
                errors.append(f'kernel artifact must not contain {unwanted}')
    elif name == 'nio-kernel-logs':
        for wanted in ('build-console.log', 'first-error.txt', 'summary.txt', 'inputs.json'):
            if wanted not in paths:
                errors.append(f'logs artifact does not contain {wanted}')
        # Even a failed run must be downloadable in about a minute. The old
        # 15 MB audit plus 29 MB logs.tar.gz made this artifact 27.8 MiB.
        for unwanted in ('logs.tar.gz', 'candidate-audit.json', 'kernel.macho',
                         'kernel.log', 'compile-errors.log'):
            if unwanted in paths:
                errors.append(f'logs artifact must not contain {unwanted}')

if 'type: string' not in text or "default: ''" not in text:
    errors.append('workflow_dispatch runner must be a blank string like the proven repo')
def runner_policy_errors(workflow):
    problems = []
    if "runs-on: ${{ inputs.runner || 'macos-15' }}" not in workflow:
        problems.append('owner09:34 selected macos-15 ARM64 after cancelling R117')
    if "if os.environ.get('RUNNER_ARCH') != 'ARM64':" not in workflow:
        problems.append('runner must verify measured ARM64 RUNNER_ARCH before cross-compiling arm64')
    if "if os.environ.get('NIO_REQUESTED_RUNNER') != 'macos-15':" not in workflow:
        problems.append('explicit runner overrides must reject every host except owner-selected macos-15')
    if "if os.environ.get('ImageOS') != 'macos15':" not in workflow:
        problems.append('actual runner image must independently report macos15')
    if "NIO_REQUESTED_RUNNER: ${{ inputs.runner || 'macos-15' }}" not in workflow:
        problems.append('actual requested host label must reach the validation step')
    return problems


errors.extend(runner_policy_errors(text))
for label, altered in (
        ('silent Intel queue fallback', text.replace("inputs.runner || 'macos-15'", "inputs.runner || 'macos-15-intel'")),
        ('stale macos26 default', text.replace("inputs.runner || 'macos-15'", "inputs.runner || 'macos-26'")),
        ('missing actual host check', text.replace("if os.environ.get('RUNNER_ARCH') != 'ARM64':", "if False:")),
        ('unauthorized label override', text.replace("if os.environ.get('NIO_REQUESTED_RUNNER') != 'macos-15':", "if False:")),
        ('missing actual image check', text.replace("if os.environ.get('ImageOS') != 'macos15':", "if False:")),
        ('missing requested label', text.replace("      NIO_REQUESTED_RUNNER: ${{ inputs.runner || 'macos-15' }}\n", ""))):
    if not runner_policy_errors(altered):
        errors.append('runner policy regression accepted: ' + label)
guard_begin = text.index("          if os.environ.get('NIO_REQUESTED_RUNNER')")
guard_end = text.index('          record.update(', guard_begin)
actual_host_guard = compile(textwrap.dedent(text[guard_begin:guard_end]), 'actual-workflow-host-guard', 'exec')
for label, arch, image, accepted in (('macos-15', 'ARM64', 'macos15', True),
                                    ('macos-26', 'ARM64', 'macos26', False),
                                    ('macos-15', 'ARM64', 'macos26', False),
                                    ('macos-15', 'ARM64', '', False),
                                    ('macos-15', 'X64', 'macos15', False),
                                    ('macos-15-intel', 'X64', 'macos15', False),
                                    ('macos-latest', 'ARM64', 'macos15', False),
                                    ('macos-15', '', 'macos15', False),
                                    ('self-hosted', 'ARM64', 'macos15', False)):
    refused = False
    try:
        with mock.patch.dict(os.environ, {'NIO_REQUESTED_RUNNER': label, 'RUNNER_ARCH': arch,
                                         'ImageOS': image}, clear=True):
            exec(actual_host_guard, {'os': os})
    except SystemExit:
        refused = True
    if refused == accepted:
        errors.append('Actual host guard returned the wrong verdict: ' + label + '/' + arch)
if 'concurrency:' not in text or 'cancel-in-progress: false' not in text or 'matrix:' in text:
    errors.append('CI must remain one serial job, not a runner matrix')
if re.search(r"(?m)^    runs-on:.*(?:large|latest)", text):
    errors.append('use the explicitly selected Intel label, not ambiguous or large-runner labels')
seed_workflow = (ROOT / '.github/workflows/data-seed.yml').read_text(encoding='utf-8')
if re.search(r'(?m)^  push:', seed_workflow) or '  workflow_dispatch:' not in seed_workflow:
    errors.append('legacy Data seed must be explicit-only; a source push may start only the kernel CI')
if ("runs-on: ${{ inputs.runner || 'macos-26' }}" not in seed_workflow or
        "if os.environ.get('RUNNER_ARCH') != 'ARM64':" not in seed_workflow or
        'options: [macos-26, macos-15]' not in seed_workflow):
    errors.append('explicit legacy Data seed must also reject Intel hosts')
def aes_checkout_errors(workflow):
    commands = [line.strip() for line in workflow.splitlines() if line.strip().startswith('./unixnu ')]
    problems = []
    if len(commands) != 5:
        problems.append('expected defconfig/fetch/status/ipsw/build at five explicit source consumers')
    for command in commands:
        if '--local-module "driver:SoftwareAES=$NIO_AES_SOURCE"' not in command:
            problems.append('actual build resolver lost the verified AES checkout: ' + command)
        if '--local-module "driver:RamBlock=$NIO_RAM_SOURCE"' not in command:
            problems.append('actual build resolver lost the verified volatile RAM checkout: ' + command)
        if '--local-module "driver:GopFramebuffer=$NIO_GOP_SOURCE"' not in command:
            problems.append('actual build resolver lost the verified CPU GOP checkout: ' + command)
        if '--local-module "driver:AppleKeyStoreState=$NIO_KEYEVENTS_SOURCE"' not in command:
            problems.append('actual build resolver lost the checked notification-only checkout: ' + command)
    return problems


errors.extend(aes_checkout_errors(text))
for line in [line for line in text.splitlines() if line.strip().startswith('./unixnu ')]:
    changed=text.replace(line,line.replace(' --local-module "driver:AppleKeyStoreState=$NIO_KEYEVENTS_SOURCE"',''),1)
    if not aes_checkout_errors(changed):errors.append('event-only source binding regression accepted')
for index, line in enumerate([line for line in text.splitlines() if line.strip().startswith('./unixnu ')]):
    changed = text.replace(line, line.replace(' --local-module "driver:SoftwareAES=$NIO_AES_SOURCE"', ''), 1)
    if not aes_checkout_errors(changed):
        errors.append('AES source-binding regression accepted at actual command index ' + str(index))
for line in [line for line in text.splitlines() if line.strip().startswith('./unixnu ')]:
    changed=text.replace(line,line.replace(' --local-module "driver:RamBlock=$NIO_RAM_SOURCE"',''),1)
    if not aes_checkout_errors(changed):errors.append('RAM source binding regression accepted')
    changed=text.replace(line,line.replace(' --local-module "driver:GopFramebuffer=$NIO_GOP_SOURCE"',''),1)
    if not aes_checkout_errors(changed):errors.append('CPU GOP source binding regression accepted')
if 'Match the warning flags to this clang' not in text or '-Wno-unnecessary-virtual-specifier' not in text:
    errors.append('warning-flag compatibility step is missing')
for forbidden in ('.dmg', 'fullimg', 'release:') :
    if forbidden in text.lower():
        errors.append(f'workflow must not contain a full-image packaging branch: {forbidden}')

collect = (ROOT / 'scripts/collect-ci-result.py').read_text(encoding='utf-8')
if "'logs.tar.gz'" not in collect:
    errors.append('SSH result branch lost its complete diagnostic archive')
if "warning-flags.json" not in collect:
    errors.append('actual compiler warning-probe evidence is missing from SSH diagnostics')

publish = PUBLISH.read_text(encoding='utf-8')
if "'ci-result'" not in publish or 'refs/heads/ci-results/run-' not in publish:
    errors.append('complete immutable result branch publication was removed')

# Keep the expensive failure from recurring: an early bootstrap error must
# survive a warning-heavy tail, and interleaved clang output must not hide it.
try:
    spec = importlib.util.spec_from_file_location('nio_ci_collector', ROOT / 'scripts/collect-ci-result.py')
    collector = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(collector)
    # Real result transport must reproduce only the bare kernel and its sums.
    # Exercise multiple independently hashed parts and reject source mutation.
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        original = os.urandom(collector.KERNEL_PART_BYTES + 10000)
        candidate = root / 'kernel.macho'
        candidate.write_bytes(original)
        import hashlib
        import zipfile
        checksum = hashlib.sha256(original).hexdigest()
        transport = collector.write_kernel_transport(candidate, root, checksum)
        chunks = [(root / part['name']).read_bytes() for part in transport['parts']]
        payload = b''.join(chunks)
        if (len(chunks) != 2 or len(payload) != transport['archive_bytes'] or
                hashlib.sha256(payload).hexdigest() != transport['archive_sha256'] or
                any(len(chunk) != part['bytes'] or hashlib.sha256(chunk).hexdigest() != part['sha256']
                    for chunk, part in zip(chunks, transport['parts']))):
            errors.append('Compressed SSH bare kernel transport lost a part or its exact digest')
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            if (archive.namelist() != ['kernel.macho', 'SHA256SUMS'] or
                    archive.read('kernel.macho') != original or
                    archive.read('SHA256SUMS') != (checksum + '  kernel.macho\n').encode('ascii')):
                errors.append('Compressed SSH kernel transport contains unexpected or changed data')
        try:
            collector.write_kernel_transport(candidate, root, '0' * 64)
        except ValueError:
            pass
        else:
            errors.append('Compressed transport accepted a changed bare kernel')
    # The R65 scheduling failure never ran a collector. Do not fabricate such
    # a result; a real collector invocation records measured runner variables
    # while still refusing a kernel and runtime success without their evidence.
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        env = {'GITHUB_REPOSITORY': '18178786617/unixnu-nio-16.5', 'GITHUB_SHA': 'a' * 40,
               'GITHUB_RUN_ID': '123', 'GITHUB_RUN_NUMBER': '9', 'GITHUB_RUN_ATTEMPT': '1',
               'BUILD_RESULT': 'failure', 'RUNNER_OS': 'macOS', 'RUNNER_ARCH': 'ARM64',
               'RUNNER_NAME': 'measured-arm64-test-runner', 'ImageOS': 'macos26', 'ImageVersion': 'test-image'}
        console = root / 'out/ci/build-console.log'
        console.parent.mkdir(parents=True)
        console.write_text('ValueError: R103 archive object differs from compiled input: NativeLegacyDisplay.late.o\n', encoding='utf-8')
        with mock.patch.dict(os.environ, env, clear=True), contextlib.redirect_stdout(io.StringIO()) as captured:
            result = collector.collect(root / 'out', root / 'stage')
        summary = (root / 'stage/ci-result/summary.txt').read_text()
        if ('Exact-source failure digest:' not in summary or
                'NativeLegacyDisplay.late.o' not in summary or
                summary.rstrip() not in captured.getvalue() or
                len(summary.encode('utf-8')) > 26000):
            errors.append('R103 real failure must survive unavailable SSH/artifact uploads in bounded job output')
        written = json.loads((root / 'stage/ci-result/inputs.json').read_text())
        wanted = {key: env[key] for key in ('RUNNER_OS', 'RUNNER_ARCH', 'RUNNER_NAME', 'ImageOS', 'ImageVersion')}
        if (result != written or result.get('runner_execution') != wanted or
                result.get('collector_executed') is not True or result.get('candidate_present') is not False or
                result.get('architecture') != 'arm64' or
                result.get('phone_changed') is not False or result.get('runtime_qualified') is not False):
            errors.append('Actual runner provenance must not imply a candidate or runtime success')
    with tempfile.TemporaryDirectory() as directory:
        log = Path(directory) / 'kernel-bootstrap.log'
        log.write_text(
            'startup.c:787:22: error: conflicting types for ml_get_max_cpu_number\n'
            '  268 | parallel source.cc :787 error: conflicting types for ml_get_max_cpu_number\n'
            'warning: another worker; error: call to undeclared function nio_dc_puts\n'
            + 'warning: unused declaration\n' * 100000, encoding='utf-8')
        text = collector.failure_digest([(log, 'kernel-bootstrap.log')])
        if not all(token in text for token in ('kernel-bootstrap.log', 'conflicting types', 'nio_dc_puts')):
            errors.append('bootstrap diagnostic disappeared under warnings/interleaved output')
        if len(text.encode('utf-8')) > 24576:
            errors.append('first-error diagnostic exceeded the small-text budget')
        log.write_text('make[7]: *** [startup.o] Error 1\n' + 'noise\n' * 50, encoding='utf-8')
        if 'startup.o' not in collector.failure_digest([(log, 'bootstrap')]):
            errors.append('make-only failure missing from diagnostic')
        # R49 hid all subprocess stderr. Driver errors have no source location
        # and must survive more than a raw-tail's worth of traceback/warnings.
        log.write_text("clang: error: SDK refusal sentinel\n" +
                       "Traceback (most recent call last):\n" +
                       "warning: trailing worker noise\n" * 100, encoding='utf-8')
        if 'SDK refusal sentinel' not in collector.failure_digest([(log, 'ci/ufs-preflight.log')]):
            errors.append('compiler-driver stderr disappeared under the Python traceback')
        log.write_text('Undefined symbols for architecture arm64:\n'
                       '  _native_verified_block_root_authorized\n', encoding='utf-8')
        archive_log = Path(directory) / 'archive-08-build-usb-debug.log'
        archive_log.write_text('USB link provider missing: /actual/bootstrap/kernel\n', encoding='utf-8')
        text = collector.failure_digest([(log, 'kernel-bootstrap.log'),
                                         (archive_log, archive_log.name)])
        if 'USB link provider missing' not in text or text.index(archive_log.name) > text.index('kernel-bootstrap.log'):
            errors.append('R50 fatal archive rejection hidden by tolerated bootstrap failure')
        archive_log.write_text('USB warning probe requires the exact record target\n', encoding='utf-8')
        text = collector.failure_digest([(log, 'kernel-bootstrap.log'),
                                         (archive_log, archive_log.name)])
        if ('USB warning probe requires the exact record target' not in text or
                text.index(archive_log.name) > text.index('kernel-bootstrap.log')):
            errors.append('R54 location-free fatal target refusal hidden by tolerated bootstrap failure')
        sdk_error = ("clang: error: using sysroot for 'MacOSX' but targeting 'iPhone' "
                     "[-Werror,-Wincompatible-sysroot]")
        preflight = Path(directory) / 'usb-preflight.log'
        preflight.write_text('RuntimeError: Warning probe baseline failed; no option was filtered:\n' +
                             sdk_error + '\n', encoding='utf-8')
        if sdk_error not in collector.failure_digest([(preflight, 'ci/usb-preflight.log')]):
            errors.append('R55 strict SDK mismatch diagnostic disappeared from small failure text')
        preflight.write_text('RuntimeError: xcrun c++ -ffreestanding actual-consumer.cpp\n'
                             'Undefined symbols for architecture arm64:\n'
                             '  "_main", referenced from:\n'
                             '      <initial-undefines>\n'
                             'ld: symbol(s) not found for architecture arm64\n'
                             'c++: error: linker command failed with exit code 1\n', encoding='utf-8')
        digest = collector.failure_digest([(preflight, 'ci/usb-preflight.log')])
        if '"_main"' not in digest or 'ci/usb-preflight.log' not in digest:
            errors.append('R62 actual host executable entry failure disappeared from small diagnostic')
except Exception as exc:
    errors.append('diagnostic regression failed: ' + str(exc))

# R88's standalone launcher booted a package without the local predecessor
# hash after the real owner had already completed USB evidence. Test the actual
# read-only entry's refusal before any image/device access, plus the real608
# command boundary. CI does not assemble or upload a RAM image.
try:
    import ast
    import hashlib
    import tomllib
    spec = importlib.util.spec_from_file_location('actual_ram_handoff_guard', ROOT / 'scripts/verify-usb-ram.py')
    guard = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(guard)
    tokens = tomllib.loads((ROOT / 'board.toml').read_text())['payload']['kernel_args']
    command = ' '.join(tokens)
    guard.validate_bootargs(command, expected=tokens)
    for label, bad in (
            ('R88 truncated tail', command[:608] + 'x' * 608),
            ('missing power', command.replace('offline-legacy-pm=1', '')),
            ('missing transfer', command.replace('offline-legacy-transfer=1', '')),
            ('missing vsync', command.replace('sheng-vsync=60', '')),
            ('conflicting power', command + ' offline-legacy-pm=0'),
            ('embedded NUL', command + '\0'),
            ('control-byte injection', command + '\n')):
        try:
            guard.validate_bootargs(bad)
        except (ValueError, UnicodeError):
            pass
        else:
            errors.append('unsafe RAM command accepted: ' + label)
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory)
        data = b'local refusal input, never a bootable kernel'
        (path / 'kernel').write_bytes(data)
        sha = hashlib.sha256(data).hexdigest()
        identity = {'ci_kernel_sha256': sha, 'ci': {'kernel_sha256': sha, 'source': 'a' * 40,
                    'ipsw_build': '20F66', 'source_xnu': '8796.101.5'},
                    'partition_write': False, 'owner_boot_manifest': None}
        (path / 'ram-identity.json').write_text(json.dumps(identity))
        try:
            guard.verify_local_handoff(path, path / 'kernel', 'a' * 40)
        except ValueError as exc:
            if 'missing local predecessor manifest' not in str(exc):
                errors.append('R88 refusal did not identify missing manifest: ' + str(exc))
        else:
            errors.append('R88 missing predecessor hash accepted')
    tree = ast.parse((ROOT / 'scripts/verify-usb-ram.py').read_text())
    require_imports = {alias.name for node in tree.body if isinstance(node, ast.Import) for alias in node.names}
    if require_imports & {'subprocess', 'serial', 'threading'}:
        errors.append('standalone verifier must not start another boot/USB worker')
except Exception as exc:
    errors.append('R88 actual handoff regression: ' + str(exc))

if errors:
    for error in errors:
        print('FAIL: ' + error, file=sys.stderr)
    sys.exit(1)

print('CI kernel-only PASS: no dmg/full-image packaging step')
print('CI artifact split PASS: nio-kernel (kernel.macho + SHA256SUMS)')
print('CI artifact split PASS: nio-kernel-logs (4 small text files only)')
print('SSH immutable full diagnostics PASS (single-file raw fetch)')
