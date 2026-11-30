#!/usr/bin/env python3
"""Refuse proprietary images, credentials and stale CI history in source commits."""
import argparse
import ast
import json
from pathlib import Path
import re
import subprocess
import tomllib

DEVICE = Path(__file__).resolve().parents[1]
BINARY_SUFFIXES = {'.ipsw', '.dmg', '.img', '.dbr', '.im4p', '.trustcache', '.bin', '.a', '.o', '.macho', '.gz'}
SECRET_PATTERNS = [re.compile(rb'-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----'),
                   re.compile(rb'\b(?:ghp_|github_pat_)[A-Za-z0-9_]{20,}')]


def inspect(root, staged=False):
    result = subprocess.check_output(['git', '-C', str(root), 'ls-files', '-z', '--cached',
                                      *([] if staged else ['--others', '--exclude-standard'])])
    names = sorted(set(name for name in result.decode().split('\0') if name))
    if not names:
        raise ValueError('No source files found')
    problems, total = [], 0
    for name in names:
        path = root / name
        if not path.is_file():
            continue
        if any(part in ('.git', '.workbuddy', '.cache', 'ci-diagnostics', 'ci-kernel', 'donor', '__pycache__') for part in Path(name).parts):
            problems.append('Generated/history path: ' + name)
        if path.suffix.lower() in BINARY_SUFFIXES or path.stat().st_size > (5 << 20):
            problems.append('Unexpected binary/large file: ' + name)
        data = path.read_bytes()
        total += len(data)
        if any(pattern.search(data) for pattern in SECRET_PATTERNS):
            problems.append('Credential-shaped content: ' + name)
        if path.suffix == '.py':
            ast.parse(data.decode('utf-8'), filename=name)
        elif path.suffix == '.toml' or path.name == 'unixnu.lock':
            tomllib.loads(data.decode('utf-8'))
        elif path.suffix == '.json':
            json.loads(data)
    active = root / 'scripts'
    if (active / 'prelink-storage-bindings.json').exists() or (active / 'xnu-kernel-symbols.txt').exists():
        problems.append('Old ABI bindings must not be active-script defaults')
    if problems:
        raise ValueError('\n'.join(problems))
    return {'files_checked': len(names), 'source_bytes': total, 'problems': 0,
            'scan_scope': 'project source snapshot only', 'runtime_qualified': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--staged', action='store_true')
    args = parser.parse_args()
    print(json.dumps(inspect(DEVICE, args.staged), indent=2))


if __name__ == '__main__':
    main()
