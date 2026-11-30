#!/usr/bin/env python3
"""Publish an immutable per-run result ref without checking out or rewriting source."""
import argparse
import base64
import json
import os
from pathlib import Path
import re
import subprocess


def publish(stage):
    repository = os.environ['GITHUB_REPOSITORY']
    if repository != '18178786617/unixnu-nio-16.5':
        raise ValueError('Refuse publishing to an unexpected repository')
    for name in ('GITHUB_RUN_NUMBER', 'GITHUB_RUN_ID', 'GITHUB_RUN_ATTEMPT'):
        if not re.fullmatch(r'[1-9][0-9]*', os.environ[name]):
            raise ValueError('Invalid run identity')
    record = json.loads((stage / 'ci-result/inputs.json').read_text())
    if record['source'] != os.environ['GITHUB_SHA'] or record['run_id'] != os.environ['GITHUB_RUN_ID']:
        raise ValueError('Result/source mismatch')
    ref = ('refs/heads/ci-results/run-' + os.environ['GITHUB_RUN_NUMBER'] + '-'
           + os.environ['GITHUB_RUN_ID'] + '-a' + os.environ['GITHUB_RUN_ATTEMPT'])
    subprocess.run(['git', '-C', str(stage), 'init', '--quiet'], check=True)
    subprocess.run(['git', '-C', str(stage), 'add', '--', 'ci-result'], check=True)
    token = os.environ['GITHUB_TOKEN']
    encoded = base64.b64encode(('x-access-token:' + token).encode()).decode()
    env = {**os.environ, 'GIT_CONFIG_COUNT': '3',
           'GIT_CONFIG_KEY_0': 'http.https://github.com/.extraheader',
           'GIT_CONFIG_VALUE_0': 'AUTHORIZATION: basic ' + encoded,
           'GIT_CONFIG_KEY_1': 'user.name', 'GIT_CONFIG_VALUE_1': 'github-actions[bot]',
           'GIT_CONFIG_KEY_2': 'user.email',
           'GIT_CONFIG_VALUE_2': '41898282+github-actions[bot]@users.noreply.github.com'}
    subprocess.run(['git', '-C', str(stage), 'commit', '--quiet', '-m',
                    'ci: exact-source result ' + os.environ['GITHUB_RUN_ID']], check=True, env=env)
    subprocess.run(['git', '-C', str(stage), 'push',
                    'https://github.com/' + repository + '.git', 'HEAD:' + ref], check=True, env=env)
    print('Published immutable per-run result: ' + ref)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stage', type=Path, required=True)
    args = parser.parse_args()
    publish(args.stage.resolve())


if __name__ == '__main__':
    main()
