#!/usr/bin/env python3
"""Check that every patch in patches/xnu-8796/series is structurally intact.

The failure this catches is the cheap one and also the expensive one: a hunk
whose @@ header claims a different number of lines than the body carries makes
git apply reject the patch, and the build stops in the patch step ~two minutes
in -- but only on a paid CI cycle, never locally, because nothing local applies
the series. Editing the content of an added line is safe; adding or removing a
line without touching the header is not, and that is a one-character mistake.

    python scripts/check-series.py [--dir patches/xnu-8796]

Exits non-zero and names the hunk when a count does not add up.
"""
import argparse
import pathlib
import re
import sys

HUNK = re.compile(r'^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@')


def structure_problems(lines):
    """Catch the header damage git apply reports as "git diff header lacks ...".

    A patch whose ---, +++ and @@ lines were joined by an editing tool still counts
    its hunks correctly, so the build was the first place it failed.
    """
    problems = []
    for n, l in enumerate(lines):
        if l.startswith('--- ') and l.find('+++') >= 0:
            problems.append('line %d: --- and +++ on one line' % (n + 1))
        if l.startswith('+++ ') and '@@' in l:
            problems.append('line %d: +++ and @@ on one line' % (n + 1))
        if l.startswith('--- a/') and n + 1 < len(lines) and not lines[n + 1].startswith('+++ b/'):
            problems.append('line %d: --- not followed by +++' % (n + 1))
        if l.startswith('+++ b/') and n + 1 < len(lines) and not lines[n + 1].startswith('@@'):
            problems.append('line %d: +++ not followed by @@' % (n + 1))
    return problems

def check(path):
    """Return (hunks, problems) for one patch file."""
    lines = path.read_text(errors='replace').split('\n')
    last = len(lines) - 1
    problems, hunks, current, i = structure_problems(lines), 0, None, 0

    def close(state):
        # A hunk body that ran out before its header said it would is the
        # defect; a hunk left with counts on both sides means the same thing.
        if state and (state[0] or state[1]):
            problems.append('hunk at line %d is short by old=%d new=%d'
                            % (state[2], state[0], state[1]))

    while i < len(lines):
        line = lines[i]
        match = HUNK.match(line)
        if match:
            close(current)
            current = [int(match.group(2) or 1), int(match.group(4) or 1), i + 1]
            hunks += 1
        elif current is not None:
            # A completed hunk may be followed by an empty separator. It is not
            # an extra context line; counting it gave false errors in valid
            # counter/bsd-init/EL0 patches that git apply accepts unchanged.
            if line == '' and current[0] == current[1] == 0:
                current = None
                i += 1
                continue
            if line.startswith('+'):
                current[1] -= 1
            elif line.startswith('-'):
                current[0] -= 1
            elif line.startswith(' ') or (line == '' and i < last):
                # A context line whose single leading space was stripped by an
                # editor shows up as an empty line; the final '' of a trailing
                # newline is not one of those, hence the last-element test.
                current[0] -= 1
                current[1] -= 1
            else:
                close(current)
                current = None
        i += 1
    close(current)
    return hunks, problems


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--dir', default=str(pathlib.Path(__file__).resolve().parent.parent
                                        / 'patches' / 'xnu-8796'))
    args = ap.parse_args()
    base = pathlib.Path(args.dir)
    series = base / 'series'
    if not series.is_file():
        raise SystemExit('no series file at %s' % series)

    names = [line.strip() for line in series.read_text().splitlines()
             if line.strip() and not line.lstrip().startswith('#')]
    total_hunks = total_problems = 0
    for name in names:
        path = base / name
        if not path.is_file():
            print('%-58s MISSING' % name)
            total_problems += 1
            continue
        hunks, problems = check(path)
        total_hunks += hunks
        if problems:
            total_problems += len(problems)
            print('%-58s hunks=%d %s' % (name, hunks, '; '.join(problems)))
    print('files=%d hunks=%d problems=%d' % (len(names), total_hunks, total_problems))
    return 1 if total_problems else 0


if __name__ == '__main__':
    sys.exit(main())
