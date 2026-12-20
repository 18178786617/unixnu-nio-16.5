#!/usr/bin/env python3
"""Local pre-push gate: reject C library headers the XNU kernel SDK does not ship.

Lesson from CI run194 (2026-12-20): NioBatteryObserve.cpp included <stdio.h>,
which does not exist in the XNU kernel SDK; the whole kernel build failed at
step 25 after a wasted ~7 minute CI run. In kernel sources snprintf comes from
<IOKit/IOLib.h>.

Scope: only the kernel translation units actually compiled into the archive
(build-usb-debug.py sources + build-nio-gop.py package sources). Host-only test
files (*Test.c), scripts and patches are not compiled into the kernel and may
use libc freely.

Only headers proven absent from this kernel SDK are rejected. <string.h>,
<stdint.h>, <stddef.h>, <stdbool.h>, <stdarg.h>, <sys/fcntl.h>, <sys/vnode.h>
are all present (existing package files compile with them) and are allowed.

Usage: python3 scripts/check-package-headers.py [--all]
  default : check files changed vs HEAD (git diff --name-only + untracked)
  --all   : check every kernel source file
Exit 0 = safe, exit 1 = forbidden header in a kernel TU.
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Headers genuinely absent from the XNU kernel SDK (verified by CI run194).
FORBIDDEN = {"stdio.h", "stdlib.h"}

# Kernel source dirs (translation units that land in the kernel archive).
KERNEL_DIRS = ("package", "drivers/NioUfs")
SUFFIXES = {".c", ".cpp", ".cc", ".h", ".hpp"}


def is_kernel_source(rel: str) -> bool:
    if not rel.startswith(KERNEL_DIRS):
        return False
    p = Path(rel)
    if p.suffix not in SUFFIXES:
        return False
    name = p.name
    if ".pre-" in name or name.endswith(".bak") or name.endswith(".orig"):
        return False
    # Host-only tests and the wireless/bt subdir are not compiled into the
    # kernel archive (Type0.c includes stdlib.h only in a host #else branch).
    if "Test" in name or "/tests/" in rel:
        return False
    if rel.startswith("package/wireless/") or rel.startswith("package/AdrenoMetal/") or rel.startswith("package/pipa/"):
        return False
    return True


def changed_files() -> list[str]:
    try:
        out = subprocess.run(
            ["git", "diff", "--name-only", "HEAD"], cwd=ROOT,
            capture_output=True, text=True, timeout=30,
        ).stdout
        staged = subprocess.run(
            ["git", "diff", "--cached", "--name-only", "HEAD"], cwd=ROOT,
            capture_output=True, text=True, timeout=30,
        ).stdout
        untracked = subprocess.run(
            ["git", "ls-files", "--others", "--exclude-standard"], cwd=ROOT,
            capture_output=True, text=True, timeout=30,
        ).stdout
        return sorted(set((out + staged + untracked).splitlines()))
    except Exception:
        return []


def check(rel: str) -> list[str]:
    path = ROOT / rel
    if not path.is_file():
        return []
    text = path.read_text(encoding="utf-8", errors="replace")
    problems = []
    for m in re.finditer(r'#\s*include\s*[<"]([^>"]+)[>"]', text):
        header = m.group(1)
        if header in FORBIDDEN:
            line = text.count("\n", 0, m.start()) + 1
            problems.append(f"{rel}:{line}: kernel SDK has no <{header}> (use IOKit/IOLib.h)")
    return problems


def main() -> int:
    check_all = "--all" in sys.argv
    files = (sorted(str(p.relative_to(ROOT)).replace("\\", "/")
                    for d in KERNEL_DIRS
                    for p in (ROOT / d).rglob("*")
                    if is_kernel_source(str(p.relative_to(ROOT)).replace("\\", "/")))
             if check_all else [f for f in changed_files() if is_kernel_source(f)])
    problems: list[str] = []
    for rel in files:
        problems.extend(check(rel))
    print(f"check-package-headers: mode={'all' if check_all else 'changed'} "
          f"scanned={len(files)} problems={len(problems)}")
    for p in problems:
        print("  " + p)
    if problems:
        print("FAIL: remove forbidden headers before pushing to CI")
        return 1
    print("PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
