#!/usr/bin/env python3
"""Record which old ARM64 board sources are re-used and which ABI bindings are not."""
import hashlib
import json
from pathlib import Path

DEVICE = Path(__file__).resolve().parents[1]
OLD = Path('E:/nio-unixnu-port/device/UniXNU-nio')

REUSABLE = [
    'drivers/NioUfs/GccUfs.h',
    'drivers/NioUfs/J716FNativeUfsHost.inc',
    'drivers/NioUfs/J716FSmmuTakeover.h',
    'drivers/NioUfs/NioFont8x16.h',
    'drivers/NioUfs/NioSkipSetupData.h',
    'drivers/NioUfs/NioUfs.cpp',
    'drivers/NioUfs/RootCommands.h',
    'drivers/NioUfs/RootDiagnostics.h',
    'drivers/NioUfs/RootLayout.h',
    'drivers/NioUfs/RootPublication.h',
    'drivers/NioUfs/RootQueue.h',
    'drivers/NioUfs/RootTransportLayout.h',
    'drivers/NioUfs/RootWindowRead.h',
    'drivers/NioUfs/SmmuTakeover.h',
    'drivers/NioUfs/TransferPoll.h',
    'drivers/NioUfs/VerifiedBlockPolicy.h',
    'package/AdrenoMetal/OriginalAcceleratorABI.h',
    'package/GpuPowerBoard.h',
    'package/GpuProbe.cpp',
    'package/LegacyDisplayProbe.cpp',
    'package/LinkStubs.c',
    'package/NioKeyStoreProbe.cpp',
    'package/NioNovatekTouch.cpp',
    'package/NioTouchSnapshot.h',
    'package/OriginalMobileFramebufferABI16_5.h',
    'package/QcomRpmh.c',
    'package/QcomRpmh.h',
    'package/SmmuBypass.h',
    'package/UsbDebugCdc.cpp',
    'package/UsbDebugCdc.h',
    'package/UsbDebugCommands.h',
    'package/UsbDebugHw.h',
    'package/UsbDebugWire.h',
    'package/nio-hardware.json',
    'package/nio-qemu-hardware.json',
    'package/pipa/A650Gmu.c',
    'package/pipa/A650Gmu.h',
]
NOT_REUSED = [
    'package/unixnu.toml',
    'package/GpuFirmwareA650.c',
    'drivers/NioUfs/Info.plist',
    'package/adreno650',
]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def audit():
    rows, missing, changed = [], [], []
    for name in REUSABLE:
        old, new = OLD / name, DEVICE / name
        if not new.is_file():
            missing.append(name)
            continue
        if old.is_file() and digest(old) != digest(new):
            changed.append(name)
        rows.append({'path': name, 'sha256': digest(new),
                     'old_source_present': old.is_file(),
                     'byte_identical_to_old': old.is_file() and digest(old) == digest(new)})
    if missing:
        raise ValueError('reusable source missing from new repo: ' + ', '.join(missing))
    excluded = {name: ('present in old repo, not promoted as a 20F66 default'
                       if (OLD / name).exists() else 'not present in old repo')
                for name in NOT_REUSED}
    return {'old_repository': '18178786617/UniXNU-nio@76508c6d',
            'new_profile': 'ios-16.5-20F66',
            'reused_source_files': rows,
            'old_source_diffs': changed,
            'not_promoted': excluded,
            'absolute_21H461_bindings_promoted': False,
            'runtime_qualified': False,
            'phone_changed': False}


def main():
    report = audit()
    text = json.dumps(report, indent=2, ensure_ascii=False) + '\n'
    print(text)
    output = DEVICE / 'progress/reusable-source.json'
    output.write_text(text, encoding='utf-8')


if __name__ == '__main__':
    main()
