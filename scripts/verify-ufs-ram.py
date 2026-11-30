#!/usr/bin/env python3
"""Boot one SHA-verified UFS candidate in RAM and collect real console evidence.

The RAM image never flashes a partition. This script only performs the already
authorized Android -> bootloader -> fastboot boot path, checks the physical UID,
and then looks for evidence that the UFS transport actually ran. If the device
returns to Android it reads the DBGC ramoops page; if a CDC console appears it
uses the diagnostic replay command instead. A fastboot "Booting OKAY" is never
counted as UFS acceptance.
"""
import argparse
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import time

DEVICE = Path(__file__).resolve().parents[1]
PROJECT = DEVICE.parents[1]
SERIAL = 'ZY22DC5C7D'
RAMOOPS_SKIP = 0xAF040000 // 4096
UFS_MARKERS = ('NATIVE_UFS', 'NativeUfs: published', 'All root windows published successfully',
               'native-ufs-root', 'native_ufs_block_reads', 'root-matching', 'IOKitBSDInit')


def main():
    import serial
    from serial.tools import list_ports

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image-dir', type=Path, required=True)
    parser.add_argument('--wait-seconds', type=int, default=180)
    args = parser.parse_args()
    directory = args.image_dir
    identity = json.loads((directory / 'ram-identity.json').read_text())
    image = directory / 'NIO-ios165-ufs-raw.img'
    if hashlib.sha256(image.read_bytes()).hexdigest() != identity['image_sha256']:
        raise ValueError('RAM image SHA mismatch')
    log_path = directory / 'runtime-ufs.log'
    if log_path.exists():
        raise ValueError('Refuse mixing two boots into one evidence log')
    log = log_path.open('x', encoding='utf-8')

    def say(text):
        line = datetime.now().astimezone().isoformat() + ' ' + text
        print(line, flush=True)
        log.write(line + '\n')
        log.flush()

    def run(command, timeout=30, allow_fail=False):
        result = subprocess.run(list(map(str, command)), capture_output=True, text=True,
                                timeout=timeout, env={**os.environ, 'MSYS_NO_PATHCONV': '1'})
        text = result.stdout + result.stderr
        say('COMMAND ' + ' '.join(map(str, command)) + '\n' + text)
        if result.returncode and not allow_fail:
            raise RuntimeError('Command failed: ' + str(result.returncode))
        return text, result.returncode

    def ports():
        return [p for p in list_ports.comports() if (p.vid, p.pid) == (0x1209, 0x0001)]

    def android_online():
        text, code = run([*adb, 'devices'], allow_fail=True)
        return code == 0 and re.search(r'^%s\s+device$' % re.escape(SERIAL), text, re.M) is not None

    def classify(text):
        return {
            'ufs_probe_seen': 'NATIVE_UFS' in text or 'native_ufs_probe' in text,
            'root_windows_published': text.count('NativeUfs: published') >= 2,
            'root_volume_ready': 'ready' in text and 'NativeUfs:' in text and 'volume' in text,
            'all_root_windows_published': 'All root windows published successfully' in text,
            'mix_n_match_panic': 'mix-n-match policy' in text,
            'root_mount_evidence': 'IOKitBSDInit' in text and ('root' in text.lower()),
        }

    def check(text, source):
        found = classify(text)
        found['source'] = source
        found['console_bytes'] = len(text)
        say('UFS EVIDENCE ' + json.dumps(found, sort_keys=True))
        if (found['ufs_probe_seen'] and found['root_windows_published']
                and found['root_volume_ready'] and not found['mix_n_match_panic']):
            return found
        return None

    def replay_cdc(port):
        say('CDC ENUMERATED ' + repr((port.device, port.vid, port.pid, port.serial_number)))
        with serial.Serial(port.device, 115200, timeout=0.1, write_timeout=2) as channel:
            channel.dtr = True
            channel.write(b'replay\r\n')
            data = bytearray()
            end = time.monotonic() + 12
            while time.monotonic() < end:
                chunk = channel.read(min(channel.in_waiting, 16384) or 1)
                if chunk:
                    data.extend(chunk)
                elif data and time.monotonic() - end > -1.0:
                    break
            text = data.decode('utf-8', 'replace')
            say('CDC REPLAY\n' + text)
            return check(text, 'cdc-replay')

    def read_ramoops():
        remote = '/data/local/tmp/nio-ufs-ramoops.bin'
        command = ('dd if=/dev/mem of=%s bs=4096 skip=%d count=64 2>/dev/null'
                   % (remote, RAMOOPS_SKIP))
        run([*adb, 'shell', 'su -c ' + command], allow_fail=True)
        local = directory / 'ramoops.bin'
        subprocess.run([str(adb[0]), '-s', SERIAL, 'pull', remote, str(local)],
                       capture_output=True, text=True, timeout=60,
                       env={**os.environ, 'MSYS_NO_PATHCONV': '1'})
        if not local.is_file():
            return None
        blob = local.read_bytes()
        at = blob.find(b'DBGC')
        if at < 0 or at + 12 > len(blob):
            say('No DBGC header in ramoops readback')
            return None
        size = struct.unpack_from('<I', blob, at + 4)[0]
        text = blob[at + 12:at + 12 + min(size, len(blob) - at - 12)].decode('utf-8', 'replace')
        say('RAMOOPS CONSOLE\n' + text)
        return check(text, 'ramoops')

    adb = [PROJECT / 'platform-tools/adb.exe', '-s', SERIAL]
    fastboot = [PROJECT / 'platform-tools/fastboot.exe', '-s', SERIAL]
    if ports():
        raise RuntimeError('Existing XNU CDC port; preserve it rather than reboot')
    online, _ = run([*adb, 'shell', 'getprop', 'sys.boot_completed'], allow_fail=True)
    if online.strip() != '1':
        raise RuntimeError('Expected boot-complete Android before the RAM attempt')
    say('RAM ONLY source=' + identity['ci']['source'] + ' image_sha256=' + identity['image_sha256'])
    run([*adb, 'reboot', 'bootloader'])
    uid, _ = run([*fastboot, 'getvar', 'uid'], 60)
    match = re.search(r'uid:\s*([0-9A-Fa-f]+)', uid)
    if not match or int(match[1], 16) != int(identity['unique_chip_id'], 0):
        raise RuntimeError('Actual bootloader UID differs from candidate ADT')
    userspace, _ = run([*fastboot, 'getvar', 'is-userspace'])
    if not re.search(r'is-userspace:\s*no', userspace):
        raise RuntimeError('Refuse fastbootd; hardware bootloader required')
    run([*fastboot, 'boot', image], 90)
    say('BOOT COMMAND RETURNED; this is not UFS verification')

    result = {'source': identity['ci']['source'], 'image_sha256': identity['image_sha256'],
              'boot_command_returned': True, 'cdc_enumerated': False, 'ramoops_read': False,
              'ufs_probe_seen': False, 'root_windows_published': False,
              'root_volume_ready': False, 'all_root_windows_published': False,
              'mix_n_match_panic': False, 'root_mount_evidence': False,
              'runtime_ufs_verified': False, 'desktop_verified': False, 'partition_write': False}
    deadline = time.monotonic() + args.wait_seconds
    evidence = None
    while time.monotonic() < deadline and evidence is None:
        for port in ports():
            result['cdc_enumerated'] = True
            evidence = replay_cdc(port)
            break
        if evidence is None and android_online():
            say('Device returned to Android; reading preserved DBGC console')
            evidence = read_ramoops()
            result['ramoops_read'] = evidence is not None
        if evidence is None:
            time.sleep(0.5)
    if evidence:
        result.update({key: value for key, value in evidence.items() if key in result})
        result['evidence_source'] = evidence['source']
        result['runtime_ufs_verified'] = True
    else:
        result['evidence_source'] = None
        say('No automatic console evidence; do not infer success from fastboot boot')
    result['completed'] = datetime.now().astimezone().isoformat()
    (directory / 'runtime-result.json').write_text(json.dumps(result, indent=2) + '\n')
    say('RESULT ' + json.dumps(result, sort_keys=True))
    return 0 if result['runtime_ufs_verified'] else 2


if __name__ == '__main__':
    raise SystemExit(main())
