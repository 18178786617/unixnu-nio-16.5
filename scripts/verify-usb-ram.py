#!/usr/bin/env python3
"""Boot one SHA-verified USB diagnostic candidate in RAM and record real replies.

No flash, partition write, persistent Data, synthetic input or reboot command is
sent through the USB console. Only an already-authorized Android->RAM boot.
"""
import argparse
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import threading
import time

DEVICE = Path(__file__).resolve().parents[1]
PROJECT = DEVICE.parents[1]
SERIAL = 'ZY22DC5C7D'
WAIT = threading.Event()


def main():
    import serial
    from serial.tools import list_ports
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image-dir', type=Path, required=True)
    parser.add_argument('--wait-seconds', type=int, default=240)
    parser.add_argument('--image-name', default='NIO-ios165-usb-raw.img')
    args = parser.parse_args()
    directory = args.image_dir
    identity = json.loads((directory / 'ram-identity.json').read_text())
    if Path(args.image_name).name != args.image_name:
        raise ValueError('Image name must not escape the selected evidence directory')
    image = directory / args.image_name
    if hashlib.sha256(image.read_bytes()).hexdigest() != identity['image_sha256']:
        raise ValueError('RAM image SHA mismatch')
    log_path = directory / 'runtime-usb.log'
    if log_path.exists():
        raise ValueError('Refuse mixing two boots into the same evidence log')
    log = log_path.open('x', encoding='utf-8')

    def say(text):
        line = datetime.now().astimezone().isoformat() + ' ' + text
        print(line, flush=True)
        log.write(line + '\n')
        log.flush()

    def run(command, timeout=30):
        result = subprocess.run(list(map(str, command)), capture_output=True, text=True,
                                timeout=timeout, env={**os.environ, 'MSYS_NO_PATHCONV': '1'})
        text = result.stdout + result.stderr
        say('COMMAND ' + ' '.join(map(str, command)) + '\n' + text)
        if result.returncode:
            raise RuntimeError('Command failed: ' + str(result.returncode))
        return text

    def ports():
        return [p for p in list_ports.comports() if (p.vid, p.pid) == (0x1209, 0x0001)]

    if ports():
        raise RuntimeError('Existing XNU CDC port; preserve it rather than reboot')
    adb = [PROJECT / 'platform-tools/adb.exe', '-s', SERIAL]
    fastboot = [PROJECT / 'platform-tools/fastboot.exe', '-s', SERIAL]
    if run([*adb, 'shell', 'getprop', 'sys.boot_completed']).strip() != '1':
        raise RuntimeError('Expected boot-complete Android before the RAM attempt')
    say('RAM ONLY source=' + identity['ci']['source'] + ' image_sha256=' + identity['image_sha256'])
    run([*adb, 'reboot', 'bootloader'])
    uid = run([*fastboot, 'getvar', 'uid'], 60)
    match = re.search(r'uid:\s*([0-9A-Fa-f]+)', uid)
    if not match or int(match[1], 16) != int(identity['unique_chip_id'], 0):
        raise RuntimeError('Actual bootloader UID differs from candidate ADT')
    if not re.search(r'is-userspace:\s*no', run([*fastboot, 'getvar', 'is-userspace'])):
        raise RuntimeError('Refuse fastbootd; hardware bootloader required')
    run([*fastboot, 'boot', image], 90)
    say('BOOT COMMAND RETURNED; this is not USB verification')
    deadline = time.monotonic() + args.wait_seconds
    result = {'source': identity['ci']['source'], 'image_sha256': identity['image_sha256'],
              'boot_command_returned': True, 'cdc_enumerated': False,
              'status_replied': False, 'bootargs_replied': False, 'usb_replied': False,
              'runtime_usb_verified': False, 'desktop_verified': False, 'partition_write': False}
    (directory / 'runtime-result.json').write_text(json.dumps(result, indent=2) + '\n')
    next_adb_check = time.monotonic() + 15
    while time.monotonic() < deadline:
        if time.monotonic() >= next_adb_check:
            next_adb_check = time.monotonic() + 15
            state = subprocess.run([str(adb[0]), '-s', SERIAL, 'get-state'],
                                   capture_output=True, text=True, timeout=5)
            if state.returncode == 0 and state.stdout.strip() == 'device':
                result['returned_to_android'] = True
                say('Phone returned to Android; the XNU USB run did not stay active')
                break
        for port in ports():
            say('CDC ENUMERATED ' + repr((port.device, port.vid, port.pid, port.serial_number)))
            result['cdc_enumerated'] = True
            try:
                with serial.Serial(port.device, 115200, timeout=0.1, write_timeout=2) as ser:
                    ser.dtr = True
                    for name in ('status', 'bootargs', 'usb', 'replay', 'memory', 'status'):
                        ser.write((name + '\r\n').encode())
                        data = bytearray()
                        end = time.monotonic() + (7 if name == 'replay' else 4)
                        last = time.monotonic()
                        while time.monotonic() < end:
                            chunk = ser.read(min(ser.in_waiting, 16384) or 1)
                            if chunk:
                                data.extend(chunk)
                                last = time.monotonic()
                            elif data and time.monotonic() - last > 0.4:
                                break
                        text = data.decode('utf-8', 'replace')
                        say('REPLY ' + name + '\n' + text)
                        if name == 'status' and re.search(r'board=(?:NIO|TB-J716F).*uptime=\d+', text):
                            result['status_replied'] = True
                        if name == 'bootargs' and 'j716f-usb=1' in text:
                            result['bootargs_replied'] = True
                        if name == 'usb' and '[usb] USB: cfg=1' in text:
                            result['usb_replied'] = True
                    result['runtime_usb_verified'] = all(result[key] for key in
                        ('cdc_enumerated', 'status_replied', 'bootargs_replied', 'usb_replied'))
                    result['completed'] = datetime.now().astimezone().isoformat()
                    (directory / 'runtime-result.json').write_text(json.dumps(result, indent=2) + '\n')
                    say('RESULT ' + json.dumps(result))
                    return 0 if result['runtime_usb_verified'] else 2
            except (OSError, serial.SerialException) as error:
                say('USB ERROR ' + str(error))
        WAIT.wait(0.4)
    result['completed'] = datetime.now().astimezone().isoformat()
    (directory / 'runtime-result.json').write_text(json.dumps(result, indent=2) + '\n')
    say('RESULT ' + json.dumps(result))
    say('No verified CDC reply; do not infer success from fastboot boot')
    return 2


if __name__ == '__main__':
    raise SystemExit(main())
