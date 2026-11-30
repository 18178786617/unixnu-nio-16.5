#!/usr/bin/env python3
"""Generate nio's Apple-format ADT sidecar, without device I/O.

Implements the UniXNU payload ADT CLI. Hardware addresses come from nio's own
measured profile (package/nio-hardware.json). The OS identity -- the model,
the board name, the product table, the buttons, the defaults -- comes from the
OS profile the board names, read out of the same profile.toml the upstream
payload step reads, and the board's own adt section is laid over it. That is
the upstream merge: the profile is the base, the board wins on a conflict.

The --ipad-identity flag is the older 17.7.11 bring-up identity (iPad7,1 /
J120). The 16.5 profile carries its own identity (iPhone10,3 / D22) and does
not need it.
SPDX-License-Identifier: BSD-2-Clause-Patent
"""
import argparse
import hashlib
import json
import tomllib
from pathlib import Path

from nio_adt import (apply_platform, build_tree, decode, hardware_path,
                     load_hardware, summary)

HERE = Path(__file__).resolve().parent
REPO = HERE.parent


def merge(base, overlay):
    """The upstream merge: the overlay wins, and a table is merged key by key."""
    result = dict(base)
    for key, value in overlay.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = merge(result[key], value)
        else:
            result[key] = value
    return result


def load_platform(profile):
    """The adt section of the OS profile, with the board's own adt over it."""
    board = tomllib.loads((REPO / "board.toml").read_text())
    board_adt = board.get("adt", {})
    if profile is None:
        name = board.get("board", {}).get("os_profile")
        if not name:
            raise ValueError("the board names no OS profile")
        profile = REPO / "os-profiles" / name / "profile.toml"
    profile = Path(profile)
    if not profile.is_file():
        raise ValueError("the OS profile is not there: %s" % profile)
    adt = tomllib.loads(profile.read_text()).get("adt", {})
    return merge(adt, board_adt), profile


def payload_text_fixups(profile):
    """Carry the selected profile/board payload table to the actual kernel input.

    The code-signature validator reads /chosen/text-fixups, not profile.toml.
    Do not silently omit a configured fixup or accept a malformed entry that
    the kernel would ignore. This does not patch any file on disk.
    """
    board = tomllib.loads((REPO / "board.toml").read_text())
    if profile is None:
        name = board.get("board", {}).get("os_profile")
        if not name:
            raise ValueError("the board names no OS profile for text fixups")
        profile = REPO / "os-profiles" / name / "profile.toml"
    base = tomllib.loads(Path(profile).read_text()).get("payload", {})
    payload = merge(base, board.get("payload", {}))
    entries = payload.get("text_fixups", [])
    if not isinstance(entries, list) or len(entries) > 32:
        raise ValueError("text_fixups must be a list of at most 32 entries")
    encoded = []
    for entry in entries:
        if not isinstance(entry, str) or not entry.isascii() or "\0" in entry:
            raise ValueError("text-fixup must be an ASCII string without NUL")
        fields = entry.split(",")
        if len(fields) != 4:
            raise ValueError("text-fixup needs name,offset,original,replacement")
        name, offset, original, replacement = fields
        if not name or len(name.encode()) >= 64 or "/" in name or "\\" in name:
            raise ValueError("text-fixup must name a bounded basename")
        if (not offset or len(offset) > 16 or any(c not in "0123456789abcdefABCDEF" for c in offset)
                or not original or len(original) % 2 or len(original) > 32
                or len(original) != len(replacement)
                or any(c not in "0123456789abcdefABCDEF" for c in original + replacement)):
            raise ValueError("malformed text-fixup offset/byte string")
        count = len(original) // 2
        at = int(offset, 16)
        if at > (1 << 64) - 1 - count or (at & 4095) + count > 4096:
            raise ValueError("text-fixup crosses the kernel's 4KiB page boundary")
        raw = entry.encode("ascii")
        if len(raw) >= 160 or raw in encoded:
            raise ValueError("text-fixup duplicate or too long for kernel parser")
        encoded.append(raw)
    return b"".join(entry + b"\0" for entry in encoded)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--dram-size", type=lambda v: int(v, 0), required=True)
    parser.add_argument("--owned-memory-size", type=lambda v: int(v, 0))
    parser.add_argument("--root-match-volume-uuid")
    parser.add_argument("--unique-chip-id", type=lambda v: int(v, 16))
    parser.add_argument("--chip-id", type=lambda v: int(v, 16))
    parser.add_argument("--cpu-regs", default=None,
                        help="the CPUs the ADT describes; default is every CPU "
                             "the hardware profile lists")
    parser.add_argument("--psci-method", choices=("smc", "hvc"), default="smc")
    parser.add_argument("--profile", type=Path,
                        help="the OS profile to read the identity from; "
                             "default is the one board.toml names")
    parser.add_argument("--no-profile", action="store_true",
                        help="do not read the OS profile; the tree keeps nio's own identity")
    data = parser.add_mutually_exclusive_group()
    data.add_argument("--data-ramdisk", action="store_true")
    data.add_argument("--packed-data-ramdisk", action="store_true")
    parser.add_argument("--trust-cache", action="store_true")
    parser.add_argument("--gpu-addon", action="store_true",
                        help="declare the /chosen/memory-map/GpuAddon placeholder; "
                             "requires kernel.macho.gpuaddon beside the kernel")
    parser.add_argument("--ipad-identity", action="store_true",
                        help="sheng's iPad7,1 / 21H461 userspace compatibility profile")
    args = parser.parse_args()
    try:
        hardware = load_hardware()
        platform = {}
        profile_name = None
        # --ipad-identity is an explicit choice of identity, so it wins over
        # the profile: the two are not stacked, and the older bring-up keeps
        # the iPad7,1 identity it was measured with.
        if not args.no_profile and not args.ipad_identity:
            platform, profile_path = load_platform(args.profile)
            profile_name = profile_path.name
        # The menu declares the initrd and the ADT has to declare the same
        # thing. DarwinBoot refuses the kernel when the two disagree: a
        # kernel entry that carries an initrd, with a device tree that has no
        # RAMDisk placeholder to put it in, is read as a tampered image and
        # the boot stops with "Compromised Data" before a single byte of the
        # kernel runs.
        #
        # The pairing is read from the menu rather than asked for on the
        # command line, so the two cannot drift apart: the menu is what the
        # firmware reads.
        menu = tomllib.loads((REPO / "package" / "unixnu.toml").read_text())
        initrd = any(entry.get("initrd") for entry in menu.get("entry", []))
        if initrd and not (args.data_ramdisk or args.packed_data_ramdisk):
            args.data_ramdisk = True
        if not initrd and (args.data_ramdisk or args.packed_data_ramdisk):
            raise ValueError(
                "the ADT declares a data ramdisk but the menu declares no "
                "initrd; DarwinBoot refuses a kernel whose two disagree")
        # The board runs eight cores and the ADT describes all of them: the
        # upstream payload step takes them from the hardware device tree, and
        # the hardware profile here is the same eight. One CPU is a bring-up
        # measurement, not the shape of the machine.
        if args.cpu_regs is None:
            cpu_regs = tuple(cpu["affinity"] for cpu in hardware["cpus"])
        else:
            cpu_regs = tuple(int(v, 0) for v in args.cpu_regs.split(","))
        # nio: the root volume's UUID, when the command line does not name it.
        #
        # The kernel mounts the root volume by UUID: it reads
        # /chosen/root-matching out of the device tree, finds the IOMedia
        # whose UUID property matches, and mounts that one.  Without that
        # node the kernel has nothing to match against, so it mounts
        # nothing and never starts launchd -- and it says nothing about it
        # either, because the node that would have told it is the one that
        # is missing.
        #
        # The board knows which volume it wants.  board.toml names it under
        # [payload.adt] as root_match_volume_uuid, and that is the UUID of
        # the OS window in the userdata image this board writes: the
        # volume in out/userdata/userdata-root.img with that UUID is
        # "SydneyF20F66.D22D221OS", 4.89 GiB, read out of the image with
        # tools/apfs-volumes.py.
        #
        # The value was in board.toml all along and nothing carried it into
        # the tree, because the step that generates the ADT passed only
        # --output and --dram-size.  So it is read from board.toml here,
        # and the command line still wins.
        root_uuid = args.root_match_volume_uuid
        if root_uuid is None:
            board = tomllib.loads((REPO / "board.toml").read_text())
            root_uuid = board.get("payload", {}).get("adt", {}).get(
                "root_match_volume_uuid")
            if root_uuid:
                print("nio ADT: root volume UUID %s from board.toml" % root_uuid)
        tree = build_tree(
            hardware, dram_size=args.dram_size,
            cpu_regs=cpu_regs,
            psci_method=args.psci_method, owned_memory_size=args.owned_memory_size,
            root_match_volume_uuid=root_uuid,
            unique_chip_id=args.unique_chip_id, chip_id=args.chip_id,
            data_ramdisk=args.data_ramdisk, packed_data_ramdisk=args.packed_data_ramdisk,
            trust_cache=args.trust_cache, gpu_addon=args.gpu_addon,
            ipad_identity=args.ipad_identity)
        if platform:
            apply_platform(tree, platform)
        fixups = b"" if args.no_profile else payload_text_fixups(args.profile)
        if fixups:
            tree.at("/chosen").properties["text-fixups"] = fixups
        blob = tree.encode()
        decoded = decode(blob)
        if decoded.encode() != blob:
            raise ValueError("ADT round-trip differs")
    except (ValueError, KeyError) as error:
        parser.error(str(error))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_bytes(blob)
    # Private binary includes fresh entropy and an optional software identity.
    args.output.chmod(0o600)
    report = {
        "format": "Apple device tree (not FDT)", "device": "nio",
        "adt_sha256": hashlib.sha256(blob).hexdigest(), "bytes": len(blob),
        "hardware_profile_sha256": hashlib.sha256(hardware_path().read_bytes()).hexdigest(),
        "hardware_sources": hardware["sources"], **summary(decoded),
        "os_profile": profile_name,
        "menu_initrd": initrd,
        "data_ramdisk_declared": bool(args.data_ramdisk or args.packed_data_ramdisk),
        "text_fixups": [item.decode("ascii") for item in fixups.split(b"\0") if item],
        "roundtrip_verified": True, "hardware_tested": False,
        "memory_window_requires_firmware_validation": True,
        "limitations": [
            "No nio attempt has reached XNU yet; this ADT alone proves nothing about firmware hand-off.",
            "dram-size must equal the measured bank total, not the 8 GiB soldered capacity.",
            "Framebuffer is handed over from GOP in boot_args, not initialized by this ADT.",
            "No GPU/touch hardware driver nodes; the OS identity is a userspace compatibility input.",
        ],
    }
    args.output.with_name(args.output.name + ".json").write_text(json.dumps(report, indent=2) + "\n")
    identity = tree.properties.get("model", b"").rstrip(b"\0").decode("ascii", "replace")
    handoff = tree.at("/chosen/memory-map").properties
    print(f"nio ADT: {len(blob)} bytes; {len(tree.at('/cpus').children)} CPU(s); "
          f"GIC {report['gic_distributor']}/{report['gic_redistributor']}; "
          f"model {identity}; host-validated only")
    print("  handoff %s" % (", ".join(sorted(handoff)) or "(nothing)"))


if __name__ == "__main__":
    main()
