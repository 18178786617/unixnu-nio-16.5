##
#  Motorola Edge S (nio, XT2125-4, SM8250-AC) - Mu-Silicium platform
#
#  Shape follows Platforms/Motorola/capripPkg, which is the only layout the
#  current build_uefi.py understands (it requires a DeviceBuild.py beside the
#  dsc; umiPkg predates that and cannot be built by the entry point any more).
#
#  Everything below the [Defines] header that is not nio-specific comes from
#  the shared packages via KonaPkg.dsc.inc -> QcomPkg.dsc.inc ->
#  SiliciumPkg.dsc.inc. In particular DxeCore, the ARM drivers, the USB/disk
#  stack, GraphicsConsoleDxe and SimpleFbDxe are already declared there.
#
#  Copyright (c) 2026. SPDX-License-Identifier: BSD-2-Clause-Patent
##

[Defines]
  PLATFORM_NAME                  = nio
  PLATFORM_GUID                  = 93CDA2AA-2056-4F66-88C2-CFE1CC94A33F
  PLATFORM_VERSION               = 0.1
  DSC_SPECIFICATION              = 0x00010005
  OUTPUT_DIRECTORY               = Build/nioPkg
  SUPPORTED_ARCHITECTURES        = AARCH64
  BUILD_TARGETS                  = RELEASE|DEBUG|NOOPT
  SKUID_IDENTIFIER               = DEFAULT
  FLASH_DEFINITION               = nioPkg/nio.fdf
  #
  # 0 = use the generic SimpleFbDxe, which inherits the frame buffer that ABL
  # already lit up ("Display Reserved" in MemoryMapLib). nio has no vendor
  # DisplayDxe to inherit from, so this is the only viable setting.
  #
  USE_CUSTOM_DISPLAY_DRIVER      = 0

!include KonaPkg/KonaPkg.dsc.inc

[BuildOptions]
  #
  # SM8250-AC is ARMv8.2-A with crypto; KonaPkg already sets this, kept here
  # so a change of SoC include cannot silently drop it.
  #
  # -Wno-sometimes-uninitialized: SiliciumPkg/RamManagerDxe has a path clang
  # only started diagnosing recently (RamManager.c:199); -Werror turns that
  # into a hard failure with a newer clang than the project was written for.
  #
  *_*_AARCH64_CC_FLAGS = -march=armv8.2-a+crypto+rcpc -Wno-sometimes-uninitialized

[PcdsFixedAtBuild]
  #
  # DDR Memory - nio's uefiplat.cfg maps DDR from 0x80000000, the first
  # described region starts at 0x805D0000 ("IPC SHM").
  #
  gArmTokenSpaceGuid.PcdSystemMemoryBase|0x80000000

  #
  # UEFI Stack - uefiplat.cfg "UEFI Stack 0x9FF90000, 0x00040000"
  #
  gArmPlatformTokenSpaceGuid.PcdCPUCoresStackBase|0x9FF90000
  gArmPlatformTokenSpaceGuid.PcdCPUCorePrimaryStackSize|0x40000

  #
  # SMBIOS
  #
  gSiliciumPkgTokenSpaceGuid.PcdSmbiosSystemManufacturer|"Motorola"
  gSiliciumPkgTokenSpaceGuid.PcdSmbiosSystemModel|"Moto Edge S"
  gSiliciumPkgTokenSpaceGuid.PcdSmbiosSystemRetailModel|"nio"
  gSiliciumPkgTokenSpaceGuid.PcdSmbiosSystemRetailSku|"XT2125-4_nio"
  gSiliciumPkgTokenSpaceGuid.PcdSmbiosSystemBoardModel|"Moto Edge S"

  #
  # Simple Frame Buffer - the panel is 1080x2520 (21:9), BGRX32.
  # The 0xB00000-byte probe in out/probe writes exactly this geometry.
  #
  gSiliciumPkgTokenSpaceGuid.PcdFrameBufferWidth|1080
  gSiliciumPkgTokenSpaceGuid.PcdFrameBufferHeight|2520
  gSiliciumPkgTokenSpaceGuid.PcdFrameBufferColorDepth|32

  #
  # Debug output, same reason as the two LibraryClasses overrides above:
  # SiliciumPkg.dsc.inc zeroes both of these for anything that is not DEBUG.
  # Mask 0x2F turns DEBUG() on.
  #
  # Error level is deliberately ERROR only (0x80000000). The design intent has
  # always been "the whole run fits on one screen and stays there when the
  # machine stops, so the last line is the answer instead of a blur" -- and
  # WARN broke it. DxeCore emits two lines of
  #     !!!!!!!! Image Section Alignment(0x1000) does not match ...
  # for *every* dispatched image (ImagePropertiesRecordLib, DEBUG_WARN, and it
  # only means the image is not covered by page-level protection). 44 images x
  # 2 lines pushed the interesting tail off the panel: the R31 recording shows
  # the log ending mid-dispatch with 15 blank driver starts and no way to tell
  # what came next. ERROR-level-only keeps our own breadcrumbs (NioBoot's
  # DEBUG_ERROR lines, the dispatcher's failures) and drops the alignment din.
  #
  gEfiMdePkgTokenSpaceGuid.PcdDebugPropertyMask|0x2F
  gEfiMdePkgTokenSpaceGuid.PcdDebugPrintErrorLevel|0x80000000

  #
  # Platform PEI
  #
  gQcomPkgTokenSpaceGuid.PcdPlatformType|"LA"

[LibraryClasses]
  #
  # Debug output.
  #
  # SiliciumPkg.dsc.inc picks SerialPortLib/DebugLib by `TARGET == DEBUG`, and
  # falls back to *Null both when it is not. We can only build NOOPT (DEBUG and
  # RELEASE turn on -flto and then look for BaseTools/Bin/GccLto/libLTO, which
  # needs a GCC LTO plugin this toolchain cannot produce), so without these two
  # overrides every DEBUG() in the firmware is compiled out -- which is exactly
  # what the first hardware boot looked like: power, magenta-capable panel,
  # and not one byte of output.
  #
  # FrameBufferSerialPortLib draws the log straight into the frame buffer that
  # ABL leaves lit ("Display Reserved", 0x9C000000). That was proven on this
  # handset by out/probe/nio-probe-gz.img, which painted the screen magenta
  # from the very first instruction after the shim -- so the channel is known
  # good before the firmware runs, and it needs no reboot, no root and no
  # pstore round trip to read.
  #
  SerialPortLib|SiliciumPkg/Library/FrameBufferSerialPortLib/FrameBufferSerialPortLib.inf
  DebugLib|MdePkg/Library/BaseDebugLibSerialPort/BaseDebugLibSerialPort.inf

  #
  # Memory Libraries - transcribed entry for entry from the uefiplat.cfg
  # embedded in nio's own xbl.elf. SimpleFbDxe finds its base address by
  # looking up the "Display Reserved" region here, so this table is not
  # optional decoration: it is the display driver's only source of truth.
  #
  MemoryMapLib|nioPkg/Library/MemoryMapLib/MemoryMapLib.inf

  #
  # QCOM Libraries
  #
  ConfigurationMapLib|nioPkg/Library/ConfigurationMapLib/ConfigurationMapLib.inf

[Components]
  #
  # Nothing nio-specific yet. The module list comes in through the includes
  # above; ACPI tables will be added once there is something to put in them.
  #

  #
  # The one thing that IS nio-specific: the application that leaves boot
  # services and jumps into the payload. It is built here (so BaseTools knows
  # about it) and packed by an explicit INF line in nio.fdf, because DXE.inc
  # only re-emits the shared *.dsc.inc components.
  #
  nioPkg/Application/NioBoot/NioBoot.inf

  #
  # G5's last mile: the image NioBoot loads out of the payload volume with its
  # own FAT reader. DarwinBoot takes this exact road later; until then this
  # application is the cargo, and its banner on the panel is the verdict.
  #
  nioPkg/Application/NioHello/NioHello.inf

  #
  # G5: the ABL ramdisk (boot.img ramdisk slot) as a read-only block
  # device, so EnhancedFatDxe can mount the FAT payload volume.
  #
  nioPkg/Driver/NioRamBlock/NioRamBlock.inf

  # NioKeyDxe is left out of this build on purpose. Its entry point reads
  # TLMM at 0x0f10e000 (gpio14) before it prints anything, and that address is
  # not in the DXE page tables -- the first read is an external abort and the
  # machine wedges there: the dispatcher prints "NIO-DXE 4F6A0C1E" as the very
  # last line on the panel and never reaches the NIO-DSP summary. R33 confirmed
  # it (the last line on screen was exactly that GUID, no NIO-DSP line).
  # Re-enable only after TLMM_NORTH is actually mapped for DXE.
  #
  # nioPkg/Driver/NioKey/NioKeyDxe.inf
  # NioTouchDxe is left out of this build on purpose: the colour-bar / two-base
  # probe it carried is the one thing the previous image added that can write to
  # a pad address nobody has confirmed. One variable at a time.

  #
  # UniXNU's XNU loader. It is a plain UEFI_DRIVER whose entry point installs
  # gUniXNULoaderProtocolGuid and returns; UniXNU's "xnu" menu entry looks that
  # protocol up and hands it the kernel path, boot args and device tree. Build
  # root comes from refs/UniXNU/drivers/DarwinBoot, which build-nio.sh appends
  # to PACKAGES_PATH.
  #
  DarwinBootPkg/Driver/DarwinBoot.inf
