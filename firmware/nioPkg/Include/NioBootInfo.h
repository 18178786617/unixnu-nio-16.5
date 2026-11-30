/** @file
  NioBootInfo.h -- the handoff structure between UEFI and the nio kernel.

  NioBoot fills this in, leaves boot services, and passes a pointer to it in x0.
  From the moment the kernel starts, this structure and the memory it points at
  are the only things it knows about the machine. Everything a real kernel
  needs to bootstrap -- where RAM is, where the panel is, where ACPI lives --
  has to come through here, because there is nothing left to ask.

  Written for both sides: EDK2 compiles it as part of NioBoot, and the
  freestanding payload compiles it with clang. So: no UEFI types, no libc.

  Copyright (c) 2026, nio bring-up.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#ifndef NIO_BOOT_INFO_H_
#define NIO_BOOT_INFO_H_

typedef unsigned char       nio_u8;
typedef unsigned short      nio_u16;
typedef unsigned int        nio_u32;
typedef unsigned long long  nio_u64;
typedef int                 nio_s32;
typedef long long           nio_s64;

#define NIO_BOOT_INFO_MAGIC    0x4E494F42u   /* 'NIOB' */
#define NIO_BOOT_INFO_VERSION  1u

//
// FrameBufferFormat uses the EFI_GRAPHICS_PIXEL_FORMAT numbering:
//   0 = PixelBlueGreenRedReserved8BitPerColor  (memory order B,G,R,X)
//   1 = PixelRedGreenBlueReserved8BitPerColor  (memory order R,G,B,X)
//   2 = PixelBitMask
//
#define NIO_FB_FORMAT_BGRX  0u
#define NIO_FB_FORMAT_RGBX  1u

#pragma pack(push, 1)
typedef struct {
  // --- identity -----------------------------------------------------------
  nio_u32 Magic;                        // NIO_BOOT_INFO_MAGIC
  nio_u32 Version;                      // NIO_BOOT_INFO_VERSION

  // --- UEFI memory map, exactly as GetMemoryMap returned it ----------------
  nio_u64 MemoryMap;                    // pointer to EFI_MEMORY_DESCRIPTOR[]
  nio_u64 MemoryMapSize;                // bytes
  nio_u64 MemoryMapDescriptorSize;      // bytes per descriptor
  nio_u32 MemoryMapDescriptorVersion;
  nio_u32 Reserved0;

  // --- panel --------------------------------------------------------------
  nio_u64 FrameBuffer;                  // physical base, identity mapped
  nio_u32 FrameBufferWidth;             // pixels
  nio_u32 FrameBufferHeight;
  nio_u32 FrameBufferStride;            // pixels per scan line
  nio_u32 FrameBufferFormat;            // NIO_FB_FORMAT_*

  // --- kernel stack -------------------------------------------------------
  nio_u64 StackTop;                     // initial SP, stack grows down

  // --- firmware tables ----------------------------------------------------
  nio_u64 AcpiRsdp;                     // 0 when the platform published none
  nio_u64 DTb;                          // 0 when the platform published none

  // --- us -----------------------------------------------------------------
  nio_u64 PayloadBase;
  nio_u64 PayloadSize;

  // --- diagnostics --------------------------------------------------------
  nio_u32 TableEntries;                 // gST->NumberOfTableEntries before exit
  nio_u32 Reserved1;

  // --- G5: RAM payload volume ---------------------------------------------
  // Enumerated by NioBoot while boot services were still alive. Names live
  // in one pool buffer: the label (NUL-terminated CHAR16), then every file
  // name (NUL-terminated CHAR16), terminated by an empty name.
  nio_u32 VolOk;                        // 1 when a FAT payload volume was seen
  nio_u32 VolFileCount;                 // number of names in the list
  nio_u64 VolList;                      // packed CHAR16 buffer, 0 if none

  // --- G5.1 volume forensics (appended; StackTop offset must not move) -----
  // [0] shim stash magic word read at 0xAF080000
  // [1] shim stash x0 value (candidate DTB pointer)
  // [2] NioRamBlock road that produced the volume (0 none, 1..4)
  // [3] NioRamBlock FDT candidate pointer found by scan
  // [4] NioRamBlock ramdisk/volume base
  // [5] NioRamBlock ramdisk/volume size
  // [6] BlockIo handles found by the connect sweep
  // [7] SimpleFileSystem handles found after the sweep
  // [8] OpenVolume status
  // [9] GetInfo(FileSystemInfo) status
  // [10] direct FAT16 parse result: 0 ok, 1 bad args, 2 bad BPB,
  //      3 root dir out of range, 4 no pool, 5 no files
  // [11] file count found by the direct parse
  // [12] first 4 bytes of the volume label (evidence of surviving content)
  // [13] reserved
  // [14] /chosen linux,initrd-start as read from the stash DTB
  // [15] /chosen linux,initrd-end
  // [16] /chosen android,ramdisk-base (possibly stale residue)
  // [17] /chosen android,ramdisk-size
  // [18] UniXNU.EFI LoadImage status
  // [19] UniXNU.EFI StartImage status
  // [20] R25 BlockIo install status (0xDEAD0002: no volume to publish)
  // [21] R25 ConnectController status on that BlockIo handle
  // [22] R25 SimpleFileSystem handles after the connect
  // [23] R25 open \EFI\UniXNU\unixnu.toml status (0: opened)
  // [24] R25 that config file's size
  // [25] R25 NioHello.EFI StartImage status (0: ran)
  // [26] reserved
  // [27] reserved
  nio_u64 VolDbg[28];
} NIO_BOOT_INFO;
#pragma pack(pop)

//
// The entry stub loads SP straight out of the structure before any C code runs,
// so the offset has to be a constant the assembler can use. Kernel.c asserts
// that this still matches the layout above.
//
#define NIO_BOOT_INFO_STACK_TOP_OFFSET  64

#endif
