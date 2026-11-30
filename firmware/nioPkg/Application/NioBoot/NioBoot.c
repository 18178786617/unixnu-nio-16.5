/** @file
  NioBoot -- hand the machine over to the nio kernel.

  Everything up to this point has been UEFI: drivers, protocols, a boot
  manager. This application is the last UEFI thing that runs. It gathers
  everything the kernel cannot discover for itself -- the memory map, the
  panel geometry, the ACPI root, a stack -- fills in NIO_BOOT_INFO, leaves boot
  services for good and jumps.

  That is the same door a real kernel has to walk through, so the mechanism is
  not a toy: ExitBootServices() with a memory map we generated ourselves,
  followed by a jump with no services left to call.

  Copyright (c) 2026, nio bring-up.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>

#include <Guid/Acpi.h>
#include <Guid/FileInfo.h>
#include <Guid/FileSystemInfo.h>
#include <Guid/Fdt.h>
#include <Pi/PiFirmwareFile.h>
#include <Pi/PiFirmwareVolume.h>
#include <Protocol/BlockIo.h>
#include <Protocol/DevicePath.h>
#include <Protocol/FirmwareVolume2.h>
#include <Protocol/GraphicsOutput.h>
#include <Protocol/SimpleFileSystem.h>

#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiApplicationEntryPoint.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiLib.h>

#include "../../Include/NioBootInfo.h"

extern CONST UINT8  mNioPayload[];
extern CONST UINTN  mNioPayloadSize;

/* The payload volume as it was shipped: out/payload.fat baked into the FV by
 * tools/mkblob.py. ABL's handling of the boot.img ramdisk has been unreliable
 * on this handset (R5..R17: /chosen carried a stale 0x819e-byte range that is
 * not a FAT), so the boot no longer depends on it -- see FillPayloadVolume. */
extern CONST UINT8  mNioPayloadVolume[];
extern CONST UINTN  mNioPayloadVolumeSize;

STATIC CONST UINTN  mStackPages = 16;   /* 64 KB */

/*
 * R39: the UniXNU loader protocol GUID (gUniXNULoaderProtocolGuid, from
 * refs/UniXNU/package/UniXNUPkg/UniXNUPkg.dec) and DarwinBoot's FFS GUID
 * (DarwinBoot.inf). UniXNU's "xnu" menu entry Locates the protocol; without
 * it the entry fails with EFI_NOT_FOUND before any file is ever read.
 */
STATIC EFI_GUID  mNioUnixnuLoaderGuid = {
  0x0f0a492e, 0x5a6a, 0x49f6,
  { 0xa1, 0xbf, 0x74, 0x3c, 0x87, 0xab, 0x1c, 0xfe }
};

STATIC EFI_GUID  mNioDarwinBootFileGuid = {
  0x1b64af87, 0x8415, 0x4b57,
  { 0x9b, 0x16, 0x68, 0x0d, 0x70, 0x91, 0x3b, 0x9f }
};

/**
  Make sure the UniXNU loader protocol exists before UniXNU is started.

  For R12-R38 DarwinBoot sat AFTER NioBoot in the FV (nio.fdf). The DXE
  dispatcher walks the FV in physical order, and NioBoot's UefiMain never
  returns (it runs the UniXNU menu for the whole session), so DarwinBoot was
  never dispatched: every "xnu" boot attempt died in LocateProtocol with
  EFI_NOT_FOUND while every file on the payload volume was readable. The FDF
  order is fixed in nio.fdf; this is the belt to those suspenders -- if the
  protocol is still missing, load DarwinBoot out of the FV by hand, the same
  LoadImage-from-bytes road NioTryExternalEfi uses for UniXNU itself.
**/
STATIC
VOID
NioEnsureXnuLoader (
  IN EFI_HANDLE  ImageHandle
  )
{
  EFI_FIRMWARE_VOLUME2_PROTOCOL  *Fv;
  EFI_HANDLE                     *Handles;
  EFI_STATUS                      Status;
  VOID                            *Loader;
  UINTN                           Count;
  UINTN                           Index;

  Status = gBS->LocateProtocol (&mNioUnixnuLoaderGuid, NULL, &Loader);
  if (!EFI_ERROR (Status)) {
    Print (L"NIO-BOOT ldr=1 (protocol already installed)\r\n");
    return;
  }

  Print (L"NIO-BOOT ldr=0 (%r) -- pulling DarwinBoot from the FV\r\n", Status);

  Handles = NULL;
  Count   = 0;
  Status  = gBS->LocateHandleBuffer (
                   ByProtocol,
                   &gEfiFirmwareVolume2ProtocolGuid,
                   NULL,
                   &Count,
                   &Handles
                   );
  if (EFI_ERROR (Status)) {
    Print (L"NIO-BOOT: no firmware volumes: %r\r\n", Status);
    return;
  }

  for (Index = 0; Index < Count; Index++) {
    EFI_HANDLE  Image;
    UINT32      AuthStatus;
    UINTN       ExitDataSize;
    UINTN       SectionSize;
    VOID        *Section;

    Fv     = (EFI_FIRMWARE_VOLUME2_PROTOCOL *)Handles[Index];
    Status = Fv->ReadSection (
                   Fv,
                   &mNioDarwinBootFileGuid,
                   EFI_SECTION_PE32,
                   0,
                   &Section,
                   &SectionSize,
                   &AuthStatus
                   );
    if (EFI_ERROR (Status) || (Section == NULL)) {
      continue;
    }

    Status = gBS->LoadImage (FALSE, ImageHandle, NULL, Section, (UINTN)SectionSize, &Image);
    if (EFI_ERROR (Status)) {
      Print (L"NIO-BOOT: DarwinBoot LoadImage: %r\r\n", Status);
      FreePool (Section);
      continue;
    }

    Status = gBS->StartImage (Image, &ExitDataSize, NULL);
    FreePool (Section);
    Print (L"NIO-BOOT: DarwinBoot StartImage: %r\r\n", Status);
    break;
  }

  if (Handles != NULL) {
    FreePool (Handles);
  }

  Status = gBS->LocateProtocol (&mNioUnixnuLoaderGuid, NULL, &Loader);
  Print (L"NIO-BOOT ldr final=%d\r\n", !EFI_ERROR (Status));
}

/**
  Describe the panel. The kernel has no way to ask: after ExitBootServices the
  GOP is gone, so the answer has to be baked into the handoff.

  Fallback values are the ones measured on this board before there was a GOP
  worth trusting (the panel is a 1080x2520 DSI display behind a simple
  framebuffer).
**/
STATIC
VOID
FillPanel (
  IN OUT NIO_BOOT_INFO  *Info
  )
{
  EFI_STATUS                    Status;
  EFI_GRAPHICS_OUTPUT_PROTOCOL  *Gop;
  EFI_GRAPHICS_OUTPUT_MODE_INFORMATION  *ModeInfo;
  UINT32                        Format;

  Info->FrameBuffer        = 0x9C000000ULL;
  Info->FrameBufferWidth   = 1080;
  Info->FrameBufferHeight  = 2520;
  Info->FrameBufferStride  = 1080;
  Info->FrameBufferFormat  = NIO_FB_FORMAT_BGRX;

  Gop    = NULL;
  Status = gBS->LocateProtocol (&gEfiGraphicsOutputProtocolGuid, NULL, (VOID **)&Gop);
  if (EFI_ERROR (Status) || (Gop == NULL) || (Gop->Mode == NULL)) {
    DEBUG ((DEBUG_ERROR, "NIO-BOOT: no GOP (%r), using measured panel\n", Status));
    return;
  }

  ModeInfo = Gop->Mode->Info;
  if ((ModeInfo == NULL) || (ModeInfo->HorizontalResolution == 0)) {
    DEBUG ((DEBUG_ERROR, "NIO-BOOT: GOP without mode info, using measured panel\n"));
    return;
  }

  //
  // The kernel writes colours as 0x00RRGGBB and needs to know which byte of
  // memory holds red. Reporting the raw GOP enum is not enough: a BitMask mode
  // says nothing useful on its own, and this panel came up with red in the low
  // byte while announcing neither of the two named formats. Normalise here,
  // once, and let the kernel trust a single bit.
  //
  switch (ModeInfo->PixelFormat) {
    case PixelRedGreenBlueReserved8BitPerColor:
      Format = NIO_FB_FORMAT_RGBX;
      break;
    case PixelBlueGreenRedReserved8BitPerColor:
      Format = NIO_FB_FORMAT_BGRX;
      break;
    case PixelBitMask:
      Format = ((ModeInfo->PixelInformation.BlueMask & 0xFF) != 0)
                 ? NIO_FB_FORMAT_BGRX : NIO_FB_FORMAT_RGBX;
      break;
    default:
      Format = NIO_FB_FORMAT_BGRX;
      break;
  }

  Info->FrameBuffer       = Gop->Mode->FrameBufferBase;
  Info->FrameBufferWidth  = ModeInfo->HorizontalResolution;
  Info->FrameBufferHeight = ModeInfo->VerticalResolution;
  Info->FrameBufferStride = ModeInfo->PixelsPerScanLine;
  Info->FrameBufferFormat = Format;

  DEBUG ((
    DEBUG_ERROR,
    "NIO-BOOT: panel %ux%u stride %u gopfmt %u -> %u at %lx\n",
    Info->FrameBufferWidth,
    Info->FrameBufferHeight,
    Info->FrameBufferStride,
    (UINT32)ModeInfo->PixelFormat,
    Info->FrameBufferFormat,
    Info->FrameBuffer
    ));
}

/**
  The shim parks ABL's x0 (the fastboot-boot DTB pointer) in the ramoops pmsg
  slot: magic 'X0DT' at 0xAF080000, x0 at +8. Use it when no FDT config table
  was installed -- which is every boot today, since nothing in the FD knows
  about the DTB yet.
**/
#define NIO_SHIM_STASH_BASE  0xAF080000ull
#define NIO_SHIM_STASH_MAGIC 0x54443058ull   /* 'X','0','D','T' LE */

STATIC
UINT64
ShimStashedDtb (
  VOID
  )
{
  volatile UINT32 *Magic = (volatile UINT32 *)(UINTN)NIO_SHIM_STASH_BASE;
  volatile UINT64 *Slot  = (volatile UINT64 *)(UINTN)(NIO_SHIM_STASH_BASE + 8);
  UINT64           Cand;
  CONST UINT8     *Hdr;

  if (*Magic != (UINT32)NIO_SHIM_STASH_MAGIC) {
    return 0;
  }

  Cand = *Slot;
  if ((Cand == 0) || ((Cand & 3) != 0)) {
    return 0;
  }

  /* FDT magic 0xD00DFEED big-endian at the parked pointer. */
  Hdr = (CONST UINT8 *)(UINTN)Cand;
  if ((Hdr[0] != 0xD0) || (Hdr[1] != 0x0D) ||
      (Hdr[2] != 0xFE) || (Hdr[3] != 0xED))
  {
    return 0;
  }

  return Cand;
}

/**
  Find the ACPI root pointer in the configuration table. Same reason as the
  panel: the kernel cannot ask afterwards.
**/
STATIC
VOID
FillAcpi (
  IN OUT NIO_BOOT_INFO  *Info
  )
{
  UINTN  Index;

  Info->AcpiRsdp     = 0;
  Info->DTb          = 0;
  Info->TableEntries = (UINT32)gST->NumberOfTableEntries;

  for (Index = 0; Index < gST->NumberOfTableEntries; Index++) {
    if ((Info->AcpiRsdp == 0) &&
        (CompareGuid (&gST->ConfigurationTable[Index].VendorGuid, &gEfiAcpi20TableGuid) ||
         CompareGuid (&gST->ConfigurationTable[Index].VendorGuid, &gEfiAcpi10TableGuid)))
    {
      Info->AcpiRsdp = (UINT64)(UINTN)gST->ConfigurationTable[Index].VendorTable;
    }

    if ((Info->DTb == 0) &&
        CompareGuid (&gST->ConfigurationTable[Index].VendorGuid, &gFdtTableGuid))
    {
      Info->DTb = (UINT64)(UINTN)gST->ConfigurationTable[Index].VendorTable;
    }
  }

  if (Info->DTb == 0) {
    Info->DTb = ShimStashedDtb ();
  }

  DEBUG ((
    DEBUG_ERROR,
    "NIO-BOOT: %d config tables, rsdp %lx, dtb %lx\n",
    Info->TableEntries,
    Info->AcpiRsdp,
    Info->DTb
    ));
}

/*
  FAT kind for NioBoot's own reader, same rule as mkfat.py and NioRamBlock:
  FAT32 iff the 16-bit fat-size (offset 22) AND the 16-bit sector count
  (offset 19) are both zero.
*/
#define NIO_FAT16  0
#define NIO_FAT32  1

/**
  Parse the payload volume straight out of RAM (G5.1 fallback).

  EnhancedFatDxe declined to bind the NioRamBlock BlockIo even after a
  ConnectController sweep. Rather than fight its BPB validation, read the
  volume the way it really is: our own mkfat output at a physical address
  NioRamBlock already reported. No BlockIo, no DiskIo, no FAT driver --
  just pointers. Parses the root directory only: volume label plus file
  names, which is everything the payload prints for the G5.1 verdict (and
  enough to find the payload files for the stages after it).

  R34: accepts both FAT16 (fixed root region) and FAT32 (root is a cluster
  chain from BPB root-cluster 44). The 52 MB kernel-carrying ramdisk is
  FAT32; the previous FAT16-only parse rejected it, VolOk stayed 0, and the
  firmware fell back to the baked-in 256 KiB FAT16 volume that has no
  kernel.macho -- the xnu entry then returned Not Found.
**/
STATIC
VOID
ParseFat16Direct (
  IN OUT NIO_BOOT_INFO  *Info,
  IN     UINT64          Base,
  IN     UINT64          Size
  )
{
  UINT8   *Vol;
  UINT32   BytesPerSector;
  UINT8    SectorsPerCluster;
  UINT16   Reserved;
  UINT8    NumFats;
  UINT16   RootEntries;
  UINT32   FatSize;
  UINT32   RootOff;
  UINT32   RootBytes;
  UINT32   RootCluster;
  UINT32   DataOff;
  UINT32   ClusterBytes;
  UINT32   FatKind;
  UINT8   *Dir;         /* directory bytes: Vol+RootOff (FAT16) or pooled (FAT32) */
  UINT32   DirBytes;
  UINTN    Entry;
  UINTN    I;
  CHAR16  *Buf;
  UINTN    Used;
  UINTN    Count;
  CHAR16   Label[12];
  UINTN    LabelLen;
  CHAR16   Names[32][64];
  UINTN    NameLen[32];
  CHAR16   Lfn[8][13];
  UINTN    LfnCount;

  Info->VolDbg[10] = 0;
  Info->VolDbg[11] = 0;
  Info->VolDbg[12] = 0;

  if ((Base == 0) || (Size < 512)) {
    Info->VolDbg[10] = 1;
    return;
  }

  Vol               = (UINT8 *)(UINTN)Base;
  BytesPerSector    = (UINT32)Vol[0x0B] | ((UINT32)Vol[0x0C] << 8);
  SectorsPerCluster = Vol[0x0D];
  Reserved          = (UINT16)(Vol[0x0E] | ((UINT16)Vol[0x0F] << 8));
  NumFats           = Vol[0x10];
  RootEntries       = (UINT16)(Vol[0x11] | ((UINT16)Vol[0x12] << 8));
  FatSize           = (UINT16)(Vol[0x16] | ((UINT16)Vol[0x17] << 8));
  RootCluster       = (UINT32)Vol[0x2C] | ((UINT32)Vol[0x2D] << 8) |
                      ((UINT32)Vol[0x2E] << 16) | ((UINT32)Vol[0x2F] << 24);

  if ((BytesPerSector != 512) || (SectorsPerCluster == 0) ||
      (Reserved == 0) || (NumFats == 0) || (NumFats > 4))
  {
    Info->VolDbg[10] = 2;
    return;
  }

  ClusterBytes = (UINT32)SectorsPerCluster * 512;

  if ((FatSize == 0) && (RootEntries == 0)) {
    /* FAT32: LargeSectorsPerFat at 36, root is a cluster chain at RootCluster. */
    FatKind = NIO_FAT32;
    FatSize = (UINT32)Vol[0x24] | ((UINT32)Vol[0x25] << 8) |
              ((UINT32)Vol[0x26] << 16) | ((UINT32)Vol[0x27] << 24);
    DataOff = (UINT32)Reserved * 512 + (UINT32)NumFats * FatSize * 512;
    RootOff = 0;
    RootBytes = 0;
    if (DataOff > Size) {
      Info->VolDbg[10] = 3;
      return;
    }

    /* Gather the root-directory cluster chain into a pooled buffer. */
    {
      UINT32  C = RootCluster;
      UINT32  Chunks = 0;
      UINT32  Total = 0;
      UINT32  K;
      UINT32  Next;

      for (;;) {
        UINT64  ClOff = (UINT64)DataOff + (UINT64)(C - 2) * ClusterBytes;
        if ((C < 2) || (C >= 0x0FFFFFF8) || (ClOff + ClusterBytes > Size) ||
            (Chunks > 4096)) {
          break;
        }
        Chunks++;
        Next = *(UINT32 *)(Vol + (UINT32)Reserved * 512 + (UINT32)C * 4) & 0x0FFFFFFFu;
        if (Next >= 0x0FFFFFF8) {
          break;
        }
        C = Next;
      }
      if (Chunks == 0) {
        Info->VolDbg[10] = 3;
        return;
      }
      DirBytes = Chunks * ClusterBytes;
      Dir = AllocatePool (DirBytes);
      if (Dir == NULL) {
        Info->VolDbg[10] = 4;
        return;
      }
      C = RootCluster;
      for (K = 0; K < Chunks; K++) {
        UINT64  ClOff = (UINT64)DataOff + (UINT64)(C - 2) * ClusterBytes;
        CopyMem (Dir + Total, Vol + (UINTN)ClOff, ClusterBytes);
        Total += ClusterBytes;
        Next = *(UINT32 *)(Vol + (UINT32)Reserved * 512 + (UINT32)C * 4) & 0x0FFFFFFFu;
        if (Next >= 0x0FFFFFF8) {
          break;
        }
        C = Next;
      }
    }
  } else {
    FatKind  = NIO_FAT16;
    RootOff   = ((UINT32)Reserved + (UINT32)NumFats * FatSize) * 512;
    RootBytes = (UINT32)RootEntries * 32;
    if ((RootOff + RootBytes) > Size) {
      Info->VolDbg[10] = 3;
      return;
    }
    Dir      = Vol + RootOff;
    DirBytes = RootBytes;
  }

  //
  // Walk the root directory. LFN pieces are collected as they appear (the
  // highest sequence number comes first on disk) and assembled in reverse
  // when the short entry that follows them shows up.
  //
  Count    = 0;
  LabelLen = 0;

  for (Entry = 0; (Entry * 32) < DirBytes; Entry++) {
    UINT8  *E      = Dir + Entry * 32;
    UINT8   First  = E[0];
    UINT8   Attr   = E[11];

    if (First == 0x00) {
      break;
    }
    if (First == 0xE5) {
      LfnCount = 0;
      continue;
    }

    if ((Attr & 0x3F) == 0x0F) {
      //
      // Long file name piece: 13 CHAR16s at 1..10, 14..25, 28..31. Our
      // generator emits one piece per name (all payload names are <= 13
      // chars), so a single slot is enough; longer names fall back to 8.3.
      //
      {
        UINTN  K = 0;
        UINTN  J;

        for (J = 0; J < 5; J++) {
          Lfn[0][K++] = (CHAR16)(E[1 + J * 2] | ((UINT16)E[2 + J * 2] << 8));
        }
        for (J = 0; J < 6; J++) {
          Lfn[0][K++] = (CHAR16)(E[14 + J * 2] | ((UINT16)E[15 + J * 2] << 8));
        }
        Lfn[0][K++] = (CHAR16)(E[28] | ((UINT16)E[29] << 8));
        Lfn[0][K++] = (CHAR16)(E[30] | ((UINT16)E[31] << 8));
        LfnCount    = 1;
      }
      continue;
    }

    if ((Attr & 0x08) != 0) {
      //
      // Volume label (short entry).
      //
      LabelLen = 0;
      for (I = 0; I < 11; I++) {
        CHAR16  Ch = (CHAR16)E[I];
        if ((Ch != ' ') || (LabelLen > 0)) {
          Label[LabelLen++] = Ch;
        }
      }
      Label[LabelLen] = 0;
      Info->VolDbg[12] = (UINT64)E[0] | ((UINT64)E[1] << 8) |
                         ((UINT64)E[2] << 16) | ((UINT64)E[3] << 24);
      LfnCount = 0;
      continue;
    }

    if ((Attr & 0x10) != 0) {
      LfnCount = 0;
      continue;
    }

    //
    // Regular file. Prefer the assembled LFN name, fall back to 8.3.
    //
    {
      CHAR16  *Dst;
      UINTN    K = 0;
      UINTN    J;

      Dst = (Count < 32) ? Names[Count] : NULL;
      if (Dst == NULL) {
        continue;
      }

      while (LfnCount > 0) {
        LfnCount--;
        for (J = 0; J < 13; J++) {
          CHAR16  Ch = Lfn[LfnCount][J];
          if ((Ch == 0) || (Ch == 0xFFFF)) {
            LfnCount = 0;
            break;
          }
          if (K < 62) {
            Dst[K++] = Ch;
          }
        }
      }
      if (K == 0) {
        for (J = 0; (J < 8) && (E[J] != ' '); J++) {
          Dst[K++] = (CHAR16)E[J];
        }
        if (E[8] != ' ') {
          Dst[K++] = '.';
          for (J = 8; (J < 11) && (E[J] != ' '); J++) {
            Dst[K++] = (CHAR16)E[J];
          }
        }
      }
      Dst[K]      = 0;
      NameLen[Count] = K;
      Count++;
    }
  }

  if (FatKind == NIO_FAT32) {
    FreePool (Dir);
  }

  if (Count == 0) {
    Info->VolDbg[10] = 5;
    return;
  }

  Buf = AllocateZeroPool ((LabelLen + 1 + Count * 64 + 1) * sizeof (CHAR16));
  if (Buf == NULL) {
    Info->VolDbg[10] = 4;
    return;
  }

  Used = 0;
  for (I = 0; I < LabelLen; I++) {
    Buf[Used++] = Label[I];
  }
  Buf[Used++] = 0;
  for (Entry = 0; Entry < Count; Entry++) {
    for (I = 0; I < NameLen[Entry]; I++) {
      Buf[Used++] = Names[Entry][I];
    }
    Buf[Used++] = 0;
  }
  Buf[Used] = 0;

  Info->VolOk        = 1;
  Info->VolFileCount = (UINT32)Count;
  Info->VolList      = (UINT64)(UINTN)Buf;
  Info->VolDbg[10]   = 0;
  Info->VolDbg[11]   = (UINT64)Count;
}

/**
  Bounded FDT walk: find the ABL ramdisk range in /chosen.

  Two contracts are accepted, whichever the DTB carries:

    1. linux,initrd-start / linux,initrd-end  (u64 or u32, big endian)
    2. android,ramdisk-base / android,ramdisk-size

  R5 proved the android pair is stale residue of an earlier Android boot
  (0x9AFF6000 / 0x819e, and the bytes there were not a BPB), while ABL
  patches linux,initrd-* fresh on every `fastboot boot`. The fresh pair
  wins whenever both are present.

  The walk is bounded by the header's own bookkeeping: a bogus or stale
  DTB pointer has to fail the magic and size checks here, and never runs
  off into unmapped memory. That is exactly how the blind RAM scan died
  in R16 -- it started at 0x0 and read straight into a hole.
**/
#define NIO_FDT_MAGIC       0xD00DFEEDu
#define NIO_FDT_BEGIN_NODE  0x00000001u
#define NIO_FDT_END_NODE    0x00000002u
#define NIO_FDT_PROP        0x00000003u
#define NIO_FDT_NOP         0x00000004u
#define NIO_FDT_END         0x00000009u

STATIC
UINT32
NioFdtBe32 (
  IN CONST VOID  *P
  )
{
  CONST UINT8  *B = (CONST UINT8 *)P;

  return ((UINT32)B[0] << 24) | ((UINT32)B[1] << 16) |
         ((UINT32)B[2] << 8)  | (UINT32)B[3];
}

STATIC
UINT64
NioFdtBe64 (
  IN CONST VOID  *P
  )
{
  CONST UINT8  *B = (CONST UINT8 *)P;

  return ((UINT64)NioFdtBe32 (P) << 32) | (UINT64)NioFdtBe32 (B + 4);
}

STATIC
EFI_STATUS
NioFindRamdiskInFdt (
  IN  UINT64  Dtb,
  OUT UINT64  *RamdiskBase,
  OUT UINT64  *RamdiskSize,
  OUT UINT64  *IrdStartOut,
  OUT UINT64  *IrdEndOut,
  OUT UINT64  *AndBaseOut,
  OUT UINT64  *AndSizeOut
  )
{
  CONST UINT8  *Fdt;
  CONST UINT8  *Struct;
  CONST UINT8  *StructEnd;
  CONST UINT8  *Strings;
  UINT32        Total;
  UINT32        StructOff;
  UINT32        StructLen;
  UINT32        StringsOff;
  UINT32        Depth;
  BOOLEAN       InChosen;
  UINT64        Base;
  UINT64        Size;
  UINT64        IrdS;
  UINT64        IrdE;
  BOOLEAN       GotBase;
  BOOLEAN       GotSize;
  BOOLEAN       GotIS;
  BOOLEAN       GotIE;

  *RamdiskBase = 0;
  *RamdiskSize = 0;
  *IrdStartOut = 0;
  *IrdEndOut   = 0;
  *AndBaseOut  = 0;
  *AndSizeOut  = 0;

  if (Dtb == 0) {
    return EFI_NOT_FOUND;
  }

  Fdt = (CONST UINT8 *)(UINTN)Dtb;

  if (NioFdtBe32 (Fdt) != NIO_FDT_MAGIC) {
    return EFI_NOT_FOUND;
  }

  Total      = NioFdtBe32 (Fdt + 4);
  StructOff  = NioFdtBe32 (Fdt + 8);
  StringsOff = NioFdtBe32 (Fdt + 12);
  StructLen  = NioFdtBe32 (Fdt + 0x24);

  if ((Total < 0x48) || (Total > 0x800000)) {
    return EFI_NOT_FOUND;
  }
  if ((StructOff < 0x38) || (StructOff >= Total) ||
      (StringsOff < 0x38) || (StringsOff >= Total) ||
      (StructLen == 0) || (StructOff + StructLen > Total))
  {
    return EFI_NOT_FOUND;
  }

  Struct    = Fdt + StructOff;
  StructEnd = Struct + StructLen;
  Strings   = Fdt + StringsOff;

  Depth    = 0;
  InChosen = FALSE;
  Base     = 0;
  Size     = 0;
  IrdS     = 0;
  IrdE     = 0;
  GotBase  = FALSE;
  GotSize  = FALSE;
  GotIS    = FALSE;
  GotIE    = FALSE;

  while ((StructEnd - Struct) >= 4) {
    UINT32  Token = NioFdtBe32 (Struct);

    Struct += 4;

    switch (Token) {
      case NIO_FDT_BEGIN_NODE:
      {
        CONST CHAR8  *Name = (CONST CHAR8 *)Struct;
        UINTN         Len  = 0;

        while (((Struct + Len) < StructEnd) && (Name[Len] != 0)) {
          Len++;
        }
        if ((Struct + Len) >= StructEnd) {
          return EFI_NOT_FOUND;
        }

        Depth++;
        if (Depth == 2) {
          InChosen = (AsciiStrCmp (Name, "chosen") == 0);
        } else if (Depth > 2) {
          InChosen = FALSE;
        }

        Struct += Len + 1;
        Struct  = (CONST UINT8 *)(((UINTN)Struct + 3u) & ~(UINTN)3u);
        break;
      }

      case NIO_FDT_END_NODE:
        if (Depth == 2) {
          InChosen = FALSE;
        }
        if (Depth > 0) {
          Depth--;
        }
        break;

      case NIO_FDT_PROP:
      {
        UINT32       Len;
        UINT32       NameOff;
        CONST VOID   *Value;
        CONST CHAR8  *PropName;

        if ((StructEnd - Struct) < 8) {
          return EFI_NOT_FOUND;
        }
        Len     = NioFdtBe32 (Struct);
        NameOff = NioFdtBe32 (Struct + 4);
        Value   = Struct + 8;

        if (Len > (UINT32)(StructEnd - (Struct + 8))) {
          return EFI_NOT_FOUND;
        }

        Struct += 8 + Len;
        Struct  = (CONST UINT8 *)(((UINTN)Struct + 3u) & ~(UINTN)3u);

        PropName = (CONST CHAR8 *)(Strings + NameOff);
        if ((UINTN)((CONST UINT8 *)PropName - Fdt) >= Total) {
          return EFI_NOT_FOUND;
        }

        if (InChosen && (Depth == 2)) {
          if ((AsciiStrCmp (PropName, "android,ramdisk-base") == 0) && (Len == 8)) {
            Base    = NioFdtBe64 (Value);
            GotBase = TRUE;
          } else if ((AsciiStrCmp (PropName, "android,ramdisk-size") == 0) && (Len == 8)) {
            Size    = NioFdtBe64 (Value);
            GotSize = TRUE;
          } else if (AsciiStrCmp (PropName, "linux,initrd-start") == 0) {
            if (Len == 8) {
              IrdS  = NioFdtBe64 (Value);
              GotIS = TRUE;
            } else if (Len == 4) {
              IrdS  = NioFdtBe32 (Value);
              GotIS = TRUE;
            }
          } else if (AsciiStrCmp (PropName, "linux,initrd-end") == 0) {
            if (Len == 8) {
              IrdE  = NioFdtBe64 (Value);
              GotIE = TRUE;
            } else if (Len == 4) {
              IrdE  = NioFdtBe32 (Value);
              GotIE = TRUE;
            }
          }
        }
        break;
      }

      case NIO_FDT_NOP:
        break;

      case NIO_FDT_END:
        *IrdStartOut = IrdS;
        *IrdEndOut   = IrdE;
        *AndBaseOut  = Base;
        *AndSizeOut  = Size;

        if (GotIS && GotIE && (IrdS != 0) && (IrdE > IrdS)) {
          *RamdiskBase = IrdS;
          *RamdiskSize = IrdE - IrdS;
          return EFI_SUCCESS;
        }
        if (GotBase && GotSize && (Base != 0) && (Size != 0)) {
          *RamdiskBase = Base;
          *RamdiskSize = Size;
          return EFI_SUCCESS;
        }
        return EFI_NOT_FOUND;

      default:
        return EFI_NOT_FOUND;
    }
  }

  return EFI_NOT_FOUND;
}

/**
  Read one file out of the FAT16 payload volume, by 8.3 name.

  This is the read half of ParseFat16Direct: same BPB, same root directory,
  but now the cluster chain is walked and the bytes are copied out. It is what
  turns "the volume is there and lists N files" into "we can hand an image to
  LoadImage()" -- the exact step DarwinBoot will need.

  Every offset is checked against the volume size before it is dereferenced.
  The volume is RAM we published ourselves, but a corrupt chain must not turn
  into a wild read: this code runs in the firmware's own address space and a
  bad pointer here takes the boot down before anything can print about it.

  @param[in]  Base      Volume base address.
  @param[in]  Size      Volume size in bytes.
  @param[in]  Name83    Eleven characters, space padded, uppercase ("NIOHELLOEFI").
  @param[out] FileSize  Receives the file's byte count.

  @return A pool buffer the caller must FreePool(), or NULL.
**/
/* R22: why the last NioFatReadFile() failed, for the panel. One boot cycle
 * burned on "li dead0001" alone is one too many; the stage word turns that
 * into a line number the next build can act on. */
STATIC UINT32  mFatReadStage = 0;

STATIC
UINT8 *
NioFatReadFile (
  IN  UINT64       Base,
  IN  UINT64       Size,
  IN  CONST CHAR8  Name83[11],
  OUT UINT32      *FileSize
  )
{
  mFatReadStage = 1;
  UINT8   *Vol;
  UINT32   BytesPerSector;
  UINT8    SectorsPerCluster;
  UINT16   Reserved;
  UINT8    NumFats;
  UINT16   RootEntries;
  UINT32   FatSize32;
  UINT32   FatOff;
  UINT32   RootOff;
  UINT32   RootBytes;
  UINT32   DataOff;
  UINT32   ClusterBytes;
  UINT32   RootCluster;
  UINT32   FatKind;
  UINT32   Entry;
  UINT32   Cluster;
  UINT32   Want;
  UINT8   *Out;
  UINT32   DirBytes;
  UINT8   *Dir;

  *FileSize = 0;
  if ((Base == 0) || (Size < 512)) {
    return NULL;                     /* stage 1 */
  }

  Vol               = (UINT8 *)(UINTN)Base;
  BytesPerSector    = (UINT32)Vol[0x0B] | ((UINT32)Vol[0x0C] << 8);
  SectorsPerCluster = Vol[0x0D];
  Reserved          = (UINT16)(Vol[0x0E] | ((UINT16)Vol[0x0F] << 8));
  NumFats           = Vol[0x10];
  RootEntries       = (UINT16)(Vol[0x11] | ((UINT16)Vol[0x12] << 8));
  FatSize32         = (UINT32)Vol[0x16] | ((UINT32)Vol[0x17] << 8);
  RootCluster       = (UINT32)Vol[0x2C] | ((UINT32)Vol[0x2D] << 8) |
                      ((UINT32)Vol[0x2E] << 16) | ((UINT32)Vol[0x2F] << 24);

  if ((BytesPerSector != 512) || (SectorsPerCluster == 0) ||
      (Reserved == 0) || (NumFats == 0) || (NumFats > 4))
  {
    mFatReadStage = 2;               /* BPB fields rejected */
    return NULL;
  }

  /* R34: decide FAT16 vs FAT32 up front. FAT32 keeps FatSize16 == 0 and
   * RootEntries == 0; the real fat size lives in LargeSectorsPerFat (36) and
   * the root directory is a cluster chain starting at RootCluster (44). */
  if ((FatSize32 == 0) && (RootEntries == 0)) {
    FatKind    = NIO_FAT32;
    FatSize32  = (UINT32)Vol[0x24] | ((UINT32)Vol[0x25] << 8) |
                 ((UINT32)Vol[0x26] << 16) | ((UINT32)Vol[0x27] << 24);
  } else {
    FatKind = NIO_FAT16;
  }

  ClusterBytes = (UINT32)SectorsPerCluster * 512;
  FatOff       = (UINT32)Reserved * 512;

  if (FatKind == NIO_FAT32) {
    DataOff = FatOff + (UINT32)NumFats * FatSize32 * 512;
    RootOff = 0;
    RootBytes = 0;
  } else {
    RootOff   = FatOff + (UINT32)NumFats * FatSize32 * 512;
    RootBytes = (UINT32)RootEntries * 32;
    DataOff   = RootOff + RootBytes;
  }

  if ((UINT64)DataOff > Size) {
    mFatReadStage = 3;               /* layout does not fit the volume */
    return NULL;
  }

  /*
   * FAT16: root is a fixed region of RootEntries*32 bytes at RootOff.
   * FAT32: root is a cluster chain from RootCluster; gather its bytes first.
   */
  if (FatKind == NIO_FAT32) {
    UINT32  C = RootCluster;
    UINT32  Total;
    UINT32  Chunks;
    UINT32  I;
    UINT32  Next;

    /* Count the chain length first (bounded by the volume). */
    Chunks = 0;
    for (;;) {
      UINT64  ClOff = (UINT64)DataOff + (UINT64)(C - 2) * ClusterBytes;
      if ((C < 2) || (C >= 0x0FFFFFF8) || (ClOff + ClusterBytes > Size) ||
          (Chunks > 4096)) {
        break;
      }
      Chunks++;
      Next = *(UINT32 *)(Vol + FatOff + (UINT32)C * 4) & 0x0FFFFFFFu;
      if (Next >= 0x0FFFFFF8) {
        break;
      }
      C = Next;
    }
    if (Chunks == 0) {
      mFatReadStage = 3;
      return NULL;
    }
    DirBytes = Chunks * ClusterBytes;
    Dir = AllocatePool (DirBytes);
    if (Dir == NULL) {
      mFatReadStage = 6;
      return NULL;
    }
    C = RootCluster;
    Total = 0;
    for (I = 0; I < Chunks; I++) {
      UINT64  ClOff = (UINT64)DataOff + (UINT64)(C - 2) * ClusterBytes;
      CopyMem (Dir + Total, Vol + (UINTN)ClOff, ClusterBytes);
      Total += ClusterBytes;
      Next = *(UINT32 *)(Vol + FatOff + (UINT32)C * 4) & 0x0FFFFFFFu;
      if (Next >= 0x0FFFFFF8) {
        break;
      }
      C = Next;
    }
  } else {
    DirBytes = RootBytes;
    Dir      = Vol + RootOff;
  }

  Cluster = 0;
  Want    = 0;
  Out     = NULL;

  for (Entry = 0; (UINT32)(Entry * 32) < DirBytes; Entry++) {
    UINT8   *E;
    UINTN    I;
    BOOLEAN  Match;

    E = Dir + Entry * 32;

    if (E[0] == 0x00) {
      break;                          /* end-of-directory marker */
    }
    if ((E[0] == 0xE5) || ((E[11] & 0x3F) == 0x0F) || ((E[11] & 0x10) != 0)) {
      continue;
    }

    Match = TRUE;
    for (I = 0; I < 11; I++) {
      CHAR8  A = (CHAR8)E[I];
      CHAR8  B = Name83[I];

      if ((A >= 'a') && (A <= 'z')) {
        A = (CHAR8)(A - 'a' + 'A');
      }
      if ((B >= 'a') && (B <= 'z')) {
        B = (CHAR8)(B - 'a' + 'A');
      }
      if (A != B) {
        Match = FALSE;
        break;
      }
    }
    if (!Match) {
      continue;
    }

    Want = (UINT32)E[28] | ((UINT32)E[29] << 8) |
           ((UINT32)E[30] << 16) | ((UINT32)E[31] << 24);
    if (FatKind == NIO_FAT32) {
      Cluster = (UINT32)(E[26] | ((UINT32)E[27] << 8)) |
                (((UINT32)E[20] | ((UINT32)E[21] << 8)) << 16);
    } else {
      Cluster = (UINT32)(E[26] | ((UINT32)E[27] << 8));
    }
    if ((Want == 0) || (Want > 0x04000000u) || (Cluster < 2)) {
      mFatReadStage = 5;             /* matched, but the entry is nonsense */
      if (FatKind == NIO_FAT32) {
        FreePool (Dir);
      }
      return NULL;
    }

    Out = AllocatePool (Want);
    if (Out == NULL) {
      mFatReadStage = 6;             /* no pool for the image */
      if (FatKind == NIO_FAT32) {
        FreePool (Dir);
      }
      return NULL;
    }

    {
      UINT32  Done = 0;

      while ((Done < Want) && (Cluster >= 2)) {
        UINT64  ClOff = (UINT64)DataOff +
                        (UINT64)(Cluster - 2) * ClusterBytes;
        UINT32  Chunk = Want - Done;
        UINT32  Next;

        if (Chunk > ClusterBytes) {
          Chunk = ClusterBytes;
        }
        if (ClOff + Chunk > Size) {
          mFatReadStage = 7;         /* cluster lies outside the volume */
          FreePool (Out);
          if (FatKind == NIO_FAT32) {
            FreePool (Dir);
          }
          return NULL;
        }

        CopyMem (Out + Done, Vol + (UINTN)ClOff, Chunk);
        Done += Chunk;

        if (Done >= Want) {
          break;
        }
        if (FatKind == NIO_FAT32) {
          Next = *(UINT32 *)(Vol + FatOff + (UINT32)Cluster * 4) & 0x0FFFFFFFu;
          if ((Next < 2) || (Next >= 0x0FFFFFF8)) {
            break;                    /* chain ends early */
          }
        } else {
          Next = *(UINT16 *)(Vol + FatOff + (UINT32)Cluster * 2);
          if ((Next < 2) || (Next >= 0xFFF8)) {
            break;
          }
        }
        Cluster = Next;
      }

      if (Done != Want) {
        mFatReadStage = 8;           /* FAT chain ended before the last byte */
        FreePool (Out);
        if (FatKind == NIO_FAT32) {
          FreePool (Dir);
        }
        return NULL;
      }
    }

    break;                            /* matched and copied */
  }

  if (FatKind == NIO_FAT32) {
    FreePool (Dir);
  }

  if (Out == NULL) {
    mFatReadStage = 4;               /* end-of-directory marker, never matched */
    return NULL;
  }

  mFatReadStage = 0;
  *FileSize     = Want;
  return Out;
}

/* ------------------------------------------------------------------------- */
/* R25: the payload volume as a UEFI block device                             */
/* ------------------------------------------------------------------------- */
/*
  NioBoot's own reader walks the FAT by hand. That is enough to load a file,
  but it answers no protocol, so nothing else in the firmware can see the
  volume: UniXNU looks for \EFI\UniXNU\unixnu.toml through
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL and finds nothing, and exits without drawing
  a menu. R24 proved exactly that (LoadImage/StartImage both 0, no output).

  So publish the same bytes as a read-only BlockIo handle. DiskIoDxe,
  PartitionDxe and EnhancedFatDxe are already in the FV and registered as
  drivers; they simply never had a block device to bind to. One
  ConnectController() after the install pulls the whole stack in.
*/

#pragma pack(1)
typedef struct {
  VENDOR_DEVICE_PATH        Vendor;
  EFI_DEVICE_PATH_PROTOCOL  End;
} NIO_VOL_DEVICE_PATH;
#pragma pack()

STATIC NIO_VOL_DEVICE_PATH  mVolDevicePath = {
  {
    { HARDWARE_DEVICE_PATH, HW_VENDOR_DP,
      { (UINT8)sizeof (VENDOR_DEVICE_PATH), (UINT8)(sizeof (VENDOR_DEVICE_PATH) >> 8) } },
    { 0x4E494F56, 0x4F4C, 0x0001, { 0x9A, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01 } }
  },
  { END_DEVICE_PATH_TYPE, END_ENTIRE_DEVICE_PATH_SUBTYPE,
    { (UINT8)sizeof (EFI_DEVICE_PATH_PROTOCOL), 0 } }
};

STATIC UINT64                 mVolBase;
STATIC UINT64                 mVolSize;
STATIC EFI_BLOCK_IO_MEDIA     mVolMedia;
STATIC EFI_BLOCK_IO_PROTOCOL  mVolBlockIo;

STATIC
EFI_STATUS
EFIAPI
NioVolReset (
  IN EFI_BLOCK_IO_PROTOCOL  *This,
  IN BOOLEAN                ExtendedVerification
  )
{
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
EFIAPI
NioVolReadBlocks (
  IN  EFI_BLOCK_IO_PROTOCOL  *This,
  IN  UINT32                 MediaId,
  IN  EFI_LBA                Lba,
  IN  UINTN                  BufferSize,
  OUT VOID                   *Buffer
  )
{
  UINT64  Offset;

  if ((Buffer == NULL) || (BufferSize == 0)) {
    return EFI_INVALID_PARAMETER;
  }

  if (MediaId != mVolMedia.MediaId) {
    return EFI_MEDIA_CHANGED;
  }

  if ((BufferSize % mVolMedia.BlockSize) != 0) {
    return EFI_BAD_BUFFER_SIZE;
  }

  Offset = MultU64x32 (Lba, mVolMedia.BlockSize);
  if ((Offset > mVolSize) || (BufferSize > (mVolSize - Offset))) {
    return EFI_INVALID_PARAMETER;
  }

  CopyMem (Buffer, (VOID *)(UINTN)(mVolBase + Offset), BufferSize);
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
EFIAPI
NioVolWriteBlocks (
  IN EFI_BLOCK_IO_PROTOCOL  *This,
  IN UINT32                 MediaId,
  IN EFI_LBA                Lba,
  IN UINTN                  BufferSize,
  IN VOID                   *Buffer
  )
{
  return EFI_WRITE_PROTECTED;
}

STATIC
EFI_STATUS
EFIAPI
NioVolFlushBlocks (
  IN EFI_BLOCK_IO_PROTOCOL  *This
  )
{
  return EFI_SUCCESS;
}

/**
  Install BlockIo over the volume NioBoot already found and let the firmware's
  own DiskIo/Partition/FAT drivers bind to it. Results land in VolDbg[20..22]
  so the payload can report them even when the menu never appears.
**/
STATIC
VOID
NioPublishPayloadVolume (
  IN OUT NIO_BOOT_INFO  *Info
  )
{
  EFI_STATUS  Status;
  EFI_HANDLE  Handle;

  Info->VolDbg[20] = 0xFFFFFFFF;
  Info->VolDbg[21] = 0xFFFFFFFF;
  Info->VolDbg[22] = 0;

  if ((Info->VolOk == 0) || (Info->VolDbg[4] == 0) || (Info->VolDbg[5] < 512)) {
    Info->VolDbg[20] = 0xDEAD0002;      /* nothing to publish */
    return;
  }

  mVolBase = Info->VolDbg[4];
  mVolSize = Info->VolDbg[5] & ~0x1FFull;

  ZeroMem (&mVolMedia, sizeof (mVolMedia));
  mVolMedia.MediaId          = 0x4E494F56;   /* 'NIOV' */
  mVolMedia.RemovableMedia   = FALSE;
  mVolMedia.MediaPresent     = TRUE;
  mVolMedia.LogicalPartition = FALSE;
  mVolMedia.ReadOnly         = TRUE;
  mVolMedia.WriteCaching     = FALSE;
  mVolMedia.BlockSize        = 512;
  mVolMedia.IoAlign          = 0;
  mVolMedia.LastBlock        = mVolSize / 512 - 1;

  mVolBlockIo.Revision    = EFI_BLOCK_IO_PROTOCOL_REVISION;
  mVolBlockIo.Media       = &mVolMedia;
  mVolBlockIo.Reset       = NioVolReset;
  mVolBlockIo.ReadBlocks  = NioVolReadBlocks;
  mVolBlockIo.WriteBlocks = NioVolWriteBlocks;
  mVolBlockIo.FlushBlocks = NioVolFlushBlocks;

  Handle = NULL;
  Status = gBS->InstallMultipleProtocolInterfaces (
                  &Handle,
                  &gEfiDevicePathProtocolGuid,
                  &mVolDevicePath,
                  &gEfiBlockIoProtocolGuid,
                  &mVolBlockIo,
                  NULL
                  );
  Info->VolDbg[20] = (UINT64)(UINT32)Status;
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "NIO-BOOT: BlockIo install failed: %r\n", Status));
    return;
  }

  Status = gBS->ConnectController (Handle, NULL, NULL, TRUE);
  Info->VolDbg[21] = (UINT64)(UINT32)Status;
  DEBUG ((
    DEBUG_ERROR,
    "NIO-BOOT: volume published at %lx (%d KiB), connect %r\n",
    mVolBase,
    (UINT32)(mVolSize / 1024),
    Status
    ));
}

/**
  Walk the SimpleFileSystem handles and try to open the file UniXNU needs.
  This is the check that separates "the FS stack mounted" from "the path is
  wrong": a mounted volume with no config still leaves VolDbg[23] != 0.
**/
STATIC
VOID
NioProbeUnixnuConfig (
  IN OUT NIO_BOOT_INFO  *Info
  )
{
  EFI_STATUS                       Status;
  EFI_HANDLE                       *Handles;
  UINTN                            Count;
  UINTN                            Index;
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL  *Fs;
  EFI_FILE_PROTOCOL                *Root;
  EFI_FILE_PROTOCOL                *File;
  UINT8                            Buffer[sizeof (EFI_FILE_INFO) + 128];
  UINTN                            BufferSize;

  Info->VolDbg[23] = 0xFFFFFFFF;
  Info->VolDbg[24] = 0;

  Handles = NULL;
  Count   = 0;
  Status  = gBS->LocateHandleBuffer (
                   ByProtocol,
                   &gEfiSimpleFileSystemProtocolGuid,
                   NULL,
                   &Count,
                   &Handles
                   );
  if (EFI_ERROR (Status)) {
    Info->VolDbg[22] = (UINT64)(UINT32)Status;
    return;
  }

  Info->VolDbg[22] = Count;
  for (Index = 0; Index < Count; Index++) {
    Fs = NULL;
    if (EFI_ERROR (gBS->HandleProtocol (Handles[Index], &gEfiSimpleFileSystemProtocolGuid, (VOID **)&Fs))) {
      continue;
    }

    Root = NULL;
    if (EFI_ERROR (Fs->OpenVolume (Fs, &Root)) || (Root == NULL)) {
      continue;
    }

    File   = NULL;
    Status = Root->Open (Root, &File, L"\\EFI\\UniXNU\\unixnu.toml", EFI_FILE_MODE_READ, 0);
    if (!EFI_ERROR (Status) && (File != NULL)) {
      Info->VolDbg[23] = 0;
      BufferSize       = sizeof (Buffer);
      if (!EFI_ERROR (File->GetInfo (File, &gEfiFileInfoGuid, &BufferSize, Buffer))) {
        Info->VolDbg[24] = ((EFI_FILE_INFO *)Buffer)->FileSize;
      }
      File->Close (File);
      Root->Close (Root);
      break;
    }

    Info->VolDbg[23] = (UINT64)(UINT32)Status;
    Root->Close (Root);
  }

  if (Handles != NULL) {
    FreePool (Handles);
  }
}

/**
  Load and start NIOHELLO.EFI out of the payload volume.

  G5's acceptance has two halves: the volume is recognised, and an external EFI
  image taken from it actually runs. The first half has been green since R18;
  this is the second. It is deliberately the same call sequence DarwinBoot will
  use -- LoadImage() on bytes read from a FAT file, then StartImage() -- so a
  green verdict here means the handoff road is proven, not just plausible.

  Failure is not fatal: the payload kernel is the thing this image exists to
  boot, and it boots whether or not the demo application does.
**/
STATIC
VOID
NioTryExternalEfi (
  IN EFI_HANDLE         ImageHandle,
  IN NIO_BOOT_INFO      *Info
  )
{
  UINT32      Size;
  UINT8      *Image;
  EFI_STATUS  Status;
  EFI_HANDLE  Handle;
  CHAR16     *ExitData;
  UINTN       ExitDataSize;

  if (Info->VolOk == 0) {
    DEBUG ((DEBUG_ERROR, "NIO-BOOT: no volume, no external image\n"));
    return;
  }

  /* R25: NioHello first. It is the deterministic half of the proof -- bytes
     read from this volume became running code -- and it must not depend on
     whether the real guest returns. VolDbg[25] keeps its status. */
  Size             = 0;
  Info->VolDbg[25] = 0xFFFFFFFF;
  Image            = NioFatReadFile (Info->VolDbg[4], Info->VolDbg[5], "NIOHELLOEFI", &Size);
  if (Image != NULL) {
    DEBUG ((DEBUG_ERROR, "NIO-BOOT: NIOHELLO.EFI %d bytes read from the volume\n", Size));
    Handle      = NULL;
    ExitData    = NULL;
    ExitDataSize = 0;
    Status      = gBS->LoadImage (FALSE, ImageHandle, NULL, Image, (UINTN)Size, &Handle);
    if (!EFI_ERROR (Status)) {
      Status = gBS->StartImage (Handle, &ExitDataSize, &ExitData);
    }
    Info->VolDbg[25] = (UINT64)(UINT32)Status;
    FreePool (Image);
  }

  /* Then the real guest: UniXNU, which goes on to load DarwinBoot. */
  Size  = 0;
  Image = NioFatReadFile (Info->VolDbg[4], Info->VolDbg[5], "UNIXNU  EFI", &Size);
  if (Image != NULL) {
    DEBUG ((DEBUG_ERROR, "NIO-BOOT: UNIXNU.EFI  %d bytes read from the volume\n", Size));
  }
  if (Image == NULL) {
    Info->VolDbg[18] = 0xDEAD0001;   /* no such file in the volume */
    Info->VolDbg[13] = (UINT64)mFatReadStage;
    DEBUG ((DEBUG_ERROR, "NIO-BOOT: no UNIXNU.EFI and no NIOHELLO.EFI in the volume\n"));
    return;
  }

  Info->VolDbg[18] = 0xEEEE0000;     /* file read, LoadImage not attempted yet */
  Handle           = NULL;
  Status           = gBS->LoadImage (FALSE, ImageHandle, NULL, Image, (UINTN)Size, &Handle);
  Info->VolDbg[18] = (UINT64)(UINT32)Status;
  DEBUG ((DEBUG_ERROR, "NIO-BOOT: LoadImage  -> %r\n", Status));
  if (EFI_ERROR (Status)) {
    FreePool (Image);
    return;
  }

  ExitData     = NULL;
  ExitDataSize = 0;
  Status       = gBS->StartImage (Handle, &ExitDataSize, &ExitData);
  Info->VolDbg[19] = (UINT64)(UINT32)Status;
  DEBUG ((DEBUG_ERROR, "NIO-BOOT: StartImage -> %r\n", Status));

  FreePool (Image);
}

/* R36: the ramdisk hunt, road 3 -- a guarded sweep of the one DRAM window
 * where ABL provably stages boot images on this handset. Ported from
 * NioRamBlock.c (the R6-R10 lessons): never touch an address the live UEFI
 * memory map does not vouch for, and skip the carve-outs that stall the bus.
 * The window is where the R8 measurements put ABL's staging: DTB @
 * 0x9AFDF500, ramdisk @ 0x9AFF6000, kernel above 0xA0000000. */

#define NIO_SCAN_LO  0x9F300000ull
#define NIO_SCAN_HI  0xB0000000ull

STATIC CONST struct {
  UINT64  Lo;
  UINT64  Hi;
} mNioScanSkip[] = {
  { 0x82400000ull, 0x85E00000ull },   /* TZApps Reserved */
  { 0x86200000ull, 0x8BF00000ull },   /* PIL Reserved    */
  { 0x9E400000ull, 0x9F300000ull },   /* DBI Dump        */
  { 0xAF000000ull, 0xAF0C0000ull },   /* Ramoops         */
};

typedef struct {
  UINT64  Lo;
  UINT64  Hi;
} NIO_READ_RANGE;

#define NIO_READ_MAX  96

STATIC NIO_READ_RANGE  mNioRead[NIO_READ_MAX];
STATIC UINTN           mNioReadCount;

STATIC CONST CHAR8  mNioFatLabel[11] = {
  'P', 'A', 'Y', 'L', 'O', 'A', 'D', 'V', 'O', 'L', ' '
};

STATIC
BOOLEAN
NioScanSkip (
  IN UINT64  Addr
  )
{
  UINTN  I;

  for (I = 0; I < ARRAY_SIZE (mNioScanSkip); I++) {
    if ((Addr >= mNioScanSkip[I].Lo) && (Addr < mNioScanSkip[I].Hi)) {
      return TRUE;
    }
  }

  return FALSE;
}

/** Capture the readable RAM ranges once, with the R7 retry slack. **/
STATIC
VOID
NioBootCaptureMap (
  VOID
  )
{
  EFI_STATUS             Status;
  UINTN                  Msz;
  UINTN                  Dsz;
  UINTN                  Fsv;
  UINTN                  Off;
  UINTN                  Try;
  EFI_MEMORY_DESCRIPTOR  *Desc;

  mNioReadCount = 0;

  Desc   = NULL;
  Msz    = 0;
  Status = EFI_NOT_FOUND;
  for (Try = 0; Try < 4; Try++) {
    Status = gBS->GetMemoryMap (&Msz, Desc, &Fsv, &Dsz, NULL);
    if (!EFI_ERROR (Status)) {
      break;
    }
    if (Status != EFI_BUFFER_TOO_SMALL) {
      break;
    }
    if (Desc != NULL) {
      FreePool (Desc);
    }
    Msz += 4 * Dsz;                     /* slack for map growth */
    Desc = AllocatePool (Msz);
    if (Desc == NULL) {
      break;
    }
  }

  if (EFI_ERROR (Status) || (Dsz == 0)) {
    if (Desc != NULL) {
      FreePool (Desc);
    }
    return;
  }

  for (Off = 0; (Off + Dsz) <= Msz; Off += Dsz) {
    EFI_MEMORY_DESCRIPTOR  *D = (EFI_MEMORY_DESCRIPTOR *)((UINT8 *)Desc + Off);
    BOOLEAN  Readable;
    UINT64   Lo;
    UINT64   Hi;

    switch (D->Type) {
      case EfiConventionalMemory:
      case EfiLoaderCode:
      case EfiLoaderData:
      case EfiBootServicesCode:
      case EfiBootServicesData:
      case EfiRuntimeServicesCode:
      case EfiRuntimeServicesData:
      case EfiACPIReclaimMemory:
      case EfiACPIMemoryNVS:
      case EfiReservedMemoryType:
        Readable = TRUE;
        break;

      default:
        Readable = FALSE;
        break;
    }

    if (!Readable) {
      continue;
    }

    Lo = D->PhysicalStart;
    Hi = Lo + EFI_PAGES_TO_SIZE ((UINTN)D->NumberOfPages);
    if ((Hi <= NIO_SCAN_LO) || (Lo >= NIO_SCAN_HI)) {
      continue;
    }
    if (Lo < NIO_SCAN_LO) {
      Lo = NIO_SCAN_LO;
    }
    if (Hi > NIO_SCAN_HI) {
      Hi = NIO_SCAN_HI;
    }

    if (mNioReadCount < NIO_READ_MAX) {
      mNioRead[mNioReadCount].Lo = Lo;
      mNioRead[mNioReadCount].Hi = Hi;
      mNioReadCount++;
    }
  }

  FreePool (Desc);
}

/**
  Sweep the captured readable ranges for our own mkfat volume: 0x55AA plus
  the PAYLOADVOL label at the FAT16 label slot (0x2B) or the FAT32 one
  (0x47). The size comes from the BPB total (16- or 32-bit), so the caller
  can hand the exact range to ParseFat16Direct.
**/
STATIC
EFI_STATUS
NioBootScanFatVolume (
  OUT UINT64  *BaseOut,
  OUT UINT64  *SizeOut
  )
{
  UINTN  R;

  *BaseOut = 0;
  *SizeOut = 0;

  if (mNioReadCount == 0) {
    return EFI_NOT_FOUND;
  }

  for (R = 0; R < mNioReadCount; R++) {
    UINT64  Addr;

    for (Addr = mNioRead[R].Lo; (Addr + 0x200) <= mNioRead[R].Hi; Addr += 0x200) {
      CONST UINT8  *Bs = (CONST UINT8 *)(UINTN)Addr;
      UINT32       Total16;
      UINT32       Total32;
      UINT64       Sectors;

      if (NioScanSkip (Addr)) {
        continue;
      }
      if ((Bs[0x1FE] != 0x55) || (Bs[0x1FF] != 0xAA)) {
        continue;
      }

      Total16 = (UINT32)Bs[0x13] | ((UINT32)Bs[0x14] << 8);
      Total32 = (UINT32)Bs[0x20] | ((UINT32)Bs[0x21] << 8) |
                ((UINT32)Bs[0x22] << 16) | ((UINT32)Bs[0x23] << 24);
      Sectors = (Total16 != 0) ? Total16 : Total32;

      if ((Sectors < 8) || (Sectors > 0x40000)) {
        continue;
      }

      if (Total16 == 0) {
        /* FAT32: label lives at 0x47. */
        if (CompareMem (Bs + 0x47, mNioFatLabel, 11) != 0) {
          continue;
        }
      } else {
        /* FAT16: label lives at 0x2B. */
        if (CompareMem (Bs + 0x2B, mNioFatLabel, 11) != 0) {
          continue;
        }
      }

      *BaseOut = Addr;
      *SizeOut = Sectors * 512;
      return EFI_SUCCESS;
    }
  }

  return EFI_NOT_FOUND;
}


/* R41: a read-only BlockIo parked over the RAM payload volume.
 *
 * The volume's bytes are fine (Road 0 parses them every round), but nothing
 * in the handle database exposes them: NioRamBlockDxe has been out of the FV
 * since R12-R15 froze the dispatcher chasing it, so DiskIoDxe and
 * EnhancedFatDxe never had a BlockIo to bind and the SFS count stayed 0.
 * UniXNU's own Config/Volume code locates the payload volume through
 * EFI_SIMPLE_FILE_SYSTEM_PROTOCOL alone (Config.c LocateHandleBuffer), so
 * with no handle the menu's "xnu" entry returned Not Found before reading a
 * byte -- every round since R37.
 *
 * Installing the BlockIo here, in application context with the console
 * alive, cannot wedge the dispatcher; the stock disk stack does the rest. */
STATIC UINT64  mNioRamVolBase;
STATIC UINT64  mNioRamVolSize;

STATIC
EFI_STATUS
EFIAPI
NioRamVolReset (
  IN EFI_BLOCK_IO_PROTOCOL  *This,
  IN BOOLEAN                ExtendedVerification
  )
{
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
EFIAPI
NioRamVolReadBlocks (
  IN EFI_BLOCK_IO_PROTOCOL  *This,
  IN UINT32                 MediaId,
  IN EFI_LBA                Lba,
  IN UINTN                  BufferSize,
  OUT VOID                  *Buffer
  )
{
  if ((This == NULL) || (This->Media == NULL) || (Buffer == NULL)) {
    return EFI_INVALID_PARAMETER;
  }

  if (MediaId != This->Media->MediaId) {
    return EFI_MEDIA_CHANGED;
  }

  if (((UINT64)Lba * 512 + BufferSize) > mNioRamVolSize) {
    return EFI_INVALID_PARAMETER;
  }

  CopyMem (Buffer, (VOID *)(UINTN)(mNioRamVolBase + (UINT64)Lba * 512), BufferSize);
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
EFIAPI
NioRamVolWriteBlocks (
  IN EFI_BLOCK_IO_PROTOCOL  *This,
  IN UINT32                 MediaId,
  IN EFI_LBA                Lba,
  IN UINTN                  BufferSize,
  IN VOID                   *Buffer
  )
{
  return EFI_WRITE_PROTECTED;
}

STATIC
EFI_STATUS
EFIAPI
NioRamVolFlushBlocks (
  IN EFI_BLOCK_IO_PROTOCOL  *This
  )
{
  return EFI_SUCCESS;
}

STATIC EFI_BLOCK_IO_PROTOCOL  mNioRamVolBlockIo;
STATIC EFI_BLOCK_IO_MEDIA     mNioRamVolMedia;

/**
  Install the RAM volume as a real BlockIo handle and let the stock
  DiskIoDxe -> EnhancedFatDxe stack mount it, then report the SFS count.
**/
STATIC
VOID
NioPublishRamVolumeHandle (
  VOID
  )
{
  EFI_STATUS  Status;
  EFI_HANDLE  Handle;
  EFI_HANDLE  *Handles;
  UINTN       Count;

  mNioRamVolBlockIo.Revision    = EFI_BLOCK_IO_PROTOCOL_REVISION;
  mNioRamVolBlockIo.Media       = &mNioRamVolMedia;
  mNioRamVolBlockIo.Reset       = NioRamVolReset;
  mNioRamVolBlockIo.ReadBlocks  = NioRamVolReadBlocks;
  mNioRamVolBlockIo.WriteBlocks = NioRamVolWriteBlocks;
  mNioRamVolBlockIo.FlushBlocks = NioRamVolFlushBlocks;

  mNioRamVolMedia.MediaId          = 1;
  mNioRamVolMedia.RemovableMedia   = FALSE;
  mNioRamVolMedia.MediaPresent     = TRUE;
  mNioRamVolMedia.LogicalPartition = FALSE;
  mNioRamVolMedia.ReadOnly         = TRUE;
  mNioRamVolMedia.WriteCaching     = FALSE;
  mNioRamVolMedia.BlockSize        = 512;
  mNioRamVolMedia.IoAlign          = 0;
  mNioRamVolMedia.LastBlock        = mNioRamVolSize / 512 - 1;

  Handle = NULL;
  Status = gBS->InstallMultipleProtocolInterfaces (
                  &Handle,
                  &gEfiBlockIoProtocolGuid,
                  &mNioRamVolBlockIo,
                  NULL
                  );
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "NIO-BOOT: ram volume BlockIo install failed: %r\n", Status));
    return;
  }

  Status = gBS->ConnectController (Handle, NULL, NULL, TRUE);
  DEBUG ((DEBUG_ERROR, "NIO-BOOT: ram volume BlockIo installed at %lx, connect=%r\n", mNioRamVolBase, Status));

  Handles = NULL;
  Count   = 0;
  Status  = gBS->LocateHandleBuffer (
                   ByProtocol,
                   &gEfiSimpleFileSystemProtocolGuid,
                   NULL,
                   &Count,
                   &Handles
                   );
  if (!EFI_ERROR (Status) && (Count > 0)) {
    DEBUG ((DEBUG_ERROR, "NIO-BOOT: ram volume MOUNTED, sfs=%d\n", (UINT32)Count));
    FreePool (Handles);
  } else {
    DEBUG ((DEBUG_ERROR, "NIO-BOOT: ram volume NOT mounted (%r)\n", Status));
  }
}

/**
  Enumerate the RAM payload volume (G5).

  NioRamBlockDxe has already turned the ABL ramdisk into a read-only block
  device; EnhancedFatDxe should have mounted whatever FAT image lived inside
  it. Walk the SimpleFileSystem handles here -- boot services are still up --
  and pack the volume label plus every root-directory file name into one
  CHAR16 buffer for the payload to print once it owns the screen.

  A missing volume is not an error: it just means this boot image shipped
  without a ramdisk, or the ABL did not describe one in the device tree.
**/
STATIC
VOID
FillPayloadVolume (
  IN OUT NIO_BOOT_INFO  *Info
  )
{
  EFI_STATUS                    Status;
  EFI_HANDLE                    *Handles;
  UINTN                         HandleCount;
  UINTN                         Index;
  EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *Fs;
  EFI_FILE_PROTOCOL             *Root;
  EFI_FILE_SYSTEM_INFO          *FsInfo;
  UINTN                         FsInfoSize;
  EFI_FILE_INFO                 *Entry;
  UINTN                         EntrySize;
  UINTN                         Need;
  CHAR16                        *Buf;
  UINTN                         Used;
  UINTN                         Count;
  CHAR16                        Label[16];

  Info->VolOk        = 0;
  Info->VolFileCount = 0;
  Info->VolList      = 0;

  /* Volume forensics for the payload's voldbg lines: what the shim parked,
   * what NioRamBlock reported, and where the connect/enumeration chain got
   * to. Zero fill first, then read the slots. */
  {
    volatile UINT32 *Magic   = (volatile UINT32 *)(UINTN)NIO_SHIM_STASH_BASE;
    volatile UINT32 *NrbkSig = (volatile UINT32 *)(UINTN)(NIO_SHIM_STASH_BASE + 0x10);
    volatile UINT64 *NrbkVal = (volatile UINT64 *)(UINTN)(NIO_SHIM_STASH_BASE + 0x18);
    UINTN            I;

    for (I = 0; I < 20; I++) {
      Info->VolDbg[I] = 0;
    }

    Info->VolDbg[0] = *Magic;
    Info->VolDbg[1] = *(volatile UINT64 *)(UINTN)(NIO_SHIM_STASH_BASE + 8);

    if (NrbkSig[0] == SIGNATURE_32 ('N', 'R', 'B', 'K')) {
      Info->VolDbg[2]  = NrbkSig[1];
      Info->VolDbg[3]  = NrbkVal[0];
      Info->VolDbg[4]  = NrbkVal[1];
      Info->VolDbg[5]  = NrbkVal[2];
      Info->VolDbg[14] = NrbkVal[3];
      Info->VolDbg[15] = NrbkVal[4];
      Info->VolDbg[16] = NrbkVal[5];
      Info->VolDbg[17] = NrbkVal[6];
    }
  }

  /* NioRamBlockDxe installed its BlockIo long before BDS got around to
   * drivers, and nothing guarantees ConnectController ever ran on it -- the
   * DiskIoDxe -> EnhancedFatDxe chain stays unbound and the volume simply
   * does not exist. Force it: every BlockIo handle gets the full recursive
   * connect, which pulls in DiskIo, partitions, and FAT. */
  {
    EFI_HANDLE  *BlkHandles = NULL;
    UINTN       BlkCount    = 0;
    UINTN       I;

    Status = gBS->LocateHandleBuffer (
                    ByProtocol,
                    &gEfiBlockIoProtocolGuid,
                    NULL,
                    &BlkCount,
                    &BlkHandles
                    );
    Info->VolDbg[6] = (UINT64)BlkCount;

    if (!EFI_ERROR (Status)) {
      for (I = 0; I < BlkCount; I++) {
        gBS->ConnectController (BlkHandles[I], NULL, NULL, TRUE);
      }
      FreePool (BlkHandles);
    }
  }

  Handles     = NULL;
  HandleCount = 0;
  Status = gBS->LocateHandleBuffer (
                  ByProtocol,
                  &gEfiSimpleFileSystemProtocolGuid,
                  NULL,
                  &HandleCount,
                  &Handles
                  );
  Info->VolDbg[7] = EFI_ERROR (Status) ? (UINT64)Status : (UINT64)HandleCount;
  if (EFI_ERROR (Status) || (HandleCount == 0)) {
    DEBUG ((DEBUG_ERROR, "NIO-BOOT: no SimpleFileSystem handles (%r)\n", Status));
    if ((Info->VolOk == 0) && (Info->VolDbg[4] != 0)) {
      /* Road 0: an NRBK report from a driver-stage run, if one exists. */
      Info->VolDbg[26] = 0;
      ParseFat16Direct (Info, Info->VolDbg[4], Info->VolDbg[5]);
    }

    if (Info->VolOk == 0) {
      /* Roads 1-2: /chosen initrd of the config-table DTB, then the
       * shim-stashed ABL DTB. The config-table FDT can be a platform
       * rebuild that carries no initrd properties at all -- R34/R35 kept
       * falling into the baked small volume through exactly that hole, and
       * the xnu entry returned Not Found because a 256 KiB volume cannot
       * carry the 52 MiB kernel. */
      UINT64      Cand[2];
      UINTN       Ci;
      UINTN       CandCount;
      UINT64      RdBase;
      UINT64      RdSize;
      UINT64      IrdS;
      UINT64      IrdE;
      UINT64      AndB;
      UINT64      AndS;
      EFI_STATUS  FdtSt;

      CandCount      = 0;
      Cand[CandCount++] = Info->DTb;
      {
        UINT64  Stash = ShimStashedDtb ();

        if ((Stash != 0) && (Stash != Info->DTb)) {
          Cand[CandCount++] = Stash;
        }
      }

      for (Ci = 0; (Ci < CandCount) && (Info->VolOk == 0); Ci++) {
        RdBase = 0;
        RdSize = 0;
        IrdS   = 0;
        IrdE   = 0;
        AndB   = 0;
        AndS   = 0;

        /* kona's DRAM starts at 0x80000000. Anything below that is either a
         * config table lie or a stale offset -- and dereferencing it is how
         * R16 died (first read of the blind scan, at address 0x0). Refuse to
         * touch a pointer that cannot possibly be a DTB. */
        if ((Cand[Ci] < 0x80000000ull) || ((Cand[Ci] & 3) != 0)) {
          DEBUG ((DEBUG_ERROR, "NIO-BOOT: dtb[%d] %lx is not in DRAM\n", (UINT32)Ci, Cand[Ci]));
          FdtSt = EFI_NOT_FOUND;
        } else {
          FdtSt = NioFindRamdiskInFdt (
                    Cand[Ci], &RdBase, &RdSize, &IrdS, &IrdE, &AndB, &AndS
                    );
        }

        DEBUG ((
          DEBUG_ERROR,
          "NIO-BOOT: dtb[%d] %lx chosen ird=%lx..%lx andr=%lx/%lx st=%r\n",
          (UINT32)Ci, Cand[Ci], IrdS, IrdE, AndB, AndS, FdtSt
          ));

        if (!EFI_ERROR (FdtSt) && (RdBase >= 0x80000000ull) &&
            ((RdBase & 511) == 0) && (RdSize >= 512) && (RdSize <= 0x4000000))
        {
          Info->VolDbg[4]  = RdBase;
          Info->VolDbg[5]  = RdSize;
          Info->VolDbg[14] = IrdS;
          Info->VolDbg[15] = IrdE;
          Info->VolDbg[16] = AndB;
          Info->VolDbg[17] = AndS;
          Info->VolDbg[26] = 1 + Ci;
          DEBUG ((DEBUG_ERROR, "NIO-BOOT: probing ramdisk %lx size %lx\n", RdBase, RdSize));
          DEBUG ((
            DEBUG_ERROR,
            "NIO-BOOT: that memory holds %016lx %016lx\n",
            *(volatile UINT64 *)(UINTN)RdBase,
            *(volatile UINT64 *)(UINTN)(RdBase + 8)
            ));
          ParseFat16Direct (Info, RdBase, RdSize);
        }
      }
    }

    if (Info->VolOk == 0) {
      /* Road 3: sweep the ABL staging window for our own FAT label -- the
       * port of NioRamBlock's road-4 scan into this application, where the
       * console is alive and a stall for the camera is possible. */
      UINT64  SBase = 0;
      UINT64  SSize = 0;

      NioBootCaptureMap ();

      if (!EFI_ERROR (NioBootScanFatVolume (&SBase, &SSize))) {
        Info->VolDbg[4]  = SBase;
        Info->VolDbg[5]  = SSize;
        Info->VolDbg[26] = 3;
        DEBUG ((DEBUG_ERROR, "NIO-BOOT: sweep found the volume at %lx (%lx bytes)\n", SBase, SSize));
        ParseFat16Direct (Info, SBase, SSize);
      } else {
        DEBUG ((DEBUG_ERROR, "NIO-BOOT: sweep found nothing\n"));
      }
    }

    if (Info->VolOk == 0) {
      /* Road 4: the volume ships inside this firmware. ABL never put our
       * volume where /chosen claims, and the range it did describe is not a
       * FAT at all (R17: 0xafff6000 / 0x819e, bytes that fail every BPB
       * field). Stop guessing at the bootloader's placement: publish the
       * baked copy in RAM and hand it to the payload. Deterministic, and it
       * works on any handset regardless of ramdisk policy -- but it cannot
       * carry kernel.macho, so every earlier road matters. */
      UINT8  *Vol = AllocatePool ((UINTN)mNioPayloadVolumeSize);

      if (Vol != NULL) {
        CopyMem (Vol, mNioPayloadVolume, (UINTN)mNioPayloadVolumeSize);
        Info->VolDbg[4] = (UINT64)(UINTN)Vol;
        Info->VolDbg[5] = (UINT64)mNioPayloadVolumeSize;
        Info->VolDbg[26] = 4;
        DEBUG ((
          DEBUG_ERROR,
          "NIO-BOOT: publishing the firmware payload volume at %lx (%d bytes)\n",
          Info->VolDbg[4],
          (UINT32)mNioPayloadVolumeSize
          ));
        ParseFat16Direct (Info, Info->VolDbg[4], Info->VolDbg[5]);
      } else {
        DEBUG ((DEBUG_ERROR, "NIO-BOOT: no memory for the payload volume\n"));
      }
    }
    /* R41: the bytes are parsed and VolOk is set, but the handle database
     * still has no BlockIo for this range (see NioPublishRamVolumeHandle
     * above). Publish one so UniXNU's SFS-based Config/Volume walk can find
     * the volume; without it the menu's xnu entry returns Not Found. */
    if ((Info->VolOk != 0) && (Info->VolDbg[4] != 0) && (Info->VolDbg[5] != 0)) {
      mNioRamVolBase = Info->VolDbg[4];
      mNioRamVolSize = Info->VolDbg[5];
      NioPublishRamVolumeHandle ();
    }

    DEBUG ((
      DEBUG_ERROR,
      "NIO-BOOT: direct parse ok=%d cnt=%d d=%lx b=%lx s=%lx\n",
      Info->VolOk,
      Info->VolFileCount,
      (UINT64)(UINT32)Info->VolDbg[10],
      Info->VolDbg[4],
      Info->VolDbg[5]
      ));
    return;
  }

  DEBUG ((DEBUG_ERROR, "NIO-BOOT: %d SimpleFileSystem handles\n", (UINT32)HandleCount));

  //
  // Take the first handle. The RAM volume is the only FAT this boot image
  // is expected to have; if it is not, the label still says which it was.
  //
  Fs = NULL;
  Status = gBS->HandleProtocol (Handles[0], &gEfiSimpleFileSystemProtocolGuid, (VOID **)&Fs);
  if (EFI_ERROR (Status) || (Fs == NULL)) {
    FreePool (Handles);
    return;
  }

  Root = NULL;
  Status = Fs->OpenVolume (Fs, &Root);
  Info->VolDbg[8] = (UINT64)Status;
  if (EFI_ERROR (Status) || (Root == NULL)) {
    DEBUG ((DEBUG_ERROR, "NIO-BOOT: OpenVolume failed (%r)\n", Status));
    FreePool (Handles);
    return;
  }

  FsInfo     = NULL;
  FsInfoSize = 0;
  Status = Root->GetInfo (Root, &gEfiFileSystemInfoGuid, &FsInfoSize, FsInfo);
  Info->VolDbg[9] = (UINT64)Status;
  if (Status == EFI_BUFFER_TOO_SMALL) {
    FsInfo = AllocatePool (FsInfoSize);
    if (FsInfo != NULL) {
      Status = Root->GetInfo (Root, &gEfiFileSystemInfoGuid, &FsInfoSize, FsInfo);
    }
  }
  if (EFI_ERROR (Status) || (FsInfo == NULL)) {
    DEBUG ((DEBUG_ERROR, "NIO-BOOT: no filesystem info (%r)\n", Status));
    Root->Close (Root);
    FreePool (Handles);
    return;
  }

  //
  // Volume labels are 11 FAT characters at most; be tidy anyway.
  //
  for (Index = 0; (Index < 15) && (FsInfo->VolumeLabel[Index] != 0); Index++) {
    Label[Index] = FsInfo->VolumeLabel[Index];
  }
  Label[Index] = 0;
  DEBUG ((DEBUG_ERROR, "NIO-BOOT: volume '%s', free %ld\n",
          Label, FsInfo->FreeSpace));
  FreePool (FsInfo);

  //
  // Walk the root directory once to count, then once more to copy. A
  // directory read needs a buffer the driver can fill with EFI_FILE_INFO;
  // the root of this tiny volume holds a handful of entries.
  //
  Count = 0;
  Need  = StrLen (Label) + 1;
  for ( ; ; ) {
    EntrySize = 512;
    Entry     = AllocatePool (EntrySize);
    if (Entry == NULL) {
      break;
    }
    Status = Root->Read (Root, &EntrySize, Entry);
    if (EFI_ERROR (Status) || (EntrySize == 0)) {
      FreePool (Entry);
      break;
    }
    if ((Entry->FileName[0] != 0) &&
        ((Entry->Attribute & EFI_FILE_DIRECTORY) == 0))
    {
      Need++;
      Count++;
    }
    FreePool (Entry);
  }

  Buf = AllocateZeroPool (Need * sizeof (CHAR16) + sizeof (CHAR16));
  if (Buf != NULL) {
    Used = 0;
    for (Index = 0; Label[Index] != 0; Index++) {
      Buf[Used++] = Label[Index];
    }
    Buf[Used++] = 0;

    Root->SetPosition (Root, 0);
    for ( ; ; ) {
      EntrySize = 512;
      Entry     = AllocatePool (EntrySize);
      if (Entry == NULL) {
        break;
      }
      Status = Root->Read (Root, &EntrySize, Entry);
      if (EFI_ERROR (Status) || (EntrySize == 0)) {
        FreePool (Entry);
        break;
      }
      if ((Entry->FileName[0] != 0) &&
          ((Entry->Attribute & EFI_FILE_DIRECTORY) == 0))
      {
        UINTN  Len = StrLen (Entry->FileName);

        CopyMem (&Buf[Used], Entry->FileName, Len * sizeof (CHAR16));
        Used   += Len;
        Buf[Used++] = 0;
      }
      FreePool (Entry);
    }
    Buf[Used] = 0;
  }

  Root->Close (Root);
  FreePool (Handles);

  Info->VolOk        = 1;
  Info->VolFileCount = (UINT32)Count;
  Info->VolList      = (UINT64)(UINTN)Buf;

  DEBUG ((
    DEBUG_ERROR,
    "NIO-BOOT: payload volume '%s': %d files, list at %lx\n",
    Label,
    (UINT32)Count,
    Info->VolList
    ));
}

/**
  Leave boot services. The memory map changes with every allocation, including
  the ones boot services make internally while we are talking to them, so the
  key we pass to ExitBootServices() can go stale between GetMemoryMap() and the
  call itself. The spec's answer is to retry with a fresh key.
**/
STATIC
EFI_STATUS
LeaveBootServices (
  IN  EFI_HANDLE      ImageHandle,
  IN OUT NIO_BOOT_INFO  *Info
  )
{
  EFI_STATUS             Status;
  EFI_MEMORY_DESCRIPTOR  *Map;
  UINTN                  MapSize;
  UINTN                  MapKey;
  UINTN                  DescriptorSize;
  UINT32                 DescriptorVersion;
  UINTN                  Attempt;

  Map = NULL;

  for (Attempt = 0; Attempt < 8; Attempt++) {
    MapSize = 0;
    Status  = gBS->GetMemoryMap (
                     &MapSize,
                     Map,
                     &MapKey,
                     &DescriptorSize,
                     &DescriptorVersion
                     );
    if (Status != EFI_BUFFER_TOO_SMALL) {
      DEBUG ((DEBUG_ERROR, "NIO-BOOT: GetMemoryMap probe returned %r\n", Status));
      return Status;
    }

    //
    // Leave room for the descriptors boot services may add while we are
    // working; otherwise every attempt fails with BUFFER_TOO_SMALL again.
    //
    MapSize += 8 * DescriptorSize;

    if (Map != NULL) {
      FreePool (Map);
    }

    Status = gBS->AllocatePool (EfiLoaderData, MapSize, (VOID **)&Map);
    if (EFI_ERROR (Status)) {
      DEBUG ((DEBUG_ERROR, "NIO-BOOT: no room for the memory map (%r)\n", Status));
      return Status;
    }

    Status = gBS->GetMemoryMap (
                    &MapSize,
                    Map,
                    &MapKey,
                    &DescriptorSize,
                    &DescriptorVersion
                    );
    if (EFI_ERROR (Status)) {
      DEBUG ((DEBUG_ERROR, "NIO-BOOT: GetMemoryMap returned %r\n", Status));
      continue;
    }

    //
    // Describe the map we are about to hand over. The descriptors themselves
    // stay where the pool put them: after ExitBootServices nothing unmaps
    // them, they are just memory.
    //
    Info->MemoryMap                 = (UINT64)(UINTN)Map;
    Info->MemoryMapSize             = MapSize;
    Info->MemoryMapDescriptorSize   = DescriptorSize;
    Info->MemoryMapDescriptorVersion = DescriptorVersion;

    Status = gBS->ExitBootServices (ImageHandle, MapKey);
    if (!EFI_ERROR (Status)) {
      return EFI_SUCCESS;
    }

    DEBUG ((DEBUG_ERROR, "NIO-BOOT: ExitBootServices attempt %d: %r\n", Attempt, Status));
  }

  return Status;
}

/**
  Application entry point.
**/
EFI_STATUS
EFIAPI
UefiMain (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_STATUS            Status;
  EFI_PHYSICAL_ADDRESS  PayloadBase;
  EFI_PHYSICAL_ADDRESS  StackBase;
  EFI_PHYSICAL_ADDRESS  InfoBase;
  UINTN                 Pages;
  NIO_BOOT_INFO         *Info;

  //
  // The handoff structure goes in a page of its own, not on the stack.
  //
  // It used to be a local, which is the obvious way to write this and is wrong
  // in a way that only shows up much later: the kernel's first act is to load
  // SP with StackTop, and if the pages the allocator happened to hand out for
  // that stack sit under the firmware's own stack, the kernel's very first
  // frames land on top of the structure -- its low addresses first, so the
  // memory-map pointer and size are the first casualties, and the kernel dies
  // dereferencing an address that was never an address (0x100000000000 on this
  // board). A dedicated page cannot be reached by either stack.
  //
  InfoBase = 0;
  Status   = gBS->AllocatePages (AllocateAnyPages, EfiLoaderData, 1, &InfoBase);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "NIO-BOOT: no page for the handoff: %r\n", Status));
    return Status;
  }

  Info = (NIO_BOOT_INFO *)(UINTN)InfoBase;

  ZeroMem (Info, sizeof (*Info));
  Info->Magic   = NIO_BOOT_INFO_MAGIC;
  Info->Version = NIO_BOOT_INFO_VERSION;

  DEBUG ((
    DEBUG_ERROR,
    "NIO-BOOT: kernel %d bytes, handoff at %lx, leaving UEFI\n",
    (UINTN)mNioPayloadSize,
    (UINTN)InfoBase
    ));

  Pages       = EFI_SIZE_TO_PAGES (mNioPayloadSize);
  PayloadBase = 0;
  Status      = gBS->AllocatePages (AllocateAnyPages, EfiLoaderData, Pages, &PayloadBase);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "NIO-BOOT: AllocatePages failed: %r\n", Status));
    return Status;
  }

  StackBase = 0;
  Status    = gBS->AllocatePages (AllocateAnyPages, EfiLoaderData, mStackPages, &StackBase);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "NIO-BOOT: no stack: %r\n", Status));
    return Status;
  }

  CopyMem ((VOID *)(UINTN)PayloadBase, (VOID *)mNioPayload, mNioPayloadSize);

  Info->PayloadBase            = (UINT64)PayloadBase;
  Info->PayloadSize            = (UINT64)mNioPayloadSize;
  Info->StackTop               = (UINT64)StackBase + mStackPages * EFI_PAGE_SIZE;
  Info->MemoryMap              = 0;
  Info->MemoryMapSize          = 0;
  Info->MemoryMapDescriptorSize = 0;

  FillPanel (Info);
  FillAcpi (Info);
  FillPayloadVolume (Info);

  //
  // R39: the menu's "xnu" entry Locates gUniXNULoaderProtocolGuid; if the FV
  // dispatcher never reached DarwinBoot, fetch it by hand before UniXNU runs.
  // R40: the CALL moved below the R36 countdown. At this position its prints
  // landed ~25 lines above the countdown end and scrolled off the top before
  // the camera could read them -- R39's verdict was invisible for exactly
  // that reason. Down there it is the last thing on screen before UniXNU
  // takes over.
  //

  //
  // R25: give the volume a BlockIo handle, connect the standard storage
  // stack to it, and check that UniXNU's config is readable through
  // EFI_SIMPLE_FILE_SYSTEM_PROTOCOL. R24's silence was this missing link:
  // the bytes were there, but no protocol pointed at them.
  //
  NioPublishPayloadVolume (Info);
  NioProbeUnixnuConfig (Info);

  //
  // R36: NioBoot's DEBUG channel never reaches the screen here -- three
  // rounds were judged against lines that never rendered once the console
  // owned the display. Print() through ConOut is the channel the UniXNU
  // menu itself draws with, and the stall below gives the camera a window
  // on the verdict before UniXNU repaints everything.
  //
  Print (L"NIO-BOOT dtb=%lx stash=%lx\r\n", Info->DTb, ShimStashedDtb ());
  Print (
    L"NIO-BOOT vol road=%d ok=%d base=%lx size=%lx d=%lx\r\n",
    (UINT32)Info->VolDbg[26],
    (UINT32)Info->VolOk,
    Info->VolDbg[4],
    Info->VolDbg[5],
    (UINT64)(UINT32)Info->VolDbg[10]
    );
  Print (L"NIO-BOOT ird %lx..%lx andr %lx/%lx\r\n",
         Info->VolDbg[14], Info->VolDbg[15], Info->VolDbg[16], Info->VolDbg[17]);
  Print (
    L"NIO-BOOT pub inst=%lx conn=%lx sfs=%d cfg=%lx/%lx\r\n",
    (UINT64)(UINT32)Info->VolDbg[20],
    (UINT64)(UINT32)Info->VolDbg[21],
    (UINT32)Info->VolDbg[22],
    (UINT64)(UINT32)Info->VolDbg[23],
    (UINT64)(UINT32)Info->VolDbg[24]
    );
  {
    UINTN  Wait;
    for (Wait = 3; Wait != 0; Wait--) {
      Print (L"NIO-BOOT: UniXNU in %d s -- film this\r\n", (UINT32)Wait);
      gBS->Stall (1000000);
    }
  }

  //
  // R40: the loader check runs AFTER the countdown so its verdict is the
  // last line on screen -- ldr=1 means the protocol is already installed,
  // ldr=0 plus a StartImage status says what the by-hand pull did. UniXNU
  // cannot boot an "xnu" entry without this protocol; see the R39 note
  // above FillPayloadVolume.
  //
  NioEnsureXnuLoader (ImageHandle);

  //
  // G5's second half: prove that the volume is not just listable but loadable.
  // Runs before ExitBootServices because LoadImage()/StartImage() are boot
  // services -- the payload kernel gets the machine right after this.
  //
  NioTryExternalEfi (ImageHandle, Info);

  DEBUG ((
    DEBUG_ERROR,
    "NIO-BOOT: kernel at %lx (%d pages), stack top %lx\n",
    PayloadBase,
    (UINTN)Pages,
    Info->StackTop
    ));

  Status = LeaveBootServices (ImageHandle, Info);
  if (EFI_ERROR (Status)) {
    //
    // Boot services are the only way to report anything, so this is the last
    // thing that can be said out loud.
    //
    DEBUG ((DEBUG_ERROR, "NIO-BOOT: could not leave UEFI: %r\n", Status));
    CpuDeadLoop ();
    return Status;
  }

  //
  // No services from here on. The kernel owns the machine, and it takes the
  // handoff structure in x0.
  //
  ((VOID (*)(NIO_BOOT_INFO *))(UINTN)PayloadBase) (Info);

  //
  // The kernel never returns; if it does, the machine is in an unknown state
  // and the only safe thing left is to stop.
  //
  CpuDeadLoop ();
  return EFI_SUCCESS;
}
