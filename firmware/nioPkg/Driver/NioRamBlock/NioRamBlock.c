/** @file
  NioRamBlockDxe -- the ABL ramdisk as a read-only block device.

  See NioRamBlock.inf for the story. In short:

    ABL: boot.img ramdisk -> some RAM range, /chosen gets
         android,ramdisk-base / android,ramdisk-size (64-bit BE)
    here: FDT -> those two words -> EFI_BLOCK_IO over the range
    then: DiskIoDxe + EnhancedFatDxe mount the FAT volume inside

  The FDT is parsed by hand: the struct block walk is ~80 lines and avoids
  taking a dependency on EmbeddedPkg's FdtLib, which this tree does not
  pull into UEFI drivers.

  Copyright (c) 2026, nio bring-up.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>

#include <Guid/Fdt.h>

#include <Protocol/BlockIo.h>
#include <Protocol/DevicePath.h>

#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/DevicePathLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiLib.h>

/* R15 verdict, written in the freeze that finally explained them all.
 * The dispatcher's "NIO-DXE" lines are DEBUG (DEBUG_ERROR, ...) -- this
 * board's DebugLib paints ERROR-level output on the panel, and that
 * channel is proven to work during DXE dispatch (30+ drivers' worth).
 * Print() is the poison: it rides gST->ConOut, which during dispatch is
 * either NULL (R9-era aborts) or wired to a console stack that is not
 * ready to serve output (R12/R14: entry hangs inside OutputString before
 * its first word lands). Either way the driver dies at its first
 * breadcrumb. Every breadcrumb now rides the same channel as the
 * dispatcher's own prints. Print() must not appear in this file. */
#define NRBC(...)  DEBUG ((DEBUG_ERROR, __VA_ARGS__))

#define FDT_MAGIC       0xD00DFEEDu
#define FDT_BEGIN_NODE  1u
#define FDT_END_NODE    2u
#define FDT_PROP        3u
#define FDT_NOP         4u
#define FDT_END         9u

#define NIO_RAM_BLOCK_SIG  SIGNATURE_32 ('N', 'R', 'B', 'K')

/* The shim parks ABL's x0 (fastboot-boot DTB pointer) here: magic 'X0DT'
 * at +0, x0 at +8. NioBoot reads the same slots; NioRamBlock reports its
 * own findings at +0x10 (magic, road, fdt, base, size) so the payload's
 * voldbg line can show which road won. */
#define NIO_SHIM_STASH_BASE  0xAF080000ull
#define NIO_SHIM_STASH_MAGIC 0x54443058ull

/* ABL stage sweep. R8 froze the old blind 768MB walk: mapped-but-hostile
 * carve-outs stall the bus on read -- no abort, no dump, just silence.
 * The sweep is now the one window where ABL provably stages boot images:
 * DTB @ 0x9AFDF500, ramdisk @ 0x9AFF6000, kernel above 0xA0000000.
 * Everything below 0x9F300000 (TZApps, PIL, modem) is never touched. */
#define SCAN_LO  0x9F300000ull
#define SCAN_HI  0xB0000000ull

/* Skip: TZApps is TrustZone-owned (a non-secure read may abort), PIL is
 * 93 MiB of uncached peripheral-load memory nothing stages into, DBI Dump
 * is NoHob (mapping not guaranteed), Ramoops is uncached and ours. */
STATIC CONST struct {
  UINT64  Lo;
  UINT64  Hi;
} mSkip[] = {
  { 0x82400000ull, 0x85E00000ull },   /* TZApps Reserved */
  { 0x86200000ull, 0x8BF00000ull },   /* PIL Reserved    */
  { 0x9E400000ull, 0x9F300000ull },   /* DBI Dump        */
  { 0xAF000000ull, 0xAF0C0000ull },   /* Ramoops         */
};

STATIC
BOOLEAN
ScanSkip (
  IN UINT64  Addr
  )
{
  UINTN  I;

  for (I = 0; I < ARRAY_SIZE (mSkip); I++) {
    if ((Addr >= mSkip[I].Lo) && (Addr < mSkip[I].Hi)) {
      return TRUE;
    }
  }

  return FALSE;
}

/* R6 lesson, written in a data abort: the stage sweep is NOT all mapped.
 * NoHob carve-outs (DBI Dump and friends) live inside the sweep without a
 * memory-map descriptor, and reading one is a translation fault. So the
 * scans now walk the live UEFI memory map instead of the blind sweep:
 * capture the descriptors once at entry, then test every candidate
 * address against them. */
typedef struct {
  UINT64           Lo;
  UINT64           Hi;
  EFI_MEMORY_TYPE  Type;
} NIO_RAM_MAP_RANGE;

#define NIO_RAM_MAP_MAX  128

STATIC NIO_RAM_MAP_RANGE  mMap[NIO_RAM_MAP_MAX];
STATIC UINTN              mMapCount;

/** Readable types: everything RAM-like. Mmio and friends stay out. **/
STATIC
BOOLEAN
MapTypeReadable (
  IN EFI_MEMORY_TYPE  Type
  )
{
  switch (Type) {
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
    case EfiPersistentMemory:
      return TRUE;

    default:
      return FALSE;
  }
}

STATIC
VOID
CaptureReadableMap (
  VOID
  )
{
  EFI_STATUS             Status;
  UINTN                  Msz;
  UINTN                  Dsz;
  UINTN                  Fsv;
  EFI_MEMORY_DESCRIPTOR  *Desc;
  UINTN                  Off;
  UINTN                  Try;

  mMapCount = 0;

  //
  // GetMemoryMap 101: every AllocatePool grows the map, so the classic
  // query-then-allocate-then-read dance fails its second call with
  // BUFFER_TOO_SMALL. R7 froze exactly there (count 0 -> permissive guard
  // -> the R6 abort all over again). Standard remedy: retry with slack,
  // and on hard failure leave the map empty -- the entry point then
  // refuses to scan at all. No silent raw derefs, ever again.
  //
  Desc   = NULL;
  Status = EFI_NOT_FOUND;
  Msz    = 0;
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

  if (!EFI_ERROR (Status) && (Dsz != 0)) {
    for (Off = 0; (Off + Dsz) <= Msz; Off += Dsz) {
      EFI_MEMORY_DESCRIPTOR  *D = (EFI_MEMORY_DESCRIPTOR *)((UINT8 *)Desc + Off);
      UINT64                 Lo = D->PhysicalStart;
      UINT64                 Hi = Lo + D->NumberOfPages * 0x1000ull;

      if (!MapTypeReadable (D->Type) || (Lo >= Hi)) {
        continue;
      }
      if (mMapCount == NIO_RAM_MAP_MAX) {
        break;
      }
      mMap[mMapCount].Lo   = Lo;
      mMap[mMapCount].Hi   = Hi;
      mMap[mMapCount].Type = D->Type;
      mMapCount++;
    }
  }

  if (Desc != NULL) {
    FreePool (Desc);
  }

  /* Print, not DEBUG: the screen console is what the camera sees, and the
   * breadcrumbs must be visible even when DEBUG only feeds the UART. */
  NRBC ("NIO-RAM-BLK: enter, map=%d ranges\n", (UINT32)mMapCount);
}

/**
  Is [Addr, Addr+Len) inside mapped RAM as far as the memory map knows?
  No captured map means no permission: the R7 freeze taught that permissive
  fallback just re-creates the R6 abort with extra steps. Fail closed.
**/
STATIC
BOOLEAN
MemReadable (
  IN UINT64  Addr,
  IN UINT64  Len
  )
{
  UINTN  I;

  if (mMapCount == 0) {
    return FALSE;
  }

  for (I = 0; I < mMapCount; I++) {
    if ((Addr >= mMap[I].Lo) && ((Addr + Len) <= mMap[I].Hi)) {
      return TRUE;
    }
  }

  return FALSE;
}

STATIC CONST CHAR8  mFatLabel[11] = { 'P','A','Y','L','O','A','D','V','O','L',' ' };

/*
  FAT kind, decided the same way mkfat.py writes it and EnhancedFatDxe reads
  it: a volume is FAT32 iff BOTH the 16-bit fat-size (offset 22) and the
  16-bit sector count (offset 19) are zero -- then the real values live in the
  extended BPB (LargeSectorsPerFat at 36, total sectors at 32) and the volume
  label sits at offset 71. FAT16 keeps a non-zero 16-bit fat-size and its
  label at offset 43 (0x2B). R34 locked onto this: the previous code only
  accepted the FAT16 shape, so the 52 MB FAT32 ramdisk carrying kernel.macho
  read as a "ghost" and was never mounted -- UniXNU then booted the baked-in
  256 KiB FAT16 payload volume, which has unixnu.toml but no kernel.macho,
  and the xnu entry returned Not Found.
*/
#define NIO_FAT_KIND_FAT16  0
#define NIO_FAT_KIND_FAT32  1

STATIC
INTN
FatKind (
  IN CONST UINT8  *Bs
  )
{
  UINT32  Fatsz16;
  UINT32  Tot16;

  Fatsz16 = (UINT32)Bs[0x16] | ((UINT32)Bs[0x17] << 8);
  Tot16   = (UINT32)Bs[0x13] | ((UINT32)Bs[0x14] << 8);

  if ((Fatsz16 == 0) && (Tot16 == 0)) {
    return NIO_FAT_KIND_FAT32;
  }

  return NIO_FAT_KIND_FAT16;
}

/**
  Content gate: does this range actually start with our mkfat volume?

  A /chosen word pair can name a range that holds anything -- R5 proved a
  stale pair describing 33182 bytes of ghost. Only 0x55AA plus our own BPB
  volume label counts as the real thing. Both FAT16 and FAT32 are accepted;
  the label offset follows the FAT kind. Size comes from the BPB when the
  caller did not already have a trustworthy one.
**/
STATIC
BOOLEAN
FatVolumeAt (
  IN  UINT64  Base,
  IN  UINT64  Size,      /* optional hint, 0 = derive from BPB */
  OUT UINT64  *RealSize /* may be NULL */
  )
{
  CONST UINT8  *Bs;
  UINT32       Total16;
  UINT32       Total32;
  UINT64       Sectors;
  INTN         Kind;

  if ((Base == 0) || ((Base & 511) != 0)) {
    return FALSE;
  }
  if (!MemReadable (Base, 0x200)) {
    return FALSE;
  }

  Bs = (CONST UINT8 *)(UINTN)Base;
  if ((Bs[0x1FE] != 0x55) || (Bs[0x1FF] != 0xAA)) {
    return FALSE;
  }

  Kind = FatKind (Bs);
  if (Kind == NIO_FAT_KIND_FAT32) {
    /* FAT32: label at 71, "FAT32   " at 82, no 16-bit fat-size. */
    if (CompareMem (Bs + 71, mFatLabel, 11) != 0) {
      return FALSE;
    }
    if ((Bs[0x52] != 'F') || (Bs[0x53] != 'A') ||
        (Bs[0x54] != 'T') || (Bs[0x55] != '3') ||
        (Bs[0x56] != '2'))
    {
      return FALSE;
    }
  } else {
    /* FAT16: label at 0x2B, "FAT16   " at 54. */
    if (CompareMem (Bs + 0x2B, mFatLabel, 11) != 0) {
      return FALSE;
    }
    if ((Bs[0x36] != 'F') || (Bs[0x37] != 'A') ||
        (Bs[0x38] != 'T') || (Bs[0x39] != '1') ||
        (Bs[0x3A] != '6'))
    {
      return FALSE;
    }
  }

  if (RealSize != NULL) {
    Total16 = (UINT32)Bs[0x13] | ((UINT32)Bs[0x14] << 8);
    Total32 = (UINT32)Bs[0x20] | ((UINT32)Bs[0x21] << 8) |
              ((UINT32)Bs[0x22] << 16) | ((UINT32)Bs[0x23] << 24);
    Sectors = (Total16 != 0) ? Total16 : Total32;
    *RealSize = ((Size >= Sectors * 512) && (Size != 0)) ? Size : Sectors * 512;
  }

  return TRUE;
}

/** Publish this driver's verdict for the payload's voldbg line. **/
STATIC
VOID
NrbkReport (
  IN UINT32  Road,
  IN UINT64  FdtPtr,
  IN UINT64  Base,
  IN UINT64  Size,
  IN UINT64  IrdStart,
  IN UINT64  IrdEnd,
  IN UINT64  AndBase,
  IN UINT64  AndSize
  )
{
  volatile UINT32 *R = (volatile UINT32 *)(UINTN)(NIO_SHIM_STASH_BASE + 0x10);
  volatile UINT64 *Q = (volatile UINT64 *)(UINTN)(NIO_SHIM_STASH_BASE + 0x18);

  R[0] = SIGNATURE_32 ('N', 'R', 'B', 'K');
  R[1] = Road;
  Q[0] = FdtPtr;
  Q[1] = Base;
  Q[2] = Size;
  Q[3] = IrdStart;
  Q[4] = IrdEnd;
  Q[5] = AndBase;
  Q[6] = AndSize;
}

typedef struct {
  UINT32                      Signature;
  EFI_HANDLE                  Handle;
  EFI_BLOCK_IO_PROTOCOL       BlockIo;
  EFI_BLOCK_IO_MEDIA          Media;
  EFI_DEVICE_PATH_PROTOCOL    *DevicePath;
  EFI_PHYSICAL_ADDRESS        Base;
  UINT64                      Size;
} NIO_RAM_BLOCK_DEV;

#define NIO_RAM_BLOCK_FROM_IO(a) \
  CR ((a), NIO_RAM_BLOCK_DEV, BlockIo, NIO_RAM_BLOCK_SIG)

/** Big-endian 32/64 reads for FDT fields. **/
STATIC
UINT32
FdtBe32 (
  IN CONST VOID  *P
  )
{
  CONST UINT8  *B = (CONST UINT8 *)P;

  return ((UINT32)B[0] << 24) | ((UINT32)B[1] << 16) |
         ((UINT32)B[2] << 8)  | (UINT32)B[3];
}

STATIC
UINT64
FdtBe64 (
  IN CONST VOID  *P
  )
{
  CONST UINT8  *B = (CONST UINT8 *)P;

  return ((UINT64)B[0] << 56) | ((UINT64)B[1] << 48) |
         ((UINT64)B[2] << 40) | ((UINT64)B[3] << 32) |
         ((UINT64)B[4] << 24) | ((UINT64)B[5] << 16) |
         ((UINT64)B[6] << 8)  | (UINT64)B[7];
}

/**
  Walk the FDT struct block looking for /chosen and pick up the ABL ramdisk.
  Two contracts are accepted, whichever comes first:

    1. android,ramdisk-base / android,ramdisk-size  (u64 BE, ABL custom)
    2. linux,initrd-start  / linux,initrd-end       (u64 or u32 BE, standard)

  Only the root's "chosen" child matters for both.
**/
STATIC
EFI_STATUS
FindRamdiskInFdt (
  IN  CONST VOID  *Fdt,
  OUT UINT64      *RamdiskBase,
  OUT UINT64      *RamdiskSize,
  OUT UINT64      *IrdStartOut  OPTIONAL,
  OUT UINT64      *IrdEndOut    OPTIONAL,
  OUT UINT64      *AndBaseOut   OPTIONAL,
  OUT UINT64      *AndSizeOut   OPTIONAL
  )
{
  CONST UINT8  *Struct;
  CONST UINT8  *Strings;
  UINT32       Depth;
  BOOLEAN      InChosen;
  UINT64       Base;
  UINT64       Size;
  UINT64       IrdStart;
  UINT64       IrdEnd;
  BOOLEAN      GotBase;
  BOOLEAN      GotSize;
  BOOLEAN      GotIS;
  BOOLEAN      GotIE;

  if (FdtBe32 (Fdt) != FDT_MAGIC) {
    return EFI_NOT_FOUND;
  }

  Struct  = (CONST UINT8 *)Fdt + FdtBe32 ((CONST UINT8 *)Fdt + 8);
  Strings = (CONST UINT8 *)Fdt + FdtBe32 ((CONST UINT8 *)Fdt + 12);

  Depth    = 0;
  InChosen = FALSE;
  Base     = 0;
  Size     = 0;
  IrdStart = 0;
  IrdEnd   = 0;
  GotBase  = FALSE;
  GotSize  = FALSE;
  GotIS    = FALSE;
  GotIE    = FALSE;

  for ( ; ; ) {
    UINT32  Token = FdtBe32 (Struct);

    Struct += 4;

    switch (Token) {
      case FDT_BEGIN_NODE:
      {
        CONST CHAR8  *Name = (CONST CHAR8 *)Struct;

        Depth++;
        if (Depth == 2) {
          InChosen = (AsciiStrCmp (Name, "chosen") == 0);
        } else if (Depth > 2) {
          InChosen = FALSE;
        }
        Struct += AsciiStrLen (Name) + 1;
        Struct  = (CONST UINT8 *)(((UINTN)Struct + 3u) & ~(UINTN)3u);
        break;
      }

      case FDT_END_NODE:
        if (Depth == 2) {
          InChosen = FALSE;
        }
        if (Depth > 0) {
          Depth--;
        }
        break;

      case FDT_PROP:
      {
        UINT32       Len      = FdtBe32 (Struct);
        UINT32       NameOff  = FdtBe32 (Struct + 4);
        CONST VOID   *Value   = Struct + 8;
        CONST CHAR8  *PropName;

        Struct += 8 + Len;
        Struct  = (CONST UINT8 *)(((UINTN)Struct + 3u) & ~(UINTN)3u);

        PropName = (CONST CHAR8 *)(Strings + NameOff);
        if (InChosen && (Depth == 2)) {
          if ((AsciiStrCmp (PropName, "android,ramdisk-base") == 0) && (Len == 8)) {
            Base    = FdtBe64 (Value);
            GotBase = TRUE;
          } else if ((AsciiStrCmp (PropName, "android,ramdisk-size") == 0) && (Len == 8)) {
            Size    = FdtBe64 (Value);
            GotSize = TRUE;
          } else if (AsciiStrCmp (PropName, "linux,initrd-start") == 0) {
            if (Len == 8) {
              IrdStart = FdtBe64 (Value);
              GotIS    = TRUE;
            } else if (Len == 4) {
              IrdStart = FdtBe32 (Value);
              GotIS    = TRUE;
            }
          } else if (AsciiStrCmp (PropName, "linux,initrd-end") == 0) {
            if (Len == 8) {
              IrdEnd = FdtBe64 (Value);
              GotIE  = TRUE;
            } else if (Len == 4) {
              IrdEnd = FdtBe32 (Value);
              GotIE  = TRUE;
            }
          }
        }
        break;
      }

      case FDT_NOP:
        break;

      case FDT_END:
        if (IrdStartOut != NULL) {
          *IrdStartOut = IrdStart;
        }
        if (IrdEndOut != NULL) {
          *IrdEndOut = IrdEnd;
        }
        if (AndBaseOut != NULL) {
          *AndBaseOut = Base;
        }
        if (AndSizeOut != NULL) {
          *AndSizeOut = Size;
        }
        /* R5 forensics: /chosen carried android,ramdisk-base=0x9AFF6000
         * size=0x819e -- 33182 bytes, NOT our 0x8000 FAT, and the content
         * there is not a BPB. That pair is stale residue of a previous
         * Android boot; ABL patches linux,initrd-* fresh for every
         * fastboot boot. Prefer the fresh pair, fall back to the custom
         * one, and let the caller verify content either way. */
        if (GotIS && GotIE && (IrdStart != 0) && (IrdEnd > IrdStart)) {
          *RamdiskBase = IrdStart;
          *RamdiskSize = IrdEnd - IrdStart;
          return EFI_SUCCESS;
        }
        if (GotBase && GotSize && (Base != 0) && (Size != 0)) {
          *RamdiskBase = Base;
          *RamdiskSize = Size;
          return EFI_SUCCESS;
        }
        return EFI_NOT_FOUND;

      default:
        if (IrdStartOut != NULL) {
          *IrdStartOut = IrdStart;
        }
        if (IrdEndOut != NULL) {
          *IrdEndOut = IrdEnd;
        }
        if (AndBaseOut != NULL) {
          *AndBaseOut = Base;
        }
        if (AndSizeOut != NULL) {
          *AndSizeOut = Size;
        }
        return EFI_NOT_FOUND;
    }
  }
}

/**
  Plausibility gate for an FDT candidate found by scanning: valid magic,
  sane header. Callers still run FindRamdiskInFdt on top, which is the real
  filter -- a random 0xD00DFEED rarely carries a /chosen.
**/
STATIC
BOOLEAN
FdtHeaderSane (
  IN CONST VOID  *Fdt
  )
{
  UINT32  Total;
  UINT32  Version;

  if (FdtBe32 (Fdt) != FDT_MAGIC) {
    return FALSE;
  }

  Total   = FdtBe32 ((CONST UINT8 *)Fdt + 4);
  Version = FdtBe32 ((CONST UINT8 *)Fdt + 20);

  return (Total >= 0x200) && (Total <= 0x100000) &&
         (Version >= 16) && (Version <= 32);
}

/** Read: straight memcpy out of the RAM range. **/
STATIC
EFI_STATUS
EFIAPI
NioRamReadBlocks (
  IN EFI_BLOCK_IO_PROTOCOL  *This,
  IN UINT32                 MediaId,
  IN EFI_LBA                Lba,
  IN UINTN                  BufferSize,
  OUT VOID                  *Buffer
  )
{
  NIO_RAM_BLOCK_DEV  *Dev;
  UINT64             Total;

  Dev = NIO_RAM_BLOCK_FROM_IO (This);

  if ((Buffer == NULL) || (BufferSize == 0)) {
    return EFI_INVALID_PARAMETER;
  }
  if (MediaId != Dev->Media.MediaId) {
    return EFI_MEDIA_CHANGED;
  }
  if ((BufferSize % Dev->Media.BlockSize) != 0) {
    return EFI_BAD_BUFFER_SIZE;
  }
  if (Lba > Dev->Media.LastBlock) {
    return EFI_INVALID_PARAMETER;
  }

  Total = (UINT64)Dev->Media.BlockSize *
          ((UINT64)Lba + (UINT64)(BufferSize / Dev->Media.BlockSize));
  if (Total > Dev->Size) {
    return EFI_INVALID_PARAMETER;
  }

  CopyMem (
    Buffer,
    (CONST VOID *)(UINTN)(Dev->Base + (UINTN)Lba * Dev->Media.BlockSize),
    BufferSize
    );
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
EFIAPI
NioRamWriteBlocks (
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
NioRamFlushBlocks (
  IN EFI_BLOCK_IO_PROTOCOL  *This
  )
{
  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
EFIAPI
NioRamReset (
  IN EFI_BLOCK_IO_PROTOCOL  *This,
  IN BOOLEAN                ExtendedVerification
  )
{
  return EFI_SUCCESS;
}

/**
  Hunt for a real device tree in the ABL stage sweep, then ask it for the
  ramdisk. Pass one walks page-aligned addresses; pass two (only if pass
  one comes up empty) tightens to 256-byte alignment over the Kernel
  window, in case ABL placed the DTB off a page boundary.
**/
STATIC
EFI_STATUS
ScanFdtForRamdisk (
  OUT VOID        **Fdt,
  OUT UINT64      *RamdiskBase,
  OUT UINT64      *RamdiskSize
  )
{
  UINT64  Addr;

  /* Single pass, page step. The old pass-2 (256-byte step, 1M iterations)
   * hunted off-page DTBs that road 2 already delivers via the shim stash;
   * it only added sweep time and hostile reads. */
  for (Addr = SCAN_LO; Addr < SCAN_HI; Addr += 0x1000) {
    volatile UINT32  *P;
    CONST VOID       *Cand;

    if (ScanSkip (Addr) || !MemReadable (Addr, 0x1000)) {
      continue;
    }

    P = (volatile UINT32 *)(UINTN)Addr;
    if (*P != 0xEDFE0DD0u) {          /* bytes D0 0D FE ED, LE load */
      continue;
    }

    Cand = (CONST VOID *)(UINTN)Addr;
    if (!FdtHeaderSane (Cand)) {
      continue;
    }

    /* R7 lesson: a garbage "DTB" near a range end makes the struct walk
     * run off the mapped edge. Only parse candidates whose whole
     * declared body is inside mapped RAM. */
    if (!MemReadable (Addr, FdtBe32 ((CONST UINT8 *)Cand + 4))) {
      continue;
    }

    if (!EFI_ERROR (FindRamdiskInFdt (Cand, RamdiskBase, RamdiskSize, NULL, NULL, NULL, NULL))) {
      *Fdt = (VOID *)Cand;
      return EFI_SUCCESS;
    }
  }

  return EFI_NOT_FOUND;
}

/**
  Last resort, ABL-behaviour-independent: hunt for our own FAT16 payload
  volume by its BPB volume label. fastboot boot loads the boot.img ramdisk
  into RAM no matter what it writes into the device tree, so the volume is
  out there. Size comes from the BPB itself.

  R10 lesson, written in a DXE freeze: walking the Risky types (Reserved,
  RT, NVS) stalls the bus on kona -- no abort, no dump, just silence. The
  sweep therefore only ever reads the provably-safe RAM types and skips
  everything else. R11 adds a heartbeat every 256MB so a slow NOOPT sweep
  can never again masquerade as a freeze on camera.
**/
STATIC
BOOLEAN
MapTypeSafe (
  IN EFI_MEMORY_TYPE  Type
  )
{
  switch (Type) {
    case EfiConventionalMemory:
    case EfiLoaderCode:
    case EfiLoaderData:
    case EfiBootServicesCode:
    case EfiBootServicesData:
    case EfiACPIReclaimMemory:
      return TRUE;

    default:
      return FALSE;
  }
}

STATIC
EFI_STATUS
ScanForFatVolume (
  OUT UINT64  *VolBase,
  OUT UINT64  *VolSize
  )
{
  UINTN   I;
  UINT64  Heartbeat;

  Heartbeat = 0;

  for (I = 0; I < mMapCount; I++) {
    UINT64  Lo = (mMap[I].Lo + 511) & ~(UINT64)511;
    UINT64  Hi = mMap[I].Hi;
    UINT64  Addr;

    if (!MapTypeSafe (mMap[I].Type)) {
      continue;
    }
    if ((UINT64)(Hi - Lo) < 0x1000) {
      continue;
    }

    for (Addr = Lo; (Addr + 0x200) <= Hi; Addr += 512) {
      CONST UINT8  *Bs;
      UINT32        Total16;
      UINT32        Total32;
      UINT64        Sectors;

      if ((Addr & ~0x0FFFFFFFull) != Heartbeat) {
        Heartbeat = Addr & ~0x0FFFFFFFull;
        NRBC ("NIO-RAM-BLK: fat scan at %lx\n", Heartbeat);
      }

      if (ScanSkip (Addr)) {
        continue;
      }

      Bs = (CONST UINT8 *)(UINTN)Addr;

      /* BPB sanity: 512-byte sectors, boot signature. */
      if ((Bs[0x0B] != 0x00) || (Bs[0x0C] != 0x02) ||
          (Bs[0x1FE] != 0x55) || (Bs[0x1FF] != 0xAA))
      {
        continue;
      }

      /* R34: accept both FAT16 (label at 0x2B) and FAT32 (label at 71); the
       * 52 MB kernel-carrying ramdisk is FAT32 and used to be skipped here. */
      if (FatKind (Bs) == NIO_FAT_KIND_FAT32) {
        if (CompareMem (Bs + 71, mFatLabel, 11) != 0) {
          continue;
        }
      } else if (CompareMem (Bs + 0x2B, mFatLabel, 11) != 0) {
        continue;
      }

      Total16 = (UINT32)Bs[0x13] | ((UINT32)Bs[0x14] << 8);
      Total32 = (UINT32)Bs[0x20] | ((UINT32)Bs[0x21] << 8) |
                ((UINT32)Bs[0x22] << 16) | ((UINT32)Bs[0x23] << 24);
      Sectors = (Total16 != 0) ? Total16 : Total32;

      if ((Sectors < 8) || (Sectors > 0x20000)) {
        continue;
      }

      *VolBase = Addr;
      *VolSize = Sectors * 512;
      NRBC ("NIO-RAM-BLK: fat volume at %lx (%lx bytes)\n", Addr, *VolSize);
      return EFI_SUCCESS;
    }
  }

  NRBC ("NIO-RAM-BLK: fat sweep empty\n");
  return EFI_NOT_FOUND;
}

/**
  Entry: find the FDT, pull the ramdisk words, install one BlockIo handle.
  Four roads to the volume, in order of preference:

    1. FDT config table -> /chosen ramdisk words
    2. shim-stashed x0 (the fastboot-boot DTB) -> same words
    3. a page-aligned FDT found by scanning the ABL Kernel window
    4. our own FAT16 volume label, found by scanning the same window

  Without a volume this installs nothing and returns success -- a missing
  payload volume must not stop the boot.

  R13: the whole body moved into NioRamBlockWork. The entry point only
  decides WHEN to run it: console already up -> right now (the old R9
  ordering, which worked); console absent -> ReadyToBoot callback, where
  BDS has connected the console and no dispatch-order coin flip can put
  us ahead of the platform again.
**/

STATIC
VOID
NioRamBlockWork (
  VOID
  )
{
  EFI_STATUS         Status;
  VOID               *Fdt;
  UINTN              Index;
  UINT32             Road;
  UINT64             Base;
  UINT64             Size;
  UINT64             IrdS;
  UINT64             IrdE;
  UINT64             AndB;
  UINT64             AndS;
  NIO_RAM_BLOCK_DEV  *Dev;
  MEMMAP_DEVICE_PATH *Path;
  EFI_DEVICE_PATH    *End;
  EFI_HANDLE         Handle;

  Fdt  = NULL;
  Base = 0;
  Size = 0;
  IrdS = 0;
  IrdE = 0;
  AndB = 0;
  AndS = 0;

  /* First breath: if this line is on screen, the driver was dispatched at
   * all. R10's freeze showed no breadcrumbs, so the very first word now
   * goes out before anything can hang. */
  NRBC ("NIO-RAM-BLK: enter\n");

  /* First act of the driver: learn which addresses exist. Every road and
   * every scan tests against this before touching memory -- the R6 data
   * abort in the blind sweep must not repeat. */
  CaptureReadableMap ();

  for (Index = 0; Index < gST->NumberOfTableEntries; Index++) {
    if (CompareGuid (&gST->ConfigurationTable[Index].VendorGuid, &gFdtTableGuid)) {
      Fdt = gST->ConfigurationTable[Index].VendorTable;
      break;
    }
  }

  Status = EFI_NOT_FOUND;
  Road   = 0;

  if (Fdt != NULL) {
    Status = FindRamdiskInFdt (Fdt, &Base, &Size, &IrdS, &IrdE, &AndB, &AndS);
    if (!EFI_ERROR (Status) && !FatVolumeAt (Base, Size, &Size)) {
      Status = EFI_NOT_FOUND;   /* words name a ghost; keep hunting */
    }
    if (!EFI_ERROR (Status)) {
      Road = 1;
    }
  }

  NRBC ("NIO-RAM-BLK: road1 cfgtable %r\n", Status);

  if (EFI_ERROR (Status)) {
    volatile UINT32 *Magic = (volatile UINT32 *)(UINTN)NIO_SHIM_STASH_BASE;
    volatile UINT64 *Slot  = (volatile UINT64 *)(UINTN)(NIO_SHIM_STASH_BASE + 8);
    UINT64           Cand;

    if ((Magic[0] == (UINT32)NIO_SHIM_STASH_MAGIC) &&
        ((Cand = *Slot) != 0) && ((Cand & 3) == 0) &&
        FdtHeaderSane ((CONST VOID *)(UINTN)Cand))
    {
      Fdt    = (VOID *)(UINTN)Cand;
      Status = FindRamdiskInFdt (Fdt, &Base, &Size, &IrdS, &IrdE, &AndB, &AndS);
      if (!EFI_ERROR (Status) && !FatVolumeAt (Base, Size, &Size)) {
        Status = EFI_NOT_FOUND;
      }
      if (!EFI_ERROR (Status)) {
        Road = 2;
      }
    }
  }

  NRBC ("NIO-RAM-BLK: cfg/stash done\n");
  NRBC (
    "NIO-RAM-BLK: chosen ird=%lx..%lx andr=%lx/%lx\n",
    IrdS,
    IrdE,
    AndB,
    AndS
    );

  if (EFI_ERROR (Status)) {
    NRBC ("NIO-RAM-BLK: scanning...\n");
    Status = ScanFdtForRamdisk (&Fdt, &Base, &Size);
    if (!EFI_ERROR (Status)) {
      IrdS = 0;
      IrdE = 0;
      AndB = 0;
      AndS = 0;
      FindRamdiskInFdt (Fdt, &Base, &Size, &IrdS, &IrdE, &AndB, &AndS);
      if (!FatVolumeAt (Base, Size, &Size)) {
        Status = EFI_NOT_FOUND;
      }
    }
    if (!EFI_ERROR (Status)) {
      Road = 3;
    }
  }

  if (EFI_ERROR (Status)) {
    NRBC ("NIO-RAM-BLK: fat sweep...\n");
    Status = ScanForFatVolume (&Base, &Size);
    if (!EFI_ERROR (Status)) {
      Road = 4;
      Fdt  = NULL;
    }
  }

  NRBC (
    "NIO-RAM-BLK: scan done, road=%d base=%lx size=%lx\n",
    Road,
    Base,
    Size
    );

  NrbkReport (
    Road | ((UINT32)mMapCount << 16),   /* high16 = map ranges captured */
    (Road == 4) ? 0 : (UINT64)(UINTN)Fdt,
    Base,
    Size,
    IrdS,
    IrdE,
    AndB,
    AndS
    );

  if (EFI_ERROR (Status)) {
    NRBC ("NIO-RAM-BLK: no volume anywhere\n");
    return;
  }

  NRBC ("NIO-RAM-BLK: volume found, installing BlockIo\n");

  DEBUG ((
    DEBUG_ERROR,
    "NIO-RAM-BLK: ramdisk @ 0x%lx size 0x%lx (%lu blocks), installing BlockIo\n",
    Base,
    Size,
    (UINT64)(Size / 512)
    ));

  Dev = AllocateZeroPool (sizeof (*Dev));
  if (Dev == NULL) {
    return;
  }

  Dev->Signature = NIO_RAM_BLOCK_SIG;
  Dev->Base      = Base;
  Dev->Size      = Size;

  Dev->Media.MediaId          = 1;
  Dev->Media.RemovableMedia   = FALSE;
  Dev->Media.MediaPresent     = TRUE;
  Dev->Media.LogicalPartition = FALSE;
  Dev->Media.ReadOnly         = TRUE;
  Dev->Media.WriteCaching     = FALSE;
  Dev->Media.BlockSize        = 512;
  Dev->Media.IoAlign          = 0;
  Dev->Media.LastBlock        = (Size / 512) - 1;

  Dev->BlockIo.Revision    = EFI_BLOCK_IO_PROTOCOL_REVISION;
  Dev->BlockIo.Media       = &Dev->Media;
  Dev->BlockIo.Reset       = NioRamReset;
  Dev->BlockIo.ReadBlocks  = NioRamReadBlocks;
  Dev->BlockIo.WriteBlocks = NioRamWriteBlocks;
  Dev->BlockIo.FlushBlocks = NioRamFlushBlocks;

  /* MEMMAP device path: names the physical range this block "device" is. */
  Path = AllocateZeroPool (sizeof (*Path) + END_DEVICE_PATH_LENGTH);
  if (Path == NULL) {
    FreePool (Dev);
    return;
  }
  Path->Header.Type     = HARDWARE_DEVICE_PATH;
  Path->Header.SubType  = HW_MEMMAP_DP;
  SetDevicePathNodeLength (&Path->Header, sizeof (MEMMAP_DEVICE_PATH));
  Path->MemoryType        = EfiReservedMemoryType;
  Path->StartingAddress   = Base;
  Path->EndingAddress     = Base + Size - 1;
  End                     = (EFI_DEVICE_PATH *)((UINT8 *)Path + sizeof (MEMMAP_DEVICE_PATH));
  SetDevicePathEndNode (End);
  Dev->DevicePath = (EFI_DEVICE_PATH *)Path;

  Handle = NULL;
  Status = gBS->InstallMultipleProtocolInterfaces (
                  &Handle,
                  &gEfiDevicePathProtocolGuid,
                  Dev->DevicePath,
                  &gEfiBlockIoProtocolGuid,
                  &Dev->BlockIo,
                  NULL
                  );
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_ERROR, "NIO-RAM-BLK: install failed %r\n", Status));
    FreePool (Path);
    FreePool (Dev);
    return;
  }

  Dev->Handle = Handle;
  DEBUG ((DEBUG_INFO, "NIO-RAM-BLK: BlockIo installed (payload volume incoming)\n"));
}

/**
  ReadyToBoot deferral: BDS signals this right before it starts any boot
  option, so by now the console is connected and every DXE driver has
  settled. Running the hunt here is order-proof.
**/
EFI_STATUS
EFIAPI
NioRamBlockEntryPoint (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  /* R15: run inline, unconditionally. The old ConOut-gated deferral is
   * gone together with Print() itself -- the breadcrumbs now ride the
   * dispatcher's own DEBUG_ERROR channel, which needs no console stack.
   * Nothing in this driver touches gST->ConOut any more. */
  NioRamBlockWork ();
  return EFI_SUCCESS;
}
