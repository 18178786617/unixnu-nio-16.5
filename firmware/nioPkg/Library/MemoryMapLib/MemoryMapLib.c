// SPDX-License-Identifier: BSD-2-Clause-Patent
#include <Library/MemoryMapLib.h>

// Source: the real RawFiles/uefiplat.cfg embedded in nio's own xbl.elf,
// extracted to nio-config/uefiplat.cfg (8,288 bytes, Version = 3,
// MaxMemoryRegions = 74, SHA-256
// f322164bb544d9c5cf885644326882345420545a8504ba7b4f9b9ea5a9bf3be2).
// Extracting it closed the last transcription-only step: nio-config/
// uefiplat-nio.cfg was compared against that file and all 47 memory/register
// entries and all 38 [ConfigParameters] values matched exactly.
// This is firmware configuration evidence, not a runtime memory map.
//
// Deliberate deviations from the stock table, each with its evidence:
//   * "Kernel" is split around the ramoops window. Stock XBL reserves the whole
//     256 MiB 0xA0000000..0xB0000000, but the nio DTBO puts ramoops_mem at
//     0xAF000000/0xC0000 (console 0x40000 at 0xAF040000, pmsg 0x40000,
//     record 0x3F800). One flat reservation would describe those bytes twice.
//   * "Ramoops" is uncached and reservable so nothing can allocate over the
//     persistent RAM console.
//   * Darwin RAM windows are additions, not stock reservations. The 8 GiB nio
//     has 0xC0000000..0xE0000000 below 4 GiB and 0x100000000..0x200000000
//     above it. Both are unverified on hardware; NioMemoryDiag must qualify
//     them before XNU is allowed to use them.
STATIC EFI_MEMORY_REGION_DESCRIPTOR gMemoryDescriptor[] = {
  {"IPC SHM", 0x805D0000, 0x20000, AddMem, SYS_MEM, SYS_MEM_CAP, BsData, WRITE_BACK_XN},
  {"MPSS EFS", 0x80600000, 0x100000, AddMem, SYS_MEM, SYS_MEM_CAP, Reserv, WRITE_BACK_XN},
  {"BOOT INFO", 0x80700000, 0x100000, AddMem, SYS_MEM, SYS_MEM_CAP, BsData, WRITE_BACK_XN},
  {"Boot Log", 0x80810000, 0x2000, AddMem, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},
  {"AOP CMD DB", 0x80860000, 0x20000, AddMem, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},
  {"XBL Log Buffer", 0x80884000, 0x10000, AddMem, SYS_MEM, SYS_MEM_CAP, Reserv, WRITE_BACK_XN},
  {"SMEM", 0x80900000, 0x200000, AddMem, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},
  {"TZApps Reserved", 0x82400000, 0x3a00000, HobOnlyNoCacheSetting, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},
  {"PIL Reserved", 0x86200000, 0x5d00000, AddMem, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},
  {"DXE Heap", 0x98900000, 0x3300000, AddMem, SYS_MEM, SYS_MEM_CAP, Conv, WRITE_BACK_XN},
  {"Sched Heap", 0x9BC00000, 0x400000, AddMem, SYS_MEM, SYS_MEM_CAP, BsData, WRITE_BACK_XN},
  {"Display Reserved", 0x9C000000, 0x2400000, AddMem, MEM_RES, SYS_MEM_CAP, Reserv, WRITE_THROUGH_XN},
  {"DBI Dump", 0x9E400000, 0xF00000, NoHob, MMAP_IO, INITIALIZED, Conv, UNCACHED_UNBUFFERED_XN},
  {"FV Region", 0x9F800000, 0x200000, AddMem, SYS_MEM, SYS_MEM_CAP, BsData, WRITE_BACK_XN},
  {"ABOOT FV", 0x9FA00000, 0x200000, AddMem, SYS_MEM, SYS_MEM_CAP, Reserv, WRITE_BACK_XN},
  {"UEFI FD", 0x9FC00000, 0x300000, AddMem, SYS_MEM, SYS_MEM_CAP, BsData, WRITE_BACK},
  {"SEC Heap", 0x9FF00000, 0x8C000, AddMem, SYS_MEM, SYS_MEM_CAP, BsData, WRITE_BACK_XN},
  {"CPU Vectors", 0x9FF8C000, 0x1000, AddMem, SYS_MEM, SYS_MEM_CAP, BsData, WRITE_BACK},
  {"MMU PageTables", 0x9FF8D000, 0x3000, AddMem, SYS_MEM, SYS_MEM_CAP, BsData, WRITE_BACK_XN},
  {"UEFI Stack", 0x9FF90000, 0x40000, AddMem, SYS_MEM, SYS_MEM_CAP, BsData, WRITE_BACK_XN},
  {"Log Buffer", 0x9FFF0000, 0xF000, AddMem, SYS_MEM, SYS_MEM_CAP, RtData, WRITE_BACK_XN},
  {"Info Blk", 0x9FFFF000, 0x1000, AddMem, SYS_MEM, SYS_MEM_CAP, RtData, WRITE_BACK_XN},
  // Stock XBL reserves 0xA0000000/0x10000000 as one "Kernel" region. The
  // ramoops window sits inside it, so the region is expressed as three
  // address-ordered pieces: "Kernel" keeps its stock name and base for any
  // consumer that looks it up by name, the ramoops piece is carved out with
  // its own caching policy, and the 0x40000 remainder follows. Total length
  // is still exactly 0x10000000 and no two descriptors overlap.
  {"Kernel", 0xA0000000, 0xF000000, AddMem, SYS_MEM, SYS_MEM_CAP, Reserv, WRITE_BACK_XN},
  // nio DTBO ramoops_mem: reg 0xaf000000/0xc0000, record-size 0x3f800
  // (page-aligned to 0x40000), console-size 0x40000, pmsg-size 0x40000.
  // Console therefore starts at 0xAF040000, not at the region base.
  {"Ramoops", 0xAF000000, 0xC0000, AddMem, MEM_RES, UNCACHEABLE, Reserv, UNCACHED_UNBUFFERED_XN},
  {"Kernel Tail", 0xAF0C0000, 0xF40000, AddMem, SYS_MEM, SYS_MEM_CAP, Reserv, WRITE_BACK_XN},
  {"Darwin RAM", 0xC0000000, 0x20000000, AddMem, SYS_MEM, SYS_MEM_CAP, Conv, WRITE_BACK_XN},
  {"Darwin High RAM", 0x100000000ULL, 0x100000000ULL, AddMem, SYS_MEM, SYS_MEM_CAP, Conv, WRITE_BACK_XN},
  {"IMEM Base", 0x14680000, 0x40000, NoHob, MMAP_IO, INITIALIZED, Conv, NS_DEVICE},
  {"IMEM Cookie Base", 0x146BF000, 0x1000, AddDev, MMAP_IO, INITIALIZED, Conv, NS_DEVICE},
  {"IPC_ROUTER_TOP", 0x400000, 0x100000, AddDev, MMAP_IO, UNCACHEABLE, MmIO, NS_DEVICE},
  {"SECURITY CONTROL", 0x780000, 0x7000, AddDev, MMAP_IO, UNCACHEABLE, MmIO, NS_DEVICE},
  {"QUPV3_2_GSI", 0x800000, 0xd0000, AddDev, MMAP_IO, UNCACHEABLE, MmIO, NS_DEVICE},
  {"QUPV3_0_GSI", 0x900000, 0xd0000, AddDev, MMAP_IO, UNCACHEABLE, MmIO, NS_DEVICE},
  {"QUPV3_1_GSI", 0xa00000, 0xd0000, AddDev, MMAP_IO, UNCACHEABLE, MmIO, NS_DEVICE},
  {"PRNG_CFG_PRNG", 0x790000, 0x10000, AddDev, MMAP_IO, UNCACHEABLE, MmIO, NS_DEVICE},
  {"CRYPTO0 CRYPTO", 0x1dc0000, 0x40000, AddDev, MMAP_IO, UNCACHEABLE, MmIO, NS_DEVICE},
  {"TCSR_TCSR_REGS", 0x1fc0000, 0x30000, AddDev, MMAP_IO, UNCACHEABLE, MmIO, NS_DEVICE},
  {"GPU_GMU_CX_BLK", 0x2c7d000, 0x2000, AddDev, MMAP_IO, UNCACHEABLE, MmIO, NS_DEVICE},
  {"GPU_CC", 0x2c90000, 0xa000, AddDev, MMAP_IO, UNCACHEABLE, MmIO, NS_DEVICE},
  {"QUPV3_SSC_GSI", 0x5a00000, 0xd0000, AddDev, MMAP_IO, UNCACHEABLE, MmIO, NS_DEVICE},
  {"PERIPH_SS", 0x8800000, 0x200000, AddDev, MMAP_IO, UNCACHEABLE, MmIO, NS_DEVICE},
  {"MCCC_MCCC_MSTR", 0x90BA000, 0x6000, AddDev, MMAP_IO, UNCACHEABLE, MmIO, NS_DEVICE},
  {"USB30_PRIM", 0xa600000, 0x11b000, AddDev, MMAP_IO, UNCACHEABLE, MmIO, NS_DEVICE},
  {"USB_RUMI", 0xa720000, 0x10000, AddDev, MMAP_IO, UNCACHEABLE, MmIO, NS_DEVICE},
  {"USB30_SEC", 0xa800000, 0x11b000, AddDev, MMAP_IO, UNCACHEABLE, MmIO, NS_DEVICE},
  {"AOSS", 0xb000000, 0x4000000, AddDev, MMAP_IO, UNCACHEABLE, MmIO, NS_DEVICE},
  {"TLMM_WEST", 0xf100000, 0x300000, AddDev, MMAP_IO, UNCACHEABLE, MmIO, NS_DEVICE},
  {"TLMM_SOUTH", 0xf500000, 0x300000, AddDev, MMAP_IO, UNCACHEABLE, MmIO, NS_DEVICE},
  {"TLMM_NORTH", 0xf900000, 0x300000, AddDev, MMAP_IO, UNCACHEABLE, MmIO, NS_DEVICE},
  {"SMMU", 0x15000000, 0xd0000, AddDev, MMAP_IO, UNCACHEABLE, MmIO, NS_DEVICE},
  {"APSS_HM", 0x17800000, 0xd981000, AddDev, MMAP_IO, UNCACHEABLE, MmIO, NS_DEVICE},
};

VOID
GetMemoryMap (
  OUT EFI_MEMORY_REGION_DESCRIPTOR **MemoryDescriptor,
  OUT UINT8                         *MemoryDescriptorCount)
{
  *MemoryDescriptor      = gMemoryDescriptor;
  *MemoryDescriptorCount = ARRAY_SIZE (gMemoryDescriptor);
}
