/** @file
  NioHello -- the first image ever loaded from the payload volume.

  G5 ends with a handoff: NioBoot reads an EFI image out of the RAM payload
  volume, LoadImage()s it and StartImage()s it. DarwinBoot will be that image
  one day; until it exists, this application proves the mechanism end to end,
  with a verdict the panel can show.

  Deliberately dependency-free: no UefiLib, no Print(), no formatting. This
  image has to fit in the same 32 KiB FAT volume as everything else, and
  Print() alone would drag in more code than the volume holds.

  Copyright (c) 2026, nio bring-up.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <Library/UefiBootServicesTableLib.h>

/*
 * R21: a stamp that outlives the print. The banner scrolls off the panel in
 * seconds, so "did StartImage really run our code" needs a witness the kernel
 * can read later: one word of magic plus a run counter in the shim's stash
 * page (0xAF080000 holds 'X0DT', +0x10 holds the NRBK report; +0x100 is free
 * and survives into the payload).
 */
#define NIO_HELLO_STAMP  0xAF080100ull
#define NIO_HELLO_MAGIC  0x4F4C4548u   /* 'H','E','L','O' little-endian */

STATIC
VOID
Say (
  IN CONST CHAR16  *Text
  )
{
  if ((gST != NULL) && (gST->ConOut != NULL)) {
    gST->ConOut->OutputString (gST->ConOut, (CHAR16 *)Text);
  }
}

/**
  Entry point. Prints where it thinks it is and returns success.

  @param[in] ImageHandle  Handle of this image, handed over by LoadImage().
  @param[in] SystemTable  The firmware's system table.

  @retval EFI_SUCCESS  Always.
**/
EFI_STATUS
EFIAPI
NioHelloEntryPoint (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  Say (L"\n");
  Say (L"NIO-HELLO: external EFI image is running\n");
  Say (L"NIO-HELLO: this code came out of a FAT file in the payload volume\n");
  Say (L"NIO-HELLO: the road DarwinBoot will take is open\n");
  Say (L"\n");

  //
  // Leave a witness. The counter goes up by one per StartImage, so the payload
  // can tell "never reached" (sig 0) from "reached" (sig HELO) even when the
  // banner has long scrolled away.
  //
  {
    volatile UINT32  *Stamp = (volatile UINT32 *)(UINTN)NIO_HELLO_STAMP;
    volatile UINT32  *Count = (volatile UINT32 *)(UINTN)(NIO_HELLO_STAMP + 4);

    *Count = *Count + 1;
    *Stamp = (UINT32)NIO_HELLO_MAGIC;
  }

  //
  // ImageHandle is unused, but touching it keeps the ABI honest: LoadImage()
  // is expected to hand us a valid handle and a valid system table.
  //
  if (ImageHandle == NULL) {
    return EFI_LOAD_ERROR;
  }

  return EFI_SUCCESS;
}
