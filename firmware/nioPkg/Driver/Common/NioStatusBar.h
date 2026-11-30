/** @file
  NioStatusBar.h -- a strip of colour at the top of the panel that the menu
  cannot paint over.

  Why it exists: UniXNU's menu owns the screen and redraws it, so the console
  output of a driver (gST->ConOut) either lands under the menu or is erased a
  moment later. That left the touch and key drivers blind: a tap that produced
  nothing looked exactly like a driver that never ran.

  This helper draws directly through GOP, at a caller-chosen Y, and repaints on
  every call, so whatever is on top stays on top. The colour *is* the message:

      0x303030  driver alive, nothing decided yet
      0xB00000  touch: the panel never answered on SPI
      0x00A000  touch: trim id read, the bus is alive
      0x0080FF  touch: a report arrived (finger down)
      0x303030  key: not pressed
      0x00FF00  key: the assist button reads low right now

  Only the change is expensive: the same colour twice in a row is a no-op, so
  the 100 Hz poll costs one comparison unless something happened.

  Copyright (c) 2026, nio bring-up.
  SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#ifndef NIO_STATUS_BAR_H_
#define NIO_STATUS_BAR_H_

#include <Uefi.h>

#include <Library/MemoryAllocationLib.h>
#include <Library/UefiBootServicesTableLib.h>

#include <Protocol/GraphicsOutput.h>

#define NIO_BAR_GREY   0x00303030U
#define NIO_BAR_RED    0x00B00000U
#define NIO_BAR_GREEN  0x0000A000U
#define NIO_BAR_BLUE   0x000080FFU
#define NIO_BAR_LIME   0x0000FF00U
#define NIO_BAR_MAGENTA 0x00FF00FFU

typedef struct {
  EFI_GRAPHICS_OUTPUT_PROTOCOL   *Gop;
  EFI_GRAPHICS_OUTPUT_BLT_PIXEL  *Pixels;
  UINTN                           Width;
  UINTN                           Height;
  UINTN                           Y;
  UINT32                          Painted;   /* 0xFFFFFFFF = nothing yet */
  BOOLEAN                         Tried;
} NIO_STATUS_BAR;

/**
  Look the GOP up and allocate one row buffer. Safe to call again: a bar that
  failed once (no GOP yet) is retried, a working one is left alone.
**/
STATIC
VOID
NioStatusBarInit (
  IN OUT NIO_STATUS_BAR  *Bar,
  IN     UINTN            Y,
  IN     UINTN            Height
  )
{
  EFI_STATUS  Status;

  if (Bar->Gop != NULL) {
    return;
  }

  Bar->Y      = Y;
  Bar->Height = Height;
  Bar->Tried  = TRUE;

  Status = gBS->LocateProtocol (&gEfiGraphicsOutputProtocolGuid, NULL, (VOID **)&Bar->Gop);
  if (EFI_ERROR (Status) || (Bar->Gop == NULL) || (Bar->Gop->Mode == NULL) || (Bar->Gop->Mode->Info == NULL)) {
    Bar->Gop = NULL;
    return;
  }

  Bar->Width = Bar->Gop->Mode->Info->HorizontalResolution;
  if ((Bar->Width == 0) || (Bar->Height == 0)) {
    Bar->Gop = NULL;
    return;
  }

  Bar->Pixels = AllocatePool (sizeof (EFI_GRAPHICS_OUTPUT_BLT_PIXEL) * Bar->Width * Bar->Height);
  if (Bar->Pixels == NULL) {
    Bar->Gop = NULL;
    return;
  }

  Bar->Painted = 0xFFFFFFFFU;
}

/**
  Paint the bar one colour. 0x00RRGGBB in, BLT pixels out.
**/
STATIC
VOID
NioStatusBarPaint (
  IN OUT NIO_STATUS_BAR  *Bar,
  IN     UINT32           Color
  )
{
  UINTN                           Index;
  UINTN                           Count;
  EFI_GRAPHICS_OUTPUT_BLT_PIXEL  *Pixel;

  //
  // GOP is produced by the display driver during DXE dispatch, so it may well
  // not exist yet when this driver is loaded. Retry until it does: Init keeps
  // the Y/Height it was given and returns at once once a GOP is attached.
  //
  if (Bar->Gop == NULL) {
    NioStatusBarInit (Bar, Bar->Y, Bar->Height);
  }

  if ((Bar->Gop == NULL) || (Bar->Pixels == NULL)) {
    return;
  }

  if (Bar->Painted == Color) {
    return;
  }

  Bar->Painted = Color;
  Pixel        = Bar->Pixels;
  Count        = Bar->Width * Bar->Height;
  for (Index = 0; Index < Count; Index++) {
    Pixel[Index].Blue     = (UINT8)(Color & 0xFF);
    Pixel[Index].Green    = (UINT8)((Color >> 8) & 0xFF);
    Pixel[Index].Red      = (UINT8)((Color >> 16) & 0xFF);
    Pixel[Index].Reserved = 0;
  }

  Bar->Gop->Blt (
               Bar->Gop,
               Bar->Pixels,
               EfiBltBufferToVideo,
               0, 0,
               0, Bar->Y,
               Bar->Width, Bar->Height,
               0
               );
}

#endif /* NIO_STATUS_BAR_H_ */
