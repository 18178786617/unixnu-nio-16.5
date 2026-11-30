/** @file
  NioTouchDxe -- Novatek NT36672C touch panel as a UEFI keyboard.

  Why: R26..R29 all ended with "the screen does not respond". The firmware had
  no touch driver at all, and the panel controller is not on a bus any generic
  UEFI module understands -- it hangs off qupv3 SE13 (GENI SPI) with a Novatek
  protocol on top. This module speaks that protocol directly, bit-banging the
  four SE13 lines as plain GPIO so it needs neither the GENI engine (no clock
  driver in this firmware) nor a PMIC.

  Hardware, all from the device tree (dtbo fragment@19/20/21):
      controller  novatek,NVT-ts-spi on /soc/spi@a94000  (SE13)
      spi-max     9.6 MHz          -> we run ~1 MHz, which the part accepts
      CS          TLMM gpio39      (its own pinctrl group, so unambiguous)
      data/clock  TLMM gpio36/37/38, pinctrl order = MISO, MOSI, CLK
      reset       TLMM gpio50, active low
      irq         TLMM gpio24, asserted (low) while a report is pending
      panel       1080 x 2520

  Address arithmetic (same tiles as NioKeyDxe): kona's TLMM keeps pins in
  three tiles at fixed offsets and numbers them globally, so the register is
  tile_base + 0x1000 * pin. gpio36..39, gpio24 and gpio50 are all SOUTH:

      0x0f500000 + 0x1000 * pin      (ctl), +4 = io/level

  The Novatek framing (identical across the NVT family, and the same one the
  ShengNovatekTouch component uses):

      page select : FF, (addr >> 7) & FF, (addr >> 15) & FF     [write flag
                    is bit 7 of the first byte, so FF already carries it]
      write       : (addr & 7F) | 80, data...
      read        : (addr & 7F), dummy, then the data starts at byte 2

  Reports live in the event buffer: byte 0 is the firmware status, then one
  6-byte record per finger, at 1 + 6*i:

      +0  bits 7..3 finger id, bits 2..0 state (1 enter, 2 move, 3 leave)
      +1  x high 8 bits        +2  y high 8 bits
      +3  x low 4 bits << 4 | y low 4 bits
      +4  width                +5  pressure low 8 bits

  Which is why x/y come out as a 12-bit pair. Everything above is transcribed
  from the vendor driver that ships with this very handset (Moto sm8250 tree,
  nt36xxx.c: nvt_ts_work_func) plus nt36xxx_mem_map.h for the addresses.

  Mapping to the menu. UniXNU only reads a keyboard, so a touch becomes:
      tap                      -> SCAN_DOWN   (next entry)
      tap on the top eighth    -> SCAN_UP     (back one)
      hold >= 600 ms           -> Enter       (activate)
  That is deliberately the same grammar as the assist key, so there is one
  thing to learn, not two. Row hit-testing would need the menu's layout maths
  duplicated here; this does not, and it cannot drift.

  Copyright (c) 2026, nio bring-up.
  SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#include <Uefi.h>

#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/PrintLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiDriverEntryPoint.h>
#include <Library/UefiLib.h>          /* EFI_TIMER_PERIOD_MILLISECONDS */

#include <Protocol/DevicePath.h>
#include <Protocol/SimpleTextIn.h>

#include "../Common/NioStatusBar.h"

//
// TLMM south tile. See the file header for why south and why 0x1000 * pin.
//
//
// Two candidate addresses for the pin registers, decided by the probe below
// rather than by argument. Upstream pinctrl-sm8250 (which runs on kona phones)
// puts every pin at 0x0f100000 + 0x1000 * id, one flat window. An older note in
// this tree claimed a per-tile base (south 0x0f500000) on top of the global id;
// that is the other candidate. Whichever one answers on the bus wins, and the
// colour of the status bar says which it was.
//
#define NIO_TLMM_LINEAR_BASE  0x0F100000ULL
#define NIO_TLMM_TILE_BASE    0x0F500000ULL
#define NIO_TLMM_REG_SIZE     0x1000ULL

STATIC UINTN  mTlmmBase = NIO_TLMM_LINEAR_BASE;

#define NIO_TLMM_CTL(pin)  (mTlmmBase + NIO_TLMM_REG_SIZE * (pin) + 0x0)
#define NIO_TLMM_IO(pin)   (mTlmmBase + NIO_TLMM_REG_SIZE * (pin) + 0x4)

#define NIO_TLMM_CFG_PULL_UP   (3U << 0)
#define NIO_TLMM_CFG_FUNC_GPIO (0U << 2)
#define NIO_TLMM_CFG_DRV_2MA   (2U << 6)
#define NIO_TLMM_CFG_OE_OUTPUT (1U << 9)

#define NIO_TLMM_CFG_INPUT \
  (NIO_TLMM_CFG_PULL_UP | NIO_TLMM_CFG_FUNC_GPIO | NIO_TLMM_CFG_DRV_2MA)
#define NIO_TLMM_CFG_OUTPUT \
  (NIO_TLMM_CFG_PULL_UP | NIO_TLMM_CFG_FUNC_GPIO | NIO_TLMM_CFG_DRV_2MA | NIO_TLMM_CFG_OE_OUTPUT)

#define NIO_TLMM_IO_LEVEL  0x1U

#define NIO_PIN_MISO  36U
#define NIO_PIN_MOSI  37U
#define NIO_PIN_CLK   38U
#define NIO_PIN_CS    39U
#define NIO_PIN_IRQ   24U
#define NIO_PIN_RST   50U

//
// Novatek addresses. 0x3F004 is the trim id the vendor driver reads first
// (CHIP_VER_TRIM_ADDR); 0x22D00 is the event buffer for the NT36675-style
// memory map, which is what the 0x72/0x66/0x03 trim ids select.
//
#define NVT_TRIM_ADDR       0x3F004U
#define NVT_TRIM_OLD_ADDR   0x1F64EU
#define NVT_EVENT_ADDR      0x22D00U
#define NVT_EVENT_ADDR_ALT  0x21C00U

#define NVT_POINTS          10U
#define NVT_POINT_LEN       (1U + 6U * NVT_POINTS)   /* 61 */
#define NVT_BUF_LEN         (NVT_POINT_LEN + 2U)

//
// Bit-bang timing. A volatile loop at -O0 is a handful of cycles per pass, so
// ~80 passes is roughly a 1 MHz clock: far below the part's 9.6 MHz ceiling
// and still fast enough that one 64-byte report costs about a millisecond.
//
#define NIO_SPI_DELAY_LOOPS  80U

#define NIO_TOUCH_POLL_MS    10U
#define NIO_TOUCH_HOLD_MS    600U   /* press length that means "activate" */
#define NIO_TOUCH_QUEUE      8U

typedef struct {
  UINT16  X;
  UINT16  Y;
  BOOLEAN Down;
} NIO_TOUCH_POINT;

STATIC CONST EFI_GUID  mNioTouchVendorGuid = {
  0x7B3D5A21, 0x4E8C, 0x4F19, { 0xA6, 0x52, 0x1D, 0x84, 0x9C, 0x3E, 0x6F, 0x27 }
};

#pragma pack(1)
typedef struct {
  VENDOR_DEVICE_PATH        Vendor;
  EFI_DEVICE_PATH_PROTOCOL  End;
} NIO_TOUCH_DEVICE_PATH;
#pragma pack()

STATIC NIO_TOUCH_DEVICE_PATH  mDevicePath;
STATIC EFI_EVENT              mPollTimer;
STATIC EFI_EVENT              mWaitForKey;

STATIC EFI_INPUT_KEY  mQueue[NIO_TOUCH_QUEUE];
STATIC UINTN          mQueueHead;
STATIC UINTN          mQueueCount;

STATIC UINT32   mNowMs;
STATIC BOOLEAN  mTouching;
STATIC UINT32   mDownMs;
STATIC BOOLEAN  mHoldSent;
STATIC UINT16   mDownX;
STATIC UINT16   mDownY;
STATIC UINT16   mMaxY;

STATIC NIO_STATUS_BAR  mBar;

STATIC BOOLEAN  mProbeDone;
STATIC BOOLEAN  mProbeOk;
STATIC UINT8    mTrim[6];
STATIC BOOLEAN  mFirstReportPrinted;
STATIC BOOLEAN  mIdPrinted;
STATIC UINT32   mTickCount;

/**
  Busy-wait for about half a bit period.
**/
STATIC
VOID
NioSpiDelay (
  VOID
  )
{
  volatile UINT32  i;

  for (i = 0; i < NIO_SPI_DELAY_LOOPS; i++) {
  }
}

STATIC
VOID
NioPinSet (
  IN UINTN    Pin,
  IN BOOLEAN  High
  )
{
  volatile UINT32  *Io;

  Io = (volatile UINT32 *)(UINTN)NIO_TLMM_IO (Pin);
  if (High) {
    *Io |= NIO_TLMM_IO_LEVEL;
  } else {
    *Io &= ~NIO_TLMM_IO_LEVEL;
  }
}

STATIC
BOOLEAN
NioPinGet (
  IN UINTN  Pin
  )
{
  return ((*(volatile UINT32 *)(UINTN)NIO_TLMM_IO (Pin)) & NIO_TLMM_IO_LEVEL) != 0;
}

/**
  Drive a pin as a GPIO output, setting its idle level before the output
  driver is enabled so it never glitches the bus.
**/
STATIC
VOID
NioPinOutput (
  IN UINTN    Pin,
  IN BOOLEAN  IdleHigh
  )
{
  volatile UINT32  *Ctl;

  Ctl = (volatile UINT32 *)(UINTN)NIO_TLMM_CTL (Pin);

  *Ctl = NIO_TLMM_CFG_INPUT;          /* park as input while we set the level */
  NioPinSet (Pin, IdleHigh);
  *Ctl = NIO_TLMM_CFG_OUTPUT;
}

/**
  Full-duplex SPI mode 0, chip select held by the caller: data is driven on
  the falling edge and sampled on the rising one.
**/
STATIC
VOID
NioSpiXfer (
  IN  CONST UINT8  *Tx,
  OUT UINT8        *Rx,
  IN  UINTN        Len
  )
{
  UINTN  i;
  UINTN  b;
  UINT8  Out;
  UINT8  In;

  for (i = 0; i < Len; i++) {
    Out = (Tx != NULL) ? Tx[i] : 0xFF;
    In  = 0;
    for (b = 0; b < 8; b++) {
      NioPinSet (NIO_PIN_MOSI, (Out & 0x80) != 0);
      NioSpiDelay ();
      NioPinSet (NIO_PIN_CLK, TRUE);
      NioSpiDelay ();
      if (NioPinGet (NIO_PIN_MISO)) {
        In |= (UINT8)(0x80 >> b);
      }
      NioPinSet (NIO_PIN_CLK, FALSE);
      NioSpiDelay ();
      Out = (UINT8)(Out << 1);
    }
    if (Rx != NULL) {
      Rx[i] = In;
    }
  }
}

STATIC
VOID
NioSpiSelect (
  IN BOOLEAN  Selected
  )
{
  NioPinSet (NIO_PIN_CS, (BOOLEAN)!Selected);
}

/**
  Novatek register access.
**/
STATIC
VOID
NvtSetPage (
  IN UINT32  Addr
  )
{
  UINT8  Tx[3];

  Tx[0] = 0xFF;                            /* write flag is bit 7 already */
  Tx[1] = (UINT8)((Addr >> 7) & 0xFF);
  Tx[2] = (UINT8)((Addr >> 15) & 0xFF);

  NioSpiSelect (TRUE);
  NioSpiXfer (Tx, NULL, 3);
  NioSpiSelect (FALSE);
}

STATIC
VOID
NvtRead (
  IN  UINT32  Addr,
  OUT UINT8   *Out,
  IN  UINTN   Len
  )
{
  UINT8  Tx[NVT_BUF_LEN];
  UINT8  Rx[NVT_BUF_LEN];

  if (Len > NVT_POINT_LEN) {
    Len = NVT_POINT_LEN;
  }

  NvtSetPage (Addr);

  ZeroMem (Tx, Len + 2);
  Tx[0] = (UINT8)(Addr & 0x7F);

  NioSpiSelect (TRUE);
  NioSpiXfer (Tx, Rx, Len + 2);
  NioSpiSelect (FALSE);

  CopyMem (Out, Rx + 2, Len);
}

/**
  Read the 6-byte trim id. 0x00 and 0xFF everywhere means nothing answered:
  either the part is held in reset, unpowered, or we are talking to the wrong
  pins.
**/
STATIC
BOOLEAN
NioTouchReadTrim (
  VOID
  )
{
  UINTN    i;
  UINT8    Id[6];
  BOOLEAN  Blank;

  NvtRead (NVT_TRIM_ADDR, Id, sizeof (Id));

  Blank = TRUE;
  for (i = 0; i < sizeof (Id); i++) {
    if ((Id[i] != 0x00) && (Id[i] != 0xFF)) {
      Blank = FALSE;
    }
  }

  CopyMem (mTrim, Id, sizeof (mTrim));
  return (BOOLEAN)!Blank;
}

STATIC
VOID
NioTouchReset (
  VOID
  )
{
  NioPinOutput (NIO_PIN_RST, TRUE);

  NioPinSet (NIO_PIN_RST, FALSE);     /* active low */
  gBS->Stall (5000);
  NioPinSet (NIO_PIN_RST, TRUE);
  gBS->Stall (100000);                /* firmware boot */
}

/**
  One poll of the event buffer. Returns TRUE when at least one finger is down.
**/
STATIC
BOOLEAN
NioTouchReadPoint (
  OUT NIO_TOUCH_POINT  *First
  )
{
  UINT8   Buf[NVT_BUF_LEN];
  UINTN   i;
  UINTN   Pos;
  UINT8   Id;
  UINT8   State;
  UINT16  X;
  UINT16  Y;
  BOOLEAN Any;

  ZeroMem (First, sizeof (*First));
  ZeroMem (Buf, sizeof (Buf));

  NvtRead (NVT_EVENT_ADDR, Buf, NVT_POINT_LEN);

  Any = FALSE;
  for (i = 0; i < NVT_POINTS; i++) {
    Pos   = 1 + 6 * i;
    Id    = (UINT8)(Buf[Pos] >> 3);
    State = (UINT8)(Buf[Pos] & 0x07);

    if ((Id == 0) || (Id > NVT_POINTS)) {
      continue;
    }

    if ((State != 0x01) && (State != 0x02)) {
      continue;
    }

    X = (UINT16)(((UINT16)Buf[Pos + 1] << 4) | (Buf[Pos + 3] >> 4));
    Y = (UINT16)(((UINT16)Buf[Pos + 2] << 4) | (Buf[Pos + 3] & 0x0F));

    if (First->Down) {
      continue;                       /* keep the first finger only */
    }

    First->X    = X;
    First->Y    = Y;
    First->Down = TRUE;
    Any         = TRUE;
  }

  return Any;
}

STATIC
VOID
NioTouchEnqueue (
  IN UINT16  ScanCode,
  IN CHAR16  UnicodeChar
  )
{
  UINTN  Tail;

  if (mQueueCount == NIO_TOUCH_QUEUE) {
    return;
  }

  Tail                     = (mQueueHead + mQueueCount) % NIO_TOUCH_QUEUE;
  mQueue[Tail].ScanCode    = ScanCode;
  mQueue[Tail].UnicodeChar = UnicodeChar;
  mQueueCount++;

  if ((mQueueCount == 1) && (mWaitForKey != NULL)) {
    gBS->SignalEvent (mWaitForKey);
  }
}

/**
  Print one line at the bottom of the console. Diagnostics only: the menu owns
  the screen, so this is called at most twice per boot.
**/
STATIC
VOID
NioPrint (
  IN CONST CHAR16  *Format,
  ...
  )
{
  VA_LIST  Marker;
  CHAR16   Line[128];

  if ((gST == NULL) || (gST->ConOut == NULL)) {
    return;
  }

  VA_START (Marker, Format);
  UnicodeVSPrint (Line, sizeof (Line), Format, Marker);
  VA_END (Marker);

  gST->ConOut->OutputString (gST->ConOut, L"\r\n");
  gST->ConOut->OutputString (gST->ConOut, Line);
  gST->ConOut->OutputString (gST->ConOut, L"\r\n");
}

/**
  The strip at the top of the panel: grey until the probe runs, red if the
  controller never answered, green once the trim id came back, blue while a
  finger is reported down. Cheap enough to call every tick -- repainting the
  same colour is a single comparison.
**/
STATIC
VOID
NioTouchPaintBar (
  VOID
  )
{
  UINT32  Color;

  if (!mProbeDone) {
    Color = NIO_BAR_GREY;
  } else if (!mProbeOk) {
    Color = NIO_BAR_RED;
  } else if (mTouching) {
    Color = NIO_BAR_BLUE;
  } else if (mTlmmBase == NIO_TLMM_LINEAR_BASE) {
    Color = NIO_BAR_GREEN;      /* flat 0x0f100000 window answered */
  } else {
    Color = NIO_BAR_MAGENTA;    /* the per-tile 0x0f500000 window answered */
  }

  NioStatusBarPaint (&mBar, Color);
}

STATIC
VOID
EFIAPI
NioTouchPoll (
  IN EFI_EVENT  Event,
  IN VOID       *Context
  )
{
  NIO_TOUCH_POINT  Point;
  BOOLEAN          Down;
  UINT16           MaxY;
  UINT16           TapY;

  (VOID)Event;
  (VOID)Context;

  NioTouchPaintBar ();

  mNowMs    += NIO_TOUCH_POLL_MS;
  mTickCount++;

  if (!mProbeDone) {
    UINTN  Try;

    mProbeDone = TRUE;

    //
    // Configure the pads, then ask the part for its trim id. Two bases are
    // tried because the pin arithmetic is the one thing here that cannot be
    // read off the device tree; the first that answers is kept.
    //
    for (Try = 0; (Try < 2) && !mProbeOk; Try++) {
      mTlmmBase = (Try == 0) ? NIO_TLMM_LINEAR_BASE : NIO_TLMM_TILE_BASE;

      NioPinOutput (NIO_PIN_RST, TRUE);
      NioPinOutput (NIO_PIN_CS, TRUE);
      NioPinOutput (NIO_PIN_CLK, FALSE);
      NioPinOutput (NIO_PIN_MOSI, FALSE);
      *(volatile UINT32 *)(UINTN)NIO_TLMM_CTL (NIO_PIN_IRQ) = NIO_TLMM_CFG_INPUT;

      mProbeOk = NioTouchReadTrim ();
      if (!mProbeOk) {
        //
        // Nothing answered. It may simply be held in reset, so release it and
        // ask once more before giving up on this address.
        //
        NioTouchReset ();
        mProbeOk = NioTouchReadTrim ();
      }
    }

    //
    // The panel geometry the vendor driver publishes for this part. Only the
    // height is used (the top-eighth "back" zone), and it is the same
    // 1080x2520 as the framebuffer.
    //
    mMaxY = 2520;
    return;
  }

  if (!mProbeOk) {
    return;
  }

  if (!mIdPrinted && (mTickCount > 200)) {
    mIdPrinted = TRUE;
    NioPrint (
      L"NioTouch id=%02x %02x %02x %02x %02x %02x",
      mTrim[0], mTrim[1], mTrim[2], mTrim[3], mTrim[4], mTrim[5]
      );
  }

  Down = NioTouchReadPoint (&Point);

  if (Down && !mTouching) {
    mTouching = TRUE;
    mDownMs   = mNowMs;
    mHoldSent = FALSE;
    mDownX    = Point.X;
    mDownY    = Point.Y;

    if (!mFirstReportPrinted) {
      mFirstReportPrinted = TRUE;
      NioPrint (L"NioTouch first at %u,%u", Point.X, Point.Y);
    }
  }

  if (Down) {
    if (!mHoldSent && (mNowMs - mDownMs >= NIO_TOUCH_HOLD_MS)) {
      mHoldSent = TRUE;
      NioTouchEnqueue (SCAN_NULL, CHAR_CARRIAGE_RETURN);
    }
    return;
  }

  if (!mTouching) {
    return;
  }

  mTouching = FALSE;

  if (mHoldSent) {
    mDownMs = 0;
    return;
  }

  //
  // Short tap. The top eighth of the panel is "back one entry"; everywhere
  // else is "forward one". Both wrap, so either alone reaches every entry.
  //
  MaxY = (mMaxY != 0) ? mMaxY : 2520;
  TapY = mDownY;

  if (TapY < (MaxY / 8)) {
    NioTouchEnqueue (SCAN_UP, CHAR_NULL);
  } else {
    NioTouchEnqueue (SCAN_DOWN, CHAR_NULL);
  }

  DEBUG ((
    DEBUG_ERROR,
    "NIOTOUCH: tap %u,%u -> %s\n",
    mDownX,
    mDownY,
    (TapY < (MaxY / 8)) ? "up" : "down"
    ));
}

STATIC
EFI_STATUS
EFIAPI
NioTouchResetProtocol (
  IN EFI_SIMPLE_TEXT_INPUT_PROTOCOL  *This,
  IN BOOLEAN                         ExtendedVerification
  )
{
  (VOID)This;
  (VOID)ExtendedVerification;

  mQueueHead  = 0;
  mQueueCount = 0;
  mTouching   = FALSE;
  mHoldSent   = FALSE;
  mDownMs     = 0;

  return EFI_SUCCESS;
}

STATIC
EFI_STATUS
EFIAPI
NioTouchReadKeyStroke (
  IN  EFI_SIMPLE_TEXT_INPUT_PROTOCOL  *This,
  OUT EFI_INPUT_KEY                   *Key
  )
{
  (VOID)This;

  if (mQueueCount == 0) {
    return EFI_NOT_READY;
  }

  CopyMem (Key, &mQueue[mQueueHead], sizeof (EFI_INPUT_KEY));
  mQueueHead = (mQueueHead + 1) % NIO_TOUCH_QUEUE;
  mQueueCount--;

  return EFI_SUCCESS;
}

STATIC EFI_SIMPLE_TEXT_INPUT_PROTOCOL  mTextIn = {
  NioTouchResetProtocol,
  NioTouchReadKeyStroke,
  NULL                                  /* WaitForKey, set below */
};

EFI_STATUS
EFIAPI
NioTouchDxeEntryPoint (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_STATUS  Status;

  (VOID)SystemTable;

  //
  // The strip at the very top of the panel. Nothing else in this firmware
  // draws there, and the menu never repaints it, so it survives.
  //
  NioStatusBarInit (&mBar, 0, 28);

  //
  // Nothing is touched on the bus here: DXE dispatches us long before the
  // panel is guaranteed to be out of reset, and a millisecond of bit-banging
  // in the entry point would be 10 ms of the console's life for no reason.
  // The first timer tick does the probe.
  //
  Status = gBS->CreateEvent (
                  EVT_NOTIFY_SIGNAL,
                  TPL_CALLBACK,
                  NioTouchPoll,
                  NULL,
                  &mPollTimer
                  );
  if (EFI_ERROR (Status)) {
    return Status;
  }

  Status = gBS->SetTimer (mPollTimer, TimerPeriodic, EFI_TIMER_PERIOD_MILLISECONDS (NIO_TOUCH_POLL_MS));
  if (EFI_ERROR (Status)) {
    gBS->CloseEvent (mPollTimer);
    return Status;
  }

  Status = gBS->CreateEvent (EVT_NOTIFY_WAIT, TPL_NOTIFY, NULL, NULL, &mWaitForKey);
  if (EFI_ERROR (Status)) {
    gBS->SetTimer (mPollTimer, TimerCancel, 0);
    gBS->CloseEvent (mPollTimer);
    return Status;
  }

  mTextIn.WaitForKey = mWaitForKey;

  ZeroMem (&mDevicePath, sizeof (mDevicePath));
  mDevicePath.Vendor.Header.Type      = HARDWARE_DEVICE_PATH;
  mDevicePath.Vendor.Header.SubType   = HW_VENDOR_DP;
  mDevicePath.Vendor.Header.Length[0] = (UINT8)sizeof (VENDOR_DEVICE_PATH);
  mDevicePath.Vendor.Header.Length[1] = 0;
  CopyGuid (&mDevicePath.Vendor.Guid, &mNioTouchVendorGuid);
  mDevicePath.End.Type      = END_DEVICE_PATH_TYPE;
  mDevicePath.End.SubType   = END_ENTIRE_DEVICE_PATH_SUBTYPE;
  mDevicePath.End.Length[0] = (UINT8)sizeof (EFI_DEVICE_PATH_PROTOCOL);
  mDevicePath.End.Length[1] = 0;

  Status = gBS->InstallMultipleProtocolInterfaces (
                  &ImageHandle,
                  &gEfiDevicePathProtocolGuid,
                  &mDevicePath,
                  &gEfiSimpleTextInProtocolGuid,
                  &mTextIn,
                  NULL
                  );
  if (EFI_ERROR (Status)) {
    gBS->CloseEvent (mWaitForKey);
    gBS->SetTimer (mPollTimer, TimerCancel, 0);
    gBS->CloseEvent (mPollTimer);
    return Status;
  }

  DEBUG ((DEBUG_ERROR, "NIOTOUCH: published as SimpleTextIn\n"));
  return EFI_SUCCESS;
}
