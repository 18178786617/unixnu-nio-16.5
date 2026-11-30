/** @file
  NioKeyDxe -- the assist button as a UEFI keyboard.

  Why this driver exists: R26/R27 showed the UniXNU menu on the panel with a
  live countdown and no way to touch it. Nothing in the firmware produced
  EFI_SIMPLE_TEXT_INPUT_PROTOCOL at all -- no keyboard, no touch, no PMIC key
  driver -- so ConSplitter had nothing to aggregate and every key press went
  nowhere. This module is the first real input device on the machine.

  Which button: nio's volume-up is a PM8150 PMIC GPIO (SPMI, needs the PMIC
  arbiter), and the power key is PON. Both are out of reach today. The assist
  key is not: the device tree puts it on plain TLMM gpio14, active low with a
  pull-up (dtbo fragment@56/57, pinctrl `tlmm_gpio_key`, KEY_SEARCH=0xd9).

  Where the register lives: kona's TLMM has three tiles and the pins carry a
  *global* id, so the address is tile_base + 0x1000 * id -- the tile base is
  a fixed offset, not a per-pin one. From the vendor pinctrl-kona.c:

      NORTH = 0x00900000   SOUTH = 0x00500000   WEST = 0x00100000
      REG_SIZE = 0x1000,  ctl_reg = base + REG_SIZE*id

  The DT exposes one node, /soc/pinctrl@f000000, so gpio14 sits at
  0x0f000000 + 0x900000 + 0xe000 = 0x0f90e000. That whole 0x300000 window is
  in nioPkg/Library/MemoryMapLib ("TLMM_NORTH"), i.e. it is mapped uncached
  device memory by the time DXE runs -- no page-table work needed here.

  Bit layout, same source: mux @2, pull @0, drive @6, output-enable @9; the
  input level is bit 0 of the io register. Pull-up = 3, gpio function = 0,
  2 mA drive (matching the DT), OE = 0 for input.

  Key mapping, because one button has to do everything:

      tap  (< 800 ms)  -> SCAN_DOWN   move the highlight
      hold (>= 800 ms) -> CR          activate the highlighted entry

  Both are emitted on the *release* edge for the tap (so the press length is
  known) and on the hold threshold for the hold (so the user does not have to
  let go of a button that has already fired). The menu wraps around, so DOWN
  alone reaches every entry; there is no UP.

  Copyright (c) 2026, nio bring-up.
  SPDX-License-Identifier: BSD-2-Clause-Patent

**/

#include <Uefi.h>

#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/DebugLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Library/UefiDriverEntryPoint.h>
#include <Library/UefiLib.h>          /* EFI_TIMER_PERIOD_MILLISECONDS */

#include <Protocol/DevicePath.h>
#include <Protocol/SimpleTextIn.h>

//
// TLMM north tile, pin 14 (assist). See the file header for the arithmetic.
//
// Upstream pinctrl-sm8250 keeps every pin in one flat window at 0x0f100000;
// see the note in NioTouchDxe.c. The old per-tile 0x0f900000 base is gone.
#define NIO_TLMM_NORTH_BASE  0x0F100000ULL
#define NIO_TLMM_REG_SIZE    0x1000ULL
#define NIO_ASSIST_PIN       14ULL

#define NIO_TLMM_CTL(pin)  (NIO_TLMM_NORTH_BASE + NIO_TLMM_REG_SIZE * (pin) + 0x0)
#define NIO_TLMM_IO(pin)   (NIO_TLMM_NORTH_BASE + NIO_TLMM_REG_SIZE * (pin) + 0x4)

#define NIO_TLMM_CFG_PULL_UP   (3U << 0)
#define NIO_TLMM_CFG_FUNC_GPIO (0U << 2)
#define NIO_TLMM_CFG_DRV_2MA   (2U << 6)
#define NIO_TLMM_CFG_OE_INPUT  (0U << 9)
#define NIO_TLMM_CFG_VALUE \
  (NIO_TLMM_CFG_PULL_UP | NIO_TLMM_CFG_FUNC_GPIO | NIO_TLMM_CFG_DRV_2MA | NIO_TLMM_CFG_OE_INPUT)

#define NIO_TLMM_IO_LEVEL  0x1U

//
// Polling. 10 ms is short enough that a tap cannot slip between samples and
// long enough that the callback costs nothing next to the menu's redraw.
//
#define NIO_KEY_POLL_MS     10U
#define NIO_KEY_DEBOUNCE    2U      /* consecutive equal samples to accept   */
#define NIO_KEY_HOLD_MS     800U    /* press length that means "activate"    */

#define NIO_KEY_QUEUE       8U

STATIC CONST EFI_GUID  mNioKeyVendorGuid = {
  0x4F6A0C1E, 0x9C2B, 0x4B8A, { 0x9F, 0x31, 0x6D, 0x2E, 0x5A, 0x7C, 0x8B, 0x10 }
};

#pragma pack(1)
typedef struct {
  VENDOR_DEVICE_PATH        Vendor;
  EFI_DEVICE_PATH_PROTOCOL  End;
} NIO_KEY_DEVICE_PATH;
#pragma pack()

//
// State. Everything below is touched from the timer callback (TPL_CALLBACK)
// and from the protocol entry points (TPL_APPLICATION), never from a higher
// TPL, so a plain non-locked queue is enough.
//
STATIC NIO_KEY_DEVICE_PATH  mDevicePath;
STATIC EFI_EVENT            mPollTimer;
STATIC EFI_EVENT            mWaitForKey;

STATIC EFI_INPUT_KEY  mQueue[NIO_KEY_QUEUE];
STATIC UINTN          mQueueHead;   /* next to read    */
STATIC UINTN          mQueueCount;  /* items available */

STATIC UINT32   mNowMs;
STATIC BOOLEAN  mRawLevel;      /* last sample, 1 = pressed             */
STATIC UINTN    mStableCount;   /* samples in a row agreeing with it    */
STATIC BOOLEAN  mLevel;         /* debounced level                      */
STATIC UINT32   mDownMs;        /* when the debounced press started     */
STATIC BOOLEAN  mHoldSent;      /* the long press already fired         */

/**
  Append one key to the queue and wake anybody waiting on WaitForKey.
**/
STATIC
VOID
NioKeyEnqueue (
  IN UINT16  ScanCode,
  IN CHAR16  UnicodeChar
  )
{
  UINTN  Tail;

  if (mQueueCount == NIO_KEY_QUEUE) {
    //
    // Full: drop the newest rather than corrupting the ring. Eight unread
    // keys in a menu that consumes them at once means something else is
    // holding the console, and losing one press is the least bad outcome.
    //
    return;
  }

  Tail             = (mQueueHead + mQueueCount) % NIO_KEY_QUEUE;
  mQueue[Tail].ScanCode    = ScanCode;
  mQueue[Tail].UnicodeChar = UnicodeChar;
  mQueueCount++;

  if ((mQueueCount == 1) && (mWaitForKey != NULL)) {
    gBS->SignalEvent (mWaitForKey);
  }
}

/**
  Sample the pad and run the press/release state machine.
**/
STATIC
VOID
EFIAPI
NioKeyPoll (
  IN EFI_EVENT  Event,
  IN VOID       *Context
  )
{
  volatile UINT32  *Io;
  BOOLEAN          Pressed;

  (VOID)Event;
  (VOID)Context;

  Io      = (volatile UINT32 *)(UINTN)NIO_TLMM_IO (NIO_ASSIST_PIN);
  Pressed = (((*Io) & NIO_TLMM_IO_LEVEL) == 0) ? TRUE : FALSE;

  mNowMs += NIO_KEY_POLL_MS;

  if (Pressed != mRawLevel) {
    mRawLevel    = Pressed;
    mStableCount = 1;
  } else if (mStableCount < NIO_KEY_DEBOUNCE) {
    mStableCount++;
  }

  if ((mStableCount >= NIO_KEY_DEBOUNCE) && (Pressed != mLevel)) {
    mLevel = Pressed;
    if (mLevel) {
      mDownMs   = mNowMs;
      mHoldSent = FALSE;
    } else if (!mHoldSent) {
      //
      // Short press: the finger is gone, so the length is known. Anything
      // shorter than the hold threshold is one step down the menu.
      //
      NioKeyEnqueue (SCAN_DOWN, CHAR_NULL);
      mDownMs = 0;
    } else {
      mDownMs = 0;
    }
  }

  if (mLevel && !mHoldSent && (mNowMs - mDownMs >= NIO_KEY_HOLD_MS)) {
    //
    // Fire at the threshold, not at release: holding a key for two seconds
    // when 0.8 s already decided the answer feels broken.
    //
    mHoldSent = TRUE;
    NioKeyEnqueue (SCAN_NULL, CHAR_CARRIAGE_RETURN);
  }
}

/**
  EFI_SIMPLE_TEXT_INPUT_PROTOCOL.Reset
**/
STATIC
EFI_STATUS
EFIAPI
NioKeyReset (
  IN EFI_SIMPLE_TEXT_INPUT_PROTOCOL  *This,
  IN BOOLEAN                         ExtendedVerification
  )
{
  (VOID)This;
  (VOID)ExtendedVerification;

  //
  // ConSplitter resets every device when it is added or when the console is
  // reset. Keys pressed while the firmware was still coming up must not be
  // delivered to a menu that has not drawn yet.
  //
  mQueueHead  = 0;
  mQueueCount = 0;
  mLevel      = FALSE;
  mHoldSent   = FALSE;
  mDownMs     = 0;

  return EFI_SUCCESS;
}

/**
  EFI_SIMPLE_TEXT_INPUT_PROTOCOL.ReadKeyStroke
**/
STATIC
EFI_STATUS
EFIAPI
NioKeyReadKeyStroke (
  IN  EFI_SIMPLE_TEXT_INPUT_PROTOCOL  *This,
  OUT EFI_INPUT_KEY                   *Key
  )
{
  (VOID)This;

  if (mQueueCount == 0) {
    return EFI_NOT_READY;
  }

  CopyMem (Key, &mQueue[mQueueHead], sizeof (EFI_INPUT_KEY));
  mQueueHead = (mQueueHead + 1) % NIO_KEY_QUEUE;
  mQueueCount--;

  return EFI_SUCCESS;
}

STATIC EFI_SIMPLE_TEXT_INPUT_PROTOCOL  mTextIn = {
  NioKeyReset,
  NioKeyReadKeyStroke,
  NULL                                  /* WaitForKey, set in the entry point */
};

/**
  Driver entry point: configure the pad, start polling, publish the protocol.
**/
EFI_STATUS
EFIAPI
NioKeyDxeEntryPoint (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_STATUS  Status;
  volatile UINT32  *Ctl;
  UINT32      CfgBefore;

  Ctl       = (volatile UINT32 *)(UINTN)NIO_TLMM_CTL (NIO_ASSIST_PIN);
  CfgBefore = *Ctl;

  //
  // ABL already muxes this pin gpio/input/pull-up (it is a pinctrl-0 default
  // of the key node), so this write is normally a no-op. It is here so the
  // driver does not depend on that: a future boot path that starts from bare
  // XBL would otherwise read a pad that is still muxed to qup5.
  //
  *Ctl = NIO_TLMM_CFG_VALUE;

  DEBUG ((
    DEBUG_ERROR,
    "NIOKEY: gpio%u ctl %08x -> %08x, level %u\n",
    (UINT32)NIO_ASSIST_PIN,
    CfgBefore,
    (UINT32)(*Ctl),
    (UINT32)((*(volatile UINT32 *)(UINTN)NIO_TLMM_IO (NIO_ASSIST_PIN)) & 1U)
    ));

  Status = gBS->CreateEvent (
                  EVT_NOTIFY_SIGNAL,
                  TPL_CALLBACK,
                  NioKeyPoll,
                  NULL,
                  &mPollTimer
                  );
  if (EFI_ERROR (Status)) {
    return Status;
  }

  Status = gBS->SetTimer (mPollTimer, TimerPeriodic, EFI_TIMER_PERIOD_MILLISECONDS (NIO_KEY_POLL_MS));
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

  //
  // VenHw, not a controller path: the button has no bus and no parent driver.
  // A device path is still required -- UniXNU counts input devices by looking
  // for SimpleTextIn handles that also carry gEfiDevicePathProtocolGuid, and
  // ConSplitter only treats a handle as a physical console device when the
  // platform's console variables can name it.
  //
  ZeroMem (&mDevicePath, sizeof (mDevicePath));
  mDevicePath.Vendor.Header.Type    = HARDWARE_DEVICE_PATH;
  mDevicePath.Vendor.Header.SubType = HW_VENDOR_DP;
  mDevicePath.Vendor.Header.Length[0] = (UINT8)sizeof (VENDOR_DEVICE_PATH);
  mDevicePath.Vendor.Header.Length[1] = 0;
  CopyGuid (&mDevicePath.Vendor.Guid, &mNioKeyVendorGuid);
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

  DEBUG ((DEBUG_ERROR, "NIOKEY: assist key published as SimpleTextIn\n"));
  return EFI_SUCCESS;
}
