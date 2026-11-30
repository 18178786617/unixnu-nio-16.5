// SPDX-License-Identifier: BSD-2-Clause-Patent
#pragma once
#include <stdint.h>
// One validated physical sensor frame, never populated by USB test coordinates.
struct NioTouchSnapshot {
  uint32_t sequence,count,max_x,max_y;
  struct Contact {uint32_t id,x,y;} contacts[10];
};
static_assert(sizeof(NioTouchSnapshot)==136,"NIO physical frame contract");
extern "C" int nio_nvt_copy_touch(NioTouchSnapshot *out);
