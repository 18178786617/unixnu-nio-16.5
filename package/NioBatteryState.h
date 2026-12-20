/* SPDX-License-Identifier: BSD-2-Clause-Patent */
// Structured sample shared by the read-only SPMI observer and the system
// IOPMPowerSource publisher. `valid` is a seqlock flag: 0 while a sample is
// being written, 1 when every field is consistent.
#ifndef NIO_BATTERY_STATE_H
#define NIO_BATTERY_STATE_H
#include <stdint.h>

struct nio_battery_sample {
    uint32_t valid;
    uint32_t percent;
    int32_t  voltage_mv;
    int32_t  current_ma;
    uint32_t stage;
    uint32_t charging;
    uint32_t external;
    uint32_t present;
    uint32_t full;
    uint32_t design_mah;
};

extern "C" {
extern struct nio_battery_sample native_battery_sample;
extern void nio_battery_observe(void);
extern void nio_battery_publish_power_source(void);
}
#endif
