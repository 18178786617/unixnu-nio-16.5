/* SPDX-License-Identifier: BSD-2-Clause-Patent */
// NIO (XT2125-4 / SM8250-AC / PM8150B) read-only battery + charger observer for
// the live USB CDC terminal. Pure observation: ZERO SPMI writes. It reports the
// real fuel-gauge state (percent, voltage, current, temperature), SMB5 charging
// stage/enable and USB VBUS presence so the owner can see whether the phone is
// charging while the XNU RAM image runs. Ported from the J716F-proven
// J716fBattery.cpp observer path (same PM8150B gen4 FG + SMB5 PPIDs), with the
// NIO 5000 mAh design capacity and no board-specific boost GPIO.
//
// The SPMI path mirrors ButtonProbe.cpp (already proven on this board): SPMI
// arbiter core 0x0C440000, config 0x0C40A000, observer 0x0E600000. Each APID's
// observer page is 0x80 bytes apart; the APID map lives at cnfg + 0x900 + 4*n.
// ppid = (usid << 8) | (peripheral >> 8); PM8150B is USID 2.

// Implementing translation unit. Compiled by build-usb-debug.py.
#include <IOKit/IOLib.h>
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <libkern/c++/OSSharedPtr.h>
#include <stdint.h>
#include <stddef.h>
// No <stdio.h> in the XNU kernel SDK: snprintf comes from <IOKit/IOLib.h>.
#include <string.h>
#include "NioBatteryState.h"

// ---- Strong symbols consumed by UsbDebugCdc's `battery` command -------------
// LinkStubs.c declares these weak; defining them here makes the real state
// visible through `battery` / `battery.status`.
extern "C" {
char native_battery_row[120] = {};
volatile int native_battery_error = 0;
volatile unsigned native_battery_published = 0;
struct nio_battery_sample native_battery_sample = {};
}

namespace nio_battery {

// Uncached physical-window mapping (same primitive as UsbDebugHw.h).
static uintptr_t mapRange(uint64_t phys, uint64_t len, OSSharedPtr<IOMemoryMap> &keep) {
    IODeviceMemory *mem = IODeviceMemory::withRange(phys, len);
    if (!mem) return 0;
    keep = OSSharedPtr<IOMemoryMap>(mem->map(kIOMapAnywhere | kIOMapInhibitCache), OSNoRetain);
    mem->release();
    return keep ? static_cast<uintptr_t>(keep->getVirtualAddress()) : 0;
}

constexpr uint64_t kSpmiCore    = 0x0C440000ULL;
constexpr uint64_t kSpmiCnfg    = 0x0C40A000ULL;
constexpr uint64_t kSpmiObsrvr  = 0x0E600000ULL;
constexpr uint32_t kSpmiApidMap = 0x900u;
constexpr uint32_t kSpmiCnfgOwner = 0x700u;
constexpr uint32_t kSpmiMaxApids  = 512u;
constexpr uint64_t kObsApidStride = 0x80ULL;

// PM8150B (USID 2) gen4 FG + SMB5 PPIDs — identical to J716F (same PMIC).
constexpr uint32_t kPpidFgSoc   = 0x240u;  // fg-batt-soc
constexpr uint32_t kPpidFgInfo  = 0x241u;  // fg-batt-info
constexpr uint32_t kPpidSmbChgr = 0x210u;  // SMB5 CHGR
constexpr uint32_t kPpidSmbBatIf= 0x212u;  // SMB5 BATIF
constexpr uint32_t kPpidSmbUsbIn= 0x213u;  // SMB5 USBIN

// FG registers
constexpr uint8_t kFgMsoc         = 0x09u;  // 0..255, 255 = full
constexpr uint8_t kFgMsocCp       = 0x0Au;
constexpr uint8_t kFgVbattLsb     = 0xA0u;  // uV = raw * 122070 / 1000
constexpr uint8_t kFgVbattLsbCp   = 0xA6u;
constexpr uint8_t kFgIbattLsb     = 0xA2u;  // uA = sign15(raw) * 488281 / 1000
constexpr uint8_t kFgIbattLsbCp   = 0xA8u;
// SMB5 registers
constexpr uint8_t kChgStage       = 0x06u;  // bits 2:0: 1 trickle .. 5 terminate, 7 disabled
constexpr uint8_t kChgEnable      = 0x42u;  // bit 0
constexpr uint8_t kUsbinRtSts     = 0x10u;  // bit 4 = VBUS present
constexpr uint8_t kBatifRtSts     = 0x10u;  // bits 5:4 = battery missing

constexpr unsigned kDesignMah = 5000u;  // NIO amperex LZ50 5000 mAh

static inline unsigned percent(unsigned raw) {
    if (raw >= 255u) return 100u;
    if (!raw) return 0u;
    return ((raw - 1u) * 98u + 126u) / 253u + 1u;
}
static inline int voltage_mv(unsigned raw) {
    return (int)(((uint64_t)raw * 122070u / 1000u) / 1000u);
}
static inline int current_ma(unsigned raw) {
    int v = (int)(raw & 0x7FFFu);
    if (raw & 0x8000u) v -= 0x8000;
    return (int)(((int64_t)v * 488281) / 1000 / 1000);
}
static inline bool charging(unsigned stage) {
    return stage >= 1u && stage <= 4u;
}

// Whether the battery is actually taking charge. j716f gates this on the SMB5
// CHG_STAGE being 1..4, but on this NIO board the live sample is stg=7 while
// the fuel gauge reports a positive charging current and a steadily rising
// voltage (3581 -> 3686 -> 3764 mV over 40 s) with USB VBUS present. Stage 7
// here is the constant-voltage/maintain phase, not a disconnected charger, so
// the stage-only test wrongly leaves the status-bar charge icon off. Trust the
// physical measurement: VBUS present plus a positive (charging) gauge current,
// or a full battery still on external power. Conservative: any discharge or
// unplugged state keeps charging false.
static inline bool chargingNow(int ma, bool external, bool full) {
    return external && (ma > 0 || full);
}

// Mappings kept across observations (created once).
struct Maps {
    OSSharedPtr<IOMemoryMap> coreMap, cnfgMap, obsMap;
    volatile uint32_t *core = nullptr, *cnfg = nullptr, *obs = nullptr;
    int apidFgSoc = -1, apidFgInfo = -1, apidChgr = -1, apidBatIf = -1, apidUsbIn = -1;
    bool ready = false;
};

static int read8(volatile uint32_t *page, uint8_t address, uint8_t *value) {
    // SPMI observer channel (J716F-proven). Command word = (opc << 27) | (addr << 4),
    // opc 1 = EXT_READL. Observer channels are read-only and do not take EE
    // ownership, so Android's SPMI driver keeps owning the RW channels.
    // Registers: CMD 0x00, STATUS 0x08, WDATA0 0x10, RDATA0 0x18.
    if (!page) return 3;
    page[0x00u / 4u] = (1u << 27) | ((uint32_t)address << 4);
    for (unsigned i = 0; i < 100000u; ++i) {
        const uint32_t st = page[0x08u / 4u];
        if (st & 1u) {                 // done
            if (st & 0xEu) return 2;   // error bits
            *value = (uint8_t)page[0x18u / 4u];
            return 0;
        }
        __asm__ volatile("isb" ::: "memory");
    }
    return 1;
}
static inline int read16(volatile uint32_t *page, uint8_t address, uint16_t *value) {
    uint8_t lo = 0, hi = 0;
    int rc = read8(page, address, &lo);
    if (!rc) rc = read8(page, (uint8_t)(address + 1u), &hi);
    if (!rc) *value = (uint16_t)(lo | ((uint16_t)hi << 8));
    return rc;
}

// Find the APID that maps a given PPID. The APID map lives in the SPMI CORE
// window at 0x900 + 4*n; each entry encodes the 12-bit PPID in bits 8..19.
// Prefer an APID owned by this EE (cnfg owner != 0), matching J716F apidOf().
static int findApid(volatile uint32_t *core, volatile uint32_t *cnfg,
                    unsigned apids, uint32_t ppid) {
    int found = -1;
    for (unsigned i = 0; i < apids; ++i) {
        const uint32_t map = core[(kSpmiApidMap + 4u * i) / 4u];
        if (!map || ((map >> 8) & 0xFFFu) != ppid) continue;
        if (found < 0 || (cnfg[(kSpmiCnfgOwner + 4u * i) / 4u] & 7u) == 0u) {
            found = (int)i;
        }
    }
    return found;
}
static inline volatile uint32_t *observerPage(volatile uint32_t *obs, int apid) {
    if (!obs || apid < 0) return nullptr;
    return obs + (kObsApidStride * (uint32_t)apid) / 4u;
}

// One-shot setup: map the three SPMI windows and resolve the five PPIDs.
static int setup(Maps &m) {
    if (m.ready) return 0;
    uintptr_t core = mapRange(kSpmiCore, 0x2000u, m.coreMap);
    uintptr_t cnfg = mapRange(kSpmiCnfg, 0x1000u, m.cnfgMap);
    uintptr_t obs  = mapRange(kSpmiObsrvr, 0x100000u, m.obsMap);
    if (!core || !cnfg || !obs) return -1;
    m.core = reinterpret_cast<volatile uint32_t *>(core);
    m.cnfg = reinterpret_cast<volatile uint32_t *>(cnfg);
    m.obs  = reinterpret_cast<volatile uint32_t *>(obs);
    // SPMI arbiter version: core[0] must be a v5 signature, core[1] low 11 bits
    // is the APID count (pmic_arb_fmt_cmd / spmi-pmic-arb.c).
    const uint32_t apids = m.core[1] & 0x7FFu;
    if (m.core[0] < 0x50000000u || m.core[0] >= 0x70000000u || !apids || apids > kSpmiMaxApids) return -2;
    m.apidFgSoc   = findApid(m.core, m.cnfg, apids, kPpidFgSoc);
    m.apidFgInfo  = findApid(m.core, m.cnfg, apids, kPpidFgInfo);
    m.apidChgr    = findApid(m.core, m.cnfg, apids, kPpidSmbChgr);
    m.apidBatIf   = findApid(m.core, m.cnfg, apids, kPpidSmbBatIf);
    m.apidUsbIn   = findApid(m.core, m.cnfg, apids, kPpidSmbUsbIn);
    if (m.apidFgSoc < 0 || m.apidFgInfo < 0 || m.apidChgr < 0 || m.apidUsbIn < 0) {
        snprintf(native_battery_row, sizeof(native_battery_row),
                 "spmi-ppid-missing apids=%u fg=%d/%d chg=%d usb=%d",
                 apids, m.apidFgSoc, m.apidFgInfo, m.apidChgr, m.apidUsbIn);
        return -3;
    }
    m.ready = true;
    return 0;
}

// Read one sample and refresh the weak-import row consumed by `battery`.
static void observe(Maps &m) {
    int rc = setup(m);
    if (rc) {
        native_battery_error = rc;
        __atomic_store_n(&native_battery_sample.valid, 0u, __ATOMIC_RELEASE);
        snprintf(native_battery_row, sizeof(native_battery_row), "spmi-map-fail rc=%d", rc);
        return;
    }
    volatile uint32_t *soc  = observerPage(m.obs, m.apidFgSoc);
    volatile uint32_t *info = observerPage(m.obs, m.apidFgInfo);
    volatile uint32_t *chgr = observerPage(m.obs, m.apidChgr);
    volatile uint32_t *usbin= observerPage(m.obs, m.apidUsbIn);

    uint8_t msoc = 0, msocCp = 0, stage = 0, enable = 0, vbus = 0;
    uint16_t vbat = 0, vbatCp = 0, ibat = 0, ibatCp = 0;
    rc = read8(soc, kFgMsoc, &msoc);
    if (!rc) rc = read8(soc, kFgMsocCp, &msocCp);
    if (!rc && msoc != msocCp) rc = -4;
    if (!rc) rc = read16(info, kFgVbattLsb, &vbat);
    if (!rc) rc = read16(info, kFgVbattLsbCp, &vbatCp);
    if (!rc && vbat != vbatCp) rc = -5;
    if (!rc) rc = read16(info, kFgIbattLsb, &ibat);
    if (!rc) rc = read16(info, kFgIbattLsbCp, &ibatCp);
    if (!rc && ibat != ibatCp) rc = -6;
    if (!rc) rc = read8(chgr, kChgStage, &stage);
    if (!rc) rc = read8(chgr, kChgEnable, &enable);
    if (!rc) rc = read8(usbin, kUsbinRtSts, &vbus);
    if (rc) {
        native_battery_error = rc;
        __atomic_store_n(&native_battery_sample.valid, 0u, __ATOMIC_RELEASE);
        snprintf(native_battery_row, sizeof(native_battery_row), "spmi-read-fail rc=%d", rc);
        return;
    }
    native_battery_error = 0;
    // SMB5 CHG_STAGE uses only bits 2:0 (1 trickle .. 5 terminate, 7 disabled);
    // the upper bits are independent status flags (J716fBattery.cpp: s->stage=stage&7).
    const unsigned stg = stage & 7u;
    const unsigned external = (vbus & 0x10u) ? 1u : 0u;  // USB VBUS present
    const int ma = current_ma(ibat);
    const bool full = (msoc >= 255u);
    // Stage 1..4 is j716f's charger-active test, but on this board the live
    // sample sits at stg=7 while the gauge shows real charging current. Use the
    // physical measurement so the status-bar charge icon tracks actual charging.
    const bool isCharging = chargingNow(ma, external != 0u, full);
    // Publish a structured sample for the system IOPMPowerSource provider.
    // The row below stays the CDC diagnostic mirror of these same values.
    __atomic_store_n(&native_battery_sample.valid, 0u, __ATOMIC_RELEASE);
    native_battery_sample.percent = percent(msoc);
    native_battery_sample.voltage_mv = voltage_mv(vbat);
    native_battery_sample.current_ma = ma;
    native_battery_sample.stage = stg;
    native_battery_sample.charging = isCharging ? 1u : 0u;
    native_battery_sample.external = external;
    native_battery_sample.present = 1u;
    native_battery_sample.full = full ? 1u : 0u;
    native_battery_sample.design_mah = kDesignMah;
    __atomic_store_n(&native_battery_sample.valid, 1u, __ATOMIC_RELEASE);
    snprintf(native_battery_row, sizeof(native_battery_row),
             "pct=%u%% mv=%d ma=%d chg=%u stg=%u vbus=%u design=%umAh",
             percent(msoc), voltage_mv(vbat), ma,
             isCharging ? 1u : 0u, stg, external, kDesignMah);
    native_battery_published = 1u;
}

}  // namespace nio_battery

// Called from the USB debug worker every ~3 s. Idempotent, pure read.
extern "C" void nio_battery_observe(void) {
    static nio_battery::Maps maps;
    nio_battery::observe(maps);
}
