/* SPDX-License-Identifier: BSD-2-Clause-Patent */
// Publish the NIO PM8150B fuel gauge as a real IOPMPowerSource so SpringBoard's
// status-bar battery icon has a system power source to read. The SPMI sample
// itself stays read-only (NioBatteryObserve.cpp); this file only publishes the
// already-verified values through Apple's documented power-source API, exactly
// as the J716F reference J716fBattery.cpp does. No SPMI writes, no bootarg.

#include <IOKit/IOLib.h>
#include <IOKit/IOService.h>
#include <IOKit/pwr_mgt/IOPMPrivate.h>
#include <IOKit/pwr_mgt/IOPMPowerSource.h>
#include <IOKit/pwr_mgt/RootDomain.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSSymbol.h>
#include <mach/kmod.h>
#include <stdint.h>

#include "NioBatteryState.h"

extern "C" kmod_info_t g_kernel_kmod_info;
extern "C" void nio_battery_power_static_init(void) __asm__("__GLOBAL__sub_I_NioBatteryPowerSource.cpp");

extern "C" {
volatile uint32_t native_battery_ps_published = 0;
volatile uint32_t native_battery_ps_match = 0;
volatile int native_battery_ps_error = 0;
}

namespace {

class NioBatteryPowerSource : public IOPMPowerSource {
    OSDeclareDefaultStructors(NioBatteryPowerSource)
    const OSSymbol *fFullyCharged = nullptr;
    const OSSymbol *fDesignCapacity = nullptr;
    const OSSymbol *fTransport = nullptr;
    const OSSymbol *fType = nullptr;
    bool fHasExternal = false;
    bool fExternal = false;

    void setNumber(const OSSymbol *key, long long value) {
        OSNumber *number = OSNumber::withNumber(static_cast<unsigned long long>(value), 32);
        if (!number) return;
        setPSProperty(key, number);
        number->release();
    }

public:
    bool start(IOService *provider) override {
        if (!IOPMPowerSource::start(provider)) return false;
        fFullyCharged   = OSSymbol::withCString("FullyCharged");
        fDesignCapacity = OSSymbol::withCString("DesignCapacity");
        fTransport      = OSSymbol::withCString("Internal");
        fType           = OSSymbol::withCString("InternalBattery");
        return fFullyCharged && fDesignCapacity && fTransport && fType;
    }

    void stop(IOService *provider) override {
        OSSafeReleaseNULL(fFullyCharged);
        OSSafeReleaseNULL(fDesignCapacity);
        OSSafeReleaseNULL(fTransport);
        OSSafeReleaseNULL(fType);
        IOPMPowerSource::stop(provider);
    }

    void update(const struct nio_battery_sample &s) {
        setBatteryInstalled(s.present != 0u);
        setExternalConnected(s.external != 0u);
        setExternalChargeCapable(s.external != 0u);
        setIsCharging(s.charging != 0u);
        setCurrentCapacity(s.percent);
        setMaxCapacity(100u);
        setVoltage(s.voltage_mv > 0 ? static_cast<unsigned>(s.voltage_mv) : 0u);
        setAmperage(s.current_ma);
        setAtWarnLevel(s.percent <= 20u);
        setAtCriticalLevel(s.percent <= 5u);
        // -1 is IOPMPowerSource's "time unknown" value.
        int minutes = -1;
        const int mag = s.current_ma < 0 ? -s.current_ma : s.current_ma;
        if (s.present && mag > 20 && s.design_mah) {
            const long long cap = (s.charging ? (100LL - s.percent) : s.percent) * s.design_mah / 100LL;
            const long long est = cap * 60LL / mag;
            if (est > 0 && est < 0x7fffLL) minutes = static_cast<int>(est);
        }
        setTimeRemaining(minutes);
        setNumber(fFullyCharged, s.full ? 1 : 0);
        setNumber(fDesignCapacity, s.design_mah);
        setPSProperty(fTransport, const_cast<OSSymbol *>(fTransport));
        setPSProperty(fType, const_cast<OSSymbol *>(fType));
        updateStatus();
        if (!native_battery_ps_published) native_battery_ps_published = 1u;
        if (!fHasExternal || fExternal != (s.external != 0u)) {
            if (IOPMrootDomain *domain = IOService::getPMRootDomain()) {
                domain->receivePowerNotification(kIOPMSetACAdaptorConnected |
                                                 (s.external ? kIOPMSetValue : 0u));
            }
            fHasExternal = true;
            fExternal = s.external != 0u;
        }
    }
};

OSDefineMetaClassAndStructors(NioBatteryPowerSource, IOPMPowerSource)

NioBatteryPowerSource *gPowerSource = nullptr;

int loadClass() {
    static int state = 0;
    if (state) return state > 0 ? 0 : state;
    void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if (!handle) {
        state = -1;
        return state;
    }
    nio_battery_power_static_init();
    state = OSMetaClass::postModLoad(handle) ? -2 : 1;
    return state > 0 ? 0 : state;
}

unsigned verifyMatch(NioBatteryPowerSource *source) {
    OSDictionary *matching = IOService::serviceMatching("IOPMPowerSource");
    IOService *found = matching ? IOService::copyMatchingService(matching) : nullptr;
    const unsigned result = found == source ? 1u : (found ? 2u : 0u);
    if (found) found->release();
    OSSafeReleaseNULL(matching);
    return result;
}

bool attachPowerSource(struct nio_battery_sample &sample) {
    if (loadClass()) return false;
    NioBatteryPowerSource *source = new NioBatteryPowerSource;
    if (!source || !source->init()) {
        OSSafeReleaseNULL(source);
        return false;
    }
    IOService *domain = IOService::getPMRootDomain();
    if (!domain || !source->attach(domain) || !source->start(domain)) {
        source->release();
        return false;
    }
    source->setName("NioBatteryPowerSource");
    source->update(sample);
    source->registerService(kIOServiceSynchronous);
    source->retain();
    gPowerSource = source;
    native_battery_ps_match = verifyMatch(source);
    return true;
}

}  // namespace

// Called from the USB worker immediately after nio_battery_observe(). Attaches
// once, then refreshes the existing service on every later sample.
extern "C" void nio_battery_publish_power_source(void) {
    struct nio_battery_sample sample = {};
    if (!__atomic_load_n(&native_battery_sample.valid, __ATOMIC_ACQUIRE)) return;
    sample = native_battery_sample;
    if (!__atomic_load_n(&native_battery_sample.valid, __ATOMIC_ACQUIRE)) return;
    if (!gPowerSource && !attachPowerSource(sample)) {
        native_battery_ps_error = -1;
        return;
    }
    if (gPowerSource) {
        gPowerSource->update(sample);
        native_battery_ps_error = 0;
    }
}
