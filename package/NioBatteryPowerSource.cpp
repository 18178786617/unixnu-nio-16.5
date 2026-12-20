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
#include <kern/thread.h>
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
        return fFullyCharged && fDesignCapacity;
    }

    void stop(IOService *provider) override {
        OSSafeReleaseNULL(fFullyCharged);
        OSSafeReleaseNULL(fDesignCapacity);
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
        // Do NOT call setPSProperty(fTransport/fType) or
        // receivePowerNotification(kIOPMSetACAdaptorConnected) here. J716F does
        // both from a dedicated kernel_thread with a fully initialised PM root
        // domain; this port publishes from the USB worker thread. run198 proved
        // those two calls walk the PM root-domain power-source array from the
        // wrong context and panic (hardware_reset). The status-bar battery icon
        // reads the IOPMPowerSource properties set above, not the AC notification,
        // so publishing the properties alone is sufficient and safe.
        updateStatus();
        if (!native_battery_ps_published) native_battery_ps_published = 1u;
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
    // Do NOT call nio_battery_power_static_init() here. This file lives in the
    // USB debug kmod, which (unlike the display/HID kmods) does NOT strip the
    // __GLOBAL__sub_I_ reference out of __DATA,__mod_init_func. The kernel
    // therefore already runs __GLOBAL__sub_I_NioBatteryPowerSource.cpp once at
    // kmod load, constructing gMetaClass and linking its superclass. Calling
    // it a second time here re-runs the OSMetaClass constructor on an already
    // registered gMetaClass, corrupting the superclass chain; run198/run199
    // both panicked in OSMetaClass::instanceConstructed() jumping into
    // _sysctl_bootobjectspath.kAsciiHexChars data (PC 0xfffffff0070fc044,
    // LR 0xfffffff007cc424c) with identical registers. j716f can call its
    // static_init explicitly because its build script strips mod_init_func.
    // preModLoad/postModLoad only register the (already constructed) class and
    // are safe to run here, matching the HID/display kmods.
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

// The publisher runs on a dedicated kernel thread, exactly like J716F's
// batteryThread. run198 proved that attaching/publishing an IOPMPowerSource
// directly from the USB worker thread panics the PM root-domain power-source
// walk (hardware_reset). The observer keeps filling native_battery_sample; this
// thread is the only place that touches the IOService.
static void batteryPublishThread(void *, wait_result_t) {
    bool publishFailLogged = false;
    for (;;) {
        struct nio_battery_sample sample = {};
        if (__atomic_load_n(&native_battery_sample.valid, __ATOMIC_ACQUIRE)) {
            sample = native_battery_sample;
            if (!__atomic_load_n(&native_battery_sample.valid, __ATOMIC_ACQUIRE)) {
                IOSleep(500);
                continue;
            }
        }
        if (!gPowerSource) {
            if (sample.present && !attachPowerSource(sample)) {
                native_battery_ps_error = -1;
                if (!publishFailLogged) publishFailLogged = true;
            }
        } else if (sample.present) {
            gPowerSource->update(sample);
            native_battery_ps_error = 0;
        }
        IOSleep(1000);
    }
}

// Called once from the USB worker after the first battery observation. It only
// starts the dedicated thread; all IOPMPowerSource work happens there.
extern "C" void nio_battery_publish_power_source(void) {
    static int started = 0;
    if (__atomic_exchange_n(&started, 1, __ATOMIC_ACQ_REL)) return;
    thread_t thread = nullptr;
    if (kernel_thread_start(batteryPublishThread, nullptr, &thread) == KERN_SUCCESS && thread) {
        thread_deallocate(thread);
        native_battery_ps_error = 0;
    } else {
        native_battery_ps_error = -2;
    }
}
