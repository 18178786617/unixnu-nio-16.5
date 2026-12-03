// SPDX-License-Identifier: BSD-2-Clause-Patent
// Kernel-only A650 BO/IB/fence harness against the original8796 IOKit classes.
// No user process, Metal discovery, selector tunnel or alternate admission path.
#include <IOKit/IOService.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOUserClient.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOLib.h>
#include <kern/task.h>
#include "NativeAdrenoUserClient.h"

extern "C" {
volatile uint32_t native_adreno_close_step[8];
void native_adreno_close_step_set(uint32_t step) {native_adreno_close_step[0]=step;}
}
namespace {
struct Hardware {
    NativeAdrenoVm *vm=nullptr;
    NativeAdrenoSubmit *submit=nullptr;
    NativeAdrenoRing *ring=nullptr;
    const NativeAdrenoRingClock *clock=nullptr;
    const NativeAdrenoTimer *timer=nullptr;
    const NativeAdrenoAbiDeviceInfo *info=nullptr;
    IOLock *lock=nullptr;
    IOService *service=nullptr;
    uint32_t input=0,output=0,opens=0,closes=0;
    bool live=false;
} hw;
}
class NioGpuHardwareClient : public IOUserClient {
    OSDeclareDefaultStructors(NioGpuHardwareClient)
    NativeAdrenoUserClient *core=nullptr;
    bool live=false;
    IOMemoryDescriptor *views[2]{};
    uint32_t tokens[2]{};
    void releaseViews() {
        for(unsigned i=0;i<2;++i)if(views[i]) {views[i]->release();views[i]=nullptr;tokens[i]=0;}
    }
public:
    IOReturn mount() {
        core=new NativeAdrenoUserClient;
        if(!core)return kIOReturnNoMemory;
        IOLockLock(hw.lock);
        IOReturn rc=hw.live?kIOReturnBusy:core->open(NativeAdrenoAbiVersion,hw.vm,hw.submit,hw.ring,hw.input,hw.output);
        const bool opened=!rc;
        if(!rc && hw.timer)rc=core->attachTimer(hw.timer);
        if(!rc && hw.info)rc=core->attachDeviceInfo(hw.info);
        if(!rc) {hw.live=true;live=true;++hw.opens;}
        else if(opened && core->close()!=kIOReturnSuccess) {
            // Failed teardown owns its core until the next RAM boot.
            hw.live=true;live=true;
        }
        IOLockUnlock(hw.lock);
        return rc;
    }
    IOReturn externalMethod(uint32_t selector,IOExternalMethodArguments *a,
        IOExternalMethodDispatch *,OSObject *,void *) override {
        if(!a || a->version!=kIOExternalMethodArgumentsCurrentVersion || a->selector!=selector ||
           a->asyncWakePort || a->asyncReferenceCount || a->scalarInputCount || a->scalarOutputCount ||
           a->structureInputDescriptor || a->structureOutputDescriptor)return kIOReturnBadArgument;
        if(selector==NativeAdrenoMethodBoImport)return kIOReturnUnsupported;
        IOLockLock(hw.lock);
        IOReturn rc=live?core->dispatch(selector,a->structureInput,a->structureInputSize,
            a->structureOutput,a->structureOutputSize,hw.clock):kIOReturnNotReady;
        IOLockUnlock(hw.lock);
        return rc;
    }
    IOReturn clientMemoryForType(UInt32 type,IOOptionBits *options,IOMemoryDescriptor **memory) override {
        if(memory)*memory=nullptr;
        if(!type || !memory || !options)return kIOReturnBadArgument;
        IOLockLock(hw.lock);
        NativeAdrenoMemory *backing=live?core->memoryForToken(type):nullptr;
        if(!backing) {IOLockUnlock(hw.lock);return kIOReturnNotFound;}
        unsigned slot=2;
        for(unsigned i=0;i<2;++i)if(tokens[i]==type) {slot=i;break;}
        if(slot==2)for(unsigned i=0;i<2;++i)if(!views[i]) {slot=i;break;}
        if(slot==2) {IOLockUnlock(hw.lock);return kIOReturnNoResources;}
        IOOptionBits cache=backing->system()?0:kIOMapInhibitCache;
        if(!views[slot]) {
            if(backing->system() && backing->descriptor()) {
                views[slot]=backing->descriptor();views[slot]->retain();
            } else {
                const size_t count=backing->spanCount();
                if(!count || count>0xffffffffu) {IOLockUnlock(hw.lock);return kIOReturnBadArgument;}
                IOAddressRange *ranges=IONewData(IOAddressRange,count);
                if(!ranges) {IOLockUnlock(hw.lock);return kIOReturnNoMemory;}
                for(size_t i=0;i<count;++i)ranges[i]={backing->spans()[i].physical,backing->spans()[i].bytes};
                views[slot]=IOMemoryDescriptor::withAddressRanges(ranges,(UInt32)count,
                    static_cast<IOOptionBits>(kIODirectionInOut)|static_cast<IOOptionBits>(kIOMemoryTypePhysical64),nullptr);
                IODeleteData(ranges,IOAddressRange,count);
            }
            if(!views[slot]) {IOLockUnlock(hw.lock);return kIOReturnNoMemory;}
            tokens[slot]=type;
        }
        views[slot]->retain();*memory=views[slot];*options=kIOMapAnywhere|cache;
        IOLockUnlock(hw.lock);
        return kIOReturnSuccess;
    }
    IOReturn clientClose() override {
        IOLockLock(hw.lock);
        IOReturn rc=kIOReturnNotReady;
        if(live) {
            // The board has already released its CPU maps. Drop the cached
            // descriptor references before the real core retires/free its BOs.
            releaseViews();
            rc=core->releaseAll(hw.clock,2000000);
            if(!rc) {live=false;hw.live=false;++hw.closes;}
        }
        IOLockUnlock(hw.lock);
        if(!rc)terminate();
        return rc;
    }
    void free() override {
        // A failed fence/teardown keeps the core and DMA backing quarantined.
        if(!live) {releaseViews();if(core) {delete core;core=nullptr;}}
        IOUserClient::free();
    }
};
OSDefineMetaClassAndStructors(NioGpuHardwareClient,IOUserClient)
class NioGpuHardwareService : public IOService {
    OSDeclareDefaultStructors(NioGpuHardwareService)
public:
    IOReturn newUserClient(task_t task,void *security,UInt32 type,OSDictionary *properties,IOUserClient **out) override {
        if(!out)return kIOReturnBadArgument;
        *out=nullptr;
        if(task!=kernel_task || type!=0x4147)return kIOReturnNotPermitted;
        if(hw.live)return kIOReturnBusy;
        NioGpuHardwareClient *client=new NioGpuHardwareClient;
        if(!client)return kIOReturnNoMemory;
        if(!client->initWithTask(task,security,type,properties)) {client->release();return kIOReturnNoResources;}
        if(!client->attach(this)) {client->release();return kIOReturnError;}
        if(!client->start(this)) {client->detach(this);client->release();return kIOReturnError;}
        const IOReturn status=client->mount();
        if(status) {
            client->stop(this);client->detach(this);client->release();return status;
        }
        *out=client;return kIOReturnSuccess;
    }
};
OSDefineMetaClassAndStructors(NioGpuHardwareService,IOService)
extern "C" IOReturn native_adreno_publish(NativeAdrenoVm *vm,NativeAdrenoSubmit *submit,NativeAdrenoRing *ring,
    const NativeAdrenoRingClock *clock,const NativeAdrenoTimer *timer,const NativeAdrenoAbiDeviceInfo *info,
    uint32_t input,uint32_t output) {
    if(hw.service || !vm || !submit || !ring || !clock || !clock->now_us || !info)return kIOReturnBadArgument;
    hw.lock=IOLockAlloc();
    if(!hw.lock)return kIOReturnNoMemory;
    NioGpuHardwareService *service=new NioGpuHardwareService;
    if(!service || !service->init()) {if(service)service->release();IOLockFree(hw.lock);hw.lock=nullptr;return kIOReturnNoMemory;}
    if(!service->attach(IOService::getPlatform())) {service->release();IOLockFree(hw.lock);hw.lock=nullptr;return kIOReturnError;}
    hw.vm=vm;hw.submit=submit;hw.ring=ring;hw.clock=clock;hw.timer=timer;hw.info=info;hw.input=input;hw.output=output;
    hw.service=service;
    service->setName("NioA650HardwareTest");
    service->setProperty("NioKernelHardwareTestOnly",true);
    service->registerService();
    return kIOReturnSuccess;
}
extern "C" uint32_t native_adreno_publish_stats(uint32_t *closed) {if(closed)*closed=hw.closes;return hw.opens;}
extern "C" IOService *native_adreno_published_service() {return hw.service;}
