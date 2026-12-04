// SPDX-License-Identifier: BSD-2-Clause-Patent
// A650 BO/IB/fence harness against original8796 IOKit. R118 proved the
// separate accelerator's real Metal plugin discovery/open. Its next-stage
// user client shares this tested backend through normal, fixed-size methods.
#include <IOKit/IOService.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOUserClient.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOLib.h>
#include <kern/task.h>
#include "NativeAdrenoUserClient.h"
#include "NativeAdrenoGpuContext.h"

extern "C" {
volatile uint32_t native_adreno_close_step[8];
void native_adreno_close_step_set(uint32_t step) {native_adreno_close_step[0]=step;}
extern unsigned nio_accel_uc_accepted, nio_accel_uc_closed, nio_accel_uc_methods;
extern unsigned nio_accel_uc_last_selector, nio_accel_uc_last_status, nio_accel_uc_first_error;
extern unsigned nio_accel_uc_calls[17], nio_accel_uc_errors[17];
extern char nio_accel_uc_report[65], nio_accel_uc_opener[17];
void proc_selfname(char *, int);
volatile uint64_t nio_gpu_observed_faults;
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
    NativeAdrenoGpuContext *context=nullptr;
    NativeAdrenoStatus status;
    uint64_t recordedFaults=0;
    bool poisonedRecorded=false;
    uint32_t input=0,output=0,opens=0,closes=0,next_client=1;
    IOReturn switching=kIOReturnNotReady;
    // Only the kernel self-test owns the shared bring-up VM. User clients get
    // the pinned driver's real process VM and a disjoint queue range.
    bool live=false;
} hw;
}
class NioGpuHardwareClient : public IOUserClient {
    OSDeclareDefaultStructors(NioGpuHardwareClient)
    NativeAdrenoUserClient *core=nullptr;
    NativeAdrenoProcessVm *space=nullptr;
    NativeAdrenoAbiDeviceInfo clientInfo{};
    IOLock *gate=nullptr;
    struct CallGuard {
        IOLock *lock;
        explicit CallGuard(IOLock *value):lock(value) {IOLockLock(lock);}
        ~CallGuard() {IOLockUnlock(lock);}
    };
    bool live=false, frontend=false;
    task_t owner=nullptr;
    IOReturn note(uint32_t selector, IOReturn status) {
        if(frontend) {
            nio_accel_uc_last_selector=selector;
            nio_accel_uc_last_status=static_cast<unsigned>(status);
            if(selector<17) {
                ++nio_accel_uc_calls[selector];
                if(status)++nio_accel_uc_errors[selector];
            }
            if(status && !nio_accel_uc_first_error)
                nio_accel_uc_first_error=static_cast<unsigned>(status);
        }
        return status;
    }
    struct View {uint32_t token;IOMemoryDescriptor *descriptor;};
    View *views=nullptr;
    size_t viewCount=0,viewCapacity=0;
    bool reserveView() {
        if(viewCount<viewCapacity)return true;
        const size_t capacity=viewCapacity?viewCapacity*2:8;
        if(capacity<viewCapacity || capacity>UINT32_MAX/sizeof(View))return false;
        View *made=IONewData(View,capacity);
        if(!made)return false;
        for(size_t i=0;i<capacity;++i)made[i]=i<viewCount?views[i]:View{};
        if(views)IODeleteData(views,View,viewCapacity);
        views=made;viewCapacity=capacity;return true;
    }
    // Revoke IOKit mappings before a BO's physical backing may be recycled.
    // No GPU or global lock is held while the original map is released.
    void releaseViews(uint32_t token=0) {
        for(size_t i=0;i<viewCount;) {
            if(token && views[i].token!=token) {++i;continue;}
            IOMemoryDescriptor *view=views[i].descriptor;
            views[i]=views[--viewCount];
            while(IOMemoryMap *mapping=removeMappingForDescriptor(view))mapping->release();
            view->release();
        }
    }
public:
    void bindFrontend(task_t task) {frontend=true;owner=task;}
    IOReturn mount() {
        gate=IOLockAlloc();
        if(!gate)return kIOReturnNoMemory;
        core=new NativeAdrenoUserClient;
        if(!core)return kIOReturnNoMemory;
        IOLockLock(hw.lock);
        IOReturn rc=frontend?hw.switching:hw.live?kIOReturnBusy:kIOReturnSuccess;
        uint64_t queueBase=0;
        if(frontend && !rc) {
            if(!hw.context || !hw.next_client || hw.input<=32 || hw.input>48)rc=kIOReturnNotReady;
            else rc=hw.context->createVm(&space);
            if(!rc) {
                queueBase=uint64_t(hw.next_client++)*NativeAdrenoQueueRange;
                clientInfo=*hw.info;
                clientInfo.va_start=GpuClientVaStart;
                clientInfo.va_size=(UINT64_C(1)<<hw.input)-GpuClientVaStart;
            }
        }
        NativeAdrenoVm *vm=frontend?(space?space->vm():nullptr):hw.vm;
        if(!rc)rc=core->open(NativeAdrenoAbiVersion,vm,hw.submit,hw.ring,hw.input,hw.output);
        const bool opened=!rc;
        if(!rc && frontend)rc=core->setScope(queueBase,clientInfo.va_start,clientInfo.va_size);
        if(!rc && hw.timer)rc=core->attachTimer(hw.timer);
        if(!rc && hw.info)rc=core->attachDeviceInfo(frontend?&clientInfo:hw.info);
        if(!rc)rc=core->attachStatus(&hw.status);
        if(!rc) {if(!frontend)hw.live=true;live=true;++hw.opens;}
        else {
            bool clean=!opened || core->close()==kIOReturnSuccess;
            if(clean && space) {
                const IOReturn released=hw.context->destroyVm(space);
                if(!released)space=nullptr;else clean=false;
            }
            if(!clean) {
                // A failed teardown keeps its core and page tables quarantined.
                if(!frontend)hw.live=true;
                live=true;
            }
        }
        IOLockUnlock(hw.lock);
        return rc;
    }
    IOReturn externalMethod(uint32_t selector,IOExternalMethodArguments *a,
        IOExternalMethodDispatch *,OSObject *,void *) override {
        if(frontend)++nio_accel_uc_methods;
        if(frontend && current_task()!=owner)return note(selector,kIOReturnNotPermitted);
        if(!gate)return note(selector,kIOReturnNotReady);
        CallGuard guard(gate);
        if(!a || a->version!=kIOExternalMethodArgumentsCurrentVersion || a->selector!=selector ||
           a->asyncWakePort || a->asyncReferenceCount || a->scalarInputCount || a->scalarOutputCount ||
           a->structureInputDescriptor || a->structureOutputDescriptor)return note(selector,kIOReturnBadArgument);
        if(selector==NativeAdrenoMethodBoImport) {
            // The original core has no task at its generic dispatch entry.
            // Only this same-task frontend may pin the caller's actual pages.
            if(!frontend)return note(selector,kIOReturnUnsupported);
            if(!a->structureInput || a->structureInputSize!=sizeof(NativeAdrenoAbiBoImport) ||
               !a->structureOutput || a->structureOutputSize!=sizeof(NativeAdrenoAbiBoAllocReply))
                return note(selector,kIOReturnBadArgument);
            NativeAdrenoAbiBoImport request{};
            NativeAdrenoAbiBoAllocReply reply{};
            memcpy(&request,a->structureInput,sizeof(request));
            if(!request.address || !request.bytes || ((request.address|request.bytes)&4095) ||
               request.address>UINT64_MAX-request.bytes || request.address>>63)
                return note(selector,kIOReturnBadArgument);
            IOLockLock(hw.lock);
            const IOReturn rc=live?core->importBo(&request,owner,&reply):kIOReturnNotReady;
            IOLockUnlock(hw.lock);
            if(!rc)memcpy(a->structureOutput,&reply,sizeof(reply));
            return note(selector,rc);
        }
        if(frontend && selector==NativeAdrenoMethodWaitFence && a->structureInput &&
           a->structureInputSize==sizeof(NativeAdrenoAbiWaitFence)) {
            NativeAdrenoAbiWaitFence wait{};
            memcpy(&wait,a->structureInput,sizeof(wait));
            if(wait.timeout_ns>2000000000ULL)return note(selector,kIOReturnBadArgument);
        }
        if(selector==NativeAdrenoMethodBoCpuUnmap && a->structureInput &&
           a->structureInputSize==sizeof(NativeAdrenoAbiBoCpuUnmap) && !a->structureOutputSize) {
            NativeAdrenoAbiBoCpuUnmap unmap{};
            memcpy(&unmap,a->structureInput,sizeof(unmap));
            if(unmap.token && !unmap.reserved) {
                IOLockLock(hw.lock);
                NativeAdrenoMemory *backing=live?core->memoryForToken(unmap.token):nullptr;
                const bool matches=backing && backing==core->memoryOf(unmap.handle) &&
                    core->mappingLeases(unmap.token)==1;
                IOLockUnlock(hw.lock);
                if(matches)releaseViews(unmap.token);
            }
        }
        IOLockLock(hw.lock);
        // GetStatus consumes observed fatal IRQs and the real queue/ring
        // poison state. It never turns an unsupported query into fixed success.
        if(selector==NativeAdrenoMethodGetStatus) {
            const uint64_t faults=__atomic_load_n(&nio_gpu_observed_faults,__ATOMIC_RELAXED);
            while(hw.recordedFaults<faults) {hw.status.noteFault();++hw.recordedFaults;}
            if(!hw.poisonedRecorded && (hw.submit->poisoned() || hw.ring->poisoned())) {
                hw.status.noteFault();hw.poisonedRecorded=true;
            }
        }
        // Generic dispatch covers owned BOs. Host-page import above always
        // supplies this connection's actual task, never an arbitrary task port.
        IOReturn rc=live?core->dispatch(selector,a->structureInput,a->structureInputSize,
            a->structureOutput,a->structureOutputSize,hw.clock):kIOReturnNotReady;
        if(!rc && !frontend && selector==NativeAdrenoMethodQuery && a->structureOutput &&
           a->structureOutputSize==sizeof(NativeAdrenoAbiParams))
            static_cast<NativeAdrenoAbiParams *>(a->structureOutput)->flags &= ~NativeAdrenoParamsHostImport;
        if(frontend && selector==NativeAdrenoMethodSetMetadata && a->structureInput &&
           a->structureInputSize==sizeof(NativeAdrenoAbiMetadata)) {
            NativeAdrenoAbiMetadata report{};
            memcpy(&report,a->structureInput,sizeof(report));
            if(live && !report.reserved && report.bytes<=64) {
                // Diagnostic transport only: actual caller text and actual
                // backend status. It does not turn a refused BO into success.
                memcpy(nio_accel_uc_report,report.text,report.bytes);
                nio_accel_uc_report[report.bytes]=0;
            }
        }
        IOLockUnlock(hw.lock);
        return note(selector,rc);
    }
    IOReturn clientMemoryForType(UInt32 type,IOOptionBits *options,IOMemoryDescriptor **memory) override {
        if(memory)*memory=nullptr;
        if(!type || !memory || !options)return kIOReturnBadArgument;
        if(frontend && current_task()!=owner)return kIOReturnNotPermitted;
        if(!gate)return kIOReturnNotReady;
        CallGuard guard(gate);
        IOLockLock(hw.lock);
        NativeAdrenoMemory *backing=live?core->memoryForToken(type):nullptr;
        if(!backing) {IOLockUnlock(hw.lock);return kIOReturnNotFound;}
        size_t slot=0;
        while(slot<viewCount && views[slot].token!=type)++slot;
        IOOptionBits cache=backing->system()?0:kIOMapInhibitCache;
        if(slot==viewCount) {
            if(!reserveView()) {IOLockUnlock(hw.lock);return kIOReturnNoMemory;}
            IOMemoryDescriptor *descriptor=nullptr;
            if(backing->system() && backing->descriptor()) {
                descriptor=backing->descriptor();descriptor->retain();
            } else {
                const size_t count=backing->spanCount();
                if(!count || count>0xffffffffu) {IOLockUnlock(hw.lock);return kIOReturnBadArgument;}
                IOAddressRange *ranges=IONewData(IOAddressRange,count);
                if(!ranges) {IOLockUnlock(hw.lock);return kIOReturnNoMemory;}
                for(size_t i=0;i<count;++i)ranges[i]={backing->spans()[i].physical,backing->spans()[i].bytes};
                descriptor=IOMemoryDescriptor::withAddressRanges(ranges,(UInt32)count,
                    static_cast<IOOptionBits>(kIODirectionInOut)|static_cast<IOOptionBits>(kIOMemoryTypePhysical64),nullptr);
                IODeleteData(ranges,IOAddressRange,count);
            }
            if(!descriptor) {IOLockUnlock(hw.lock);return kIOReturnNoMemory;}
            views[viewCount++]={type,descriptor};
        }
        views[slot].descriptor->retain();*memory=views[slot].descriptor;*options=kIOMapAnywhere|cache;
        IOLockUnlock(hw.lock);
        return kIOReturnSuccess;
    }
    IOReturn clientClose() override {
        if(!gate)return kIOReturnNotReady;
        IOReturn rc=kIOReturnNotReady;
        {
            CallGuard guard(gate);
            releaseViews();
            IOLockLock(hw.lock);
            if(live) {
                rc=core->releaseAll(hw.clock,2000000);
                if(!rc && space)rc=hw.submit->forgetVm(space->vm(),hw.clock,2000000);
                if(!rc && space) {rc=hw.context->destroyVm(space);if(!rc)space=nullptr;}
                if(!rc) {live=false;if(!frontend)hw.live=false;++hw.closes;if(frontend)++nio_accel_uc_closed;}
            }
            IOLockUnlock(hw.lock);
        }
        if(!rc)terminate();
        return rc;
    }
    void free() override {
        // A failed fence/teardown keeps the core and DMA backing quarantined.
        if(!live) {releaseViews();if(core) {delete core;core=nullptr;}}
        if(views)IODeleteData(views,View,viewCapacity);
        if(gate) {IOLockFree(gate);gate=nullptr;}
        IOUserClient::free();
    }
};
OSDefineMetaClassAndStructors(NioGpuHardwareClient,IOUserClient)
extern "C" IOReturn nio_gpu_frontend_new_client(IOService *provider,task_t task,void *security,
    UInt32 type,OSDictionary *properties,IOUserClient **out) {
    if(!out)return kIOReturnBadArgument;
    *out=nullptr;
    if(!provider || task==kernel_task || task!=current_task() || type!=0)
        return kIOReturnNotPermitted;
    if(!hw.service || !hw.lock)return kIOReturnNotReady;
    NioGpuHardwareClient *client=new NioGpuHardwareClient;
    if(!client)return kIOReturnNoMemory;
    if(!client->initWithTask(task,security,type,properties)) {client->release();return kIOReturnNoResources;}
    client->bindFrontend(task);
    if(!client->attach(provider)) {client->release();return kIOReturnError;}
    if(!client->start(provider)) {client->detach(provider);client->release();return kIOReturnError;}
    const IOReturn status=client->mount();
    if(status) {client->stop(provider);client->detach(provider);client->release();return status;}
    ++nio_accel_uc_accepted;
    proc_selfname(nio_accel_uc_opener,sizeof(nio_accel_uc_opener));
    *out=client;
    return kIOReturnSuccess;
}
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
    hw.context=NativeAdrenoGpuContextObject();
    hw.switching=hw.context?hw.context->enableSwitching():kIOReturnNotReady;
    if(!hw.switching)hw.switching=submit->setTableSwitching(1,
        [](void *cookie,uint64_t ttbr0)->IOReturn {
            return static_cast<NativeAdrenoGpuContext *>(cookie)->writeTtbr0(ttbr0);
        },hw.context);
    // Mode1 is the pinned CPU-idle switch; no A740 CP table-update packet is
    // emitted on this A650. A refusal blocks user VMs but retains kernel tests.
    hw.service=service;
    service->setName("NioA650HardwareTest");
    service->setProperty("NioKernelHardwareTestOnly",true);
    service->registerService();
    return kIOReturnSuccess;
}
extern "C" uint32_t native_adreno_publish_stats(uint32_t *closed) {if(closed)*closed=hw.closes;return hw.opens;}
extern "C" IOService *native_adreno_published_service() {return hw.service;}
