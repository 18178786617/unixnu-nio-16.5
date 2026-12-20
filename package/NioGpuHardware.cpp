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
// Per-call counters, updated under hw.lock. USB samples individual words.
// Polls, timed calls, unlocked pauses, timed expirations, timed us, max us, errors.
volatile uint64_t nio_fence_stats[7];
// The display hand-off pair, owned by the GopFramebuffer archive when a display
// component is selected (LinkStubs.c compiles its own pair out in that case).
// A hand-off-only connection reaches it through this accelerator's user client,
// which the original sandbox profiles admit where they do not admit the
// presenter's own service. Open type 0x4148 takes no GPU slot, no VM and no
// queue range; selectors 0x7000+NGP_METHOD_* carry the wire records, and
// memory type 0x5343 is the scanout, writable, for the GPU to write.
IOReturn native_gop_handoff_call(uint32_t op, task_t task, const void *in, size_t inSize, void *out, size_t outSize);
IOMemoryDescriptor *native_gop_handoff_memory(void);
volatile uint32_t nio_handoff_opens, nio_handoff_calls, nio_handoff_errors;
volatile uint32_t nio_handoff_last_op, nio_handoff_last_status;
}
namespace {
// The display hand-off wire, as the official scanout client speaks it: the
// NGP_METHOD_* numbers travel as 0x7000+op through this accelerator's admitted
// connection, and the scanout is memory type 0x5343. Open type 0x4148 is the
// hand-off-only connection (the original sandbox profiles admit this class and
// not the presenter's own service).
constexpr uint32_t kHandoffBase=0x7000;
constexpr uint32_t kHandoffScanoutMemory=0x5343;
constexpr uint32_t kHandoffOpenType=0x4148;
// NativeAdrenoPublish.cpp NativeAdrenoPluginOpenType: the Metal plugin and
// adrenoprobed IOServiceOpen the IOAcceleratorES service with this type.
constexpr uint32_t NativeAdrenoPluginOpenType=0x4147;
// Mirrors NativeGOPWire.h; the presenter re-validates every record's exact size.
// Only the range bound is read below, so the whole enumeration is asserted here
// rather than left as an unused constant (R112/R113 lost a CI round to exactly
// that -Werror diagnostic on this file).
constexpr uint32_t NGP_METHOD_MODE=0,NGP_METHOD_PRESENT=1,NGP_METHOD_WAIT_SWAP=2,NGP_METHOD_COMPLETE_SWAP=3;
static_assert(NGP_METHOD_MODE==0 && NGP_METHOD_PRESENT==1 && NGP_METHOD_WAIT_SWAP==2 &&
              NGP_METHOD_COMPLETE_SWAP==3,"display hand-off method numbering changed");
static_assert(kHandoffBase>16,"hand-off selectors must stay outside the Adreno ABI range");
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
    // A hand-off-only connection serves the display presenter's wire and
    // nothing else: no GPU slot, no process VM, no queue range, no Adreno ABI.
    bool handoffOnly=false;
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
    void enableHandoffOnly() {handoffOnly=true;}
    IOReturn mount() {
        gate=IOLockAlloc();
        if(!gate)return kIOReturnNoMemory;
        if(handoffOnly) {
            // No core, no VM, no queue range: this connection only carries the
            // display hand-off wire. The presenter itself decides whether GPU
            // mode is on; a refusal here stays a refusal.
            live=true;
            return kIOReturnSuccess;
        }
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
        if(handoffOnly) {
            // Only the display hand-off wire travels here, and only for the
            // exact NGP_METHOD_* range. Everything else is refused rather than
            // silently routed into the Adreno ABI, which has no such selector.
            if(selector<kHandoffBase || selector>kHandoffBase+NGP_METHOD_COMPLETE_SWAP)
                return note(selector,kIOReturnUnsupported);
            const uint32_t op=selector-kHandoffBase;
            // The presenter validates each record's exact size; it is handed
            // the caller's real task so WAIT_SWAP can map the frame's pages
            // into this connection and nowhere else.
            const IOReturn rc=native_gop_handoff_call(op,owner,a->structureInput,a->structureInputSize,
                a->structureOutput,a->structureOutputSize);
            nio_handoff_calls=nio_handoff_calls+1;
            nio_handoff_last_op=op;
            nio_handoff_last_status=static_cast<uint32_t>(rc);
            if(rc)nio_handoff_errors=nio_handoff_errors+1;
            return note(selector,rc);
        }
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
            if(wait.timeout_ns>2000000000ULL || !wait.fence || wait.fence>UINT32_MAX || a->structureOutputSize)
                return note(selector,kIOReturnBadArgument);
            /* NIO fix: mirror upstream NativeAdrenoPublish int-147 exactly.
             * Each poll is a ZERO-timeout dispatch under a fresh hw.lock; the
             * board idle pause happens with NO lock held. The old code unlocked
             * gate without ever locking it here, corrupting the lock and
             * letting a close free the ring mid-wait -> WaitFence errors grew
             * 3 -> 3303 in 14 min, GPU waits hit 521 ms, SpringBoard respung.
             * live is always re-checked under the lock between polls. */
            const NativeAdrenoRingClock *clock=hw.clock;
            if(clock && clock->now_us) {
                const uint64_t started=clock->now_us(clock->cookie);
                const uint64_t budget=wait.timeout_ns/1000;
                NativeAdrenoAbiWaitFence poll{};
                memcpy(&poll,&wait,sizeof(poll));
                poll.timeout_ns=0; /* zero-timeout probe per iteration */
                uint64_t waited=0;
                uint32_t iterations=0;
                IOReturn result=kIOReturnSuccess;
                for(;;) {
                    IOLockLock(hw.lock);
                    result=live?core->dispatch(selector,&poll,sizeof(poll),nullptr,0,clock):kIOReturnNotReady;
                    IOLockUnlock(hw.lock);
                    waited=clock->now_us(clock->cookie)-started;
                    if(result!=kIOReturnTimeout || waited>=budget || ++iterations>=2000)break;
                    if(!clock->idle || clock->idle(clock->cookie))break; /* idle with NO lock */
                }
                nio_fence_stats[0]=nio_fence_stats[0]+(budget?0u:1u);
                nio_fence_stats[1]=nio_fence_stats[1]+(budget?1u:0u);
                nio_fence_stats[2]=nio_fence_stats[2]+iterations;
                if(budget) {
                    if(result==kIOReturnTimeout)nio_fence_stats[3]=nio_fence_stats[3]+1;
                    nio_fence_stats[4]=nio_fence_stats[4]+waited;
                    if(waited>nio_fence_stats[5])nio_fence_stats[5]=waited;
                }
                if(result && result!=kIOReturnTimeout)nio_fence_stats[6]=nio_fence_stats[6]+1;
                return note(selector,result);
            }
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
        if(handoffOnly) {
            // Only the scanout, and only writable: this connection exists to
            // let the GPU write the firmware framebuffer. A refusal (no GPU
            // mode, no presenter) stays a refusal; nothing is invented.
            if(type!=kHandoffScanoutMemory)return kIOReturnBadArgument;
            IOMemoryDescriptor *scanout=native_gop_handoff_memory();
            if(!scanout)return kIOReturnNotReady;
            *memory=scanout;*options=kIOMapAnywhere|kIOMapInhibitCache;
            return kIOReturnSuccess;
        }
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
            if(handoffOnly) {
                // Nothing was allocated on the GPU side, so there is nothing to
                // drain or quarantine; the presenter abandons its own swap when
                // this connection goes away.
                live=false;rc=kIOReturnSuccess;
            } else {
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
    // Type 0x4147 is the NativeAdrenoPluginOpenType: the NativeAdrenoMetal
    // plugin and adrenoprobed match IOAcceleratorES and IOServiceOpen with
    // this type to obtain the render server's Metal device. Upstream
    // NativeAdrenoPublish.cpp serves exactly this type. Refusing it left
    // METALCLIENT opens=0 and every frame on the CPU copy path. Type 0 is the
    // kernel self-test connection and 0x4148 is the hand-off-only scanout
    // client; every other type is refused. (0x4147xxxx progress markers are
    // not connections and must stay refused.)
    if(!provider || task==kernel_task || task!=current_task() ||
       (type!=0 && type!=NativeAdrenoPluginOpenType && type!=kHandoffOpenType))return kIOReturnNotPermitted;
    if(!hw.service || !hw.lock)return kIOReturnNotReady;
    NioGpuHardwareClient *client=new NioGpuHardwareClient;
    if(!client)return kIOReturnNoMemory;
    if(!client->initWithTask(task,security,type,properties)) {client->release();return kIOReturnNoResources;}
    client->bindFrontend(task);
    if(type==kHandoffOpenType) {client->enableHandoffOnly();++nio_handoff_opens;}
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
