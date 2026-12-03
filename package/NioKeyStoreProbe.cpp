// SPDX-License-Identifier: BSD-2-Clause-Patent
#if defined(NIO_KEYEVENTS_NOTIFY_ONLY) && NIO_KEYEVENTS_NOTIFY_ONLY
// 20F66 notifications and measured blank-volatile-Data state only; no key operations.
#include <IOKit/IOService.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSSymbol.h>
#include <libkern/c++/OSKext.h>
#include <mach/kmod.h>
#include <sys/vnode.h>
#include <sys/errno.h>
extern "C" int proc_selfpid(void);
extern "C" kmod_info_t g_kernel_kmod_info;
extern "C" void nio_keyevents_static_init(void) __asm__("__GLOBAL__sub_I_NativeKeyStoreEvents.cpp");
extern "C" IOService *native_keyevents_allocate(void);
extern "C" {
volatile uint32_t nio_keyevents_stage, nio_keyevents_interests, nio_keyevents_general_interests;
volatile uint32_t nio_keyevents_refused_opens;
volatile int nio_keyevents_status = -1;
volatile int nio_keyevents_interest_status = -1;
volatile uint64_t nio_keyevents_service;
volatile uint32_t nio_state_opens, nio_state_calls, nio_state_queries, nio_state_refusals;
volatile uint32_t nio_state_last_selector;
volatile uint32_t nio_state_selector_calls[128];
volatile uint32_t nio_state_core_opens, nio_state_core_failures, nio_state_core_pid;
volatile int nio_state_core_status = -1;
void nio_volatile_open_result(int status) {
    __atomic_add_fetch(&nio_state_core_opens,1u,__ATOMIC_RELAXED);
    if(status)__atomic_add_fetch(&nio_state_core_failures,1u,__ATOMIC_RELAXED);
    nio_state_core_status=status;nio_state_core_pid=proc_selfpid();
}
volatile int nio_state_last_status = -1, nio_state_environment_status = -1;
extern int nio_data_snapshot(uint64_t *,unsigned);
extern volatile uint32_t native_ram_block_ready,native_ram_block_sparse,native_ram_volatile_only;
int nio_volatile_no_passcode_environment(void) {
    // Only this measured blank volatile seed. A real/persistent keybag is never
    // answered as unlocked, and no secret/unwrap/unlock operation is implemented.
    uint64_t row[16]={};
    static const uint8_t logical_seed[32]={0xc0,0x6e,0x16,0xf2,0x3b,0xe5,0x54,0x0f,0x8a,0xa6,0xd2,0xd0,0xe0,0xac,0xe8,0xb9,0x76,0xae,0x59,0x97,0x81,0x44,0x91,0x36,0xd2,0xe1,0xe2,0x91,0xce,0x04,0x91,0x10};
    if(nio_data_snapshot(row,16) || row[0]!=1 || row[1]!=4 || row[2] || row[3] || row[4]>=0xffffffffULL || row[5] || row[6]!=0x80000000ULL ||
       memcmp(row+8,logical_seed,32) || !native_ram_block_ready || !native_ram_block_sparse || !native_ram_volatile_only)
        return nio_state_environment_status=kIOReturnNotReady;
    // Recheck actual bag paths on every request; writes by system processes
    // must never leave a cached "no password" answer after a bag appears.
    vfs_context_t ctx=vfs_context_create(nullptr);if(!ctx)return nio_state_environment_status=kIOReturnNoMemory;
    const char*paths[]={"/private/var/keybags/systembag.kb","/private/var/keybags/systembag.kb.bak","/private/var/keybags/userbag.kb"};
    int status=0;
    for(unsigned i=0;i<sizeof(paths)/sizeof(paths[0]);++i){
        vnode_t vp=nullptr;int rc=vnode_lookup(paths[i],0,&vp,ctx);if(vp)vnode_put(vp);
        if(rc!=ENOENT){status=rc?rc:kIOReturnNotPermitted;break;}
    }
    vfs_context_rele(ctx);nio_state_environment_status=status;
    return status;
}
void nio_volatile_state_event(unsigned selector,int status,unsigned query) {
    if(selector==0xffffffffu){__atomic_add_fetch(&nio_state_opens,1u,__ATOMIC_RELAXED);return;}
    nio_state_last_selector=selector;nio_state_last_status=status;
    if(selector<128)__atomic_add_fetch(&nio_state_selector_calls[selector],1u,__ATOMIC_RELAXED);
    __atomic_add_fetch(&nio_state_calls,1u,__ATOMIC_RELAXED);
    if(!status && query)__atomic_add_fetch(&nio_state_queries,1u,__ATOMIC_RELAXED);
    if(status)__atomic_add_fetch(&nio_state_refusals,1u,__ATOMIC_RELAXED);
}
// Load only the same20F66 original families. A loaded family is not a device.
volatile uint32_t nio_hid_stage;
volatile int nio_hid_family_status = -1, nio_hid_event_status = -1;
void native_hid_input_probe(void) {
    if(nio_hid_stage)return;
    nio_hid_stage=1;
    nio_hid_family_status=OSKext::loadKextWithIdentifier("com.apple.iokit.IOHIDFamily",
        true,false,kOSKextExcludeNone,kOSKextExcludeNone,nullptr);
    if(nio_hid_family_status)return;
    nio_hid_stage=2;
    nio_hid_event_status=OSKext::loadKextWithIdentifier("com.apple.iokit.IOHIDEventDriver",
        true,false,kOSKextExcludeNone,kOSKextExcludeNone,nullptr);
    if(!nio_hid_event_status)nio_hid_stage=3;
}
void nio_keyevents_event(unsigned stage,unsigned general,int status) {
    if(stage==2) {nio_keyevents_stage=4;nio_keyevents_status=status;}
    else if(stage==3) __atomic_add_fetch(&nio_keyevents_refused_opens,1U,__ATOMIC_RELAXED);
    else if(stage==4) {
        nio_keyevents_interest_status=status;
        if(status==kIOReturnSuccess) {
            __atomic_add_fetch(&nio_keyevents_interests,1U,__ATOMIC_RELAXED);
            if(general)__atomic_add_fetch(&nio_keyevents_general_interests,1U,__ATOMIC_RELAXED);
        }
    }
}
void native_keystore_probe(void) {
    if(nio_keyevents_stage)return;
    nio_keyevents_stage=1;
    IORegistryEntry *chosen=IORegistryEntry::fromPath("/chosen",gIODTPlane);
    OSData *data=chosen?OSDynamicCast(OSData,chosen->getProperty("ephemeral-storage")):nullptr;
    uint32_t ephemeral=0;
    if(data && data->getLength()==4)memcpy(&ephemeral,data->getBytesNoCopy(),4);
    OSSafeReleaseNULL(chosen);
    if(ephemeral!=1){nio_keyevents_status=kIOReturnNotPermitted;return;}
    const OSSymbol *name=OSSymbol::withCString("AppleKeyStore");
    const bool absent=name && !OSMetaClass::getMetaClassWithName(name);
    OSSafeReleaseNULL(name);
    if(!absent){nio_keyevents_status=kIOReturnExclusiveAccess;return;}
    IOService *provider=IOService::getResourceService();
    if(!provider){nio_keyevents_status=kIOReturnNoDevice;return;}
    void *handle=OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if(!handle){nio_keyevents_status=kIOReturnError;return;}
    nio_keyevents_static_init();
    nio_keyevents_status=OSMetaClass::postModLoad(handle);
    if(nio_keyevents_status)return;
    nio_keyevents_stage=2;
    IOService *service=native_keyevents_allocate();
    const bool initialized=service && service->init();
    const bool attached=initialized && service->attach(provider);
    const bool started=attached && service->start(provider);
    if(!started){if(attached)service->detach(provider);OSSafeReleaseNULL(service);nio_keyevents_status=kIOReturnError;return;}
    nio_keyevents_service=(uintptr_t)service;
    nio_keyevents_status=kIOReturnSuccess;
    nio_keyevents_stage=4;
}
}
#else
// NIO board glue for unmodified upstream AppleKeyStoreState (NativeKeyStoreEvents.cpp),
// aligned with Lenovo TB-J716F (SM8250-AC, iPadOS 17.7.11 / 21H461).
// Publishes the ephemeral AppleKeyStore service when offline-key-events=1 is passed.
// With aks=1, answers libaks/MobileKeyBag state queries (unlocked, software-wrapped keys
// derived from /chosen/unique-chip-id; not hardware data protection).
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOService.h>
#include <IOKit/IOCatalogue.h>
#include <libkern/c++/OSArray.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSMetaClass.h>
#include <libkern/c++/OSSymbol.h>
#include <libkern/c++/OSKext.h>
#include <mach/kmod.h>
#include <pexpert/pexpert.h>
#include <string.h>
#include <sys/vnode.h>
#include <sys/mount.h>
#include <sys/proc.h>
#include <kern/task.h>
#include <kern/thread.h>
#include <libkern/c++/OSSerialize.h>
#include <libkern/c++/OSString.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSBoolean.h>
#include <libkern/c++/OSIterator.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOWorkLoop.h>
#include <IOKit/IOTimerEventSource.h>
#include "NioHidDeviceABI.h"
#include "NioTouchSnapshot.h"
extern "C" {
#include <sys/bsdtask_info.h>
}

extern "C" kmod_info_t g_kernel_kmod_info;
extern "C" void nio_keyevents_static_init(void) __asm__("__GLOBAL__sub_I_NativeKeyStoreEvents.cpp");
extern "C" IOService *native_keyevents_allocate(void);
extern "C" void nio_home_static_init(void) __asm__("__GLOBAL__sub_I_NioKeyStoreProbe.cpp");

extern "C" {
volatile uint32_t nio_keyevents_stage = 0;
volatile uint32_t nio_keyevents_refused_opens = 0;
volatile int nio_keyevents_status = -1;
volatile uint64_t nio_keyevents_service = 0;
volatile uint32_t nio_aks_opens = 0;
volatile uint32_t nio_aks_calls = 0;
volatile uint32_t nio_hid_stage = 0;
volatile int nio_hid_family_status = -1;
volatile int nio_hid_event_status = -1;

// j716f's first HID stage only: publish the genuine family personalities.
// No synthetic input, copied touch geometry, or Home events in this stage.
int native_hid_input_probe(void) {
  unsigned enabled = 0;
  if (!PE_parse_boot_argn("offline-hid-input", &enabled, sizeof(enabled)) || enabled != 1)
    return 0;
  if (nio_hid_stage) return nio_hid_family_status;
  nio_hid_stage = 1;
  nio_hid_family_status = OSKext::loadKextWithIdentifier("com.apple.iokit.IOHIDFamily",
      true, false, kOSKextExcludeNone, kOSKextExcludeNone, nullptr);
  if (nio_hid_family_status == 0) {
    nio_hid_event_status = OSKext::loadKextWithIdentifier("com.apple.iokit.IOHIDEventDriver",
        true, false, kOSKextExcludeNone, kOSKextExcludeNone, nullptr);
  }
  nio_hid_stage = 2;
  return nio_hid_family_status;
}

// Explicit USB virtual Home input, not the NIO physical touch driver. Uses the
// original 21H461 IOHIDDevice parser/IOHIDEventDriver and genuine down/up reports.
static const uint8_t nioHomeDescriptor[] = {
  0x05,0x01,0x09,0x06,0xa1,0x01,0x85,0x01,
  0x05,0x07,0x19,0xe0,0x29,0xe7,0x15,0x00,0x25,0x01,
  0x75,0x01,0x95,0x08,0x81,0x02,0x75,0x08,0x95,0x01,0x81,0x03,
  0x19,0x00,0x29,0x65,0x15,0x00,0x25,0x65,0x75,0x08,0x95,0x06,0x81,0x00,
  0x85,0x02,0x05,0x0c,0x09,0x40,0x09,0x30,0x09,0xe9,0x09,0xea,
  0x15,0x00,0x25,0x01,0x75,0x01,0x95,0x04,0x81,0x02,
  0x75,0x04,0x95,0x01,0x81,0x03,0xc0
};
#define NIO_FINGER_DESCRIPTOR \
  0x09,0x22,0xa1,0x02,0x09,0x42,0x15,0x00,0x25,0x01,0x75,0x01,0x95,0x01,0x81,0x02, \
  0x09,0x47,0x81,0x02,0x75,0x06,0x95,0x01,0x81,0x03, \
  0x09,0x51,0x75,0x08,0x95,0x01,0x15,0x00,0x26,0xff,0x00,0x81,0x02, \
  0x05,0x01,0x09,0x30,0x15,0x00,0x26,0xff,0x7f,0x75,0x10,0x95,0x01,0x81,0x02, \
  0x09,0x31,0x81,0x02,0x05,0x0d,0xc0,
// Local native HID report layout; NIO's measured raw geometry is normalised
// below. A separate Built-In Touch Screen service is not a virtual keyboard.
static const uint8_t nioPhysicalDescriptor[]={
  0x05,0x0d,0x09,0x04,0xa1,0x01,0x85,0x03,
  NIO_FINGER_DESCRIPTOR NIO_FINGER_DESCRIPTOR NIO_FINGER_DESCRIPTOR NIO_FINGER_DESCRIPTOR NIO_FINGER_DESCRIPTOR
  NIO_FINGER_DESCRIPTOR NIO_FINGER_DESCRIPTOR NIO_FINGER_DESCRIPTOR NIO_FINGER_DESCRIPTOR NIO_FINGER_DESCRIPTOR
  0x09,0x54,0x75,0x08,0x95,0x01,0x15,0x00,0x25,0x0a,0x81,0x02,0xc0
};
#undef NIO_FINGER_DESCRIPTOR
static volatile uint32_t nioTouchReady,nioTouchDriver,nioTouchReports,nioTouchDown,nioTouchMove,nioTouchUp;
static volatile int nioTouchStatus=-1,nioTouchReportStatus=-1,nioTouchCopyStatus=-1;
static volatile uint32_t nioTouchClasses,nioTouchPage,nioTouchUsage,nioTouchBuiltIn,nioTouchIntegrated,nioTouchQualified;
static volatile uint32_t nioTouchNativeMatch,nioTouchDriverState;
static volatile uint64_t nioTouchDriverID;
static volatile int nioTouchMatchStatus=-1;
// 21H461's shipped kernel personalities contain no SPI Touch Screen (13/4).
// Its OS DEXT has a generic digitizer personality, but the observed NIO client
// never registered. Add one narrow kernel-parser personality BEFORE publishing
// this device. No global DEXT removal, force-rematch, or synthetic usage pair.
static bool nio_hid_string(OSDictionary *dict,const char *key,const char *value) {
  OSString *string=OSString::withCString(value);if(!string)return false;
  const bool ok=dict->setObject(key,string);string->release();return ok;
}
static bool nio_touch_native_match(void) {
  if(nioTouchNativeMatch)return true;
  OSDictionary *personality=OSDictionary::withCapacity(10),*properties=OSDictionary::withCapacity(2);
  OSArray *drivers=OSArray::withCapacity(1);
  OSNumber *page=OSNumber::withNumber(13,32),*usage=OSNumber::withNumber(4,32),*score=OSNumber::withNumber(2,32);
  bool ok=personality && properties && drivers && page && usage && score && gIOCatalogue;
  if(ok)ok=nio_hid_string(personality,"CFBundleIdentifier","com.apple.iokit.IOHIDFamily") &&
      nio_hid_string(personality,"IOClass","IOHIDEventDriver") && nio_hid_string(personality,"IOProviderClass","IOHIDInterface") &&
      nio_hid_string(personality,"Transport","SPI") && nio_hid_string(properties,"Product","NIO NT36672C physical touchscreen") &&
      properties->setObject("Built-In",kOSBooleanTrue) && personality->setObject("IOPropertyMatch",properties) &&
      personality->setObject("PrimaryUsagePage",page) && personality->setObject("PrimaryUsage",usage) &&
      personality->setObject("IOProbeScore",score) && personality->setObject("HIDDefaultBehavior",kOSBooleanTrue) && drivers->setObject(personality);
  nioTouchMatchStatus=ok?(gIOCatalogue->addDrivers(drivers,true)?0:kIOReturnError):kIOReturnNoMemory;
  OSSafeReleaseNULL(score);OSSafeReleaseNULL(usage);OSSafeReleaseNULL(page);
  OSSafeReleaseNULL(drivers);OSSafeReleaseNULL(properties);OSSafeReleaseNULL(personality);
  if(!nioTouchMatchStatus)nioTouchNativeMatch=1;
  return nioTouchNativeMatch!=0; // Catalogue acceptance only, NOT driver readiness.
}
static IOService *nioTouchDevice;
static bool nioTouchAttempted;
// Explicit calibration report, never counted as a physical sensor contact.
// Target is the visible Settings icon in the verified1080x2520 main-screen
// capture (760,970). At most8 requests; no automatic startup gesture.
static uint32_t nioTouchTestPending,nioTouchTestRequests;
static volatile uint32_t nioTouchTestDown,nioTouchTestUp;
static uint32_t nioTouchTreePending,nioTouchTreeLock,nioTouchTreeGeneration;
static char nioTouchTree[4096];
static volatile int nioTouchTestStatus=-1,nioTouchTestDownStatus=-1,nioTouchTestUpStatus=-1;
static volatile uint32_t nioHomePending,nioHomeReady,nioHomeDriver,nioHomeDownCount,nioHomeUpCount;
static volatile int nioHomeStatus=-1,nioHomeDownStatus=-1,nioHomeUpStatus=-1;
static uint32_t nioHomeCommands;
static IOService *nioHomeDevice;
static bool nioHomeAttempted;
static bool nio_home_abi_ready(void) {
  const OSSymbol *name=OSSymbol::withCString("IOHIDDevice");
  if(!name)return false;
  const OSMetaClass *hid=OSMetaClass::getMetaClassWithName(name);
  name->release();
  const uintptr_t *original=reinterpret_cast<const uintptr_t *>(0xfffffff005d045c0ULL);
  return hid && hid->getClassSize()==208 && original[86]==0xfffffff004ad98ecULL &&
      original[180] && original[181]==0xfffffff004add0c4ULL;
}
}

// Edge-origin metadata for this one physical touch parser. 21H461 UIKit's
// _UIEventHIDTouchEdgeTypeForHIDEvent reads eventMask bit0x800; its generic
// IOHIDEventDriver never sets it. Keep the original parser and dispatch, add
// only metadata to real fingers that BEGIN near this NIO panel's edge.
namespace nio_edge {
static constexpr unsigned kDriverSlots=220,kDispatch=198,kEventSlots=37;
static constexpr uintptr_t kDriverTable=0xfffffff005d06a68ULL,kEventTable=0xfffffff005d07318ULL;
static constexpr uintptr_t kDispatchMethod=0xfffffff004aface8ULL;
static constexpr unsigned kDigitizer=11,kX=0xb0000,kY=0xb0001,kIndex=0xb0005,kType=0xb0006,kMask=0xb0007,kTouch=0xb0009;
static constexpr unsigned kTouchChanged=2,kFromEdgeTip=0x800;
// Stock NIO dtbo panel is67x157mm,1080x2520. Use3mm, NOT donor pixels.
static constexpr int32_t kEdgeX=3*65536/67,kEdgeY=3*65536/157;
static uintptr_t copiedTable[kDriverSlots+2];
static IORegistryEntry *bound;
static bool fromEdge[10],physicalDispatch;
static volatile int installStatus=-1;
static volatile uint32_t dispatches,begins,edgeBegins,marked,skipped;
struct Trace {uint32_t serial,id,phase,before,after;int32_t x,y;};
static Trace trace[32];static uint32_t traceLock,traceWritten;
template<typename R,typename... A>static R call(void *object,unsigned slot,A... args) {
  return reinterpret_cast<R (*)(void *,A...)>((*reinterpret_cast<uintptr_t **>(object))[slot])(object,args...);
}
static bool eventABI(OSObject *object) {
  if(!object || !object->metaCast("IOHIDEvent"))return false;
  const uintptr_t *table=*reinterpret_cast<uintptr_t **>(object);
  return reinterpret_cast<uintptr_t>(table)==kEventTable &&
      table[18]==0xfffffff004afcf90ULL && table[23]==0xfffffff004afcfb8ULL &&
      table[24]==0xfffffff004afefdcULL && table[25]==0xfffffff004afe4c4ULL && !table[kEventSlots];
}
static void record(unsigned id,unsigned phase,unsigned before,unsigned after,int32_t x,int32_t y) {
  if(__atomic_exchange_n(&traceLock,1u,__ATOMIC_ACQUIRE))return;
  const uint32_t serial=traceWritten+1;trace[traceWritten%32]={serial,id,phase,before,after,x,y};traceWritten=serial;
  __atomic_store_n(&traceLock,0u,__ATOMIC_RELEASE);
}
static bool mark(OSObject *event) {
  if(!eventABI(event) || call<uint32_t>(event,18)!=kDigitizer){skipped=skipped+1;return false;}
  const uint32_t id=uint32_t(call<int32_t,uint32_t,IOOptionBits>(event,23,kIndex,0));
  if(id>=10){skipped=skipped+1;return false;}
  const uint32_t before=uint32_t(call<int32_t,uint32_t,IOOptionBits>(event,23,kMask,0));
  const bool touch=call<int32_t,uint32_t,IOOptionBits>(event,23,kTouch,0)!=0;
  const int32_t x=call<int32_t,uint32_t,IOOptionBits>(event,25,kX,0),y=call<int32_t,uint32_t,IOOptionBits>(event,25,kY,0);
  if(before&kTouchChanged) {
    if(touch) {
      const int32_t type=call<int32_t,uint32_t,IOOptionBits>(event,23,kType,0);
      fromEdge[id]=type==2 && x>=0 && x<=65536 && y>=0 && y<=65536 &&
          (x<=kEdgeX || x>=65536-kEdgeX || y<=kEdgeY || y>=65536-kEdgeY);
      begins=begins+1;if(fromEdge[id])edgeBegins=edgeBegins+1;
    }
  }
  const bool edge=fromEdge[id];const uint32_t after=before|(edge?kFromEdgeTip:0u);
  if(edge){call<void,uint32_t,int32_t,IOOptionBits>(event,24,kMask,int32_t(after),0);marked=marked+1;}
  if(before&kTouchChanged)record(id,touch?1u:2u,before,after,x,y);
  if(!touch && (before&kTouchChanged))fromEdge[id]=false;
  return edge;
}
static void dispatch(IOService *self,OSObject *event,IOOptionBits options) {
  if(self==bound && physicalDispatch && eventABI(event) && call<uint32_t>(event,18)==kDigitizer) {
    dispatches=dispatches+1;
    // Original appendChild stores children at+24 and never fills _parent.
    OSArray *children=*reinterpret_cast<OSArray **>(reinterpret_cast<uint8_t *>(event)+24);
    bool any=false;
    if(children && OSDynamicCast(OSArray,children) && children->getCount()<=12) {
      for(unsigned i=0;i<children->getCount();++i)any|=mark(children->getObject(i));
      if(any){const int32_t mask=call<int32_t,uint32_t,IOOptionBits>(event,23,kMask,0);call<void,uint32_t,int32_t,IOOptionBits>(event,24,kMask,mask|kFromEdgeTip,0);}
    } else if(!children)any=mark(event);
    else skipped=skipped+1;
  }
  // Always preserve the parser's original dispatch, including vendor events.
  reinterpret_cast<void (*)(IOService *,OSObject *,IOOptionBits)>(kDispatchMethod)(self,event,options);
}
static bool install(IORegistryEntry *driver) {
  if(bound){installStatus=bound==driver?0:kIOReturnUnsupported;return bound==driver;}
  if(!driver)return false;
  uintptr_t *table=*reinterpret_cast<uintptr_t **>(driver);
  if(reinterpret_cast<uintptr_t>(table)!=kDriverTable || table[7]!=0xfffffff004af0a3cULL ||
      table[kDispatch]!=kDispatchMethod || table[kDriverSlots] || table[kDriverSlots+1] || table[kDriverSlots+2]) {
    installStatus=kIOReturnUnsupported;return false;
  }
  // Exact220 methods plus the two ABI header words. Never copy donor256 slots.
  memcpy(copiedTable,table-2,sizeof(copiedTable));copiedTable[kDispatch+2]=reinterpret_cast<uintptr_t>(&dispatch);
  memset(fromEdge,0,sizeof(fromEdge));bound=driver;
  __atomic_store_n(reinterpret_cast<uintptr_t **>(driver),copiedTable+2,__ATOMIC_RELEASE);
  installStatus=0;return true;
}
static void report(char *out,size_t capacity) {
  if(!out || !capacity)return;
  Trace rows[32];uint32_t written=0;
  if(__atomic_exchange_n(&traceLock,1u,__ATOMIC_ACQUIRE)){snprintf(out,capacity,"NIOEDGE snapshot-busy\n");return;}
  memcpy(rows,trace,sizeof(rows));written=traceWritten;__atomic_store_n(&traceLock,0u,__ATOMIC_RELEASE);
  int n=snprintf(out,capacity,"NIOEDGE installed=%u rc=%x source=physical-parser-metadata-only dispatches=%u begins=%u edge_begins=%u marked=%u skipped=%u band_mm=3 panel_mm=67x157 trace_written=%u\n",
      bound?1u:0u,int(installStatus),dispatches,begins,edgeBegins,marked,skipped,written);
  if(n<=0 || size_t(n)>=capacity)return;size_t used=size_t(n);
  const uint32_t start=written>32?written-32:0;
  for(uint32_t i=start;i<written;++i) {
    const Trace &t=rows[i%32];n=snprintf(out+used,capacity-used,"EDGE serial=%u id=%u phase=%s x_fixed=%d y_fixed=%d mask_before=%x mask_after=%x\n",t.serial,t.id,t.phase==1?"down":"up",t.x,t.y,t.before,t.after);
    if(n<=0 || size_t(n)>=capacity-used)return;used+=size_t(n);
  }
}
}

class NioUsbHomeInput : public IOHIDDevice {
  OSDeclareDefaultStructors(NioUsbHomeInput)
  IOWorkLoop *loop=nullptr;
  IOTimerEventSource *timer=nullptr;
  bool down=false;
  bool physical=false;
  uint32_t physicalSequence=0;
  uint16_t previousX[11]={},previousY[11]={};
  bool previousDown[11]={};
  bool physicalPropertiesSet=false;
  unsigned physicalTicks=0;
  bool testDown=false;
  static void describePhysical(IORegistryEntry *entry,unsigned depth,unsigned &nodes,size_t &used,char *out,size_t capacity) {
    if(depth>4 || nodes>=24 || used+200>=capacity)return;
    ++nodes;IOService *service=OSDynamicCast(IOService,entry);
    OSString *product=OSDynamicCast(OSString,entry->getProperty("Product"));
    OSString *transport=OSDynamicCast(OSString,entry->getProperty("Transport"));
    int n=snprintf(out+used,capacity-used,"HIDNODE depth=%u id=%llx class=%.63s name=%.63s state=%x product=%.80s transport=%.16s\n",
        depth,(unsigned long long)entry->getRegistryEntryID(),entry->getMetaClass()->getClassName(),entry->getName(),service?service->getState():0,
        product?product->getCStringNoCopy():"-",transport?transport->getCStringNoCopy():"-");
    if(n<=0 || size_t(n)>=capacity-used)return;used+=size_t(n);
    OSIterator *it=entry->getChildIterator(gIOServicePlane);if(!it)return;
    while(OSObject *object=it->getNextObject()) {
      IORegistryEntry *child=OSDynamicCast(IORegistryEntry,object);if(child)describePhysical(child,depth+1,nodes,used,out,capacity);
    }
    it->release();
  }
  void capturePhysicalTree(void) {
    if(!__atomic_exchange_n(&nioTouchTreePending,0u,__ATOMIC_ACQ_REL))return;
    char out[4096]={};size_t used=0;unsigned nodes=0;describePhysical(this,0,nodes,used,out,sizeof(out));
    if(__atomic_exchange_n(&nioTouchTreeLock,1u,__ATOMIC_ACQUIRE))return;
    memcpy(nioTouchTree,out,sizeof(out));++nioTouchTreeGeneration;
    __atomic_store_n(&nioTouchTreeLock,0u,__ATOMIC_RELEASE);
  }
  static bool qualifyPhysicalDriver(IORegistryEntry *parent,unsigned depth,bool &set) {
    if(!depth)return false;
    OSIterator *it=parent->getChildIterator(gIOServicePlane);if(!it)return false;
    bool found=false;
    while(OSObject *object=it->getNextObject()) {
      IORegistryEntry *entry=OSDynamicCast(IORegistryEntry,object);if(!entry)continue;
      nioTouchClasses=nioTouchClasses+1;
      if(entry->metaCast("IOHIDEventDriver")) {
        IOService *driver=OSDynamicCast(IOService,entry);if(!driver)continue;
        const uint64_t id=entry->getRegistryEntryID();
        if(nioTouchDriverID!=id)set=false;
        nioTouchDriverID=id;nioTouchDriverState=driver->getState();
        // metaCast includes the DriverKit bridge. A pending/unregistered bridge
        // is not a running parser and must not receive classification or input.
        if(!(nioTouchDriverState & kIOServiceRegisteredState) || driver->isInactive() ||
            entry->metaCast("AppleUserHIDEventService")){set=false;continue;}
        // Same-version reference publishes classification on the actual event
        // service and its interface, not merely on the underlying HID device.
        if(!set) {
          bool ok=entry->setProperty("Built-In",true) && entry->setProperty("DisplayIntegrated",true) &&
              entry->setProperty("PrimaryUsagePage",uint64_t(0x0d),32) && entry->setProperty("PrimaryUsage",uint64_t(4),32);
          if(IORegistryEntry *interface=entry->getParentEntry(gIOServicePlane))
            ok=interface->setProperty("Built-In",true) && interface->setProperty("DisplayIntegrated",true) && ok;
          set=ok;
        }
        OSNumber *page=OSDynamicCast(OSNumber,entry->getProperty("PrimaryUsagePage"));
        OSNumber *usage=OSDynamicCast(OSNumber,entry->getProperty("PrimaryUsage"));
        OSBoolean *builtin=OSDynamicCast(OSBoolean,entry->getProperty("Built-In"));
        OSBoolean *integrated=OSDynamicCast(OSBoolean,entry->getProperty("DisplayIntegrated"));
        nioTouchPage=page?page->unsigned32BitValue():0;nioTouchUsage=usage?usage->unsigned32BitValue():0;
        nioTouchBuiltIn=builtin && builtin->isTrue();nioTouchIntegrated=integrated && integrated->isTrue();
        nioTouchQualified=(nioTouchPage==13 && nioTouchUsage==4 && nioTouchBuiltIn && nioTouchIntegrated);
        if(nioTouchQualified)(void)nio_edge::install(entry);
        found=true;break;
      }
      if(qualifyPhysicalDriver(entry,depth-1,set)){found=true;break;}
    }
    it->release();return found;
  }
  void sendPhysical(void) {
    if(testDown) {
      uint8_t report[62]={3};report[1]=2;report[2]=9;report[61]=1;
      const unsigned x=uint64_t(760)*32767/1080,y=uint64_t(970)*32767/2520;
      report[3]=uint8_t(x);report[4]=uint8_t(x>>8);report[5]=uint8_t(y);report[6]=uint8_t(y>>8);
      IOBufferMemoryDescriptor *buffer=IOBufferMemoryDescriptor::withBytes(report,sizeof(report),kIODirectionNone);
      nioTouchTestUpStatus=buffer?handleReport(buffer,0,0):kIOReturnNoMemory;OSSafeReleaseNULL(buffer);
      nioTouchTestUp=nioTouchTestUp+1;
      if(!nioTouchTestUpStatus)testDown=false;
      return; // Retry release on allocation/report failure; never fabricate physical counts.
    }
    if(!physicalPropertiesSet || ++physicalTicks%60==0 || __atomic_load_n(&nioTouchTestPending,__ATOMIC_ACQUIRE)) {
      nioTouchQualified=0;nioTouchDriverState=0;
      nioTouchDriver=qualifyPhysicalDriver(this,4,physicalPropertiesSet);
    }
    if(!nioTouchDriver || !nioTouchQualified)return;
    if(__atomic_load_n(&nioTouchTestPending,__ATOMIC_ACQUIRE)) {
      bool held=false;for(unsigned id=1;id<=10;++id)held|=previousDown[id];
      if(!held && __atomic_exchange_n(&nioTouchTestPending,0u,__ATOMIC_ACQ_REL)) {
        uint8_t report[62]={3};report[1]=3;report[2]=9;report[61]=1;
        const unsigned x=uint64_t(760)*32767/1080,y=uint64_t(970)*32767/2520;
        report[3]=uint8_t(x);report[4]=uint8_t(x>>8);report[5]=uint8_t(y);report[6]=uint8_t(y>>8);
        IOBufferMemoryDescriptor *buffer=IOBufferMemoryDescriptor::withBytes(report,sizeof(report),kIODirectionNone);
        nioTouchTestDownStatus=buffer?handleReport(buffer,0,0):kIOReturnNoMemory;OSSafeReleaseNULL(buffer);
        nioTouchTestDown=nioTouchTestDown+1;testDown=true;return;
      }
    }
    NioTouchSnapshot frame={};nioTouchCopyStatus=nio_nvt_copy_touch(&frame);
    if(nioTouchCopyStatus || frame.sequence==physicalSequence || frame.count>10 || !frame.max_x || !frame.max_y)return;
    uint16_t xs[11]={},ys[11]={};bool held[11]={};
    for(unsigned i=0;i<frame.count;++i) {
      const auto &p=frame.contacts[i];if(!p.id || p.id>10 || held[p.id] || p.x>frame.max_x || p.y>frame.max_y)return;
      held[p.id]=true;xs[p.id]=uint16_t(uint64_t(p.x)*32767/frame.max_x);ys[p.id]=uint16_t(uint64_t(p.y)*32767/frame.max_y);
    }
    uint8_t report[62]={3};unsigned slot=0,pressed=0,moved=0,released=0;
    // Pack the union of current and previous IDs (at most ten), not array
    // indices. Vanished contacts get one confident tip-up at their last XY.
    for(unsigned id=1;id<=10;++id) {
      if(!held[id] && !previousDown[id])continue;
      uint8_t *p=report+1+slot++*6;p[0]=held[id]?3:2;p[1]=uint8_t(id-1);
      unsigned x=held[id]?xs[id]:previousX[id],y=held[id]?ys[id]:previousY[id];
      p[2]=uint8_t(x);p[3]=uint8_t(x>>8);p[4]=uint8_t(y);p[5]=uint8_t(y>>8);
      if(held[id]){if(previousDown[id])++moved;else ++pressed;}else ++released;
    }
    if(!slot){physicalSequence=frame.sequence;return;}
    report[61]=uint8_t(slot);
    IOBufferMemoryDescriptor *buffer=IOBufferMemoryDescriptor::withBytes(report,sizeof(report),kIODirectionNone);
    nio_edge::physicalDispatch=true;
    const IOReturn rc=buffer?handleReport(buffer,0,0):kIOReturnNoMemory;
    nio_edge::physicalDispatch=false;OSSafeReleaseNULL(buffer);
    nioTouchReportStatus=rc;nioTouchReports=nioTouchReports+1;
    if(rc)return; // Keep old state and retry a failed physical release.
    physicalSequence=frame.sequence;nioTouchDown=nioTouchDown+pressed;nioTouchMove=nioTouchMove+moved;nioTouchUp=nioTouchUp+released;
    for(unsigned id=1;id<=10;++id){previousDown[id]=held[id];if(held[id]){previousX[id]=xs[id];previousY[id]=ys[id];}}
  }
  static bool hasEventDriver(IORegistryEntry *parent,unsigned depth) {
    if(!depth)return false;
    OSIterator *it=parent->getChildIterator(gIOServicePlane);
    if(!it)return false;
    bool found=false;
    while(OSObject *obj=it->getNextObject()) {
      IORegistryEntry *entry=OSDynamicCast(IORegistryEntry,obj);
      if(entry && (entry->metaCast("IOHIDEventDriver") || hasEventDriver(entry,depth-1))) {found=true;break;}
    }
    it->release();return found;
  }
  static void tick(OSObject *owner,IOTimerEventSource *source) {
    auto self=OSDynamicCast(NioUsbHomeInput,owner);
    if(!self)return;
    if(self->physical){self->capturePhysicalTree();self->sendPhysical();source->setTimeoutMS(16);return;}
    if(!self->down) {
      nioHomeDriver=hasEventDriver(self,4);
      if(!nioHomeDriver || !__atomic_exchange_n(&nioHomePending,0u,__ATOMIC_ACQ_REL)) {
        source->setTimeoutMS(100);return;
      }
    }
    uint8_t report[]={2,uint8_t(self->down?0:1)};
    IOBufferMemoryDescriptor *buffer=IOBufferMemoryDescriptor::withBytes(report,sizeof(report),kIODirectionNone);
    const IOReturn rc=buffer?self->handleReport(buffer,0,0):kIOReturnNoMemory;
    OSSafeReleaseNULL(buffer);
    if(self->down){nioHomeUpStatus=rc;++nioHomeUpCount;}
    else {nioHomeDownStatus=rc;++nioHomeDownCount;}
    // Always send a release even when the press failed; never leave a key held.
    self->down=!self->down;
    source->setTimeoutMS(100);
  }
public:
  void selectPhysical(void){physical=true;}
  IOWorkLoop *getWorkLoop() const override {return loop;}
  OSString *newTransportString() const override {return OSString::withCString(physical?"SPI":"Virtual");}
  OSString *newProductString() const override {return OSString::withCString(physical?"NIO NT36672C physical touchscreen":"NIO USB virtual Home input");}
  IOReturn newReportDescriptor(IOMemoryDescriptor **out) const override {
    if(!out)return kIOReturnBadArgument;
    *out=IOBufferMemoryDescriptor::withBytes(physical?nioPhysicalDescriptor:nioHomeDescriptor,
        physical?sizeof(nioPhysicalDescriptor):sizeof(nioHomeDescriptor),kIODirectionNone);
    return *out?kIOReturnSuccess:kIOReturnNoMemory;
  }
  bool start(IOService *provider) override {
    loop=IOWorkLoop::workLoop();if(!loop)return false;
    if(physical && (!setProperty("Built-In",true) || !setProperty("DisplayIntegrated",true) || !setProperty("DigitizerCollectionDispatch",true) ||
        !setProperty("Product","NIO NT36672C physical touchscreen")))return false;
    if(!setProperty("HIDDefaultBehavior",true) || !IOHIDDevice::start(provider))return false;
    timer=IOTimerEventSource::timerEventSource(this,&NioUsbHomeInput::tick);
    if(!timer || loop->addEventSource(timer)!=kIOReturnSuccess) {
      OSSafeReleaseNULL(timer);IOHIDDevice::stop(provider);return false;
    }
    setProperty(physical?"NioPhysicalTouchscreen":"NioUsbVirtualInput",true);
    timer->setTimeoutMS(100);return true;
  }
  void stop(IOService *provider) override {
    if(timer){timer->cancelTimeout();loop->removeEventSource(timer);OSSafeReleaseNULL(timer);}
    IOHIDDevice::stop(provider);
  }
  void free() override {OSSafeReleaseNULL(loop);IOHIDDevice::free();}
};
OSDefineMetaClassAndStructors(NioUsbHomeInput,IOHIDDevice)

extern "C" {
static bool nio_home_meta_registered(void) {
  static bool registered;
  if(!registered) {
    void *handle=OSMetaClass::preModLoad(g_kernel_kmod_info.name);
    if(handle){nio_home_static_init();nioHomeStatus=OSMetaClass::postModLoad(handle);registered=!nioHomeStatus;}
    else nioHomeStatus=kIOReturnError;
  }
  return registered;
}
void nio_virtual_home_report(char *out,size_t capacity,bool request) {
  if(!out || !capacity)return;
  if(request && !nioHomeDevice && !nioHomeAttempted) {
    if(nio_hid_family_status || nio_hid_event_status) nioHomeStatus=kIOReturnNotReady;
    else {
      IOService *resource=IOService::copyMatchingService(IOService::serviceMatching("IOHIDResource"));
      if(!resource)nioHomeStatus=kIOReturnNotFound;
      else {
        nioHomeAttempted=true;
        if(!nio_home_abi_ready()){nioHomeStatus=kIOReturnUnsupported;resource->release();snprintf(out,capacity,"VIRTUALHOME ABI refused status=%x physical_touch=0\n",nioHomeStatus);return;}
        if(nio_home_meta_registered()) {
          IOService *device=new NioUsbHomeInput;
          const bool initialized=device && device->init();
          const bool attached=initialized && device->attach(resource);
          const bool started=attached && device->start(resource);
          if(started){nioHomeDevice=device;nioHomeReady=1;nioHomeStatus=0;}
          else {if(attached)device->detach(resource);OSSafeReleaseNULL(device);nioHomeStatus=kIOReturnError;}
        }
        resource->release();
      }
    }
  }
  if(request && nioHomeDevice) {
    if(nioHomeCommands>=16)nioHomeStatus=kIOReturnNoResources;
    else if(__atomic_load_n(&nioHomePending,__ATOMIC_ACQUIRE))nioHomeStatus=kIOReturnBusy;
    else {++nioHomeCommands;__atomic_store_n(&nioHomePending,1u,__ATOMIC_RELEASE);nioHomeStatus=0;}
  }
  snprintf(out,capacity,"VIRTUALHOME ready=%u driver=%u status=%x pending=%u commands=%u down=%u/%x up=%u/%x physical_touch=0\n",
      nioHomeReady,nioHomeDriver,nioHomeStatus,__atomic_load_n(&nioHomePending,__ATOMIC_ACQUIRE),
      nioHomeCommands,nioHomeDownCount,nioHomeDownStatus,nioHomeUpCount,nioHomeUpStatus);
}

void nio_physical_hid_report(char *out,size_t capacity,bool request) {
  if(!out || !capacity)return;
  if(request && !nioTouchDevice && !nioTouchAttempted) {
    if(nio_hid_family_status || nio_hid_event_status)nioTouchStatus=kIOReturnNotReady;
    else {
      OSDictionary *match=IOService::serviceMatching("IOHIDResource");
      IOService *resource=match?IOService::copyMatchingService(match):nullptr;
      OSSafeReleaseNULL(match);
      if(!resource)nioTouchStatus=kIOReturnNotFound;
      else {
        nioTouchAttempted=true;
        if(!nio_home_abi_ready())nioTouchStatus=kIOReturnUnsupported;
        else if(!nio_home_meta_registered())nioTouchStatus=kIOReturnError;
        else if(!nio_touch_native_match())nioTouchStatus=nioTouchMatchStatus;
        else {
          NioUsbHomeInput *device=new NioUsbHomeInput;if(device)device->selectPhysical();
          const bool initialized=device && device->init();
          const bool attached=initialized && device->attach(resource);
          const bool started=attached && device->start(resource);
          if(started){nioTouchDevice=device;nioTouchReady=1;nioTouchStatus=0;}
          else {if(attached)device->detach(resource);OSSafeReleaseNULL(device);nioTouchStatus=kIOReturnError;}
        }
        resource->release();
      }
    }
  }
  snprintf(out,capacity,"PHYSICALHID ready=%u driver=%u status=%x copy_rc=%d reports=%u report_rc=%x down=%u move=%u up=%u source=validated-sensor-only geometry=from-fwinfo qualified=%u page=%u usage=%u builtin=%u integrated=%u visited=%u native_match=%u match_rc=%x driver_state=%x driver_id=%llx\n",
      nioTouchReady,nioTouchDriver,nioTouchStatus,int(nioTouchCopyStatus),nioTouchReports,nioTouchReportStatus,nioTouchDown,nioTouchMove,nioTouchUp,
      nioTouchQualified,nioTouchPage,nioTouchUsage,nioTouchBuiltIn,nioTouchIntegrated,nioTouchClasses,
      nioTouchNativeMatch,nioTouchMatchStatus,nioTouchDriverState,(unsigned long long)nioTouchDriverID);
}

void nio_touch_edge_report(char *out,size_t capacity) {nio_edge::report(out,capacity);}
void nio_touch_tree_report(char *out,size_t capacity) {
  if(!out || !capacity)return;
  __atomic_store_n(&nioTouchTreePending,1u,__ATOMIC_RELEASE);
  if(__atomic_exchange_n(&nioTouchTreeLock,1u,__ATOMIC_ACQUIRE)){snprintf(out,capacity,"HIDTREE busy\n");return;}
  int n=snprintf(out,capacity,"HIDTREE generation=%u pending=%u snapshot=workloop-owned\n",nioTouchTreeGeneration,__atomic_load_n(&nioTouchTreePending,__ATOMIC_ACQUIRE));
  if(n>0 && size_t(n)<capacity)strlcpy(out+n,nioTouchTree,capacity-size_t(n));
  __atomic_store_n(&nioTouchTreeLock,0u,__ATOMIC_RELEASE);
}
void nio_touch_test_report(char *out,size_t capacity,bool request) {
  if(!out || !capacity)return;
  if(request) {
    if(!nioTouchReady || !nioTouchDriver || !nioTouchQualified)nioTouchTestStatus=kIOReturnNotReady;
    else if(nioTouchTestRequests>=8)nioTouchTestStatus=kIOReturnNoResources;
    else if(__atomic_load_n(&nioTouchTestPending,__ATOMIC_ACQUIRE))nioTouchTestStatus=kIOReturnBusy;
    else {++nioTouchTestRequests;__atomic_store_n(&nioTouchTestPending,1u,__ATOMIC_RELEASE);nioTouchTestStatus=0;}
  }
  snprintf(out,capacity,"HIDTEST source=explicit-usb-not-physical target=settings-pixel760,970 status=%x pending=%u requests=%u down=%u/%x up=%u/%x physical_reports=%u\n",
      nioTouchTestStatus,__atomic_load_n(&nioTouchTestPending,__ATOMIC_ACQUIRE),nioTouchTestRequests,nioTouchTestDown,nioTouchTestDownStatus,nioTouchTestUp,nioTouchTestUpStatus,nioTouchReports);
}

// Read-only VFS queries. Mode bits do not establish ACL or sandbox access.
void nio_data_vfs_report(char *out, size_t capacity) {
  if (!out || !capacity) return;
  out[0] = 0;
  vfs_context_t context = vfs_context_create(nullptr);
  if (!context) { snprintf(out, capacity, "VFS context unavailable\n"); return; }
  const char *paths[] = {"/private/var", "/private/var/mobile",
      "/private/var/mobile/Library", "/private/var/mobile/Library/Preferences",
      "/private/var/db", "/private/var/tmp", "/private/var/mobile/Library/Caches"};
  size_t used = 0;
  for (unsigned i = 0; i < sizeof(paths)/sizeof(paths[0]) && used + 200 < capacity; ++i) {
    vnode_t node = nullptr;
    int error = vnode_lookup(paths[i], 0, &node, context);
    int count = 0;
    if (error) count = snprintf(out+used, capacity-used, "PATH %s lookup=%d\n", paths[i], error);
    else {
      struct vnode_attr attr = {};
      VATTR_INIT(&attr); VATTR_WANTED(&attr, va_uid); VATTR_WANTED(&attr, va_gid);
      VATTR_WANTED(&attr, va_mode); VATTR_WANTED(&attr, va_flags);
      error = vnode_getattr(node, &attr, context);
      count = snprintf(out+used, capacity-used, "PATH %s getattr=%d supported=%llx uid=%u gid=%u mode=%o flags=%x\n",
          paths[i], error, (unsigned long long)attr.va_supported,
          !error && VATTR_IS_SUPPORTED(&attr,va_uid) ? attr.va_uid : 0,
          !error && VATTR_IS_SUPPORTED(&attr,va_gid) ? attr.va_gid : 0,
          !error && VATTR_IS_SUPPORTED(&attr,va_mode) ? unsigned(attr.va_mode) : 0,
          !error && VATTR_IS_SUPPORTED(&attr,va_flags) ? attr.va_flags : 0);
      if (count > 0 && size_t(count) < capacity-used) used += size_t(count);
      if (i == 0 && used + 240 < capacity) {
        mount_t mount = vnode_mount(node);
        struct vfs_attr fs = {};
        VFSATTR_INIT(&fs); VFSATTR_WANTED(&fs,f_bsize); VFSATTR_WANTED(&fs,f_blocks);
        VFSATTR_WANTED(&fs,f_bfree); VFSATTR_WANTED(&fs,f_bavail);
        int fsError = mount ? vfs_getattr(mount,&fs,context) : -1;
        count = snprintf(out+used,capacity-used,"SPACE rc=%d supported=%llx bsize=%llu blocks=%llu free=%llu avail=%llu mount_flags=%llx\n",
            fsError,(unsigned long long)fs.f_supported,
            !fsError && VFSATTR_IS_SUPPORTED(&fs,f_bsize) ? (unsigned long long)fs.f_bsize : 0,
            !fsError && VFSATTR_IS_SUPPORTED(&fs,f_blocks) ? (unsigned long long)fs.f_blocks : 0,
            !fsError && VFSATTR_IS_SUPPORTED(&fs,f_bfree) ? (unsigned long long)fs.f_bfree : 0,
            !fsError && VFSATTR_IS_SUPPORTED(&fs,f_bavail) ? (unsigned long long)fs.f_bavail : 0,
            (unsigned long long)(mount ? vfs_flags(mount) : 0));
      } else count = 0;
      vnode_put(node);
    }
    if (count > 0) {
      if (size_t(count) >= capacity-used) break;
      used += size_t(count);
    }
  }
  vfs_context_rele(context);
}

// Bounded read-only process/thread samples. These are not stack traces: a
// waiting thread alone does not identify its wait owner or prove a deadlock.
void nio_desktop_process_report(char *out, size_t capacity) {
  if (!out || !capacity) return;
  out[0] = 0;
  size_t used = 0;
  unsigned matched = 0;
  for (int pid = 1; pid <= 1024 && matched < 7 && used + 1200 < capacity; ++pid) {
    proc_t process = proc_find(pid);
    if (!process) continue;
    char name[32] = {};
    proc_name(pid, name, sizeof(name));
    bool wanted = !strcmp(name, "SpringBoard") || !strcmp(name, "backboardd") ||
        !strcmp(name, "mediaserverd") || !strcmp(name, "adrenoprobed") ||
        !strcmp(name, "logd") || !strcmp(name, "bluetoothd") ||
        !strcmp(name, "IOMFB_bics_daemo");
    if (!wanted) { proc_rele(process); continue; }
    ++matched;
    task_t task = proc_task(process);
    if (!task) { proc_rele(process); continue; }
    task_reference(task);
    struct proc_taskinfo_internal info = {};
    fill_taskprocinfo(task, &info);
    int limit = -1;
    const int limitStatus = task_get_phys_footprint_limit(task, &limit);
    const uint64_t footprint = get_task_phys_footprint(task);
    uint64_t tids[6] = {};
    const int listBytes = fill_taskthreadlist(task, tids, 6, true);
    const unsigned count = listBytes > 0 && listBytes <= int(sizeof(tids)) && !(listBytes % 8)
        ? unsigned(listBytes / 8) : 0;
    proc_rele(process);
    int n = snprintf(out+used, capacity-used,
        "TASK pid=%d name=%.31s threads=%d running=%d resident=%llu footprint=%llu limit_mb=%d limit_rc=%d user_ticks=%llu system_ticks=%llu mach=%d unix=%d tidbytes=%d\n",
        pid, name, info.pti_threadnum, info.pti_numrunning,
        (unsigned long long)info.pti_resident_size, (unsigned long long)footprint,
        limit, limitStatus, (unsigned long long)info.pti_total_user,
        (unsigned long long)info.pti_total_system, info.pti_syscalls_mach,
        info.pti_syscalls_unix, listBytes);
    if (n <= 0 || size_t(n) >= capacity-used) { task_deallocate(task); break; }
    used += size_t(n);
    for (unsigned i = 0; i < count && used + 220 < capacity; ++i) {
      struct proc_threadinfo_internal thread = {};
      const int rc = fill_taskthreadinfo(task, tids[i], true, &thread, nullptr, nullptr);
      n = snprintf(out+used, capacity-used,
          "THREAD pid=%d tid=%llu rc=%d state=%d cpu=%d sleep=%d user_ns=%llu system_ns=%llu name=%.63s\n",
          pid, (unsigned long long)tids[i], rc, thread.pth_run_state, thread.pth_cpu_usage,
          thread.pth_sleep_time, (unsigned long long)thread.pth_user_time,
          (unsigned long long)thread.pth_system_time, thread.pth_name);
      if (n <= 0 || size_t(n) >= capacity-used) break;
      used += size_t(n);
    }
    task_deallocate(task);
  }
}

// Core-XNU helper added by nio-service-handshake.patch. It snapshots locked
// scalar wait state only; it never follows an unreferenced waitq/port pointer.
int nio_thread_wait_snapshot(task_t, uint64_t, uint64_t *, uint64_t *, uint64_t *, uint32_t *, uint32_t *);

void nio_service_wait_report(char *out, size_t capacity) {
  if (!out || !capacity) return;
  out[0] = 0;
  size_t used = 0;
  unsigned matched = 0;
  for (int pid=1; pid<=1024 && matched<2 && used+512<capacity; ++pid) {
    proc_t process = proc_find(pid);
    if (!process) continue;
    char name[32] = {};
    proc_name(pid,name,sizeof(name));
    if (strcmp(name,"SpringBoard") && strcmp(name,"backboardd")) { proc_rele(process); continue; }
    ++matched;
    task_t task = proc_task(process);
    if (!task) { proc_rele(process); continue; }
    task_reference(task);
    proc_rele(process);
    uint64_t tids[40] = {};
    const int bytes = fill_taskthreadlist(task,tids,40,true);
    const unsigned count = bytes>0 && bytes<=int(sizeof(tids)) && !(bytes%8) ? unsigned(bytes/8) : 0;
    for (unsigned i=0; i<count && used+280<capacity; ++i) {
      struct proc_threadinfo_internal info = {};
      const int infoStatus = fill_taskthreadinfo(task,tids[i],true,&info,nullptr,nullptr);
      uint64_t event=0, continuation=0, receiveObject=0;
      uint32_t hint=0, state=0;
      const int rc = nio_thread_wait_snapshot(task,tids[i],&event,&continuation,&receiveObject,&hint,&state);
      const int n=snprintf(out+used,capacity-used,
          "WAIT pid=%d name=%.31s tid=%llu rc=%d info_rc=%d state=%x hint=%u event=%llx continuation=%llx receive_object=%llx thread=%.63s\n",
          pid,name,(unsigned long long)tids[i],rc,infoStatus,state,hint,
          (unsigned long long)event,(unsigned long long)continuation,
          (unsigned long long)receiveObject,info.pth_name);
      if (n<=0 || size_t(n)>=capacity-used) break;
      used+=size_t(n);
    }
    task_deallocate(task);
  }
}

// Official debugging/UI trace: copy saved state, then bounded cross-task VM
// reads outside all task/scheduler locks. A fault can block this one worker,
// never the USB console. At most one worker exists; no retry while busy.
int nio_thread_user_snapshot(task_t, uint64_t, uint64_t *, unsigned, uint64_t *, uint64_t *);
int nio_task_user_read(task_t, uint64_t, void *, unsigned);
int nio_task_send_peer(task_t, uint32_t, int *);
int nio_workqueue_snapshot(proc_t, uint64_t *, unsigned);
static char serviceUserReport[60000];
static volatile uint32_t serviceUserBusy, serviceUserGeneration, serviceUserLock;
static int serviceUserStartStatus = -1;
static unsigned serviceUserProgress;
static uint32_t serviceUserPid; // 0: bounded role set, otherwise explicit1..1024.

static bool service_user_address(uint64_t address, unsigned size) {
  const uint64_t top = UINT64_C(1) << 39;
  return address >= 4096 && address < top && size <= top-address;
}
static void service_user_worker(void *, wait_result_t) {
  thread_set_thread_name(current_thread(), "nio-ui-user-trace");
  size_t used = 0;
  unsigned matched = 0;
  // 885's actual SpringBoard stack waits in MCProfileConnection checkIn.
  // Prioritise its real server plus UI; keep remaining historical LS roles.
  const char *const selected[] = {"profiled", "SpringBoard", "backboardd", "lsd", "installd", "containermanager", "usermanagerd"};
  const unsigned target=__atomic_load_n(&serviceUserPid,__ATOMIC_ACQUIRE);
  for (unsigned role=0; role<(target?1u:sizeof(selected)/sizeof(selected[0])); ++role) {
  for (int pid=target?int(target):1; pid<=int(target?target:1024) && used+2400<sizeof(serviceUserReport); ++pid) {
    proc_t process = proc_find(pid);
    if (!process) continue;
    char name[32] = {};
    proc_name(pid,name,sizeof(name));
    if (!target && strcmp(name,selected[role])) { proc_rele(process); continue; }
    ++matched;
    const size_t taskStart=used;
    uint64_t wq[24]={};
    const int wqRc=nio_workqueue_snapshot(process,wq,24);
    int wqN=snprintf(serviceUserReport+used,sizeof(serviceUserReport)-used,
        "WORKQ pid=%d name=%.31s rc=%d flags=%llx requests=%llu threads=%llu idle=%llu scheduled=%llu constrained=%llu fulfilled=%llu creations=%llu last_call=%llu timer=%llu max_threads=%llu max_constrained=%llu max_cooperative=%llu creator=%llu manager_req=%llu active_bits=%llx parallel=%llu,%llu,%llu,%llu,%llu,%llu now=%llu init_pending=%llu\n",
        pid,name,wqRc,(unsigned long long)wq[0],(unsigned long long)wq[1],
        (unsigned long long)wq[2],(unsigned long long)wq[3],(unsigned long long)wq[4],
        (unsigned long long)wq[5],(unsigned long long)wq[6],(unsigned long long)wq[7],
        (unsigned long long)wq[8],(unsigned long long)wq[9],(unsigned long long)wq[10],
        (unsigned long long)wq[11],(unsigned long long)wq[12],(unsigned long long)wq[13],
        (unsigned long long)wq[14],(unsigned long long)wq[15],(unsigned long long)wq[16],
        (unsigned long long)wq[17],(unsigned long long)wq[18],(unsigned long long)wq[19],
        (unsigned long long)wq[20],(unsigned long long)wq[21],(unsigned long long)wq[22],
        (unsigned long long)wq[23]);
    if(wqN>0 && size_t(wqN)<sizeof(serviceUserReport)-used) used+=size_t(wqN);
    task_t task = proc_task(process);
    if (!task) { proc_rele(process); continue; }
    task_reference(task);
    proc_rele(process);
    uint64_t tids[16] = {};
    const int bytes = fill_taskthreadlist(task,tids,16,true);
    const unsigned count = bytes>0 && bytes<=int(sizeof(tids)) && !(bytes%8) ? unsigned(bytes/8) : 0;
    const unsigned threadLimit=(!target && !strcmp(name,"backboardd")) ? 5 : count;
    const size_t taskBudget=target?54000:(!strcmp(name,"profiled") || !strcmp(name,"SpringBoard"))?11000:6000;
    for (unsigned i=0; i<count && i<threadLimit && used+2400<sizeof(serviceUserReport) && used<taskStart+taskBudget; ++i) {
      __atomic_store_n(&serviceUserProgress,(unsigned(pid)<<16)|i,__ATOMIC_RELAXED);
      uint64_t values[13] = {}, slide = 0, images = 0;
      const int rc = nio_thread_user_snapshot(task,tids[i],values,13,&slide,&images);
      int n = snprintf(serviceUserReport+used,sizeof(serviceUserReport)-used,
          "USER pid=%d name=%.31s tid=%llu rc=%d cache_slide=%llx images=%llx pc=%llx lr=%llx sp=%llx fp=%llx trap=%lld x0=%llx x1=%llx x2=%llx x3=%llx x4=%llx x5=%llx x6=%llx x7=%llx\n",
          pid,name,(unsigned long long)tids[i],rc,(unsigned long long)slide,(unsigned long long)images,
          (unsigned long long)values[0],(unsigned long long)values[1],(unsigned long long)values[2],
          (unsigned long long)values[3],(long long)values[4],(unsigned long long)values[5],
          (unsigned long long)values[6],(unsigned long long)values[7],(unsigned long long)values[8],
          (unsigned long long)values[9],(unsigned long long)values[10],(unsigned long long)values[11],
          (unsigned long long)values[12]);
      if (n<=0 || size_t(n)>=sizeof(serviceUserReport)-used) break;
      used+=size_t(n);
      if (rc) continue;
      // mach_msg2_trap packs the named remote send right in low32(x3).
      // A synchronous receive-only reply wait has no remote name: report that,
      // do not invent a peer from the receive right or an unreferenced pointer.
      if (values[4]==UINT64_MAX-46) {
        const uint32_t remote=uint32_t(values[8]);
        int peer=-1;
        const int peerRc=remote ? nio_task_send_peer(task,remote,&peer) : -1;
        n=snprintf(serviceUserReport+used,sizeof(serviceUserReport)-used,
            "PEER pid=%d tid=%llu remote=%x options=%llx rc=%d receiver_pid=%d\n",pid,
            (unsigned long long)tids[i],remote,(unsigned long long)values[6],peerRc,peer);
        if(n>0 && size_t(n)<sizeof(serviceUserReport)-used) used+=size_t(n);
      }
      if (i==0 && service_user_address(images,16)) {
        uint64_t info[2] = {}, first[3] = {};
        const int infoRc = nio_task_user_read(task,images,info,sizeof(info));
        int imageRc = -1;
        if (!infoRc && unsigned(info[0]>>32) && service_user_address(info[1],sizeof(first)))
          imageRc = nio_task_user_read(task,info[1],first,sizeof(first));
        n = snprintf(serviceUserReport+used,sizeof(serviceUserReport)-used,
            "IMAGE pid=%d info_rc=%d image_rc=%d count=%u header=%llx\n",pid,infoRc,imageRc,
            unsigned(info[0]>>32),(unsigned long long)first[0]);
        if (n>0 && size_t(n)<sizeof(serviceUserReport)-used) used+=size_t(n);
      }
      uint64_t fp = values[3];
      for (unsigned frame=0; frame<20 && fp; ++frame) {
        if (!service_user_address(fp,16) || (fp&15)) {
          n=snprintf(serviceUserReport+used,sizeof(serviceUserReport)-used,
              "FRAME pid=%d tid=%llu i=%u error=invalid-fp fp=%llx\n",pid,
              (unsigned long long)tids[i],frame,(unsigned long long)fp);
          if(n>0 && size_t(n)<sizeof(serviceUserReport)-used) used+=size_t(n);
          break;
        }
        uint64_t pair[2] = {};
        const int readRc = nio_task_user_read(task,fp,pair,sizeof(pair));
        n=snprintf(serviceUserReport+used,sizeof(serviceUserReport)-used,
            "FRAME pid=%d tid=%llu i=%u rc=%d fp=%llx next=%llx lr=%llx\n",pid,
            (unsigned long long)tids[i],frame,readRc,(unsigned long long)fp,
            (unsigned long long)pair[0],(unsigned long long)pair[1]);
        if(n<=0 || size_t(n)>=sizeof(serviceUserReport)-used) break;
        used+=size_t(n);
        if(readRc || !pair[0] || !service_user_address(pair[1],4) || pair[0]<=fp || pair[0]-fp>1048576) break;
        fp=pair[0];
      }
    }
    task_deallocate(task);
  }
  }
  if (!matched) strlcpy(serviceUserReport,"USER no selected process found\n",sizeof(serviceUserReport));
  __atomic_fetch_add(&serviceUserGeneration,1u,__ATOMIC_RELAXED);
  __atomic_store_n(&serviceUserBusy,0u,__ATOMIC_RELEASE);
  thread_terminate(current_thread());
}
void nio_service_user_report(char *out,size_t capacity) {
  if (!out || !capacity) return;
  out[0]=0;
  if (__atomic_exchange_n(&serviceUserLock,1u,__ATOMIC_ACQUIRE)) {
    snprintf(out,capacity,"USERTRACE command-busy\n"); return;
  }
  const unsigned busy=__atomic_load_n(&serviceUserBusy,__ATOMIC_ACQUIRE);
  const unsigned generation=__atomic_load_n(&serviceUserGeneration,__ATOMIC_RELAXED);
  if (!busy && !generation && serviceUserStartStatus==-1) {
    unsigned ready = 0;
    for (int pid=1; pid<=1024 && ready!=3; ++pid) {
      proc_t process=proc_find(pid);
      if (!process) continue;
      char name[32]={};proc_name(pid,name,sizeof(name));proc_rele(process);
      if (!strcmp(name,"SpringBoard")) ready|=1;
      else if (!strcmp(name,"backboardd")) ready|=2;
    }
    if (ready!=3) {
      snprintf(out,capacity,"USERTRACE waiting-for-selected-processes mask=%u\n",ready);
      __atomic_store_n(&serviceUserLock,0u,__ATOMIC_RELEASE);return;
    }
    serviceUserReport[0]=0;
    __atomic_store_n(&serviceUserBusy,1u,__ATOMIC_RELEASE);
    thread_t worker=THREAD_NULL;
    serviceUserStartStatus=kernel_thread_start(service_user_worker,nullptr,&worker);
    if (!serviceUserStartStatus && worker) thread_deallocate(worker);
    else __atomic_store_n(&serviceUserBusy,0u,__ATOMIC_RELEASE);
  }
  const int n=snprintf(out,capacity,"USERTRACE busy=%u generation=%u start_rc=%d progress=%u snapshot=bounded-nonatomic\n",
      __atomic_load_n(&serviceUserBusy,__ATOMIC_ACQUIRE),
      __atomic_load_n(&serviceUserGeneration,__ATOMIC_RELAXED),serviceUserStartStatus,
      __atomic_load_n(&serviceUserProgress,__ATOMIC_RELAXED));
  if (!busy && generation && n>0 && size_t(n)<capacity)
    strlcpy(out+n,serviceUserReport,capacity-size_t(n));
  __atomic_store_n(&serviceUserLock,0u,__ATOMIC_RELEASE);
}
void nio_service_user_refresh_report(char *out,size_t capacity) {
  if (!out || !capacity) return;
  if (__atomic_exchange_n(&serviceUserLock,1u,__ATOMIC_ACQUIRE)) {
    snprintf(out,capacity,"USERTRACE command-busy\n");return;
  }
  if (!__atomic_load_n(&serviceUserBusy,__ATOMIC_ACQUIRE)) {
    __atomic_store_n(&serviceUserGeneration,0u,__ATOMIC_RELAXED);
    serviceUserStartStatus=-1;
  }
  __atomic_store_n(&serviceUserLock,0u,__ATOMIC_RELEASE);
  nio_service_user_report(out,capacity);
}

void nio_service_user_pid_report(char *out,size_t capacity,unsigned pid) {
  if(!out || !capacity)return;
  if(pid>1024){snprintf(out,capacity,"USERTRACE invalid-pid max=1024\n");return;}
  if(__atomic_exchange_n(&serviceUserLock,1u,__ATOMIC_ACQUIRE)) {
    snprintf(out,capacity,"USERTRACE command-busy\n");return;
  }
  if(__atomic_load_n(&serviceUserBusy,__ATOMIC_ACQUIRE)) {
    snprintf(out,capacity,"USERTRACE worker-busy target-unchanged\n");
    __atomic_store_n(&serviceUserLock,0u,__ATOMIC_RELEASE);return;
  }
  __atomic_store_n(&serviceUserPid,pid,__ATOMIC_RELEASE);
  __atomic_store_n(&serviceUserGeneration,0u,__ATOMIC_RELAXED);serviceUserStartStatus=-1;
  __atomic_store_n(&serviceUserLock,0u,__ATOMIC_RELEASE);
  nio_service_user_report(out,capacity);
}

// Called at the original IOKit matching/open/notification checkpoints. Fixed
// selected-process rows preserve the actual request and return, not a fabricated
// service or readiness success. Short diagnostic lock, no IOKit lock retained.
struct NioServiceHandshake {
  uint64_t tid, when;
  uint32_t phase, kind, status;
  char process[17], request[384], result[64];
};
static NioServiceHandshake serviceHandshakes[64];
static volatile uint32_t serviceHandshakeLock, serviceHandshakeDrops;
static uint32_t serviceHandshakeWritten;
void nio_service_handshake_observed(unsigned phase,unsigned kind,const char *request,const char *result,int status) {
  char process[17] = {};
  proc_selfname(process,sizeof(process));
  if (strcmp(process,"backboardd") && strcmp(process,"SpringBoard") &&
      strcmp(process,"IOMFB_bics_daemo") && strcmp(process,"usermanagerd") &&
      strcmp(process,"keybagd") && strcmp(process,"runningboardd")) return;
  if (__atomic_exchange_n(&serviceHandshakeLock,1u,__ATOMIC_ACQUIRE)) {
    __atomic_fetch_add(&serviceHandshakeDrops,1u,__ATOMIC_RELAXED); return;
  }
  const uint64_t tid=thread_tid(current_thread());
  NioServiceHandshake *row=nullptr;
  if (phase==2) for (unsigned i=0;i<64;++i) {
    NioServiceHandshake &candidate=serviceHandshakes[i];
    if (candidate.tid==tid && candidate.kind==kind && candidate.phase==1) { row=&candidate; break; }
  }
  if (!row) row=&serviceHandshakes[(serviceHandshakeWritten++)&63];
  if (row) {
    row->tid=tid;row->when=mach_absolute_time();row->phase=phase;row->kind=kind;row->status=unsigned(status);
    strlcpy(row->process,process,sizeof(row->process));
    strlcpy(row->request,request?request:"-",sizeof(row->request));
    strlcpy(row->result,result?result:"-",sizeof(row->result));
  } else __atomic_fetch_add(&serviceHandshakeDrops,1u,__ATOMIC_RELAXED);
  __atomic_store_n(&serviceHandshakeLock,0u,__ATOMIC_RELEASE);
}

void nio_service_matching_observed(unsigned phase,unsigned kind,OSDictionary *matching,const char *result,int status) {
  char process[17] = {};
  proc_selfname(process,sizeof(process));
  if (strcmp(process,"backboardd") && strcmp(process,"SpringBoard") &&
      strcmp(process,"IOMFB_bics_daemo") && strcmp(process,"usermanagerd") &&
      strcmp(process,"keybagd") && strcmp(process,"runningboardd")) return;
  char request[384] = {};
  OSSerialize *xml=OSSerialize::withCapacity(sizeof(request));
  if (matching && xml && matching->serialize(xml)) strlcpy(request,xml->text(),sizeof(request));
  OSSafeReleaseNULL(xml);
  nio_service_handshake_observed(phase,kind,request,result,status);
}

void nio_service_handshake_report(char *out,size_t capacity) {
  if (!out || !capacity) return;
  out[0]=0;
  size_t used=0;
  for (unsigned i=0;i<64 && used+600<capacity;++i) {
    if (__atomic_exchange_n(&serviceHandshakeLock,1u,__ATOMIC_ACQUIRE)) continue;
    const NioServiceHandshake row=serviceHandshakes[i];
    __atomic_store_n(&serviceHandshakeLock,0u,__ATOMIC_RELEASE);
    if (!row.tid) continue;
    const int n=snprintf(out+used,capacity-used,
        "HANDSHAKE tid=%llu when=%llu process=%.16s phase=%u kind=%u status=%x request=%.383s result=%.63s drops=%u\n",
        (unsigned long long)row.tid,(unsigned long long)row.when,row.process,row.phase,row.kind,row.status,row.request,row.result,
        __atomic_load_n(&serviceHandshakeDrops,__ATOMIC_RELAXED));
    if (n<=0 || size_t(n)>=capacity-used) break;
    used+=size_t(n);
  }
}

void native_keyevents_open_refused(void) {
  __atomic_fetch_add(&nio_keyevents_refused_opens, 1U, __ATOMIC_RELAXED);
}

bool native_aks_state_enabled(void) {
  static int cached = -1;
  if (cached < 0) {
    unsigned value = 0;
    cached = (PE_parse_boot_argn("aks", &value, sizeof(value)) && value == 1) ? 1 : 0;
  }
  return cached == 1;
}

uint32_t native_aks_lock_state(void) {
  static int cached = -1;
  if (cached < 0) {
    unsigned value = 0;
    if (!PE_parse_boot_argn("aks-sls", &value, sizeof(value)) || value > 7) {
      value = 0;
    }
    cached = static_cast<int>(value);
  }
  return static_cast<uint32_t>(cached);
}

size_t native_aks_device_id(uint8_t *out, size_t capacity) {
  if (!out || capacity < 8) return 0;
  IORegistryEntry *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane);
  OSData *id = chosen ? OSDynamicCast(OSData, chosen->getProperty("unique-chip-id")) : nullptr;
  size_t n = 0;
  if (id && id->getLength() >= 8 && id->getLength() <= capacity) {
    const uint8_t *bytes = static_cast<const uint8_t *>(id->getBytesNoCopy());
    bool nonzero = false;
    for (unsigned i = 0; i < id->getLength(); ++i) {
      out[i] = bytes[i];
      nonzero |= (bytes[i] != 0);
    }
    if (nonzero) n = id->getLength();
  }
  OSSafeReleaseNULL(chosen);
  if (n == 0) {
    static const uint8_t fallback[8] = {0x43, 0x35, 0x43, 0x44, 0x32, 0x32, 0x59, 0x5a};
    memcpy(out, fallback, sizeof(fallback));
    n = sizeof(fallback);
  }
  return n;
}

void native_aks_opened(void) {
  const uint32_t opens = __atomic_fetch_add(&nio_aks_opens, 1U, __ATOMIC_RELAXED) + 1U;
  if (opens <= 4) {
    IOLog("[NIO aks] AppleKeyStore user client opened (%u)\n", opens);
  }
}

void native_aks_call(uint32_t selector, int32_t result) {
  const uint32_t calls = __atomic_fetch_add(&nio_aks_calls, 1U, __ATOMIC_RELAXED) + 1U;
  if (result != 0 && calls <= 32) {
    IOLog("[NIO aks] selector=%u rc=0x%x (calls=%u)\n", selector, static_cast<unsigned>(result), calls);
  }
}

void native_keystore_probe(void) {
  unsigned enabled = 0;
  if (!PE_parse_boot_argn("offline-key-events", &enabled, sizeof(enabled)) || enabled != 1 ||
      nio_keyevents_stage != 0) {
    return;
  }
  nio_keyevents_stage = 1;
  nio_keyevents_status = kIOReturnNotPermitted;

  IORegistryEntry *chosen = IORegistryEntry::fromPath("/chosen", gIODTPlane);
  if (!chosen) {
    nio_keyevents_status = kIOReturnNoDevice;
    IOLog("[NIO aks] /chosen missing\n");
    return;
  }
  OSData *data = OSDynamicCast(OSData, chosen->getProperty("ephemeral-storage"));
  uint32_t ephemeral = 0;
  if (data && data->getLength() == sizeof(ephemeral)) {
    memcpy(&ephemeral, data->getBytesNoCopy(), sizeof(ephemeral));
  }
  OSSafeReleaseNULL(chosen);

  if (ephemeral != 1 && !native_aks_state_enabled()) {
    IOLog("[NIO aks] skipped (ephemeral=%u aks=%u)\n", ephemeral, unsigned(native_aks_state_enabled()));
    return;
  }

  const OSSymbol *name = OSSymbol::withCString("AppleKeyStore");
  const bool absent = name && !OSMetaClass::getMetaClassWithName(name);
  OSSafeReleaseNULL(name);
  if (!absent) {
    IOLog("[NIO aks] AppleKeyStore metaclass already present\n");
    return;
  }

  IOService *provider = IOService::getResourceService();
  if (!provider) {
    IOLog("[NIO aks] IOResources missing\n");
    return;
  }

  void *handle = OSMetaClass::preModLoad(g_kernel_kmod_info.name);
  if (!handle) return;
  nio_keyevents_static_init();
  nio_keyevents_status = OSMetaClass::postModLoad(handle);
  if (nio_keyevents_status != kOSReturnSuccess) {
    IOLog("[NIO aks] postModLoad failed status=%d\n", nio_keyevents_status);
    return;
  }

  nio_keyevents_stage = 2;
  IOService *service = native_keyevents_allocate();
  const bool initialized = service && service->init();
  const bool attached = initialized && service->attach(provider);
  const bool started = attached && service->start(provider);
  if (!started) {
    if (attached) service->detach(provider);
    OSSafeReleaseNULL(service);
    nio_keyevents_status = kIOReturnError;
    IOLog("[NIO aks] AppleKeyStore start failed\n");
    return;
  }

  nio_keyevents_service = reinterpret_cast<uintptr_t>(service);
  nio_keyevents_status = kIOReturnSuccess;
  nio_keyevents_stage = 3;
  IOLog("[NIO aks] AppleKeyStore published (aks=%u sls=%u)\n",
        unsigned(native_aks_state_enabled()), native_aks_lock_state());
}
}
#endif // NIO_KEYEVENTS_NOTIFY_ONLY
