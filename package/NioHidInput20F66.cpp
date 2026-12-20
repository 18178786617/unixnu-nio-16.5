// SPDX-License-Identifier: BSD-2-Clause-Patent
// Original20F66 HID parser, actual NIO sensor snapshots; USB Home is explicit.
#include "NioHidDeviceABI20F66.h"
#include "NioTouchSnapshot.h"
#include "NioTouchEdgeABI20F66.h"
#include <IOKit/IOCatalogue.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOWorkLoop.h>
#include <IOKit/IOTimerEventSource.h>
#include <IOKit/IOLib.h>
#include <libkern/c++/OSArray.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSNumber.h>
#include <libkern/c++/OSBoolean.h>
#include <libkern/c++/OSIterator.h>
#include <libkern/c++/OSSymbol.h>
#include <libkern/c++/OSKext.h>
#include <mach/kmod.h>
extern "C" kmod_info_t g_kernel_kmod_info;
extern "C" void nio_hid20_static_init(void) __asm__("__GLOBAL__sub_I_NioHidInput20F66.cpp");
extern "C" {extern volatile uint32_t nio_hid_stage;extern volatile int nio_hid_family_status,nio_hid_event_status;}
extern "C" volatile uint32_t armcpu_smp_running __attribute__((weak_import));
extern "C" void sheng_cpufreq_probe(void) __attribute__((weak_import));
// The board ButtonProbe (PON + SPMI GPIO) publishes physical power/volume
// levels as report-2 bits. The validated explicit Home HID below is the sink:
// it already has a registered IOHIDEventDriver, so no new HID service, no new
// matching personality and no change to the measured 207-slot vtable.
extern "C" void native_buttons_set_sink(void (*)(void *, uint32_t), void *) __attribute__((weak_import));
namespace {
static const uint8_t homeDescriptor[]={
 0x05,0x01,0x09,0x06,0xa1,0x01,0x85,0x01,
 0x05,0x07,0x19,0xe0,0x29,0xe7,0x15,0x00,0x25,0x01,0x75,0x01,0x95,0x08,0x81,0x02,
 0x75,0x08,0x95,0x01,0x81,0x03,0x19,0x00,0x29,0x65,0x15,0x00,0x25,0x65,
 0x75,0x08,0x95,0x06,0x81,0x00,
 // Report 2: Menu/Home (bit0), Power (bit1), Volume Up (bit2),
 // Volume Down (bit3) -- exactly the J716F Consumer Control layout that
 // ButtonProbe's BT_REPORT_* mask already encodes. One byte, four bits used.
 0x85,0x02,0x05,0x0c,0x09,0x40,0x09,0x30,0x09,0xe9,0x09,0xea,
 0x15,0x00,0x25,0x01,0x75,0x01,0x95,0x04,0x81,0x02,0x75,0x04,0x95,0x01,0x81,0x03,0xc0};
#define NIO_FINGER \
 0x09,0x22,0xa1,0x02,0x09,0x42,0x15,0x00,0x25,0x01,0x75,0x01,0x95,0x01,0x81,0x02, \
 0x09,0x47,0x81,0x02,0x75,0x06,0x95,0x01,0x81,0x03, \
 0x09,0x51,0x75,0x08,0x95,0x01,0x15,0x00,0x25,0x09,0x81,0x02, \
 0x05,0x01,0x09,0x30,0x15,0x00,0x26,0xff,0x7f,0x75,0x10,0x95,0x01,0x81,0x02, \
 0x09,0x31,0x81,0x02,0x05,0x0d,0xc0,
static const uint8_t physicalDescriptor[]={
 0x05,0x0d,0x09,0x04,0xa1,0x01,0x85,0x03,
 NIO_FINGER NIO_FINGER NIO_FINGER NIO_FINGER NIO_FINGER
 NIO_FINGER NIO_FINGER NIO_FINGER NIO_FINGER NIO_FINGER
 0x09,0x54,0x75,0x08,0x95,0x01,0x15,0x00,0x25,0x0a,0x81,0x02,0xc0};
#undef NIO_FINGER
static unsigned requests,homePending,homeDowns,homeUps,physicalReports,downs,moves,ups;
static int homeStatus=-1,downStatus=-1,upStatus=-1,physicalStatus=-1,reportStatus=-1,copyStatus=-1;
static bool metaReady,matchedPhysical,matchedHome;
static uint64_t physicalDriver,homeDriver;
static unsigned physicalDriverState,physicalQualified,homeDriverState,homeTicks;
static int homeMatchStatus=-1;
// Physical button sink state, reported through `buttons.hid.status`.
static volatile uint32_t buttonsSink,buttonsMask,buttonsReports,buttonsStatus=0xffffffffu;

// Unattended synthetic touch gestures (owner-controlled, USB console only).
// A gesture is a scripted down -> move* -> up sequence injected through the
// exact same validated HID report path as real sensor contacts. It runs only
// while no physical finger is down, so it cannot fight a human touch. Frames
// are emitted one per 16 ms physicalTick, matching the real report cadence.
// Coordinates are in the panel's normalised 0..32767 space (x from1080, y
// from2520), identical to the physical path's uint64_t(px)*32767/max conversion.
struct Gesture {
  volatile uint32_t active;      // 0 idle, 1 running, 2 finishing release
  volatile uint32_t kind;        // 0 tap, 1 swipe line, 2 home-swipe (edge)
  volatile uint32_t frame;       // current frame index
  volatile uint32_t frames;      // total move frames (>=1)
  volatile uint32_t x0,y0,x1,y1; // normalised endpoints
  volatile uint32_t results;     // completed gesture count
  volatile int lastRc;
  volatile uint32_t downRc,upRc,moveRc;
};
static Gesture gesture;
// J716F alignment: the EPSS/L3 CPU frequency vote must be re-issued once all
// seven cores are running, not only at early boot. The first vote is issued
// from the GPU-start path before the render threads; on SM8250 the SMP bring-up
// finishes later and resets the perf registers, so the early vote is lost.
// Re-probe once when armcpu_smp_running reaches 7, exactly as J716F's ramoops
// writer does. Idempotent: at most one re-vote per RAM boot.
static volatile uint32_t cpufreqRevoted;
static inline void cpufreqMaybeRevote(void) {
  if(cpufreqRevoted)return;
  if(__atomic_load_n(&armcpu_smp_running,__ATOMIC_ACQUIRE)<7)return;
  if(!__atomic_exchange_n(&cpufreqRevoted,1u,__ATOMIC_ACQ_REL))sheng_cpufreq_probe();
}
// Mirrors whether any real finger is currently down, so the global start
// function can refuse to inject over a live physical touch.
static volatile uint32_t gesturePhysDown;
// Panel geometry used to convert pixel arguments into the report's 0..32767
// space. Matches the known-good 1080x2520 NT36672C panel.
static constexpr uint32_t kPanelW=1080,kPanelH=2520,kNorm=32767;
static inline uint32_t normX(uint32_t px){return px>=kPanelW?kNorm:uint32_t(uint64_t(px)*kNorm/kPanelW);}
static inline uint32_t normY(uint32_t py){return py>=kPanelH?kNorm:uint32_t(uint64_t(py)*kNorm/kPanelH);}
static bool put(OSDictionary*d,const char*k,const char*v){
 OSString*s=OSString::withCString(v);if(!s)return false;bool ok=d->setObject(k,s);s->release();return ok;
}
static bool publishInputMatch(bool physical){
 bool&matched=physical?matchedPhysical:matchedHome;if(matched)return true;
 OSDictionary*d=OSDictionary::withCapacity(12),*p=OSDictionary::withCapacity(2);OSArray*a=OSArray::withCapacity(1);
 OSNumber*page=OSNumber::withNumber(physical?13:1,32),*usage=OSNumber::withNumber(physical?4:6,32),*score=OSNumber::withNumber(2,32);
 // Original20F66 Built-In orientation uses score2, above the generic score0.
 // Restrict it to this Product/Transport AND the descriptor's real usage pair.
 bool ok=d && p && a && page && usage && score && gIOCatalogue && put(d,"CFBundleIdentifier","com.apple.iokit.IOHIDFamily") &&
  put(d,"IOClass","IOHIDEventDriver") && put(d,"IOProviderClass","IOHIDInterface") && put(d,"Transport",physical?"SPI":"Virtual") &&
  put(p,"Product",physical?"NIO NT36672C physical touchscreen":"NIO explicit USB Home") &&
  (!physical || p->setObject("Built-In",kOSBooleanTrue)) && d->setObject("IOPropertyMatch",p) &&
  d->setObject("PrimaryUsagePage",page) && d->setObject("PrimaryUsage",usage) && d->setObject("IOProbeScore",score) &&
  d->setObject("HIDDefaultBehavior",kOSBooleanTrue) && a->setObject(d);
 if(ok)ok=gIOCatalogue->addDrivers(a,true);
 if(!physical)homeMatchStatus=ok?0:kIOReturnError;
 OSSafeReleaseNULL(score);OSSafeReleaseNULL(usage);OSSafeReleaseNULL(page);
 OSSafeReleaseNULL(a);OSSafeReleaseNULL(p);OSSafeReleaseNULL(d);matched=ok;return ok;
}
static IOService*registeredDriver(IORegistryEntry*root,unsigned depth){
 if(!depth)return nullptr;
 OSIterator*it=root->getChildIterator(gIOServicePlane);if(!it)return nullptr;IOService*found=nullptr;
 while(OSObject*o=it->getNextObject()){
  IORegistryEntry*e=OSDynamicCast(IORegistryEntry,o);if(!e)continue;
  IOService*s=OSDynamicCast(IOService,e);
  if(s && e->metaCast("IOHIDEventDriver") && !e->metaCast("AppleUserHIDEventService") &&
     (s->getState()&kIOServiceRegisteredState) && !s->isInactive()){found=s;found->retain();break;}
  if((found=registeredDriver(e,depth-1)))break;
 }
 it->release();return found;
}
}
namespace nio_edge20 {
// Actual20F66 original parser/event methods measured before compilation and
// again in the linked candidate. Only this physical driver's vptr is wrapped.
static constexpr unsigned slots=219,dispatchSlot=198;
static uintptr_t copied[slots+2];static IOService *bound;
static bool active[10],origin[10];static uint64_t reports;
static volatile int installStatus=-1;
static volatile uint32_t dispatches,begins,edgeBegins,marked,skipped;
struct Trace {uint32_t serial,id,phase,before,after;int32_t x,y;};
static Trace trace[32];static uint32_t traceLock,traceWritten;
template<typename R,typename... A>static R call(void *o,unsigned i,A... a){
 return reinterpret_cast<R(*)(void*,A...)>((*reinterpret_cast<uintptr_t**>(o))[i])(o,a...);
}
static bool eventABI(OSObject*o){
 if(!o || !o->metaCast("IOHIDEvent"))return false;
 const uintptr_t*t=*reinterpret_cast<uintptr_t**>(o);
 return reinterpret_cast<uintptr_t>(t)==NIO_EDGE_EVENT_TABLE && t[7]==NIO_EDGE_EVENT_META &&
  t[18]==NIO_EDGE_TYPE && t[23]==NIO_EDGE_INTEGER && t[24]==NIO_EDGE_SET_INTEGER &&
  t[25]==NIO_EDGE_FIXED && !t[37] && !t[38] && !t[39];
}
static void record(unsigned id,unsigned phase,unsigned before,unsigned after,int32_t x,int32_t y){
 if(__atomic_exchange_n(&traceLock,1u,__ATOMIC_ACQUIRE))return;
 const uint32_t n=traceWritten+1;trace[traceWritten%32]={n,id,phase,before,after,x,y};traceWritten=n;
 __atomic_store_n(&traceLock,0u,__ATOMIC_RELEASE);
}
static bool mark(OSObject*e){
 if(!eventABI(e) || call<uint32_t>(e,18)!=11){skipped=skipped+1;return false;}
 const unsigned id=uint32_t(call<int32_t,uint32_t,IOOptionBits>(e,23,0xb0005,0));
 if(id>=10){skipped=skipped+1;return false;}
 const uint32_t before=uint32_t(call<int32_t,uint32_t,IOOptionBits>(e,23,0xb0007,0));
 const bool touch=call<int32_t,uint32_t,IOOptionBits>(e,23,0xb0009,0)!=0;
 const int32_t x=call<int32_t,uint32_t,IOOptionBits>(e,25,0xb0000,0);
 const int32_t y=call<int32_t,uint32_t,IOOptionBits>(e,25,0xb0001,0);
 unsigned phase=0;
 if(touch && !active[id]){
  const unsigned type=uint32_t(call<int32_t,uint32_t,IOOptionBits>(e,23,0xb0006,0));
  // NIO physical panel67x157mm,3mm band. Origin is latched on the actual
  // first touch, never inferred when a center-start drag later reaches an edge.
  origin[id]=type==2 && x>=0 && x<=65536 && y>=0 && y<=65536 &&
   (x<=3*65536/67 || x>=65536-3*65536/67 || y<=3*65536/157 || y>=65536-3*65536/157);
  active[id]=true;phase=1;begins=begins+1;if(origin[id])edgeBegins=edgeBegins+1;
 }else if(!touch && active[id])phase=2;
 const bool edge=origin[id];const unsigned after=before|(edge?0x800u:0u);
 if(edge){call<void,uint32_t,int32_t,IOOptionBits>(e,24,0xb0007,int32_t(after),0);marked=marked+1;}
 if(phase)record(id,phase,before,after,x,y);
 if(!touch || (before&0x80u)){active[id]=false;origin[id]=false;}
 return edge;
}
static void dispatch(IOService*self,OSObject*e,IOOptionBits options){
 if(self==bound && eventABI(e) && call<uint32_t>(e,18)==11){
  dispatches=dispatches+1;
  OSArray*children=*reinterpret_cast<OSArray**>(reinterpret_cast<uint8_t*>(e)+24);
  bool edge=false;
  if(children && OSDynamicCast(OSArray,children) && children->getCount()<=12){
   for(unsigned i=0;i<children->getCount();++i)edge|=mark(children->getObject(i));
   if(edge){int32_t mask=call<int32_t,uint32_t,IOOptionBits>(e,23,0xb0007,0);
    call<void,uint32_t,int32_t,IOOptionBits>(e,24,0xb0007,mask|0x800,0);}
  }else if(!children)(void)mark(e);else skipped=skipped+1;
 }
 // Preserve original parser dispatch, including all vendor/non-touch events.
 reinterpret_cast<void(*)(IOService*,OSObject*,IOOptionBits)>(NIO_EDGE_DISPATCH)(self,e,options);
}
static bool install(IOService*d){
 if(bound){installStatus=bound==d?0:kIOReturnUnsupported;return bound==d;}
 if(!d)return false;
 const uintptr_t*t=*reinterpret_cast<uintptr_t**>(d);
 if(reinterpret_cast<uintptr_t>(t)!=NIO_EDGE_DRIVER_TABLE || t[7]!=NIO_EDGE_DRIVER_META ||
  t[dispatchSlot]!=NIO_EDGE_DISPATCH || t[219] || t[220] || t[221]){installStatus=kIOReturnUnsupported;return false;}
 memcpy(copied,t-2,sizeof(copied));copied[dispatchSlot+2]=reinterpret_cast<uintptr_t>(&dispatch);
 d->retain();bound=d;__atomic_store_n(reinterpret_cast<uintptr_t**>(d),copied+2,__ATOMIC_RELEASE);
 installStatus=0;return true;
}
static void report(char*out,size_t capacity){
 if(!out || !capacity)return;
 Trace rows[32];uint32_t count=0;
 if(__atomic_exchange_n(&traceLock,1u,__ATOMIC_ACQUIRE)){snprintf(out,capacity,"NIOEDGE20 snapshot-busy\n");return;}
 memcpy(rows,trace,sizeof(rows));count=traceWritten;__atomic_store_n(&traceLock,0u,__ATOMIC_RELEASE);
 int n=snprintf(out,capacity,"NIOEDGE20 installed=%u rc=%x original_slots=219 dispatches=%u begins=%u edge_begins=%u marked=%u skipped=%u physical_reports=%llu trace_written=%u band_mm=3 panel_mm=67x157 source=real20F66-physical-only\n",bound?1u:0u,installStatus,dispatches,begins,edgeBegins,marked,skipped,static_cast<unsigned long long>(reports),count);
 if(n<=0 || size_t(n)>=capacity)return;size_t used=size_t(n);
 for(unsigned i=count>32?count-32:0;i<count;++i){const Trace&t=rows[i%32];
  n=snprintf(out+used,capacity-used,"EDGE20 serial=%u id=%u phase=%s x_fixed=%d y_fixed=%d mask_before=%x mask_after=%x\n",t.serial,t.id,t.phase==1?"down":"up",t.x,t.y,t.before,t.after);
  if(n<=0 || size_t(n)>=capacity-used)return;used+=size_t(n);}
}
}
extern "C" void nio_touch_edge_report(char*out,size_t capacity){nio_edge20::report(out,capacity);}
class NioHidInput20F66 : public IOHIDDevice {
 OSDeclareDefaultStructors(NioHidInput20F66)
 IOWorkLoop*loop=nullptr;IOTimerEventSource*timer=nullptr;
 bool physical=false,homeDown=false,baseStarted=false;
 uint8_t buttons=0; // report 2 bits 1..3 from ButtonProbe (power/volume)
 uint32_t sequence=0;bool previous[11]={};uint16_t px[11]={},py[11]={};
 IOReturn send(const uint8_t*bytes,unsigned n){
  IOBufferMemoryDescriptor*b=IOBufferMemoryDescriptor::withBytes(bytes,n,kIODirectionNone);
  IOReturn rc=b?handleReport(b,0,0):kIOReturnNoMemory;OSSafeReleaseNULL(b);return rc;
 }
 void physicalTick(){
  cpufreqMaybeRevote();
  IOService*d=registeredDriver(this,4);physicalDriver=d?d->getRegistryEntryID():0;physicalDriverState=d?d->getState():0;
  physicalQualified=0;
  if(!d)return;
  bool classified=d->setProperty("Built-In",true) && d->setProperty("DisplayIntegrated",true) &&
   d->setProperty("PrimaryUsagePage",uint64_t(13),32) && d->setProperty("PrimaryUsage",uint64_t(4),32);
  OSNumber*page=OSDynamicCast(OSNumber,d->getProperty("PrimaryUsagePage"));
  OSNumber*usage=OSDynamicCast(OSNumber,d->getProperty("PrimaryUsage"));
  physicalQualified=classified && page && usage && page->unsigned32BitValue()==13 && usage->unsigned32BitValue()==4;
  if(physicalQualified)(void)nio_edge20::install(d);
  d->release();if(!physicalQualified)return;

  // Synthetic gesture takes priority over the sensor while it runs. Emit one
  // 62-byte digitizer report per tick: slot 1 only, tip switch 3=down/move,
  // 2=up, 16-bit x/y in 0..32767. iOS unlock/home swipes begin near the
  // bottom edge, so kind=2 marks the first frame with the edge hint bit that
  // nio_edge20::mark would set for a real edge-origin finger.
  if(gesture.active) {
    bool anyPhysical=false;for(unsigned id=1;id<=10;++id)anyPhysical|=previous[id];
    if(anyPhysical){gesture.active=0;} // never override a real finger
    else {
      const uint32_t total=gesture.frames?gesture.frames:1;
      const uint32_t f=gesture.frame;
      bool up=false;uint32_t x,y;
      if(f==0){x=gesture.x0;y=gesture.y0;}                       // touch down
      else if(f<=total){                                          // move
        const uint32_t t=(gesture.kind==0)?total:f;
        x=gesture.x0+uint32_t((int64_t(gesture.x1)-int64_t(gesture.x0))*int64_t(t)/int64_t(total));
        y=gesture.y0+uint32_t((int64_t(gesture.y1)-int64_t(gesture.y0))*int64_t(t)/int64_t(total));
      } else {up=true;x=gesture.x1;y=gesture.y1;}                 // lift
      uint8_t bytes[62]={3};
      bytes[1]=up?2:3;bytes[2]=0;                                 // slot id 0 -> finger 1
      bytes[3]=uint8_t(x);bytes[4]=uint8_t(x>>8);
      bytes[5]=uint8_t(y);bytes[6]=uint8_t(y>>8);
      bytes[61]=1;
      const IOReturn rc=send(bytes,sizeof(bytes));gesture.lastRc=rc;
      if(up){gesture.upRc++;gesture.active=0;gesture.results++;}
      else if(f==0)gesture.downRc++;
      else gesture.moveRc++;
      gesture.frame++;
      ++physicalReports;++nio_edge20::reports;
      return;
    }
  }

  NioTouchSnapshot f={};copyStatus=nio_nvt_copy_touch(&f);
  if(copyStatus || !f.sequence || f.sequence==sequence || f.count>10 || !f.max_x || !f.max_y)return;
  bool held[11]={};uint16_t x[11]={},y[11]={};
  for(unsigned i=0;i<f.count;++i){const auto&c=f.contacts[i];
   if(!c.id || c.id>10 || held[c.id] || c.x>f.max_x || c.y>f.max_y)return;
   held[c.id]=true;x[c.id]=uint64_t(c.x)*32767/f.max_x;y[c.id]=uint64_t(c.y)*32767/f.max_y;
  }
  uint8_t bytes[62]={3};unsigned used=0,nd=0,nm=0,nu=0;
  for(unsigned id=1;id<=10;++id){if(!held[id] && !previous[id])continue;
   uint8_t*p=bytes+1+6*used++;p[0]=held[id]?3:2;p[1]=id-1;
   unsigned xx=held[id]?x[id]:px[id],yy=held[id]?y[id]:py[id];
   p[2]=xx;p[3]=xx>>8;p[4]=yy;p[5]=yy>>8;
   if(held[id]){if(previous[id])++nm;else ++nd;}else ++nu;
  }
  if(!used){sequence=f.sequence;return;}
  bytes[61]=used;reportStatus=send(bytes,sizeof(bytes));++physicalReports;++nio_edge20::reports;
  if(reportStatus)return; // Failed releases keep the previous state for retry.
  sequence=f.sequence;downs+=nd;moves+=nm;ups+=nu;
  unsigned physDown=0;
  for(unsigned id=1;id<=10;++id){previous[id]=held[id];if(held[id]){px[id]=x[id];py[id]=y[id];physDown=1;}}
  __atomic_store_n(&gesturePhysDown,physDown,__ATOMIC_RELEASE);
 }
 // ButtonProbe's IRQ thread calls this on every change of the pressed set.
 // Single-thread it through the same work loop that owns handleReport(), as
 // the validated J716F NativeHidInput does, so report 2 is serialised with
 // the explicit Home press/release reports.
 static void buttonsNotify(void *context,uint32_t mask) {
  NioHidInput20F66 *self=static_cast<NioHidInput20F66 *>(context);
  if(self && self->loop)self->loop->runAction(&NioHidInput20F66::buttonsAction,self,
   reinterpret_cast<void *>(uintptr_t(mask)),nullptr,nullptr,nullptr);
 }
 static IOReturn buttonsAction(OSObject *owner,void *arg0,void *,void *,void *) {
  NioHidInput20F66 *self=OSDynamicCast(NioHidInput20F66,owner);if(!self)return kIOReturnSuccess;
  self->buttons=uint8_t(uintptr_t(arg0)&0xeu);
  __atomic_store_n(&buttonsMask,uint32_t(self->buttons),__ATOMIC_RELEASE);
  const uint8_t report[]={2,uint8_t((self->homeDown?1u:0u)|self->buttons)};
  const IOReturn rc=self->send(report,sizeof(report));
  __atomic_store_n(&buttonsStatus,uint32_t(rc),__ATOMIC_RELEASE);
  __atomic_fetch_add(&buttonsReports,1u,__ATOMIC_RELAXED);
  return kIOReturnSuccess;
 }
 static void tick(OSObject*owner,IOTimerEventSource*source){
  auto*self=OSDynamicCast(NioHidInput20F66,owner);if(!self)return;
  if(self->physical){
    self->physicalTick();
    // While a synthetic gesture is running, drive the report cadence fast
    // enough to exercise the full 90 Hz panel. handleReport() costs ~16 ms,
    // so a 4 ms timer yields ~20-30 ms per frame in practice; the physical
    // path keeps its original 16 ms cadence when idle.
    // A tap (kind=0) is only 3 frames, so at 4 ms it lasts ~12 ms and UIKit
    // filters it out as noise. Keep the idle 16 ms cadence for taps so the
    // down/up separation is ~48 ms, which iOS accepts as a real tap. Swipes
    // keep the fast cadence to reach 90 Hz.
    source->setTimeoutMS(__atomic_load_n(&gesture.active,__ATOMIC_ACQUIRE)
                         ? (gesture.kind==0 ? 16u : 4u) : 16u);
    return;
  }
  ++homeTicks;
  IOService*d=registeredDriver(self,4);homeDriver=d?d->getRegistryEntryID():0;homeDriverState=d?d->getState():0;if(d)d->release();
  if(self->homeDown || (homeDriver && __atomic_exchange_n(&homePending,0u,__ATOMIC_ACQ_REL))){
   const uint8_t report[]={2,uint8_t((self->homeDown?0:1)|self->buttons)};IOReturn rc=self->send(report,sizeof(report));
   if(self->homeDown){upStatus=rc;if(!rc){++homeUps;self->homeDown=false;}}
   else{downStatus=rc;++homeDowns;self->homeDown=true;}
  }
  source->setTimeoutMS(100);
 }
public:
 void choosePhysical(){physical=true;}
 IOWorkLoop*getWorkLoop()const override{return loop;}
 OSString*newTransportString()const override{return OSString::withCString(physical?"SPI":"Virtual");}
 OSString*newProductString()const override{return OSString::withCString(physical?"NIO NT36672C physical touchscreen":"NIO explicit USB Home");}
 IOReturn newReportDescriptor(IOMemoryDescriptor**out)const override{
  if(!out)return kIOReturnBadArgument;
  *out=IOBufferMemoryDescriptor::withBytes(physical?physicalDescriptor:homeDescriptor,
   physical?sizeof(physicalDescriptor):sizeof(homeDescriptor),kIODirectionNone);
  return *out?kIOReturnSuccess:kIOReturnNoMemory;
 }
 bool start(IOService*provider)override{
  loop=IOWorkLoop::workLoop();if(!loop)return false;
  if(!setProperty("HIDDefaultBehavior",true) || !setProperty("Product",physical?"NIO NT36672C physical touchscreen":"NIO explicit USB Home"))return false;
  if(physical && (!setProperty("Built-In",true) || !setProperty("DisplayIntegrated",true)))return false;
  if(!IOHIDDevice::start(provider))return false;baseStarted=true;
  timer=IOTimerEventSource::timerEventSource(this,&NioHidInput20F66::tick);
  if(!timer || loop->addEventSource(timer)){OSSafeReleaseNULL(timer);IOHIDDevice::stop(provider);baseStarted=false;return false;}
  if(!physical && &native_buttons_set_sink){
   native_buttons_set_sink(&NioHidInput20F66::buttonsNotify,this);
   __atomic_store_n(&buttonsSink,1u,__ATOMIC_RELEASE);
  }
  timer->setTimeoutMS(100);return true;
 }
 void stop(IOService*provider)override{
  if(!physical && &native_buttons_set_sink){
   native_buttons_set_sink(nullptr,nullptr);
   __atomic_store_n(&buttonsSink,0u,__ATOMIC_RELEASE);
  }
  if(timer){timer->cancelTimeout();loop->removeEventSource(timer);OSSafeReleaseNULL(timer);}
  if(baseStarted){IOHIDDevice::stop(provider);baseStarted=false;}
 }
 void free()override{OSSafeReleaseNULL(loop);IOHIDDevice::free();}
};
OSDefineMetaClassAndStructors(NioHidInput20F66,IOHIDDevice)
namespace {
static NioHidInput20F66*physicalDevice,*homeDevice;
static int create(bool physical,NioHidInput20F66**out){
 if(*out)return 0;
 if(nio_hid_stage!=3 || nio_hid_family_status || nio_hid_event_status)return kIOReturnNotReady;
 const OSSymbol*name=OSSymbol::withCString("IOHIDDevice");const OSMetaClass*base=name?OSMetaClass::getMetaClassWithName(name):nullptr;
 bool correct=base && base->getClassSize()==0xd0;OSSafeReleaseNULL(name);if(!correct)return kIOReturnUnsupported;
 if(!metaReady){void*h=OSMetaClass::preModLoad(g_kernel_kmod_info.name);if(!h)return kIOReturnError;
  nio_hid20_static_init();int rc=OSMetaClass::postModLoad(h);if(rc)return rc;metaReady=true;}
 // R95 late USB device stayed pending with driver=0. Narrowly match only
 // this board's actual Product/Transport before publishing either device.
 if(!publishInputMatch(physical))return kIOReturnError;
 OSDictionary*m=IOService::serviceMatching("IOHIDResource");IOService*r=m?IOService::copyMatchingService(m):nullptr;OSSafeReleaseNULL(m);
 if(!r)return kIOReturnNotFound;
 NioHidInput20F66*d=new NioHidInput20F66;if(d && physical)d->choosePhysical();
 bool init=d && d->init(),attached=init && d->attach(r),started=attached && d->start(r);
 if(started)*out=d;else{if(attached)d->detach(r);OSSafeReleaseNULL(d);}
 r->release();return started?0:kIOReturnError;
}
}
extern "C" void nio_virtual_home_report(char*out,size_t capacity,bool request){
 if(!out || !capacity)return;
 if(request){homeStatus=create(false,&homeDevice);
  if(!homeStatus){if(requests>=16)homeStatus=kIOReturnNoResources;
   else if(__atomic_load_n(&homePending,__ATOMIC_ACQUIRE))homeStatus=kIOReturnBusy;
   else{++requests;__atomic_store_n(&homePending,1u,__ATOMIC_RELEASE);}}}
 snprintf(out,capacity,"VIRTUALHOME ready=%u driver=%llu status=%x pending=%u commands=%u down=%u/%x up=%u/%x physical_touch=0 source=explicit-USB-only match_rc=%x driver_state=%x ticks=%u\n",
  homeDevice?1u:0u,homeDriver,homeStatus,homePending,requests,homeDowns,downStatus,homeUps,upStatus,homeMatchStatus,homeDriverState,homeTicks);
}
extern "C" void nio_buttons_hid_report(char*out,size_t capacity){
 if(!out || !capacity)return;
 snprintf(out,capacity,"BUTTONSHID sink=%u mask=%x reports=%u status=%x report2=menu/power/volup/voldown source=ButtonProbe\n",
  __atomic_load_n(&buttonsSink,__ATOMIC_ACQUIRE),__atomic_load_n(&buttonsMask,__ATOMIC_ACQUIRE),
  __atomic_load_n(&buttonsReports,__ATOMIC_ACQUIRE),__atomic_load_n(&buttonsStatus,__ATOMIC_ACQUIRE));
}
namespace {
static void tree(IORegistryEntry*root,unsigned depth,unsigned&nodes,char*out,size_t capacity,size_t&used){
 if(!root || depth>4 || nodes>=24 || used+200>=capacity)return;++nodes;
 IOService*s=OSDynamicCast(IOService,root);
 int n=snprintf(out+used,capacity-used,"HIDNODE depth=%u id=%llu class=%s name=%s state=%x bridge=%u\n",
  depth,root->getRegistryEntryID(),root->getMetaClass()->getClassName(),root->getName(),s?s->getState():0,
  root->metaCast("AppleUserHIDEventService")?1u:0u);
 if(n<=0 || size_t(n)>=capacity-used)return;used+=size_t(n);
 OSIterator*it=root->getChildIterator(gIOServicePlane);if(!it)return;
 while(OSObject*o=it->getNextObject())tree(OSDynamicCast(IORegistryEntry,o),depth+1,nodes,out,capacity,used);
 it->release();
}
}
extern "C" void nio_touch_tree_report(char*out,size_t capacity){
 if(!out || !capacity)return;out[0]=0;size_t used=0;unsigned nodes=0;
 tree(homeDevice,0,nodes,out,capacity,used);tree(physicalDevice,0,nodes,out,capacity,used);
 if(!nodes)snprintf(out,capacity,"HIDTREE no published board input devices\n");
}
extern "C" void nio_physical_hid_report(char*out,size_t capacity,bool request){
 if(!out || !capacity)return;if(request)physicalStatus=create(true,&physicalDevice);
 snprintf(out,capacity,"PHYSICALHID ready=%u driver=%llu status=%x copy_rc=%d reports=%u report_rc=%x down=%u move=%u up=%u source=validated-sensor-only driver_state=%x qualified=%u original20F66=1\n",
  physicalDevice?1u:0u,physicalDriver,physicalStatus,copyStatus,physicalReports,reportStatus,downs,moves,ups,physicalDriverState,physicalQualified);
}

// USB-console-triggered synthetic gestures. kind: 0=tap, 1=swipe, 2=edge
// swipe (unlock/home); coordinates are pixel values in the 1080x2520 panel.
// Returns 0 when a gesture was armed, non-zero if the driver is not ready or
// a gesture is still in flight. All injection is bounded and self-terminating.
extern "C" int nio_touch_gesture_start(uint32_t kind,uint32_t x0,uint32_t y0,
                                        uint32_t x1,uint32_t y1,uint32_t steps){
  if(!physicalDevice || !physicalQualified)return -1;
  if(__atomic_load_n(&gesture.active,__ATOMIC_ACQUIRE))return -2;
  if(__atomic_load_n(&gesturePhysDown,__ATOMIC_ACQUIRE))return -3;
  if(steps<1)steps=1;if(steps>64)steps=64;
  gesture.kind=kind;gesture.x0=normX(x0);gesture.y0=normY(y0);
  gesture.x1=normX(x1);gesture.y1=normY(y1);
  gesture.frames=steps;gesture.frame=0;gesture.downRc=0;gesture.moveRc=0;gesture.upRc=0;
  gesture.lastRc=0;__atomic_store_n(&gesture.active,1u,__ATOMIC_RELEASE);
  return 0;
}
extern "C" void nio_touch_gesture_report(char*out,size_t capacity){
 if(!out || !capacity)return;
 snprintf(out,capacity,"GESTURE active=%u kind=%u frame=%u/%u x0=%u y0=%u x1=%u y1=%u results=%u down=%u move=%u up=%u last_rc=%x norm=%ux%u ready=%u\n",
  __atomic_load_n(&gesture.active,__ATOMIC_ACQUIRE),gesture.kind,gesture.frame,gesture.frames,
  gesture.x0,gesture.y0,gesture.x1,gesture.y1,gesture.results,
  gesture.downRc,gesture.moveRc,gesture.upRc,gesture.lastRc,kPanelW,kPanelH,
  physicalDevice&&physicalQualified?1u:0u);
}
