// SPDX-License-Identifier: BSD-2-Clause-Patent
// Original20F66 HID parser, actual NIO sensor snapshots; USB Home is explicit.
#include "NioHidDeviceABI20F66.h"
#include "NioTouchSnapshot.h"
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
namespace {
static const uint8_t homeDescriptor[]={
 0x05,0x01,0x09,0x06,0xa1,0x01,0x85,0x01,
 0x05,0x07,0x19,0xe0,0x29,0xe7,0x15,0x00,0x25,0x01,0x75,0x01,0x95,0x08,0x81,0x02,
 0x75,0x08,0x95,0x01,0x81,0x03,0x19,0x00,0x29,0x65,0x15,0x00,0x25,0x65,
 0x75,0x08,0x95,0x06,0x81,0x00,0x85,0x02,0x05,0x0c,0x09,0x40,
 0x15,0x00,0x25,0x01,0x75,0x01,0x95,0x01,0x81,0x02,0x75,0x07,0x95,0x01,0x81,0x03,0xc0};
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
class NioHidInput20F66 : public IOHIDDevice {
 OSDeclareDefaultStructors(NioHidInput20F66)
 IOWorkLoop*loop=nullptr;IOTimerEventSource*timer=nullptr;
 bool physical=false,homeDown=false,baseStarted=false;
 uint32_t sequence=0;bool previous[11]={};uint16_t px[11]={},py[11]={};
 IOReturn send(const uint8_t*bytes,unsigned n){
  IOBufferMemoryDescriptor*b=IOBufferMemoryDescriptor::withBytes(bytes,n,kIODirectionNone);
  IOReturn rc=b?handleReport(b,0,0):kIOReturnNoMemory;OSSafeReleaseNULL(b);return rc;
 }
 void physicalTick(){
  IOService*d=registeredDriver(this,4);physicalDriver=d?d->getRegistryEntryID():0;physicalDriverState=d?d->getState():0;
  physicalQualified=0;
  if(!d)return;
  bool classified=d->setProperty("Built-In",true) && d->setProperty("DisplayIntegrated",true) &&
   d->setProperty("PrimaryUsagePage",uint64_t(13),32) && d->setProperty("PrimaryUsage",uint64_t(4),32);
  OSNumber*page=OSDynamicCast(OSNumber,d->getProperty("PrimaryUsagePage"));
  OSNumber*usage=OSDynamicCast(OSNumber,d->getProperty("PrimaryUsage"));
  physicalQualified=classified && page && usage && page->unsigned32BitValue()==13 && usage->unsigned32BitValue()==4;
  d->release();if(!physicalQualified)return;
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
  bytes[61]=used;reportStatus=send(bytes,sizeof(bytes));++physicalReports;
  if(reportStatus)return; // Failed releases keep the previous state for retry.
  sequence=f.sequence;downs+=nd;moves+=nm;ups+=nu;
  for(unsigned id=1;id<=10;++id){previous[id]=held[id];if(held[id]){px[id]=x[id];py[id]=y[id];}}
 }
 static void tick(OSObject*owner,IOTimerEventSource*source){
  auto*self=OSDynamicCast(NioHidInput20F66,owner);if(!self)return;
  if(self->physical){self->physicalTick();source->setTimeoutMS(16);return;}
  ++homeTicks;
  IOService*d=registeredDriver(self,4);homeDriver=d?d->getRegistryEntryID():0;homeDriverState=d?d->getState():0;if(d)d->release();
  if(self->homeDown || (homeDriver && __atomic_exchange_n(&homePending,0u,__ATOMIC_ACQ_REL))){
   const uint8_t report[]={2,uint8_t(self->homeDown?0:1)};IOReturn rc=self->send(report,sizeof(report));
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
  timer->setTimeoutMS(100);return true;
 }
 void stop(IOService*provider)override{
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
