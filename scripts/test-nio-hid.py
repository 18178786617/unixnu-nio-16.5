#!/usr/bin/env python3
"""Compile actual20F66 input publisher; execute sensor/release paths with API doubles.

Actual207-slot compilation against8796 headers is separately mandatory in CI.
No host struct layout is accepted as the kernel ABI.
"""
import argparse
import ctypes
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
DEVICE=Path(__file__).resolve().parents[1]

def run(cmd):
    r=subprocess.run(list(map(str,cmd)),capture_output=True,text=True)
    if r.returncode:raise RuntimeError('Input test compile failed: '+str(cmd)+'\n'+r.stdout+r.stderr)
    return r.stdout

PREFIX=r'''#include <stdint.h>
#include <stddef.h>
extern "C" void*memcpy(void*d,const void*s,size_t n){for(size_t i=0;i<n;++i)((volatile unsigned char*)d)[i]=((const unsigned char*)s)[i];return d;}
extern "C" void*memset(void*d,int c,size_t n){for(size_t i=0;i<n;++i)((volatile unsigned char*)d)[i]=(unsigned char)c;return d;}
extern "C" int memcmp(const void*a,const void*b,size_t n){for(size_t i=0;i<n;++i)if(((const unsigned char*)a)[i]!=((const unsigned char*)b)[i])return 1;return 0;}
static int snprintf(char*p,size_t n,const char*,...){if(n)*p=0;return 0;}
using UInt32=uint32_t;using UInt64=uint64_t;using IOOptionBits=unsigned;using IOReturn=int;
constexpr int kIOReturnSuccess=0,kIOReturnUnsupported=-1,kIOReturnNoMemory=-2,kIOReturnBadArgument=-3,kIOReturnNotReady=-4,kIOReturnError=-5,kIOReturnNotFound=-6,kIOReturnNoResources=-7,kIOReturnBusy=-8;
constexpr unsigned kIOServiceRegisteredState=2,kIODirectionNone=0;
static unsigned sent,starts,stops,catalogCalls,matchKinds;static int sendStatus;static bool childReady=true,baseReady=true,catalogOK=true;
static uint8_t lastBytes[64];static unsigned lastSize;
alignas(16) static unsigned char pool[65536];static unsigned poolAt;
void*operator new(size_t n){void*p=pool+poolAt;poolAt+=(unsigned(n)+15)&~15U;return p;}
void operator delete(void*)noexcept{}
extern "C" int atexit(void(*)(void)){return 0;} // Test-only no-entry DLL, explicit object lifetimes.
#define OSDeclareDefaultStructors(n)
#define OSDefineMetaClassAndStructors(n,b)
#define OSDynamicCast(T,p) static_cast<T*>(p)
#define OSSafeReleaseNULL(p) do{if(p)(p)->release();p=nullptr;}while(0)
struct OSMetaClass{static void*preModLoad(const char*){return (void*)1;}static int postModLoad(void*){return 0;}static const OSMetaClass*getMetaClassWithName(const struct OSSymbol*){static OSMetaClass m;return &m;}unsigned getClassSize()const{return 208;}const char*getClassName()const{return "TestClass";}};
struct OSObject{virtual ~OSObject(){}virtual const void*metaCast(const char*)const{return nullptr;}void retain()const{}void release()const{}};
struct OSSymbol:OSObject{static const OSSymbol*withCString(const char*){static OSSymbol s;return &s;}};
static bool same(const char*a,const char*b){while(*a && *a==*b){++a;++b;}return *a==*b;}
struct OSString:OSObject{const char*value;static OSString*withCString(const char*v){auto*s=new OSString;s->value=v;return s;}};
struct OSNumber:OSObject{unsigned value=0;static OSNumber*withNumber(unsigned v,unsigned bits){if(bits!=32)return nullptr;auto*n=new OSNumber;n->value=v;return n;}unsigned unsigned32BitValue()const{return value;}};
static OSObject boolean;
static OSObject*kOSBooleanTrue=&boolean;
struct OSDictionary:OSObject{struct Pair{const char*k;OSObject*v;}items[12];unsigned count=0;static OSDictionary*withCapacity(unsigned){return new OSDictionary;}bool setObject(const char*k,OSObject*v){if(count>=12)return false;items[count++]={k,v};return true;}OSObject*get(const char*k){for(unsigned i=0;i<count;++i)if(same(k,items[i].k))return items[i].v;return nullptr;}};
struct OSArray:OSObject{OSObject*last=nullptr;static OSArray*withCapacity(unsigned){return new OSArray;}bool setObject(OSObject*o){last=o;return true;}unsigned getCount(){return last?1:0;}OSObject*getObject(unsigned i){return i?nullptr:last;}};
#define NIO_EDGE_EVENT_TABLE 1ULL
#define NIO_EDGE_EVENT_META 2ULL
#define NIO_EDGE_TYPE 3ULL
#define NIO_EDGE_INTEGER 4ULL
#define NIO_EDGE_SET_INTEGER 5ULL
#define NIO_EDGE_FIXED 6ULL
#define NIO_EDGE_DRIVER_TABLE 7ULL
#define NIO_EDGE_DRIVER_META 8ULL
#define NIO_EDGE_DISPATCH 9ULL
struct OSIterator:OSObject{OSObject*object=nullptr;bool used=false;OSObject*getNextObject(){if(used)return nullptr;used=true;return object;}};
struct IORegistryEntry:OSObject{
 virtual const void*metaCast(const char*)const{return (void*)1;}
 virtual unsigned getState()const{return kIOServiceRegisteredState;}
 virtual bool isInactive()const{return false;}
 uint64_t getRegistryEntryID()const{return 123;}
 const char*getName()const{return "TestInput";}const OSMetaClass*getMetaClass()const{static OSMetaClass m;return &m;}
 OSIterator*getChildIterator(const char*);
 OSObject*getProperty(const char*k){static OSNumber page,usage;page.value=13;usage.value=4;return k[12]=='P'?(OSObject*)&page:(OSObject*)&usage;}
 bool setProperty(const char*,bool){return true;}
 bool setProperty(const char*,const char*){return true;}
 bool setProperty(const char*,uint64_t,unsigned){return true;}
};
struct IOService:IORegistryEntry{
 static OSDictionary*serviceMatching(const char*){return OSDictionary::withCapacity(1);}
 static IOService*copyMatchingService(OSDictionary*){static IOService r;return &r;}
 virtual bool init(OSDictionary* = nullptr){return true;}
 bool attach(IOService*){return true;}void detach(IOService*){}
 virtual bool start(IOService*){return true;}
 virtual void stop(IOService*){}
 virtual void free(){}
 virtual struct IOWorkLoop*getWorkLoop()const{return nullptr;}
};
struct Driver:IOService{const void*metaCast(const char*s)const override{return s[0]=='A'?nullptr:(void*)1;}};
static Driver driver;
OSIterator*IORegistryEntry::getChildIterator(const char*){static OSIterator i;i.used=false;i.object=childReady?&driver:nullptr;return &i;}
static const char*gIOServicePlane="IOService";
struct Catalogue{bool addDrivers(OSArray*a,bool match){++catalogCalls;if(!catalogOK || !match || !a->last)return false;
 auto*d=static_cast<OSDictionary*>(a->last);auto*t=static_cast<OSString*>(d->get("Transport"));auto*p=static_cast<OSDictionary*>(d->get("IOPropertyMatch"));auto*product=p?static_cast<OSString*>(p->get("Product")):nullptr;
 auto*page=static_cast<OSNumber*>(d->get("PrimaryUsagePage"));auto*usage=static_cast<OSNumber*>(d->get("PrimaryUsage"));auto*score=static_cast<OSNumber*>(d->get("IOProbeScore"));
 if(!t || !product || !page || !usage || !score || score->value!=2 || !d->get("IOClass") || !d->get("IOProviderClass") || d->get("IOMatchDefer"))return false;
 if(same(t->value,"SPI") && same(product->value,"NIO NT36672C physical touchscreen") && page->value==13 && usage->value==4){matchKinds|=1;return true;}
 if(same(t->value,"Virtual") && same(product->value,"NIO explicit USB Home") && page->value==1 && usage->value==6){matchKinds|=2;return true;}
 return false;}};
static Catalogue catalog;static Catalogue*gIOCatalogue=&catalog;
struct IOMemoryDescriptor:OSObject{const void*bytes;unsigned n;};
struct IOBufferMemoryDescriptor:IOMemoryDescriptor{static IOBufferMemoryDescriptor*withBytes(const void*b,unsigned n,unsigned){static IOBufferMemoryDescriptor d;d.bytes=b;d.n=n;return &d;}};
struct IOHIDDevice:IOService{
 virtual OSString*newTransportString()const{return nullptr;}
 virtual OSString*newProductString()const{return nullptr;}
 virtual IOReturn newReportDescriptor(IOMemoryDescriptor**)const=0;
 IOReturn handleReport(IOMemoryDescriptor*b,unsigned,unsigned){++sent;lastSize=b->n;memcpy(lastBytes,b->bytes,b->n);return sendStatus;}
 bool start(IOService*)override{++starts;return baseReady;}
 void stop(IOService*)override{++stops;}
};
struct IOTimerEventSource:OSObject{using Action=void(*)(OSObject*,IOTimerEventSource*);OSObject*owner;Action action;void setTimeoutMS(unsigned){}void cancelTimeout(){}static IOTimerEventSource*timerEventSource(OSObject*o,Action a){auto*p=new IOTimerEventSource;p->owner=o;p->action=a;return p;}};
struct IOWorkLoop:OSObject{using Action=IOReturn(*)(OSObject*,void*,void*,void*,void*);IOTimerEventSource*timer=nullptr;static IOWorkLoop*workLoop(){return new IOWorkLoop;}int addEventSource(IOTimerEventSource*t){timer=t;return 0;}void removeEventSource(IOTimerEventSource*){}void fire(){timer->action(timer->owner,timer);}IOReturn runAction(Action a,OSObject*target,void*a0=nullptr,void*a1=nullptr,void*a2=nullptr,void*a3=nullptr){return a(target,a0,a1,a2,a3);}};
struct NioTouchSnapshot{uint32_t sequence,count,max_x,max_y;struct Contact{uint32_t id,x,y;}contacts[10];};
static NioTouchSnapshot sample;static int snapshotStatus;
extern "C" int nio_nvt_copy_touch(NioTouchSnapshot*out){*out=sample;return snapshotStatus;}
struct kmod_info_t{char name[64];};
extern "C"{kmod_info_t g_kernel_kmod_info;volatile uint32_t nio_hid_stage=3;volatile int nio_hid_family_status=0,nio_hid_event_status=0;}
'''
SUFFIX=r'''
// Host doubles for the weak-import CPU-frequency hooks the physical tick reads
// once all seven SM8250 cores are up. Defined after the weak_import declaration
// in the actual source so the declaration precedes the definition.
extern "C" volatile uint32_t armcpu_smp_running=7;
extern "C" void sheng_cpufreq_probe(void){}
extern "C" void nio_hid20_static_init(void){}
// ButtonProbe sink double: the actual HID source registers this in start().
static void (*testButtonSink)(void*,uint32_t);static void*testButtonCtx;
extern "C" void native_buttons_set_sink(void(*s)(void*,uint32_t),void*c){testButtonSink=s;testButtonCtx=c;}
static unsigned xy(unsigned at){return lastBytes[at]|(unsigned(lastBytes[at+1])<<8);}
static void fire(NioHidInput20F66&d){d.getWorkLoop()->fire();}
static int controls(){
 IOService r;NioHidInput20F66 physical;physical.choosePhysical();
 if(!physical.init() || !physical.start(&r))return 1;
 sample={};sample.sequence=1;sample.max_x=1080;sample.max_y=2520;sent=0;fire(physical);if(sent)return 2;
 sample.sequence=2;sample.count=1;sample.contacts[0]={1,540,1260};fire(physical);
 if(sent!=1 || lastSize!=62 || lastBytes[0]!=3 || lastBytes[1]!=3 || lastBytes[2]!=0 || lastBytes[61]!=1 || xy(3)!=16383 || xy(5)!=16383 || downs!=1)return 3;
 fire(physical);if(sent!=1)return 4;
 sample.sequence=3;sample.contacts[0].x=1081;fire(physical);if(sent!=1)return 5;
 sample.contacts[0].x=1080;sample.count=2;sample.contacts[1]=sample.contacts[0];fire(physical);if(sent!=1)return 6;
 sample.count=1;sample.contacts[0].x=1080;sample.contacts[0].y=2520;fire(physical);if(sent!=2 || moves!=1 || xy(3)!=32767 || xy(5)!=32767)return 7;
 sample.sequence=4;sample.count=0;sendStatus=-5;fire(physical);if(sent!=3 || ups)return 8;
 sendStatus=0;fire(physical);if(sent!=4 || ups!=1 || lastBytes[1]!=2 || xy(3)!=32767 || xy(5)!=32767)return 9;
 sample.sequence=5;sample.count=11;fire(physical);if(sent!=4)return 10;
 sample.count=1;sample.contacts[0]={0,0,0};fire(physical);if(sent!=4)return 11;
 sample.contacts[0]={11,0,0};fire(physical);if(sent!=4)return 12;
 sample.contacts[0]={2,0,0};snapshotStatus=-16;fire(physical);if(sent!=4)return 13;snapshotStatus=0;
 sample.max_x=0;fire(physical);if(sent!=4)return 14;sample.max_x=1080;
 childReady=false;fire(physical);if(sent!=4)return 15;childReady=true;fire(physical);if(sent!=5 || downs!=2)return 16;
 physical.stop(&r);
 NioHidInput20F66 home;if(!home.init() || !home.start(&r))return 17;
 // The explicit Home HID is also the physical button Consumer Control sink:
 // report 2 bits 1..3 are power/volume, bit 0 stays the explicit Home press.
 if(!testButtonSink || testButtonCtx!=&home)return 31;
 unsigned bsent=sent;
 testButtonSink(testButtonCtx,2u); // power down
 if(sent!=bsent+1 || lastSize!=2 || lastBytes[0]!=2 || lastBytes[1]!=2 || buttonsMask!=2u)return 32;
 testButtonSink(testButtonCtx,0u); // all released
 if(sent!=bsent+2 || lastBytes[1]!=0 || buttonsMask!=0u)return 33;
 unsigned before=sent;fire(home);if(sent!=before)return 18;
 homePending=1;fire(home);if(sent!=before+1 || lastBytes[0]!=2 || lastBytes[1]!=1 || homeDowns!=1)return 19;
 sendStatus=-5;fire(home);if(homeUps)return 20;sendStatus=0;fire(home);if(homeUps!=1 || lastBytes[1])return 21;
 home.stop(&r);if(testButtonSink || testButtonCtx)return 34;if(starts!=2 || stops!=2)return 22;
 catalogCalls=matchKinds=0;matchedPhysical=matchedHome=false;
 if(!publishInputMatch(true) || !publishInputMatch(false) || catalogCalls!=2 || matchKinds!=3 || homeMatchStatus)return 23;
 if(!publishInputMatch(true) || !publishInputMatch(false) || catalogCalls!=2)return 24;
 matchedHome=false;catalogOK=false;if(publishInputMatch(false) || matchedHome || !homeMatchStatus)return 25;catalogOK=true;
 if(!publishInputMatch(false) || !matchedHome || homeMatchStatus)return 26;
 NioHidInput20F66 late;if(!late.start(&r))return 27;
 unsigned old=sent;childReady=false;homePending=1;fire(late);if(sent!=old || !homePending || homeDriver)return 28;
 childReady=true;fire(late);if(sent!=old+1 || homePending || !homeDriver || !homeDriverState)return 29;
 fire(late);if(sent!=old+2 || homeDowns!=2 || homeUps!=2)return 30;late.stop(&r);
 return 0;
}
'''

def edge_controls(text,cc,target,flags,zig):
    """Run the exact edge namespace with owned API/table doubles, not kernel ABI."""
    actual=text[text.index('namespace nio_edge20 {'):text.index('extern "C" void nio_touch_edge_report')]
    prefix=r'''#include <stdint.h>
#include <stddef.h>
extern "C" void*memcpy(void*d,const void*s,size_t n){for(size_t i=0;i<n;++i)((volatile uint8_t*)d)[i]=((const uint8_t*)s)[i];return d;}
static int snprintf(char*p,size_t n,const char*,...){if(n)*p=0;return 0;}
using IOOptionBits=unsigned;static constexpr int kIOReturnUnsupported=-1;
struct OSArray;
struct OSObject{uintptr_t*vptr;uint64_t pad;void*data;OSArray*children;unsigned kind;void retain(){}const void*metaCast(const char*){return kind==1?this:nullptr;}};
struct IOService:OSObject{};
struct OSArray:OSObject{OSObject*items[12];unsigned count;unsigned getCount(){return count;}OSObject*getObject(unsigned i){return i<count?items[i]:nullptr;}};
#define OSDynamicCast(T,p) ((p)&&((p)->kind==2)?static_cast<T*>(p):nullptr)
struct Event:OSObject{unsigned type,id,transducer,mask,touch;int32_t x,y;};
static uintptr_t driverTable[224],eventTable[42];static unsigned forwarded,lastOptions;
static void originalDispatch(IOService*,OSObject*,IOOptionBits o){++forwarded;lastOptions=o;}
static unsigned eventType(void*p){return static_cast<Event*>(p)->type;}
static int32_t eventInteger(void*p,uint32_t k,IOOptionBits){Event*e=static_cast<Event*>(p);return k==0xb0005?e->id:k==0xb0006?e->transducer:k==0xb0007?e->mask:k==0xb0009?e->touch:0;}
static void eventSet(void*p,uint32_t k,int32_t v,IOOptionBits){if(k!=0xb0007)__builtin_trap();static_cast<Event*>(p)->mask=v;}
static int32_t eventFixed(void*p,uint32_t k,IOOptionBits){return k==0xb0000?static_cast<Event*>(p)->x:static_cast<Event*>(p)->y;}
#define NIO_EDGE_DRIVER_TABLE reinterpret_cast<uintptr_t>(driverTable+2)
#define NIO_EDGE_DRIVER_META 12345u
#define NIO_EDGE_DISPATCH reinterpret_cast<uintptr_t>(&originalDispatch)
#define NIO_EDGE_EVENT_TABLE reinterpret_cast<uintptr_t>(eventTable+2)
#define NIO_EDGE_EVENT_META 23456u
#define NIO_EDGE_TYPE reinterpret_cast<uintptr_t>(&eventType)
#define NIO_EDGE_INTEGER reinterpret_cast<uintptr_t>(&eventInteger)
#define NIO_EDGE_SET_INTEGER reinterpret_cast<uintptr_t>(&eventSet)
#define NIO_EDGE_FIXED reinterpret_cast<uintptr_t>(&eventFixed)
'''
    suffix=r'''
static Event event(unsigned id,unsigned mask,bool touch,int32_t x,int32_t y){Event e={};e.vptr=eventTable+2;e.kind=1;e.type=11;e.id=id;e.transducer=2;e.mask=mask;e.touch=touch;e.x=x;e.y=y;return e;}
static int controls(){using namespace nio_edge20;
 for(unsigned i=0;i<219;++i)driverTable[i+2]=1;driverTable[9]=NIO_EDGE_DRIVER_META;driverTable[200]=NIO_EDGE_DISPATCH;
 eventTable[9]=NIO_EDGE_EVENT_META;eventTable[20]=NIO_EDGE_TYPE;eventTable[25]=NIO_EDGE_INTEGER;eventTable[26]=NIO_EDGE_SET_INTEGER;eventTable[27]=NIO_EDGE_FIXED;
 IOService driver={};driver.vptr=driverTable+2;
 driverTable[221]=1;if(install(&driver) || bound)return 1;driverTable[221]=0;
 if(!install(&driver) || installStatus || driver.vptr!=copied+2)return 2;
 for(unsigned i=0;i<219;++i)if(i!=198 && driver.vptr[i]!=driverTable[i+2])return 3;
 IOService other={};other.vptr=driverTable+2;if(install(&other))return 4;
 Event parent=event(0,2,true,32768,65000),finger=event(0,6,true,32768,65000);OSArray a={};a.kind=2;a.count=1;a.items[0]=&finger;parent.children=&a;
 dispatch(&other,&parent,17);if(finger.mask!=6 || begins || forwarded!=1 || lastOptions!=17)return 5;
 dispatch(&driver,&parent,19);if(finger.mask!=0x806 || parent.mask!=0x802 || begins!=1 || edgeBegins!=1 || lastOptions!=19)return 6;
 finger.mask=4;finger.y=30000;dispatch(&driver,&parent,0);if(finger.mask!=0x804 || edgeBegins!=1)return 7;
 finger.mask=2;finger.touch=false;dispatch(&driver,&parent,0);if(finger.mask!=0x802 || origin[0] || active[0])return 8;
 finger=event(0,6,true,32768,32768);dispatch(&driver,&parent,0);if(finger.mask!=6 || origin[0])return 9;
 finger.mask=4;finger.y=65536;dispatch(&driver,&parent,0);if(finger.mask!=4 || origin[0])return 10;
 finger.mask=0;finger.touch=false;dispatch(&driver,&parent,0);if(active[0])return 11;
 finger=event(0,4,true,32768,65000);dispatch(&driver,&parent,0);if(finger.mask!=0x804 || !origin[0])return 12;
 finger.mask=0x80;dispatch(&driver,&parent,0);if(active[0] || origin[0])return 13;
 finger=event(1,6,true,0,32000);Event middle=event(2,6,true,32000,32000);a.count=2;a.items[1]=&middle;parent.mask=6;
 dispatch(&driver,&parent,0);if(finger.mask!=0x806 || middle.mask!=6 || parent.mask!=0x806)return 14;
 Event invalid=event(10,6,true,0,65000);a.items[0]=&invalid;dispatch(&driver,&parent,0);if(invalid.mask!=6)return 15;
 Event palm=event(3,6,true,0,65000);palm.transducer=3;a.items[0]=&palm;dispatch(&driver,&parent,0);if(palm.mask!=6)return 16;
 Event vendor=event(4,6,true,0,65000);vendor.type=1;a.items[0]=&vendor;dispatch(&driver,&parent,0);if(vendor.mask!=6)return 17;
 Event outside=event(4,6,true,0,65537);a.items[0]=&outside;dispatch(&driver,&parent,0);if(outside.mask!=6)return 18;
 a.count=1;a.items[0]=&finger;for(unsigned i=0;i<80;++i){finger=event(5,6,true,0,0);dispatch(&driver,&parent,0);finger.touch=false;finger.mask=2;dispatch(&driver,&parent,0);}
 if(traceWritten<160 || origin[5] || active[5])return 19;
 for(unsigned cap=0;cap<1024;cap+=11){uint8_t out[1026];for(auto&v:out)v=0xa5;report(reinterpret_cast<char*>(out+1),cap);if(out[0]!=0xa5 || out[cap+1]!=0xa5)return 20;}
 return 0;
}
'''
    with tempfile.TemporaryDirectory() as td:
        p=Path(td);src=p/'edge.cpp';obj=p/'edge.o';source=prefix+actual+suffix
        src.write_text(source+'\n__attribute__((used)) int test(){return controls();}\n');run([*cc,*target,*flags,'-c',src,'-o',obj])
        if obj.read_bytes()[:8]!=bytes.fromhex('cffaedfe0c000001'):raise AssertionError('Edge source notARM64')
        if zig:
            src.write_text(source+'\nextern "C" __declspec(dllexport) int edge_test(){return controls();}\n');dll=p/'edge.dll'
            run([*cc,'-target','x86_64-windows-gnu',*flags,'-c',src,'-o',obj]);run([str(zig),'lld-link','/dll','/noentry','/nodefaultlib','/machine:x64','/out:'+str(dll),obj]);lib=ctypes.CDLL(str(dll));rc=lib.edge_test();ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(lib._handle))
        else:
            src.write_text(source+'\nextern "C" int edge_test(){return controls();}\n');dll=p/'edge.dylib';sdk=run(['xcrun','--sdk','macosx','--show-sdk-path']).strip();run(['xcrun','--sdk','macosx','clang++','-isysroot',sdk,*flags,'-dynamiclib',src,'-o',dll]);rc=ctypes.CDLL(str(dll)).edge_test()
        if rc:raise AssertionError('Actual edge source control failed:'+str(rc))
    return 20


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--zig',type=Path);ap.add_argument('--donor',type=Path);ap.add_argument('--framework',type=Path);args=ap.parse_args()
    text=(DEVICE/'package/NioHidInput20F66.cpp').read_text();actual='\n'.join(l for l in text.splitlines() if not l.startswith('#include'))
    cc=[str(args.zig),'c++'] if args.zig else ['xcrun','--sdk','iphoneos','clang++']
    target=['-target','aarch64-ios'] if args.zig else ['-target','arm64-apple-ios17.0','-isysroot',run(['xcrun','--sdk','iphoneos','--show-sdk-path']).strip()]
    flags=['-O1','-std=c++17','-ffreestanding','-fno-builtin','-fno-exceptions','-fno-rtti','-fno-threadsafe-statics','-fno-stack-protector','-fno-sanitize=all','-Werror']
    with tempfile.TemporaryDirectory() as td:
        p=Path(td);cpp=p/'actual-input.cpp';obj=p/'input.o';source=PREFIX+actual+SUFFIX
        cpp.write_text(source+'\n__attribute__((used)) int test(){return controls();}\n');run([*cc,*target,*flags,'-c',cpp,'-o',obj])
        if obj.read_bytes()[:8]!=bytes.fromhex('cffaedfe0c000001'):raise AssertionError('Actual input notARM64')
        if args.zig:
            cpp.write_text(source+'\nextern "C" __declspec(dllexport) int input_test(){return controls();}\n');dll=p/'input.dll'
            run([*cc,'-target','x86_64-windows-gnu',*flags,'-c',cpp,'-o',obj]);run([str(args.zig),'lld-link','/dll','/noentry','/nodefaultlib','/machine:x64','/out:'+str(dll),obj]);lib=ctypes.CDLL(str(dll));rc=lib.input_test();ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(lib._handle))
        else:
            cpp.write_text(source+'\nextern "C" int input_test(){return controls();}\n');dll=p/'input.dylib';sdk=run(['xcrun','--sdk','macosx','--show-sdk-path']).strip();run(['xcrun','--sdk','macosx','clang++','-isysroot',sdk,*flags,'-dynamiclib',cpp,'-o',dll]);rc=ctypes.CDLL(str(dll)).input_test()
        if rc:raise AssertionError('Actual sensor/report control failed: '+str(rc))
    edge_count=edge_controls(text,cc,target,flags,args.zig)
    report={'actual_edge_lifetime_host_controls':edge_count,'actual_input_source_ARM64_and_host':True,'sensor_id_geometry_release_controls':30,'narrow_Product_Transport_matches':True,'actual_descriptor_usage_and_score2':True,'pending_late_driver_preserved_and_completed':True,'physical_only_from_sensor':True,'virtual_Home_explicit_only':True,'runtime_verified':False}
    if args.donor:
        if not args.framework:ap.error('--donor requires --framework')
        sys.path.insert(0,str(args.framework/'kits/XnuPrelink'));import native_prelink as np
        spec=importlib.util.spec_from_file_location('hid_builder',DEVICE/'scripts/build-nio-gop.py');b=importlib.util.module_from_spec(spec);spec.loader.exec_module(b)
        data=args.donor.read_bytes();slots=b.measure_hid(data,np);report['actual207slot_donor_measured']=len(slots)
        b.measure_edge(data,np);report['actual20F66_edge_driver_slots']=219
        for label,addr in [('driver_end',0xfffffff006cc0130+219*8),('dispatch',0xfffffff00574aff8),
                           ('event_getter',0xfffffff00574d230),('event_setter',0xfffffff00574f09c),
                           ('event_children',0xfffffff00574b734),('event_table',0xfffffff006cc09d8+25*8)]:
            bad=bytearray(data);im=np.macho(bad);at=np.backed_offset(im['segments'],addr,4,len(bad));bad[at]^=1
            try:b.measure_edge(bad,np)
            except ValueError:continue
            raise AssertionError('Corrupt edgeABI accepted:'+label)
        report['edge_donor_corruption_refusals']=6
        for label,addr in [('constructor',b.HID_CTOR),('table',b.HID_TABLE),('descriptor',b.HID_TABLE+180*8),('report',b.HID_TABLE+181*8),('familycode',0xfffffff00571c000)]:
            bad=bytearray(data);im=np.macho(bad);at=np.backed_offset(im['segments'],addr,4,len(bad));bad[at]^=1
            try:b.measure_hid(bad,np)
            except ValueError:continue
            raise AssertionError('CorruptHID accepted: '+label)
        report['actual_donor_corruption_refusals']=5
    print(json.dumps(report,indent=2))
if __name__=='__main__':main()
