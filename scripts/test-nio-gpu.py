#!/usr/bin/env python3
"""Fixed A650 source/firmware, real ring/CP/IRQ peers and explicit-request controls.

Host register/API peers do not qualify hardware or kernel ABI. Full8796 headers,
strict final link and actual phone GMU/CP/fence/BO results remain required.
"""
import argparse
import ctypes
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import struct
import sys
import tempfile

DEVICE=Path(__file__).resolve().parents[1]


def run(args):
    result=subprocess.run(list(map(str,args)),capture_output=True,text=True)
    if result.returncode:raise RuntimeError('A650 preflight failed:\n'+result.stdout+result.stderr)
    return result.stdout


def load(path):
    spec=importlib.util.spec_from_file_location('nio_gpu_recipe',path)
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module);return module


def request_controls(builder,compiler,zig):
    prefix=r'''#include <stdint.h>
#include <stddef.h>
using thread_t=void*;static constexpr int kIOReturnBadArgument=-1,kIOReturnExclusiveAccess=-2,kIOReturnNoMemory=-3;
static unsigned sequence,probeInit,hardwareInit,started,released,scenario,gMode,native_gpu_step;
static char native_gpu_rows[34][256];static constexpr unsigned kRowCpErr=31;
static int snprintf(char*p,size_t n,const char*,...){if(n)*p=0;return 0;}
static int dramRead32(uint64_t,uint32_t*){return 0;}static int(*native_adreno_dram_read32)(uint64_t,uint32_t*);
static void sheng_cpufreq_probe(void){}
static void gpuThread(void*,int){}
struct{const char*name="kernel";}g_kernel_kmod_info;
struct OSMetaClass{static void*preModLoad(const char*){++sequence;return scenario==1?nullptr:(void*)1;}static int postModLoad(void*){++sequence;return scenario==2?-4:0;}};
static int kernel_thread_start(void(*)(void*,int),void*,thread_t*t){++started;*t=(void*)1;return scenario==3?-5:0;}
static void thread_deallocate(thread_t){++released;}
#if NIO_TEST_PROBE_PRESENT
extern "C" void probeInitializer(void) __asm__("__GLOBAL__sub_I_GpuProbe.cpp");
extern "C" void probeInitializer(void){if(sequence!=1)__builtin_trap();++probeInit;}
#endif
extern "C" void hardwareInitializer(void) __asm__("__GLOBAL__sub_I_NioGpuHardware.cpp");
extern "C" void hardwareInitializer(void){if(sequence!=1 || probeInit!=NIO_TEST_PROBE_PRESENT)__builtin_trap();++hardwareInit;}
'''
    suffix=r'''
static int controls(unsigned value){scenario=value;
 for(unsigned bad: {0u,2u,4u,5u,6u,8u,10u,12u,999u})
  if(nio_gpu_request(bad)!=kIOReturnBadArgument || sequence || started)return 1;
 native_gpu_probe();if(sequence || started)return 2;
 int rc=nio_gpu_request(11);
 if(value==1){if(rc!=-3 || probeInit || hardwareInit || started)return 3;}
 else if(value==2){if(rc!=-4 || probeInit!=NIO_TEST_PROBE_PRESENT || hardwareInit!=1 || started)return 4;}
 else if(value==3){if(rc!=-5 || released || gMode)return 5;}
 else if(rc || started!=1 || released!=1 || gMode!=11 || native_adreno_dram_read32!=dramRead32)return 6;
 unsigned before=sequence,n=started;
 if(nio_gpu_request(11)!=kIOReturnExclusiveAccess || sequence!=before || started!=n)return 7;
 return 0;
}
'''
    # Avoid host standard-library dependency for the range initializer list.
    suffix=suffix.replace('for(unsigned bad: {0u,2u,4u,5u,6u,8u,10u,12u,999u})',
        'const unsigned refused[]={0,2,4,5,6,8,10,999};for(unsigned bad:refused)')
    flags=['-std=c++17','-O1','-ffreestanding','-fno-builtin','-fno-exceptions','-fno-rtti',
           '-fno-threadsafe-statics','-fno-stack-protector','-fno-sanitize=all','-Werror']
    with tempfile.TemporaryDirectory() as td:
        p=Path(td);src=p/'request.cpp';obj=p/'request.o'
        target=['-target','aarch64-ios'] if zig else ['-target','arm64-apple-ios17.0','-isysroot',run(['xcrun','--sdk','iphoneos','--show-sdk-path']).strip()]
        for present in (0,1):
            initializers={'GpuProbe.cpp':'__GLOBAL__sub_I_GpuProbe.cpp' if present else None,
                          'NioGpuHardware.cpp':'__GLOBAL__sub_I_NioGpuHardware.cpp'}
            source=('#define NIO_TEST_PROBE_PRESENT '+str(present)+'\n'+prefix+
                    builder.late_init_source(initializers)+builder.request_source()+suffix)
            src.write_text(source+'\n__attribute__((used)) int test(unsigned n){return controls(n);}\n')
            run([*compiler,*target,*flags,'-c',src,'-o',obj])
            if obj.read_bytes()[:8]!=bytes.fromhex('cffaedfe0c000001'):raise AssertionError('GPU request notARM64')
            for mode in range(4):
                if zig:
                    src.write_text(source+'\nextern "C" __declspec(dllexport) int test(unsigned n){return controls(n);}\n')
                    dll=p/('request-%d-%d.dll' % (present,mode))
                    run([*compiler,'-target','x86_64-windows-gnu',*flags,'-c',src,'-o',obj])
                    run([zig,'lld-link','/dll','/noentry','/nodefaultlib','/machine:x64','/out:'+str(dll),obj])
                else:
                    src.write_text(source+'\nextern "C" int test(unsigned n){return controls(n);}\n');dll=p/('request-%d-%d.dylib' % (present,mode))
                    run(['xcrun','--sdk','macosx','clang++','-isysroot',run(['xcrun','--sdk','macosx','--show-sdk-path']).strip(),*flags,'-dynamiclib',src,'-o',dll])
                lib=ctypes.CDLL(str(dll));rc=lib.test(mode)
                if zig:ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(lib._handle))
                if rc:raise AssertionError('Actual GPU request present%d control%d failed:%d' % (present,mode,rc))
    return 8


def initializer_link_controls(builder,compiler,zig):
    """Check actual ARM64 object imports and strict two/three-provider links.

    The named providers model staged constructors only. No hardware or original
    kernel ABI is claimed from these freestanding fixtures.
    """
    # This runs before workflow step22 fetches framework kits. The production
    # symbol reader is self-contained; no local populated checkout may mask it.
    target=['-target','aarch64-ios'] if zig else ['-target','arm64-apple-ios17.0','-isysroot',run(['xcrun','--sdk','iphoneos','--show-sdk-path']).strip()]
    flags=['-std=c++17','-O1','-ffreestanding','-fno-builtin','-fno-exceptions','-fno-rtti',
           '-fno-threadsafe-statics','-fno-stack-protector','-fno-sanitize=all','-Werror']
    refused=[]
    with tempfile.TemporaryDirectory() as td:
        root=Path(td)
        for present in (0,1):
            p=root/str(present);p.mkdir()
            initializers={'GpuProbe.cpp':'__GLOBAL__sub_I_GpuProbe.cpp' if present else None,
                          'NioGpuHardware.cpp':'__GLOBAL__sub_I_NioGpuHardware.cpp'}
            inputs={
                'request.cpp':'extern "C" void nio_gpu_static_init(void);\nextern "C" int init_entry(){nio_gpu_static_init();return 0;}\n',
                'glue.cpp':builder.late_init_source(initializers),
                'hardware.cpp':'extern "C" void hw(void) __asm__("__GLOBAL__sub_I_NioGpuHardware.cpp");\nextern "C" void hw(void){}\n'}
            if present:
                inputs['probe.cpp']='extern "C" void probe(void) __asm__("__GLOBAL__sub_I_GpuProbe.cpp");\nextern "C" void probe(void){}\n'
            objects=[]
            for name,text in inputs.items():
                src=p/name;obj=src.with_suffix('.o');src.write_text(text)
                run([*compiler,*target,*flags,'-c',src,'-o',obj]);objects.append(obj)
            report=builder.verify_initializer_closure(objects,initializers)
            # Malformed real compiler objects must fail before symbol scanning.
            # All controls use this production parser without fetched kits.
            raw=objects[0].read_bytes()
            mutations=[('truncated header',raw[:20]),('truncated object',raw[:-1])]
            def changed32(offset,value):
                data=bytearray(raw);struct.pack_into('<I',data,offset,value);return bytes(data)
            mutations.extend((('wrong CPU',changed32(4,0x1000007)),
                              ('wrong file kind',changed32(12,2)),
                              ('command outside object',changed32(20,len(raw))),
                              ('zero command size',changed32(36,0))))
            offset=32
            for _ in range(struct.unpack_from('<I',raw,16)[0]):
                kind,length=struct.unpack_from('<2I',raw,offset)
                if kind==2:break
                offset+=length
            if kind!=2:raise AssertionError('Real object symbol table command missing')
            mutations.append(('symbol table outside object',changed32(offset+8,len(raw))))
            start,count,strings,size=struct.unpack_from('<4I',raw,offset+8)
            first=next(start+i*16 for i in range(count)
                       if struct.unpack_from('<B',raw,start+i*16+4)[0]&1)
            mutations.append(('symbol string outside table',changed32(first,size)))
            for label,mutated in mutations:
                try:builder.object_symbols(mutated)
                except ValueError:refused.append(label+' '+str(present))
                else:raise AssertionError('Malformed ARM64 symbol object accepted: '+label)
            if report['__GLOBAL__sub_I_GpuProbe.cpp']['definitions']!=present:
                raise AssertionError('Measured ARM64 optional constructor verdict differs')
            try:builder.verify_initializer_closure([obj for obj in objects if obj.stem!='hardware'],initializers)
            except ValueError:refused.append('missing real hardware constructor '+str(present))
            else:raise AssertionError('Missing hardware constructor accepted')
            bad=p/'bad-glue.cpp'
            bad.write_text(builder.late_init_source({'GpuProbe.cpp':'__GLOBAL__sub_I_GpuProbe.cpp',
                                                    'NioGpuHardware.cpp':'__GLOBAL__sub_I_NioGpuHardware.cpp'}))
            badobj=bad.with_suffix('.o');run([*compiler,*target,*flags,'-c',bad,'-o',badobj])
            if not present:
                try:builder.verify_initializer_closure([badobj,*[o for o in objects if o.stem!='glue']],initializers)
                except ValueError:refused.append('R105 nonexistent optional constructor still referenced')
                else:raise AssertionError('R105 missing constructor accepted by closure')
            # Separate objects plus the production-generated glue must strictly
            # link; a source that always defines the optional ctor hid R105.
            hostobjects=[]
            for name,text in inputs.items():
                src=p/name;obj=src.with_suffix('.obj')
                if zig:
                    if name=='request.cpp':text=text.replace('extern "C" int init_entry','extern "C" __declspec(dllexport) int init_entry')
                    src.write_text(text);run([*compiler,'-target','x86_64-windows-gnu',*flags,'-c',src,'-o',obj])
                else:
                    run(['xcrun','--sdk','macosx','clang++',*flags,'-c',src,'-o',obj])
                hostobjects.append(obj)
            if zig:
                link=[zig,'lld-link','/dll','/noentry','/nodefaultlib','/machine:x64']
                run([*link,'/out:'+str(p/'closed.dll'),*hostobjects])
                negative=[*link,'/out:'+str(p/'missing.dll'),*[o for o in hostobjects if o.stem!='hardware']]
            else:
                # This is a host dylib, not the freestanding kernel. Darwin's
                # dynamic loader requires libSystem; keep the SDK driver defaults
                # and still reject every unresolved constructor at link time.
                sdk=run(['xcrun','--sdk','macosx','--show-sdk-path']).strip()
                link=['xcrun','--sdk','macosx','clang++','-isysroot',sdk,
                      '-dynamiclib','-Wl,-undefined,error']
                run([*link,*hostobjects,'-o',p/'closed.dylib'])
                negative=[*link,*[o for o in hostobjects if o.stem!='hardware'],'-o',p/'missing.dylib']
            library=ctypes.CDLL(str(p/('closed.dll' if zig else 'closed.dylib')))
            try:
                if library.init_entry()!=0:
                    raise AssertionError('Linked initializer entry failed')
            finally:
                if zig:ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(library._handle))
            result=subprocess.run(list(map(str,negative)),capture_output=True,text=True)
            if not result.returncode or '__GLOBAL__sub_I_NioGpuHardware.cpp' not in result.stderr:
                raise AssertionError('Strict initializer link did not refuse missing provider')
            refused.append('strict link missing hardware provider '+str(present))
        for malformed in ({'GpuProbe.cpp':None,'NioGpuHardware.cpp':None},
                          {'GpuProbe.cpp':'wrong','NioGpuHardware.cpp':'__GLOBAL__sub_I_NioGpuHardware.cpp'},
                          {'NioGpuHardware.cpp':'__GLOBAL__sub_I_NioGpuHardware.cpp'}):
            try:builder.late_init_source(malformed)
            except ValueError:refused.append('invalid measured constructor set')
            else:raise AssertionError('Invalid constructor measurements accepted')
    return {'ARM64_object_closure_cases':2,'strict_host_link_cases':2,
            'strict_host_load_and_call_cases':2,'refused':refused,'runtime_verified':False}


def hardware_controls(compiler,zig):
    """Compile/execute the production wrapper with failure-injecting API peers.

    This checks its ownership and refusals, not original IOKit layout or GPU DMA.
    The production kernel compile still uses the real8796 headers in CI.
    """
    prefix=r'''#include <stdint.h>
#include <stddef.h>
using IOReturn=int;using UInt32=uint32_t;using IOOptionBits=unsigned;using task_t=void*;
constexpr IOReturn kIOReturnSuccess=0,kIOReturnBadArgument=-1,kIOReturnBusy=-2,kIOReturnNoMemory=-3,
 kIOReturnUnsupported=-4,kIOReturnNotReady=-5,kIOReturnNotFound=-6,kIOReturnNoResources=-7,kIOReturnError=-8,kIOReturnNotPermitted=-9;
constexpr unsigned kIOMapInhibitCache=1,kIOMapAnywhere=2,kIODirectionInOut=4,kIOMemoryTypePhysical64=8,kIOExternalMethodArgumentsCurrentVersion=2;
static unsigned scenario,opens,closed,dispatches,releases,stopped,detached,terminated,freed,locked,imports,
 vmCreated,vmDestroyed,forgotten,switches,scopes;
static task_t imported_task;
static void *kernel_task=(void*)1;
static task_t actual_task=(void*)2;
static task_t current_task(){return actual_task;}
extern "C" {
unsigned nio_accel_uc_accepted=0,nio_accel_uc_closed=0,nio_accel_uc_methods=0;
unsigned nio_accel_uc_last_selector=0,nio_accel_uc_last_status=0,nio_accel_uc_first_error=0;
unsigned nio_accel_uc_calls[17]{},nio_accel_uc_errors[17]{};
char nio_accel_uc_report[65]{},nio_accel_uc_opener[17]{};
void proc_selfname(char *out,int size){if(size>1){out[0]='p';out[1]=0;}}
void *memcpy(void*out,const void*in,size_t n){for(size_t i=0;i<n;++i)((char*)out)[i]=((const char*)in)[i];return out;}
}
struct IOLock{bool held=false;};static IOLock locks[64];static unsigned lockCount;
static IOLock*IOLockAlloc(){return lockCount<64?&locks[lockCount++]:nullptr;}static void IOLockFree(IOLock*){}
static void IOLockLock(IOLock*l){if(l->held)__builtin_trap();l->held=true;++locked;}
static void IOLockUnlock(IOLock*l){if(!l->held || !locked)__builtin_trap();l->held=false;--locked;}
alignas(16) static char heap[65536];static size_t allocated;
void*operator new(size_t n){n=(n+15)&~size_t(15);if(allocated+n>sizeof heap)__builtin_trap();void*p=heap+allocated;allocated+=n;return p;}
void*operator new[](size_t n){return ::operator new(n);}void operator delete(void*)noexcept{}void operator delete[](void*)noexcept{}
void operator delete(void*,size_t)noexcept{}void operator delete[](void*,size_t)noexcept{}
extern "C" void*memset(void*p,int c,size_t n){for(size_t i=0;i<n;++i)((char*)p)[i]=(char)c;return p;}
extern "C" void __cxa_pure_virtual(){__builtin_trap();}
extern "C" int atexit(void(*)()){return 0;}
#define IONewData(T,n) new T[n]
#define IODeleteData(p,T,n) do{delete[] p;p=nullptr;}while(0)
#define OSDeclareDefaultStructors(T) public:T()=default;
#define OSDefineMetaClassAndStructors(T,B)
class OSObject {public:virtual ~OSObject()=default;virtual void free(){++freed;}void retain(){}void release(){free();++releases;}};
struct OSDictionary:OSObject{};class IOUserClient;class IOPlatformExpert;
class IOService:public OSObject {public:virtual bool init(OSDictionary*=nullptr){return true;}
 virtual bool attach(IOService*){return true;}virtual bool start(IOService*){return scenario!=4;}
 virtual void stop(IOService*){++stopped;}virtual void detach(IOService*){++detached;}
 virtual IOReturn newUserClient(task_t,void*,UInt32,OSDictionary*,IOUserClient**){return kIOReturnUnsupported;}
 static IOPlatformExpert*getPlatform();void setName(const char*){}void setProperty(const char*,bool){}void registerService(){}
};
class IOPlatformExpert:public IOService{};
IOPlatformExpert*IOService::getPlatform(){static IOPlatformExpert p;return &p;}
struct IOExternalMethodArguments{unsigned version=2,selector=0,asyncWakePort=0,asyncReferenceCount=0,scalarInputCount=0,scalarOutputCount=0;void*structureInputDescriptor=nullptr,*structureOutputDescriptor=nullptr;const void*structureInput=nullptr;size_t structureInputSize=0;void*structureOutput=nullptr;size_t structureOutputSize=0;};
struct IOExternalMethodDispatch{};struct IOAddressRange{uint64_t address,length;};
class IOMemoryDescriptor:public OSObject {public:unsigned refs=1;void retain(){++refs;}void release(){if(!refs)__builtin_trap();--refs;}
 static IOMemoryDescriptor*withAddressRanges(IOAddressRange*,UInt32,IOOptionBits,void*){return scenario==9?nullptr:new IOMemoryDescriptor;}
};
class IOBufferMemoryDescriptor:public IOMemoryDescriptor{};
class IOMemoryMap:public OSObject{};
class IOUserClient:public IOService {public:bool initWithTask(task_t,void*,UInt32,OSDictionary*){return true;}
 IOMemoryMap *removeMappingForDescriptor(IOMemoryDescriptor*){return nullptr;}
 virtual IOReturn externalMethod(uint32_t,IOExternalMethodArguments*,IOExternalMethodDispatch*,OSObject*,void*){return -10;}
 virtual IOReturn clientMemoryForType(UInt32,IOOptionBits*,IOMemoryDescriptor**){return -10;}
 virtual IOReturn clientClose(){return -10;}bool terminate(){++terminated;return true;}
};
static bool peerPoisoned;
struct NativeAdrenoStatus {uint64_t faults_=0;void noteFault(){++faults_;}uint64_t faults()const{return faults_;}};
constexpr IOReturn kIOReturnTimeout=-30;
static unsigned fenceWord=1,pauses=0,waitDispatch=0;
static uint64_t simulatedUs=1;
static int idleAction=0;
static IOUserClient *sleepClient=nullptr;
struct NativeAdrenoVm{};
struct NativeAdrenoRing{
 bool poisoned(){return peerPoisoned;}
 uint32_t lastSubmitted(){return 3;}
 IOReturn fenceValue(uint32_t *v){if(locked!=2)__builtin_trap();*v=fenceWord;return 0;}
};struct NativeAdrenoTimer{};
struct NativeAdrenoAbiDeviceInfo{uint64_t va_start=0x20000000,va_size=0x60000000;};
struct NativeAdrenoRingClock {void*cookie;uint64_t(*now_us)(void*);int(*idle)(void*)=nullptr;};
static constexpr uint64_t NativeAdrenoQueueRange=UINT64_C(1)<<32,GpuClientVaStart=UINT64_C(1)<<32;
struct NativeAdrenoProcessVm {NativeAdrenoVm space;NativeAdrenoVm*vm(){return &space;}};
struct NativeAdrenoGpuContext {
 IOReturn enableSwitching(){return scenario==8?-20:0;}
 IOReturn createVm(NativeAdrenoProcessVm**out){*out=nullptr;if(scenario==10)return -21;*out=new NativeAdrenoProcessVm;++vmCreated;return 0;}
 IOReturn destroyVm(NativeAdrenoProcessVm*p){if(scenario==11)return -22;++vmDestroyed;delete p;return 0;}
 IOReturn writeTtbr0(uint64_t){++switches;return 0;}
};
static NativeAdrenoGpuContext context;
extern "C" NativeAdrenoGpuContext*NativeAdrenoGpuContextObject(){return &context;}
struct NativeAdrenoSubmit {
 bool poisoned(){return peerPoisoned;}
 IOReturn setTableSwitching(unsigned mode,IOReturn(*)(void*,uint64_t),void*cookie){return mode==1 && cookie==&context?0:-1;}
 IOReturn forgetVm(NativeAdrenoVm*,const NativeAdrenoRingClock*,unsigned){++forgotten;return scenario==12?-23:0;}
};
static uint64_t now(void*){return simulatedUs;}
static int pauseFence(void*) {
 if(locked || ++pauses>8)__builtin_trap();
 simulatedUs+=100;
 if(idleAction==1){
  IOExternalMethodArguments query{};query.selector=1;
  if(sleepClient->externalMethod(1,&query,nullptr,nullptr,nullptr) || locked)__builtin_trap();
  if(pauses==2)fenceWord=2;
 }
 if(idleAction==2 && sleepClient->clientClose())__builtin_trap();
 return idleAction==3;
}
static constexpr unsigned NativeAdrenoAbiVersion=1,NativeAdrenoMethodBoImport=16,
 NativeAdrenoMethodQuery=1,NativeAdrenoMethodWaitFence=6,NativeAdrenoMethodSetMetadata=9,
 NativeAdrenoMethodGetStatus=8,NativeAdrenoMethodBoCpuUnmap=14,NativeAdrenoParamsHostImport=1;
struct NativeAdrenoAbiParams{uint32_t abi_version,input_bits,output_bits,flags;uint64_t max_bo_bytes;};
struct NativeAdrenoAbiWaitFence{uint64_t fence,timeout_ns;};
struct NativeAdrenoAbiBoImport{uint64_t address,bytes;};
struct NativeAdrenoAbiBoAllocReply{uint64_t handle;};
struct NativeAdrenoAbiBoCpuUnmap{uint64_t handle;uint32_t token,reserved;};
struct NativeAdrenoAbiMetadata{uint64_t handle;uint32_t bytes,reserved;char text[64];};
struct Span{uint64_t offset,physical,bytes;};
class NativeAdrenoMemory {public:IOBufferMemoryDescriptor desc;Span spans_[1]={{0,0x123000,4096}};
 bool system(){return scenario!=9;}IOBufferMemoryDescriptor*descriptor(){return &desc;}size_t spanCount(){return 1;}Span*spans(){return spans_;}
};
class NativeAdrenoUserClient {public:NativeAdrenoMemory backing;
 IOReturn attachStatus(const NativeAdrenoStatus*p){return p?0:-26;}
 IOReturn open(unsigned,NativeAdrenoVm*,NativeAdrenoSubmit*,NativeAdrenoRing*,unsigned,unsigned){++opens;return scenario==1?-11:0;}
 IOReturn setScope(uint64_t q,uint64_t start,uint64_t bytes){if(!q || q%NativeAdrenoQueueRange || start!=GpuClientVaStart || !bytes)return -25;++scopes;return 0;}
 IOReturn attachTimer(const NativeAdrenoTimer*){return scenario==2?-12:0;}IOReturn attachDeviceInfo(const NativeAdrenoAbiDeviceInfo*){return scenario==3?-13:0;}
 IOReturn close(){++closed;return 0;}
 IOReturn releaseAll(const NativeAdrenoRingClock*,unsigned){++closed;return scenario==5?-14:0;}
 IOReturn dispatch(unsigned selector,const void *input,size_t,void *out,size_t n,const NativeAdrenoRingClock*){++dispatches;
  if(selector==NativeAdrenoMethodWaitFence){
   const auto *w=static_cast<const NativeAdrenoAbiWaitFence*>(input);
   if(locked!=2 || w->timeout_ns || n || out)__builtin_trap();
   ++waitDispatch;
   if(peerPoisoned)return kIOReturnNotReady;
   if(!w->fence || w->fence>3)return kIOReturnBadArgument;
   return w->fence<=fenceWord?kIOReturnSuccess:kIOReturnTimeout;
  }
  if(selector==NativeAdrenoMethodQuery && out && n==sizeof(NativeAdrenoAbiParams))((NativeAdrenoAbiParams*)out)->flags=NativeAdrenoParamsHostImport|2;
  return selector==NativeAdrenoMethodSetMetadata?kIOReturnBadArgument:0;}
 IOReturn importBo(const NativeAdrenoAbiBoImport*,void*task,NativeAdrenoAbiBoAllocReply*reply){++imports;imported_task=task;reply->handle=42;return scenario==7?-15:0;}
 NativeAdrenoMemory*memoryForToken(unsigned t){return t==1 || (t>=3 && t<=40)?&backing:nullptr;}
 NativeAdrenoMemory*memoryOf(uint64_t h){return h==1?&backing:nullptr;}
 uint32_t mappingLeases(uint32_t){return 1;}
};
// The display hand-off pair. In the real kernel the GopFramebuffer archive
// defines these (LinkStubs.c compiles its own pair out when a display
// component is selected), so the production wrapper's references resolve
// there. This freestanding fixture must model the same provider, otherwise the
// strict link fails exactly as it did for R124's first attempt. The stub is
// deliberately scenario-independent so no existing control changes meaning.
static unsigned handoffCalls,handoffMemory;
extern "C" IOReturn native_gop_handoff_call(uint32_t,task_t,const void*,size_t,void*,size_t){
 ++handoffCalls;return 0;}
extern "C" IOMemoryDescriptor *native_gop_handoff_memory(void){
 ++handoffMemory;return new IOMemoryDescriptor;}
'''.replace('OSDictionary*=','OSDictionary * =')
    body='\n'.join(line for line in (DEVICE/'package/NioGpuHardware.cpp').read_text().splitlines() if not line.startswith('#include'))
    suffix=r'''
static int controls(unsigned value){scenario=value;
 NativeAdrenoVm vm;NativeAdrenoSubmit submit;NativeAdrenoRing ring;NativeAdrenoTimer timer;NativeAdrenoAbiDeviceInfo info;
 NativeAdrenoRingClock clock{nullptr,now};
 if(native_adreno_publish(nullptr,&submit,&ring,&clock,&timer,&info,32,40)!=kIOReturnBadArgument)return 1;
 if(native_adreno_publish(&vm,&submit,&ring,&clock,&timer,&info,36,40))return 2;
 IOService*s=native_adreno_published_service();IOUserClient*c=(IOUserClient*)1;
 if(s->newUserClient((void*)2,nullptr,0x4147,nullptr,&c)!=kIOReturnNotPermitted || c || opens)return 3;
 if(s->newUserClient(kernel_task,nullptr,0,nullptr,&c)!=kIOReturnNotPermitted || c || opens)return 4;
 int rc=s->newUserClient(kernel_task,nullptr,0x4147,nullptr,&c);
 if(value>=1 && value<=4){if(rc!=(value==1?-11:value==2?-12:value==3?-13:kIOReturnError) || c || hw.live || !freed)return 5;if(value==2 || value==3){if(closed!=1 || stopped!=1 || detached!=1)return 6;}return 0;}
 if(rc || !c || !hw.live)return 7;
 IOUserClient*second=(IOUserClient*)1;
 if(s->newUserClient(kernel_task,nullptr,0x4147,nullptr,&second)!=kIOReturnBusy || second || opens!=1)return 8;
 IOExternalMethodArguments a{};a.selector=1;
 if(c->externalMethod(1,&a,nullptr,nullptr,nullptr) || dispatches!=1)return 9;
 a.scalarInputCount=1;
 if(c->externalMethod(1,&a,nullptr,nullptr,nullptr)!=kIOReturnBadArgument || dispatches!=1)return 10;
 a.scalarInputCount=0;a.version=0;
 if(c->externalMethod(1,&a,nullptr,nullptr,nullptr)!=kIOReturnBadArgument)return 11;
 a.version=2;a.selector=NativeAdrenoMethodBoImport;
 if(c->externalMethod(a.selector,&a,nullptr,nullptr,nullptr)!=kIOReturnUnsupported)return 12;
 IOMemoryDescriptor*m=(IOMemoryDescriptor*)1;IOOptionBits options=0;
 if(c->clientMemoryForType(0,&options,&m)!=kIOReturnBadArgument || m)return 13;
 if(c->clientMemoryForType(2,&options,&m)!=kIOReturnNotFound || m)return 14;
 rc=c->clientMemoryForType(1,&options,&m);
 if(value==9){if(rc!=kIOReturnNoMemory || m || c->clientClose())return 15;return 0;}
 if(rc || !m || options!=kIOMapAnywhere)return 16;m->release();
 rc=c->clientClose();if(value==5){if(rc!=-14 || !hw.live || terminated)return 17;c->release();if(!hw.live)return 18;return 0;}
 if(rc || hw.live || terminated!=1)return 19;c->release();
 if(s->newUserClient(kernel_task,nullptr,0x4147,nullptr,&c) || !c || opens!=2)return 20;
 if(c->clientClose())return 21;c->release();unsigned n=0;
 if(native_adreno_publish_stats(&n)!=2 || n!=2 || locked)return 22;
 if(value==6 || value==7) {
  c=(IOUserClient*)1;
  if(nio_gpu_frontend_new_client(s,kernel_task,nullptr,0,nullptr,&c)!=kIOReturnNotPermitted || c)return 23;
  if(nio_gpu_frontend_new_client(s,(void*)3,nullptr,0,nullptr,&c)!=kIOReturnNotPermitted || c)return 24;
  if(nio_gpu_frontend_new_client(s,actual_task,nullptr,1,nullptr,&c)!=kIOReturnNotPermitted || c)return 25;
  if(nio_gpu_frontend_new_client(s,actual_task,nullptr,0,nullptr,&c) || !c || nio_accel_uc_accepted!=1)return 26;
  second=(IOUserClient*)1;
  if(nio_gpu_frontend_new_client(s,actual_task,nullptr,0,nullptr,&second) || !second || nio_accel_uc_accepted!=2 || vmCreated!=2 || scopes!=2)return 27;
  if(second->clientClose())return 46;second->release();
  NativeAdrenoAbiParams params{};a={};a.selector=NativeAdrenoMethodQuery;
  a.structureOutput=&params;a.structureOutputSize=sizeof(params);
  if(c->externalMethod(a.selector,&a,nullptr,nullptr,nullptr) || params.flags!=(NativeAdrenoParamsHostImport|2))return 28;
  const unsigned before=dispatches;
  actual_task=(void*)3;
  if(c->externalMethod(a.selector,&a,nullptr,nullptr,nullptr)!=kIOReturnNotPermitted || dispatches!=before)return 29;
  m=(IOMemoryDescriptor*)1;
  if(c->clientMemoryForType(1,&options,&m)!=kIOReturnNotPermitted || m)return 30;
  actual_task=(void*)2;
  NativeAdrenoAbiWaitFence wait{1,2000000001ULL};a={};a.selector=NativeAdrenoMethodWaitFence;
  a.structureInput=&wait;a.structureInputSize=sizeof(wait);
  if(c->externalMethod(a.selector,&a,nullptr,nullptr,nullptr)!=kIOReturnBadArgument || dispatches!=before)return 31;
  clock.idle=pauseFence;sleepClient=c;
  wait.timeout_ns=2000000000ULL;
  if(c->externalMethod(a.selector,&a,nullptr,nullptr,nullptr) || pauses || waitDispatch!=1)return 32;
  wait={2,0};
  if(c->externalMethod(a.selector,&a,nullptr,nullptr,nullptr)!=kIOReturnTimeout || pauses || nio_fence_stats[0]!=1)return 82;
  wait={2,1000000};idleAction=1;
  if(c->externalMethod(a.selector,&a,nullptr,nullptr,nullptr) || pauses!=2 || locked || waitDispatch!=3 || wait.timeout_ns!=1000000)return 83;
  wait={3,200000};idleAction=0;
  if(c->externalMethod(a.selector,&a,nullptr,nullptr,nullptr)!=kIOReturnTimeout || pauses!=4 || nio_fence_stats[3]!=1)return 84;
  wait={3,1000000};idleAction=3;
  if(c->externalMethod(a.selector,&a,nullptr,nullptr,nullptr)!=kIOReturnTimeout || pauses!=5 || locked)return 85;
  wait={4,1000000};
  if(c->externalMethod(a.selector,&a,nullptr,nullptr,nullptr)!=kIOReturnBadArgument || pauses!=5 || waitDispatch!=6)return 86;
  wait={UINT64_C(0x100000001),1000};
  if(c->externalMethod(a.selector,&a,nullptr,nullptr,nullptr)!=kIOReturnBadArgument || waitDispatch!=6)return 87;
  if(nio_fence_stats[2]!=5 || nio_fence_stats[4]!=500 || nio_fence_stats[5]!=200 || nio_fence_stats[6]!=1)return 88;
  NativeAdrenoAbiMetadata report{};report.bytes=3;report.text[0]='r';report.text[1]='a';report.text[2]='w';
  a={};a.selector=NativeAdrenoMethodSetMetadata;a.structureInput=&report;a.structureInputSize=sizeof(report);
  if(c->externalMethod(a.selector,&a,nullptr,nullptr,nullptr)!=kIOReturnBadArgument)return 33;
  if(nio_accel_uc_report[0]!='r' || nio_accel_uc_report[3] || nio_accel_uc_errors[9]!=1)return 34;
  if(c->clientClose() || nio_accel_uc_closed!=2 || hw.live || vmDestroyed!=2 || forgotten!=2)return 35;
  c->release();
  if(nio_gpu_frontend_new_client(s,actual_task,nullptr,0,nullptr,&c) || !c || nio_accel_uc_accepted!=3)return 36;
  NativeAdrenoAbiBoImport request{0x4000,4096};NativeAdrenoAbiBoAllocReply imported{99};
  a={};a.selector=NativeAdrenoMethodBoImport;a.structureInput=&request;
  a.structureInputSize=sizeof(request);a.structureOutput=&imported;a.structureOutputSize=sizeof(imported);
  actual_task=(void*)3;
  if(c->externalMethod(a.selector,&a,nullptr,nullptr,nullptr)!=kIOReturnNotPermitted || imports || imported.handle!=99)return 38;
  actual_task=(void*)2;
  a.structureInputSize--;
  if(c->externalMethod(a.selector,&a,nullptr,nullptr,nullptr)!=kIOReturnBadArgument || imports || imported.handle!=99)return 39;
  a.structureInputSize=sizeof(request);request.address=0x4001;
  if(c->externalMethod(a.selector,&a,nullptr,nullptr,nullptr)!=kIOReturnBadArgument || imports)return 40;
  request.address=UINT64_MAX-4095;
  if(c->externalMethod(a.selector,&a,nullptr,nullptr,nullptr)!=kIOReturnBadArgument || imports)return 41;
  request.address=0x4000;request.bytes=0;
  if(c->externalMethod(a.selector,&a,nullptr,nullptr,nullptr)!=kIOReturnBadArgument || imports)return 42;
  request.bytes=4096;
  const IOReturn importStatus=c->externalMethod(a.selector,&a,nullptr,nullptr,nullptr);
  if(imports!=1 || imported_task!=actual_task)return 43;
  if(value==7) {if(importStatus!=-15 || imported.handle!=99)return 44;}
  else if(importStatus || imported.handle!=42)return 45;
  // Close this connection from the pause callback. No stale dispatch after wake.
  idleAction=2;sleepClient=c;wait={3,1000000};a={};a.selector=NativeAdrenoMethodWaitFence;
  a.structureInput=&wait;a.structureInputSize=sizeof(wait);
  if(c->externalMethod(a.selector,&a,nullptr,nullptr,nullptr)!=kIOReturnNotReady ||
     waitDispatch!=6 || pauses!=6 || locked || nio_accel_uc_closed!=3 || vmDestroyed!=3)return 37;
  c->release();
 }
 if(value>=8 && value!=9) {
  c=(IOUserClient*)1;
  const int opened=nio_gpu_frontend_new_client(s,actual_task,nullptr,0,nullptr,&c);
  if(value==8 || value==10) {
   if(opened!=(value==8?-20:-21) || c || vmCreated)return 50;
   return 0;
  }
  if(opened || !c || vmCreated!=1)return 51;
  if(value==11 || value==12) {
   const unsigned removed=vmDestroyed;
   if(c->clientClose()!=(value==11?-22:-23) || nio_accel_uc_closed || vmDestroyed!=removed)return 52;
   c->release();if(vmDestroyed!=removed)return 53;return 0;
  }
  for(unsigned token=3;token<=40;++token) {
   m=nullptr;
   if(c->clientMemoryForType(token,&options,&m) || !m)return 54;
   m->release();
  }
  a={};a.selector=NativeAdrenoMethodGetStatus;
  nio_gpu_observed_faults=2;
  if(c->externalMethod(a.selector,&a,nullptr,nullptr,nullptr) || hw.status.faults()!=2)return 58;
  if(c->externalMethod(a.selector,&a,nullptr,nullptr,nullptr) || hw.status.faults()!=2)return 59;
  peerPoisoned=true;
  if(c->externalMethod(a.selector,&a,nullptr,nullptr,nullptr) || hw.status.faults()!=3)return 60;
  if(c->externalMethod(a.selector,&a,nullptr,nullptr,nullptr) || hw.status.faults()!=3)return 61;
  NativeAdrenoAbiBoCpuUnmap unmap{1,20,0};a={};a.selector=NativeAdrenoMethodBoCpuUnmap;
  a.structureInput=&unmap;a.structureInputSize=sizeof(unmap);
  if(c->externalMethod(a.selector,&a,nullptr,nullptr,nullptr))return 55;
  m=nullptr;if(c->clientMemoryForType(20,&options,&m) || !m)return 56;m->release();
  if(c->clientClose() || vmDestroyed!=1 || nio_accel_uc_closed!=1 || locked)return 57;
  c->release();
 }
 // The hand-off-only connection: no GPU slot, no process VM, no queue range,
 // and nothing routed into the Adreno ABI. Runs for every control that reaches
 // here, so the tunnel cannot regress unnoticed.
 {
  c=(IOUserClient*)1;
  const unsigned vmBefore=vmCreated,scopeBefore=scopes,openBefore=opens,dispatchBefore=dispatches;
  if(nio_gpu_frontend_new_client(s,actual_task,nullptr,0x4148,nullptr,&c) || !c)return 70;
  if(vmCreated!=vmBefore || scopes!=scopeBefore || opens!=openBefore)return 71;
  IOUserClient*rejected=(IOUserClient*)1;
  if(nio_gpu_frontend_new_client(s,actual_task,nullptr,0x4149,nullptr,&rejected)!=kIOReturnNotPermitted || rejected)return 72;
  // The NativeAdrenoMetal plugin opens IOAcceleratorES with type 0x4147 to get
  // the render server's Metal device. It must be served as a real GPU
  // connection, not refused: refusing it is what leaves METALCLIENT opens=0.
  {
   IOUserClient*plugin=(IOUserClient*)1;
   const unsigned plugOpen=opens;
   if(nio_gpu_frontend_new_client(s,actual_task,nullptr,0x4147,nullptr,&plugin) || !plugin || opens!=plugOpen+1)return 74;
   if(plugin->clientClose())return 75;plugin->release();
  }
  IOExternalMethodArguments h{};h.version=2;
  for(uint32_t op=0;op<=3;++op){
   h.selector=0x7000+op;
   if(c->externalMethod(h.selector,&h,nullptr,nullptr,nullptr))return 73;
  }
  if(handoffCalls!=4)return 74;
  // Outside the exact NGP_METHOD_* range: refused, and the Adreno dispatch is
  // never reached.
  h.selector=0x6fff;
  if(c->externalMethod(h.selector,&h,nullptr,nullptr,nullptr)!=kIOReturnUnsupported || dispatches!=dispatchBefore)return 75;
  h.selector=0x7004;
  if(c->externalMethod(h.selector,&h,nullptr,nullptr,nullptr)!=kIOReturnUnsupported || dispatches!=dispatchBefore)return 76;
  // A real Adreno selector must not work on this connection either.
  h.selector=NativeAdrenoMethodQuery;
  if(c->externalMethod(h.selector,&h,nullptr,nullptr,nullptr)!=kIOReturnUnsupported || dispatches!=dispatchBefore)return 77;
  IOMemoryDescriptor*scanout=nullptr;IOOptionBits scanoutOptions=0;
  if(c->clientMemoryForType(0x5343,&scanoutOptions,&scanout) || !scanout)return 78;
  if(!(scanoutOptions&kIOMapAnywhere) || !handoffMemory)return 79;
  scanout->release();
  scanout=(IOMemoryDescriptor*)1;
  if(c->clientMemoryForType(1,&scanoutOptions,&scanout)!=kIOReturnBadArgument || scanout)return 80;
  if(c->clientClose())return 81;
  c->release();
 }
 return 0;
}
'''
    flags=['-std=c++17','-O1','-ffreestanding','-fno-builtin','-fno-exceptions','-fno-rtti',
           '-fno-threadsafe-statics','-fno-stack-protector','-fno-sanitize=all','-Werror']
    with tempfile.TemporaryDirectory() as td:
        p=Path(td);src=p/'hardware.cpp';obj=p/'hardware.o';base=prefix+body+suffix
        src.write_text(base+'\nint test(unsigned n){return controls(n);}\n')
        target=['-target','aarch64-ios'] if zig else ['-target','arm64-apple-ios17.0','-isysroot',run(['xcrun','--sdk','iphoneos','--show-sdk-path']).strip()]
        run([*compiler,*target,*flags,'-c',src,'-o',obj])
        for mode in [0,1,2,3,4,5,6,7,8,9,10,11,12,13]:
            if zig:
                src.write_text(base+'\nextern "C" __declspec(dllexport) int test(unsigned n){return controls(n);}\n');dll=p/('hardware'+str(mode)+'.dll')
                run([*compiler,'-target','x86_64-windows-gnu',*flags,'-c',src,'-o',obj])
                run([zig,'lld-link','/dll','/noentry','/nodefaultlib','/machine:x64','/out:'+str(dll),obj])
            else:
                src.write_text(base+'\nextern "C" int test(unsigned n){return controls(n);}\n');dll=p/('hardware'+str(mode)+'.dylib')
                run(['xcrun','--sdk','macosx','clang++','-isysroot',run(['xcrun','--sdk','macosx','--show-sdk-path']).strip(),*flags,'-dynamiclib',src,'-o',dll])
            lib=ctypes.CDLL(str(dll));rc=lib.test(mode)
            if zig:ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(lib._handle))
            if rc:raise AssertionError('Actual GPU wrapper scenario '+str(mode)+' control failed:'+str(rc))
    return 14


def usb_request_controls(compiler,zig):
    usb=(DEVICE/'package/UsbDebugCdc.cpp').read_text()
    begin=usb.index('        unsigned mode=11;bool valid=strEq(raw,"gpu.start");')
    end=usb.index('        snprintf(buf,sizeof(buf),"[usb] GPUSTART:',begin)
    body=usb[begin:end]
    prefix=r'''#include <stdint.h>
static unsigned calls,last;static constexpr int kIOReturnBadArgument=-1;
static bool strEq(const char*a,const char*b){while(*a && *a==*b){++a;++b;}return *a==*b;}
static int nio_gpu_request(unsigned n){++calls;last=n;return 23;}
static int command(const char*raw){
'''
    suffix=r'''
return rc;}
extern "C" int test(unsigned){
 const char*good[]={"gpu.start","gpu.start 1","gpu.start 3","gpu.start 7","gpu.start 9","gpu.start 11","gpu.start 12","gpu.start 12 \t"};
 const unsigned expected[]={11,1,3,7,9,11,12,12};
 for(unsigned i=0;i<8;++i){unsigned before=calls;if(command(good[i])!=23 || calls!=before+1 || last!=expected[i])return 1;}
 const char*bad[]={"gpu.start ","gpu.start -1","gpu.start 13","gpu.start 4294967307","gpu.start 999999999999999999999999999999999999999999","gpu.start 11x","gpu.start 11 1"};
 for(const char*line:bad){unsigned before=calls;if(command(line)!=-1 || calls!=before)return 2;}
 return 0;}
'''
    flags=['-std=c++17','-O1','-ffreestanding','-fno-builtin','-fno-exceptions','-fno-rtti',
           '-fno-stack-protector','-fno-sanitize=all','-Werror']
    with tempfile.TemporaryDirectory() as td:
        p=Path(td);src=p/'command.cpp';obj=p/'command.o'
        src.write_text(prefix+body+suffix)
        target=['-target','aarch64-ios'] if zig else ['-target','arm64-apple-ios17.0','-isysroot',run(['xcrun','--sdk','iphoneos','--show-sdk-path']).strip()]
        run([*compiler,*target,*flags,'-c',src,'-o',obj])
        if zig:
            src.write_text((prefix+body+suffix).replace('extern "C" int test','extern "C" __declspec(dllexport) int test'))
            dll=p/'command.dll';run([*compiler,'-target','x86_64-windows-gnu',*flags,'-c',src,'-o',obj])
            run([zig,'lld-link','/dll','/noentry','/nodefaultlib','/machine:x64','/out:'+str(dll),obj])
        else:
            dll=p/'command.dylib';run(['xcrun','--sdk','macosx','clang++','-isysroot',run(['xcrun','--sdk','macosx','--show-sdk-path']).strip(),*flags,'-dynamiclib',src,'-o',dll])
        lib=ctypes.CDLL(str(dll));rc=lib.test(0)
        if zig:ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(lib._handle))
        if rc:raise AssertionError('Actual GPU USB parser failed:'+str(rc))
    return 14


def addon_frontend_controls(compiler, zig):
    """Execute the actual plugin-visibility gate before launchd, without hardware."""
    patch = (DEVICE / 'patches/xnu-8796/zzy-native-gpu-addon-mount.patch').read_text()
    added = '\n'.join(line[1:] for line in patch.splitlines()
                      if line.startswith('+') and not line.startswith('+++'))
    begin = added.index('\tvnode_t plugin = NULLVP;')
    end = added.index('\tnative_gpu_addon_mount(p, scratch, 0x600', begin)
    body = added[begin:end]
    if 'AGXMetalA11.bundle' not in added or 'AGXMetalA10.bundle' in added:
        raise AssertionError('20F66 iPhone X lower-directory check must use the real A11 bundle')
    source = r'''#include <stddef.h>
using vnode_t=void*;static constexpr vnode_t NULLVP=nullptr;
static volatile int native_gpu_addon_probe_status=-1,native_gpu_addon_autostart_status=-1;
static unsigned scenario,lookups,releases,requests;
static void *vfs_context_current(){return (void*)7;}
static int vnode_lookup(const char*path,int flags,vnode_t*out,void*ctx){
 const char*expected="/System/Library/Extensions/NativeAdrenoMetal.bundle/NativeAdrenoMetal";
 for(unsigned i=0;;++i){if(path[i]!=expected[i])__builtin_trap();if(!path[i])break;}
 if(flags || ctx!=(void*)7 || *out)__builtin_trap();++lookups;
 if(scenario==1)return 2;*out=(void*)3;return 0;
}
static void vnode_put(vnode_t v){if(v!=(void*)3)__builtin_trap();++releases;}
static int nio_gpu_request(unsigned mode){if(mode!=12 || releases!=1)__builtin_trap();++requests;return scenario==2?-55:0;}
static void actual_gate(){
''' + body + r'''
}
extern "C" int test(){
 for(scenario=0;scenario<3;++scenario){
  lookups=releases=requests=0;native_gpu_addon_probe_status=native_gpu_addon_autostart_status=-1;
  actual_gate();
  if(lookups!=1 || releases!=(scenario==1?0u:1u) || requests!=(scenario==1?0u:1u))return 1;
  if(native_gpu_addon_probe_status!=(scenario==1?2:0) ||
     native_gpu_addon_autostart_status!=(scenario==1?-1:scenario==2?-55:0))return 2;
 }
 return 0;
}
'''
    flags = ['-std=c++17', '-O1', '-ffreestanding', '-fno-builtin',
             '-fno-exceptions', '-fno-rtti', '-fno-stack-protector', '-fno-sanitize=all', '-Werror']
    with tempfile.TemporaryDirectory(prefix='nio-addon-gate-') as td:
        directory = Path(td)
        src, obj = directory / 'gate.cpp', directory / 'gate.o'
        src.write_text(source)
        target = ['-target', 'aarch64-ios'] if zig else ['-target', 'arm64-apple-ios17.0',
                  '-isysroot', run(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path']).strip()]
        run([*compiler, *target, *flags, '-c', src, '-o', obj])
        if zig:
            src.write_text(source.replace('extern "C" int test()',
                                          'extern "C" __declspec(dllexport) int test()'))
            dll = directory / 'gate.dll'
            run([*compiler, '-target', 'x86_64-windows-gnu', *flags, '-c', src, '-o', obj])
            run([zig, 'lld-link', '/dll', '/noentry', '/nodefaultlib', '/machine:x64', '/out:' + str(dll), obj])
        else:
            dll = directory / 'gate.dylib'
            run(['xcrun', '--sdk', 'macosx', 'clang++', '-isysroot',
                 run(['xcrun', '--sdk', 'macosx', '--show-sdk-path']).strip(), *flags, '-dynamiclib', src, '-o', dll])
        lib = ctypes.CDLL(str(dll))
        rc = lib.test()
        if zig:
            ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(lib._handle))
        if rc:
            raise AssertionError('Actual addon plugin-visibility gate failed: ' + str(rc))
    return {'actual_ARM64_gate_compiled': True, 'host_cases': 3,
            'missing_plugin_no_GPU_request': True, 'lookup_reference_balanced': True,
            'request_status_not_fabricated': True, 'runtime_verified': False}


def current_peer(builder,test,text):
    # Adreno740 18384cb ships upstream peers matching its pinned ABI, including
    # the J716F board-level Ring/IRQ/GpuContext replacements; keep them intact.
    if builder.GPU_REV == '18384cb4f5ed73538c05c16ee5e66b8015f39028':
        return text
    # These upstream tests still count the old attach-time WPTR=0 write.
    # The pinned production source deliberately programs six registers and
    # reads the A650 RPTR shadow; keep every refusal case with measured indices.
    if test=='ring':
        text=builder.once(text,'failure<=7','failure<=6')
        text=builder.once(text,'7 write/1 read attach failures','6 write/1 read attach failures')
        text=builder.once(text,'(12u)|(2u<<8)|(1u<<27)','(12u)|(2u<<8)')
        text=builder.once(text,'uint32_t end=0;\n        CHECK(r.submitFramed(words,4,&end)==kIOReturnSuccess);\n        /* a6xx_set_pagetable()',
                         'uint32_t end=0;\n        r.useContext(1);CHECK(r.submitFramed(words,4,&end)==kIOReturnSuccess);\n        /* a6xx_set_pagetable()')
        text=builder.once(text,'ring[8]==0x70460001u && ring[9]==0x18','ring[15]==0x70460001u && ring[16]==0x18')
        text=builder.once(text,'ring[10]==0x70460001u && ring[11]==0x19','ring[17]==0x70460001u && ring[18]==0x19')
        text=builder.once(text,'ring[12]==0x70bc8006u && ring[13]==3u','ring[8]==0x70bc8006u && ring[9]==3u')
        builder.need(text.count('0x705f0001u')==2,'Protected-mode header controls changed')
        text=text.replace('0x705f0001u','0x70df0001u')
        text=builder.once(text,'A6xx ring takes NO_UPDATE in CP_RB_CNTL, the six-word a6xx_submit() prologue',
                         'A650 APRIV ring clears NO_UPDATE, carries the context-switch entry and CCU pair')
    if test=='cpinit':
        text=builder.once(text,'peer.writes.size()==8','peer.writes.size()==7')
        text=builder.once(text,'peer.writes.size()>=9 && peer.writes[7]==0x0830 && peer.writes[8]==0x0831',
                         'peer.writes.size()>=8 && peer.writes[6]==0x0830 && peer.writes[7]==0x0831')
    return text


def windows_peer(zig,common,test,sources,root):
    """Run the audited peer body with libc++ templates and the Windows CRT.

    Use the system CRT directly, so a Zig stdlib/runtime rebuild is unnecessary.
    The explicit DLL entry runs COFF global initializers before the original main.
    No GPU or kernel interface is replaced here.
    """
    exports='malloc calloc realloc free memcpy memmove memset memcmp strcmp strlen puts exit abort _aligned_malloc _aligned_free __acrt_iob_func __stdio_common_vfprintf __stdio_common_vsprintf'.split()
    definition=root/'ucrt.def';library=root/'ucrt.lib'
    definition.write_text('LIBRARY ucrtbase.dll\nEXPORTS\n'+'\n'.join(exports)+'\n')
    run([zig,'dlltool','-m','i386:x86-64','-d',definition,'-l',library])
    runtime=root/(test+'-runtime.cpp')
    runtime.write_text(r'''#include <cstdlib>
#include <cstdio>
#include <cstdarg>
#include <new>
#include <stdexcept>
void *operator new(size_t n){void*p=std::malloc(n?n:1);if(!p)std::abort();return p;}
void *operator new[](size_t n){return ::operator new(n);}
void operator delete(void*p)noexcept{std::free(p);}
void operator delete[](void*p)noexcept{std::free(p);}
void operator delete(void*p,size_t)noexcept{std::free(p);}
void operator delete[](void*p,size_t)noexcept{std::free(p);}
namespace std {inline namespace __1 {
[[noreturn]] void __throw_bad_array_new_length(){std::abort();}
[[noreturn]] void __throw_bad_alloc(){std::abort();}
[[noreturn]] void __libcpp_verbose_abort(const char*,...)noexcept{std::abort();}
}}
__asm__(".text\n.globl ___chkstk_ms\n___chkstk_ms:\n pushq %rcx\n pushq %rax\n leaq 24(%rsp),%rcx\n cmpq $4096,%rax\n jb 2f\n1:\n subq $4096,%rcx\n testb $0,(%rcx)\n subq $4096,%rax\n cmpq $4096,%rax\n ja 1b\n2:\n subq %rax,%rcx\n testb $0,(%rcx)\n popq %rax\n popq %rcx\n retq\n");
extern "C" int printf(const char*format,...){va_list a;va_start(a,format);int n=__stdio_common_vfprintf(0,__acrt_iob_func(1),format,nullptr,a);va_end(a);return n;}
extern "C" int fprintf(FILE*stream,const char*format,...){va_list a;va_start(a,format);int n=__stdio_common_vfprintf(0,stream,format,nullptr,a);va_end(a);return n;}
extern "C" int atexit(void(*)()){return 0;}
extern "C" void __cxa_pure_virtual(){std::abort();}
using Init=void(*)();
__attribute__((section(".CRT$XCA"),used)) Init firstInit[1]={nullptr};
__attribute__((section(".CRT$XCZ"),used)) Init lastInit[1]={nullptr};
extern "C" void __main(){}  // Initializers are run explicitly by test(), once.
int main();
extern "C" __declspec(dllexport) int test(){for(Init*p=firstInit+1;p<lastInit;++p)if(*p)(*p)();return main();}
''')
    objects=[]
    for index,source in enumerate([*sources,runtime]):
        obj=root/(test+'-'+str(index)+'.obj')
        run([zig,'c++','-target','x86_64-windows-gnu',*common,'-fno-exceptions','-fno-rtti',
             '-fno-threadsafe-statics','-fno-stack-protector','-fno-sanitize=all','-x','c++','-c',source,'-o',obj])
        objects.append(obj)
    dll=root/(test+'.dll')
    run([zig,'lld-link','/dll','/noentry','/nodefaultlib','/machine:x64','/out:'+str(dll),*objects,library])
    lib=ctypes.CDLL(str(dll));rc=lib.test()
    ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(lib._handle))
    if rc:raise AssertionError('Actual '+test+' peer failed:'+str(rc))
    return 'PASS: original '+test+' controls executed through a system-CRT host DLL'


def isolated_preflight(zig):
    """Execute the actual preflight in a checkout with no fetched framework kits."""
    builder=load(DEVICE/'scripts/build-nio-gpu.py')
    with tempfile.TemporaryDirectory(prefix='nio-gpu-pre-fetch-') as td:
        root=Path(td);device=root/'device'
        (device/'scripts').mkdir(parents=True)
        (device/'package/pipa').mkdir(parents=True)
        for name in ('build-nio-gpu.py','test-nio-gpu.py'):
            shutil.copy2(DEVICE/'scripts'/name,device/'scripts'/name)
        for name in (*builder.BOARD_HASHES,'NioGpuHardware.cpp','UsbDebugCdc.cpp'):
            shutil.copy2(DEVICE/'package'/name,device/'package'/name)
        if (root/'framework').exists() or (root/'tmp').exists():
            raise AssertionError('Pre-fetch test layout unexpectedly contains framework kits')
        env={**os.environ,'NIO_FRAMEWORK':str(root/'framework'),'PYTHONPATH':''}
        command=[sys.executable,str(device/'scripts/test-nio-gpu.py')]
        if zig:command+=['--zig',str(zig.resolve())]
        result=subprocess.run(command,cwd=root,env=env,capture_output=True,text=True)
        if result.returncode:
            raise RuntimeError('Isolated pre-fetch GPU preflight failed:\n'+result.stdout+result.stderr)
        print(result.stdout,end='')
        print(json.dumps({'isolated_pre_fetch_layout':True,'framework_directory_present':False,
                          'actual_preflight_executed':True,'runtime_verified':False}))


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--zig',type=Path)
    ap.add_argument('--isolated-layout',action='store_true')
    args=ap.parse_args()
    if args.isolated_layout:
        isolated_preflight(args.zig)
        return
    builder=load(DEVICE/'scripts/build-nio-gpu.py')
    driver=builder.fixed_source(os.environ['NIO_GPU_SOURCE'],builder.GPU_REV)
    kits={name:builder.fixed_source(os.environ['NIO_GPU_'+name.upper()],rev) for name,rev in builder.KIT_REVISIONS.items()}
    _,arrays=builder.read_firmware(Path(os.environ['NIO_GPU_FIRMWARE']))
    for name,digest in builder.BOARD_HASHES.items():
        import hashlib
        if hashlib.sha256((DEVICE/'package'/name).read_bytes().replace(b'\r\n',b'\n')).hexdigest()!=digest:
            raise AssertionError('Fixed board source drift:'+name)
    actual=builder.adapt_probe((DEVICE/'package/GpuProbe.cpp').read_text(encoding='utf-8'))
    # J716F's A650 WPTR fence: the pinned Ring already implements its retry loop, but the
    # board side had left fence_status null. Guard the exact wiring and its observable row.
    if ('if (gmuRead(nullptr, A650GmuCore, kAhbFenceStatus, &value)) return -1;' not in actual or
            'constexpr uint32_t kAhbFenceAck = GPB_GMU_REG(0x9314u);' not in actual or
            'NativeAdrenoRingIo gRio{nullptr, naWrite, naRead, naBarrier, nullptr, naFenceStatus};' not in actual or
            'WPTR writes %u recovered %u retries %u gaveup %u | fence %08x | COH %s' not in actual):
        raise AssertionError('J716F A650 AHB-fenced WPTR status/retry wiring or diagnostic row missing')
    # J716F Phase 4b (a2d5f54): the real IO-coherence probe must gate both the
    # cached-coherent Turnip flag and the owned/imported BO fast paths. The NIO
    # driver already exposes the three variables; it previously forced them off.
    for marker in (
            'PE_parse_boot_argn("nio-gpu-coherent", &wanted, sizeof wanted);',
            'PE_parse_boot_argn("nio-gpu-owned-coherent", &owned, sizeof owned);',
            'st = vm->map(&mem, 0u, kIova, 3u, 1u, 3u, &handle);',
            'if (gpuCopyPage4k(kIova, kIova + 4096u) && readDramPageUncached(phys[1], words)) {',
            'native_adreno_io_coherent = pass ? 1u : 0u;',
            'native_adreno_owned_coherent = (pass && owned) ? 1u : 0u;',
            'runIoCoherenceProbe(vm);',
            'if (native_adreno_io_coherent) kDeviceInfo.flags |= NativeAdrenoDeviceCachedCoherent;'):
        if marker not in actual:
            raise AssertionError('J716F Phase4b live IO-coherence probe wiring missing: '+marker)
    usb_source=(DEVICE/'package/UsbDebugCdc.cpp').read_text(encoding='utf-8')
    if ('extern char native_gpu_rows[34][256]' not in usb_source or
            'for (unsigned i = 0; i < 34; ++i)' not in usb_source):
        raise AssertionError('USB CDC does not expose the new WPTR row 32')
    linkstubs_source=(DEVICE/'package/LinkStubs.c').read_text(encoding='utf-8')
    usb_test_source=(DEVICE/'scripts/test-usb-bringup.py').read_text(encoding='utf-8')
    if ('char native_gpu_rows[34][256]' not in linkstubs_source or
            'sizeof(native_gpu_rows) != 34 * 256' not in usb_test_source):
        raise AssertionError('LinkStubs/usb preflight still assume the old 32-row native_gpu_rows shape')
    if 'memBench()' in actual or 'IOSleep(5000)' in actual or 'PE_parse_boot_argn("nio-gpu",' in actual:
        raise AssertionError('GPU startup delay/benchmark/implicit boot request remained')
    if 'NativeAdrenoPublish' in builder.GPU_OBJECTS or 'NativeAdrenoAccelerator' in builder.GPU_OBJECTS:
        raise AssertionError('Historical user-space publication must not enter hardware stage')
    builder_text=(DEVICE/'scripts/build-nio-gpu.py').read_text(encoding='utf-8')
    if '-DPIPA_GPU_ACCELERATOR=1' not in builder_text or '-DPIPA_GPU_ACCELERATOR=0' in builder_text:
        raise AssertionError('Measured 20F66 accelerator must be compiled without the old compile-out gate')
    for old in ('0xFFFFFFF004BD3B20','0xFFFFFFF004BD3B64','0xFFFFFFF006AEB688'):
        if old in actual or old in builder_text:
            raise AssertionError('Forbidden 21H461 absolute accelerator binding remained')
    if 'Nio20F66Accelerator' not in actual or 'view->super = parent' not in actual:
        raise AssertionError('Measured IOAcceleratorES superclass staging missing')
    if 'const_cast<OSMetaClass *>(&Nio20F66Accelerator::gMetaClass)' in actual:
        raise AssertionError('R111 illegal derived-to-base const_cast regressed')
    if 'static_cast<OSMetaClass *>(' not in actual:
        raise AssertionError('Derived metaclass must be statically upcast before layout view')
    if '\nOSDefineMetaClassAndStructors(Nio20F66Accelerator, IOService)' not in actual:
        raise AssertionError('Accelerator metaclass must have external linkage')
    # R112/R113 real -Werror failure: the OSMetaClass macro-emitted metaClass
    # constant and zalloc KTV type-view are flagged unused by Xcode 26 even with
    # external linkage. R114 suppresses exactly those two macro diagnostics at
    # the macro call site (full -Werror stays on for the rest of the TU) and
    # keeps a no-side-effect ODR address reference as a belt-and-braces guard.
    macro_site = actual.split('OSDefineMetaClassAndStructors(Nio20F66Accelerator, IOService)')[0]
    if '#pragma clang diagnostic ignored "-Wunused-const-variable"' not in macro_site[-400:]:
        raise AssertionError('R114 must suppress macro-emitted -Wunused-const-variable at the macro site')
    if '#pragma clang diagnostic ignored "-Wunused-variable"' not in macro_site[-400:]:
        raise AssertionError('R114 must suppress macro-emitted -Wunused-variable at the macro site')
    if '#pragma clang diagnostic pop' not in actual.split('OSDefineMetaClassAndStructors(Nio20F66Accelerator, IOService)',1)[-1][:200]:
        raise AssertionError('The diagnostic suppression must be scoped with a pragma pop after the macro')
    if 'nio20f66_accel_odr_use' not in actual or '&Nio20F66Accelerator::metaClass' not in actual:
        raise AssertionError('R114 requires an ODR reference to the accelerator metaclass/KTV symbols')
    # R118 phone proved plugin discovery and lifecycle opens. The next stage
    # must reach the tested backend through original8796 methods, not a stub.
    uc_body = actual.split('IOReturn Nio20F66Accelerator::newUserClient', 1)[1].split('\n}', 1)[0]
    if ('nio_gpu_frontend_new_client(this, owningTask, securityID, type, properties, handler)' not in uc_body or
            'kIOReturnUnsupported' in uc_body):
        raise AssertionError('Accelerator must delegate its real user client to the shared A650 backend')
    for counter in ('nio_accel_uc_accepted', 'nio_accel_uc_closed', 'nio_accel_uc_methods'):
        if counter not in actual or counter not in usb_source:
            raise AssertionError('R116 user-client lifecycle counter missing: ' + counter)
    if 'minimum_owner_user_client' not in builder_text:
        raise AssertionError('R116 build report must disclose the lifecycle-only client')
    # mode12 must reach the measured accelerator staging: the request gate and
    # the metal() dispatch must both accept it.
    if 'mode!=12' not in builder_text or 'mode!=1 && mode!=3 && mode!=7 && mode!=9 && mode!=11 && mode!=12' not in builder_text:
        raise AssertionError('R114 request gate must accept mode12 for staged accelerator')
    if 'gMode >= 12' not in actual or 'selfTest() && gMode >= 12' not in actual:
        raise AssertionError('metal() must dispatch at gMode>=12')
    raw_submit = (driver/'NativeAdrenoSubmit.cpp').read_text(encoding='utf-8')
    submit = builder.adapt_driver('NativeAdrenoSubmit', raw_submit)
    raw_submit = raw_submit.replace('#define NATIVE_GPU_TRACE_OPTIONAL\n', '')
    guard = '    if (sample) {'
    if submit.count(guard) != 1 or submit.replace(guard, '    {', 1) != raw_submit:
        raise AssertionError('IB sampling must change only the diagnostic block guard')
    before, block = submit.split(guard)
    dump, after = block.split('    lap(4);', 1)
    if ('const bool sample=auditsWanted() && !(coherence_turn++&63);' not in before or
            'IOReturn status=vm_->publishMappedScoped(&pending_manifest_,is_ws);' not in before or
            'lap(3);' not in before or
            'native_adreno_ib_log_count=native_adreno_ib_log_count+1;' not in dump or
            'vm_->headWords(' not in dump or
            'peekWordsUncached(' in dump or
            'status=useVm(vm,clock,index);' not in after or
            'target->submitFramed(' not in after):
        raise AssertionError('Adreno740 IB sample guard must exclude publication, submission and hang handling')
    adapted=builder.adapt_driver('NativeAdrenoSmmuContext',(driver/'NativeAdrenoSmmuContext.cpp').read_text())
    if '.coherent_walk=0,' not in adapted:raise AssertionError('NIO noncoherent SMMU walk not selected')
    compiler=[str(args.zig),'c++'] if args.zig else ['xcrun','--sdk','iphoneos','clang++']
    requests=request_controls(builder,compiler,args.zig)
    initializer_links=initializer_link_controls(builder,compiler,args.zig)
    hardware=hardware_controls(compiler,args.zig)
    usb=usb_request_controls(compiler,args.zig)
    addon_gate=addon_frontend_controls(compiler,args.zig)
    outputs={}
    with tempfile.TemporaryDirectory() as td:
        p=Path(td);inc=p/'include';(inc/'IOKit').mkdir(parents=True);(inc/'pexpert').mkdir()
        (inc/'IOKit/IOTypes.h').write_text('#pragma once\n#include "XnuMemoryFixture.h"\n')
        (inc/'IOKit/IOLib.h').write_text('#pragma once\n#include "XnuMemoryFixture.h"\n')
        (inc/'pexpert/pexpert.h').write_text('#pragma once\nstatic inline int PE_parse_boot_argn(const char*,void*,int){return 0;}\n')
        if args.zig:
            (inc/'host_alignment.h').write_text('#pragma once\n#include <cstdlib>\n#include <malloc.h>\ninline int nio_host_posix_memalign(void**out,size_t alignment,size_t bytes){*out=_aligned_malloc(bytes,alignment);return *out?0:12;}\n#define posix_memalign nio_host_posix_memalign\n')
        fixture=p/'XnuMemoryFixture.h'
        fixture.write_text((driver/'tests/XnuMemoryFixture.h').read_text().replace('std::free(raw)','_aligned_free(raw)') if args.zig else (driver/'tests/XnuMemoryFixture.h').read_text())
        common=['-std=c++17','-O1','-Wall','-Wextra','-Werror','-Wno-unused-parameter',
                '-Wno-missing-field-initializers','-Wno-misleading-indentation',
                '-Wno-deprecated-volatile','-I'+str(inc),'-I'+str(driver),'-I'+str(driver/'tests'),'-I'+str(kits['AdrenoPM4']),
                '-include',str(fixture)]
        if args.zig:common=['-include',str(inc/'host_alignment.h'),*common]
        host=[str(args.zig),'c++'] if args.zig else ['xcrun','--sdk','macosx','clang++','-isysroot',run(['xcrun','--sdk','macosx','--show-sdk-path']).strip()]
        # Adreno740 Preempt.cpp uses ARM64 'dsb sy' inline asm; host x86_64
        # peers link a pure ABI stub for its two static helpers only.
        stub = p / 'preempt_peer.cpp'
        stub.write_text('#include "NativeAdrenoPreempt.h"\n'
                        'bool NativeAdrenoPreempt::writeRecord(uint8_t*,uint64_t,uint64_t,uint64_t,uint32_t,uint32_t){return true;}\n'
                        'bool NativeAdrenoPreempt::setRecordWptr(uint8_t*,uint32_t){return true;}\n')
        for test,sources in [('ring',['NativeAdrenoRing']),('cpinit',['NativeAdrenoRing','NativeAdrenoCpInit']),('irq',['NativeAdrenoIrq'])]:
            peer=p/('test_'+test+'.cpp')
            peer.write_text(current_peer(builder,test,(driver/'tests'/peer.name).read_text()))
            inputs=[peer]
            if test in ('ring','cpinit'):
                inputs.append(stub)
            inputs += [driver/(name+'.cpp') for name in sources]
            inputs.append(kits['AdrenoPM4']/'AdrenoPM4.c')
            if args.zig:
                outputs[test]=windows_peer(args.zig,common,test,inputs,p)
            else:
                exe=p/test
                run([*host,*common,'-x','c++',*inputs,'-o',exe])
                outputs[test]=run([exe]).strip()
    print(json.dumps({'driver_revision':builder.GPU_REV,'kit_revisions':builder.KIT_REVISIONS,
        'firmware_arrays':arrays,'actual_request_ARM64_host_modes':requests,'initializer_links':initializer_links,'actual_wrapper_ARM64_host_modes':hardware,'actual_USB_request_cases':usb,'addon_frontend_gate':addon_gate,'hardware_peers':outputs,
        'no_implicit_boot_hardware_access':True,'no_historical_publication_or_Apple_accelerator':True,
        'production8796compile':'required in fullARM64macOS CI','runtime_verified':False},indent=2))


if __name__=='__main__':main()
