#!/usr/bin/env python3
"""Exercise fixed GOP adaptation, real donor checks, generated ABI and CPU copies.

Host API doubles do not qualify the real kernel ABI. Production compilation of
all338 slots against actual8796 headers is still mandatory in macOS CI.
"""
import argparse
import ctypes
import importlib.util
import json
import re
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

DEVICE=Path(__file__).resolve().parents[1]


def run(cmd):
    result=subprocess.run(list(map(str,cmd)),capture_output=True,text=True)
    if result.returncode:raise RuntimeError('GOP test compiler failed:\n'+result.stdout+result.stderr)
    return result.stdout


def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path);mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod);return mod


def keyevents_controls(text, compiler, target, flags, zig):
    # API lifecycle doubles exercise actual service source, not kernel ABI.
    actual='\n'.join(line for line in text.splitlines() if not line.startswith('#include'))
    prefix=r'''#include <stdint.h>
#include <stddef.h>
alignas(16) static unsigned char allocation[512];
void *operator new(size_t){return allocation;}
using UInt32=uint32_t;using task_t=void*;using IOReturn=int;
constexpr int kIOReturnSuccess=0,kIOReturnUnsupported=-7,kIOReturnNoMemory=-8;
struct OSDictionary{};struct IOUserClient{};struct IONotifier{};
template<class T>using OSPtr=T*;
static unsigned registered,stops,props,failProperty,interests,refused,published;
static bool baseOK=true,interestOK=true;static int interestStatus=99;
static void nio_keyevents_event(unsigned s,unsigned g,int r){if(s==2)++published;if(s==3)++refused;if(s==4){++interests;interestStatus=r;if(!g)interestStatus=98;}}
struct OSSymbol{bool isEqualTo(const char*)const{return true;}};
using IOServiceInterestHandler=void*;
struct IOService{
 virtual bool start(IOService*){return baseOK;}
 void stop(IOService*){++stops;}
 void setName(const char*){}
 bool setProperty(const char*,bool){return ++props!=failProperty;}
 void registerService(){++registered;}
 virtual IOReturn newUserClient(task_t,void*,UInt32,OSDictionary*,IOUserClient**){return 0;}
 virtual IOReturn newUserClient(task_t,void*,UInt32,IOUserClient**){return 0;}
 virtual OSPtr<IONotifier> registerInterest(const OSSymbol*,IOServiceInterestHandler,void*,void*){static IONotifier n;return interestOK?&n:nullptr;}
};
#define OSDeclareDefaultStructors(n)
#define OSDefineMetaClassAndStructors(n,b)
'''
    suffix=r'''
static int controls(){
 AppleKeyStore s;IOService provider;IOUserClient*out=(IOUserClient*)1;
 if(s.newUserClient(nullptr,nullptr,0,&out)!=kIOReturnUnsupported || out || refused!=1)return 1;
 out=(IOUserClient*)1;if(s.newUserClient(nullptr,nullptr,0,nullptr,&out)!=kIOReturnUnsupported || out || refused!=2)return 2;
 if(s.newUserClient(nullptr,nullptr,0,(IOUserClient**)nullptr)!=kIOReturnUnsupported)return 3;
 if(s.newUserClient(nullptr,nullptr,0,nullptr,(IOUserClient**)nullptr)!=kIOReturnUnsupported)return 4;
 baseOK=false;if(s.start(&provider) || registered || published)return 5;baseOK=true;
 for(unsigned i=1;i<=4;++i){props=registered=stops=published=0;failProperty=i;if(s.start(&provider) || registered || stops!=1 || published)return 6;}
 props=registered=stops=published=failProperty=0;if(!s.start(&provider) || registered!=1 || published!=1)return 7;
 OSSymbol symbol;interestOK=true;if(!s.registerInterest(&symbol,nullptr,nullptr,nullptr) || interests!=1 || interestStatus)return 8;
 interestOK=false;if(s.registerInterest(&symbol,nullptr,nullptr,nullptr) || interests!=2 || interestStatus!=kIOReturnNoMemory)return 9;
 return 0;
}
'''
    with tempfile.TemporaryDirectory() as td:
        p=Path(td);cpp=p/'keyevents.cpp';obj=p/'keyevents.o'
        source=prefix+actual+suffix
        cpp.write_text(source+'\n__attribute__((used)) int test(){return controls();}\n')
        run([*compiler,*target,*flags,'-c',cpp,'-o',obj])
        if obj.read_bytes()[:8]!=bytes.fromhex('cffaedfe0c000001'):raise AssertionError('Actual key-event ARM64 object missing')
        if zig:
            cpp.write_text(source+'\nextern "C" __declspec(dllexport) int keyevents_test(){return controls();}\n')
            run([*compiler,'-target','x86_64-windows-gnu',*flags,'-c',cpp,'-o',obj])
            dll=p/'keyevents.dll';run([str(zig),'lld-link','/dll','/noentry','/nodefaultlib','/machine:x64','/out:'+str(dll),obj])
            lib=ctypes.CDLL(str(dll));rc=lib.keyevents_test();ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(lib._handle))
        else:
            cpp.write_text(source+'\nextern "C" int keyevents_test(){return controls();}\n')
            dll=p/'keyevents.dylib';sdk=run(['xcrun','--sdk','macosx','--show-sdk-path']).strip()
            run(['xcrun','--sdk','macosx','clang++','-isysroot',sdk,*flags,'-dynamiclib',cpp,'-o',dll]);lib=ctypes.CDLL(str(dll));rc=lib.keyevents_test()
        if rc:raise AssertionError('Actual notification-only lifecycle control failed: '+str(rc))
    return {'actual_source_ARM64_and_host':True,'controls':9,'real_interest_passthrough':True,
            'all_key_state_clients_removed':True,'runtime_verified':False}


def hid_load_controls(compiler,target,flags,zig):
    probe=(DEVICE/'package/NioKeyStoreProbe.cpp').read_text().split('#else',1)[0]
    start=probe.index('void native_hid_input_probe(void) {')
    body=probe[start:probe.index('void nio_keyevents_event',start)]
    text=r'''#include <stdint.h>
using UInt32=uint32_t;
constexpr int kOSKextExcludeNone=0;
volatile uint32_t nio_hid_stage;
volatile int nio_hid_family_status=-1,nio_hid_event_status=-1;
static unsigned mode,calls;
static bool equal(const char*a,const char*b){while(*a && *a==*b){++a;++b;}return *a==*b;}
struct OSKext{static int loadKextWithIdentifier(const char*name,bool a,bool b,int c,int d,void*p){
 if(!a || b || c || d || p)return 99;
 ++calls;if(calls==1 && !equal(name,"com.apple.iokit.IOHIDFamily"))return 98;
 if(calls==2 && !equal(name,"com.apple.iokit.IOHIDEventDriver"))return 97;
 return mode==calls?5:0;}};
'''+body+r'''
static int controls(){
 for(mode=0;mode<3;++mode){calls=nio_hid_stage=0;nio_hid_family_status=nio_hid_event_status=-1;
  native_hid_input_probe();
  if(mode==0 && (calls!=2 || nio_hid_stage!=3 || nio_hid_family_status || nio_hid_event_status))return 1;
  if(mode==1 && (calls!=1 || nio_hid_stage!=1 || nio_hid_family_status!=5 || nio_hid_event_status!=-1))return 2;
  if(mode==2 && (calls!=2 || nio_hid_stage!=2 || nio_hid_family_status || nio_hid_event_status!=5))return 3;
  unsigned n=calls;native_hid_input_probe();if(calls!=n)return 4;
 }
 return 0;
}
'''
    with tempfile.TemporaryDirectory() as td:
        p=Path(td);cpp=p/'hidload.cpp';obj=p/'hidload.o';cpp.write_text(text+'\n__attribute__((used)) int test(){return controls();}\n')
        run([*compiler,*target,*flags,'-c',cpp,'-o',obj])
        if obj.read_bytes()[:8]!=bytes.fromhex('cffaedfe0c000001'):raise AssertionError('HID lifecycle notARM64')
        if zig:
            cpp.write_text(text+'\nextern "C" __declspec(dllexport) int test(){return controls();}\n');dll=p/'hidload.dll'
            run([*compiler,'-target','x86_64-windows-gnu',*flags,'-c',cpp,'-o',obj]);run([str(zig),'lld-link','/dll','/noentry','/nodefaultlib','/machine:x64','/out:'+str(dll),obj]);lib=ctypes.CDLL(str(dll));rc=lib.test();ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(lib._handle))
        else:
            cpp.write_text(text+'\nextern "C" int test(){return controls();}\n');dll=p/'hidload.dylib';sdk=run(['xcrun','--sdk','macosx','--show-sdk-path']).strip();run(['xcrun','--sdk','macosx','clang++','-isysroot',sdk,*flags,'-dynamiclib',cpp,'-o',dll]);rc=ctypes.CDLL(str(dll)).test()
        if rc:raise AssertionError('Actual HID lifecycle control failed: '+str(rc))
    return {'actual_ARM64_and_host':True,'ordered_success_failure_once_controls':4,'family_not_device_claim':True,'runtime_verified':False}


def console_gate_controls(compiler,target,flags,zig):
    text=(DEVICE/'package/LegacyDisplayProbe.cpp').read_text()
    start=text.index('static bool nio_console_claim_scanout(void) {')
    body=text[start:text.index('// nio USB diagnostics:',start)]
    source='typedef unsigned int uint32_t;\nvolatile uint32_t nio_console_state[16]={0x4e434f31u};\n'+body+r'''
static int controls(){
 if(!nio_console_claim_scanout() || nio_console_state[1]!=3 || nio_console_state[8]!=1)return 1;
 if(!nio_console_claim_scanout() || nio_console_state[8]!=1)return 2;
 nio_console_state[1]=1;nio_console_state[8]=0;
 if(nio_console_claim_scanout() || nio_console_state[1]!=2 || nio_console_state[8])return 3;
 if(nio_console_claim_scanout() || nio_console_state[1]!=2)return 4;
 // Actual renderer's release sequence: a pending handoff stops further writers.
 uint32_t expected=1;
 if(__atomic_compare_exchange_n(&nio_console_state[1],&expected,0u,false,__ATOMIC_RELEASE,__ATOMIC_RELAXED) || expected!=2)return 5;
 __atomic_fetch_add(&nio_console_state[8],1u,__ATOMIC_RELAXED);__atomic_store_n(&nio_console_state[1],3u,__ATOMIC_RELEASE);
 if(!nio_console_claim_scanout() || nio_console_state[8]!=1)return 6;
 expected=0;if(__atomic_compare_exchange_n(&nio_console_state[1],&expected,1u,false,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE) || expected!=3)return 7;
 return 0;
}
'''
    with tempfile.TemporaryDirectory() as td:
        p=Path(td);cpp=p/'console-gate.cpp';obj=p/'gate.o';cpp.write_text(source+'\n__attribute__((used)) int test(){return controls();}\n')
        run([*compiler,*target,*flags,'-c',cpp,'-o',obj])
        if obj.read_bytes()[:8]!=bytes.fromhex('cffaedfe0c000001'):raise AssertionError('Console gate notARM64')
        if zig:
            cpp.write_text(source+'\nextern "C" __declspec(dllexport) int test(){return controls();}\n');dll=p/'gate.dll'
            run([*compiler,'-target','x86_64-windows-gnu',*flags,'-c',cpp,'-o',obj]);run([str(zig),'lld-link','/dll','/noentry','/nodefaultlib','/machine:x64','/out:'+str(dll),obj]);lib=ctypes.CDLL(str(dll));rc=lib.test();ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(lib._handle))
        else:
            cpp.write_text(source+'\nextern "C" int test(){return controls();}\n');dll=p/'gate.dylib';sdk=run(['xcrun','--sdk','macosx','--show-sdk-path']).strip();run(['xcrun','--sdk','macosx','clang++','-isysroot',sdk,*flags,'-dynamiclib',cpp,'-o',dll]);rc=ctypes.CDLL(str(dll)).test()
        if rc:raise AssertionError('Actual console scanout handoff control failed: '+str(rc))
    return {'actual_ARM64_and_host':True,'controls':7,'nonblocking_writer_drain_before_scanout':True,'runtime_verified':False}


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--source',type=Path,required=True)
    ap.add_argument('--keyevents-source',type=Path,required=True)
    ap.add_argument('--donor',type=Path)
    ap.add_argument('--framework',type=Path)
    ap.add_argument('--zig',type=Path)
    args=ap.parse_args()
    b=load('actual_gop_builder',DEVICE/'scripts/build-nio-gop.py')
    sources=b.read_source(args.source)
    adapted=b.adapt(sources['NativeLegacyDisplay.cpp'])
    keyevents_original=b.read_keyevents_source(args.keyevents_source)
    keyevents=b.adapt_keyevents(keyevents_original)
    if any(token in keyevents for token in ('encode_state','kUnlockedSinceBoot','kSystemHandle','AppleKeyStoreUserClient','kSelLockState')):
        raise AssertionError('Notification service must compile no key/state-query client')
    if 'IOService::registerInterest(kind,handler,target,ref)' not in keyevents:
        raise AssertionError('Real inherited interest registration missing')
    refused=[]
    for token in ('0xae01000','native_ufs_dpu_','startDirect(', 'gpuWrote(', 'directToBoot('):
        if token in adapted:raise AssertionError('Foreign direct-scanout path: '+token)
    for token in ('IOMobileFramebufferLegacy::start(provider)', 'IOMobileFramebufferLegacy::completeCurrentSwap();',
                  'native_legacy_copy_pixels(', 'native_legacy_vsync_notify(', 'kRequestSurfaces',
                  'mapping->getPhysicalAddress()==(video.v_baseAddr&~3ULL)',
                  'supportedFrameInfo(uint32_t,uint32_t *count,char *key) override'):
        if token not in adapted:raise AssertionError('Real display lifecycle missing: '+token)
    for old in ('    // Direct scanout state, used on the work loop only.', '    bool vsyncWanted() const {',
                '        startVsync();startDirect();return true;'):
        try:b.adapt(sources['NativeLegacyDisplay.cpp'].replace(old,'changed anchor removed',1))
        except ValueError:refused.append('changed source anchor '+old[:30])
        else:raise AssertionError('Wrong adaptation source accepted')
    if args.donor:
        if not args.framework:raise AssertionError('Real donor requires framework path')
        sys.path.insert(0,str(args.framework/'kits/XnuPrelink'));import native_prelink as np
        original=args.donor.read_bytes();b.measure(original,np)
        for name,options in (('wrong slot count',{'SLOTS':358}),
                             ('wrong original family hash',{'FAMILY_SHA':'0'*64})):
            saved={k:getattr(b,k)for k in options}
            for k,v in options.items():setattr(b,k,v)
            try:b.measure(original,np)
            except ValueError:refused.append(name)
            else:raise AssertionError('Bad measured display accepted: '+name)
            finally:
                for k,v in saved.items():setattr(b,k,v)
        image=np.macho(original)
        actual_r90 = DEVICE.parents[1] / 'out/cand90-local-af362c6f/kernel.macho'
        if actual_r90.is_file():
            import hashlib
            failed = actual_r90.read_bytes()
            if hashlib.sha256(failed).hexdigest() != '3d414df0942cbb7d3fecb95e228f231abf8e32332ef16e107cb01b185e0f74ce':
                raise AssertionError('Recorded R90 kernel identity changed')
            try:b.inspect_frame_info_backend(failed, np)
            except ValueError:refused.append('actual R90 slot212 x4 object-head corruption')
            else:raise AssertionError('Actual R90 corrupting method accepted')
            linked=np.macho(failed);names={s:a for a,ss in np.exports(failed,linked).items() for s in ss}
            at=np.backed_offset(linked['segments'],names['__ZTV19NativeLegacyDisplay']+16+212*8,8,len(failed))
            address=struct.unpack_from('<Q',failed,at)[0]
            at=np.backed_offset(linked['segments'],address,128,len(failed))
            # Scanner controls only: same actual table/section, replace its small
            # method body by separately compiled three-argument instruction forms.
            for form in ('405880520000bc72020100b4e30000b45f0000b97f7c03a97f7c02a97f7c01a9001400117f7c00a9c0035fd6',
                         '405880520000bc72e20000b4c30000b45f0000b900e4004f600001ad600000ad00140011c0035fd6'):
                control=bytearray(failed);code=bytes.fromhex(form);control[at:at+len(code)]=code
                if not b.inspect_frame_info_backend(control,np)['unpassed_x4_untouched']:
                    raise AssertionError('Three-argument positive instruction control failed')
                bad=bytearray(control);struct.pack_into('<I',bad,at+16,0xb900009f)
                try:b.inspect_frame_info_backend(bad,np)
                except ValueError:refused.append('slot212 store through unpassed x4 rejected')
                else:raise AssertionError('Mutated x4 store accepted')
        for name,pc in (('original display code corruption',b.FAMILY_TEXT),('original IOSurface code corruption',0xfffffff005a46000),
                        ('wrong instance-size instruction',0xfffffff005c0dca4),('wrong metaclass pointer',b.TABLE-16),
                        ('wrong pure slot',b.TABLE+16+211*8),('wrong geometry getter',0xfffffff005c267dc),
                        ('wrong surface descriptor getter',b.SURFACE['descriptor'][0])):
            altered=bytearray(original);at=np.backed_offset(image['segments'],pc,4,len(altered));altered[at]^=1
            # linked mode uses the emitted closure; donor mode also independently checks full SHA.
            try:b.measure(altered,np)
            except ValueError:refused.append(name)
            else:raise AssertionError('Corrupt original accepted: '+name)
    compiler=[str(args.zig),'c++']if args.zig else ['clang++']
    target=['-target','aarch64-ios']if args.zig else ['-target','arm64-apple-ios17.0']
    flags=['-std=c++17','-O2','-ffreestanding','-fno-builtin','-fno-exceptions','-fno-rtti','-fno-stack-protector','-fno-sanitize=all','-Werror']
    if not args.zig:
        compiler=['xcrun','--sdk','iphoneos','clang++']
        target += ['-isysroot',run(['xcrun','--sdk','iphoneos','--show-sdk-path']).strip()]
    console_report=console_gate_controls(compiler,target,flags,args.zig)
    hid_report=hid_load_controls(compiler,target,flags,args.zig)
    keyevent_report=keyevents_controls(keyevents,compiler,target,flags,args.zig)
    header=b.abi_header()
    begin=header.index(' void installBootDimensions(')
    end=header.index('\n void free() override;',begin)
    methods=header[begin:end]
    prefix=r'''#include <stdint.h>
#include <stddef.h>
extern "C" void *memcpy(void*d,const void*s,size_t n){for(size_t i=0;i<n;++i)((volatile uint8_t*)d)[i]=((const uint8_t*)s)[i];return d;}
extern "C" void *memset(void*d,int c,size_t n){for(size_t i=0;i<n;++i)((volatile uint8_t*)d)[i]=(uint8_t)c;return d;}
struct OriginalLegacySwapRequest;
struct Extent {alignas(8) unsigned char data[0x1660];
'''
    frame_pattern = r'    IOReturn supportedFrameInfo\([^}]+\}'
    fixed_method = re.search(frame_pattern, adapted).group(0).replace(' override', '')
    old_method = re.search(frame_pattern, sources['NativeLegacyDisplay.cpp']).group(0).replace(' override', '')
    frame_controls = r'''
using IOReturn=int;
static constexpr int kIOReturnBadArgument=(int)0xe00002c2U,kIOReturnUnsupported=(int)0xe00002c7U;
static void bzero(void *p,size_t n){memset(p,0,n);}
struct FixedFrameInfo {
''' + fixed_method + r'''
};
struct OldFrameInfo {
''' + old_method + r'''
};
static int frame_controls(){
 FixedFrameInfo fixed;OldFrameInfo old;
 struct Count{uint32_t before,value,after;}count={0x111,77,0x222};
 unsigned char bytes[66];for(auto &c:bytes)c=0x55;
 uint64_t owner=0xfffffff005debde8ULL;
 if(old.supportedFrameInfo(0,&count.value,(char*)bytes+1,(uint32_t*)&owner)!=kIOReturnUnsupported || owner!=0xfffffff000000000ULL)return 16;
 owner=0xfffffff005debde8ULL;count.value=77;for(auto &c:bytes)c=0x55;
 if(fixed.supportedFrameInfo(0,&count.value,(char*)bytes+1)!=kIOReturnUnsupported || owner!=0xfffffff005debde8ULL)return 17;
 if(count.before!=0x111 || count.after!=0x222 || count.value || bytes[0]!=0x55 || bytes[65]!=0x55)return 18;
 for(unsigned i=1;i<=64;++i)if(bytes[i])return 19;
 for(auto &c:bytes)c=0x55;
 if(fixed.supportedFrameInfo(0,nullptr,(char*)bytes+1)!=kIOReturnBadArgument)return 20;
 for(auto c:bytes)if(c!=0x55)return 21;
 count.value=77;if(fixed.supportedFrameInfo(0,&count.value,nullptr)!=kIOReturnBadArgument || count.value!=77)return 22;
 if(fixed.supportedFrameInfo(0,nullptr,nullptr)!=kIOReturnBadArgument)return 23;
 if(owner!=0xfffffff005debde8ULL)return 24;
 return 0;
}
'''
    suffix=r'''
};
static Extent display;
alignas(8) static unsigned char first[0x978],second[0x978];
static void pointer(void*p,const void*v){memcpy(p,&v,8);}
static int controls(){
 memset(&display,0,sizeof(display));memset(first,0,sizeof(first));memset(second,0,sizeof(second));
 display.installBootDimensions(1080,2520);uint32_t w=0,h=0;memcpy(&w,display.data+0x1458,4);memcpy(&h,display.data+0x145c,4);
 if(w!=1080 || h!=2520)return 1;
 auto request=reinterpret_cast<const OriginalLegacySwapRequest*>(first);
 pointer(display.data+0x1310,request);pointer(display.data+0x1318,first+0x968);pointer(first+0x970,display.data+0x1310);
 if(display.pendingSwapRequest()!=request || !display.activateOnlyPendingSwap(request))return 2;
 const void*now=0,*head=first,*tail=0;memcpy(&now,display.data+0x1308,8);memcpy(&head,display.data+0x1310,8);memcpy(&tail,display.data+0x1318,8);
 if(now!=request || head || tail!=display.data+0x1310 || display.activateOnlyPendingSwap(request))return 3;
 memset(&display,0,sizeof(display));pointer(display.data+0x1310,first);pointer(display.data+0x1318,second+0x968);
 pointer(first+0x968,second);pointer(first+0x970,display.data+0x1310);pointer(second+0x970,first+0x968);
 if(!display.activateOnlyPendingSwap(request) || display.pendingSwapRequest()!=reinterpret_cast<const OriginalLegacySwapRequest*>(second))return 4;
 memcpy(&now,second+0x970,8);if(now!=display.data+0x1310)return 5;
 memset(&display,0,sizeof(display));pointer(display.data+0x1310,first);pointer(first+0x970,second);
 if(display.activateOnlyPendingSwap(request) || display.activateOnlyPendingSwap(nullptr))return 6;
 if(!native_legacy_single_layer_state(1,0,0) || native_legacy_single_layer_state(3,0,0) || native_legacy_single_layer_state(0x10,0,0))return 7;
 if(!native_legacy_blank_state(0x80000001U,0x80000001U,0xff000000) || native_legacy_blank_state(1,0,0))return 8;
 alignas(8) uint32_t src[12],dst[16];for(unsigned i=0;i<12;++i)src[i]=0xff000000+i;for(auto &v:dst)v=0xdeadbeef;
 if(!native_legacy_copy_pixels(dst,sizeof(dst),16,src,sizeof(src),12,3,3))return 9;
 for(unsigned y=0;y<3;++y){for(unsigned x=0;x<3;++x)if(dst[y*4+x]!=src[y*3+x])return 10;if(dst[y*4+3]!=0xdeadbeef)return 11;}
 if(native_legacy_copy_pixels((uint8_t*)dst+1,sizeof(dst)-1,16,src,sizeof(src),12,3,3) || native_legacy_copy_pixels(dst,8,16,src,sizeof(src),12,3,3))return 12;
 if(native_legacy_surface_bounds(0,3,12,48,48) || native_legacy_surface_bounds(3,3,11,48,48) || native_legacy_surface_bounds(3,3,UINT64_MAX,48,48))return 13;
 if(!native_legacy_fill_pixels(dst,sizeof(dst),16,3,3,0xff123456))return 14;
 for(unsigned y=0;y<3;++y)for(unsigned x=0;x<3;++x)if(dst[y*4+x]!=0xff123456)return 15;
 return frame_controls();
}
'''
    with tempfile.TemporaryDirectory()as temp:
        root=Path(temp);cpp=root/'actual-layout.cpp';obj=root/'actual-layout.o'
        helpers=sources['NativeLegacyRequest.h'].replace('#pragma once','').replace('#include <stdint.h>','')
        text=prefix+methods+'\n};\n'+helpers+frame_controls+suffix.replace('};\nstatic Extent display;','static Extent display;',1)
        cpp.write_text(text+'\n__attribute__((used)) int test(){return controls();}\n')
        run([*compiler,*target,*flags,'-c',cpp,'-o',obj])
        if obj.read_bytes()[:8]!=bytes.fromhex('cffaedfe0c000001'):raise AssertionError('Actual ARM64 object absent')
        if sys.platform=='win32':
            cpp.write_text(text+'\nextern "C" __declspec(dllexport) int test(){return controls();}\n')
            dll=root/'actual-layout.dll'
            run([*compiler,'-target','x86_64-windows-gnu',*flags,'-Wno-unused-command-line-argument','-c',cpp,'-o',obj])
            run([str(args.zig),'lld-link','/dll','/noentry','/nodefaultlib','/machine:x64','/out:'+str(dll),obj])
            lib=ctypes.CDLL(str(dll));rc=lib.test();ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(lib._handle))
            if rc:raise AssertionError('Actual generated queue/CPU pixel control '+str(rc))
        else:
            # macOS host execution must be linked against the macOS SDK, never
            # the iphoneos compiler used for the actual ARM64 object. An
            # arm64-apple-ios -fhosted executable cannot launch on the macOS
            # host and exits non-zero with empty stdout/stderr (R87 failure).
            # Match test-nio-aes.py / test-nio-ram-block.py: emit a macOS dylib
            # and drive the real generated queue/pixel controls via ctypes.
            cpp.write_text(text+'\nextern "C" int gop_test(){return controls();}\n');dylib=root/'actual-layout.dylib'
            macos_sdk=run(['xcrun','--sdk','macosx','--show-sdk-path']).strip()
            run(['xcrun','--sdk','macosx','clang++','-isysroot',macos_sdk,*flags,'-dynamiclib',cpp,'-o',dylib])
            lib=ctypes.CDLL(str(dylib));rc=lib.gop_test()
            if rc:raise AssertionError('Actual generated queue/CPU pixel control '+str(rc))
    print(json.dumps({'fixed_official_source':b.SOURCE,'fixed_git_blobs':len(sources),
                      'measured338_and1660':bool(args.donor),'actual_generated_queue_and_pixel_ARM64':True,
                      'host_queue_geometry_pixels_controls':15,'frame_info_ABI_controls':9,
                      'keyevent_notification_controls':keyevent_report,'HID_load_controls':hid_report,
                      'console_handoff_controls':console_report,
                      'actual_R90_low32_vptr_corruption_reproduced':True,
                      'source_and_donor_refusals':refused,
                      'foreign_DPU_execution_removed':True,'original_start_completion_preserved':True,
                      'production338compile':'required in full macOS CI','runtime_verified':False},indent=2))


if __name__=='__main__':main()
