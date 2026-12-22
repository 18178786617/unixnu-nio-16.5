#!/usr/bin/env python3
"""Build fixed GopFramebuffer on the measured20F66 Legacy ABI.

The original family remains prelinked byte-for-byte. Reference declarations
supply compiler slot names only and never enter the archive. Direct scanout
uses the J716F-proven SM8250 DPU path (J716fDpuScanout.cpp + staged constants);
it is opt-in via dpu-scanout>=1 and sheng-dpu-scanout>=2, so the default boot
keeps the measured CPU copy path. No old display/IOSurface absolute binding
and no foreign GPU absolute binding is accepted.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

SOURCE = '19ef3a75ad2c53da85b8d923553d922716fce377'
HASHES = {
    'NativeLegacyDisplay.cpp': '32fbd18a0cfa8c33543921e6d2ab88525ec0df02b524ec0b665f01a58dbc38a8',
    'NativeGOPPresenter.cpp': '3965dc10ea6011742b6414d0f200dbf21d090fc70de6293fffa65148f93c16a2',
    'NativeGOPWire.h': 'b9507abef1a2ae9fb086bcc6d571e52fba9a26df94869a56209a38d45af4aa52',
    'NativeLegacyRequest.h': '81e89e1f40f2f1d0919567f53bc0564c650488843082693d00b9ea256cafae21',
    'NativeHalfCodes.h': '2de0ed204623939c23a154f94818251a5af6fa36f51200f4c60e45f4bbb91eb3',
}
KEYEVENTS_SOURCE = '42ff83e08b2265fe741d4adaf084bebe003452ba'
KEYEVENTS_SHA = '273b030afee897e48c30bc917c4df8a9c4d94a189d073ef80c0e0a15caef82ee'
DONOR = 'e6fa75598f47b5a9460a60913e2ac8e4cd6cd60eb475bb31da65b68ffbcfdad5'
FAMILY_TEXT = 0xfffffff005bf5000
FAMILY_BYTES = 214340
FAMILY_SHA = '1e062d52271553ce807aa4c7dacdd27d645d8e13eb0bd8bad19538078f367e6d'
TABLE = 0xfffffff006def250
META = 0xfffffff007a40540
CTOR = 0xfffffff005c0dbbc
DTOR = 0xfffffff005c0dc08
SHIFT = -0x1000000
SLOTS = 338
SIZE = 0x1660
PURE = (211, 212, 242, 243, 292, 293, 321, 322, 329)
METHODS = {
    184: ('bool isMainDisplay()', 'return false;'),
    188: ('IOReturn getDotPitch(uint32_t *)', 'return kIOReturnUnsupported;'),
    212: ('IOReturn supportedFrameInfo(uint32_t,uint32_t *,char *)', None),
    246: ('void getDisplayDimensions(uint32_t *,uint32_t *)', ''),
    274: ('bool startHardware()', 'return false;'),
    276: ('void kickSwapQueue()', ''),
    281: ('void completeCurrentSwap()', ''),
    282: ('bool validateSwap(const OriginalLegacySwapRequest *)', 'return false;'),
    287: ('bool getRefreshAttributes(uint64_t *,bool)', 'return false;'),
    321: ('IOReturn collectCompletionReports(uint32_t,void *,uint32_t *,uint32_t)', None),
    336: ('int applyStateRequest(OriginalLegacyStateRequest *,bool)', 'return 0;'),
}
ANCESTORS = {
    14: ('void free()', ''),
    21: ('bool init(OSDictionary *properties=nullptr)', 'return false;'),
    44: ('IOReturn setProperties(OSObject *)', 'return kIOReturnUnsupported;'),
    79: ('void systemWillShutdown(IOOptionBits)', ''),
    85: ('IOService *probe(IOService *,SInt32 *)', 'return nullptr;'),
    86: ('bool start(IOService *)', 'return false;'),
    87: ('void stop(IOService *)', ''),
    111: ('IOWorkLoop *getWorkLoop() const', 'return nullptr;'),
    141: ('IOReturn newUserClient(task_t,void *,UInt32,IOUserClient **)', 'return kIOReturnUnsupported;'),
    155: ('IOReturn setPowerState(unsigned long,IOService *)', 'return kIOReturnUnsupported;'),
}
SURFACE = {
    'descriptor': (0xfffffff005a50714, 0x38, True),
    'width': (0xfffffff005a507ec, 0x90, False),
    'height': (0xfffffff005a507f4, 0x94, False),
    'stride': (0xfffffff005a50804, 0x98, False),
    'allocation': (0xfffffff005a5082c, 0xac, False),
    'format': (0xfffffff005a507bc, 0xa4, False),
    'planes': (0xfffffff005a50824, 0xb0, False),
}


def need(value, why):
    if not value:
        raise ValueError('20F66 GOP refused: ' + why)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def read_source(path):
    path = Path(path).resolve()
    need(subprocess.check_output(['git', '-C', str(path), 'rev-parse', 'HEAD'], text=True).strip() == SOURCE,
         'wrong GopFramebuffer revision')
    need(not subprocess.check_output(['git', '-C', str(path), 'status', '--porcelain', '--', '.'], text=True),
         'fixed source checkout is dirty')
    result = {}
    for name, digest in HASHES.items():
        blob = subprocess.check_output(['git', '-C', str(path), 'show', SOURCE + ':' + name])
        need(hashlib.sha256(blob).hexdigest() == digest and
             (path / name).read_bytes().replace(b'\r\n', b'\n') == blob, 'fixed source bytes changed: ' + name)
        result[name] = blob.decode()
    return result


def once(text, old, new):
    need(text.count(old) == 1, 'adapter anchor count: ' + old[:70])
    return text.replace(old, new, 1)


def between(text, begin, end, replacement):
    need(text.count(begin) == text.count(end) == 1 and text.index(begin) < text.index(end),
         'adapter range: ' + begin[:60])
    return text[:text.index(begin)] + replacement + text[text.index(end):]


def adapt(text):
    # J716F DPU direct scanout on SM8250 (NIO is the same SoC as Lenovo TB-J716F).
    # The upstream 19ef3a75 source carries the full zero-copy VIG path; the
    # previous CPU-GOP-only build deleted it and its fence policy. Keep the path
    # verbatim and stage only the SM8250 DPU constants into it, exactly as
    # build-j716f-display-keystore.py does:
    #   kCtlFlush 0x15018 -> 0x1018 (CTL0_FLUSH, MDP 6.0 not 9.2)
    #   kBootIova 0xb8000000 -> 0x9c000000 (NIO boot GOP physical, DarwinBoot marker)
    #   kBootStride 0x2fa0 -> 0x2800 (J716F/NIO panel stride)
    #   MDP window 0xae01000 range 0x8f000 -> 0x84000 (SM8250 MDP block size)
    dpu_const_anchor = 'static constexpr uint32_t kVig[2]={0x4000,0x6000},kCtlFlush=0x15018,kBootIova=0xb8000000U,kBootStride=0x2fa0;'
    dpu_range_anchor = 'IODeviceMemory *memory=IODeviceMemory::withRange(0xae01000,0x8f000);'
    text = once(text, dpu_const_anchor,
                'static constexpr uint32_t kVig[2]={0x4000,0x6000},kCtlFlush=0x1018,kBootIova=0x9c000000U,kBootStride=0x2800;')
    text = once(text, dpu_range_anchor,
                'IODeviceMemory *memory=IODeviceMemory::withRange(0xae01000,0x84000);')
    # Both read-only observation symbols and the ADC fence hook are retained:
    # native_ufs_dpu_* are weak_import so a build without the J716fDpuScanout
    # component (which defines them strong) still links on the CPU copy path.
    text = once(text, 'static NativeLegacyDisplay *gDirectDisplay=nullptr;\n',
                      'static NativeLegacyDisplay *gDirectDisplay=nullptr;\n')
    text = once(text, 'extern "C" void native_legacy_direct_snapshot(void);\n',
                      'extern "C" void native_legacy_direct_snapshot(void);\n')
    text = once(text, 'extern "C" {volatile uint32_t native_legacy_surfaces[14];}',
                'extern "C" {volatile uint32_t native_legacy_surfaces[14]={};}')
    text = once(text, 'volatile uint32_t native_legacy_ring_count;volatile uint64_t native_legacy_snap[64][2];volatile uint32_t native_legacy_snap_count;volatile uint32_t native_legacy_swapstat[16];',
                'volatile uint32_t native_legacy_ring_count=0;volatile uint64_t native_legacy_snap[64][2]={};volatile uint32_t native_legacy_snap_count=0;volatile uint32_t native_legacy_swapstat[16]={};')
    text = once(text, 'extern "C" {volatile uint64_t native_legacy_early_retires,native_legacy_early_failures;}',
                'extern "C" {volatile uint64_t native_legacy_early_retires=0,native_legacy_early_failures=0;}')
    text = once(text, 'extern "C" {volatile uint64_t native_legacy_swap_timeouts;}',
                'extern "C" {volatile uint64_t native_legacy_swap_timeouts=0;}')
    text = once(text, 'extern "C" void native_legacy_direct_snapshot(void) {if(gDirectDisplay)gDirectDisplay->snapshot();}\n',
                      'extern "C" void native_legacy_direct_snapshot(void) {if(gDirectDisplay)gDirectDisplay->snapshot();}\n')
    # weak_import references to the J716fDpuScanout component are upstream
    # verbatim; keep them so the DPU build resolves them strong and a CPU-only
    # build still links with the weak stubs in package/LinkStubs.c.
    text = once(text, 'extern "C" uint32_t native_ufs_dpu_map(unsigned slot,const uint64_t *pages,unsigned count) __attribute__((weak_import));\n',
                      'extern "C" uint32_t native_ufs_dpu_map(unsigned slot,const uint64_t *pages,unsigned count) __attribute__((weak_import));\n')
    text = once(text, 'extern "C" volatile uint32_t native_ufs_dpu_state __attribute__((weak_import));\n',
                      'extern "C" volatile uint32_t native_ufs_dpu_state __attribute__((weak_import));\n')
    # Direct-scanout lifecycle calls stay: startDirect() is a no-op unless
    # sheng-dpu-scanout>=2 AND native_ufs_dpu_state bit31 (stage-1 installed by
    # j716f_dpu_probe with dpu-scanout>=1). Default boot keeps the CPU copy path.
    text = once(text, '        startVsync();startDirect();return true;',
                      '        startVsync();startDirect();return true;')
    text = once(text, '        directToBoot();latchRequest=nullptr;pendingSlot=-1;',
                      '        directToBoot();latchRequest=nullptr;pendingSlot=-1;')
    text = once(text, '        if(directOn && !half && !gpuBypass && latchRequest)',
                      '        if(directOn && !half && !gpuBypass && latchRequest)')
    text = once(text, '            directToBoot();\n', '            directToBoot();\n')
    # J716F-proven fixed-rate publication. The original 20F66 source already
    # carries the real setDisplayRefreshProperties + getRefreshAttributes logic;
    # R87 over-deleted it while avoiding high refresh, which also removed the
    # safe 60 Hz fixed path. J716F proves sheng-vsync=60 + sheng-vsync-fixed=1
    # publishes IOMFBDisplayRefresh and pins the render server at 1/60 s. Without
    # it the generic 24-60 Hz range lets a missed 1/60 s settle at 24 Hz, which
    # is exactly the measured 24.6 fps / 41.7 ms swap cadence on NIO.
    text = once(text, '        unsigned hz=native_legacy_refresh_hz();\n'
                      '        if(primary && hz>60 && hz<=240)native_legacy_set_refresh_properties(this);',
                      '        unsigned hz=native_legacy_refresh_hz();\n'
                      '        unsigned locked=0;PE_parse_boot_argn("sheng-vsync-fixed",&locked,sizeof(locked));\n'
                      '        if(primary && (hz>60 || (hz && locked==1)) && hz<=240)native_legacy_set_refresh_properties(this);')
    text = once(text, '        if(hz<=60 || hz>240)return true;\n'
                      '        unsigned locked=0;PE_parse_boot_argn("sheng-vsync-fixed",&locked,sizeof(locked));',
                      '        unsigned locked=0;PE_parse_boot_argn("sheng-vsync-fixed",&locked,sizeof(locked));\n'
                      '        if(!hz || hz>240 || (hz<=60 && locked!=1))return true;')
    # R87 also replaced the whole getRefreshAttributes body with a bare base
    # call and dropped the extern declaration. Keep the original measured
    # 60 Hz body and declaration so the fixed path above stays linkable.
    # R90: original20F66 selector74 sets only x1=index,x2=count,x3=64byte key.
    # x4 is still the original user-client target, not a fourth output pointer.
    # The old *mask store overwrote that object's vptr before MIG released it.
    text = once(text,
        '    IOReturn supportedFrameInfo(uint32_t,uint32_t *count,char *key,uint32_t *mask) override {\n'
        '        if(!count || !key || !mask)return kIOReturnBadArgument;\n'
        '        *count=0;*mask=0;bzero(key,64);return kIOReturnUnsupported;\n    }',
        '    IOReturn supportedFrameInfo(uint32_t,uint32_t *count,char *key) override {\n'
        '        if(!count || !key)return kIOReturnBadArgument;\n'
        '        *count=0;bzero(key,64);return kIOReturnUnsupported;\n    }')
    # The kernel console masks DarwinBoot physical marker bits before mapping.
    # Two call sites now: the CPU copy path and the direct-scanout snapshot()
    # (the latter was removed in the CPU-GOP-only build). Both compare the
    # DarwinBoot GOP physical address, which carries 2 marker bits, against the
    # kernel's unmarked mapping; mask both, or snapshot() silently refuses and
    # the diagnostic screenshot shows stale boot memory.
    need(text.count('video.v_baseAddr!=bootMapping->getPhysicalAddress()') == 2, 'CPU GOP + snapshot marker comparison')
    text = text.replace('video.v_baseAddr!=bootMapping->getPhysicalAddress()', '(video.v_baseAddr&~3ULL)!=bootMapping->getPhysicalAddress()')
    text = once(text, 'blank.v_baseAddr!=bootMapping->getPhysicalAddress()', '(blank.v_baseAddr&~3ULL)!=bootMapping->getPhysicalAddress()')
    text = once(text, 'mapping->getPhysicalAddress()==video.v_baseAddr', 'mapping->getPhysicalAddress()==(video.v_baseAddr&~3ULL)')
    for required in ('0xae01000', 'kVig[', 'startDirect(', 'native_ufs_dpu_', 'directToBoot(', 'gpuWrote('):
        need(required in text, 'J716F direct-scanout path missing: ' + required)
    need('kCtlFlush=0x1018' in text and 'kBootIova=0x9c000000U' in text and
         'kBootStride=0x2800' in text and 'withRange(0xae01000,0x84000)' in text,
         'SM8250 DPU constants not staged into direct scanout')
    need('IOMobileFramebufferLegacy::start(provider)' in text and
         'IOMobileFramebufferLegacy::completeCurrentSwap();' in text and
         'native_legacy_copy_pixels(' in text, 'original lifecycle/CPU copy absent')
    # J716F Phase4b vsync watchdog. The GOP scanout has no vblank; the work-loop
    # timer is the only clock the render server gets. J716F arms it from
    # kickSwapQueue and, when a render server waits for a tick (so submits no
    # swap and no kick follows), BootRamoops.c's writer calls
    # native_legacy_vsync_kick every pass to re-arm a tick silent for eight
    # intervals. NIO's older GOP (32fbd18) has the timer but not this recovery
    # path, so armed/sent stay at zero and the compositor falls back to its
    # event-driven + ~41.7 ms cadence. Port the exact J716F state machine.
    need(text.count('    void startVsync() {') == 1, 'startVsync anchor')
    need(text.count('        vsyncHz=hz;vsyncTimer=timer;native_legacy_vsync_observed(4,hz);') == 1,
         'startVsync arming anchor')
    need(text.count('        native_legacy_vsync_notify(this,now,mach_continuous_time(),vsyncInterval);') == 1,
         'vsyncTick fire anchor')
    # R147 measured: the client queue head is not at the old 0x1380 guess.
    # Accept the measured 20F66 slots plus upstream J716F's exact +5592
    # (0x15d8) offset, which is inside this 0x1660 family instance.
    need(text.count('        const void *head=nullptr;memcpy(&head,reinterpret_cast<const unsigned char *>(this)+kLegacyVsyncClients,sizeof(head));return head;') == 1,
         'vsyncWanted body anchor')
    text = text.replace(
        '        const void *head=nullptr;memcpy(&head,reinterpret_cast<const unsigned char *>(this)+kLegacyVsyncClients,sizeof(head));return head;',
        '        const void *head=nullptr;const unsigned char *at=reinterpret_cast<const unsigned char *>(this);\n'
        '        memcpy(&head,at+kLegacyVsyncClients,sizeof(head));\n'
        '        if(head)return true;\n'
        '        memcpy(&head,at+0x15d8,sizeof(head));\n'
        '        if(head)return true;\n'
        '        memcpy(&head,at+0x1228,sizeof(head));\n'
        '        if(head)return true;\n'
        '        memcpy(&head,at+0x1380,sizeof(head));\n'
        '        return head!=nullptr;', 1)
    # Upstream J716F (drivers/GopFramebuffer/NativeLegacyDisplay.cpp) keeps its
    # work-loop refresh tick running at vsyncHz while the render server is
    # alive; on iOS16.5 the exact 20F66 client-queue head is not known, so the
    # vsyncWanted() gate can leave the compositor without a clock and freeze the
    # lock screen (one swap per minute, 500 ms GOPWAIT timeouts, no offers).
    # native_legacy_vsync_notify is the unchanged 20F66 sender and walks the
    # client queue safely when it is empty, so let the J716F watchdog arm the
    # tick whenever sheng-vsync is set and keep re-arming every vsyncInterval.
    need(text.count('        if(!vsyncWanted()){native_legacy_vsync_observed(2,vsyncHz);return;}') == 1,
         'vsyncTick gate anchor')
    text = text.replace(
        '        if(!vsyncWanted()){native_legacy_vsync_observed(2,vsyncHz);return;}',
        '        if(!vsyncWanted())native_legacy_vsync_observed(2,vsyncHz);', 1)
    need(text.count('extern "C" void native_legacy_gpu_complete(void *display,int status)') == 1,
         'display tail anchor')
    need(text.count('public:\n') == 1, 'single public boundary anchor')
    # Forward declare the class so the watchdog globals can live at file scope
    # before the class definition (the C++ compile needs the complete type only
    # where members are touched, which is inside the class methods below).
    text = text.replace(
        'extern "C" void native_legacy_vsync_observed(unsigned event,unsigned hz);',
        'extern "C" void native_legacy_vsync_observed(unsigned event,unsigned hz);\n'
        'class NativeLegacyDisplay;\n'
        'static NativeLegacyDisplay *gVsyncDisplay=nullptr;\n'
        'static volatile uint64_t gVsyncLastTick=0,gVsyncTickInterval=0;\n'
        'static volatile unsigned gVsyncTickRearms=0;', 1)
    text = text.replace(
        '        vsyncHz=hz;vsyncTimer=timer;native_legacy_vsync_observed(4,hz);',
        '        vsyncHz=hz;vsyncTimer=timer;native_legacy_vsync_observed(4,hz);\n'
        '        gVsyncTickInterval=vsyncInterval;gVsyncLastTick=mach_absolute_time();gVsyncDisplay=this;', 1)
    text = text.replace(
        '        native_legacy_vsync_notify(this,now,mach_continuous_time(),vsyncInterval);',
        '        native_legacy_vsync_notify(this,now,mach_continuous_time(),vsyncInterval);\n'
        '        gVsyncLastTick=now;', 1)
    # Public accessors + restart action + watchdog, immediately after the class
    # (needs the complete NativeLegacyDisplay type), mirroring J716F verbatim.
    # vsyncWanted() is private (class public boundary is at line ~408); add a
    # public accessor so the watchdog below can read it, as J716F does.
    text = text.replace('public:\n',
        'public:\n'
        '    bool vsyncWaiting() const {return vsyncWanted();}\n'
        '    // J716F watchdog: re-arm a tick silent for eight intervals while a\n'
        '    // client waits. Runs on the work loop, inside the class so the\n'
        '    // protected timer/armed/next state is accessible.\n'
        '    bool restartVsync() {\n'
        '        if(!vsyncTimer)return false;\n'
        '        const uint64_t now=mach_absolute_time();\n'
        '        if(vsyncArmed && now-gVsyncLastTick<=8*gVsyncTickInterval)return false;\n'
        '        vsyncArmed=true;vsyncNext=now+gVsyncTickInterval;\n'
        '        vsyncTimer->wakeAtTime(vsyncNext);\n'
        '        gVsyncTickRearms=gVsyncTickRearms+1;return true;\n'
        '    }\n'
        '    static IOReturn restartVsyncAction(OSObject *owner,void *,void *,void *,void *) {\n'
        '        static_cast<NativeLegacyDisplay *>(owner)->restartVsync();return kIOReturnSuccess;\n'
        '    }\n'
        '    // Called by the USB watchdog off the work loop; touches only class state.\n'
        '    int kickWatchdog() {\n'
        '        const uint64_t interval=gVsyncTickInterval;\n'
        '        if(!interval)return 0;\n'
        '        const uint64_t now=mach_absolute_time();\n'
        '        if(gVsyncLastTick && now-gVsyncLastTick<=8*interval)return 0;\n'
        '        IOWorkLoop *loop=getWorkLoop();\n'
        '        if(!loop)return 0;\n'
        '        loop->runAction(&restartVsyncAction,this);\n'
        '        return 1;\n'
        '    }\n', 1)
    text = text.replace(
        'extern "C" void native_legacy_gpu_complete(void *display,int status) {if(display)static_cast<NativeLegacyDisplay *>(display)->gpuComplete(status);}',
        'extern "C" void native_legacy_gpu_complete(void *display,int status) {if(display)static_cast<NativeLegacyDisplay *>(display)->gpuComplete(status);}\n'
        '// J716F watchdog: re-arm a tick that stopped while a client waits. Two read-only words while ticks arrive.\n'
        'extern "C" unsigned native_legacy_vsync_state(uint64_t *last,uint64_t *interval,unsigned *rearms) {\n'
        '    if(last)*last=gVsyncLastTick;\n'
        '    if(interval)*interval=gVsyncTickInterval;\n'
        '    if(rearms)*rearms=gVsyncTickRearms;\n'
        '    NativeLegacyDisplay *display=gVsyncDisplay;\n'
        '    return display && display->vsyncWaiting()?1u:0u;\n'
        '}\n'
        'extern "C" int native_legacy_vsync_kick(void) {\n'
        '    NativeLegacyDisplay *display=gVsyncDisplay;\n'
        '    return display?display->kickWatchdog():0;\n'
        '}\n'
        '// Read-only probe: count non-null kernel-pointer slots in the family\n'
        '// instance tail (0x1000..0x1660). slot 0x1380 is the current guess.\n'
        '// Returns a bitmask of 8-byte indices (index*8+0x1000) whose value looks\n'
        '// like a kernel VA; the USB reader walks all 16 words of the mask.\n'
        'extern "C" void native_legacy_vsync_scan(uint64_t out[16]) {\n'
        '    for(unsigned i=0;i<16;++i) out[i]=0;\n'
        '    NativeLegacyDisplay *display=gVsyncDisplay;\n'
        '    if(!display)return;\n'
        '    const unsigned char *base=reinterpret_cast<const unsigned char *>(display);\n'
        '    for(unsigned off=0x1000;off<0x1660;off+=8) {\n'
        '        uint64_t v=0;memcpy(&v,base+off,8);\n'
        '        if(v>=0xfffffff000000000ULL && v<0xffffffffffffffffULL) {\n'
        '            const unsigned word=(off-0x1000)/8,idx=word/64,bit=word%64;\n'
        '            if(idx<16) out[idx]|=UINT64_C(1)<<bit;\n'
        '        }\n'
        '    }\n'
        '}', 1)
    return text


def read_keyevents_source(path):
    path = Path(path).resolve()
    need(subprocess.check_output(['git','-C',str(path),'rev-parse','HEAD'],text=True).strip() == KEYEVENTS_SOURCE,
         'wrong official AppleKeyStoreState revision')
    need(not subprocess.check_output(['git','-C',str(path),'status','--porcelain','--','.'],text=True),
         'official AppleKeyStoreState checkout dirty')
    blob = subprocess.check_output(['git','-C',str(path),'show',KEYEVENTS_SOURCE+':NativeKeyStoreEvents.cpp'])
    need(hashlib.sha256(blob).hexdigest() == KEYEVENTS_SHA and
         (path/'NativeKeyStoreEvents.cpp').read_bytes().replace(b'\r\n',b'\n') == blob,
         'official AppleKeyStoreState source bytes changed')
    return blob.decode()


def adapt_keyevents(text):
    """Official notification service plus bounded state for verified blank volatile Data."""
    need(hashlib.sha256(text.encode()).hexdigest() == KEYEVENTS_SHA, 'unknown key-events adaptation input')
    # DER shape/keys come from the measured20F66 original consumer. Values are
    # meaningful only after the board proves its pinned blank volatile mount.
    der = text[text.index('struct DerWriter {'):text.index('class AppleKeyStoreUserClient final')]
    der = der.replace('kStateFlags', '4u')
    client = r'''
class AppleKeyStoreUserClient final : public IOUserClient {
 OSDeclareDefaultStructors(AppleKeyStoreUserClient)
public:
 IOReturn clientClose() override {terminate();return kIOReturnSuccess;}
 IOReturn externalMethod(uint32_t selector,IOExternalMethodArguments*a,IOExternalMethodDispatch*,OSObject*,void*) override {
  IOReturn rc=kIOReturnUnsupported;unsigned query=0;
  if(!a)rc=kIOReturnBadArgument;
  else if(nio_volatile_no_passcode_environment())rc=kIOReturnNotReady;
  else if(a->scalarInputCount && !a->scalarInput)rc=kIOReturnBadArgument;
  else if(a->structureInputSize || a->structureInputDescriptor)rc=kIOReturnBadArgument;
  else switch(selector){
   case 0: // Measured original open handshake: zero inputs/outputs, no bag mutation.
    rc=!a->scalarInputCount && !a->scalarOutputCount && !a->structureOutputSize && !a->structureOutputDescriptor ? kIOReturnSuccess:kIOReturnBadArgument;break;
   case 14: // Original get-system handle. Handle0 is this volatile stateless environment.
    if(a->scalarInputCount || a->scalarOutputCount!=1 || !a->scalarOutput || a->structureOutputSize || a->structureOutputDescriptor)rc=kIOReturnBadArgument;
    else{a->scalarOutput[0]=0;a->scalarOutputCount=1;query=1;rc=0;}break;
   case 7: // Original reads bit2: unlocked-since-boot, since no password/keybag exists.
    if(a->scalarInputCount!=1 || a->scalarOutputCount!=1 || !a->scalarOutput || a->structureOutputSize || a->structureOutputDescriptor)rc=kIOReturnBadArgument;
    else if(a->scalarInput[0]!=0)rc=kIOReturnNotFound;
    else{a->scalarOutput[0]=4;a->scalarOutputCount=1;query=1;rc=0;}break;
   case 17: case 35: {
    if(a->scalarInputCount!=1 || a->scalarOutputCount) {rc=kIOReturnBadArgument;break;}
    if(a->scalarInput[0]!=0){rc=kIOReturnNotFound;break;}
    uint8_t der[160];size_t n=native_aks_encode_state(der,sizeof(der),3u); // Actual MKB no-passcode enum.
    if(!n){rc=kIOReturnNoSpace;break;}
    if(a->structureOutputDescriptor){
     if(a->structureOutput || n>a->structureOutputDescriptor->getLength()){rc=kIOReturnNoSpace;break;}
     if(a->structureOutputDescriptor->writeBytes(0,der,n)!=n){rc=kIOReturnIOError;break;}
     a->structureOutputDescriptorSize=n;
    }else{
     if(!a->structureOutput || n>a->structureOutputSize){rc=kIOReturnNoSpace;break;}
     memcpy(a->structureOutput,der,n);a->structureOutputSize=n;
    }
    query=1;rc=0;break;
   }
   default:break; // Create/unlock/change/wrap/assertion selectors remain unsupported.
  }
  nio_volatile_state_event(selector,rc,query);return rc;
 }
};
OSDefineMetaClassAndStructors(AppleKeyStoreUserClient,IOUserClient)
static IOReturn nio_open_volatile_state(IOService*service,task_t task,void*security,UInt32 type,OSDictionary*p,IOUserClient**out){
 if(!out)return kIOReturnBadArgument;*out=nullptr;
 if(type || nio_volatile_no_passcode_environment())return kIOReturnNotReady;
 AppleKeyStoreUserClient*c=new AppleKeyStoreUserClient;if(!c)return kIOReturnNoMemory;
 if(!c->initWithTask(task,security,type,p) || !c->setProperty("NioVerifiedBlankVolatileReadOnly",true)){c->release();return kIOReturnError;}
 if(!c->attach(service)){c->release();return kIOReturnError;}
 if(!c->start(service)){c->detach(service);c->release();return kIOReturnError;}
 *out=c;nio_volatile_state_event(0xffffffffu,0,0);return 0;
}
'''
    begin = text.index('class AppleKeyStore final : public IOService {')
    end = text.index('OSDefineMetaClassAndStructors(AppleKeyStore, IOService)', begin)
    service = text[begin:end]
    service = between(service, '    IOReturn open(task_t task,', 'public:', '')
    service = once(service, '        setName("Native keystore state service");',
        '        setName("NIO volatile key-event notification service");')
    service = once(service, '        registerService();\n        return true;',
        '        if(!setProperty("StateQueriesAvailable",true) || !setProperty("SEPAvailable",false)) {\n'
        '            IOService::stop(provider);return false;\n        }\n'
        '        registerService();\n        nio_keyevents_event(2,0,0);return true;')
    service = between(service, '    IOReturn newUserClient(task_t t, void *s, UInt32 type, OSDictionary *p, IOUserClient **out) override {', '\n};',
        '    IOReturn newUserClient(task_t t,void *s,UInt32 type,OSDictionary *p,IOUserClient **out) override {\n'
        '        return nio_open_volatile_state(this,t,s,type,p,out);\n    }\n'
        '    IOReturn newUserClient(task_t t,void *s,UInt32 type,IOUserClient **out) override {\n'
        '        return nio_open_volatile_state(this,t,s,type,nullptr,out);\n    }\n'
        '    OSPtr<IONotifier> registerInterest(const OSSymbol *kind,IOServiceInterestHandler handler,void *target,void *ref) override {\n'
        '        auto notifier=IOService::registerInterest(kind,handler,target,ref);\n'
        '        nio_keyevents_event(4,kind && kind->isEqualTo("IOGeneralInterest"),notifier?kIOReturnSuccess:kIOReturnNoMemory);\n'
        '        return notifier;\n    }\n')
    return ('// Fixed official42ff83e notifications + original20F66 blank-volatile state ABI.\n'
            '// No create/unlock/password/wrap/key/SEP operation exists.\n'
            '#include <IOKit/IOService.h>\n#include <IOKit/IOUserClient.h>\n#include <IOKit/IOMemoryDescriptor.h>\n#include <libkern/c++/OSSymbol.h>\n'
            'extern "C" void nio_keyevents_event(unsigned,unsigned,int);\n'
            'extern "C" int nio_volatile_no_passcode_environment(void);\n'
            'extern "C" void nio_volatile_state_event(unsigned,int,unsigned);\n'
            'namespace {\n'+der+client+service +
            '\nOSDefineMetaClassAndStructors(AppleKeyStore,IOService)\n'
            'extern "C" IOService *native_keyevents_allocate(void){return new AppleKeyStore;}\n')


def abi_header():
    lines = ['// Generated only from measured20F66 Legacy contracts.', '#pragma once',
             '#include <IOKit/IOService.h>', '#include <libkern/libkern.h>',
             'struct OriginalLegacySwapRequest;',
             'struct OriginalLegacyStateRequest {uint32_t skipRequested,requested,skipPowered,powered;uint8_t changed;uint8_t pad[11];};',
             'static_assert(sizeof(OriginalLegacyStateRequest)==28);',
             # R147 measured on real 20F66: with vsync.scan, offsets 0x1228 and
             # 0x1578 gain a non-null kernel pointer exactly when the desktop
             # finishes loading and the first swaps arrive; the old 0x1380
             # stays null for the whole session. Accept either measured slot as
             # the family's vsync-client head (J716F's equivalent is 5592 on
             # the larger 0x18a0 instance). The old guess is retained as a
             # third slot so a future OS with the legacy layout still works.
             'static constexpr unsigned kLegacyVsyncClients=0x1578;',
             'static constexpr unsigned kRequestRect0=17,kRequestRect1=81,kRequestMasks=0x318,kRequestOptions=0x324,kRequestDims=0x330,kRequestSurfaces=0x888;',
             '#define NATIVE_LEGACY_LEAVES(LEAF) ' + ' '.join('LEAF(%d)' % i for i in PURE if i not in (212, 321)),
             'class IOMobileFramebufferLegacy : public IOService {',
             ' OSDeclareAbstractStructors(IOMobileFramebufferLegacy)',
             ' unsigned char originalPrivate[0x1660-sizeof(IOService)];', 'public:',
             ''' void installBootDimensions(uint32_t width,uint32_t height) {
  memcpy(reinterpret_cast<unsigned char *>(this)+0x1458,&width,4);
  memcpy(reinterpret_cast<unsigned char *>(this)+0x145c,&height,4);
 }
 const OriginalLegacySwapRequest *pendingSwapRequest() const {
  const OriginalLegacySwapRequest *r=nullptr;
  memcpy(&r,reinterpret_cast<const unsigned char *>(this)+0x1310,8);return r;
 }
 bool activateOnlyPendingSwap(const OriginalLegacySwapRequest *request) {
  auto self=reinterpret_cast<unsigned char *>(this);
  auto bytes=reinterpret_cast<const unsigned char *>(request);
  const void *current=nullptr,*head=nullptr,*tail=nullptr,*next=nullptr,*previous=nullptr;
  memcpy(&current,self+0x1308,8);memcpy(&head,self+0x1310,8);memcpy(&tail,self+0x1318,8);
  if(!request || current || head!=request)return false;
  memcpy(&next,bytes+0x968,8);memcpy(&previous,bytes+0x970,8);
  if(previous!=self+0x1310 || (!next && tail!=bytes+0x968))return false;
  if(next) {const void *link=self+0x1310;memcpy(const_cast<unsigned char *>(reinterpret_cast<const unsigned char *>(next))+0x970,&link,8);}
  memcpy(self+0x1308,&request,8);
  if(next)memcpy(self+0x1310,&next,8);
  else {const void *empty=nullptr,*emptyTail=self+0x1310;memcpy(self+0x1310,&empty,8);memcpy(self+0x1318,&emptyTail,8);}
  return true;
 }''']
    for signature, _ in ANCESTORS.values():
        lines.append(' ' + signature + ' override;')
    for slot in range(168, SLOTS):
        if slot in METHODS:
            signature, body = METHODS[slot]
            lines.append(' virtual ' + signature + ('=0;' if body is None else ';'))
        elif slot in PURE:
            lines.append(' virtual __attribute__((noreturn)) void opaque%d()=0;' % slot)
        else:
            lines.append(' virtual void opaque%d();' % slot)
    lines += ['};', 'static_assert(sizeof(IOService)==136 && sizeof(IOMobileFramebufferLegacy)==0x1660);']
    return '\n'.join(lines) + '\n'


def reference_source():
    lines = ['#include "OriginalLegacyFramebufferABI.h"',
             'OSDefineMetaClassAndAbstractStructors(IOMobileFramebufferLegacy,IOService)']
    for signature, body in ANCESTORS.values():
        lines.append('')
        before, after = signature.split('(', 1)
        result, name = before.rsplit(' ', 1)
        if name.startswith('*'):
            result += ' *';name = name[1:]
        lines[-1] = result + ' IOMobileFramebufferLegacy::' + name + '(' + after.replace('=nullptr', '') + ' {' + body + '}'
    for slot in range(168, SLOTS):
        if slot in PURE:
            continue
        if slot in METHODS:
            signature, body = METHODS[slot]
            before, after = signature.split('(', 1)
            result, name = before.rsplit(' ', 1)
            lines.append(result + ' IOMobileFramebufferLegacy::' + name + '(' + after + ' {' + body + '}')
        else:
            lines.append('void IOMobileFramebufferLegacy::opaque%d() {}' % slot)
    return '\n'.join(lines) + '\n'


def measure(data, np, *, linked=False):
    image = np.macho(data)
    need(linked or hashlib.sha256(data).hexdigest() == DONOR, 'wrong donor SHA')
    delta = SHIFT if linked else 0
    def read(address, size):
        at = np.backed_offset(image['segments'], address + delta, size, len(data))
        return data[at:at + size]
    need(hashlib.sha256(read(FAMILY_TEXT, FAMILY_BYTES)).hexdigest() == FAMILY_SHA,
         'complete original display family code changed')
    need(hashlib.sha256(read(0xfffffff005a46000,145572)).hexdigest() ==
         '71ecf18beae1d2382a45560363769478e8480d0a4f125a33755833faa314db4f',
         'complete original IOSurface code changed')
    need(read(TABLE, 16) == bytes(16) and read(TABLE + 16 + SLOTS * 8, 24) == bytes(24), '338slot boundary')
    need(struct.unpack('<Q', read(TABLE - 16, 8))[0] == META + delta, 'Legacy class metaclass pointer')
    need(read(0xfffffff004f6cd8a, 26) == b'IOMobileFramebufferLegacy\0', 'Legacy class name')
    need(struct.unpack('<I', read(0xfffffff005c0dca4, 4))[0] == 0x5282cc03, 'Legacy instance size is not1660')
    slots = list(struct.unpack('<338Q', read(TABLE + 16, SLOTS * 8)))
    exports = np.exports(data, image)
    need([i for i, address in enumerate(slots) if '___cxa_pure_virtual' in exports.get(address, ())] == list(PURE),
         'nine actual pure backend slots differ')
    need(slots[0] == 0xfffffff005c0dc34 + delta and slots[1] == 0xfffffff005c0dc48 + delta,
         'original abstract destructor identity')
    expected = {14:0xfffffff005c0e614,21:0xfffffff005c0e404,44:0xfffffff005c19abc,79:0xfffffff005c128a8,
                85:0xfffffff005c0e644,86:0xfffffff005c0e8cc,87:0xfffffff005c0fff4,111:0xfffffff005c142bc,
                141:0xfffffff005c10840,155:0xfffffff005c1e390,184:0xfffffff005c14264,188:0xfffffff005c1f128,
                246:0xfffffff005c267ac,274:0xfffffff005c19e44,276:0xfffffff005c1b2b8,
                281:0xfffffff005c1cce4,282:0xfffffff005c1cd10,287:0xfffffff005c254b4,336:0xfffffff005c1e1d8}
    need(all(slots[i] == address + delta for i, address in expected.items()), 'known method dispatch changed')
    # Real geometry getter, original startup backend call and queue contract.
    for address, words in (
        (0xfffffff005c267dc, (0xb9545908,)),
        (0xfffffff005c26804, (0xb9545d08,)),
        (0xfffffff005c0f5d8, (0xf9444908, 0xd63f0100)),
        (0xfffffff005c23b50, (0xf944b508,)),
        (0xfffffff005c23bd8, (0xf944b908,)),
        (0xfffffff005c16cd4, (0xb9033148,)),
        (0xfffffff005c16ce0, (0xb9033548,)),
    ):
        need(read(address, len(words)*4) == struct.pack('<' + 'I'*len(words), *words), 'original geometry/queue instruction mismatch at%#x' % address)
    for name, (address, offset, wide) in SURFACE.items():
        word = (0xf9400000 if wide else 0xb9400000) | ((offset // (8 if wide else 4)) << 10)
        need(read(address, 8) == struct.pack('<2I', word, 0xd65f03c0), 'actual IOSurface getter differs: ' + name)
    need(hashlib.sha256(read(0xfffffff005c00c14,108)).hexdigest() ==
         '38284373f329a4a19a22338ae5ceb2af35ea9ab95488715d955c7d276896c415',
         'selector74 original three-argument slot212 caller changed')
    need(read(0xfffffff005c1d838, 12) == bytes.fromhex('ff0302d1fd7b07a9fdc30191'), 'original vsync sender start')
    # setDisplayRefreshProperties: measured entry + IOMFBDisplayRefresh xref.
    # If the fixed donor ever changes, refuse instead of binding a wrong address.
    need(read(0xfffffff005c25610, 8) == bytes.fromhex('ff0302d1fd7b07a9'), 'original setDisplayRefreshProperties prologue changed')
    need(read(0xfffffff005c257b0, 4) == bytes.fromhex('419affd0'), 'original IOMFBDisplayRefresh xref changed')
    need(hashlib.sha256(read(0xfffffff00571c000,276644)).hexdigest() ==
         'f50ee9543f8a27cb87eebdcc868559b4c38cdc4f76a11df1036b36d13584054d',
         'complete original20F66 HID family code changed')
    return image, slots


def inspect_frame_info_backend(data, np):
    """R90: bound the real owned slot212 code and prove its write operands."""
    image = np.macho(data)
    names = {s: a for a, ss in np.exports(data, image).items() for s in ss}
    table = names.get('__ZTV19NativeLegacyDisplay')
    need(table is not None, 'owned GOP vtable absent')
    at = np.backed_offset(image['segments'], table + 16 + 212 * 8, 8, len(data))
    address = struct.unpack_from('<Q', data, at)[0]
    at = np.backed_offset(image['segments'], address, 128, len(data))
    words = []
    for i in range(32):
        word = struct.unpack_from('<I', data, at + i * 4)[0]
        words.append(word)
        if word == 0xd65f03c0: break
    need(words[-1] == 0xd65f03c0, 'frame-info backend has no bounded return')
    # The contract initializes count32 at x2 and exactly64 key bytes at x3.
    # Accept direct constants/zero stores and local null guards only, never
    # x4 (the untouched user-client target in the real original caller).
    stores, guards = [], []
    vector_zero = False
    for i, word in enumerate(words):
        if word == 0x4f00e400:
            vector_zero = True
            continue
        if word in (0x52805840, 0x72bc0000, 0x11001400, 0xd65f03c0):
            continue
        if word & 0xff000000 == 0xb4000000 and word & 31 in (2, 3):
            imm = (word >> 5) & 0x7ffff
            if imm & (1 << 18): imm -= 1 << 19
            need(0 <= i + imm < len(words), 'frame-info null guard leaves method')
            guards.append(word & 31)
            continue
        if word == 0xb900005f:
            stores.append(('count', 0, 4))
            continue
        if word & 0xffc07fff == 0xa9007c7f:
            offset = (word >> 15) & 0x7f
            if offset & 0x40: offset -= 0x80
            stores.append(('key', offset * 8, 16))
            continue
        if vector_zero and word & 0xffc07fff == 0xad000060:
            offset = (word >> 15) & 0x7f
            if offset & 0x40: offset -= 0x80
            stores.extend((('key', offset * 16, 16), ('key', offset * 16 + 16, 16)))
            continue
        need(False, 'frame-info unexpected instruction/write (R90 x4 corruption): %#x' % word)
    need(sorted(guards) == [2, 3] and sorted(stores) ==
         [('count', 0, 4), ('key', 0, 16), ('key', 16, 16), ('key', 32, 16), ('key', 48, 16)],
         'frame-info output bounds are not count32 plus key64')
    return {'slot': 212, 'address': hex(address), 'body_bytes': len(words) * 4,
            'explicit_parameters': 3, 'count_bytes': 4, 'key_bytes': 64,
            'unpassed_x4_untouched': True, 'original_unsupported_result': True,
            'runtime_verified': False}


HID_TABLE = 0xfffffff006cbdc90
HID_META = 0xfffffff007a0d8e0
HID_CTOR = 0xfffffff005729b9c
HID_DTOR = 0xfffffff005729bbc
HID_BASE = {
    12:('IOReturn Dispatch(IORPC)', 'return kIOReturnUnsupported;'),
    14:('void free()', ''),
    21:('bool init(OSDictionary *properties=nullptr)', 'return false;'),
    23:('bool setProperty(const OSSymbol *,OSObject *)', 'return false;'),
    76:('bool willTerminate(IOService *,IOOptionBits)', 'return false;'),
    81:('IOReturn configureReport(IOReportChannelList *,IOReportConfigureAction,void *,void *)', 'return kIOReturnUnsupported;'),
    82:('IOReturn updateReport(IOReportChannelList *,IOReportUpdateAction,void *,void *)', 'return kIOReturnUnsupported;'),
    86:('bool start(IOService *)', 'return false;'),
    87:('void stop(IOService *)', ''),
    91:('bool handleOpen(IOService *,IOOptionBits,void *)', 'return false;'),
    92:('void handleClose(IOService *,IOOptionBits)', ''),
    93:('bool handleIsOpen(const IOService *) const', 'return false;'),
    101:('bool matchPropertyTable(OSDictionary *,SInt32 *)', 'return false;'),
    132:('IOReturn message(UInt32,IOService *,void *)', 'return kIOReturnUnsupported;'),
    140:('IOReturn newUserClient(task_t,void *,UInt32,OSDictionary *,IOUserClient **)', 'return kIOReturnUnsupported;'),
}
HID_TAIL = {
    171:('OSString *newTransportString() const', 'return nullptr;'),
    173:('OSString *newProductString() const', 'return nullptr;'),
    180:('IOReturn newReportDescriptor(IOMemoryDescriptor **) const', None),
    181:('IOReturn handleReport(IOMemoryDescriptor *,unsigned,IOOptionBits)', 'return kIOReturnUnsupported;'),
}


def hid_header():
    lines=['// Generated from the exact20F66 207-slot/0xd0 IOHIDDevice.', '#pragma once',
           '#include <IOKit/IOService.h>', '#include <IOKit/IOMemoryDescriptor.h>',
           '#include <libkern/c++/OSString.h>',
           'class IOHIDDevice : public IOService {',
           ' OSDeclareAbstractStructors(IOHIDDevice)',
           ' unsigned char originalPrivate[0xd0-sizeof(IOService)];', 'public:',
           ' using IOService::setProperty;']
    for signature,_ in HID_BASE.values():lines.append(' '+signature+' override;')
    for slot in range(168,207):
        if slot in HID_TAIL:
            signature,body=HID_TAIL[slot]
            lines.append(' virtual '+signature+('=0;' if body is None else ';'))
        else:lines.append(' virtual void opaque%d();'%slot)
    return '\n'.join(lines+['};','static_assert(sizeof(IOHIDDevice)==0xd0);'])+'\n'


def hid_reference():
    lines=['#include "NioHidDeviceABI20F66.h"', 'OSDefineMetaClassAndAbstractStructors(IOHIDDevice,IOService)']
    for signature,body in [*HID_BASE.values(), *[(HID_TAIL.get(i) or ('void opaque%d()'%i,'')) for i in range(168,207)]]:
        if body is None:continue
        before,after=signature.split('(',1);result,name=before.rsplit(' ',1)
        if name.startswith('*'):result+=' *';name=name[1:]
        lines.append(result+' IOHIDDevice::'+name+'('+after.replace('=nullptr','')+' {'+body+'}')
    return '\n'.join(lines)+'\n'


def measure_hid(data,np,*,linked=False):
    image=np.macho(data);delta=SHIFT if linked else 0
    need(linked or hashlib.sha256(data).hexdigest()==DONOR,'HID wrong donor identity')
    def read(a,n):
        at=np.backed_offset(image['segments'],a+delta,n,len(data));return data[at:at+n]
    need(hashlib.sha256(read(0xfffffff00571c000,276644)).hexdigest()==
         'f50ee9543f8a27cb87eebdcc868559b4c38cdc4f76a11df1036b36d13584054d','original20F66 HID instructions changed')
    need(read(HID_TABLE-16,16)==bytes(16) and read(HID_TABLE+207*8,24)==bytes(24),'HID207 table boundary')
    need(struct.unpack('<Q',read(HID_TABLE-32,8))[0]==HID_META+delta,'HID metaclass identity')
    need(read(0xfffffff004e375d4,12)==b'IOHIDDevice\0' and
         read(0xfffffff005729b7c,4)==struct.pack('<I',0x52801a03),'HID actual name/0xd0 size')
    slots=list(struct.unpack('<207Q',read(HID_TABLE,207*8)))
    names=np.exports(data,image)
    need([i for i,a in enumerate(slots)if '___cxa_pure_virtual' in names.get(a,())]==[180],'HID pure descriptor slot')
    need(read(HID_CTOR,28)==bytes.fromhex('fd7bbfa9fd030091c2d60094a8ac009008413291080000f9fd7bc1a8') and
         read(HID_DTOR,4)==bytes.fromhex('bfd60014'),'HID constructor/vptr/destructor code')
    need(read(0xfffffff00572a190,52)==bytes.fromhex('680240f908a142f9e00313aae10314aa00013fd6803d0036680240f908d142f9e1630091e00313aa00013fd6a02d0035e00f40f9'),
         'HID originalstart handleStart168/descriptor180 ABI')
    need(slots[181]==0xfffffff00572d730+delta and
         read(0xfffffff00572d77c,28)==bytes.fromhex('680240f9081543f9e00313aae20316aae30315aae40314aa00013fd6'),
         'HID actual handleReport181 timestamp forwarding ABI')
    return slots


def measure_edge(data,np,*,linked=False):
    """Measure actual20F66 event dispatch/getter ABI, never the old220-slot table."""
    image=np.macho(data);delta=SHIFT if linked else 0
    need(linked or hashlib.sha256(data).hexdigest()==DONOR,'Edge wrong donor identity')
    def read(a,n):
        at=np.backed_offset(image['segments'],a+delta,n,len(data));return data[at:at+n]
    driver,event=0xfffffff006cc0130,0xfffffff006cc09d8
    d=list(struct.unpack('<219Q',read(driver,219*8)))
    e=list(struct.unpack('<37Q',read(event,37*8)))
    need(read(driver-16,16)==bytes(16) and read(driver+219*8,24)==bytes(24),'Edge actual219 driver boundary')
    need(read(event-16,16)==bytes(16) and read(event+37*8,24)==bytes(24),'Edge actual37 event boundary')
    expected_d={7:0xfffffff005741094,198:0xfffffff00574aff8}
    expected_e={7:0xfffffff00574b4c0,18:0xfffffff00574d208,23:0xfffffff00574d230,
                24:0xfffffff00574f09c,25:0xfffffff00574e620}
    need(all(d[i]==a+delta for i,a in expected_d.items()),'Edge actual driver dispatch/getMetaClass differs')
    need(all(e[i]==a+delta for i,a in expected_e.items()),'Edge actual event getter/setter differs')
    for address,digest in {
        0xfffffff00574aff8:'f8eb718d6264e10949d5406f571aa2f98412c04f64b4f48ce9736dca1cc897cf',
        0xfffffff00574b734:'5f0a068bcc5a68f783923672d7157d20a4f49beb081c8ec9dadf5cafcff9755a',
        0xfffffff00574d208:'d9b4a74f2a33effda9e3a68635ea12f768e7a91d5c8ae8da70e252b6499c1cf0',
        0xfffffff00574d230:'50f55ca93daadda4cf32004cb139eba4175c34ab792a03f3c86c96cfbddcffef',
        0xfffffff00574f09c:'a9cb55dfcefe6f44786d87c1843297165654a5d77dfd7bb06fed48633ff80011',
        0xfffffff00574e620:'2b6c7c9ae4aa8b0bdcc214ce105a45947bc0d59d3b8774fee587cd99734f8afe',
    }.items():
        need(hashlib.sha256(read(address,128)).hexdigest()==digest,'Edge original method/children-layout instructions changed')
    need(read(0xfffffff00574b530,12)==struct.pack('<3I',0xb000aba8,0x91276108,0xf9000008),
         'Edge actual event allocation vptr anchor differs')
    return {'driver_table':driver+delta,'driver_meta':d[7],'dispatch':d[198],
            'event_table':event+delta,'event_meta':e[7],'type':e[18],
            'integer':e[23],'set_integer':e[24],'fixed':e[25]}


def edge_header(values):
    return '// Generated from complete original20F66 event method measurements.\n#pragma once\n' + ''.join(
        '#define NIO_EDGE_'+key.upper()+' '+hex(value)+'ULL\n' for key,value in values.items())


def globalize(path, symbol, np):
    data = bytearray(path.read_bytes());image = np.macho(data)
    at = next(at for cmd, at, _ in image['commands'] if cmd == 2)
    symoff, count, stroff, size = struct.unpack_from('<4I', data, at+8)
    hits = []
    for i in range(count):
        entry = symoff+i*16;key, kind = struct.unpack_from('<IB', data, entry)
        end = data.find(b'\0', stroff+key, stroff+size)
        if data[stroff+key:end].decode() == symbol:
            need(kind & 0x0e == 0x0e, 'initializer not actual section code');hits.append(entry)
    need(len(hits)==1, 'missing/ambiguous owned initializer: ' + symbol)
    data[hits[0]+4] |= 1;path.write_bytes(data)


def main():
    tree = Path(__file__).resolve().parents[1]
    device = Path(os.environ['UNIXNU_DEVICE']).resolve()
    source = (tree / 'drivers/GopFramebuffer').resolve()
    need(source == Path(os.environ['NIO_GOP_SOURCE']).resolve(), 'actualGOPsource differs from verified checkout')
    inputs = read_source(source)
    keysource = (tree/'drivers/AppleKeyStoreState').resolve()
    need(os.environ.get('NIO_KEYEVENTS_SOURCE') and keysource == Path(os.environ['NIO_KEYEVENTS_SOURCE']).resolve(),
         'actual AppleKeyStoreState source differs from checked checkout')
    keytext = adapt_keyevents(read_keyevents_source(keysource))
    sys.path.insert(0, str(tree / 'kits/XnuPrelink'))
    import native_prelink as np
    from kernel_target import TRIPLE, check_object
    donor = (Path(os.environ['UNIXNU_OUT']) / 'ipsw/20F66/kernelcache.decompressed').read_bytes()
    image, slots = measure(donor, np)
    out = tree / 'build/native-legacy-display';out.mkdir(parents=True, exist_ok=True)
    for name, text in inputs.items():
        if name == 'NativeLegacyDisplay.cpp':text = adapt(text)
        if name == 'NativeGOPPresenter.cpp':
            text = once(text, 'mapping->getPhysicalAddress()!=video.v_baseAddr', 'mapping->getPhysicalAddress()!=(video.v_baseAddr&~3ULL)')
            # Diagnostics-only phase timestamps (offer -> waitSwap return -> completeSwap),
            # read via `gop.ring` on the USB debug console. No bootargs, pacing or
            # handoff policy change: frozen run272 configuration.
            text = once(text, 'volatile uint64_t native_gop_wait_stats[7];',
                'volatile uint64_t native_gop_wait_stats[7];\n'
                'volatile uint64_t native_gop_phase_ring[16][5];volatile uint32_t native_gop_phase_ring_count;\n'
                'static inline uint64_t native_gop_now_us(void){uint64_t ns=0;absolutetime_to_nanoseconds(mach_absolute_time(),&ns);return ns/1000;}')
            text = once(text, '        native_gop_gpu_offers=native_gop_gpu_offers+1;\n',
                '        native_gop_gpu_offers=native_gop_gpu_offers+1;\n'
                '        {const uint32_t n=native_gop_phase_ring_count;volatile uint64_t *at=native_gop_phase_ring[n&15];\n'
                '         at[0]=swap.sequence;at[1]=native_gop_now_us();at[2]=0;at[3]=0;at[4]=0;native_gop_phase_ring_count=n+1;}\n')
            text = once(text, '    native_gop_wait_reasons[3]=native_gop_wait_reasons[3]+1;\n    swap.delivered=true;',
                '    native_gop_wait_reasons[3]=native_gop_wait_reasons[3]+1;\n'
                '    {const uint32_t n=native_gop_phase_ring_count;for(unsigned i=0;i<16;++i){volatile uint64_t *at=native_gop_phase_ring[((n+15-i)&15)];\n'
                '     if(at[0]==swap.sequence){at[2]=native_gop_now_us();break;}}}\n'
                '    swap.delivered=true;')
            text = once(text, '    auto done=swap;swap={};\n    IOLockUnlock(gate);\n    OSSafeReleaseNULL(done.map);',
                '    auto done=swap;swap={};\n    IOLockUnlock(gate);\n'
                '    {const uint32_t n=native_gop_phase_ring_count;for(unsigned i=0;i<16;++i){volatile uint64_t *at=native_gop_phase_ring[((n+15-i)&15)];\n'
                '     if(at[0]==done.sequence){at[3]=native_gop_now_us();at[4]=(uint64_t)(int)status;break;}}}\n'
                '    OSSafeReleaseNULL(done.map);')
            # 90Hz handoff: a single offered slot blocked by waitSwap(500) forced
            # NativeLegacyDisplay to fall back to the 143-285 ms CPU half-float
            # copy whenever a compositor frame arrived before completeSwap.
            # Retire the stale offer so the display never stalls or falls back.
            text = once(text,
                '    bool accepted=online && gpuClient && !swap.offered;\n    if(accepted) {\n        memory->retain();',
                '    bool accepted=online && gpuClient;\n    if(accepted) {\n'
                '        if(swap.offered) {\n'
                '            auto stale=swap;swap={};\n'
                '            OSSafeReleaseNULL(stale.map);\n'
                '            if(stale.memory)stale.memory->release();\n'
                '            native_legacy_gpu_complete(stale.display,0);\n'
                '        }\n'
                '        memory->retain();')
        (out / name).write_text(text, encoding='utf-8', newline='\n')
    (out / 'OriginalLegacyFramebufferABI.h').write_text(abi_header(), encoding='utf-8', newline='\n')
    reference = out / 'Legacy.reference.cpp';reference.write_text(reference_source(), encoding='utf-8', newline='\n')
    record = json.loads((tree / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837/iokit/DEVELOPMENT/IOPlatformExpert.cpo.json').read_text().strip().rstrip(','))
    ufs = load('actual_gop_compile_helpers', device / 'scripts/build-nio-ufs.py')
    sdk = subprocess.check_output(['xcrun','--sdk','iphoneos','--show-sdk-path'],text=True).strip()
    warnings = ufs.probe_warning_flags([record['arguments'][0],'-isysroot',sdk],TRIPLE,
        ['-Wno-unused-parameter','-Wno-deprecated-declarations','-Wno-c99-designator','-Wno-reorder-init-list',
         '-Wno-unnecessary-virtual-specifier','-Wno-deprecated-enum-enum-conversion'],out)
    def compile_one(src, obj):
        command=[];i=0
        while i<len(record['arguments']):
            value=record['arguments'][i]
            if value==record['file']:command.append(str(src))
            elif value=='-o':command += ['-o',str(obj)];i+=1
            elif value in ('-MF','-MT','-MQ','-MJ'):i+=1
            elif value=='-Xclang'and record['arguments'][i+1].startswith('-W'):i+=1
            elif value not in ('-MD','-MMD','-MP')and not value.startswith('-W'):command.append(value)
            i+=1
        command += ['-I',str(out),'-I',str(tree/'.cache/xnu-work/osfmk'),'-Wall','-Wextra','-Werror',
                    *warnings['supported'],'-mgeneral-regs-only']
        result=subprocess.run(command,cwd=record['directory'],capture_output=True,text=True)
        (out/(src.stem+'.compile.log')).write_text(result.stdout+result.stderr)
        need(result.returncode==0,(result.stdout+result.stderr)[-7000:]);check_object(obj.read_bytes(),src.name)
    compile_one(reference,out/'Legacy.reference.o')
    compile_one(out/'NativeLegacyDisplay.cpp',out/'NativeLegacyDisplay.o')
    compile_one(out/'NativeGOPPresenter.cpp',out/'NativeGOPPresenter.o')
    probe = tree/'kits/nio/LegacyDisplayProbe.cpp'
    need(probe.is_file(), 'resolved board display source missing')
    compile_one(probe,out/'LegacyDisplayProbe.o')
    # J716F DPU direct-scanout probe: the strong definitions of
    # native_ufs_dpu_map / native_ufs_dpu_state / j716f_dpu_check and the
    # j716f_dpu_probe() entry the display probe calls. Header is C-only and
    # lives beside the board source; stage both into the build dir so the
    # compile record's include path resolves them.
    dpu_src = device/'package/J716fDpuScanout.cpp'
    dpu_hdr = device/'package/J716fDpuSmmu.h'
    need(dpu_src.is_file() and dpu_hdr.is_file(), 'J716F DPU scanout source/header missing')
    (out/'J716fDpuSmmu.h').write_bytes(dpu_hdr.read_bytes())
    (out/'J716fDpuScanout.cpp').write_bytes(dpu_src.read_bytes())
    compile_one(out/'J716fDpuScanout.cpp',out/'J716fDpuScanout.o')
    (out/'NativeKeyStoreEvents.cpp').write_text(keytext,encoding='utf-8',newline='\n')
    compile_one(out/'NativeKeyStoreEvents.cpp',out/'NativeKeyStoreEvents.o')
    keyprobe=tree/'kits/nio/NioKeyStoreProbe.cpp'
    need(keyprobe.is_file(),'event-only board lifecycle source missing')
    selected_probe='#define NIO_KEYEVENTS_NOTIFY_ONLY 1\n#include "'+str(keyprobe)+'"\n'
    (out/'NioKeyStoreNotifyProbe.cpp').write_text(selected_probe)
    compile_one(out/'NioKeyStoreNotifyProbe.cpp',out/'NioKeyStoreNotifyProbe.o')
    # Original20F66 IOHIDDevice is never recompiled or archived. Only reference
    # method names are compiled against the real8796 IOService declarations.
    hid_slots=measure_hid(donor,np)
    (out/'NioHidDeviceABI20F66.h').write_text(hid_header())
    (out/'Hid.reference.cpp').write_text(hid_reference())
    compile_one(out/'Hid.reference.cpp',out/'Hid.reference.o')
    edge_values=measure_edge(donor,np)
    (out/'NioTouchEdgeABI20F66.h').write_text(edge_header({k:v+SHIFT for k,v in edge_values.items()}))
    hidprobe=tree/'kits/nio/NioHidInput20F66.cpp'
    need(hidprobe.is_file(),'NIO measured20F66 input publisher missing')
    compile_one(hidprobe,out/'NioHidInput20F66.o')
    firmware=Path(os.environ['NIO_TOUCH_FIRMWARE'])
    firmware_bytes=firmware.read_bytes()
    need(len(firmware_bytes)==88308 and hashlib.sha256(firmware_bytes).hexdigest()==
         '7ac8fe91759759ca46ea4a7232ed74ad858194aaa741986a060c4de3d1b272c4','actual NIO sensor firmware identity')
    (out/'NioTouchFirmware.h').write_text('// FixedNIO sensor SRAM input, never a disk image.\n#pragma once\nstatic const unsigned char nioTouchFirmware[]={\n'+
        '\n'.join(','.join('0x%02x'%v for v in firmware_bytes[i:i+32])+','for i in range(0,len(firmware_bytes),32))+'\n};\n')
    touchprobe=tree/'kits/nio/NioNovatekTouch.cpp'
    compile_one(touchprobe,out/'NioNovatekTouch.o')
    buttons_source=device/'package/ButtonProbe.cpp'
    need(buttons_source.is_file(),'board button probe source missing')
    need((device/'package/ButtonsCore.h').is_file(),'board button core header missing')
    (out/'ButtonsCore.h').write_bytes((device/'package/ButtonsCore.h').read_bytes())
    buttonsprobe=out/'ButtonProbe.cpp'
    buttonsprobe.write_bytes(buttons_source.read_bytes())
    compile_one(buttonsprobe,out/'ButtonProbe.o')
    need(not any(s['name']=='__mod_init_func'for seg in np.macho((out/'NioNovatekTouch.o').read_bytes())['segments']for s in seg['sections']),
         'NIO sensor must not start from a module constructor')
    ufs.VTABLE='__ZTV11IOHIDDevice';ufs.SLOTS=207
    hid_names=ufs.vtable_names(out/'Hid.reference.o')
    ufs.VTABLE='__ZTV16NioHidInput20F66'
    hid_concrete=ufs.vtable_names(out/'NioHidInput20F66.o')
    hid_own=[i for i,name in enumerate(hid_concrete)if name.startswith(('__ZN16NioHidInput20F66','__ZNK16NioHidInput20F66'))]
    need(len(hid_names)==len(hid_concrete)==207 and hid_own==[0,1,7,14,86,87,111,171,173,180],
         'actual207-slot NIO input overrides differ: '+repr(hid_own))
    hid_bindings={'__ZTV11IOHIDDevice':HID_TABLE-16+SHIFT,'__ZN11IOHIDDevice10gMetaClassE':HID_META+SHIFT,
        '__ZN11IOHIDDevice9metaClassE':HID_TABLE-32+SHIFT,
        '__ZN11IOHIDDeviceC1EPK11OSMetaClass':HID_CTOR+SHIFT,'__ZN11IOHIDDeviceC2EPK11OSMetaClass':HID_CTOR+SHIFT,
        '__ZN11IOHIDDeviceD2Ev':HID_DTOR+SHIFT}
    original_exports=np.exports(donor,image)
    for i,name in enumerate(hid_names):
        if i==180:continue
        if '11IOHIDDevice'in name:hid_bindings[name]=hid_slots[i]+SHIFT
        else:need(name in original_exports.get(hid_slots[i],()),'HID actual ancestor signature differs: '+str(i)+' '+name)
    for i,name in enumerate(hid_concrete):
        need(name!='___cxa_pure_virtual','NIO input missing descriptor')
        if i not in hid_own:need(name==hid_names[i],'NIO input inherited slot differs: '+str(i))
    (out/'hid-bindings.S').write_text(''.join('.globl %s\n.set %s, %#x\n'%(k,k,v)for k,v in sorted(hid_bindings.items())))
    subprocess.run(['xcrun','clang','-target',TRIPLE,'-Werror','-Wno-incompatible-sysroot','-c',str(out/'hid-bindings.S'),'-o',str(out/'hid-bindings.o')],check=True)
    ufs.VTABLE='__ZTV25IOMobileFramebufferLegacy';ufs.SLOTS=SLOTS
    names=ufs.vtable_names(out/'Legacy.reference.o')
    original_exports=np.exports(donor,image)
    bindings={'__ZN25IOMobileFramebufferLegacy10gMetaClassE':META+SHIFT,
              '__ZN25IOMobileFramebufferLegacy9metaClassE':TABLE-16+SHIFT,
              '__ZTV25IOMobileFramebufferLegacy':TABLE+SHIFT,
              '__ZN25IOMobileFramebufferLegacyC1EPK11OSMetaClass':CTOR+SHIFT,
              '__ZN25IOMobileFramebufferLegacyC2EPK11OSMetaClass':CTOR+SHIFT,
              '__ZN25IOMobileFramebufferLegacyD2Ev':DTOR+SHIFT,
              '_native_legacy_vsync_notify':0xfffffff005c1d838+SHIFT,
              # Measured on the exact 20F66 donor by ADRP+ADD xref of the
              # IOMFBDisplayRefresh string (VA 0xfffffff004f6f492): the sole
              # referencing function is setDisplayRefreshProperties, entry
              # 0xfffffff005c25610 (sub sp,#0x80; stp x29,x30,[sp,#0x70]).
              # It is adjacent to slot287 getRefreshAttributes (0x...c254b4),
              # matching J716F's layout. Publishes IOMFBDisplayRefresh and
              # returns true; no foreign high-refresh policy is introduced.
              '_native_legacy_set_refresh_properties':0xfffffff005c25610+SHIFT}
    for i,name in enumerate(names):
        if i in (0,1)or i in PURE:continue
        if '25IOMobileFramebufferLegacy'in name:bindings[name]=slots[i]+SHIFT
        else:need(name in original_exports.get(slots[i],()),'actualsource ancestor signature/index differs: '+str(i)+' '+name)
    for name,(address,_,_)in SURFACE.items():bindings['_native_legacy_surface_'+name]=address+SHIFT
    ufs.VTABLE='__ZTV19NativeLegacyDisplay'
    concrete=ufs.vtable_names(out/'NativeLegacyDisplay.o')
    own=[i for i,name in enumerate(concrete)if name.startswith(('__ZN19NativeLegacyDisplay','__ZNK19NativeLegacyDisplay'))]
    expected=sorted({0,1,7,14,84,86,87,141,155,184,188,274,276,282,287,*PURE})
    need(len(names)==len(concrete)==SLOTS and own==expected,'actual338subclass owned method slots differ: '+repr(own))
    for i,name in enumerate(concrete):
        need(name!='___cxa_pure_virtual','unimplemented pure slot: '+str(i))
        if i not in own:need(name==names[i],'actual inherited slot differs: '+str(i))
        elif i not in (0,1,7) and i not in PURE:
            ram = load('actual_gop_signature_context',device/'scripts/build-nio-ram-block.py')
            need(ram.inherited_signature_matches(names[i],name),'actual owned signature/index differs: '+str(i))
    asm=out/'original-bindings.S';bound=out/'original-bindings.o'
    asm.write_text(''.join('.globl %s\n.set %s, %#x\n'%(name,name,address)for name,address in sorted(bindings.items())))
    subprocess.run(['xcrun','clang','-target',TRIPLE,'-Werror','-Wno-incompatible-sysroot','-c',str(asm),'-o',str(bound)],check=True)
    objects=[out/'LegacyDisplayProbe.o',out/'J716fDpuScanout.o',out/'NioKeyStoreNotifyProbe.o',out/'NioNovatekTouch.o',out/'ButtonProbe.o',out/'hid-bindings.o',bound]
    for name in ('NativeLegacyDisplay','NativeGOPPresenter','NativeKeyStoreEvents','NioHidInput20F66'):
        original=out/(name+'.o');late=out/(name+'.late.o')
        subprocess.run(['llvm-objcopy','--remove-section=__DATA,__mod_init_func',str(original),str(late)],check=True)
        globalize(late,'__GLOBAL__sub_I_'+name+'.cpp',np)
        def code(blob):return b''.join(blob[s['fileoff']:s['fileoff']+s['size']]for seg in np.macho(blob)['segments']for s in seg['sections']if s['name']=='__text')
        need(code(original.read_bytes())==code(late.read_bytes()),'ownedcode changed during initializer staging')
        need(not any(s['name']=='__mod_init_func'for seg in np.macho(late.read_bytes())['segments']for s in seg['sections']), 'owned constructor still early')
        objects.append(late)
    archive=out/'libNativeLegacyDisplay.late.a';need(not archive.exists(),'archive already exists')
    subprocess.run(['xcrun','ar','rcs',str(archive),*map(str,objects)],check=True)
    aes=load('actual_gop_archive_verifier',device/'scripts/build-nio-aes.py')
    aes.verify_archive(archive.read_bytes(),{p.name:p.read_bytes()for p in objects})
    source_files=[Path(__file__),probe,out/'J716fDpuScanout.cpp',out/'J716fDpuSmmu.h',keyprobe,hidprobe,touchprobe,buttonsprobe,out/'NioTouchFirmware.h',out/'NioHidDeviceABI20F66.h',out/'NioTouchEdgeABI20F66.h',out/'NativeKeyStoreEvents.cpp',*[out/name for name in HASHES],out/'OriginalLegacyFramebufferABI.h']
    report={'source':SOURCE,'keyevents_source':KEYEVENTS_SOURCE,'keyevents_mode':'genuine-IOKit-notifications-and-verified-blank-volatile-readonly-state',
            'donor':DONOR,'original_family_text_sha256':FAMILY_SHA,'virtual_entries':SLOTS,
            'instance_bytes':SIZE,'pure_slots':list(PURE),'owned_entries':own,'bindings':{k:hex(v)for k,v in bindings.items()},
            'Edge20F66':{'driver_slots':219,'event_slots':37,'measured_methods':{k:hex(v)for k,v in edge_values.items()},'physical_only':True,'runtime_verified':False},
            'HID20F66':{'slots':207,'instance':0xd0,'pure_descriptor':180,'report':181,'owned':hid_own,
                        'original_instructions_unchanged':True,'reference_not_archived':True},
            'NIO_sensor_firmware_sha256':hashlib.sha256(firmware_bytes).hexdigest(),
            'archive_sha256':hashlib.sha256(archive.read_bytes()).hexdigest(),
            'source_sha256':{str(p.relative_to(tree)):hashlib.sha256(p.read_bytes()).hexdigest()for p in source_files},
            'CPU_GOP_only':False,'J716F_DPU_direct_scanout':True,
            'DPU_staged_constants':{'kCtlFlush':'0x1018','kBootIova':'0x9c000000','kBootStride':'0x2800','mdp_range':'0x84000'},
            'DPU_opt_in_bootargs':{'dpu-scanout':'>=1 stage-1 SMMU','sheng-dpu-scanout':'>=2 zero-copy VIG'},
            'default_boot_path':'CPU copy (DPU off until both boot-args set)',
            'reference_is_not_archived':True,'runtime_verified':False}
    (out/'build-report.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report,indent=2))


if __name__=='__main__':
    main()
