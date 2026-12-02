#!/usr/bin/env python3
"""Compile/execute exact volatile-adapted RamBlock with explicit host API doubles.

The actual Darwin190 storage table/header compile is a separate CI requirement.
All hashes use hashlib, including the full unchanged logical2GiB seed.
"""
import argparse
import ctypes
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

DEVICE=Path(__file__).resolve().parents[1]


def run(command):
    r=subprocess.run(list(map(str,command)),capture_output=True,text=True)
    if r.returncode:raise RuntimeError('RAM test compiler failed: '+str(command)+'\n'+r.stdout+r.stderr)
    return r.stdout


PREFIX=r'''#include <stdint.h>
#include <stddef.h>
extern "C" void*memcpy(void*d,const void*s,size_t n){for(size_t i=0;i<n;++i)((volatile unsigned char*)d)[i]=((const unsigned char*)s)[i];return d;}
extern "C" void*memset(void*d,int c,size_t n){for(size_t i=0;i<n;++i)((volatile unsigned char*)d)[i]=(unsigned char)c;return d;}
extern "C" int memcmp(const void*a,const void*b,size_t n){for(size_t i=0;i<n;++i)if(((const unsigned char*)a)[i]!=((const unsigned char*)b)[i])return ((const unsigned char*)a)[i]<((const unsigned char*)b)[i]?-1:1;return 0;}
static size_t strlen(const char*s){size_t n=0;while(s[n])++n;return n;}
static int strcmp(const char*a,const char*b){while(*a && *a==*b){++a;++b;}return (unsigned char)*a-(unsigned char)*b;}
static size_t strlcpy(char*d,const char*s,size_t n){size_t len=strlen(s);if(n){size_t z=len<n-1?len:n-1;memcpy(d,s,z);d[z]=0;}return len;}
static int snprintf(char*out,size_t n,const char*,const char*name){if(n<6)return 0;memcpy(out,"/dev/",5);strlcpy(out+5,name,n-5);return 0;}
void operator delete(void*) noexcept {}
void*operator new(size_t,void*p) noexcept{return p;}
extern "C" int atexit(void(*)(void)){return 0;} /* test-only no-entry DLL, explicit object initialization */
#define OSDeclareDefaultStructors(x)
#define OSDefineMetaClassAndStructors(x,y)
#define OSSafeReleaseNULL(p) do{if(p)(p)->release();p=nullptr;}while(0)
#define OSDynamicCast(T,p) ((p) && (p)->kind()==T::K?static_cast<T*>(p):nullptr)
typedef int dev_t;typedef int IOReturn;typedef uint64_t UInt64;typedef uint32_t UInt32,IOOptionBits;
#define NODEV (-1)
/* stdint.h supplies UINT64_C. */
static dev_t makedev(unsigned a,unsigned b){return (int)((a<<24)|b);}
static const int kIOReturnSuccess=0,kIOReturnUnsupported=-1,kIOReturnBadArgument=-2,kIOReturnNotReady=-3,kIOReturnNoMemory=-4,kIOReturnIOError=-5;
static const unsigned kIODirectionOut=1,kIODirectionIn=2;
static const char*gIODTPlane="IODeviceTree",*kIOBSDNameKey="BSD Name",*kIOBSDMajorKey="BSD Major",*kIOBSDMinorKey="BSD Minor";
static unsigned mode,registered,locks,allocated,freed,page_count,budget;static unsigned persist_arg,reset_arg;
static unsigned char*input;static uint64_t input_size;static bool return_map=true,return_packed=true,return_dense=false;static unsigned range_length=16;
static uint64_t range_values[2];static const char*volume_uuid="860461EF-E192-4C51-990E-05A1507853D1";
struct IOLock{};static IOLock host_lock;
static IOLock*IOLockAlloc(){return &host_lock;}static void IOLockFree(IOLock*){}static void IOLockLock(IOLock*){++locks;}static void IOLockUnlock(IOLock*){--locks;}
alignas(4096) static unsigned char page_table[4194304];alignas(4096) static unsigned char pool[4096*1024];
static void*IOMallocZero(size_t n){if(!budget)return nullptr;if(budget!=~0U)--budget;++allocated;void*p=nullptr;if(n==sizeof(page_table))p=page_table;else if(n==4096 && page_count<1024)p=pool+4096*page_count++;if(p)memset(p,0,n);return p;}
static void IOFree(void*p,size_t){if(p)++freed;}
static bool PE_parse_boot_argn(const char*n,void*p,int){unsigned v=!strcmp(n,"sheng-data-persist")?persist_arg:reset_arg;memcpy(p,&v,4);return true;}
static unsigned char*ml_static_ptovirt(uint64_t){return input;}
struct SHA256_CTX {uint64_t unused;};typedef int(*hash_callback)(unsigned,const void*,size_t,void*);static hash_callback hash_backend;
static void SHA256_Init(SHA256_CTX*c){hash_backend(0,nullptr,0,c);}static void SHA256_Update(SHA256_CTX*c,const void*p,size_t n){hash_backend(1,p,n,c);}static void SHA256_Final(uint8_t*out,SHA256_CTX*c){hash_backend(2,c,0,out);}
class OSObject{public:virtual ~OSObject(){}virtual unsigned kind()const{return 0;}void release(){}};
class OSData:public OSObject{public:enum{K=1};unsigned kind()const override{return K;}unsigned getLength(){return range_length;}const void*getBytesNoCopy(){return range_values;}};
class OSString:public OSObject{public:enum{K=2};const char*value="";unsigned kind()const override{return K;}unsigned getLength(){return (unsigned)strlen(value);}const char*getCStringNoCopy(){return value;}static OSString*withCString(const char*);};
class OSNumber:public OSObject{public:enum{K=3};uint64_t value=0;unsigned kind()const override{return K;}uint64_t unsigned64BitValue(){return value;}unsigned unsigned32BitValue(){return (unsigned)value;}};
class OSDictionary:public OSObject{public:static OSDictionary*withCapacity(unsigned);bool setObject(const char*,OSObject*){return true;}};
class OSIterator:public OSObject{public:unsigned cursor=0,total=1;OSObject*getNextObject();};
class IOService;
static OSData packed_range,dense_range;static OSString id_object,name_object,wanted_object;static OSNumber major_object,minor_object;static OSDictionary dictionary;static OSIterator iterator;
class IORegistryEntry:public OSObject{public:virtual OSObject*getProperty(const char*k){if(!strcmp(k,"PackedRAMDisk"))return return_packed?&packed_range:nullptr;if(!strcmp(k,"RAMDisk"))return return_dense?&dense_range:nullptr;if(!strcmp(k,"UUID"))return &id_object;if(!strcmp(k,kIOBSDNameKey))return &name_object;if(!strcmp(k,kIOBSDMajorKey))return &major_object;if(!strcmp(k,kIOBSDMinorKey))return &minor_object;return nullptr;}static IORegistryEntry*fromPath(const char*,const char*);};
class IOService:public IORegistryEntry{public:enum{K=5};unsigned kind()const override{return K;}IOService*provider=nullptr;virtual bool start(IOService*){return mode!=12;}virtual void stop(IOService*){}virtual void free(){}void registerService(){++registered;}IOService*getProvider(){return provider;}static OSDictionary*serviceMatching(const char*){return &dictionary;}static OSIterator*getMatchingServices(OSDictionary*){iterator.cursor=0;return &iterator;}};
struct IOStorageAttributes{};struct IOStorageCompletion{void*target;void*parameter;void(*action)(void*,void*,IOReturn,UInt64);};
class IOMemoryDescriptor{public:unsigned direction=kIODirectionOut;uint64_t length=8192,short_at=~0ULL;unsigned char data[8192]={};uint64_t getLength(){return length;}unsigned getDirection(){return direction;}uint64_t readBytes(uint64_t a,void*p,uint64_t n){if(a>length || n>length-a)return 0;if(a>=short_at)return 0;if(n>short_at-a)n=short_at-a;memcpy(p,data+a,n);return n;}uint64_t writeBytes(uint64_t a,const void*p,uint64_t n){if(a>length || n>length-a)return 0;if(a>=short_at)return 0;if(n>short_at-a)n=short_at-a;memcpy(data+a,p,n);return n;}};
class IOBlockStorageDevice:public IOService{public:enum{K=4};unsigned kind()const override{return K;}
 virtual IOReturn doEjectMedia(){return -1;}virtual IOReturn doFormatMedia(UInt64){return -1;}virtual UInt32 doGetFormatCapacities(UInt64*,UInt32)const{return 0;}
 virtual char*getVendorString(){return nullptr;}virtual char*getProductString(){return nullptr;}virtual char*getRevisionString(){return nullptr;}virtual char*getAdditionalDeviceInfoString(){return nullptr;}
 virtual IOReturn reportBlockSize(UInt64*){return 0;}virtual IOReturn reportEjectability(bool*){return 0;}virtual IOReturn reportMaxValidBlock(UInt64*){return 0;}virtual IOReturn reportMediaState(bool*,bool*){return 0;}virtual IOReturn reportRemovability(bool*){return 0;}virtual IOReturn reportWriteProtection(bool*){return 0;}virtual IOReturn doSynchronizeCache(){return 0;}virtual IOReturn doSynchronize(UInt64,UInt64,IOOptionBits){return 0;}virtual IOReturn getWriteCacheState(bool*){return 0;}virtual IOReturn setWriteCacheState(bool){return 0;}virtual IOReturn doAsyncReadWrite(IOMemoryDescriptor*,UInt64,UInt64,IOStorageAttributes*,IOStorageCompletion*){return 0;}};
static IORegistryEntry host_map;static IOService media,wrong_provider;
IORegistryEntry*IORegistryEntry::fromPath(const char*,const char*){return return_map?&host_map:nullptr;}
OSString*OSString::withCString(const char*p){wanted_object.value=p;return &wanted_object;}
OSDictionary*OSDictionary::withCapacity(unsigned){return &dictionary;}
OSObject*OSIterator::getNextObject(){return cursor++<total?&media:nullptr;}
extern "C" {unsigned long gPhysBase=0x10000000UL,gPhysSize=0xc0000000UL;}
'''

SUFFIX=r'''
static unsigned callbacks;static IOReturn last_status;static UInt64 last_bytes;
static void completed(void*,void*,IOReturn status,UInt64 bytes){++callbacks;last_status=status;last_bytes=bytes;}
extern "C" int ram_test(unsigned char*bytes,size_t n,hash_callback backend,unsigned which){
 new(&packed_range)OSData;new(&dense_range)OSData;new(&id_object)OSString;new(&name_object)OSString;new(&wanted_object)OSString;
 new(&major_object)OSNumber;new(&minor_object)OSNumber;new(&dictionary)OSDictionary;new(&iterator)OSIterator;
 new(&host_map)IORegistryEntry;new(&media)IOService;new(&wrong_provider)IOService;
 mode=which;input=bytes;input_size=n;hash_backend=backend;registered=locks=allocated=freed=page_count=0;budget=~0U;
 persist_arg=reset_arg=0;return_map=return_packed=true;return_dense=false;range_length=16;range_values[0]=gPhysBase;range_values[1]=n;
 id_object.value="860461EF-E192-4C51-990E-05A1507853D1";name_object.value="disk3s1";major_object.value=1;minor_object.value=5;iterator.total=1;
 native_ram_block_ready=native_ram_block_sparse=0;native_ram_block_reads=native_ram_block_writes=native_ram_block_failures=native_ram_block_bytes=native_ram_block_resident_bytes=0;
 if(mode==1)persist_arg=1;if(mode==2)reset_arg=1;if(mode==3){return_packed=false;return_dense=true;}if(mode==4)return_map=false;
 if(mode==5)return_dense=true;if(mode==6)range_length=8;if(mode==7)range_values[0]-=4096;if(mode==8)range_values[0]+=1;
 if(mode==10)budget=0;if(mode==11)budget=2;
 NativeRamBlock provider;media.provider=&provider;bool ok=provider.start(nullptr);
 if(mode){provider.free();if(ok || registered || native_ram_block_ready || locks)return 1;return 0;}
 if(!ok || registered!=1 || !native_ram_block_ready || !native_ram_block_sparse || native_ram_block_bytes!=0x80000000ULL || locks)return 2;
 dev_t dev=NODEV;char path[64]={};uint64_t base=9,size=0;uint8_t hash[32]={};
 if(!native_ram_block_volume_seed("860461EF-E192-4C51-990E-05A1507853D1",&dev,path,sizeof(path),&base,&size,hash) || base || size!=0x80000000ULL || dev!=0x1000005 || strcmp(path,"/dev/disk3s1"))return 3;
 if(native_ram_block_volume_seed("wrong",&dev,path,sizeof(path),&base,&size,hash))return 4;
 iterator.total=2;if(native_ram_block_volume_seed("860461EF-E192-4C51-990E-05A1507853D1",&dev,path,sizeof(path),&base,&size,hash))return 5;iterator.total=1;
 media.provider=&wrong_provider;if(native_ram_block_volume_seed("860461EF-E192-4C51-990E-05A1507853D1",&dev,path,sizeof(path),&base,&size,hash))return 6;media.provider=&provider;
 IOMemoryDescriptor buffer;IOStorageCompletion completion={nullptr,nullptr,completed};callbacks=0;
 for(unsigned i=0;i<8192;++i)buffer.data[i]=(unsigned char)(i*7+3);
 if(provider.doAsyncReadWrite(&buffer,10000,16,nullptr,&completion) || callbacks!=1 || last_status || last_bytes!=8192)return 7;
 buffer.direction=kIODirectionIn;memset(buffer.data,0,8192);callbacks=0;
 if(provider.doAsyncReadWrite(&buffer,10000,16,nullptr,&completion) || callbacks!=1 || last_status || last_bytes!=8192)return 8;
 for(unsigned i=0;i<8192;++i)if(buffer.data[i]!=(unsigned char)(i*7+3))return 9;
 callbacks=0;if(provider.doAsyncReadWrite(&buffer,~0ULL,1,nullptr,&completion)!=kIOReturnBadArgument || callbacks)return 10;
 if(provider.doAsyncReadWrite(&buffer,0,0,nullptr,&completion)!=kIOReturnBadArgument || callbacks)return 11;
 buffer.length=1;if(provider.doAsyncReadWrite(&buffer,0,1,nullptr,&completion)!=kIOReturnBadArgument || callbacks)return 12;buffer.length=8192;
 buffer.direction=7;if(provider.doAsyncReadWrite(&buffer,0,1,nullptr,&completion)!=kIOReturnBadArgument || callbacks)return 13;
 buffer.direction=kIODirectionOut;buffer.short_at=100;callbacks=0;
 if(provider.doAsyncReadWrite(&buffer,10000,8,nullptr,&completion) || callbacks!=1 || last_status!=kIOReturnIOError || last_bytes!=100)return 14;
 buffer.short_at=~0ULL;budget=0;callbacks=0;
 if(provider.doAsyncReadWrite(&buffer,12000,8,nullptr,&completion) || callbacks!=1 || last_status!=kIOReturnNoMemory || last_bytes)return 15;
 budget=~0U;buffer.direction=kIODirectionIn;callbacks=0;
 if(provider.doAsyncReadWrite(&buffer,12000,8,nullptr,&completion) || callbacks!=1 || last_status || last_bytes!=4096)return 16;
 for(unsigned i=0;i<4096;++i)if(buffer.data[i])return 17;
 provider.stop(nullptr);callbacks=0;if(provider.doAsyncReadWrite(&buffer,0,1,nullptr,&completion)!=kIOReturnNotReady || callbacks)return 18;
 provider.free();if(locks || allocated!=freed)return 19;
 return 0;
}
'''


def object_symbols(path):
    """Read actual compiled Mach-O symbol names, not host nm output spelling."""
    blob = Path(path).read_bytes()
    if struct.unpack_from('<I', blob)[0] != 0xfeedfacf:
        raise AssertionError('ABI probe did not produce Mach-O')
    at, table = 32, None
    for _ in range(struct.unpack_from('<I', blob, 16)[0]):
        kind, size = struct.unpack_from('<II', blob, at)
        if kind == 2:
            table = struct.unpack_from('<4I', blob, at + 8)
        at += size
    if table is None:
        raise AssertionError('ABI probe has no symbol table')
    symoff, count, stroff, strsize = table
    strings = blob[stroff:stroff + strsize]
    result = set()
    for i in range(count):
        offset = struct.unpack_from('<I', blob, symoff + i * 16)[0]
        end = strings.find(b'\0', offset)
        if offset >= strsize or end < 0:
            raise AssertionError('Malformed ABI probe symbol')
        result.add(strings[offset:end].decode())
    return result


def abi_controls(builder, compiler, target, flags, root):
    """Real ARM64 compiler substitution probe plus strict190 verifier controls.

    This tiny hierarchy tests Itanium encodings only, not IOKit object layout.
    Full production190 reference/concrete comparison remains mandatory in CI.
    """
    source, obj = root / 'substitution.cpp', root / 'substitution.o'
    source.write_text('''class IOService {
public: virtual bool start(IOService *); virtual void stop(IOService *);
};
class NativeRamBlock : public IOService {
public: bool start(IOService *) override; void stop(IOService *) override;
};
bool IOService::start(IOService *) { return true; }
void IOService::stop(IOService *) {}
bool NativeRamBlock::start(IOService *) { return false; }
void NativeRamBlock::stop(IOService *) {}
''')
    run([*compiler, *target, *flags, '-c', source, '-o', obj])
    names = object_symbols(obj)
    pairs = [('__ZN9IOService5startEPS_', '__ZN14NativeRamBlock5startEP9IOService'),
             ('__ZN9IOService4stopEPS_', '__ZN14NativeRamBlock4stopEP9IOService')]
    for wanted, actual in pairs:
        if wanted not in names or actual not in names or not builder.inherited_signature_matches(wanted, actual):
            raise AssertionError('Actual ARM64 S_ inherited signature rejected: ' + repr((wanted, actual)))
    bad_pairs = [
        (pairs[0][0], '__ZN14NativeRamBlock5startEPv'),
        (pairs[0][0], '__ZN14NativeRamBlock5startEPS_'),
        (pairs[0][0], '__ZNK14NativeRamBlock5startEP9IOService'),
        (pairs[0][0], pairs[1][1]),
        (pairs[1][0], '__ZN14NativeRamBlock4stopEPK9IOService'),
        ('__ZNK8OSObject9serializeEP11OSSerialize', '__ZN14NativeRamBlock9serializeEP11OSSerialize'),
    ]
    for wanted, actual in bad_pairs:
        if builder.inherited_signature_matches(wanted, actual):
            raise AssertionError('Different method ABI accepted: ' + repr((wanted, actual)))
    base = ['__ZN9IOService8reservedEv'] * 190
    concrete = list(base)
    base[0], base[1] = '__ZN20IOBlockStorageDeviceD1Ev', '__ZN20IOBlockStorageDeviceD0Ev'
    concrete[0], concrete[1] = '__ZN14NativeRamBlockD1Ev', '__ZN14NativeRamBlockD0Ev'
    for i, (wanted, actual) in zip((86, 87), pairs):
        base[i], concrete[i] = wanted, actual
    for i, actual in builder.PURE_OVERRIDES.items():
        base[i], concrete[i] = '___cxa_pure_virtual', actual
    builder.verify_vtable(base, concrete)
    controls = [('short concrete', base, concrete[:-1]), ('short base', base[:-1], concrete)]
    for index, wrong in ((86, pairs[1][1]), (87, pairs[0][1]),
                         (168, builder.PURE_OVERRIDES[169]), (179, builder.PURE_OVERRIDES[180]),
                         (0, '__ZN14NativeRamBlockD0Ev'), (184, '___cxa_pure_virtual')):
        changed = list(concrete); changed[index] = wrong
        controls.append(('wrong slot ' + str(index), base, changed))
    for label, before, after in controls:
        try:
            builder.verify_vtable(before, after)
        except ValueError:
            pass
        else:
            raise AssertionError('Unsafe190 vtable accepted: ' + label)
    return {'real_arm64_substitution_pairs': len(pairs), 'different_signatures_refused': len(bad_pairs),
            'malformed190_tables_refused': len(controls), 'production_layout_claimed': False}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source',type=Path,default=Path(os.environ.get('NIO_RAM_SOURCE','')))
    parser.add_argument('--seed',type=Path)
    parser.add_argument('--zig',type=Path)
    args=parser.parse_args()
    s=importlib.util.spec_from_file_location('ram_builder',DEVICE/'scripts/build-nio-ram-block.py')
    builder=importlib.util.module_from_spec(s);s.loader.exec_module(builder)
    data=builder.read_source(args.source)
    adapted=builder.adapt(data['NativeRamBlock.cpp'])
    for old in ('#include "PersistOverlay.h"\n','#include "DirectDisk.h"\n','  bool available() const'):
        try:builder.adapt(data['NativeRamBlock.cpp'].replace(old,'CHANGED',1))
        except ValueError:pass
        else:raise AssertionError('RAM adapter accepts changed fixed anchor')
    strip=lambda text:'\n'.join(line for line in text.splitlines() if not line.startswith(('#include ','#pragma ')))
    code=PREFIX+strip(data['SparseDisk.h'])+'\n'+strip(adapted)+SUFFIX
    compiler=[str(args.zig),'c++'] if args.zig else ['xcrun','--sdk','iphoneos','clang++']
    target=['-target','aarch64-ios'] if args.zig else ['-target','arm64-apple-ios17.0','-isysroot',run(['xcrun','--sdk','iphoneos','--show-sdk-path']).strip()]
    flags=['-O2','-ffreestanding','-fno-builtin','-fno-exceptions','-fno-rtti','-fno-stack-protector','-fno-sanitize=all','-std=c++17','-Werror']
    with tempfile.TemporaryDirectory() as td:
        root=Path(td);src=root/'actual-ram.cpp';arm=root/'actual-ram.o';src.write_text(code)
        abi_report = abi_controls(builder, compiler, target, flags, root)
        run([*compiler,*target,*flags,'-c',src,'-o',arm])
        if arm.read_bytes()[:8]!=bytes.fromhex('cffaedfe0c000001'):raise AssertionError('Not an actualARM64 object')
        symbols = object_symbols(arm)
        missing = sorted(set(builder.PURE_OVERRIDES.values()) - symbols)
        if missing:raise AssertionError('Pinned pure override differs from actual compiled source: ' + repr(missing))
        if b'native_ufs_store_' in arm.read_bytes():raise AssertionError('Actual RAM object still contains persistent store references')
        if sys.platform=='win32':
            src.write_text(code.replace('extern "C" int ram_test(','extern "C" __declspec(dllexport) int ram_test('))
            obj=root/'host.obj';dll=root/'host.dll';run([*compiler,'-target','x86_64-windows-gnu',*flags,'-mno-stack-arg-probe','-c',src,'-o',obj])
            run([str(args.zig),'lld-link','/dll','/noentry','/nodefaultlib','/machine:x64','/out:'+str(dll),obj])
        else:
            dll=root/'host.dylib';run(['xcrun','--sdk','macosx','clang++','-isysroot',run(['xcrun','--sdk','macosx','--show-sdk-path']).strip(),*flags,'-dynamiclib',src,'-o',dll])
        lib=ctypes.CDLL(str(dll));callback=ctypes.CFUNCTYPE(ctypes.c_int,ctypes.c_uint,ctypes.c_void_p,ctypes.c_size_t,ctypes.c_void_p)
        contexts={};errors=[]
        def digest(op,p,n,out):
            try:
                if op==0:contexts[out]=hashlib.sha256()
                elif op==1:contexts[out].update(ctypes.string_at(p,n))
                elif op==2:ctypes.memmove(out,contexts.pop(p).digest(),32)
                else:raise ValueError('unknown hash operation')
                return 1
            except Exception as e:errors.append(str(e));return 0
        backend=callback(digest)
        lib.ram_test.argtypes=[ctypes.c_void_p,ctypes.c_size_t,callback,ctypes.c_uint];lib.ram_test.restype=ctypes.c_int
        if args.seed:
            encoded=args.seed.read_bytes()
            if hashlib.sha256(encoded).hexdigest()!='982e9ea10efeb0146bf5d28e304933ab16a7f2edb741dad6a384d2a5e3dc74f6':raise AssertionError('Existing local seed identity changed')
            blob=ctypes.create_string_buffer(encoded);value=lib.ram_test(blob,len(encoded),backend,0)
            if value or errors:raise AssertionError('Actual RAM seed/provider IO controls failed: '+str(value)+' '+repr(errors))
        else:
            # CI does not fetch or create images. Actual source still executes
            # all early refusals against a public minimal packed header.
            encoded=struct.pack('<8sIIQQQQ',b'DBRDISK1',1,4096,2147483648,1,0,4096)+bytes(4096)
        controls=[]
        for mode in (1,2,3,4,5,6,7,8,10,11,12):
            blob=ctypes.create_string_buffer(encoded);value=lib.ram_test(blob,len(encoded),backend,mode)
            if value or errors:raise AssertionError('Actual RAM refusal mode '+str(mode)+' failed: '+str(value)+' '+repr(errors))
            controls.append(mode)
        bad=bytearray(encoded);bad[0]^=1;blob=ctypes.create_string_buffer(bytes(bad));value=lib.ram_test(blob,len(bad),backend,9)
        if value:raise AssertionError('Packed invalid magic accepted')
        if args.seed:
            bad=bytearray(encoded);bad[-1]^=1;blob=ctypes.create_string_buffer(bytes(bad));value=lib.ram_test(blob,len(bad),backend,9)
            if value or errors:raise AssertionError('Changed logical seed SHA accepted')
        if sys.platform=='win32':ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(lib._handle))
    print(json.dumps({'fixed_official_source':builder.SOURCE,'five_original_git_blobs_verified':True,'actual_adapted_source_arm64_compiled':True,
        'volatile_object_has_no_persistent_store_refs':True,'actual_host_provider_refusals':controls,'actual_sparse_IO_callback_and_seed_SHA':bool(args.seed),
        'actual_arm64_mangling_and_strict190_verifier': abi_report,
        'original_seed2GiB_not_full_RAM_or_ROM':True,'kernel_storage_ABI':'real190slot compilation remains required in full macOS build',
        'runtime_verified':False},indent=2))


if __name__=='__main__':main()
