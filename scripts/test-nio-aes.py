#!/usr/bin/env python3
"""Execute unchanged SoftwareAES with real OpenSSL CBC and explicit IOKit doubles.

This tests actual provider/KAT/request code, NOT a fabricated kernel class ABI.
The real181slot header/object audit and full macOS kernel compile are separate.
"""
import argparse
import ctypes
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

DEVICE = Path(__file__).resolve().parents[1]


def run(command):
    result = subprocess.run(list(map(str, command)), capture_output=True, text=True)
    if result.returncode:
        raise RuntimeError('AES test command failed: ' + str(command) + '\n' + result.stdout + result.stderr)
    return result.stdout


PREFIX = r'''#include <stdint.h>
#include <stddef.h>
extern "C" void *memcpy(void*d,const void*s,size_t n){volatile unsigned char*a=(volatile unsigned char*)d;const unsigned char*b=(const unsigned char*)s;for(size_t i=0;i<n;++i)a[i]=b[i];return d;}
extern "C" void *memset(void*d,int v,size_t n){volatile unsigned char*a=(volatile unsigned char*)d;for(size_t i=0;i<n;++i)a[i]=(unsigned char)v;return d;}
extern "C" int memcmp(const void*a,const void*b,size_t n){const unsigned char*x=(const unsigned char*)a,*y=(const unsigned char*)b;for(size_t i=0;i<n;++i)if(x[i]!=y[i])return x[i]<y[i]?-1:1;return 0;}
#define OSDeclareDefaultStructors(x)
#define OSDefineMetaClassAndStructors(x,y)
typedef int IOReturn;
typedef void *task_t;
typedef uint64_t mach_vm_address_t;
static task_t kernel_task=(void*)1;
class OSSymbol{};class IOWorkLoop{};
void operator delete(void*) noexcept {}
static unsigned registered,starts,allocations,prepare_count,complete_count;
static const int kIOReturnSuccess=0,kIOReturnUnsupported=-1,kIOReturnBadArgument=-2,kIOReturnNoMemory=-3,kIOReturnIOError=-4;
static const unsigned kIODirectionInOut=0,kIODirectionOut=1,kIODirectionIn=2;
class IOService {
 unsigned char host_test_only[0x80];
public:
 virtual ~IOService(){}
 virtual bool start(IOService*){++starts;return true;}
 virtual IOWorkLoop *getWorkLoop()const{return nullptr;}
 virtual IOReturn callPlatformFunction(const OSSymbol*,bool,void*,void*,void*,void*){return 0;}
 void setProperty(const char*,bool){}
 void registerService(){++registered;}
};
class IOMemoryDescriptor {
public:
 unsigned char local[8192]; unsigned char*bytes=nullptr;size_t length=0;bool used=false;
 size_t getLength(){return length;}
 IOReturn prepare(){++prepare_count;return 0;}IOReturn complete(){++complete_count;return 0;}
 size_t readBytes(uint64_t off,void*out,size_t n){if(off>length || n>length-off)return 0;memcpy(out,bytes+off,n);return n;}
 size_t writeBytes(uint64_t off,const void*in,size_t n){if(off>length || n>length-off)return 0;memcpy(bytes+off,in,n);return n;}
 void release(){used=false;}
 static IOMemoryDescriptor*withAddressRange(mach_vm_address_t,size_t,unsigned,task_t);
};
class IOBufferMemoryDescriptor:public IOMemoryDescriptor{public:static IOBufferMemoryDescriptor*withCapacity(size_t,unsigned);};
static IOBufferMemoryDescriptor pool[16];
static IOBufferMemoryDescriptor*allocate(size_t n){if(n>8192)return nullptr;for(unsigned i=0;i<16;++i)if(!pool[i].used){pool[i].used=true;pool[i].bytes=pool[i].local;pool[i].length=n;return pool+i;}return nullptr;}
IOBufferMemoryDescriptor*IOBufferMemoryDescriptor::withCapacity(size_t n,unsigned){return allocate(n);}
IOMemoryDescriptor*IOMemoryDescriptor::withAddressRange(mach_vm_address_t a,size_t n,unsigned,task_t){auto*p=allocate(n);if(p)p->bytes=(unsigned char*)(uintptr_t)a;return p;}
static unsigned char work_buffer[4096];
static void*IOMalloc(size_t n){if(n!=4096)return nullptr;++allocations;return work_buffer;}
static void IOFree(void*p,size_t){if(p==work_buffer && allocations)--allocations;}
static unsigned derived_key_scrubs;
static void cc_clear(size_t n,void*p){if(n==40 && ((uint32_t*)p)[0]==128)++derived_key_scrubs;memset(p,0,n);}
struct aes_encrypt_ctx {unsigned char key[32];unsigned bytes;};
typedef aes_encrypt_ctx aes_decrypt_ctx;
typedef int(*backend_t)(const unsigned char*,unsigned char*,const unsigned char*,unsigned,const unsigned char*,unsigned,int);
static backend_t backend;
static int aes_encrypt_key(const unsigned char*k,int n,aes_encrypt_ctx*c){if(n!=16 && n!=24 && n!=32)return -1;memcpy(c->key,k,n);c->bytes=n;return 0;}
static int aes_decrypt_key(const unsigned char*k,int n,aes_decrypt_ctx*c){return aes_encrypt_key(k,n,c);}
static int aes_encrypt_cbc(const unsigned char*in,const unsigned char*iv,unsigned blocks,unsigned char*out,aes_encrypt_ctx*c){return backend(in,out,iv,blocks*16,c->key,c->bytes,0);}
static int aes_decrypt_cbc(const unsigned char*in,const unsigned char*iv,unsigned blocks,unsigned char*out,aes_decrypt_ctx*c){return backend(in,out,iv,blocks*16,c->key,c->bytes,1);}
struct crypto_funcs {void*ccaes_cbc_encrypt;void*ccaes_cbc_decrypt;};
static crypto_funcs funcs={(void*)1,(void*)1};static crypto_funcs*g_crypto_funcs=&funcs;
// Explicit host registry doubles; the actual source still consumes its real
// /chosen/unique-chip-id path and never obtains a guessed production key here.
static uint64_t host_chip=0x1ffa9334, host_ticks;
static unsigned host_id_bytes=8, registry_references;
static bool host_chosen_present=true, host_id_present=true, host_id_is_data=true;
static const char *gIODTPlane="IODeviceTree";
class OSData {
public:
 unsigned getLength(){return host_id_bytes;}
 const void *getBytesNoCopy(){return &host_chip;}
};
static OSData host_id;
#define OSDynamicCast(type,object) (host_id_is_data?static_cast<type*>(object):nullptr)
class IORegistryEntry {
public:
 static IORegistryEntry *fromPath(const char *path,const char *plane);
 OSData *getProperty(const char *name){return host_id_present && !memcmp(name,"unique-chip-id",15)?&host_id:nullptr;}
 void release(){--registry_references;}
};
static IORegistryEntry host_chosen;
IORegistryEntry *IORegistryEntry::fromPath(const char *path,const char *plane){
 if(!host_chosen_present || plane!=gIODTPlane || memcmp(path,"/chosen",8))return nullptr;
 ++registry_references;return &host_chosen;
}
static uint64_t mach_absolute_time(){return ++host_ticks;}
#define SHA256_DIGEST_LENGTH 32
struct SHA256_CTX {unsigned char input[256];unsigned bytes;};
typedef int(*sha_backend_t)(const void*,unsigned,void*);
static sha_backend_t sha_backend;
static int SHA256_Init(SHA256_CTX *c){c->bytes=0;return 1;}
static int SHA256_Update(SHA256_CTX *c,const void*p,size_t n){if(c->bytes+n>sizeof(c->input))return 0;memcpy(c->input+c->bytes,p,n);c->bytes+=(unsigned)n;return 1;}
static int SHA256_Final(unsigned char*out,SHA256_CTX*c){return sha_backend(c->input,c->bytes,out);}
'''

SUFFIX = r'''
extern "C" int aes_test(backend_t callback,sha_backend_t sha,unsigned mode) {
 backend=callback;sha_backend=sha;registered=starts=allocations=prepare_count=complete_count=0;
 native_aes_kat_status=native_aes_interface_status=native_aes_registered=native_aes_completed=native_aes_unsupported_key=0;
 native_aes_last_unsupported_selector=native_aes_nonce_key_uses=native_aes_fairplay_key_uses=0;
 native_aes_bytes=native_aes_ticks=0;registry_references=derived_key_scrubs=0;
 host_chip=0x1ffa9334;host_id_bytes=8;host_chosen_present=host_id_present=host_id_is_data=true;
 for(unsigned i=0;i<16;++i)pool[i].used=false;
 g_crypto_funcs=mode==3?nullptr:&funcs;
 NativeAES provider;bool ok=provider.start(nullptr);
 if(mode==0){if(!ok || native_aes_kat_status!=1 || native_aes_interface_status!=1 || registered!=1 || native_aes_registered!=1 || native_aes_completed!=3 || native_aes_unsupported_key!=1)return 1;}
 else if(ok || registered || native_aes_registered || (mode!=3 && native_aes_kat_status!=2))return 2;
 if(allocations || prepare_count!=complete_count || registry_references)return 3;
 for(unsigned i=0;i<16;++i)if(pool[i].used)return 4;
 return 0;
}
extern "C" int aes_nonce_test(backend_t callback,sha_backend_t sha,unsigned mode) {
 backend=callback;sha_backend=sha;g_crypto_funcs=&funcs;
 registered=starts=allocations=prepare_count=complete_count=registry_references=derived_key_scrubs=0;
 native_aes_kat_status=native_aes_interface_status=native_aes_registered=native_aes_completed=native_aes_unsupported_key=0;
 native_aes_last_unsupported_selector=native_aes_nonce_key_uses=native_aes_fairplay_key_uses=0;
 native_aes_bytes=native_aes_ticks=0;host_ticks=0;
 host_chip=0x1ffa9334;host_id_bytes=8;host_chosen_present=host_id_present=host_id_is_data=true;
 for(unsigned i=0;i<16;++i)pool[i].used=false;
 if(mode==4)host_chosen_present=false;
 if(mode==5)host_id_present=false;
 if(mode==6)host_id_is_data=false;
 if(mode==7)host_id_bytes=7;
 if(mode==8)host_chip=0;
 if(mode==13)host_chip=0x1ffa9335;
 NativeAES provider;
 uint32_t selector=mode==1?0x899:0x8a4;
 if(mode==2)selector=2001;
 if(mode==3)selector=0x8a1;
 if(mode==14)selector=0x8a5;
 const bool capability=provider.isKeySupported(selector);
 const bool refused=mode>=2 && mode<=8 || mode==14 || mode==15;
 if(mode!=15 && capability==refused)return 10;
 IOBufferMemoryDescriptor *input=IOBufferMemoryDescriptor::withCapacity(64,kIODirectionInOut);
 IOBufferMemoryDescriptor *output=IOBufferMemoryDescriptor::withCapacity(64,kIODirectionInOut);
 if(!input || !output)return 11;
 unsigned char plain[32],cipher[32],roundtrip[32],ivcopy[16];
 for(unsigned i=0;i<32;++i)plain[i]=(unsigned char)(i+0x20);
 input->writeBytes(0,plain,32);memset(output->bytes,0xa5,64);
 IOAESKeyData key={128,{},selector};if(mode==15)key.bits=192;
 IOAESIV iv;for(unsigned i=0;i<16;++i)iv.bytes[i]=ivcopy[i]=(unsigned char)i;
 struct Completion{unsigned count;int status;} completion={};
 auto complete=[](void*p,int status){auto*c=static_cast<Completion*>(p);++c->count;c->status=status;};
 const uint64_t outputOffset=mode==11?63:0;
 IOReturn result=provider.performAES(input,output,32,&iv,IOAESEncrypt,&key,0,outputOffset,mode==10?complete:nullptr,&completion);
 if(refused){
  if(result!=kIOReturnUnsupported || native_aes_completed || native_aes_unsupported_key!=1 ||
     native_aes_last_unsupported_selector!=selector || native_aes_nonce_key_uses || native_aes_fairplay_key_uses ||
     memcmp(iv.bytes,ivcopy,16) || completion.count || allocations || prepare_count || derived_key_scrubs)return 12;
  for(unsigned i=0;i<64;++i)if(output->bytes[i]!=0xa5)return 13;
 }else if(mode==11 || mode==12){
  if(result!=(mode==11?kIOReturnBadArgument:kIOReturnIOError) || native_aes_completed || native_aes_bytes ||
     native_aes_unsupported_key || native_aes_nonce_key_uses!=1 || derived_key_scrubs!=1 ||
     memcmp(iv.bytes,ivcopy,16) || completion.count)return 14;
 }else{
  if(result || native_aes_completed!=1 || native_aes_bytes!=32 || native_aes_ticks!=1 ||
     native_aes_unsupported_key || derived_key_scrubs!=1 ||
     (selector==0x899?native_aes_fairplay_key_uses!=1:native_aes_nonce_key_uses!=1))return 15;
  output->readBytes(0,cipher,32);if(!memcmp(cipher,plain,32) || memcmp(iv.bytes,cipher+16,16))return 16;
  if(mode==10 && (completion.count!=1 || completion.status))return 17;
  IOAESIV decryptIV;for(unsigned i=0;i<16;++i)decryptIV.bytes[i]=(unsigned char)i;
  result=provider.performAES(cipher,roundtrip,kernel_task,32,&decryptIV,IOAESDecrypt,&key,nullptr,nullptr);
  if(result || memcmp(roundtrip,plain,32) || native_aes_completed!=2 || native_aes_bytes!=64 ||
     native_aes_ticks!=2 || derived_key_scrubs!=2 || memcmp(decryptIV.bytes,cipher+16,16))return 18;
 }
 input->release();output->release();
 if(allocations || prepare_count!=complete_count || registry_references)return 19;
 for(unsigned i=0;i<16;++i)if(pool[i].used)return 20;
 return 0;
}
'''


def archive_controls(builder, compiler, target, flags, zig):
    """Use real ARM64 objects, Darwin ar bytes and cctools-visible index rows."""
    refused = []
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        cpp, native = root / 'archive-provider.cpp', root / 'NativeAES.o'
        cpp.write_text('extern "C" int nio_archive_probe; int nio_archive_probe=1;\n')
        run([*compiler, *target, *flags, '-c', cpp, '-o', native])
        assembly, bindings = root / 'original-bindings.S', root / 'original-bindings.o'
        assembly.write_text('.globl _nio_archive_alias\n.set _nio_archive_alias, 0xfffffff0046dc038\n')
        run([*compiler, *target, '-c', assembly, '-o', bindings])
        ar = [str(zig), 'ar', '--format=darwin'] if zig else ['xcrun', 'ar']
        archive = root / 'libSoftwareAES.a'
        run([*ar, 'rcs', archive, native, bindings])
        expected = {'NativeAES.o': native.read_bytes(), 'original-bindings.o': bindings.read_bytes()}
        data = archive.read_bytes()
        actual = builder.verify_archive(data, expected)
        # Apple cctools contents.c prints every get_arobj member, including the
        # ranlib index; LLVM ar hides that entry. Replay both listing contracts.
        llvm_listing = '\n'.join(expected) + '\n'
        apple_listing = actual['symbol_index'] + '\n' + llvm_listing
        if set(llvm_listing.split()) != set(expected) or set(apple_listing.split()) == set(expected):
            raise AssertionError('R71 old ar-listing ambiguity was not reproduced')
        tool_listing = run([*ar, '-t', archive])
        if not set(expected) <= set(tool_listing.split()):
            raise AssertionError('Real archiver omitted production object names')
        def reject(label, blob, wanted=expected):
            try:
                builder.verify_archive(blob, wanted)
            except ValueError:
                refused.append(label)
            else:
                raise AssertionError('Invalid AES archive accepted: ' + label)
        def records(blob):
            rows, offset = [], 8
            while offset < len(blob):
                size = int(blob[offset + 48:offset + 58])
                end = offset + 60 + size + (size & 1)
                rows.append((offset, end))
                offset = end
            return rows
        rows = records(data)
        reject('truncated archive header', b'!<arch>\n' + b'x' * 12)
        reject('truncated archive payload', data[:-1])
        reject('duplicate object member', data + data[rows[1][0]:rows[1][1]])
        reject('missing compiled object', b'!<arch>\n' + b''.join(data[a:b] for a, b in rows[:-1]))
        altered = bytearray(data)
        where = actual['members']['NativeAES.o']['offset']
        field = altered[where:where + 16].decode().strip()
        payload = where + 60 + (int(field[3:]) if field.startswith('#1/') else 0)
        altered[payload + 8] ^= 1
        reject('altered provider object', bytes(altered))
        altered = bytearray(data)
        field = altered[8:24].decode().strip()
        index_start = 8 + 60 + (int(field[3:]) if field.startswith('#1/') else 0)
        width, code = (8, 'Q') if '_64' in actual['symbol_index'] else (4, 'I')
        struct.pack_into('<' + code, altered, index_start + width * 2, 7)
        reject('index points outside compiled objects', bytes(altered))
        altered = bytearray(data)
        altered[8 + 58] = 0
        reject('malformed index header', bytes(altered))
        reference = root / 'IOAESAccelerator.reference.o'
        reference.write_bytes(native.read_bytes())
        leaked = root / 'reference-leaked.a'
        run([*ar, 'rcs', leaked, native, bindings, reference])
        reject('actual reference object leaked', leaked.read_bytes())
        missing = root / 'missing.a'
        run([*ar, 'rcs', missing, native])
        reject('actual archiver missing bindings', missing.read_bytes())
        swapped = root / 'swapped.a'
        replacement = root / 'replacement/NativeAES.o'
        replacement.parent.mkdir()
        replacement.write_bytes(bindings.read_bytes())
        run([*ar, 'rcs', swapped, replacement, bindings])
        reject('same-name replacement object', swapped.read_bytes())
        # R103: llvm-objcopy's staged Mach-O can end between eight-byte
        # boundaries. Real Darwin ar counts newline padding in the member.
        # The object remains valid with this fixture's trailing zero bytes;
        # every byte, including those zeros, is part of the exact input.
        for padding in range(1, 8):
            staged = root / 'NativeLegacyDisplay.late.o'
            original = expected['NativeAES.o']
            residue = (-padding) % 8
            original += b'\0' * ((residue - len(original)) % 8)
            staged.write_bytes(original)
            padded = root / ('darwin-padding-%d.a' % padding)
            run([*ar, 'rcs', padded, staged])
            blob = padded.read_bytes()
            wanted = {staged.name: original}
            report = builder.verify_archive(blob, wanted)
            member = report['members'][staged.name]
            if (member['darwin_padding_bytes'] != padding or member['bytes'] != len(original) or
                    member['sha256'] != hashlib.sha256(original).hexdigest()):
                raise AssertionError('Real Darwin member padding evidence differs')
            where = member['offset']
            field = blob[where:where + 16].decode().strip()
            payload = where + 60 + (int(field[3:]) if field.startswith('#1/') else 0)
            tail = payload + len(original)
            for label, byte in (('zero', 0), ('non-newline', 0x41)):
                changed = bytearray(blob)
                changed[tail] = byte
                reject('R103 %s padding %d' % (label, padding), bytes(changed), wanted)
            changed = bytearray(blob)
            changed[payload + 8] ^= 1
            reject('R103 prefix mutation with padding %d' % padding, bytes(changed), wanted)
            # Adding another whole alignment unit must not be silently trimmed.
            changed = bytearray(blob)
            size = int(blob[where + 48:where + 58])
            changed[where + 48:where + 58] = str(size + 8).ljust(10).encode('ascii')
            changed.extend(b'\n' * 8)
            reject('R103 excessive padding %d' % padding, bytes(changed), wanted)
    return {'real_arm64_objects_and_darwin_archive': True,
            'apple_vs_llvm_listing_difference_reproduced': True,
            'compiled_members_byte_identical': True, 'index_checked_not_blanket_ignored': True,
            'real_darwin_padding_cases': 7,
            'refused': refused, 'runtime_verified': False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, default=Path(os.environ.get('NIO_AES_SOURCE', str(DEVICE.parents[1] / 'tmp/ios16-aes-qualification'))))
    parser.add_argument('--zig', type=Path)
    args = parser.parse_args()
    spec = importlib.util.spec_from_file_location('aes_builder', DEVICE / 'scripts/build-nio-aes.py')
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)
    source = args.source
    if run(['git', '-C', source, 'rev-parse', 'HEAD']).strip() != builder.SOURCE:
        raise ValueError('SoftwareAES test source is not pinned')
    for name, digest in (('NativeAES.cpp', builder.SOURCE_HASH), ('OriginalAESABI.h', builder.HEADER_HASH)):
        canonical = builder.read_pinned_source(source, name, digest)
        for checkout in (canonical, canonical.replace(b'\n', b'\r\n')):
            if builder.canonical_source(checkout, digest) != canonical:
                raise AssertionError('LF/CRLF checkout canonicalization changed source')
        for changed in (canonical + b' ', canonical.replace(b'\n', b'\r', 1)):
            try:
                builder.canonical_source(changed, digest)
            except ValueError:
                pass
            else:
                raise AssertionError('Actual source change accepted as checkout newline')
    # Include stripping is only for explicit host API doubles. All method bodies,
    # algorithms, callbacks, key refusals, KAT values and registration are exact.
    strip = lambda text: '\n'.join(line for line in text.splitlines() if not line.startswith(('#include ', '#pragma ')))
    code = PREFIX + strip((source / 'OriginalAESABI.h').read_text()) + '\n'
    code += builder.REFERENCE.split('OSDefineMetaClassAndStructors', 1)[1]
    code = code.replace('(IOAESAccelerator, IOCryptoAccelerator)\n', '', 1)
    code += strip((source / 'NativeAES.cpp').read_text()) + SUFFIX
    compiler = [str(args.zig), 'c++'] if args.zig else ['xcrun', '--sdk', 'iphoneos', 'clang++']
    target = ['-target', 'aarch64-ios'] if args.zig else ['-target', 'arm64-apple-ios17.0', '-isysroot', run(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path']).strip()]
    flags = ['-O2', '-ffreestanding', '-fno-builtin', '-fno-exceptions', '-fno-rtti', '-fno-stack-protector', '-fno-sanitize=all', '-std=c++17', '-Werror', '-DNATIVE_AES_DARWIN26=0']
    archive_report = archive_controls(builder, compiler, target, flags, args.zig)
    openssl = shutil.which('openssl')
    if not openssl:
        raise RuntimeError('OpenSSL required for real CBC known-answer controls')
    callback_type = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                                   ctypes.c_uint, ctypes.c_void_p, ctypes.c_uint, ctypes.c_int)
    with tempfile.TemporaryDirectory() as directory:
        directory = Path(directory)
        path, arm = directory / 'provider.cpp', directory / 'provider-arm64.o'
        path.write_text(code)
        run([*compiler, *target, *flags, '-c', path, '-o', arm])
        if arm.read_bytes()[:8] != bytes.fromhex('cffaedfe0c000001'):
            raise AssertionError('Actual provider test did not compile ARM64')
        if sys.platform == 'win32':
            path.write_text(code.replace('extern "C" int aes_test(', 'extern "C" __declspec(dllexport) int aes_test(').replace(
                'extern "C" int aes_nonce_test(', 'extern "C" __declspec(dllexport) int aes_nonce_test('))
            obj, library_path = directory / 'provider.obj', directory / 'provider.dll'
            run([*compiler, '-target', 'x86_64-windows-gnu', *flags, '-c', path, '-o', obj])
            run([str(args.zig), 'lld-link', '/dll', '/noentry', '/nodefaultlib', '/machine:x64', '/out:' + str(library_path), obj])
        else:
            library_path = directory / 'provider.dylib'
            run(['xcrun', '--sdk', 'macosx', 'clang++', '-isysroot', run(['xcrun', '--sdk', 'macosx', '--show-sdk-path']).strip(), *flags, '-dynamiclib', path, '-o', library_path])
        library = ctypes.CDLL(str(library_path))
        sha_type = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_uint, ctypes.c_void_p)
        errors, counts, nonce_controls = [], [], []
        def digest(inp, size, out):
            data = ctypes.string_at(inp, size)
            expected_label = (b'UniXNU software AES key 0x8a4\0', b'UniXNU software AES key 0x899\0')
            if not any(data.startswith(label) and len(data) == len(label) + 8 for label in expected_label):
                errors.append('Unexpected real KDF input/label/UID extent')
                return 0
            ctypes.memmove(out, hashlib.sha256(data).digest(), 32)
            return 1
        sha = sha_type(digest)
        library.aes_test.argtypes = [callback_type, sha_type, ctypes.c_uint]
        library.aes_test.restype = ctypes.c_int
        library.aes_nonce_test.argtypes = [callback_type, sha_type, ctypes.c_uint]
        library.aes_nonce_test.restype = ctypes.c_int
        for mode in range(4):
            calls = []
            def crypt(inp, out, iv, size, key, key_bytes, decrypt):
                calls.append(size)
                if mode == 2:
                    return -1
                try:
                    command = [openssl, 'enc', '-aes-' + str(key_bytes * 8) + '-cbc', '-nopad',
                               '-K', ctypes.string_at(key, key_bytes).hex(), '-iv', ctypes.string_at(iv, 16).hex()]
                    if decrypt:
                        command.append('-d')
                    result = subprocess.run(command, input=ctypes.string_at(inp, size), capture_output=True)
                    if result.returncode or len(result.stdout) != size:
                        raise ValueError(result.stderr.decode('utf-8', 'replace'))
                    data = result.stdout
                    if mode == 1:
                        data = bytes([data[0] ^ 1]) + data[1:]
                    ctypes.memmove(out, data, size)
                    return 0
                except Exception as exc:
                    errors.append(str(exc))
                    return -1
            callback = callback_type(crypt)
            value = library.aes_test(callback, sha, mode)
            if value or errors:
                raise AssertionError('Actual provider control failed mode=' + str(mode) + ' code=' + str(value) + ' errors=' + repr(errors))
            counts.append(len(calls))
        control_labels = ('nonce', 'fairplay-local', 'raw-hardware-refused', 'shared-gid-refused',
                          'chosen-missing', 'id-missing', 'id-wrong-type', 'id-short', 'id-zero',
                          'nonce-repeat', 'callback', 'invalid-offset-key-scrub', 'backend-error-key-scrub',
                          'other-device-domain', 'unknown-selector-refused', 'unsupported-width-refused')
        base_cipher = None
        for nonce_mode, label in enumerate(control_labels):
            calls, ciphertext = [], []
            def nonce_crypt(inp, out, iv, size, key, key_bytes, decrypt):
                calls.append(size)
                try:
                    selector = 0x899 if nonce_mode == 1 else 0x8a4
                    chip = 0x1ffa9335 if nonce_mode == 13 else 0x1ffa9334
                    name = b'UniXNU software AES key 0x899\0' if selector == 0x899 else b'UniXNU software AES key 0x8a4\0'
                    expected_key = hashlib.sha256(name + struct.pack('<Q', chip)).digest()[:16]
                    if key_bytes != 16 or ctypes.string_at(key, key_bytes) != expected_key:
                        raise AssertionError('Actual key is not the fixed official domain-separated software KDF')
                    if nonce_mode == 12:
                        return -1
                    command = [openssl, 'enc', '-aes-128-cbc', '-nopad', '-K', expected_key.hex(),
                               '-iv', ctypes.string_at(iv, 16).hex()]
                    if decrypt:
                        command.append('-d')
                    response = subprocess.run(command, input=ctypes.string_at(inp, size), capture_output=True)
                    if response.returncode or len(response.stdout) != size:
                        raise AssertionError(response.stderr.decode('utf-8', 'replace'))
                    if not decrypt:
                        ciphertext.append(response.stdout)
                    ctypes.memmove(out, response.stdout, size)
                    return 0
                except Exception as exc:
                    errors.append(str(exc))
                    return -1
            nonce_callback = callback_type(nonce_crypt)
            value = library.aes_nonce_test(nonce_callback, sha, nonce_mode)
            if value or errors:
                raise AssertionError('Real local-selector control failed ' + label + ': ' + str(value) + ' ' + repr(errors))
            if nonce_mode == 0:
                base_cipher = ciphertext[0]
            elif nonce_mode == 9 and ciphertext[0] != base_cipher:
                raise AssertionError('Same-device nonce key changed between requests')
            elif nonce_mode in (1, 13) and ciphertext[0] == base_cipher:
                raise AssertionError('Selector/device KDF domains are not separated')
            nonce_controls.append({'control': label, 'real_backend_calls': len(calls)})
        if sys.platform == 'win32':
            ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(library._handle))
    print(json.dumps({'actual_unchanged_source_compiled_arm64': True, 'real_openssl_CBC_backend': True,
                      'positive_NIST128_192_256_and_split_inplace_IV': True,
                      'actual_descriptor_raw_callbacks_and_hardware_selector_refusal': True,
                      'wrong_ciphertext_crypto_failure_missing_provider_block_register': True,
                      'balanced_host_descriptor_doubles': True, 'backend_calls_by_mode': counts,
                      'actual_fixed_git_blobs_checked': 2, 'LF_CRLF_checkout_modes': 4,
                      'real_source_changes_refused': 4, 'archive_controls': archive_report,
                      'official_local_software_selector_controls': nonce_controls,
                      'real_sha256_KDF_and_real_CBC': True,
                      'raw_Apple_hardware_keys_substituted': False,
                      'derived_key_scrub_all_exits_checked': True,
                      'darwin26_abi_enabled': False,
                      'kernel_abi_qualified': False, 'runtime_verified': False}, indent=2))


if __name__ == '__main__':
    main()
