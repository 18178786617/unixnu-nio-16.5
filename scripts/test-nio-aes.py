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
static void cc_clear(size_t n,void*p){memset(p,0,n);}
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
'''

SUFFIX = r'''
extern "C" int aes_test(backend_t callback,unsigned mode) {
 backend=callback;registered=starts=allocations=prepare_count=complete_count=0;
 native_aes_kat_status=native_aes_interface_status=native_aes_registered=native_aes_completed=native_aes_unsupported_key=0;
 for(unsigned i=0;i<16;++i)pool[i].used=false;
 g_crypto_funcs=mode==3?nullptr:&funcs;
 NativeAES provider;bool ok=provider.start(nullptr);
 if(mode==0){if(!ok || native_aes_kat_status!=1 || native_aes_interface_status!=1 || registered!=1 || native_aes_registered!=1 || native_aes_completed!=3 || native_aes_unsupported_key!=1)return 1;}
 else if(ok || registered || native_aes_registered || (mode!=3 && native_aes_kat_status!=2))return 2;
 if(allocations || prepare_count!=complete_count)return 3;
 for(unsigned i=0;i<16;++i)if(pool[i].used)return 4;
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
    return {'real_arm64_objects_and_darwin_archive': True,
            'apple_vs_llvm_listing_difference_reproduced': True,
            'compiled_members_byte_identical': True, 'index_checked_not_blanket_ignored': True,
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
    flags = ['-O2', '-ffreestanding', '-fno-builtin', '-fno-exceptions', '-fno-rtti', '-fno-stack-protector', '-fno-sanitize=all', '-std=c++17', '-Werror']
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
            path.write_text(code.replace('extern "C" int aes_test(', 'extern "C" __declspec(dllexport) int aes_test('))
            obj, library_path = directory / 'provider.obj', directory / 'provider.dll'
            run([*compiler, '-target', 'x86_64-windows-gnu', *flags, '-c', path, '-o', obj])
            run([str(args.zig), 'lld-link', '/dll', '/noentry', '/nodefaultlib', '/machine:x64', '/out:' + str(library_path), obj])
        else:
            library_path = directory / 'provider.dylib'
            run(['xcrun', '--sdk', 'macosx', 'clang++', '-isysroot', run(['xcrun', '--sdk', 'macosx', '--show-sdk-path']).strip(), *flags, '-dynamiclib', path, '-o', library_path])
        library = ctypes.CDLL(str(library_path))
        library.aes_test.argtypes = [callback_type, ctypes.c_uint]
        library.aes_test.restype = ctypes.c_int
        errors, counts = [], []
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
            value = library.aes_test(callback, mode)
            if value or errors:
                raise AssertionError('Actual provider control failed mode=' + str(mode) + ' code=' + str(value) + ' errors=' + repr(errors))
            counts.append(len(calls))
        if sys.platform == 'win32':
            ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(library._handle))
    print(json.dumps({'actual_unchanged_source_compiled_arm64': True, 'real_openssl_CBC_backend': True,
                      'positive_NIST128_192_256_and_split_inplace_IV': True,
                      'actual_descriptor_raw_callbacks_and_hardware_selector_refusal': True,
                      'wrong_ciphertext_crypto_failure_missing_provider_block_register': True,
                      'balanced_host_descriptor_doubles': True, 'backend_calls_by_mode': counts,
                      'actual_fixed_git_blobs_checked': 2, 'LF_CRLF_checkout_modes': 4,
                      'real_source_changes_refused': 4, 'archive_controls': archive_report,
                      'kernel_abi_qualified': False, 'runtime_verified': False}, indent=2))


if __name__ == '__main__':
    main()
