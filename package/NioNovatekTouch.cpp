// SPDX-License-Identifier: BSD-2-Clause-Patent
// NIO NT36672C physical transport, default-off and explicitly requested by USB.
// Board facts rechecked against firmware/official dtbo + vendor_boot (SE13,
// GPIO24/36..39/50), pinctrl-sm8250, and nova_0flash_mmi protocol registers.
// The official input guide's NT36532 THP/matrix decoder is NOT this sensor.
// GPIO SPI follows this board's payload/spi.c framing, not its old FIFO path.
#include <IOKit/IODeviceMemory.h>
#include <IOKit/IOLib.h>
#include <kern/thread.h>
#include <string.h>
#include "NioTouchFirmware.h"
#include "NioTouchSnapshot.h"

extern "C" {
volatile unsigned native_touch_stage;
volatile unsigned native_touch_stroke_count;
char native_touch_rows[4][120];
}

namespace nio_nvt {
struct Region {IOMemoryMap *map=nullptr;uintptr_t va=0;};
struct Session {
  Region spi,irq,reset;
  uint32_t savedCfg[6]={},savedOut[6]={};
  uint64_t halfTicks=0;
  bool configured=false;
};
static Session session;
static uint32_t requested,busy;
static volatile int result=-1;
static volatile uint32_t frames,validFrames,badFrames,contacts,edges,fwWritten,sramChecked;
static volatile uint32_t identReads,fwAlive,fwVersion,maxX,maxY,resetState;
static uint8_t ident[6],info[16],lastFrame[65],crcState[9];
static int lastX=-1,lastY=-1;
static volatile uint32_t polls;
// Explicit read-only A/B selector. Profile 0 keeps run883 vendor-sized reads;
// profile 1 reproduces local payload/spi.c bb_read's n+4 and 66-byte event read.
static uint32_t readProfile;
static uint8_t health[12],fwInfoNow[16],resetNow[5];
static volatile uint32_t healthSamples,profileFrames[2],profileValid[2];
static uint32_t snapshotLock;
static NioTouchSnapshot published;
static volatile uint32_t idleCandidates,snapshotDrops;
// Explicit vendor TEST_MODE_2 matrix capture. This is a mode-changing probe,
// not a physical contact source; the transport worker is the ONLY bus owner.
struct MatrixSnapshot {
  uint32_t generation,width,height,count,pipe,polls;
  int result,restore_result;
  uint8_t handshake,host,reset;
  int16_t values[16*36];
};
static MatrixSnapshot matrix;
static uint32_t matrixLock,matrixPending,matrixBusy,matrixRequests;
static volatile int matrixRequestStatus=-1;
// Try-lock copy avoids a formal C++ data race or a torn seqlock snapshot.
// No lock covers MMIO, allocation, sleeping, or HID dispatch.
static void publish(const uint8_t *frame,unsigned count) {
  NioTouchSnapshot next={};next.count=count;next.max_x=maxX;next.max_y=maxY;
  unsigned slot=0;
  for(unsigned i=0;i<10 && slot<count;++i) {
    const uint8_t *p=frame+6*i;unsigned id=p[0]>>3,state=p[0]&7;
    if(!id || id>10 || (state!=1 && state!=2))continue;
    next.contacts[slot++]={id,unsigned((p[1]<<4)|(p[3]>>4)),unsigned((p[2]<<4)|(p[3]&15))};
  }
  if(slot!=count)return;
  if(__atomic_exchange_n(&snapshotLock,1u,__ATOMIC_ACQUIRE)){snapshotDrops=snapshotDrops+1;return;}
  next.sequence=published.sequence+1;published=next;
  __atomic_store_n(&snapshotLock,0u,__ATOMIC_RELEASE);
}

static bool mapRegion(uint64_t phys,Region &out) {
  IODeviceMemory *mem=IODeviceMemory::withRange(phys,0x1000);
  if(!mem)return false;
  out.map=mem->map(kIOMapAnywhere|kIOMapInhibitCache);mem->release();
  out.va=out.map?static_cast<uintptr_t>(out.map->getVirtualAddress()):0;
  return out.va!=0;
}
static void releaseRegion(Region &r) {OSSafeReleaseNULL(r.map);r.va=0;}
static uintptr_t pinBase(unsigned pin) {
  if(pin>=36 && pin<=39)return session.spi.va+(pin-36)*0x1000;
  if(pin==24)return session.irq.va;
  if(pin==50)return session.reset.va;
  return 0;
}
static uint32_t readPin(unsigned pin,unsigned offset) {
  return *reinterpret_cast<volatile uint32_t *>(pinBase(pin)+offset);
}
static void writePin(unsigned pin,unsigned offset,uint32_t value) {
  *reinterpret_cast<volatile uint32_t *>(pinBase(pin)+offset)=value;
  __asm__ volatile("dsb sy":::"memory");
}
static uint64_t counter(void) {
  uint64_t n;__asm__ volatile("isb\n\tmrs %0, cntpct_el0":"=r"(n));return n;
}
static void half(void) {uint64_t start=counter();while(counter()-start<session.halfTicks){} }
static void level(unsigned pin,bool high) {
  writePin(pin,4,(readPin(pin,4)&~2u)|(high?2u:0u));
}
static void configure(unsigned pin,bool output,bool high) {
  uint32_t cfg=readPin(pin,0)&~((15u<<2)|(1u<<9));
  writePin(pin,0,cfg); // Set the output latch before enabling the driver.
  if(output)level(pin,high);
  writePin(pin,0,cfg|(output?(1u<<9):0u));
}
static uint8_t byte(uint8_t value) {
  uint8_t answer=0;
  for(unsigned b=0;b<8;++b) {
    level(37,(value&0x80)!=0);half();level(38,true);half();
    answer=uint8_t((answer<<1)|(readPin(36,4)&1u));level(38,false);value=uint8_t(value<<1);
  }
  return answer;
}
static int transfer(const uint8_t *tx,uint8_t *rx,size_t size) {
  if(!tx || !size || size>257)return -22;
  level(39,false);half();
  for(size_t i=0;i<size;++i){uint8_t v=byte(tx[i]);if(rx)rx[i]=v;}
  level(37,false);half();level(39,true);half();return 0;
}
static int page(uint32_t address) {
  uint8_t tx[]={0xff,uint8_t(address>>15),uint8_t(address>>7)};return transfer(tx,nullptr,sizeof(tx));
}
static int write(uint32_t address,const uint8_t *data,size_t size) {
  if(!data || !size || size>256)return -22;
  int rc=page(address);if(rc)return rc;
  uint8_t tx[257];tx[0]=uint8_t((address&0x7f)|0x80);memcpy(tx+1,data,size);
  return transfer(tx,nullptr,size+1);
}
static int writeByte(uint32_t address,uint8_t value){return write(address,&value,1);}
static int readWithMargin(uint32_t address,uint8_t *data,size_t size,unsigned margin) {
  if(!data || !size || size>66 || (margin!=2 && margin!=4))return -22;
  int rc=page(address);if(rc)return rc;
  uint8_t tx[70]={},rx[70]={};tx[0]=uint8_t(address&0x7f);
  rc=transfer(tx,rx,size+margin);if(!rc)memcpy(data,rx+2,size);return rc;
}
static int read(uint32_t address,uint8_t *data,size_t size) {
  return readWithMargin(address,data,size,2);
}
static uint32_t le32(const uint8_t *p){return uint32_t(p[0])|(uint32_t(p[1])<<8)|(uint32_t(p[2])<<16)|(uint32_t(p[3])<<24);}
static void stage(unsigned value,int rc) {
  result=rc;native_touch_stage=value;
  snprintf(native_touch_rows[0],sizeof(native_touch_rows[0]),"NIO NT36672C GPIO-SPI stage=%u rc=%d physical_events=%u",value,rc,unsigned(validFrames));
}
static bool firmwareInfo(void) {
  if(read(0x22d78,info,sizeof(info)))return false;
  const unsigned x=(unsigned(info[4])<<8)|info[5],y=(unsigned(info[6])<<8)|info[7];
  // A complementary pair alone (00/ff) is not proof of running firmware.
  if(unsigned(info[0])+info[1]!=255 || !info[2] || !info[3] || x<512 || x>8192 || y<512 || y>8192)return false;
  fwVersion=info[0];maxX=x;maxY=y;return true;
}
static bool identify(void) {
  uint8_t previous[6]={};
  for(unsigned i=0;i<2;++i) {
    if(read(0x3f004,ident,6))return false;
    identReads=identReads+1;
    if(ident[0]!=0x0c || ident[3]!=0x72 || ident[4]!=0x66 || ident[5]!=3)return false;
    if(i && memcmp(previous,ident,6))return false;
    memcpy(previous,ident,6);
  }
  return true;
}
static int regionWrite(uint32_t address,const uint8_t *data,size_t size) {
  for(size_t off=0;off<size;) {
    size_t n=size-off;if(n>256)n=256;
    int rc=write(address+uint32_t(off),data+off,n);if(rc)return rc;
    fwWritten=fwWritten+uint32_t(n);off+=n;
    IOSleep(1); // No long preemption-disabled firmware download.
  }
  return 0;
}
static bool verifyWindow(uint32_t address,const uint8_t *expected) {
  uint8_t actual[16]={};if(read(address,actual,sizeof(actual)))return false;
  if(memcmp(actual,expected,sizeof(actual)))return false;
  sramChecked=sramChecked+sizeof(actual);return true;
}
static int crcBank(uint32_t dest,uint32_t address,uint32_t length,uint32_t size,uint32_t golden,uint32_t crc) {
  uint8_t b[4];for(unsigned i=0;i<3;++i)b[i]=uint8_t(address>>(i*8));
  int rc=write(dest,b,3);if(rc)return rc;
  for(unsigned i=0;i<3;++i)b[i]=uint8_t(size>>(i*8));
  rc=write(length,b,3);if(rc)return rc;
  for(unsigned i=0;i<4;++i)b[i]=uint8_t(crc>>(i*8));return write(golden,b,4);
}
static void readCrc(void) {
  (void)read(0x3f133,crcState,1);(void)read(0x3f120,crcState+1,4);(void)read(0x3f124,crcState+5,4);
}
static int download(void) {
  static_assert(sizeof(nioTouchFirmware)==88308,"qualified NIO segmented firmware");
  const uint8_t *fw=nioTouchFirmware;
  const uint32_t ilm=le32(fw+8)+1,dlm=le32(fw+20)+1;
  if(ilm!=0x1167c || dlm!=0x4178 || le32(fw+4)!=0 || le32(fw+16)!=0x27140)return -8;
  stage(4,0);
  int rc=regionWrite(0x27040,fw,256);if(rc)return rc;
  rc=regionWrite(0,fw+256,ilm);if(rc)return rc;
  rc=regionWrite(0x27140,fw+256+ilm,dlm);if(rc)return rc;
  if(!verifyWindow(0,fw+256) || !verifyWindow(ilm-16,fw+256+ilm-16) ||
     !verifyWindow(0x27140,fw+256+ilm) || !verifyWindow(0x27140+dlm-16,fw+sizeof(nioTouchFirmware)-16))return -84;
  stage(5,0);
  rc=crcBank(0x3f128,0,0x3f118,ilm-1,0x3f100,le32(fw+24));if(rc)return rc;
  rc=crcBank(0x3f12c,0x27140,0x3f130,dlm-1,0x3f104,le32(fw+28));if(rc)return rc;
  uint8_t enabled=0;rc=read(0x3f30e,&enabled,1);if(rc)return rc;
  rc=writeByte(0x3f30e,uint8_t(enabled|0x80));if(rc)return rc;
  rc=writeByte(0x22d60,0);if(rc)return rc;
  rc=writeByte(0x22d50,0xae);if(rc)return rc;
  rc=writeByte(0x3f10d,1);if(rc)return rc;
  stage(6,0);IOSleep(5);
  for(unsigned i=0;i<50;++i) {
    uint8_t state[5]={};if(read(0x22d60,state,sizeof(state)))return -5;
    resetState=state[0];
    if(state[0]>=0xa1 && state[0]<=0xaf){readCrc();return firmwareInfo()?0:-8;}
    IOSleep(10);
  }
  readCrc();return -110;
}
// Motorola android-11-release-rrn /8035ab1 nt36xxx_ext_proc.c:
// clear status -> TEST_MODE_2(22) -> A0 handshake -> read fw geometry and
// RAW_PIPE[0/1] -> NORMAL_MODE(00) + HOST_READY(bb) ->20ms. This board's
// trim0c726603 selects NT36675_memory_map: RAW_PIPE0/1 both24000,16x36.
static int captureMatrix(MatrixSnapshot &out) {
  memset(&out,0,sizeof(out));out.result=-110;out.restore_result=-1;
  uint8_t state=0xff;int rc=0;
  for(unsigned i=0;i<20;++i) {
    rc=writeByte(0x22d51,0);if(rc)break;
    rc=read(0x22d51,&state,1);if(rc || !state)break;
    IOSleep(10);
  }
  if(!rc && state)rc=-110;
  if(!rc)rc=writeByte(0x22d50,0x22);
  if(!rc) {
    rc=-110;
    for(unsigned i=0;i<50;++i) {
      int r=read(0x22d51,&state,1);out.polls=i+1;out.handshake=state;
      if(r){rc=r;break;}
      if((state&0xf0)==0xa0){rc=0;break;}
      IOSleep(10);
    }
  }
  uint8_t fw[16]={};
  if(!rc)rc=read(0x22d78,fw,sizeof(fw));
  if(!rc && (unsigned(fw[0])+fw[1]!=255 || fw[2]!=16 || fw[3]!=36 ||
      ((unsigned(fw[4])<<8)|fw[5])!=1080 || ((unsigned(fw[6])<<8)|fw[7])!=2520))rc=-8;
  if(!rc) {
    out.width=fw[2];out.height=fw[3];out.pipe=state&1;
    uint8_t bytes[16*36*2]={};
    for(unsigned off=0;off<sizeof(bytes);) {
      unsigned size=unsigned(sizeof(bytes))-off;if(size>64)size=64;
      rc=read(0x24000+off,bytes+off,size);if(rc)break;off+=size;
    }
    if(!rc) {
      out.count=out.width*out.height;
      for(unsigned i=0;i<out.count;++i)out.values[i]=int16_t(unsigned(bytes[2*i])|(unsigned(bytes[2*i+1])<<8));
    }
  }
  out.result=rc;
  // Always restore, including timeout or unexpected geometry. Continue every
  // cleanup step even if an earlier write fails; expose each failure instead
  // of leaving the device in test mode or pretending normal input resumed.
  int restore=writeByte(0x22d50,0);
  int r=writeByte(0x22d51,0xbb);if(!restore && r)restore=r;
  IOSleep(20);
  r=read(0x22d50,&out.host,1);if(!restore && r)restore=r;
  r=read(0x22d60,&out.reset,1);if(!restore && r)restore=r;
  if(!restore && (out.host || out.reset<0xa1 || out.reset>0xaf))restore=-5;
  r=page(0x22d00);if(!restore && r)restore=r;
  out.restore_result=restore;return rc;
}
static bool serviceMatrix(void) {
  if(!__atomic_exchange_n(&matrixPending,0u,__ATOMIC_ACQ_REL))return false;
  MatrixSnapshot next={};(void)captureMatrix(next);
  if(next.restore_result){fwAlive=0;stage(8,next.restore_result);}
  if(!__atomic_exchange_n(&matrixLock,1u,__ATOMIC_ACQUIRE)) {
    next.generation=matrix.generation+1;matrix=next;
    __atomic_store_n(&matrixLock,0u,__ATOMIC_RELEASE);
  }
  __atomic_store_n(&matrixBusy,0u,__ATOMIC_RELEASE);return true;
}
// This read() strips the wire command/dummy, so the first record is at 6*i,
// not at 1+6*i (that vendor offset includes its retained command byte).
static int decode(const uint8_t *frame,size_t size,unsigned &count,int &x,int &y) {
  if(!frame || size!=65 || !maxX || !maxY)return -22;
  uint8_t sum=0;for(unsigned i=0;i<65;++i)sum=uint8_t(sum+frame[i]);if(sum)return -84;
  unsigned ids=0;count=0;x=y=-1;
  for(unsigned i=0;i<10;++i) {
    const uint8_t *p=frame+6*i;unsigned id=p[0]>>3,state=p[0]&7;
    if(!id || id>10 || (state!=1 && state!=2))continue;
    const int px=(int(p[1])<<4)|(p[3]>>4),py=(int(p[2])<<4)|(p[3]&15);
    if((ids&(1u<<id)) || px>int(maxX) || py>int(maxY))return -22;
    ids|=1u<<id;if(!count){x=px;y=py;}++count;
  }
  return 0;
}
static void restore(void) {
  if(!session.configured)return;
  const unsigned pins[]={36,37,38,39,24,50};
  for(unsigned i=0;i<6;++i){writePin(pins[i],4,session.savedOut[i]);writePin(pins[i],0,session.savedCfg[i]);}
  session.configured=false;
}
static int prepare(void) {
  // Each explicit mapping is bounded to this board's measured SOUTH GPIOs.
  IODeviceMemory *mem=IODeviceMemory::withRange(0x0f524000,0x4000);
  if(!mem)return -12;
  session.spi.map=mem->map(kIOMapAnywhere|kIOMapInhibitCache);mem->release();
  session.spi.va=session.spi.map?static_cast<uintptr_t>(session.spi.map->getVirtualAddress()):0;
  if(!session.spi.va || !mapRegion(0x0f518000,session.irq) || !mapRegion(0x0f532000,session.reset))return -12;
  uint64_t frequency=0;__asm__ volatile("mrs %0, cntfrq_el0":"=r"(frequency));
  if(!frequency || frequency>1000000000)return -22;
  session.halfTicks=(frequency+499999)/500000;
  const unsigned pins[]={36,37,38,39,24,50};
  for(unsigned i=0;i<6;++i){session.savedCfg[i]=readPin(pins[i],0);session.savedOut[i]=readPin(pins[i],4);}
  session.configured=true;
  configure(36,false,false);configure(37,true,false);configure(38,true,false);configure(39,true,true);
  configure(24,false,false);configure(50,true,true);
  stage(2,0);
  // Preserve a previously running MCU when its measured geometry is credible.
  if(firmwareInfo() && identify()){fwAlive=1;return 0;}
  level(50,false);IOSleep(5);level(50,true);IOSleep(20);
  int rc=writeByte(0x7fff80,0x5a);if(rc)return rc;IOSleep(1);
  rc=writeByte(0x3f0fe,0x69);if(rc)return rc;IOSleep(35);
  rc=writeByte(0x3f310,0);if(rc)return rc;
  stage(3,0);if(!identify())return -19;
  rc=download();if(!rc)fwAlive=1;return rc;
}
static void worker(void *,wait_result_t) {
  stage(1,0);int rc=prepare();
  if(rc) {
    stage(native_touch_stage,rc);restore();releaseRegion(session.spi);releaseRegion(session.irq);releaseRegion(session.reset);
    __atomic_store_n(&busy,0u,__ATOMIC_RELEASE);thread_terminate(current_thread());return;
  }
  stage(7,0);unsigned previous=readPin(24,4)&1u;
  for(;;) {
    if(serviceMatrix()){IOSleep(10);continue;}
    if(!fwAlive){IOSleep(100);continue;} // A failed normal-mode restore blocks contact publication.
    unsigned levelNow=readPin(24,4)&1u;if(levelNow!=previous){edges=edges+1;previous=levelNow;}
    polls=polls+1;
    // A bounded poll is only the bring-up observation path. No fake contacts,
    // synthetic firmware frames or unconditional readiness reports are emitted.
    if(!levelNow || polls%10==0) {
      unsigned profile=__atomic_load_n(&readProfile,__ATOMIC_ACQUIRE);
      uint8_t frame[66]={};int r=readWithMargin(0x22d00,frame,profile?66:65,profile?4:2);frames=frames+1;
      profileFrames[profile]=profileFrames[profile]+1;
      unsigned count=0;int x=-1,y=-1;
      if(!r)r=decode(frame,65,count,x,y);
      memcpy(lastFrame,frame,sizeof(lastFrame));
      if(!r){validFrames=validFrames+1;profileValid[profile]=profileValid[profile]+1;if(!contacts && count)native_touch_stroke_count=native_touch_stroke_count+1;contacts=count;lastX=x;lastY=y;publish(frame,count);}
      else {
        badFrames=badFrames+1;
        // On the local payload this sentinel is observed while idle. It is
        // classified only, never fabricated into a valid contact or tip-up.
        bool any=false;for(unsigned i=0;i<10;++i){unsigned id=frame[6*i]>>3,state=frame[6*i]&7;any|=id && id<=10 && (state==1 || state==2);}
        if(frame[0]==0xff && !any)idleCandidates=idleCandidates+1;
      }
      snprintf(native_touch_rows[1],sizeof(native_touch_rows[1]),"frame=%u valid=%u bad=%u contacts=%u xy=%d,%d irq=%u edges=%u",unsigned(frames),unsigned(validFrames),unsigned(badFrames),unsigned(contacts),lastX,lastY,levelNow,unsigned(edges));
    }
    if(polls%100==0) {
      // Current firmware state, not the one-time boot-ready sample. Only the
      // transport worker accesses the bus; USB never changes a sticky page.
      (void)readWithMargin(0x22d50,health,12,4);
      (void)readWithMargin(0x22d60,resetNow,5,4);
      (void)readWithMargin(0x22d78,fwInfoNow,16,4);healthSamples=healthSamples+1;
    }
    IOSleep(10);
  }
}
}

extern "C" void nio_nvt_matrix_report(char *out,size_t capacity,bool request) {
  using namespace nio_nvt;if(!out || !capacity)return;
  if(request) {
    if(!fwAlive || native_touch_stage!=7)matrixRequestStatus=-11;
    else if(__atomic_exchange_n(&matrixBusy,1u,__ATOMIC_ACQ_REL))matrixRequestStatus=-16;
    else if(matrixRequests>=4){matrixRequestStatus=-28;__atomic_store_n(&matrixBusy,0u,__ATOMIC_RELEASE);}
    else {++matrixRequests;matrixRequestStatus=0;__atomic_store_n(&matrixPending,1u,__ATOMIC_RELEASE);}
  }
  MatrixSnapshot snap={};
  if(__atomic_exchange_n(&matrixLock,1u,__ATOMIC_ACQUIRE)){snprintf(out,capacity,"NVTMATRIX snapshot-busy\n");return;}
  snap=matrix;__atomic_store_n(&matrixLock,0u,__ATOMIC_RELEASE);
  if(!snap.generation){snap.result=-11;snap.restore_result=-11;}
  int n=snprintf(out,capacity,"NVTMATRIX source=vendor-test-mode-not-contacts request_rc=%d requests=%u busy=%u pending=%u generation=%u result=%d restore=%d geometry=%ux%u count=%u pipe=%u polls=%u handshake=%02x host=%02x reset=%02x contacts_published=0\n",
      int(matrixRequestStatus),matrixRequests,__atomic_load_n(&matrixBusy,__ATOMIC_ACQUIRE),__atomic_load_n(&matrixPending,__ATOMIC_ACQUIRE),
      snap.generation,snap.result,snap.restore_result,snap.width,snap.height,snap.count,snap.pipe,snap.polls,snap.handshake,snap.host,snap.reset);
  if(n<=0 || size_t(n)>=capacity || snap.result || snap.count!=16*36)return;
  size_t used=size_t(n);
  for(unsigned y=0;y<snap.height;++y) {
    n=snprintf(out+used,capacity-used,"ROW%02u",y);if(n<=0 || size_t(n)>=capacity-used)return;used+=size_t(n);
    for(unsigned x=0;x<snap.width;++x) {
      n=snprintf(out+used,capacity-used," %d",int(snap.values[y*snap.width+x]));
      if(n<=0 || size_t(n)>=capacity-used)return;used+=size_t(n);
    }
    n=snprintf(out+used,capacity-used,"\n");if(n<=0 || size_t(n)>=capacity-used)return;used+=size_t(n);
  }
}
extern "C" int nio_nvt_copy_touch(NioTouchSnapshot *out) {
  using namespace nio_nvt;if(!out)return -22;
  if(__atomic_exchange_n(&snapshotLock,1u,__ATOMIC_ACQUIRE))return -16;
  *out=published;__atomic_store_n(&snapshotLock,0u,__ATOMIC_RELEASE);
  return out->sequence?0:-11;
}
extern "C" void nio_nvt_select_read_profile(unsigned profile) {
  if(profile<=1)__atomic_store_n(&nio_nvt::readProfile,profile,__ATOMIC_RELEASE);
}
extern "C" void nio_nvt_report(char *out,size_t capacity,bool start) {
  using namespace nio_nvt;if(!out || !capacity)return;
  if(start && !__atomic_exchange_n(&requested,1u,__ATOMIC_ACQ_REL)) {
    __atomic_store_n(&busy,1u,__ATOMIC_RELEASE);thread_t thread=nullptr;
    kern_return_t rc=kernel_thread_start(worker,nullptr,&thread);
    if(!rc)thread_deallocate(thread);else {result=rc;__atomic_store_n(&busy,0u,__ATOMIC_RELEASE);}
  }
  snprintf(out,capacity,"NVTPHYS requested=%u busy=%u stage=%u rc=%d id_reads=%u id=%02x%02x%02x%02x%02x%02x fw_alive=%u fw=%u geometry=%ux%u reset=%x downloaded=%u sram_verified=%u polls=%u frames=%u valid=%u bad=%u contacts=%u xy=%d,%d edges=%u crc=%02x/%08x/%08x physical_hid=separate-status snapshot=bounded-nonatomic\nRAW %02x%02x%02x%02x%02x%02x%02x%02x %02x%02x%02x%02x%02x%02x%02x%02x checksum=%02x\n",
      __atomic_load_n(&requested,__ATOMIC_ACQUIRE),__atomic_load_n(&busy,__ATOMIC_ACQUIRE),native_touch_stage,int(result),unsigned(identReads),ident[0],ident[1],ident[2],ident[3],ident[4],ident[5],unsigned(fwAlive),unsigned(fwVersion),unsigned(maxX),unsigned(maxY),unsigned(resetState),unsigned(fwWritten),unsigned(sramChecked),unsigned(polls),unsigned(frames),unsigned(validFrames),unsigned(badFrames),unsigned(contacts),lastX,lastY,unsigned(edges),crcState[0],le32(crcState+1),le32(crcState+5),
      lastFrame[0],lastFrame[1],lastFrame[2],lastFrame[3],lastFrame[4],lastFrame[5],lastFrame[6],lastFrame[7],lastFrame[8],lastFrame[9],lastFrame[10],lastFrame[11],lastFrame[12],lastFrame[13],lastFrame[14],lastFrame[15],lastFrame[64]);
  size_t used=strlen(out);
  if(used<capacity)snprintf(out+used,capacity-used,"READPROFILE selected=%u vendor_frames=%u vendor_valid=%u local_frames=%u local_valid=%u idle_candidates=%u snapshot_drops=%u health_samples=%u host=%02x handshake=%02x current_reset=%02x%02x%02x%02x%02x fwinfo=%02x%02x%02x%02x%02x%02x%02x%02x\n",
      __atomic_load_n(&readProfile,__ATOMIC_ACQUIRE),unsigned(profileFrames[0]),unsigned(profileValid[0]),unsigned(profileFrames[1]),unsigned(profileValid[1]),unsigned(idleCandidates),unsigned(snapshotDrops),unsigned(healthSamples),health[0],health[1],resetNow[0],resetNow[1],resetNow[2],resetNow[3],resetNow[4],fwInfoNow[0],fwInfoNow[1],fwInfoNow[2],fwInfoNow[3],fwInfoNow[4],fwInfoNow[5],fwInfoNow[6],fwInfoNow[7]);
}
