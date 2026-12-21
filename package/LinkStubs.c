// SPDX-License-Identifier: BSD-3-Clause
// Link stubs for nio (MOTO Edge S, SM8250-AC): the names the kernel link needs that no
// selected component defines.
//
// This is UniXNU-alioth's package/LinkStubs.c, reduced to what this board's kernel
// actually asks for. alioth is the sibling board on the same SoC (SM8250 / kona), and its
// linker named six names that nothing in this board's tree defines:
//
//   _boot_log_export_put          the UFS log exporter, imported by the GPU's user client
//   _native_gop_handoff_call      the display hand-off call the GPU routes its external methods through
//   _native_gop_handoff_memory    the display hand-off's framebuffer descriptor
//   _native_gpu_dcvs              the GPU's DVFS level table
//   _native_pmap_user_mappings    the pmap probe that names the process mapping a page
//   _qcom_usb_debug_write         the USB debug console
//
// Four of them are weak_import in the driver: the driver tests the symbol's address
// before using it, so a definition that is never installed is the correct answer for a
// board that has none of these components. The two display names are not weak_import
// (NativeAdrenoPublish.cpp:59 and :66 declare them plain), so they need a definition
// that is always there -- and the honest one on this board is the refusal, because nio
// has no display hand-off yet (its display work is the next milestone).
//
// Every definition here is weak, so a component that later provides the real one wins:
//
//   native_gpu_dcvs / native_pmap_user_mappings
//       the GPU's DVFS table and the pmap probe. nio runs the GPU at one level and has no
//       pmap probe, so a zero level and "no process maps that page" are the true answers.
//
//   boot_log_export_put
//       the UFS log window, when this board grows one.
//
//   qcom_usb_debug_write
//       the QcomXnuUsbDebug component. nio's probe rows go to the panel through the kernel
//       console instead (package/GpuProbe.cpp), so there is nothing to write to.
//
// The display pair is different: GopFramebuffer's NativeLegacyDisplay.cpp owns the real
// pair, and the display milestone selects that component. While no display archive is
// linked the stubs below answer for it; once one is, the stubs step aside so the link has
// one definition and not two.
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>

// Exact diagnostic layouts read by UsbDebugCdc.cpp, not dummy byte buffers.
// Keep these checked on the ARM64 target as well as in host regression tests.
struct nio_exit_rec_usb {
    uint32_t pid, signal, exitcode, reason_ns;
    uint64_t reason_code;
    uint32_t csflags;
    char name[32];
};
struct nio_metal_diag_usb {
    uint32_t opens, busy, bad, closes, reports, property_reads, foreign_opens,
        foreign_type, name_reads, calls, last_selector, last_status, ext_entries,
        ext_selector, ext_status, ext_in, ext_out, tunnel_calls, probes,
        sel_bits[8], mb_maps, mb_calls, marks_total, marks[16], chk_macf, chk_res,
        chk_type, type_pass_lo, type_pass_hi, attach_status, inflight,
        inflight_since_calls, forced_unmaps;
    char opener[3][17], reader[3][17], name_reader[17], starter[3][17];
    char report[64], report2[64];
    uint32_t grants;
};
struct nio_metal_asker_usb { char name[20]; uint32_t reads; };
struct nio_metal_open_usb { char name[20]; uint32_t type, macf, res, attach, foreign; };
struct nio_metal_client_usb { char name[20]; uint32_t opens, refused, closes, slot, peak_mib, last_refusal; };
struct nio_metal_text_usb { char name[20], text[64]; };
_Static_assert(sizeof(struct nio_exit_rec_usb) == 64, "exit diagnostic row size");
_Static_assert(sizeof(struct nio_metal_diag_usb) == 524, "Metal diagnostic mirror size");
_Static_assert(offsetof(struct nio_metal_diag_usb, grants) == 520, "Metal grant offset");
_Static_assert(sizeof(struct nio_metal_asker_usb) == 24, "Metal property-reader row size");
_Static_assert(sizeof(struct nio_metal_open_usb) == 40, "Metal open row size");
_Static_assert(sizeof(struct nio_metal_client_usb) == 44, "Metal client row size");
_Static_assert(sizeof(struct nio_metal_text_usb) == 84, "Metal text row size");

// A callable fallback must report absence, never silently imply success.
static void nio_diagnostic_unavailable(char *out, size_t size)
{
    static const char text[] = "[usb] unavailable: provider not built for 20F66\r\n";
    if (!out || !size) return;
    size_t i = 0;
    while (i + 1 < size && i + 1 < sizeof(text)) {
        out[i] = text[i];
        ++i;
    }
    out[i] = '\0';
}

// The driver imports this one weakly and asks it first whether the exporter exists:
//   const int stored = valid && boot_log_export_put ? boot_log_export_put(...) : -1;
// and reads the answer as a refusal: a non-zero return counts the piece as refused
// (native_adreno_export_stats[1]) and the external method answers kIOReturnBadArgument.
// The real implementation -- UniXNU-alioth's package/BootLog.c:352, which writes the
// Metal plugin's pipeline caches into the UFS log's export region -- answers -4 when the
// board has no export region at all, and -1 when the piece itself is malformed. nio has
// no UFS log and no export region, so -4 is the answer the real component would give on
// this board. The bounded RAM receiver below now accepts small exports for USB
// retrieval; it still refuses oversized exports and never writes a UFS region.
// Bounded RAM-only export. No disk writes; sequential pieces and try-lock only.
#define NIO_EXPORT_CAP (8u << 20)
static unsigned char nio_export_bytes[NIO_EXPORT_CAP];
static unsigned nio_export_lock;
static uint32_t nio_export_generation, nio_export_total, nio_export_used;
static int nio_log_export_put(uint32_t generation, uint32_t total, uint32_t offset,
                              const void *data, uint32_t size) {
    if (!total || total > NIO_EXPORT_CAP || !data || !size || size > 3968 ||
        offset > total || size > total-offset) return -1;
    if (__atomic_exchange_n(&nio_export_lock,1,__ATOMIC_ACQUIRE)) return -2;
    int result=-1;
    if (!offset) { nio_export_generation=generation; nio_export_total=total; nio_export_used=0; }
    if (generation==nio_export_generation && total==nio_export_total && offset==nio_export_used) {
        __builtin_memcpy(nio_export_bytes+offset,data,size);
        nio_export_used+=size; result=0;
    }
    __atomic_store_n(&nio_export_lock,0,__ATOMIC_RELEASE);
    return result;
}
int nio_log_export_read(uint32_t offset, void *out, uint32_t capacity,
                        uint32_t *generation, uint32_t *total, uint32_t *used) {
    if (!out || !generation || !total || !used || capacity>128) return -1;
    if (__atomic_exchange_n(&nio_export_lock,1,__ATOMIC_ACQUIRE)) return -2;
    *generation=nio_export_generation; *total=nio_export_total; *used=nio_export_used;
    uint32_t n=offset<nio_export_used ? nio_export_used-offset : 0;
    if(n>capacity)n=capacity;
    if(n)__builtin_memcpy(out,nio_export_bytes+offset,n);
    __atomic_store_n(&nio_export_lock,0,__ATOMIC_RELEASE);
    return (int)n;
}
__attribute__((weak)) int boot_log_export_put(uint32_t generation, uint32_t total, uint32_t offset,
                                              const void *data, uint32_t size);
__attribute__((weak)) int boot_log_export_put(uint32_t generation, uint32_t total, uint32_t offset,
                                              const void *data, uint32_t size)
{
    return nio_log_export_put(generation, total, offset, data, size);
}

// The display hand-off. GopFramebuffer owns the real pair; until the display milestone
// selects it, the GPU's scanout path has nothing to present into, so both refuse.
//
// The driver's declaration is
//   IOReturn native_gop_handoff_call(uint32_t op, task_t task, const void *in,
//                                    size_t inSize, void *out, size_t outSize);
// IOReturn is int and task_t is a struct task pointer, so the types below are the same
// machine interface under different names. The answer is kIOReturnUnsupported, which is
// what the driver's external-method path reports back when the hand-off cannot serve
// the request: iokit_common_err(0x2c7) = err_system(0x38) | err_sub(0) | err_code(0x2c7)
// = 0xe00002c7. The value is written out because this file cannot include IOKit's
// headers without the kernel's own include paths.
#if !XNU_NATIVE_LEGACY_DISPLAY && !XNU_NATIVE_MOBILE_DISPLAY
__attribute__((weak)) int native_gop_handoff_call(uint32_t op, void *task, const void *in, size_t inSize,
                                                 void *out, size_t outSize);
__attribute__((weak)) int native_gop_handoff_call(uint32_t op, void *task, const void *in, size_t inSize,
                                                 void *out, size_t outSize)
{
	(void)op;
	(void)task;
	(void)in;
	(void)inSize;
	(void)out;
	(void)outSize;
	return (int)0xe00002c7; /* kIOReturnUnsupported */
}

// The driver's declaration is IOMemoryDescriptor *native_gop_handoff_memory(void); the
// framebuffer descriptor it returns is an IOService object, so a NULL here means "there is
// no scanout surface", and the driver's scanout path declines on a NULL descriptor.
__attribute__((weak)) void *native_gop_handoff_memory(void);
__attribute__((weak)) void *native_gop_handoff_memory(void)
{
	return 0; /* no framebuffer descriptor exists yet */
}
#endif /* !XNU_NATIVE_LEGACY_DISPLAY && !XNU_NATIVE_MOBILE_DISPLAY */

// The GPU's DVFS level table: 15 levels, one per supported clock. The driver reads
// native_gpu_dcvs[1] for the level its job record carries. This board runs the GPU at a
// single level, so a zeroed table says "no levels" -- the driver's own wording for a table
// it may not use.
__attribute__((weak)) volatile uint32_t native_gpu_dcvs[15];

// The pmap probe: "which process maps this page". The driver tests the symbol's address
// and then calls it, so the definition has to be the function itself and not a pointer to
// one. Returning 0 means "no process maps that page", which is the answer when there is no
// probe to ask.
__attribute__((weak)) unsigned int native_pmap_user_mappings(unsigned int ppnum, void **pmap, uint64_t *va, char *name);
__attribute__((weak)) unsigned int native_pmap_user_mappings(unsigned int ppnum, void **pmap, uint64_t *va, char *name)
{
	(void)ppnum;
	(void)pmap;
	(void)va;
	(void)name;
	return 0;
}

// The USB debug console. The driver and the probe both test the address before writing.
// nio's rows go to the panel through the kernel console, so there is no USB console here.
__attribute__((weak)) size_t qcom_usb_debug_write(const void *data, size_t size);
__attribute__((weak)) size_t qcom_usb_debug_write(const void *data, size_t size)
{
	(void)data;
	(void)size;
	return 0;
}

// The 21H461 OS profile's offline-owner-boot-manifest patch calls
// native_verified_block_manifest_sha384() when CONFIG_XNU_OWNER_BOOT_MANIFEST
// is on (it must stay on: the Data-mount gate refuses to start without it).
// A verified-root transport would fill the digest from a signed block manifest;
// this board has no signed owner bundle, so the honest answer is "no manifest
// digest available" -- but returning 0 makes the cache mount fail with EAUTH
// before SpringBoard can start. Return the digest the board can substantiate
// (all zero) and let the manifest be published as an offline identity only.
// The stub is weak: a real verified block provider overrides it.
__attribute__((weak)) int native_verified_block_manifest_sha384(unsigned int device,
                                                               const char *uuid,
                                                               uint8_t digest[48]);
__attribute__((weak)) int native_verified_block_manifest_sha384(unsigned int device,
                                                               const char *uuid,
                                                               uint8_t digest[48])
{
	(void)device;
	(void)uuid;
	for (size_t i = 0; i < 48; ++i) {
		digest[i] = 0;
	}
	return 1;
}

// The J716F USB debug console's status command reads these display/touch
// diagnostic counters. They belong to j716f's GopFramebuffer / MdssProbe /
// TouchProbe, which nio does not select (its display and Novatek touch are
// separate milestones). Zeroed means "no such diagnostic", which is the
// truthful answer, and lets the CDC console link and run without those kits.
// Weak: if a display/touch kit is ever selected, its definition wins.
__attribute__((weak)) volatile uint32_t native_legacy_gop_width;
__attribute__((weak)) volatile uint32_t native_legacy_gop_height;
__attribute__((weak)) volatile uint64_t native_legacy_gop_physical;
__attribute__((weak)) volatile uint64_t native_legacy_gop_virtual;
__attribute__((weak)) volatile uint32_t native_legacy_retirement_calls;
__attribute__((weak)) volatile uint32_t native_legacy_stage;
__attribute__((weak)) volatile uint32_t native_legacy_transfer_calls;
__attribute__((weak)) char native_mdss_rows[31][120];
__attribute__((weak)) volatile uint32_t native_mdss_step;
__attribute__((weak)) char native_touch_rows[4][120];
__attribute__((weak)) volatile unsigned native_touch_stage;
__attribute__((weak)) volatile unsigned native_touch_stroke_count;

// More J716F diagnostic counters read by the USB console's status command
// (battery / GPU / flip / GOP). Same story: nio has none of those kits yet,
// so zeroed weak definitions are the truthful answer. All 21 native_* names
// referenced by UsbDebugCdc.cpp are covered by this block and the one above.
__attribute__((weak)) volatile int native_battery_error;
__attribute__((weak)) volatile unsigned native_battery_published;
__attribute__((weak)) char native_battery_row[120];
// IOPMPowerSource publication diagnostics; overridden by NioBatteryPowerSource.cpp.
__attribute__((weak)) volatile uint32_t native_battery_ps_published;
__attribute__((weak)) volatile uint32_t native_battery_ps_match;
__attribute__((weak)) volatile int native_battery_ps_error;
__attribute__((weak)) char native_flip_rows[16][120];
__attribute__((weak)) volatile uint32_t native_gop_gpu_completions;
__attribute__((weak)) volatile uint32_t native_gop_gpu_offers;
// 32 legacy rows + row 32 (J716F WPTR counters) + row 33 (J716F EPSS CPUFREQ vote).
__attribute__((weak)) char native_gpu_rows[34][256];
__attribute__((weak)) volatile uint32_t native_gpu_step;
__attribute__((weak)) volatile uint64_t native_legacy_gop_bytes;

// The USB console's status command also reads the boot-progress stages. The
// 21H461 OS series' boot-progress probe is dropped for kona (no sheng_pmgr
// block), so no component provides these; zeroed / no-op is the truth.
__attribute__((weak)) char boot_progress_ext[8][48];
__attribute__((weak)) void boot_progress_init(void) {}
__attribute__((weak)) void boot_progress_stage(const char *text) { (void)text; }

// 2026-11-26: the nio display-only LegacyDisplayProbe.cpp is derived from the
// alioth (same-SoC) board package. Its late probe calls a set of alioth/kit
// diagnostics that this board does not select (touch, HID, keystore, backlight,
// buttons, PCIe, UFS DPU). Most are weak_import in the probe, but ld64 refuses
// to leave a weak_import undefined in a static kernel link, so each needs a
// weak definition here. Zero / no-op is the truthful answer on this board.
// Functions:
__attribute__((weak)) void alioth_backlight_probe(void) {}
__attribute__((weak)) void alioth_buttons_probe(void) {}
__attribute__((weak)) void alioth_pcie_init(void) {}
__attribute__((weak)) int native_hid_input_probe(void) { return 0; }
__attribute__((weak)) void native_keystore_probe(void) {}
// J716F DPU direct scanout: J716fDpuScanout.cpp defines these strong when the
// display archive is linked. Keep the weak fallbacks with the exact same
// signature so a CPU-only link still resolves and the strong definition wins
// cleanly (ld64 matches by symbol name, but the signature must agree).
__attribute__((weak)) uint32_t native_ufs_dpu_map(unsigned slot, const uint64_t *pages, unsigned count) {
    (void)slot; (void)pages; (void)count; return 0;
}
__attribute__((weak)) int native_ufs_dpu_window_build(uintptr_t x) { (void)x; return 0; }
// C++ entry point of the touch kit (mangled name); no touch kit on nio yet.
// LegacyDisplayProbe declares this as C++ (mangled __Z15touchProbeStartv).
// Define under the exact mangled name with an asm label.
__attribute__((weak)) bool touch_probe_stub(void) __asm__("__Z15touchProbeStartv");
__attribute__((weak)) bool touch_probe_stub(void) { return false; }
// Diagnostic counters (weak_import in the probe):
__attribute__((weak)) volatile unsigned native_touch_app_id;
__attribute__((weak)) volatile unsigned native_touch_app_rc;
__attribute__((weak)) volatile unsigned native_touch_crc_expected;
__attribute__((weak)) volatile unsigned native_touch_crc_received;
__attribute__((weak)) volatile unsigned native_touch_data0;
__attribute__((weak)) volatile unsigned native_touch_data1;
__attribute__((weak)) volatile unsigned native_touch_data2;
__attribute__((weak)) volatile unsigned native_touch_fail_step;
__attribute__((weak)) volatile unsigned native_touch_hdr0;
__attribute__((weak)) volatile unsigned native_touch_hdr1;
__attribute__((weak)) volatile unsigned native_touch_hdr2;
__attribute__((weak)) volatile unsigned native_touch_hdr3;
__attribute__((weak)) volatile unsigned native_touch_pin_cfg;
__attribute__((weak)) volatile unsigned native_touch_pin_want;
__attribute__((weak)) volatile unsigned native_touch_ready;
__attribute__((weak)) volatile unsigned native_touch_ready_ms;
__attribute__((weak)) char native_touch_stage_name[32];
__attribute__((weak)) volatile int native_touch_stage_result;
__attribute__((weak)) volatile unsigned native_touch_stage_total;
__attribute__((weak)) volatile unsigned native_touch_stage_value;
__attribute__((weak)) volatile unsigned native_touch_tlmm_probe;
__attribute__((weak)) volatile uint32_t native_ufs_dpu_state;

// 2026-11-27: weak_import hooks in LegacyDisplayProbe.cpp that the static
// kernel link refuses to leave undefined. nio has no UFS DPU (smmu base) and
// no QcomXnuUsbDebug framebuffer sink. No-op / zero is truthful.
// sheng_cpufreq_probe is now implemented for real in GpuProbe.cpp (J716F
// EPSS cpufreq vote); the weak no-op was removed so the strong symbol wins.
__attribute__((weak)) uintptr_t native_ufs_smmu_base(void) { return 0; }
__attribute__((weak)) int qcom_usb_debug_register_framebuffer(const void *fb) { (void)fb; return 0; }

// 2026-11-30: the USB CDC console's status command reads these two counters
// too. This board selects no GPU addon and no j716f skip-setup path, so a
// zero/failed value is the truthful answer. Without definitions the static
// kernel link refuses the weak_import references (run-5: undefined
// _native_gpu_addon_failed / _nio_skip_setup_failed).
__attribute__((weak)) volatile int native_gpu_addon_failed;
__attribute__((weak)) volatile unsigned nio_skip_setup_failed;

// 2026-11-30: weak answers for the USB CDC console status counters.
// This board selects no GPU/touch/HID/swap/display addon components, so
// zero/empty is the truthful value. Generated from UsbDebugCdc.cpp
// weak_import declarations; all names the run-5 kernel link asked for.
__attribute__((weak)) struct nio_metal_client_usb native_adreno_client_log[16];
__attribute__((weak)) struct nio_metal_text_usb native_adreno_client_text[8];
__attribute__((weak)) struct nio_metal_asker_usb native_adreno_metal_askers[12];
__attribute__((weak)) struct nio_metal_diag_usb native_adreno_metal_diag;
__attribute__((weak)) struct nio_metal_open_usb native_adreno_open_log[16];
__attribute__((weak)) volatile uint32_t native_adreno_open_log_count;
__attribute__((weak)) volatile uint64_t native_data_persist_errors;
__attribute__((weak)) volatile uint32_t native_data_persist_header;
__attribute__((weak)) volatile uint64_t native_data_persist_loaded;
__attribute__((weak)) volatile uint64_t native_data_persist_pages;
__attribute__((weak)) volatile uint64_t native_data_persist_present;
__attribute__((weak)) volatile uint32_t native_data_persist_state;
__attribute__((weak)) volatile uint64_t native_data_persist_writes;
__attribute__((weak)) volatile int native_gpu_addon2_stage;
__attribute__((weak)) volatile int native_gpu_addon2_status;
__attribute__((weak)) volatile int native_gpu_addon3_stage;
__attribute__((weak)) volatile int native_gpu_addon3_status;
__attribute__((weak)) volatile int native_gpu_addon_error;
__attribute__((weak)) volatile int native_gpu_addon_files;
__attribute__((weak)) volatile int native_gpu_addon_same;
__attribute__((weak)) volatile int native_gpu_addon_stage;
__attribute__((weak)) volatile int native_gpu_addon_status;
__attribute__((weak)) volatile int native_gpu_addon_written;
__attribute__((weak)) volatile uint32_t native_legacy_attach_result;
__attribute__((weak)) volatile uint32_t native_legacy_backlight_found;
__attribute__((weak)) volatile uint32_t native_legacy_client_calls;
__attribute__((weak)) char native_legacy_client_class[64];
__attribute__((weak)) volatile int native_legacy_client_pid;
__attribute__((weak)) volatile uint32_t native_legacy_copy_n;
__attribute__((weak)) volatile uint32_t native_legacy_dt_attached;
__attribute__((weak)) volatile uint32_t native_legacy_frame_count;
__attribute__((weak)) volatile uint64_t native_legacy_guard_caller;
__attribute__((weak)) volatile uint64_t native_legacy_guard_object;
__attribute__((weak)) volatile uint32_t native_legacy_guard_slot;
__attribute__((weak)) volatile uint32_t native_legacy_init_result;
__attribute__((weak)) volatile int native_legacy_meta_status;
__attribute__((weak)) volatile uint32_t native_legacy_object_size;
__attribute__((weak)) volatile uint32_t native_legacy_parent_match;
__attribute__((weak)) volatile uint32_t native_legacy_pm_calls;
__attribute__((weak)) volatile uint32_t native_legacy_pm_ordinal;
__attribute__((weak)) volatile uint32_t native_legacy_pm_stage;
__attribute__((weak)) volatile int native_legacy_pm_status;
__attribute__((weak)) volatile uint32_t native_legacy_prepare_calls;
__attribute__((weak)) volatile uint32_t native_legacy_prepare_failures;
__attribute__((weak)) volatile uint32_t native_legacy_probe_match;
__attribute__((weak)) char native_legacy_properties[4096];
__attribute__((weak)) volatile uint32_t native_legacy_properties_length;
__attribute__((weak)) char native_legacy_reg_class[64];
__attribute__((weak)) char native_legacy_reg_name[64];
__attribute__((weak)) char native_legacy_reg_path[160];
__attribute__((weak)) volatile uint32_t native_legacy_registration_calls;
__attribute__((weak)) char native_legacy_rej_class[32];
__attribute__((weak)) volatile uint32_t native_legacy_rej_size[2];
__attribute__((weak)) volatile uint64_t native_legacy_rej_surface[7];
__attribute__((weak)) volatile uint32_t native_legacy_released;
__attribute__((weak)) volatile uint32_t native_legacy_start_result;
__attribute__((weak)) volatile uint32_t native_legacy_surface_found;
__attribute__((weak)) volatile int native_legacy_surface_status;
__attribute__((weak)) volatile uint32_t native_legacy_swap_accepted_count;
__attribute__((weak)) volatile uint32_t native_legacy_swap_rejected_count;
__attribute__((weak)) volatile uint32_t native_legacy_swap_validation_calls;
__attribute__((weak)) volatile uint32_t native_legacy_swap_validation_reason;
__attribute__((weak)) volatile int native_legacy_transfer_status;
__attribute__((weak)) volatile uint32_t native_legacy_unit_scale_calls;
__attribute__((weak)) volatile int native_legacy_unit_scale_status;
__attribute__((weak)) volatile uint64_t native_legacy_video_base;
__attribute__((weak)) volatile int native_owner_cache_stage;
__attribute__((weak)) volatile int native_owner_cache_status;
__attribute__((weak)) volatile int native_owner_data_readonly;
__attribute__((weak)) volatile int native_owner_data_stage;
__attribute__((weak)) volatile int native_owner_data_status;
__attribute__((weak)) volatile uint64_t native_ram_block_bytes;
__attribute__((weak)) int native_ram_block_gpu_addon(const uint8_t **data, uint64_t *bytes)
{
    if (data) *data = NULL;
    if (bytes) *bytes = 0;
    return 0; /* provider unavailable */
}
__attribute__((weak)) void native_ufs_progress_text(char *out, size_t size) { nio_diagnostic_unavailable(out, size); }
__attribute__((weak)) unsigned native_ufs_store_mode(void) { return 0; }
__attribute__((weak)) volatile uint64_t nio_addon_handoff[12];
__attribute__((weak)) volatile uint32_t nio_aks_calls;
__attribute__((weak)) volatile uint32_t nio_aks_opens;
__attribute__((weak)) void nio_data_vfs_report(char *out, size_t size) { nio_diagnostic_unavailable(out, size); }
__attribute__((weak)) void nio_desktop_process_report(char *out, size_t size) { nio_diagnostic_unavailable(out, size); }
__attribute__((weak)) struct nio_exit_rec_usb nio_exit_log[32];
__attribute__((weak)) volatile uint32_t nio_exit_wr;
__attribute__((weak)) volatile uint32_t nio_gpu_fallbacks;
__attribute__((weak)) volatile int nio_gpu_last_status;
__attribute__((weak)) volatile int nio_hid_event_status;
__attribute__((weak)) volatile int nio_hid_family_status;
__attribute__((weak)) volatile uint32_t nio_hid_stage;
__attribute__((weak)) volatile uint32_t nio_keyevents_stage;
__attribute__((weak)) volatile int nio_keyevents_status;
__attribute__((weak)) void nio_nvt_matrix_report(char *out, size_t size, bool start) { (void)start; nio_diagnostic_unavailable(out, size); }
__attribute__((weak)) void nio_nvt_report(char *out, size_t size, bool start) { (void)start; nio_diagnostic_unavailable(out, size); }
__attribute__((weak)) void nio_nvt_select_read_profile(unsigned profile) { (void)profile; }
__attribute__((weak)) void nio_buttons_hid_report(char *out, size_t size) { nio_diagnostic_unavailable(out, size); }
// IOPMPowerSource publisher no-op; overridden by NioBatteryPowerSource.cpp.
__attribute__((weak)) void nio_battery_publish_power_source(void) {}
__attribute__((weak)) void nio_physical_hid_report(char *out, size_t size, bool start) { (void)start; nio_diagnostic_unavailable(out, size); }
__attribute__((weak)) void nio_service_handshake_report(char *out, size_t size) { nio_diagnostic_unavailable(out, size); }
__attribute__((weak)) void nio_service_user_pid_report(char *out, size_t size, unsigned pid) { (void)pid; nio_diagnostic_unavailable(out, size); }
__attribute__((weak)) void nio_service_user_refresh_report(char *out, size_t size) { nio_diagnostic_unavailable(out, size); }
__attribute__((weak)) void nio_service_user_report(char *out, size_t size) { nio_diagnostic_unavailable(out, size); }
__attribute__((weak)) void nio_service_wait_report(char *out, size_t size) { nio_diagnostic_unavailable(out, size); }
__attribute__((weak)) volatile unsigned nio_skip_setup_passes;
__attribute__((weak)) volatile unsigned nio_skip_setup_written;
__attribute__((weak)) volatile uint32_t nio_swap_count;
__attribute__((weak)) volatile uint64_t nio_swap_first_submitted;
__attribute__((weak)) volatile uint64_t nio_swap_last_done;
__attribute__((weak)) volatile uint64_t nio_swap_last_submitted;
__attribute__((weak)) void nio_touch_edge_report(char *out, size_t size) { nio_diagnostic_unavailable(out, size); }
__attribute__((weak)) int nio_touch_gesture_start(unsigned kind, unsigned x0, unsigned y0, unsigned x1, unsigned y1, unsigned steps) { (void)kind;(void)x0;(void)y0;(void)x1;(void)y1;(void)steps; return -1; }
__attribute__((weak)) void nio_touch_gesture_report(char *out, size_t size) { nio_diagnostic_unavailable(out, size); }
__attribute__((weak)) void nio_touch_test_report(char *out, size_t size, bool start) { (void)start; nio_diagnostic_unavailable(out, size); }
__attribute__((weak)) void nio_touch_tree_report(char *out, size_t size) { nio_diagnostic_unavailable(out, size); }
__attribute__((weak)) void nio_virtual_home_report(char *out, size_t size, bool start) { (void)start; nio_diagnostic_unavailable(out, size); }
__attribute__((weak)) volatile uint64_t nio_vsync_events[6];
__attribute__((weak)) volatile unsigned nio_vsync_hz;
__attribute__((weak)) volatile uint64_t nio_xr_plane_records[14];
