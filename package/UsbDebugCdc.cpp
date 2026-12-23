// SPDX-License-Identifier: BSD-2-Clause-Patent
// Live USB CDC-ACM diagnostic terminal, ramoops streamer, GSC1 framebuffer capture,
// and warm-fastboot reboot controller for Lenovo Xiaoxin Pad Pro 2021 (TB-J716F, SM8250).

#include "UsbDebugCdc.h"
#include "UsbDebugWire.h"

#include <IOKit/IOService.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <string.h>
#include <libkern/c++/OSSharedPtr.h>
#include <libkern/c++/OSSymbol.h>
#include <libkern/c++/OSMetaClass.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSIterator.h>
#include <libkern/OSKextLib.h>
#include <kern/task.h>
#include <kern/thread.h>
#include <mach/vm_param.h> // PAGE_SHIFT_CONST uses this header's original language linkage.
#include <pexpert/pexpert.h>

extern "C" {
#include "QcomRpmh.h"
#include "SmmuBypass.h"
// Kernel-side read of the Metal runtime command-buffer.log for wallpaper
// black-frame diagnosis (nio-wp-diag=2). Vnode API mirrors J716fWifiNet.cpp.
#include <sys/fcntl.h>
#include <sys/vnode.h>

// 8796-only startup adapter: the IOKit startup patch exposes this function
// pointer. The constructor at the end of this file installs the unmodified
// J716F probe. Hardware bring-up stays exactly as in the proven reference.
extern void (*nio_usb_debug_startup)(void);
// Strong definitions in the 8796 boot-state observer: never zero-filled stubs.
extern volatile unsigned int nio_boot_stage, nio_boot_startup_phase;
// Strong core8796 provider; no optional weak or all-zero task fallback.
int nio_process_thread_snapshot(unsigned int, uint64_t *, unsigned int);
int nio_execution_snapshot(unsigned int, unsigned int, uint64_t *, unsigned int);
int nio_sysctl_snapshot(uint64_t *, unsigned int);
int nio_abort_snapshot(uint64_t *, unsigned int);
int nio_exit_snapshot(uint64_t *, unsigned int);
int nio_desktop_exit_snapshot(unsigned int, uint64_t *, unsigned int);
int nio_cache_snapshot(uint64_t *, unsigned int);
int nio_data_snapshot(uint64_t *, unsigned int);
int nio_ioclient_snapshot(unsigned int, uint64_t *, unsigned int);
extern volatile uint32_t nio_console_state[16], nio_console_qstate[16];
// Staged 20F66 accelerator counters. The service is compiled by the GPU
// archive; weak references keep this USB probe usable in kernels without it.
extern unsigned int nio_accel_property_reads __attribute__((weak_import));
extern unsigned int nio_accel_plugin_reads __attribute__((weak_import));
extern char nio_accel_property_log[16][128] __attribute__((weak_import));
extern unsigned int nio_accel_open_attempts __attribute__((weak_import));
extern unsigned int nio_accel_uc_accepted __attribute__((weak_import));
extern unsigned int nio_accel_uc_closed __attribute__((weak_import));
extern unsigned int nio_accel_uc_methods __attribute__((weak_import));
extern volatile uint64_t nio_fence_stats[7] __attribute__((weak_import));
extern unsigned int nio_accel_uc_last_selector, nio_accel_uc_last_status, nio_accel_uc_first_error __attribute__((weak_import));
extern unsigned int nio_accel_uc_calls[17], nio_accel_uc_errors[17] __attribute__((weak_import));
extern char nio_accel_uc_report[65], nio_accel_uc_opener[17] __attribute__((weak_import));
extern volatile int native_gpu_addon_probe_status __attribute__((weak_import));
extern volatile int native_gpu_addon_autostart_status __attribute__((weak_import));
extern volatile uint32_t nio_keyevents_interests, nio_keyevents_general_interests, nio_keyevents_refused_opens;
extern volatile uint32_t nio_state_opens, nio_state_calls, nio_state_queries, nio_state_refusals, nio_state_last_selector;
extern volatile int nio_state_last_status, nio_state_environment_status;
extern volatile uint32_t nio_state_selector_calls[128];
extern volatile uint32_t nio_state_core_opens, nio_state_core_failures, nio_state_core_pid;
extern volatile int nio_state_core_status;
extern volatile int nio_keyevents_interest_status;
extern volatile uint32_t native_ram_block_ready, native_ram_block_sparse, native_ram_volatile_only;
extern volatile uint64_t native_ram_block_reads, native_ram_block_writes, native_ram_block_failures, native_ram_block_resident_bytes;
extern volatile unsigned int nio_trust_cache_stage;
extern volatile unsigned int nio_security_stage, nio_security_img4_version, nio_security_amfi_version;
extern volatile unsigned int nio_security_owner_mode;
extern volatile unsigned int nio_sandbox_policy_registered;
extern volatile unsigned int nio_sandbox_policy_init_calls, nio_sandbox_policy_bsd_calls, nio_sandbox_policy_ops_version;
extern volatile uintptr_t nio_sandbox_policy_ops;
extern volatile int nio_sandbox_policy_error, nio_sandbox_load_status;
extern volatile uint32_t native_aes_kat_status, native_aes_interface_status, native_aes_registered;
extern volatile uint32_t native_aes_completed, native_aes_unsupported_key;
extern volatile uint32_t native_aes_last_unsupported_selector, native_aes_nonce_key_uses, native_aes_fairplay_key_uses;
extern volatile uint64_t native_aes_bytes, native_aes_ticks;
extern unsigned int page_shift_user32;
extern volatile unsigned long long nio_boot_startup_function;
extern volatile unsigned int nio_match_probe_enter, nio_match_probe_return;
extern volatile unsigned int nio_match_start_enter, nio_match_start_return;
extern char nio_match_probe_class[64], nio_match_start_class[64];
extern volatile uint32_t native_ufs_probe_calls, native_ufs_matched;
extern volatile uint32_t native_ufs_root_step;
extern volatile uint32_t native_ufs_pin_status, native_ufs_pin_windows;
extern volatile uint64_t native_ufs_pin_bytes;
extern volatile int native_owner_root_apple_autherr, native_owner_root_decision;
extern volatile int native_owner_root_readonly, native_owner_root_accepted;

extern void boot_progress_stage(const char *text) __attribute__((weak_import));
extern char boot_progress_ext[8][48] __attribute__((weak_import));

extern volatile uint64_t native_legacy_gop_virtual __attribute__((weak_import));
extern volatile uint64_t native_legacy_gop_physical __attribute__((weak_import));
extern volatile uint64_t native_legacy_gop_bytes __attribute__((weak_import));
extern volatile uint32_t native_legacy_gop_width __attribute__((weak_import));
extern volatile uint32_t native_legacy_gop_height __attribute__((weak_import));
extern volatile uint32_t native_legacy_stage __attribute__((weak_import));
extern volatile unsigned nio_skip_setup_written __attribute__((weak_import));
extern volatile unsigned nio_skip_setup_failed __attribute__((weak_import));
extern volatile unsigned nio_skip_setup_passes __attribute__((weak_import));
extern volatile uint32_t nio_keyevents_stage __attribute__((weak_import));
extern volatile int nio_keyevents_status __attribute__((weak_import));
extern volatile uint32_t nio_aks_opens __attribute__((weak_import));
extern volatile uint32_t nio_aks_calls __attribute__((weak_import));
extern void nio_data_vfs_report(char *, size_t) __attribute__((weak_import));
extern void nio_desktop_process_report(char *, size_t) __attribute__((weak_import));
extern void nio_service_wait_report(char *, size_t) __attribute__((weak_import));
extern void nio_service_handshake_report(char *, size_t) __attribute__((weak_import));
extern void nio_service_user_report(char *, size_t) __attribute__((weak_import));
extern void nio_service_user_refresh_report(char *, size_t) __attribute__((weak_import));
extern void nio_service_user_pid_report(char *, size_t, unsigned) __attribute__((weak_import));
extern void nio_virtual_home_report(char *, size_t, bool) __attribute__((weak_import));
extern void nio_buttons_hid_report(char *, size_t) __attribute__((weak_import));
extern void nio_nvt_report(char *, size_t, bool) __attribute__((weak_import));
extern void nio_nvt_select_read_profile(unsigned) __attribute__((weak_import));
extern void nio_nvt_matrix_report(char *, size_t, bool) __attribute__((weak_import));
extern void nio_physical_hid_report(char *, size_t, bool) __attribute__((weak_import));
extern int nio_touch_gesture_start(unsigned, unsigned, unsigned, unsigned, unsigned, unsigned) __attribute__((weak_import));
extern void nio_touch_gesture_report(char *, size_t) __attribute__((weak_import));
extern void sheng_cpufreq_probe(void) __attribute__((weak_import));
extern volatile int32_t native_buttons_stats[10] __attribute__((weak_import));
extern volatile int32_t native_buttons_raw[4] __attribute__((weak_import));
extern volatile int native_staged_apps_stage __attribute__((weak_import));
extern volatile int native_staged_apps_dirs __attribute__((weak_import));
extern volatile int native_staged_apps_files __attribute__((weak_import));
extern volatile int native_staged_apps_failed __attribute__((weak_import));
extern volatile int native_staged_apps_error __attribute__((weak_import));
extern volatile int native_iconstate_status __attribute__((weak_import));
extern volatile int native_staged_union_stage __attribute__((weak_import));
extern volatile int native_staged_union_status __attribute__((weak_import));
extern volatile int native_ls_store_status __attribute__((weak_import));
extern int j716f_wcn_wifi_probe_now(void) __attribute__((weak_import));
extern void j716f_wcn_snapshot(char *, size_t) __attribute__((weak_import));
extern int j716f_wcn_wifi_smmu_now(void) __attribute__((weak_import));
extern int j716f_wcn_wifi_fw_now(void) __attribute__((weak_import));
extern int j716f_wcn_wifi_qmi_now(void) __attribute__((weak_import));
extern int j716f_wifi_stack_start(void) __attribute__((weak_import));
extern int j716f_wifi_stack_scan_now(void) __attribute__((weak_import));
extern void j716f_wifi_stack_snapshot(char *, size_t) __attribute__((weak_import));
extern void j716f_wifi_net_diag_full(char *, size_t) __attribute__((weak_import));
extern int j716f_wifi_net_join_kernel(const char *, size_t, const char *, size_t, const char *) __attribute__((weak_import));
extern void nio_touch_test_report(char *, size_t, bool) __attribute__((weak_import));
extern void nio_touch_tree_report(char *, size_t) __attribute__((weak_import));
extern void nio_touch_edge_report(char *, size_t) __attribute__((weak_import));
extern volatile uint64_t native_ram_block_bytes __attribute__((weak_import));
extern volatile uint32_t native_data_persist_state __attribute__((weak_import));
extern volatile uint32_t native_data_persist_header __attribute__((weak_import));
extern volatile uint64_t native_data_persist_pages __attribute__((weak_import));
extern volatile uint64_t native_data_persist_loaded __attribute__((weak_import));
extern volatile uint64_t native_data_persist_present __attribute__((weak_import));
extern volatile uint64_t native_data_persist_writes __attribute__((weak_import));
extern volatile uint64_t native_data_persist_errors __attribute__((weak_import));
extern volatile uint32_t nio_hid_stage __attribute__((weak_import));
extern volatile int nio_hid_family_status __attribute__((weak_import));
extern volatile int nio_hid_event_status __attribute__((weak_import));
extern volatile uint32_t native_legacy_transfer_calls __attribute__((weak_import));
extern volatile uint32_t native_legacy_retirement_calls __attribute__((weak_import));
extern volatile uint32_t native_legacy_client_calls __attribute__((weak_import));
extern volatile uint32_t native_legacy_swap_validation_calls __attribute__((weak_import));
extern volatile uint32_t native_legacy_swap_accepted_count __attribute__((weak_import));
extern volatile uint32_t native_legacy_swap_rejected_count __attribute__((weak_import));
extern volatile uint32_t native_legacy_swap_validation_reason __attribute__((weak_import));
extern volatile int native_legacy_client_pid __attribute__((weak_import));
extern char native_legacy_client_class[64] __attribute__((weak_import));
extern volatile uint32_t native_legacy_start_result __attribute__((weak_import));
extern volatile uint32_t native_legacy_attach_result __attribute__((weak_import));
extern volatile uint32_t native_legacy_probe_match __attribute__((weak_import));
extern volatile uint32_t native_legacy_init_result __attribute__((weak_import));
extern volatile uint32_t native_legacy_dt_attached __attribute__((weak_import));
extern volatile uint32_t native_legacy_registration_calls __attribute__((weak_import));
extern volatile uint32_t native_legacy_properties_length __attribute__((weak_import));
extern char native_legacy_properties[4096] __attribute__((weak_import));
extern char native_legacy_reg_class[64] __attribute__((weak_import));
extern char native_legacy_reg_name[64] __attribute__((weak_import));
extern char native_legacy_reg_path[160] __attribute__((weak_import));
extern volatile uint32_t native_legacy_backlight_found __attribute__((weak_import));
extern volatile uint32_t native_legacy_pm_stage __attribute__((weak_import));
extern volatile uint32_t native_legacy_pm_calls __attribute__((weak_import));
extern volatile uint32_t native_legacy_pm_ordinal __attribute__((weak_import));
extern volatile int native_legacy_pm_status __attribute__((weak_import));
extern volatile int native_legacy_surface_status __attribute__((weak_import));
extern volatile uint32_t native_legacy_surface_found __attribute__((weak_import));
extern volatile uint64_t native_legacy_video_base __attribute__((weak_import));
extern volatile int native_legacy_meta_status __attribute__((weak_import));
extern volatile uint32_t native_legacy_parent_match __attribute__((weak_import));
extern volatile uint32_t native_legacy_object_size __attribute__((weak_import));
extern volatile uint32_t native_legacy_released __attribute__((weak_import));
extern volatile uint32_t native_legacy_guard_slot __attribute__((weak_import));
extern volatile uint64_t native_legacy_guard_object __attribute__((weak_import));
extern volatile uint64_t native_legacy_guard_caller __attribute__((weak_import));
extern volatile int native_legacy_unit_scale_status __attribute__((weak_import));
extern volatile uint32_t native_legacy_unit_scale_calls __attribute__((weak_import));
extern volatile uint32_t native_legacy_prepare_calls __attribute__((weak_import));
extern volatile uint32_t native_legacy_prepare_failures __attribute__((weak_import));
extern volatile uint32_t native_legacy_copy_n __attribute__((weak_import));
extern volatile uint32_t native_legacy_frame_count __attribute__((weak_import));
extern volatile int native_legacy_transfer_status __attribute__((weak_import));
extern volatile uint64_t native_legacy_rej_surface[7] __attribute__((weak_import));
extern volatile uint64_t nio_xr_plane_records[14] __attribute__((weak_import));
extern volatile uint32_t native_legacy_rej_size[2] __attribute__((weak_import));
extern char native_legacy_rej_class[32] __attribute__((weak_import));
extern volatile uint32_t native_gop_gpu_offers __attribute__((weak_import));
extern volatile uint32_t native_gop_gpu_completions __attribute__((weak_import));
// GPU scanout hand-off diagnostics (J716F fb-gpu wire). These answer why a
// boot with sheng-fb-gpu=1 still reports gpu_offers=0: whether the privileged
// scanout client ever opened the handoff connection (nio_handoff_opens) and
// called into it (nio_handoff_calls), and whether the presenter's waitSwap is
// parked waiting for a frame (native_gop_wait_stats[0]) or timing out
// (native_gop_wait_stats[1] / wait_reasons). Read-only; no display change.
extern volatile uint32_t nio_handoff_opens __attribute__((weak_import));
extern volatile uint32_t nio_handoff_calls __attribute__((weak_import));
extern volatile uint32_t nio_handoff_errors __attribute__((weak_import));
extern volatile uint32_t nio_handoff_last_op __attribute__((weak_import));
extern volatile uint32_t nio_handoff_last_status __attribute__((weak_import));
extern volatile uint64_t native_gop_wait_stats[7] __attribute__((weak_import));
extern volatile uint64_t native_gop_wait_ring[64][3] __attribute__((weak_import));
extern volatile uint32_t native_gop_wait_ring_count __attribute__((weak_import));
extern volatile uint64_t native_gop_phase_ring[16][5] __attribute__((weak_import));
extern volatile uint32_t native_gop_phase_ring_count __attribute__((weak_import));
extern volatile uint32_t native_gop_wait_reasons[4] __attribute__((weak_import));
extern volatile uint64_t native_gop_gpu_failures __attribute__((weak_import));
extern volatile uint64_t native_gop_gpu_abandoned __attribute__((weak_import));
// native_gop_ready distinguishes the two reasons gpu_offers stays 0: presenter
// start() never succeeded (ready=0, no service registered) vs presenter up but
// the privileged scanout client never connected (ready=1, opens=0).
extern volatile uint32_t native_gop_ready __attribute__((weak_import));
// Kernel process-state symbols (present in the 17.7.11 symbol table). Read
// them directly to answer "did launchd exec and run?" without any kernel
// patch. weak_import keeps the link safe if a symbol is absent.
extern "C" uint32_t nprocs __attribute__((weak_import));
extern "C" void *initproc __attribute__((weak_import));
extern "C" void proc_name(int pid, char *buf, int buflen) __attribute__((weak_import));
struct proc;  // forward declaration; proc_t is struct proc *
extern "C" struct proc *proc_find(int pid) __attribute__((weak_import));
extern "C" int proc_rele(struct proc *) __attribute__((weak_import));

extern volatile unsigned native_touch_stage __attribute__((weak_import));
extern volatile unsigned native_touch_stroke_count __attribute__((weak_import));
extern char native_touch_rows[4][120] __attribute__((weak_import));

extern volatile unsigned native_gpu_step __attribute__((weak_import));
extern char native_gpu_rows[34][256] __attribute__((weak_import));
extern int nio_gpu_request(unsigned mode);
extern void nio_panel_probe_start(void) __attribute__((weak_import));
extern volatile unsigned native_mdss_step __attribute__((weak_import));
extern char native_mdss_rows[31][120] __attribute__((weak_import));
extern char native_flip_rows[16][120] __attribute__((weak_import));
extern char native_battery_row[120] __attribute__((weak_import));
extern volatile int native_battery_error __attribute__((weak_import));
extern volatile unsigned native_battery_published __attribute__((weak_import));
// Read-only PM8150B fuel-gauge/SMB5 observer (NioBatteryObserve.cpp). Pure SPMI
// reads; lets `battery` show live percent/charging/VBUS during the XNU RAM run.
extern void nio_battery_observe(void) __attribute__((weak_import));
// System IOPMPowerSource publisher (NioBatteryPowerSource.cpp): publishes the
// same verified PM8150B sample so SpringBoard's status-bar battery icon has a
// real power source to read. Diagnostics tell whether the service matched.
extern void nio_battery_publish_power_source(void) __attribute__((weak_import));
extern volatile uint32_t native_battery_ps_published __attribute__((weak_import));
extern volatile uint32_t native_battery_ps_match __attribute__((weak_import));
extern volatile int native_battery_ps_error __attribute__((weak_import));

// UFS root/Data diagnostics (N_EXT in the kernel symbol table). Lets the
// host see whether the persistent Data window is actually open/writable —
// the missing usermanagerd/lsd/securityd/mobileassetd all depend on Data.
extern "C" void native_ufs_progress_text(char *out, size_t size) __attribute__((weak_import));
extern "C" unsigned native_ufs_store_mode(void) __attribute__((weak_import));
// nio exit-record ring (defined in kern_exit.c, N_EXT). Read crash signal/code of every exited process.
struct nio_exit_rec_usb { uint32_t pid, signal, exitcode, reason_ns; uint64_t reason_code; uint32_t csflags; char name[32]; };
extern "C" struct nio_exit_rec_usb nio_exit_log[32] __attribute__((weak_import));
extern "C" volatile uint32_t nio_exit_wr __attribute__((weak_import));
// nio display/vsync diagnostics mirrored from LegacyDisplayProbe.
extern "C" volatile uint64_t nio_vsync_events[6] __attribute__((weak_import));
extern "C" volatile unsigned nio_vsync_hz __attribute__((weak_import));
// J716F vsync watchdog: the GOP scanout has no vblank, so a tick that stopped
// while the render server waits never restarts by itself. Ask every pass.
extern "C" int native_legacy_vsync_kick(void) __attribute__((weak_import));
extern "C" unsigned native_legacy_vsync_state(uint64_t *,uint64_t *,unsigned *) __attribute__((weak_import));
extern "C" void native_legacy_vsync_scan(uint64_t [16]) __attribute__((weak_import));
extern "C" volatile uint32_t nio_swap_count __attribute__((weak_import));
extern "C" volatile uint64_t nio_swap_first_submitted __attribute__((weak_import));
extern "C" volatile uint64_t nio_swap_last_submitted __attribute__((weak_import));
extern "C" volatile uint64_t nio_swap_last_done __attribute__((weak_import));
extern "C" volatile uint32_t nio_gpu_fallbacks __attribute__((weak_import));
extern "C" volatile int nio_gpu_last_status __attribute__((weak_import));

// Existing, exported owner-mount counters. Inspect the completed boot without
// mounting filesystems or doing vnode I/O from the USB poll thread.
extern volatile int native_gpu_addon_stage __attribute__((weak_import));
extern volatile int native_gpu_addon_status __attribute__((weak_import));
extern volatile int native_gpu_addon2_stage __attribute__((weak_import));
extern volatile int native_gpu_addon2_status __attribute__((weak_import));
extern volatile int native_gpu_addon3_stage __attribute__((weak_import));
extern volatile int native_gpu_addon3_status __attribute__((weak_import));
extern volatile int native_gpu_addon_files __attribute__((weak_import));
extern volatile int native_gpu_addon_written __attribute__((weak_import));
extern volatile int native_gpu_addon_same __attribute__((weak_import));
extern volatile int native_gpu_addon_failed __attribute__((weak_import));
extern volatile int native_gpu_addon_error __attribute__((weak_import));
extern volatile int native_owner_data_stage __attribute__((weak_import));
extern volatile int native_owner_data_status __attribute__((weak_import));
extern volatile int sheng_watchdog_policy_status __attribute__((weak_import));
extern volatile int sheng_boot_vm_swap_kick_status __attribute__((weak_import));
extern volatile int native_owner_data_readonly __attribute__((weak_import));
extern volatile int native_owner_cache_stage __attribute__((weak_import));
extern volatile int native_owner_cache_status __attribute__((weak_import));
extern int native_ram_block_gpu_addon(const uint8_t **, uint64_t *) __attribute__((weak_import));
extern volatile uint64_t nio_addon_handoff[12] __attribute__((weak_import));

// Read-only mirror of package/adreno650/NativeAdrenoPublish.cpp. Keep the
// exact layout: discovery can fail before there is any GPU submission at all.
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
static_assert(sizeof(nio_metal_diag_usb) == 524, "Metal diagnostic mirror size");
static_assert(__builtin_offsetof(nio_metal_diag_usb, name_reader) == 322, "Metal name-reader offset");
static_assert(__builtin_offsetof(nio_metal_diag_usb, report) == 390, "Metal report offset");
static_assert(__builtin_offsetof(nio_metal_diag_usb, grants) == 520, "Metal grant offset");
extern struct nio_metal_diag_usb native_adreno_metal_diag __attribute__((weak_import));
struct nio_metal_asker_usb { char name[20]; uint32_t reads; };
static_assert(sizeof(nio_metal_asker_usb) == 24, "Metal property-reader row size");
extern struct nio_metal_asker_usb native_adreno_metal_askers[12] __attribute__((weak_import));
// Exact fixed NativeAdrenoPublish.cpp row layouts, read as snapshots only.
struct nio_metal_open_usb { char name[20]; uint32_t type, macf, res, attach, foreign; };
struct nio_metal_client_usb { char name[20]; uint32_t opens, refused, closes, slot, peak_mib, last_refusal; };
struct nio_metal_text_usb { char name[20], text[64]; };
static_assert(sizeof(nio_metal_open_usb) == 40, "Metal open row size");
static_assert(sizeof(nio_metal_client_usb) == 44, "Metal client row size");
static_assert(sizeof(nio_metal_text_usb) == 84, "Metal text row size");
extern struct nio_metal_open_usb native_adreno_open_log[16] __attribute__((weak_import));
extern volatile uint32_t native_adreno_open_log_count __attribute__((weak_import));
extern struct nio_metal_client_usb native_adreno_client_log[16] __attribute__((weak_import));
extern struct nio_metal_text_usb native_adreno_client_text[8] __attribute__((weak_import));

extern int nio_log_export_read(uint32_t, void *, uint32_t, uint32_t *, uint32_t *, uint32_t *) __attribute__((weak_import));
extern volatile uint32_t armcpu_smp_running __attribute__((weak_import));
extern volatile uint32_t armcpu_smp_requested __attribute__((weak_import));
extern uint64_t nio_usb_max_mem __asm__("_max_mem") __attribute__((weak_import));
extern uint64_t nio_usb_max_mem_actual __asm__("_max_mem_actual") __attribute__((weak_import));
extern unsigned int vm_page_free_count __attribute__((weak_import));
extern unsigned int vm_page_active_count __attribute__((weak_import));
extern unsigned int vm_page_inactive_count __attribute__((weak_import));
extern unsigned int vm_page_wire_count __attribute__((weak_import));
extern unsigned int memorystatus_available_pages __attribute__((weak_import));
extern int max_task_footprint_mb __attribute__((weak_import));
extern volatile uint64_t armcpu_ipi_sent __attribute__((weak_import));
extern volatile uint64_t armcpu_ipi_interrupts __attribute__((weak_import));
extern volatile uint32_t armcpu_core_timer[8] __attribute__((weak_import));
extern volatile uint32_t armcpu_core_sgi[8] __attribute__((weak_import));
extern volatile uint32_t armcpu_gic_boot[8] __attribute__((weak_import));
extern volatile uint32_t armcpu_smp_conduit __attribute__((weak_import));
extern volatile uint32_t armcpu_smp_step[8] __attribute__((weak_import));
extern volatile uint32_t armcpu_smp_mpidr[8] __attribute__((weak_import));
extern volatile uint32_t armcpu_smp_seen_mpidr[8] __attribute__((weak_import));
extern volatile uint32_t armcpu_smp_fail[8] __attribute__((weak_import));
extern volatile int32_t armcpu_smp_psci_rc[8] __attribute__((weak_import));
}

struct UsbPlaceTag {};
inline void *operator new(size_t, void *p, UsbPlaceTag) noexcept { return p; }

namespace {

#include "UsbDebugCommands.h"
#include "UsbDebugHw.h"

static const char *const kUsbStrings[4] = {
    "",
    "UniXNU",
    "TB-J716F Debug CDC",
    "J716FDBG01"
};

static uint64_t nowMs() {
    uint64_t cnt = 0, frq = 0;
    __asm__ volatile("isb\n\tmrs %0, cntvct_el0" : "=r"(cnt) :: "memory");
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(frq));
    return frq ? (cnt * 1000ULL) / frq : 0ULL;
}

static char gUsbHudLine0[112] = "usb: init";
static char gUsbHudLine1[112] = "reg: waiting...";

// Compact 8x8 bitmap font for printable ASCII 0x20..0x7E
static const uint8_t kHudFont8x8[95][8] = {
    {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00}, // ' '
    {0x18,0x3C,0x3C,0x18,0x18,0x00,0x18,0x00}, // '!'
    {0x6C,0x6C,0x24,0x00,0x00,0x00,0x00,0x00}, // '"'
    {0x6C,0x6C,0xFE,0x6C,0xFE,0x6C,0x6C,0x00}, // '#'
    {0x18,0x3E,0x60,0x3C,0x06,0x7C,0x18,0x00}, // '$'
    {0x00,0xC6,0xCC,0x18,0x30,0x66,0xC6,0x00}, // '%'
    {0x38,0x6C,0x38,0x76,0xDC,0xCC,0x76,0x00}, // '&'
    {0x18,0x18,0x30,0x00,0x00,0x00,0x00,0x00}, // '\''
    {0x0C,0x18,0x30,0x30,0x30,0x18,0x0C,0x00}, // '('
    {0x30,0x18,0x0C,0x0C,0x0C,0x18,0x30,0x00}, // ')'
    {0x00,0x66,0x3C,0xFF,0x3C,0x66,0x00,0x00}, // '*'
    {0x00,0x18,0x18,0x7E,0x18,0x18,0x00,0x00}, // '+'
    {0x00,0x00,0x00,0x00,0x00,0x18,0x18,0x30}, // ','
    {0x00,0x00,0x00,0x7E,0x00,0x00,0x00,0x00}, // '-'
    {0x00,0x00,0x00,0x00,0x00,0x18,0x18,0x00}, // '.'
    {0x06,0x0C,0x18,0x30,0x60,0xC0,0x80,0x00}, // '/'
    {0x7C,0xC6,0xCE,0xD6,0xE6,0xC6,0x7C,0x00}, // '0'
    {0x18,0x38,0x18,0x18,0x18,0x18,0x7E,0x00}, // '1'
    {0x7C,0xC6,0x06,0x1C,0x30,0x66,0xFE,0x00}, // '2'
    {0x7C,0xC6,0x06,0x3C,0x06,0xC6,0x7C,0x00}, // '3'
    {0x1C,0x3C,0x6C,0xCC,0xFE,0x0C,0x1E,0x00}, // '4'
    {0xFE,0xC0,0xFC,0x06,0x06,0xC6,0x7C,0x00}, // '5'
    {0x38,0x60,0xC0,0xFC,0xC6,0xC6,0x7C,0x00}, // '6'
    {0xFE,0xC6,0x0C,0x18,0x30,0x30,0x30,0x00}, // '7'
    {0x7C,0xC6,0xC6,0x7C,0xC6,0xC6,0x7C,0x00}, // '8'
    {0x7C,0xC6,0xC6,0x7E,0x06,0x0C,0x78,0x00}, // '9'
    {0x00,0x18,0x18,0x00,0x00,0x18,0x18,0x00}, // ':'
    {0x00,0x18,0x18,0x00,0x00,0x18,0x18,0x30}, // ';'
    {0x0C,0x18,0x30,0x60,0x30,0x18,0x0C,0x00}, // '<'
    {0x00,0x00,0x7E,0x00,0x00,0x7E,0x00,0x00}, // '='
    {0x30,0x18,0x0C,0x06,0x0C,0x18,0x30,0x00}, // '>'
    {0x7C,0xC6,0x0C,0x18,0x18,0x00,0x18,0x00}, // '?'
    {0x7C,0xC6,0xDE,0xDE,0xDE,0xC0,0x78,0x00}, // '@'
    {0x38,0x6C,0xC6,0xFE,0xC6,0xC6,0xC6,0x00}, // 'A'
    {0xFC,0x66,0x66,0x7C,0x66,0x66,0xFC,0x00}, // 'B'
    {0x3C,0x66,0xC0,0xC0,0xC0,0x66,0x3C,0x00}, // 'C'
    {0xF8,0x6C,0x66,0x66,0x66,0x6C,0xF8,0x00}, // 'D'
    {0xFE,0x62,0x68,0x78,0x68,0x62,0xFE,0x00}, // 'E'
    {0xFE,0x62,0x68,0x78,0x68,0x60,0xF0,0x00}, // 'F'
    {0x3C,0x66,0xC0,0xC0,0xCE,0x66,0x3E,0x00}, // 'G'
    {0xC6,0xC6,0xC6,0xFE,0xC6,0xC6,0xC6,0x00}, // 'H'
    {0x3C,0x18,0x18,0x18,0x18,0x18,0x3C,0x00}, // 'I'
    {0x1E,0x0C,0x0C,0x0C,0xCC,0xCC,0x78,0x00}, // 'J'
    {0xE6,0x66,0x6C,0x78,0x6C,0x66,0xE6,0x00}, // 'K'
    {0xF0,0x60,0x60,0x60,0x62,0x66,0xFE,0x00}, // 'L'
    {0xC6,0xEE,0xFE,0xFE,0xD6,0xC6,0xC6,0x00}, // 'M'
    {0xC6,0xE6,0xF6,0xDE,0xCE,0xC6,0xC6,0x00}, // 'N'
    {0x7C,0xC6,0xC6,0xC6,0xC6,0xC6,0x7C,0x00}, // 'O'
    {0xFC,0x66,0x66,0x7C,0x60,0x60,0xF0,0x00}, // 'P'
    {0x7C,0xC6,0xC6,0xC6,0xD6,0xDE,0x7C,0x06}, // 'Q'
    {0xFC,0x66,0x66,0x7C,0x6C,0x66,0xE6,0x00}, // 'R'
    {0x7C,0xC6,0x60,0x38,0x0C,0xC6,0x7C,0x00}, // 'S'
    {0x7E,0x7E,0x5A,0x18,0x18,0x18,0x3C,0x00}, // 'T'
    {0xC6,0xC6,0xC6,0xC6,0xC6,0xC6,0x7C,0x00}, // 'U'
    {0xC6,0xC6,0xC6,0xC6,0xC6,0x6C,0x38,0x00}, // 'V'
    {0xC6,0xC6,0xD6,0xFE,0xFE,0xEE,0xC6,0x00}, // 'W'
    {0xC6,0xC6,0x6C,0x38,0x6C,0xC6,0xC6,0x00}, // 'X'
    {0x66,0x66,0x66,0x3C,0x18,0x18,0x3C,0x00}, // 'Y'
    {0xFE,0xC6,0x8C,0x18,0x32,0x66,0xFE,0x00}, // 'Z'
    {0x3C,0x30,0x30,0x30,0x30,0x30,0x3C,0x00}, // '['
    {0xC0,0x60,0x30,0x18,0x0C,0x06,0x02,0x00}, // '\\'
    {0x3C,0x0C,0x0C,0x0C,0x0C,0x0C,0x3C,0x00}, // ']'
    {0x10,0x38,0x6C,0xC6,0x00,0x00,0x00,0x00}, // '^'
    {0x00,0x00,0x00,0x00,0x00,0x00,0x00,0xFF}, // '_'
    {0x30,0x18,0x0C,0x00,0x00,0x00,0x00,0x00}, // '`'
    {0x00,0x00,0x78,0x0C,0x7C,0xCC,0x76,0x00}, // 'a'
    {0xE0,0x60,0x7C,0x66,0x66,0x66,0xDC,0x00}, // 'b'
    {0x00,0x00,0x7C,0xC6,0xC0,0xC6,0x7C,0x00}, // 'c'
    {0x1C,0x0C,0x7C,0xCC,0xCC,0xCC,0x76,0x00}, // 'd'
    {0x00,0x00,0x7C,0xC6,0xFE,0xC0,0x7C,0x00}, // 'e'
    {0x3C,0x66,0x60,0xF8,0x60,0x60,0xF0,0x00}, // 'f'
    {0x00,0x00,0x76,0xCC,0xCC,0x7C,0x0C,0xF8}, // 'g'
    {0xE0,0x60,0x6C,0x76,0x66,0x66,0xE6,0x00}, // 'h'
    {0x18,0x00,0x38,0x18,0x18,0x18,0x3C,0x00}, // 'i'
    {0x06,0x00,0x06,0x06,0x06,0x66,0x66,0x3C}, // 'j'
    {0xE0,0x60,0x66,0x6C,0x78,0x6C,0xE6,0x00}, // 'k'
    {0x38,0x18,0x18,0x18,0x18,0x18,0x3C,0x00}, // 'l'
    {0x00,0x00,0xEC,0xFE,0xD6,0xD6,0xD6,0x00}, // 'm'
    {0x00,0x00,0xDC,0x66,0x66,0x66,0x66,0x00}, // 'n'
    {0x00,0x00,0x7C,0xC6,0xC6,0xC6,0x7C,0x00}, // 'o'
    {0x00,0x00,0xDC,0x66,0x66,0x7C,0x60,0xF0}, // 'p'
    {0x00,0x00,0x76,0xCC,0xCC,0x7C,0x0C,0x1E}, // 'q'
    {0x00,0x00,0xDC,0x76,0x60,0x60,0xF0,0x00}, // 'r'
    {0x00,0x00,0x7E,0xC0,0x7C,0x06,0xFC,0x00}, // 's'
    {0x30,0x30,0xFC,0x30,0x30,0x36,0x1C,0x00}, // 't'
    {0x00,0x00,0xCC,0xCC,0xCC,0xCC,0x76,0x00}, // 'u'
    {0x00,0x00,0xC6,0xC6,0xC6,0x6C,0x38,0x00}, // 'v'
    {0x00,0x00,0xC6,0xD6,0xD6,0xFE,0x6C,0x00}, // 'w'
    {0x00,0x00,0xC6,0x6C,0x38,0x6C,0xC6,0x00}, // 'x'
    {0x00,0x00,0xC6,0xC6,0xC6,0x7E,0x06,0xFC}, // 'y'
    {0x00,0x00,0xFE,0x8C,0x18,0x32,0xFE,0x00}, // 'z'
    {0x0E,0x18,0x18,0x70,0x18,0x18,0x0E,0x00}, // '{'
    {0x18,0x18,0x18,0x00,0x18,0x18,0x18,0x00}, // '|'
    {0x70,0x18,0x18,0x0E,0x18,0x18,0x70,0x00}, // '}'
    {0x76,0xDC,0x00,0x00,0x00,0x00,0x00,0x00}, // '~'
};

static void drawHudString2x(volatile uint32_t *fb, uint32_t fbW, uint32_t fbH,
                            uint32_t x0, uint32_t y0, const char *str,
                            uint32_t fgColor, uint32_t bgColor, uint32_t padCols) {
    const uint32_t scale = 2u;
    const uint32_t glyphW = 8u * scale;
    for (uint32_t col = 0; col < padCols; ++col) {
        const char ch = (str && *str) ? *str++ : ' ';
        const unsigned idx = (ch >= 0x20 && ch <= 0x7E) ? static_cast<unsigned>(ch - 0x20) : 0u;
        const uint8_t *rows = kHudFont8x8[idx];
        const uint32_t gx = x0 + col * glyphW;
        if (gx + glyphW > fbW) break;
        for (uint32_t ry = 0; ry < 8u; ++ry) {
            const uint8_t bits = rows[ry];
            for (uint32_t sy = 0; sy < scale; ++sy) {
                const uint32_t py = y0 + ry * scale + sy;
                if (py >= fbH) continue;
                volatile uint32_t *line = fb + py * fbW + gx;
                for (uint32_t rx = 0; rx < 8u; ++rx) {
                    const uint32_t c = (bits & (0x80u >> rx)) ? fgColor : bgColor;
                    for (uint32_t sx = 0; sx < scale; ++sx) {
                        line[rx * scale + sx] = c;
                    }
                }
            }
        }
    }
}

static void renderHudOverlay() {
    // The on-screen HUD writes straight into native_legacy_gop_virtual, the
    // framebuffer mapping owned by NativeLegacyDisplay.  That mapping is set
    // up during late probe and can still be moved/replaced while the USB
    // thread is running; a 2026-11-27 boot showed a data abort here
    // (usb_debug_draw_hud -> drawHudString2x, far=0xfffffff88da61ac1) that
    // killed the USB console before the desktop came up.  The HUD is only a
    // debugging overlay -- the USB log channel is the real diagnostic -- so
    // make it opt-in.  Enable with usb-hud=1 when the mapping is known stable.
    unsigned hudEnabled = 0;
    // PE_parse_boot_argn() returns boolean_t (1 on success), never a byte count,
    // so the old "!= 8" test rejected every value and the HUD could not render.
    if (!PE_parse_boot_argn("usb-hud", &hudEnabled, sizeof(hudEnabled)) || !hudEnabled) return;
    if (!&native_legacy_gop_virtual || !native_legacy_gop_virtual) return;
    if (&native_gop_gpu_completions && native_gop_gpu_completions > 0u) return;
    const uint32_t w = (&native_legacy_gop_width && native_legacy_gop_width) ? native_legacy_gop_width : 2560u;
    const uint32_t h = (&native_legacy_gop_height && native_legacy_gop_height) ? native_legacy_gop_height : 1600u;
    if (w < 640u || h < 80u) return;
    volatile uint32_t *fb = reinterpret_cast<volatile uint32_t *>(static_cast<uintptr_t>(native_legacy_gop_virtual));
    drawHudString2x(fb, w, h, 16u, 12u, gUsbHudLine0, 0xFF00FFCCu, 0xFF0C141Eu, 96u);
    drawHudString2x(fb, w, h, 16u, 32u, gUsbHudLine1, 0xFFFFEE55u, 0xFF0C141Eu, 96u);
}

static void logStage(const char *msg) {
    if (msg) {
        strlcpy(gUsbHudLine0, msg, sizeof(gUsbHudLine0));
        renderHudOverlay();
    }
    if (&boot_progress_stage && boot_progress_stage) {
        boot_progress_stage(msg);
    }
}

static int epCmd(UsbHw &hw, unsigned dep, uint32_t cmd, uint32_t p0, uint32_t p1, uint32_t p2, uint32_t *rawOut = nullptr) {
    const uint32_t cfg = hw.rd(DWC3_GUSB2PHYCFG(0));
    const uint32_t drop = cfg & (DWC3_GUSB2PHYCFG_SUSPHY | DWC3_GUSB2PHYCFG_ENBLSLPM);
    if (drop) hw.wr(DWC3_GUSB2PHYCFG(0), cfg & ~drop);
    hw.wr(DWC3_DEPCMDPAR0(dep), p0);
    hw.wr(DWC3_DEPCMDPAR1(dep), p1);
    hw.wr(DWC3_DEPCMDPAR2(dep), p2);
    hw.wr(DWC3_DEPCMD(dep), cmd | DWC3_DEPCMD_CMDACT);
    int st = -1;
    for (unsigned i = 0; i < 20000; ++i) {
        const uint32_t v = hw.rd(DWC3_DEPCMD(dep));
        if (!(v & DWC3_DEPCMD_CMDACT)) {
            if (rawOut) *rawOut = v;
            st = static_cast<int>(DWC3_DEPCMD_STATUS(v));
            break;
        }
        IODelay(1);
    }
    if (drop) hw.wr(DWC3_GUSB2PHYCFG(0), cfg);
    hw.lastCmdSt = st;
    return st;
}

static void endDepTransfer(UsbHw &hw, unsigned dep, uint32_t &rscIdx, bool &busyFlag) {
    if (rscIdx != 0u) {
        (void)epCmd(hw, dep,
                    DWC3_DEPCMD_ENDTRANSFER | DWC3_DEPCMD_HIPRI_FORCERM |
                    DWC3_DEPCMD_CMDIOC | DWC3_DEPCMD_PARAM(rscIdx),
                    0, 0, 0);
        IODelay(100);
        rscIdx = 0u;
    }
    busyFlag = false;
}

static volatile uint32_t *ep0TrbPtr(UsbHw &hw, unsigned slot = 0) {
    return reinterpret_cast<volatile uint32_t *>(hw.dmaVirt + DMA_EP0_TRB_OFF + slot * 16u);
}

static void ep0SetTrb(UsbHw &hw, unsigned slot, uint64_t pa, uint32_t sz, uint32_t type, bool last) {
    volatile uint32_t *t = ep0TrbPtr(hw, slot);
    t[0] = static_cast<uint32_t>(pa);
    t[1] = static_cast<uint32_t>(pa >> 32);
    t[2] = sz;
    t[3] = type | DWC3_TRB_CTRL_ISP_IMI | (last ? (DWC3_TRB_CTRL_IOC | DWC3_TRB_CTRL_LST) : DWC3_TRB_CTRL_CHN);
}

static void ep0CommitHead(UsbHw &hw) {
    __asm__ volatile("dsb sy" ::: "memory");
    volatile uint32_t *t = ep0TrbPtr(hw, 0);
    t[3] = t[3] | DWC3_TRB_CTRL_HWO;
    usbCacheRange(hw.dmaVirt + DMA_EP0_TRB_OFF, 64u, 1);
}

static void ep0Start(UsbHw &hw, unsigned dep) {
    const uint64_t pa = hw.dmaPhys + DMA_EP0_TRB_OFF;
    (void)epCmd(hw, dep, DWC3_DEPCMD_STARTTRANSFER, static_cast<uint32_t>(pa >> 32), static_cast<uint32_t>(pa), 0);
}

static void ep0ArmSetup(UsbHw &hw) {
    hw.ep0Stage = 0;
    hw.ep0Armed = 0;
    hw.ep0Trbs  = 1;
    usbCacheRange(hw.dmaVirt + DMA_EP0_BUF_OFF, 64u, 1);
    ep0SetTrb(hw, 0, hw.dmaPhys + DMA_EP0_BUF_OFF, 8u, DWC3_TRBCTL_CONTROL_SETUP, true);
    ep0CommitHead(hw);
    ep0Start(hw, 0);
}

static void ep0Restart(UsbHw &hw) {
    (void)epCmd(hw, 0, DWC3_DEPCMD_SETSTALL, 0, 0, 0);
    (void)epCmd(hw, 0, DWC3_DEPCMD_CLEARSTALL, 0, 0, 0);
    ep0ArmSetup(hw);
}

static void ep0StartData(UsbHw &hw, unsigned dep, uint32_t len) {
    hw.ep0Stage = 1;
    hw.ep0Armed = len;
    const uint64_t bufPa = hw.dmaPhys + DMA_EP0_BUF_OFF;
    if (dep == 1u) {
        usbCacheRange(hw.dmaVirt + DMA_EP0_BUF_OFF, len ? len : 64u, 0);
        if (hw.ep0Zlp) {
            hw.ep0Zlp  = false;
            hw.ep0Trbs = 2;
            ep0SetTrb(hw, 1, bufPa, 0u, DWC3_TRBCTL_CONTROL_DATA, true);
            ep0TrbPtr(hw, 1)[3] |= DWC3_TRB_CTRL_HWO;
            __asm__ volatile("dsb sy" ::: "memory");
            ep0SetTrb(hw, 0, bufPa, len, DWC3_TRBCTL_CONTROL_DATA, false);
        } else {
            hw.ep0Trbs = 1;
            ep0SetTrb(hw, 0, bufPa, len, DWC3_TRBCTL_CONTROL_DATA, true);
        }
    } else {
        usbCacheRange(hw.dmaVirt + DMA_EP0_BUF_OFF, 64u, 1);
        hw.ep0Trbs = 1;
        // Synopsys DWC3 Databook 8.2.2: EP0 Control-Data OUT TRB size must be aligned to MaxPacketSize (64B)
        ep0SetTrb(hw, 0, bufPa, 64u, DWC3_TRBCTL_CONTROL_DATA, true);
    }
    ep0CommitHead(hw);
    ep0Start(hw, dep);
}

static void ep0StartStatus(UsbHw &hw, unsigned dep) {
    hw.ep0Stage = 3;
    hw.ep0Trbs  = 1;
    ep0SetTrb(hw, 0, hw.dmaPhys + DMA_EP0_BUF_OFF, 0u,
              hw.ep0Three ? DWC3_TRBCTL_CONTROL_STATUS3 : DWC3_TRBCTL_CONTROL_STATUS2, true);
    ep0CommitHead(hw);
    ep0Start(hw, dep);
}

static void armBulkOut(UsbHw &hw) {
    if (!hw.configured || hw.ep2Armed) return;
    usbCacheRange(hw.dmaVirt + DMA_EP2_BUF_OFF, hw.bulkMps, 1);
    volatile uint32_t *t = reinterpret_cast<volatile uint32_t *>(hw.dmaVirt + DMA_EP2_TRB_OFF);
    const uint64_t bufPa = hw.dmaPhys + DMA_EP2_BUF_OFF;
    const uint64_t trbPa = hw.dmaPhys + DMA_EP2_TRB_OFF;
    t[0] = static_cast<uint32_t>(bufPa);
    t[1] = static_cast<uint32_t>(bufPa >> 32);
    t[2] = hw.bulkMps;
    t[3] = DWC3_TRBCTL_NORMAL | DWC3_TRB_CTRL_CSP | DWC3_TRB_CTRL_ISP_IMI |
           DWC3_TRB_CTRL_IOC | DWC3_TRB_CTRL_LST;
    __asm__ volatile("dsb sy" ::: "memory");
    t[3] |= DWC3_TRB_CTRL_HWO;
    usbCacheRange(hw.dmaVirt + DMA_EP2_TRB_OFF, 64u, 1);
    uint32_t raw = 0;
    if (epCmd(hw, 2, DWC3_DEPCMD_STARTTRANSFER, static_cast<uint32_t>(trbPa >> 32),
              static_cast<uint32_t>(trbPa), 0, &raw) == 0) {
        hw.ep2RscIdx = DWC3_DEPCMD_RSC_IDX(raw);
        hw.ep2Armed  = true;
    }
}

static bool startBulkIn(UsbHw &hw, const uint8_t *data, uint32_t len) {
    if (!hw.configured || hw.ep3Busy || len == 0 || len > DMA_EP3_MAX_CHUNK) return false;
    memcpy(hw.dmaVirt + DMA_EP3_BUF_OFF, data, len);
    usbCacheRange(hw.dmaVirt + DMA_EP3_BUF_OFF, len, 0);
    volatile uint32_t *t0 = reinterpret_cast<volatile uint32_t *>(hw.dmaVirt + DMA_EP3_TRB_OFF);
    const uint64_t bufPa = hw.dmaPhys + DMA_EP3_BUF_OFF;
    const uint64_t trbPa = hw.dmaPhys + DMA_EP3_TRB_OFF;
    const bool needZlp = (len % hw.bulkMps) == 0u;
    if (needZlp) {
        volatile uint32_t *t1 = t0 + 4;
        t1[0] = static_cast<uint32_t>(bufPa);
        t1[1] = static_cast<uint32_t>(bufPa >> 32);
        t1[2] = 0u;
        t1[3] = DWC3_TRBCTL_NORMAL | DWC3_TRB_CTRL_ISP_IMI | DWC3_TRB_CTRL_IOC |
                DWC3_TRB_CTRL_LST | DWC3_TRB_CTRL_HWO;
        __asm__ volatile("dsb sy" ::: "memory");
        t0[0] = static_cast<uint32_t>(bufPa);
        t0[1] = static_cast<uint32_t>(bufPa >> 32);
        t0[2] = len;
        t0[3] = DWC3_TRBCTL_NORMAL | DWC3_TRB_CTRL_ISP_IMI | DWC3_TRB_CTRL_CHN;
    } else {
        t0[0] = static_cast<uint32_t>(bufPa);
        t0[1] = static_cast<uint32_t>(bufPa >> 32);
        t0[2] = len;
        t0[3] = DWC3_TRBCTL_NORMAL | DWC3_TRB_CTRL_ISP_IMI | DWC3_TRB_CTRL_IOC | DWC3_TRB_CTRL_LST;
    }
    __asm__ volatile("dsb sy" ::: "memory");
    t0[3] |= DWC3_TRB_CTRL_HWO;
    usbCacheRange(hw.dmaVirt + DMA_EP3_TRB_OFF, 64u, 1);
    uint32_t raw = 0;
    if (epCmd(hw, 3, DWC3_DEPCMD_STARTTRANSFER, static_cast<uint32_t>(trbPa >> 32),
              static_cast<uint32_t>(trbPa), 0, &raw) == 0) {
        hw.ep3RscIdx  = DWC3_DEPCMD_RSC_IDX(raw);
        hw.ep3Busy    = true;
        hw.ep3ArmTick = nowMs();
        return true;
    }
    return false;
}

static void programEp0(UsbHw &hw) {
    (void)epCmd(hw, 0, DWC3_DEPCMD_DEPSTARTCFG, 0, 0, 0);
    const uint32_t cfg = DWC3_DEPCFG_EP_TYPE(0) | DWC3_DEPCFG_MAX_PACKET_SIZE(64) | DWC3_DEPCFG_FIFO_NUMBER(0);
    const uint32_t ev  = DWC3_DEPCFG_XFER_COMPLETE_EN | DWC3_DEPCFG_XFER_NOT_READY_EN;
    (void)epCmd(hw, 0, DWC3_DEPCMD_SETEPCONFIG, cfg, ev | DWC3_DEPCFG_EP_NUMBER(0), 0);
    (void)epCmd(hw, 0, DWC3_DEPCMD_SETTRANSFRESOURCE, DWC3_DEPXFERCFG_NUM_XFER_RES(1), 0, 0);
    (void)epCmd(hw, 1, DWC3_DEPCMD_SETEPCONFIG, cfg, ev | DWC3_DEPCFG_EP_NUMBER(1), 0);
    (void)epCmd(hw, 1, DWC3_DEPCMD_SETTRANSFRESOURCE, DWC3_DEPXFERCFG_NUM_XFER_RES(1), 0, 0);
    hw.wr(DWC3_DALEPENA, DWC3_DALEPENA_EP(0) | DWC3_DALEPENA_EP(1));
    ep0ArmSetup(hw);
}

static void enableDataEndpoints(UsbHw &hw) {
    endDepTransfer(hw, 2, hw.ep2RscIdx, hw.ep2Armed);
    endDepTransfer(hw, 3, hw.ep3RscIdx, hw.ep3Busy);
    (void)epCmd(hw, 0, DWC3_DEPCMD_DEPSTARTCFG | DWC3_DEPCMD_PARAM(2), 0, 0, 0);
    const uint32_t ev = DWC3_DEPCFG_XFER_COMPLETE_EN | DWC3_DEPCFG_XFER_IN_PROGRESS_EN;
    // dep2 = EP1 OUT (0x01), FIFO 0
    (void)epCmd(hw, 2, DWC3_DEPCMD_SETEPCONFIG,
                DWC3_DEPCFG_EP_TYPE(2) | DWC3_DEPCFG_MAX_PACKET_SIZE(hw.bulkMps) | DWC3_DEPCFG_FIFO_NUMBER(0),
                ev | DWC3_DEPCFG_EP_NUMBER(2), 0);
    (void)epCmd(hw, 2, DWC3_DEPCMD_SETTRANSFRESOURCE, DWC3_DEPXFERCFG_NUM_XFER_RES(1), 0, 0);
    // dep3 = EP1 IN (0x81), dedicated TX FIFO 1
    (void)epCmd(hw, 3, DWC3_DEPCMD_SETEPCONFIG,
                DWC3_DEPCFG_EP_TYPE(2) | DWC3_DEPCFG_MAX_PACKET_SIZE(hw.bulkMps) | DWC3_DEPCFG_FIFO_NUMBER(1),
                ev | DWC3_DEPCFG_EP_NUMBER(3), 0);
    (void)epCmd(hw, 3, DWC3_DEPCMD_SETTRANSFRESOURCE, DWC3_DEPXFERCFG_NUM_XFER_RES(1), 0, 0);
    // dep5 = EP2 IN (0x82), dedicated TX FIFO 2, bInterval=9 -> bInterval_m1=8
    (void)epCmd(hw, 5, DWC3_DEPCMD_SETEPCONFIG,
                DWC3_DEPCFG_EP_TYPE(3) | DWC3_DEPCFG_MAX_PACKET_SIZE(16) | DWC3_DEPCFG_FIFO_NUMBER(2),
                ev | (8u << 16) | DWC3_DEPCFG_EP_NUMBER(5), 0);
    (void)epCmd(hw, 5, DWC3_DEPCMD_SETTRANSFRESOURCE, DWC3_DEPXFERCFG_NUM_XFER_RES(1), 0, 0);
    hw.wr(DWC3_DALEPENA, hw.rd(DWC3_DALEPENA) |
          DWC3_DALEPENA_EP(2) | DWC3_DALEPENA_EP(3) | DWC3_DALEPENA_EP(5));
    armBulkOut(hw);
}

static unsigned buildStringDesc(unsigned idx, uint8_t *out) {
    if (idx == 0) {
        out[0] = 4; out[1] = 3; out[2] = 0x09; out[3] = 0x04;
        return 4;
    }
    if (idx >= 4) return 0;
    const char *s = kUsbStrings[idx];
    unsigned n = 0;
    while (s[n] && n < 60) ++n;
    out[0] = static_cast<uint8_t>(2 + 2 * n);
    out[1] = 3;
    for (unsigned i = 0; i < n; ++i) {
        out[2 + 2 * i] = static_cast<uint8_t>(s[i]);
        out[3 + 2 * i] = 0;
    }
    return 2 + 2 * n;
}

static void handleEp0Setup(UsbHw &hw) {
    const uint8_t *setup = hw.dmaVirt + DMA_EP0_BUF_OFF;
    const uint8_t rt   = setup[0];
    const uint8_t req  = setup[1];
    const uint16_t val = static_cast<uint16_t>(setup[2] | (setup[3] << 8));
    const uint16_t len = static_cast<uint16_t>(setup[6] | (setup[7] << 8));

    hw.ep0Three     = (len != 0);
    hw.ep0In        = hw.ep0Three && ((rt & 0x80u) != 0u);
    hw.ep0Zlp       = false;
    hw.ep0StatusDep = hw.ep0In ? 0u : 1u;

    uint8_t *out = hw.dmaVirt + DMA_EP0_BUF_OFF;
    unsigned resp = 0;
    bool stall = false;

    if ((rt & 0x60u) == 0u) {
        switch (req) {
        case 0x00:  // GET_STATUS
            out[0] = 0; out[1] = 0; resp = 2; break;
        case 0x01:  // CLEAR_FEATURE
        case 0x03:  // SET_FEATURE
        case 0x0B:  // SET_INTERFACE
            break;
        case 0x05:  // SET_ADDRESS
            hw.wr(DWC3_DCFG, (hw.rd(DWC3_DCFG) & ~DWC3_DCFG_DEVADDR_MASK) | DWC3_DCFG_DEVADDR(val & 0x7Fu));
            break;
        case 0x06: {  // GET_DESCRIPTOR
            const unsigned dtype = val >> 8;
            if (dtype == 1u) {
                memcpy(out, kUsbCdcDeviceDesc, sizeof(kUsbCdcDeviceDesc));
                resp = sizeof(kUsbCdcDeviceDesc);
            } else if (dtype == 2u) {
                resp = usb_cdc_build_config_desc(out, hw.bulkMps);
            } else if (dtype == 3u) {
                resp = buildStringDesc(val & 0xFFu, out);
                if (!resp) stall = true;
            } else if (dtype == 6u) {  // DEVICE_QUALIFIER
                static const uint8_t kQual[10] = {10, 6, 0x00, 0x02, 0x02, 0x02, 0x00, 64, 1, 0};
                memcpy(out, kQual, 10);
                resp = 10;
            } else {
                stall = true;
            }
            break;
        }
        case 0x08:  // GET_CONFIGURATION
            out[0] = hw.configured; resp = 1; break;
        case 0x09:  // SET_CONFIGURATION
            hw.configured = static_cast<uint8_t>(val & 0xFFu);
            if (hw.configured) {
                ++hw.usbCfgCount;
                if (hw.usbCfgCount == 1u) {
                    logStage("usb: host SET_CONFIGURATION=1 complete");
                }
                enableDataEndpoints(hw);
            }
            break;
        default:
            stall = true; break;
        }
    } else if ((rt & 0x60u) == 0x20u) {
        if (req == 0x21u) {  // GET_LINE_CODING
            memcpy(out, hw.lineCoding, 7);
            resp = 7;
        } else if (req == 0x20u) {  // SET_LINE_CODING (7B OUT stage)
            resp = len > 64u ? 64u : len;
        } else if (req == 0x22u) {  // SET_CONTROL_LINE_STATE
            const bool prevDtr = (hw.lineState & 1u) != 0u;
            hw.lineState = val;
            if (val & 1u) {
                hw.hostReady = true;
                if (!prevDtr) hw.needReplay = true;
            } else {
                hw.hostReady = false;
            }
        } else if (req == 0x23u) {  // SEND_BREAK
        } else {
            stall = true;
        }
    } else {
        stall = true;
    }

    if (stall) {
        ep0Restart(hw);
        return;
    }
    if (!hw.ep0Three) {
        hw.ep0Stage = 2;
        return;
    }
    if (hw.ep0In) {
        if (resp > len) resp = len;
        hw.ep0Zlp = (resp != 0u) && (resp < len) && ((resp % 64u) == 0u);
        ep0StartData(hw, 1u, resp);
    } else {
        ep0StartData(hw, 0u, len > 64u ? 64u : len);
    }
}

struct TerminalSession {
    UsbHw hw;
    UsbReplyRing reply;
    UsbScreenState screen;
    IOBufferMemoryDescriptor *replyMem = nullptr;
    IOBufferMemoryDescriptor *rgbMem   = nullptr;
    OSSharedPtr<IOMemoryMap> ramoopsMap;
    volatile const uint8_t *ramoops    = nullptr;
    uint32_t lastRamoopsPos            = 0;
    bool pendingFastboot               = false;
    char cmdLine[256]                  = {};
    unsigned cmdLen                    = 0;
};

static void replayRamoops(TerminalSession &s, bool currentBootOnly) {
    if (!s.ramoops) return;
    volatile const uint32_t *hdr = reinterpret_cast<volatile const uint32_t *>(s.ramoops);
    const uint32_t sig = hdr[0], start = hdr[1], size = hdr[2];
    if (sig != J716F_RAMOOPS_SIG || start >= J716F_RAMOOPS_DATA || size > J716F_RAMOOPS_DATA) return;
    s.lastRamoopsPos = start;
    if (size == 0u) return;

    const volatile uint8_t *ring = s.ramoops + J716F_RAMOOPS_HEAD;
    const uint32_t oldest = (size < J716F_RAMOOPS_DATA) ? 0u : start;
    uint32_t beginOff = 0u;
    if (currentBootOnly) {
        static const char kMarker[] = "boot_progress_init";
        const uint32_t mLen = sizeof(kMarker) - 1u;
        for (uint32_t pos = size; pos >= mLen; --pos) {
            const uint32_t base = pos - mLen;
            bool match = true;
            for (uint32_t k = 0; k < mLen; ++k) {
                if (ring[(oldest + base + k) % J716F_RAMOOPS_DATA] != static_cast<uint8_t>(kMarker[k])) {
                    match = false; break;
                }
            }
            if (match) {
                beginOff = base > 6u ? base - 6u : 0u;
                break;
            }
            if (pos == mLen) break;
        }
    }
    const uint32_t toSend = size - beginOff;
    if (toSend > s.reply.freeBytes() - 256u) {
        beginOff = size - (s.reply.freeBytes() - 512u);
    }
    s.reply.writeStr("\r\n[usb] === TB-J716F ramoops replay begin ===\r\n");
    for (uint32_t i = beginOff; i < size; ++i) {
        const uint8_t ch = ring[(oldest + i) % J716F_RAMOOPS_DATA];
        (void)s.reply.write(&ch, 1u);
    }
    s.reply.writeStr("\r\n[usb] === TB-J716F ramoops replay end ===\r\n");
}

static void handleCommand(TerminalSession &s, const char *raw) {
    while (*raw == ' ' || *raw == '\t') ++raw;
    if (!*raw) return;
    char buf[512];

    if (strEq(raw, "boot.state")) {
        char probeClass[64] = {}, startClass[64] = {};
        memcpy(probeClass, nio_match_probe_class, sizeof(probeClass) - 1);
        memcpy(startClass, nio_match_start_class, sizeof(startClass) - 1);
        snprintf(buf, sizeof(buf),
                 "[usb] BOOTSTATE: stage=%u startup_phase=%u callback=0x%llx provider=real-xnu8796\r\n",
                 nio_boot_stage, nio_boot_startup_phase, nio_boot_startup_function);
        s.reply.writeStr(buf);
        snprintf(buf, sizeof(buf),
                 "[usb] WDTPOL: policy=%d vmkick=%d owner=%d\r\n",
                 (&sheng_watchdog_policy_status ? sheng_watchdog_policy_status : -99),
                 (&sheng_boot_vm_swap_kick_status ? sheng_boot_vm_swap_kick_status : -99),
                 (&native_owner_data_status ? native_owner_data_status : -99));
        s.reply.writeStr(buf);
        snprintf(buf, sizeof(buf), "[usb] TRUSTCACHE: stage=%u provider=real-xnu8796 (1=runtime-enter 2=lock-ready 3=static-load-return)\r\n",
                 nio_trust_cache_stage);
        s.reply.writeStr(buf);
        snprintf(buf, sizeof(buf), "[usb] SECURITY: stage=%u img4_version=%u amfi_trustcache_version=%u owner_mode=%u provider=original20F66 (1=img4-enter 2=img4-registered 3=amfi-enter 4=amfi-registered)\r\n",
                 nio_security_stage, nio_security_img4_version, nio_security_amfi_version, nio_security_owner_mode);
        s.reply.writeStr(buf);
        snprintf(buf, sizeof(buf), "[usb] SANDBOX: provider=original20F66 load=%d registered=%u init_calls=%u bsd_calls=%u error=%d ops_version=%u ops=%llx sample=racy\r\n",
                 nio_sandbox_load_status, nio_sandbox_policy_registered,
                 nio_sandbox_policy_init_calls, nio_sandbox_policy_bsd_calls,
                 nio_sandbox_policy_error, nio_sandbox_policy_ops_version,
                 static_cast<unsigned long long>(nio_sandbox_policy_ops));
        s.reply.writeStr(buf);
        snprintf(buf, sizeof(buf), "[usb] PAGEGEOM: vm_shift=%d user32_shift=%u required=12 provider=real-xnu8796\r\n",
                 PAGE_SHIFT_CONST, page_shift_user32);
        s.reply.writeStr(buf);
        snprintf(buf, sizeof(buf),
                 "[usb] MATCHSTATE: probe_enter=%u probe_return=%u last_probe=%s start_enter=%u start_return=%u last_start=%s sample=racy\r\n",
                 nio_match_probe_enter, nio_match_probe_return, probeClass,
                 nio_match_start_enter, nio_match_start_return, startClass);
        s.reply.writeStr(buf);
        snprintf(buf, sizeof(buf), "[usb] UFSSTATE: probes=%u matched=%u root_step=%u\r\n",
                 native_ufs_probe_calls, native_ufs_matched, native_ufs_root_step);
        s.reply.writeStr(buf);
        snprintf(buf, sizeof(buf), "[usb] ROOTBIND: apple_autherr=%d local_decision=%d readonly=%d accepted=%d pin_status=%u pin_windows=%u pin_bytes=%llu trust=local-content-not-apple-seal\r\n",
                 native_owner_root_apple_autherr, native_owner_root_decision,
                 native_owner_root_readonly, native_owner_root_accepted,
                 native_ufs_pin_status, native_ufs_pin_windows,
                 (unsigned long long)native_ufs_pin_bytes);
        s.reply.writeStr(buf);
        s.reply.writeStr("[usb] STAGEMAP: 10/11=iokit 20/21=early_boot 30/31=interrupts 40/41=commpage 50/51=mac_policy 60/61=iokit_lockdown 70/71=kperf 80/81=bsd_init\r\n");
    } else if (strEq(raw, "cache.state")) {
        uint64_t row[24] = {};
        const int rc = nio_cache_snapshot(row, 24);
        if (rc || row[0] != 1) {
            snprintf(buf, sizeof(buf), "[usb] CACHE: rc=%d unavailable\r\n", rc);
        } else {
            snprintf(buf, sizeof(buf), "[usb] CACHE: provider=real-kern_exec-SystemOS stage=%lld status=%lld mount_status=%lld readonly=%llu authorized=%llu root_recheck=%llu native_union=%llu flags=%llx selected=%llx mounted=%llx original_root=%llx current_root=%llx path_status=%lld path_bound=%llu sample=racy\r\n",
                     (long long)row[1], (long long)row[2], (long long)row[3], row[4], row[5], row[6], row[7], row[8],
                     row[9], row[10], row[11], row[12], (long long)row[13], row[14]);
        }
        s.reply.writeStr(buf);
    } else if (strEq(raw, "ramdata.state")) {
        uint64_t row[16] = {};
        const int rc=nio_data_snapshot(row,16);
        if(rc || row[0]!=1) snprintf(buf,sizeof(buf),"[usb] RAMDATA: rc=%d unavailable\r\n",rc);
        else snprintf(buf,sizeof(buf),"[usb] RAMDATA: provider=real20F66-volatile-only stage=%llu status=%lld readonly=%lld device=%llx seed_base=%llx bytes=%llu ready=%u sparse=%u volatile_only=%u reads=%llu writes=%llu failures=%llu resident=%llu locale_stage=%lld locale_status=%lld locale_bytes=%llu sample=racy\r\n",
                      row[1],(long long)row[2],(long long)row[3],row[4],row[5],row[6],native_ram_block_ready,native_ram_block_sparse,native_ram_volatile_only,
                      native_ram_block_reads,native_ram_block_writes,native_ram_block_failures,native_ram_block_resident_bytes,
                      (long long)row[12],(long long)row[13],row[14]);
        s.reply.writeStr(buf);
    } else if (strEq(raw, "aes.state")) {
        snprintf(buf, sizeof(buf), "[usb] AES: provider=real-SoftwareAES20F66 kat=%u interface=%u registered=%u completed=%u unsupported_key=%u last_selector=%x nonce_uses=%u fairplay_uses=%u bytes=%llu ticks=%llu software-keys-only=1 apple-hardware-key=0\r\n",
                 native_aes_kat_status, native_aes_interface_status, native_aes_registered,
                 native_aes_completed, native_aes_unsupported_key, native_aes_last_unsupported_selector,
                 native_aes_nonce_key_uses, native_aes_fairplay_key_uses,
                 (unsigned long long)native_aes_bytes, (unsigned long long)native_aes_ticks);
        s.reply.writeStr(buf);
    } else if (strEq(raw, "services")) {
        if (&nio_hid_stage) {
            snprintf(buf,sizeof(buf),"[usb] HIDLOAD: stage=%u family=%d event=%d\r\n",
                     nio_hid_stage, &nio_hid_family_status ? nio_hid_family_status : -1,
                     &nio_hid_event_status ? nio_hid_event_status : -1);
            s.reply.writeStr(buf);
        }
        // Registry instances, not merely metaclasses or BSD processes. Never wait.
        static const char *const classes[] = {
            "IOMobileFramebuffer", "IOMobileFramebufferService", "IOMobileFramebufferLegacy",
            "IOCoreSurfaceRoot", "IOSurfaceRoot", "IOAcceleratorES", "AGXAccelerator",
            "AppleKeyStore", "IOHIDSystem", "IOHIDEventSystem", "IOHIDEventService",
            "IOHIDResource", "IOHIDDevice", "IOHIDEventDriver", "ArmCpu", "AppleARMCPU", "NativeUfs",
            "AppleImage4", "IOAESAccelerator", "NativeAES"};
        for (unsigned k=0;k<sizeof(classes)/sizeof(classes[0]);++k) {
            OSDictionary *match=IOService::serviceMatching(classes[k]);
            OSIterator *it=match ? IOService::getMatchingServices(match) : nullptr;
            unsigned count=0;
            if(it) {
                OSObject *object=nullptr;
                while(count<16 && (object=it->getNextObject())) {
                    IOService *service=OSDynamicCast(IOService,object);
                    if(!service)continue;
                    IOService *provider=service->getProvider();
                    snprintf(buf,sizeof(buf),"[usb] SERVICE: match=%s class=%s name=%s provider=%s\r\n",
                             classes[k],service->getMetaClass()->getClassName(),service->getName(),
                             provider ? provider->getName() : "-");
                    s.reply.writeStr(buf);++count;
                }
                it->release();
            }
            if(match)match->release();
            snprintf(buf,sizeof(buf),"[usb] SERVICES: match=%s count=%u limit=16\r\n",classes[k],count);
            s.reply.writeStr(buf);
        }
    } else if (strEq(raw, "procs")) {
        const uint32_t np = &nprocs ? nprocs : 0u;
        const void *ip = &initproc ? initproc : nullptr;
        char name[32] = {0};
        if (&proc_name) proc_name(1, name, (int)sizeof(name));
        snprintf(buf, sizeof(buf), "[usb] PROCS: nprocs=%u initproc=%p pid1=%s\r\n", np, ip, name);
        s.reply.writeStr(buf);
        // (fresh rebuild 836: ensure the process-name walk is compiled into this kernel)
        // List every live process by walking PIDs with the exported proc_find/
        // proc_name/proc_rele API (no allproc lock, no private layout). The
        // desktop check needs the actual daemon set, not just a count: the
        // official j716f check requires launchd/backboardd/SpringBoard/
        // runningboardd/usermanagerd/lsd/securityd/mobileassetd/logd.
        if (&proc_find && &proc_rele && &proc_name) {
            static const char *const kRequired[] = {
                "launchd", "backboardd", "SpringBoard", "runningboardd",
                "usermanagerd", "lsd", "securityd", "mobileassetd", "logd"};
            unsigned found = 0, listed = 0;
            for (int pid = 1; pid <= 2048 && listed < np + 64u; ++pid) {
                struct proc *p = proc_find(pid);
                if (!p) continue;
                char nm[32] = {0};
                proc_name(pid, nm, (int)sizeof(nm));
                proc_rele(p);
                if (!nm[0]) continue;
                ++listed;
                for (const char *req : kRequired)
                    if (!strcmp(nm, req)) { ++found; break; }
                snprintf(buf, sizeof(buf), "[usb] PROC %d %s\r\n", pid, nm);
                s.reply.writeStr(buf);
            }
            snprintf(buf, sizeof(buf), "[usb] PROCS: listed=%u required=%u/9\r\n", listed, found);
            s.reply.writeStr(buf);
        } else {
            s.reply.writeStr("[usb] PROCS: proc_find/name/rele unavailable\r\n");
        }
    } else if (strEq(raw, "process.state") || strStarts(raw, "process.state ")) {
        const char *p = raw + 13;
        unsigned pid = 1, digits = 0;
        bool valid = true;
        if (*p) {
            while (*p == ' ' || *p == '\t') ++p;
            pid = 0;
            while (*p >= '0' && *p <= '9') {
                if (++digits > 4) { valid = false; break; }
                pid = pid * 10u + unsigned(*p++ - '0');
            }
            while (*p == ' ' || *p == '\t') ++p;
            valid = valid && digits && !*p && pid && pid <= 2048;
        }
        if (!valid) {
            s.reply.writeStr("[usb] PROCESS: invalid-pid range=1..2048\r\n");
        } else {
            constexpr unsigned headerWords = 8, rowWords = 40, maxRows = 8;
            constexpr unsigned words = headerWords + rowWords * maxRows;
            uint64_t *values = static_cast<uint64_t *>(IOMallocZero(words * sizeof(uint64_t)));
            if (!values) {
                s.reply.writeStr("[usb] PROCESS: allocation-failed\r\n");
            } else {
                const int rc = nio_process_thread_snapshot(pid, values, words);
                snprintf(buf, sizeof(buf), "[usb] PROCESS: pid=%u rc=%d provider=real-xnu8796-readonly\r\n", pid, rc);
                s.reply.writeStr(buf);
                if (!rc && values[0] == 2 && values[1] <= maxRows && values[7] == pid) {
                    snprintf(buf, sizeof(buf), "[usb] TASK: pid=%u threads=%llu sampled=%llu busy=%llu suspend=%llu unix=%llu mach=%llu\r\n",
                             pid, values[2], values[1], values[3], values[4], values[5], values[6]);
                    s.reply.writeStr(buf);
                    for (unsigned i = 0; i < unsigned(values[1]); ++i) {
                        const uint64_t *row = values + headerWords + i * rowWords;
                        snprintf(buf, sizeof(buf), "[usb] THREAD: pid=%u tid=%llu state=%llx hint=%llu event=%llx continuation=%llx switches=%llu unix=%llu mach=%llu pri=%lld suspend=%lld saved_rc=%llu\r\n",
                                 pid, row[0], row[1], row[2], row[3], row[4], row[5], row[6], row[7],
                                 (long long)row[8], (long long)row[9], row[10]);
                        s.reply.writeStr(buf);
                        snprintf(buf, sizeof(buf), "[usb] SCHED: tid=%llu runq=%lld last=%lld chosen=%lld bound=%lld last_state=%lld last_active=%llu active_mask=%llx flags=%llx ast=%llx last_run=%llu made_runnable=%llu wait_result=%lld options=%llx p_switch=%llu sample=racy\r\n",
                                 row[0], (long long)row[24], (long long)row[25], (long long)row[26],
                                 (long long)row[27], (long long)row[28], row[29], row[34], row[30], row[31],
                                 row[32], row[33], (long long)row[35], row[36], row[37]);
                        s.reply.writeStr(buf);
                        if (!row[10]) {
                            snprintf(buf, sizeof(buf), "[usb] USER: pid=%u tid=%llu pc=%llx lr=%llx sp=%llx fp=%llx trap=%llx\r\n",
                                     pid, row[0], row[11], row[12], row[13], row[14], row[15]);
                            s.reply.writeStr(buf);
                            snprintf(buf, sizeof(buf), "[usb] ARGS: tid=%llu x0=%llx x1=%llx x2=%llx x3=%llx x4=%llx x5=%llx x6=%llx x7=%llx\r\n",
                                     row[0], row[16], row[17], row[18], row[19], row[20], row[21], row[22], row[23]);
                            s.reply.writeStr(buf);
                        }
                    }
                } else if (!rc) {
                    s.reply.writeStr("[usb] PROCESS: malformed-core-snapshot\r\n");
                }
                IOFree(values, words * sizeof(uint64_t));
            }
        }
    } else if (strEq(raw, "execution.state")) {
        s.reply.writeStr("[usb] EXECUTION: provider=real-xnu8796-exception-entry kinds=0:irq,1:sync latest-per-cpu not-live-registers\r\n");
        for (unsigned cpu = 0; cpu < 8; ++cpu) {
            for (unsigned kind = 0; kind < 2; ++kind) {
                uint64_t row[16] = {};
                const int rc = nio_execution_snapshot(cpu, kind, row, 16);
                if (!rc && row[0] && !(row[0] & 1)) {
                    snprintf(buf, sizeof(buf), "[usb] EXEC: cpu=%u kind=%u gen=%llu tid=%llu pc=%llx lr=%llx sp=%llx fp=%llx cpsr=%llx x16=%llx x0=%llx x1=%llx time=%llu event=%llx far=%llx state=%llx unix=%llu mach=%llu\r\n",
                             cpu, kind, row[0], row[1], row[2], row[3], row[4], row[5], row[6], row[7],
                             row[8], row[9], row[10], row[11], row[12], row[13], row[14], row[15]);
                    s.reply.writeStr(buf);
                } else {
                    snprintf(buf, sizeof(buf), "[usb] EXEC: cpu=%u kind=%u rc=%d stable=0\r\n", cpu, kind, rc ? rc : 22);
                    s.reply.writeStr(buf);
                }
            }
        }
    } else if (strEq(raw, "exit.state")) {
        constexpr unsigned words = 200;
        auto *row = static_cast<uint64_t *>(IOMallocZero(words * sizeof(uint64_t)));
        if (!row) {
            s.reply.writeStr("[usb] EXITSTATE: allocation-failed\r\n");
        } else {
            const int rc = nio_exit_snapshot(row, words);
            bool valid = !rc && row[0] == 1 && row[1] == 8 && row[2] <= 8 && row[3] <= 8 && row[2] + row[3] <= 8;
            unsigned present = 0;
            for (unsigned slot = 0; valid && slot < 8; ++slot) {
                const uint64_t *r = row + 8 + slot * 24;
                if (!r[0]) continue;
                ++present;
                valid = !(r[0] & 1) && r[1] == 1 && r[2] >= 1 && r[2] <= 19 &&
                    r[3] >= 1 && r[3] <= 2048 && (r[3] & 7) == slot && (r[3] == 1 || r[4] == 1);
            }
            valid = valid && present == row[2];
            if (!valid) {
                snprintf(buf, sizeof(buf), "[usb] EXITSTATE: rc=%d malformed-or-unavailable\r\n", rc);
                s.reply.writeStr(buf);
            } else {
                snprintf(buf, sizeof(buf), "[usb] EXITSTATE: provider=real-xnu8796-original-exit slots=%llu present=%llu busy=%llu overwritten-on-pid-collision=1\r\n", row[1], row[2], row[3]);
                s.reply.writeStr(buf);
                for (unsigned slot = 0; slot < 8; ++slot) {
                    const uint64_t *r = row + 8 + slot * 24;
                    if (!r[0]) continue;
                    char name[32] = {};
                    for (unsigned i = 0; i < 31; ++i) {
                        unsigned ch = unsigned(r[20 + i / 8] >> ((i % 8) * 8)) & 255;
                        if (!ch) break;
                        name[i] = ch >= 32 && ch < 127 ? static_cast<char>(ch) : '?';
                    }
                    snprintf(buf, sizeof(buf), "[usb] EXITROW: pid=%llu ppid=%llu name=%s gen=%llu stage=%llu tid=%llu rv=%llx stat=%llu flags=%llx lflags=%llx crash=%llx time=%llu result=%lld ns=%llu code=%llx reason_flags=%llx own_exit_thread=%llu xstat=%llx\r\n",
                             r[3], r[4], name, r[0], r[2], r[5], r[6], r[7], r[8], r[9], r[10], r[11],
                             (long long)r[12], r[13], r[14], r[15], r[16], r[17]);
                    s.reply.writeStr(buf);
                }
                s.reply.writeStr("[usb] EXITMAP: 1=exit-enter 2/3=transaction 4/5=signal-lock 6/7=prepare 8/9=critical 10/11=coredump 12/13=sync 14/15=perf 16=prepare-return 17/18=task-terminate 19=proc-exit\r\n");
            }
            IOFree(row, words * sizeof(uint64_t));
        }
    } else if (strEq(raw, "desktop.exit")) {
        auto *row = static_cast<uint64_t *>(IOMallocZero(128 * sizeof(uint64_t)));
        if (!row) {
            s.reply.writeStr("[usb] DESKEXIT: allocation-failed\r\n");
        } else {
            static const char *const names[8] = {"SpringBoard", "backboardd", "lsd", "securityd",
                "mobileassetd", "tccd", "keybagd", "tzinit"};
            s.reply.writeStr("[usb] DESKEXIT: provider=real-xnu8796-original-exit-context slots=8 latest-per-name own-saved-context-not-guaranteed-fault-PC\r\n");
            for (unsigned slot = 0; slot < 8; ++slot) {
                const int rc = nio_desktop_exit_snapshot(slot, row, 128);
                bool valid = !rc && row[0] && !(row[0] & 1) && row[1] == 1 && row[2] == slot &&
                    row[3] >= 1 && row[3] <= 0x7fffffffULL && row[4] == 1 &&
                    row[12] <= 1 && row[23] <= 3 && row[24] <= 511 && row[25] <= 1 && row[27] <= 1 &&
                    (!row[12] || row[27] == 1);
                char name[32] = {};
                for (unsigned i = 0; valid && i < 31; ++i) {
                    unsigned ch = unsigned(row[28 + i / 8] >> ((i % 8) * 8)) & 255;
                    if (!ch) break;
                    name[i] = ch >= 32 && ch < 127 ? static_cast<char>(ch) : '?';
                }
                valid = valid && strEq(name, names[slot]);
                if (!valid) {
                    snprintf(buf, sizeof(buf), "[usb] DESKROW: slot=%u name=%s rc=%d stable=0 malformed-or-unavailable\r\n", slot, names[slot], rc ? rc : 22);
                    s.reply.writeStr(buf);
                    continue;
                }
                snprintf(buf, sizeof(buf), "[usb] DESKROW: slot=%u name=%s gen=%llu pid=%llu ppid=%llu uniqueid=%llu tid=%llu rv=%llx ns=%llu code=%llx flags=%llx time=%llu self=%llu saved=%llu desc_status=%llu desc_bytes=%llu desc_truncated=%llu original_bytes=%llu\r\n",
                         slot, name, row[0], row[3], row[4], row[5], row[6], row[7], row[8], row[9], row[10], row[11], row[27],
                         row[12], row[23], row[24], row[25], row[26]);
                s.reply.writeStr(buf);
                snprintf(buf, sizeof(buf), "[usb] DESKUSER: slot=%u pid=%llu pc=%llx lr=%llx sp=%llx fp=%llx cpsr=%llx x16=%llx x0=%llx x1=%llx x2=%llx x3=%llx context=exit-entry\r\n",
                         slot, row[3], row[13], row[14], row[15], row[16], row[17], row[18], row[19], row[20], row[21], row[22]);
                s.reply.writeStr(buf);
                snprintf(buf, sizeof(buf), "[usb] DESKDESC: slot=%u name=%s ", slot, name);
                s.reply.writeStr(buf);
                for (unsigned i = 0; i < row[24]; ++i) {
                    unsigned ch = unsigned(row[32 + i / 8] >> ((i % 8) * 8)) & 255;
                    if (ch >= 32 && ch < 127 && ch != 92) {
                        char text[2] = {char(ch), 0}; s.reply.writeStr(text);
                    } else {
                        char text[5]; snprintf(text, sizeof(text), "\\x%02x", ch); s.reply.writeStr(text);
                    }
                }
                s.reply.writeStr("\r\n");
            }
            IOFree(row, 128 * sizeof(uint64_t));
        }
    } else if (strEq(raw, "abort.state")) {
        // The core copied only original kernel-owned kcdata, never USB user reads.
        uint64_t *row = static_cast<uint64_t *>(IOMallocZero(208 * sizeof(uint64_t)));
        if (!row) {
            s.reply.writeStr("[usb] ABORT: allocation-failed\r\n");
        } else {
            const int rc = nio_abort_snapshot(row, 208);
            const bool valid = !rc && row[0] && !(row[0] & 1) && row[1] == 1 &&
                               row[2] >= 1 && row[2] <= 2 && row[3] == 1 &&
                               row[9] <= 1023 && row[10] <= 1 && row[11] <= 3 &&
                               row[12] <= 512 && row[13] <= 1;
            if (!valid) {
                snprintf(buf, sizeof(buf), "[usb] ABORT: rc=%d stable=0 malformed-or-unavailable\r\n", rc);
                s.reply.writeStr(buf);
            } else {
                snprintf(buf, sizeof(buf), "[usb] ABORT: provider=real-xnu8796-original-kcdata gen=%llu stage=%llu pid=%llu namespace=%llu code=%llu flags=%llx requested=%llu original_flags=%llx desc_bytes=%llu desc_truncated=%llu payload_status=%llu payload_bytes=%llu payload_truncated=%llu\r\n",
                         row[0], row[2], row[3], row[4], row[5], row[6], row[7], row[8],
                         row[9], row[10], row[11], row[12], row[13]);
                s.reply.writeStr(buf);
                s.reply.writeStr("[usb] ABORT_DESC: ");
                // Escape controls so a user-supplied reason cannot forge protocol rows.
                for (unsigned int i = 0; i < row[9]; ++i) {
                    unsigned int ch = unsigned((row[16 + i / 8] >> ((i % 8) * 8)) & 255);
                    if (ch >= 32 && ch < 127 && ch != 92) {
                        char text[2] = {char(ch), 0}; s.reply.writeStr(text);
                    } else {
                        char text[5]; snprintf(text, sizeof(text), "\\x%02x", ch); s.reply.writeStr(text);
                    }
                }
                s.reply.writeStr("\r\n[usb] ABORT_PAYLOAD: ");
                for (unsigned int i = 0; i < row[12]; ++i) {
                    unsigned int ch = unsigned((row[144 + i / 8] >> ((i % 8) * 8)) & 255);
                    char text[3]; snprintf(text, sizeof(text), "%02x", ch); s.reply.writeStr(text);
                }
                s.reply.writeStr("\r\n");
            }
            IOFree(row, 208 * sizeof(uint64_t));
        }
    } else if (strEq(raw, "sysctl.state")) {
        uint64_t row[32] = {};
        const int rc = nio_sysctl_snapshot(row, 32);
        if (!rc && row[0] && !(row[0] & 1) && row[1] == 1 && row[3] == 1 &&
            row[2] >= 1 && row[2] <= 11) {
            snprintf(buf, sizeof(buf), "[usb] SYSCTL: provider=real-xnu8796-sysctl gen=%llu stage=%llu pid=%llu namelen=%llu handler=%llx oid=%lld kind=%llx result=%lld\r\n",
                     row[0], row[2], row[3], row[4], row[13], (long long)row[14], row[15], (long long)row[16]);
            s.reply.writeStr(buf);
            snprintf(buf, sizeof(buf), "[usb] MIB: %lld %lld %lld %lld %lld %lld %lld %lld bounded=8\r\n",
                     (long long)row[5], (long long)row[6], (long long)row[7], (long long)row[8],
                     (long long)row[9], (long long)row[10], (long long)row[11], (long long)row[12]);
            s.reply.writeStr(buf);
            s.reply.writeStr("[usb] SYSCTLMAP: 1/2=copyin 3/4=geometry-lock 5/6=mac-check 7/8=node-lock 9/10=handler 11=return\r\n");
        } else {
            snprintf(buf, sizeof(buf), "[usb] SYSCTL: rc=%d stable=0 malformed-or-unavailable\r\n", rc ? rc : 22);
            s.reply.writeStr(buf);
        }
    } else if (strEq(raw, "display2")) {
        snprintf(buf, sizeof(buf),
                 "[usb] DISP2: init=%u probe=%u attach=%u start=%u dt=%u reg=%u props=%u pm_stage=%u pm_calls=%u pm_ord=%u pm_status=%d surf=%d/%u meta=%d video=0x%llx\r\n",
                 &native_legacy_init_result ? native_legacy_init_result : 0u,
                 &native_legacy_probe_match ? native_legacy_probe_match : 0u,
                 &native_legacy_attach_result ? native_legacy_attach_result : 0u,
                 &native_legacy_start_result ? native_legacy_start_result : 0u,
                 &native_legacy_dt_attached ? native_legacy_dt_attached : 0u,
                 &native_legacy_registration_calls ? native_legacy_registration_calls : 0u,
                 &native_legacy_properties_length ? native_legacy_properties_length : 0u,
                 &native_legacy_pm_stage ? native_legacy_pm_stage : 0u,
                 &native_legacy_pm_calls ? native_legacy_pm_calls : 0u,
                 &native_legacy_pm_ordinal ? native_legacy_pm_ordinal : 0u,
                 &native_legacy_pm_status ? native_legacy_pm_status : -999,
                 &native_legacy_surface_status ? native_legacy_surface_status : -999,
                 &native_legacy_surface_found ? native_legacy_surface_found : 0u,
                 &native_legacy_meta_status ? native_legacy_meta_status : -999,
                 &native_legacy_video_base ? (unsigned long long)native_legacy_video_base : 0ULL);
        s.reply.writeStr(buf);
    } else if (strEq(raw, "staged") || strEq(raw, "staged.apps")) {
        snprintf(buf,sizeof(buf),"[usb] STAGED: stage=%d dirs=%d files=%d failed=%d error=%d\r\n",
            &native_staged_apps_stage?native_staged_apps_stage:-1,
            &native_staged_apps_dirs?native_staged_apps_dirs:-1,
            &native_staged_apps_files?native_staged_apps_files:-1,
            &native_staged_apps_failed?native_staged_apps_failed:-1,
            &native_staged_apps_error?native_staged_apps_error:-1);
        s.reply.writeStr(buf);
    } else if (strEq(raw, "iconstate")) {
        snprintf(buf,sizeof(buf),"[usb] ICONSTATE: status=%d (bytes written or -errno; -2=writer unlinked)\r\n",
            &native_iconstate_status?native_iconstate_status:-1);
        s.reply.writeStr(buf);
    } else if (strEq(raw, "apps")) {
        snprintf(buf,sizeof(buf),
            "[usb] APPS: union=%d/%d staged=%d/%d ls=%d\r\n",
            &native_staged_union_stage?native_staged_union_stage:0,
            &native_staged_union_status?native_staged_union_status:-1,
            &native_staged_apps_stage?native_staged_apps_stage:0,
            &native_staged_apps_files?native_staged_apps_files:0,
            &native_ls_store_status?native_ls_store_status:-1);
        s.reply.writeStr(buf);
    } else if (strEq(raw, "wcn") || strEq(raw, "wcn.status")) {
        if (&j716f_wcn_snapshot) {
            static char wbuf[4096];
            j716f_wcn_snapshot(wbuf, sizeof(wbuf));
            s.reply.writeStr(wbuf);
        } else s.reply.writeStr("[usb] WCN: unavailable\r\n");
    } else if (strEq(raw, "wcn.wifi")) {
        if (&j716f_wcn_wifi_probe_now && &j716f_wcn_snapshot) {
            const int rc = j716f_wcn_wifi_probe_now();
            snprintf(buf, sizeof(buf), "[usb] WCN.WIFI: rc=%d\r\n", rc);
            s.reply.writeStr(buf);
            static char wbuf[8192];
            j716f_wcn_snapshot(wbuf, sizeof(wbuf));
            s.reply.writeStr(wbuf);
        } else s.reply.writeStr("[usb] WCN.WIFI: unavailable\r\n");
    } else if (strEq(raw, "wcn.wifi.smmu")) {
        if (&j716f_wcn_wifi_smmu_now && &j716f_wcn_snapshot) {
            const int rc = j716f_wcn_wifi_smmu_now();
            snprintf(buf, sizeof(buf), "[usb] WCN.WIFI.SMMU: rc=%d\r\n", rc);
            s.reply.writeStr(buf);
            static char wbuf[8192];
            j716f_wcn_snapshot(wbuf, sizeof(wbuf));
            s.reply.writeStr(wbuf);
        } else s.reply.writeStr("[usb] WCN.WIFI.SMMU: unavailable\r\n");
    } else if (strEq(raw, "wcn.wifi.fw")) {
        if (&j716f_wcn_wifi_fw_now && &j716f_wcn_snapshot) {
            const int rc = j716f_wcn_wifi_fw_now();
            snprintf(buf, sizeof(buf), "[usb] WCN.WIFI.FW: rc=%d\r\n", rc);
            s.reply.writeStr(buf);
            static char wbuf[8192];
            j716f_wcn_snapshot(wbuf, sizeof(wbuf));
            s.reply.writeStr(wbuf);
        } else s.reply.writeStr("[usb] WCN.WIFI.FW: unavailable\r\n");
    } else if (strEq(raw, "wcn.wifi.qmi")) {
        if (&j716f_wcn_wifi_qmi_now && &j716f_wcn_snapshot) {
            const int rc = j716f_wcn_wifi_qmi_now();
            snprintf(buf, sizeof(buf), "[usb] WCN.WIFI.QMI: rc=%d\r\n", rc);
            s.reply.writeStr(buf);
            static char wbuf[8192];
            j716f_wcn_snapshot(wbuf, sizeof(wbuf));
            s.reply.writeStr(wbuf);
        } else s.reply.writeStr("[usb] WCN.WIFI.QMI: unavailable\r\n");
    } else if (strEq(raw, "wcn.wifi.stack")) {
        if (&j716f_wifi_stack_start && &j716f_wifi_stack_snapshot) {
            const int rc = j716f_wifi_stack_start();
            snprintf(buf, sizeof(buf), "[usb] WCN.WIFI.STACK: rc=%d\r\n", rc);
            s.reply.writeStr(buf);
            static char wbuf[12288];
            j716f_wifi_stack_snapshot(wbuf, sizeof(wbuf));
            s.reply.writeStr(wbuf);
        } else s.reply.writeStr("[usb] WCN.WIFI.STACK: unavailable\r\n");
    } else if (strStarts(raw, "wcn.wifi.join ")) {
        const char *ssid = raw + strlen("wcn.wifi.join ");
        while (*ssid == ' ') ++ssid;
        const char *pass = ssid;
        while (*pass && *pass != ' ') ++pass;
        const size_t ssidLen = (size_t)(pass - ssid);
        while (*pass == ' ') ++pass;
        const char *bssid = pass;
        while (*bssid && *bssid != ' ') ++bssid;
        const size_t passLen = (size_t)(bssid - pass);
        while (*bssid == ' ') ++bssid;
        const char *end = bssid;
        while (*end && *end != ' ') ++end;
        const size_t bssidLen = (size_t)(end - bssid);
        int rc = -1;
        if (&j716f_wifi_net_join_kernel && ssidLen && ssidLen <= 32 && passLen <= 64 &&
            (!bssidLen || bssidLen == 12)) {
            rc = j716f_wifi_net_join_kernel(ssid, ssidLen, pass, passLen,
                                            bssidLen ? bssid : nullptr);
        }
        snprintf(buf, sizeof(buf),
                 "[usb] WCN.WIFI.JOIN: rc=%d ssid_len=%u pass_len=%u bssid_len=%u\r\n",
                 rc, (unsigned)ssidLen, (unsigned)passLen, (unsigned)bssidLen);
        s.reply.writeStr(buf);
        static char wbuf[12288];
        if (&j716f_wifi_stack_snapshot) {
            j716f_wifi_stack_snapshot(wbuf, sizeof(wbuf));
            s.reply.writeStr(wbuf);
        }
    } else if (strEq(raw, "wcn.wifi.diag")) {
        if (&j716f_wifi_net_diag_full) {
            static char wdbuf[16384];
            j716f_wifi_net_diag_full(wdbuf, sizeof(wdbuf));
            s.reply.writeStr(wdbuf);
        } else s.reply.writeStr("[usb] WCN.WIFI.DIAG: unavailable\r\n");
    } else if (strEq(raw, "wcn.wifi.scan")) {
        if (&j716f_wifi_stack_scan_now && &j716f_wifi_stack_snapshot) {
            const int rc = j716f_wifi_stack_scan_now();
            snprintf(buf, sizeof(buf), "[usb] WCN.WIFI.SCAN: rc=%d\r\n", rc);
            s.reply.writeStr(buf);
            static char wbuf[12288];
            j716f_wifi_stack_snapshot(wbuf, sizeof(wbuf));
            s.reply.writeStr(wbuf);
        } else s.reply.writeStr("[usb] WCN.WIFI.SCAN: unavailable\r\n");
    } else if (strEq(raw, "buttons") || strEq(raw, "buttons.status")) {
        if(&native_buttons_stats){
            snprintf(buf,sizeof(buf),"[usb] BUTTONS: state=%d loops=%d sinks=%d mask=%d pon=%d gpio=%d apids=%d err=%d pdc=%d extra=%d\r\n",
                native_buttons_stats[0],native_buttons_stats[1],native_buttons_stats[2],native_buttons_stats[3],
                native_buttons_stats[4],native_buttons_stats[5],native_buttons_stats[9],native_buttons_stats[8],
                native_buttons_stats[7],native_buttons_stats[6]);
            s.reply.writeStr(buf);
            if(&native_buttons_raw){
                snprintf(buf,sizeof(buf),"[usb] BUTTONS_RAW: pon_rc=%d pon=0x%x gpio_rc=%d gpio=0x%x\r\n",
                    native_buttons_raw[0],(unsigned)native_buttons_raw[1],
                    native_buttons_raw[2],(unsigned)native_buttons_raw[3]);
                s.reply.writeStr(buf);
            }
        } else s.reply.writeStr("[usb] BUTTONS: unavailable\r\n");
    } else if (strEq(raw, "keyevents.state")) {
        snprintf(buf,sizeof(buf),"[usb] KEYEVENTS: provider=official42ff83e-notify-volatile-state stage=%u status=%d subscriptions=%u general=%u last_interest_status=%d refused_opens=%u keys=unavailable state_queries=blank-volatile-only SEP=unavailable\r\n",
                 &nio_keyevents_stage?nio_keyevents_stage:0u,&nio_keyevents_status?nio_keyevents_status:-1,
                 nio_keyevents_interests,nio_keyevents_general_interests,nio_keyevents_interest_status,nio_keyevents_refused_opens);
        s.reply.writeStr(buf);
        snprintf(buf,sizeof(buf),"[usb] VOLATILESTATE: opens=%u calls=%u queries=%u refused=%u last_selector=%u last_status=%d environment_status=%d keys=unavailable SEP=unavailable sample=racy\r\n",
                 nio_state_opens,nio_state_calls,nio_state_queries,nio_state_refusals,nio_state_last_selector,nio_state_last_status,nio_state_environment_status);
        s.reply.writeStr(buf);
        snprintf(buf,sizeof(buf),"[usb] STATEOPEN: final=%u failures=%u last_status=%d pid=%u source=original-is_io_service_open_extended\r\n",nio_state_core_opens,nio_state_core_failures,nio_state_core_status,nio_state_core_pid);
        s.reply.writeStr(buf);
        for(unsigned i=0;i<128;++i)if(nio_state_selector_calls[i]){
            snprintf(buf,sizeof(buf),"[usb] STATECALL: selector=%u calls=%u\r\n",i,nio_state_selector_calls[i]);s.reply.writeStr(buf);
        }
    } else if (strEq(raw, "ioclient.state")) {
        s.reply.writeStr("[usb] IOCLIENT: provider=real-xnu8796-call-lifecycle fixed32x24 historical-ordered-by-ticket\r\n");
        s.reply.writeStr("[usb] IOCMAP: 1=external-enter 2=external-return 3=connect-release 4=last-release-before-free\r\n");
        for (unsigned slot = 0; slot < 32; ++slot) {
            uint64_t row[24] = {};
            const int rc = nio_ioclient_snapshot(slot, row, 24);
            if (rc || !row[0] || (row[0] & 1) || row[1] != 1 || row[3] < 1 || row[3] > 4 ||
                !row[2] || row[4] > 0x7fffffffULL || row[12] > 216) continue;
            snprintf(buf, sizeof(buf), "[usb] IOC: ticket=%llu stage=%llu pid=%llu tid=%llu obj=%llx vptr=%llx refs=%llu selector=%llx result=%lld time=%llu copied=%llu caller=%llx\r\n",
                     row[2], row[3], row[4], row[5], row[6], row[7], row[8], row[9],
                     (long long)row[10], row[11], row[12], row[13]);
            s.reply.writeStr(buf);
            snprintf(buf, sizeof(buf), "[usb] IOCHEAD: ticket=%llu off88=%llx off90=%llx off98=%llx offa0=%llx offa8=%llx offb0=%llx offb8=%llx offc0=%llx offc8=%llx offd0=%llx\r\n",
                     row[2], row[14], row[15], row[16], row[17], row[18], row[19], row[20], row[21], row[22], row[23]);
            s.reply.writeStr(buf);
        }
    } else if (strEq(raw, "console.state")) {
        snprintf(buf,sizeof(buf),"[usb] CONSOLE: abi=%x gate=%u x=%u y=%u bytes=%u lines=%u scrolls=%u busy_drops=%u handoffs=%u rows=%u source=actual-cons_ops-putc sample=racy\r\n",
                 nio_console_state[0],nio_console_state[1],nio_console_state[2],nio_console_state[3],
                 nio_console_state[4],nio_console_state[5],nio_console_state[6],nio_console_state[7],nio_console_state[8],nio_console_state[9]);
        s.reply.writeStr(buf);
        snprintf(buf,sizeof(buf),"[usb] CONSOLEFLOW: disabled_batches=%u allowed_text_batches=%u last_original_disabled=%u source=real8796-cnputs\r\n",
                 nio_console_state[10],nio_console_state[11],nio_console_state[12]);
        s.reply.writeStr(buf);
        snprintf(buf,sizeof(buf),"[usb] CONSOLEASYNC: queued=%u consumed=%u drops=%u started=%u passes=%u start_status=%d worker=%u renders=%u rendered_bytes=%u source=independent-kernel-thread\r\n",
                 nio_console_qstate[0],nio_console_qstate[1],nio_console_qstate[3],nio_console_qstate[4],nio_console_qstate[5],(int)nio_console_qstate[6],nio_console_qstate[7],nio_console_qstate[12],nio_console_qstate[13]);
        s.reply.writeStr(buf);
    } else if (strEq(raw, "diag")) {
        snprintf(buf, sizeof(buf),
                 "[usb] DIAG: parent=%u osize=%u released=%u guard=%u/%llx/%llx uscale=%d/%u prep=%u/%u copy=%u frames=%u xfer_st=%d\r\n",
                 &native_legacy_parent_match ? native_legacy_parent_match : 0u,
                 &native_legacy_object_size ? native_legacy_object_size : 0u,
                 &native_legacy_released ? native_legacy_released : 0u,
                 &native_legacy_guard_slot ? native_legacy_guard_slot : 0u,
                 &native_legacy_guard_object ? (unsigned long long)native_legacy_guard_object : 0ULL,
                 &native_legacy_guard_caller ? (unsigned long long)native_legacy_guard_caller : 0ULL,
                 &native_legacy_unit_scale_status ? native_legacy_unit_scale_status : -999,
                 &native_legacy_unit_scale_calls ? native_legacy_unit_scale_calls : 0u,
                 &native_legacy_prepare_calls ? native_legacy_prepare_calls : 0u,
                 &native_legacy_prepare_failures ? native_legacy_prepare_failures : 0u,
                 &native_legacy_copy_n ? native_legacy_copy_n : 0u,
                 &native_legacy_frame_count ? native_legacy_frame_count : 0u,
                 &native_legacy_transfer_status ? native_legacy_transfer_status : -999);
        s.reply.writeStr(buf);
    } else if (strEq(raw, "wp.dump") || strStarts(raw, "wp.dump ")) {
        // Wallpaper black-frame diagnosis (nio-wp-diag=2): the Metal runtime
        // writes a texture-brightness dump (32x8 luma grids, '.'=pure black) to
        // <gCacheRoot>/command-buffer.log. Read it from kernel via vnode I/O and
        // stream it back in offset chunks. No writes; path list is probed in
        // order and the first readable file wins.
        uint32_t offset = 0;
        bool valid = true; unsigned digits = 0;
        const char *argp = raw + 7;             // skip "wp.dump"
        while (*argp == ' ') ++argp;
        for (const char *p = argp; *p; ++p) {
            if (*p < '0' || *p > '9' || ++digits > 9) { valid = false; break; }
            offset = offset * 10u + static_cast<uint32_t>(*p - '0');
        }
        if (*argp && (!valid || !digits)) {
            s.reply.writeStr("[usb] WP.DUMP: bad offset\r\n");
        } else {
            static const char *const kCbPaths[] = {
                "/private/var/mobile/Library/Caches/com.apple.backboardd/command-buffer.log",
                "/private/var/root/Library/Caches/com.apple.backboardd/command-buffer.log",
                "/Library/Caches/org.unixnu.metal/command-buffer.log",
            };
            vfs_context_t ctx = vfs_context_current();
            bool served = false;
            for (unsigned pi = 0; pi < sizeof(kCbPaths)/sizeof(kCbPaths[0]) && !served; ++pi) {
                vnode_t vp = nullptr;
                if (vnode_open(kCbPaths[pi], O_RDONLY, 0, 0, &vp, ctx) || !vp) continue;
                struct vnode_attr va; VATTR_INIT(&va); VATTR_WANTED(&va, va_data_size);
                const uint64_t sz = (!vnode_getattr(vp, &va, ctx) && VATTR_IS_SUPPORTED(&va, va_data_size))
                                        ? va.va_data_size : 0ULL;
                if (!sz) { vnode_close(vp, O_RDONLY, ctx); continue; }
                const size_t want = (offset < sz) ? (sz - offset > 256u ? 256u : static_cast<size_t>(sz - offset)) : 0u;
                uint8_t *bytes = want ? static_cast<uint8_t *>(IOMallocData(want)) : nullptr;
                int resid = static_cast<int>(want);
                int got = 0;
                if (bytes && !vn_rdwr(UIO_READ, vp, reinterpret_cast<caddr_t>(bytes),
                                      static_cast<int>(want), static_cast<off_t>(offset),
                                      UIO_SYSSPACE, IO_NODELOCKED, vfs_context_ucred(ctx),
                                      &resid, current_proc())) {
                    got = static_cast<int>(want) - (resid > 0 ? resid : 0);
                }
                snprintf(buf, sizeof(buf),
                         "[usb] WP.DUMP: path=%u off=%u size=%llu n=%d\r\n",
                         pi, offset, static_cast<unsigned long long>(sz), got);
                s.reply.writeStr(buf);
                if (bytes && got > 0) {
                    static const char hex[] = "0123456789abcdef";
                    size_t pos = 0;
                    for (int i = 0; i < got && pos + 2u < sizeof(buf); ++i) {
                        buf[pos++] = hex[bytes[i] >> 4];
                        buf[pos++] = hex[bytes[i] & 15];
                    }
                    buf[pos] = 0;
                    s.reply.writeStr(buf);
                    s.reply.writeStr("\r\n");
                }
                if (bytes) IOFreeData(bytes, want);
                vnode_close(vp, O_RDONLY, ctx);
                served = true;
            }
            if (!served) s.reply.writeStr("[usb] WP.DUMP: no command-buffer.log found (need nio-wp-diag=2 + DUMP_FILE)\r\n");
        }
    } else if (raw[0]=='l' && raw[1]=='o' && raw[2]=='g' && raw[3]==' ' ) {
        uint32_t offset=0; bool valid=true; unsigned digits=0;
        for(const char *p=raw+4;*p;++p) {
            if(*p<'0' || *p>'9' || ++digits>8) {valid=false;break;}
            offset=offset*10+unsigned(*p-'0');
        }
        uint8_t bytes[128]; uint32_t generation=0,total=0,used=0;
        const int n=valid && digits && nio_log_export_read ? nio_log_export_read(offset,bytes,sizeof(bytes),&generation,&total,&used) : -1;
        snprintf(buf,sizeof(buf),"[usb] LOG: gen=%u total=%u used=%u offset=%u n=%d\r\n",generation,total,used,offset,n);
        s.reply.writeStr(buf);
        if(n>0 && n<=128) {
            static const char hex[]="0123456789abcdef";
            for(int i=0;i<n;++i){buf[i*2]=hex[bytes[i]>>4];buf[i*2+1]=hex[bytes[i]&15];}
            buf[n*2]=0; s.reply.writeStr(buf); s.reply.writeStr("\r\n");
        }
    } else if (strEq(raw, "memory")) {
        snprintf(buf,sizeof(buf),"[usb] MEMORY: max=%llu actual=%llu task_limit_mb=%d\r\n",
                 &nio_usb_max_mem ? (unsigned long long)nio_usb_max_mem : 0ULL,
                 &nio_usb_max_mem_actual ? (unsigned long long)nio_usb_max_mem_actual : 0ULL,
                 &max_task_footprint_mb ? max_task_footprint_mb : -1);
        s.reply.writeStr(buf);
        snprintf(buf,sizeof(buf),"[usb] PAGES: free=%u active=%u inactive=%u wired=%u available=%u\r\n",
                 &vm_page_free_count ? vm_page_free_count : 0u,
                 &vm_page_active_count ? vm_page_active_count : 0u,
                 &vm_page_inactive_count ? vm_page_inactive_count : 0u,
                 &vm_page_wire_count ? vm_page_wire_count : 0u,
                 &memorystatus_available_pages ? memorystatus_available_pages : 0u);
        s.reply.writeStr(buf);
    } else if (strEq(raw, "display.planes")) {
        if (!&nio_xr_plane_records) {
            s.reply.writeStr("[usb] PLANES: unavailable\r\n");
        } else {
            for (unsigned p=0;p<2;++p) {
                for (unsigned i=0;i<7;++i) {
                    snprintf(buf,sizeof(buf),"[usb] PLANE%u field%u=%llu\r\n",p,i,
                             (unsigned long long)nio_xr_plane_records[p*7+i]);
                    s.reply.writeStr(buf);
                }
            }
        }
    } else if (strEq(raw, "display.reject")) {
        if (!&native_legacy_rej_surface || !&native_legacy_rej_size || !&native_legacy_rej_class) {
            s.reply.writeStr("[usb] REJECT: unavailable\r\n");
        } else {
            uint64_t v[7];
            for (unsigned i = 0; i < 7; ++i) v[i] = native_legacy_rej_surface[i];
            snprintf(buf, sizeof(buf),
                     "[usb] REJECT: request=%ux%u class=%.31s surface=%llux%llu format=%08llx planes=%llu stride=%llu allocation=%llu descriptor=%llu\r\n",
                     native_legacy_rej_size[0], native_legacy_rej_size[1], native_legacy_rej_class,
                     (unsigned long long)v[0], (unsigned long long)v[1],
                     (unsigned long long)v[2], (unsigned long long)v[3],
                     (unsigned long long)v[4], (unsigned long long)v[5], (unsigned long long)v[6]);
            s.reply.writeStr(buf);
        }
    } else if (strEq(raw, "props")) {
        if (!&native_legacy_properties || !&native_legacy_properties_length) {
            s.reply.writeStr("[usb] PROPS: unavailable\r\n");
        } else {
            const uint32_t len = native_legacy_properties_length;
            s.reply.writeStr("[usb] PROPS: len=");
            snprintf(buf, sizeof(buf), "%u\r\n", len); s.reply.writeStr(buf);
            const uint32_t n = len < 4096 ? len : 4096;
            for (uint32_t off = 0; off < n; off += 240) {
                uint32_t take = n - off < 240 ? n - off : 240;
                s.reply.write("[usb] ", 6);
                s.reply.write(native_legacy_properties + off, take);
                s.reply.write("\r\n", 2);
            }
        }
    } else if (strEq(raw, "hukou")) {
        snprintf(buf, sizeof(buf), "[usb] HUKOU: class=%s name=%s backlight=%u\r\n",
                 &native_legacy_reg_class ? native_legacy_reg_class : "-",
                 &native_legacy_reg_name ? native_legacy_reg_name : "-",
                 &native_legacy_backlight_found ? native_legacy_backlight_found : 0u);
        s.reply.writeStr(buf);
        snprintf(buf, sizeof(buf), "[usb]   path=%s\r\n",
                 &native_legacy_reg_path ? native_legacy_reg_path : "-");
        s.reply.writeStr(buf);
    } else if (strEq(raw, "addon.status")) {
        snprintf(buf, sizeof(buf),
                 "[usb] ADDON: files=%d written=%d same=%d failed=%d error=%d ext=%d/%d daemons=%d/%d wallpaper=%d/%d\r\n",
                 &native_gpu_addon_files ? native_gpu_addon_files : -1,
                 &native_gpu_addon_written ? native_gpu_addon_written : -1,
                 &native_gpu_addon_same ? native_gpu_addon_same : -1,
                 &native_gpu_addon_failed ? native_gpu_addon_failed : -1,
                 &native_gpu_addon_error ? native_gpu_addon_error : -1,
                 &native_gpu_addon_stage ? native_gpu_addon_stage : -1,
                 &native_gpu_addon_status ? native_gpu_addon_status : -1,
                 &native_gpu_addon2_stage ? native_gpu_addon2_stage : -1,
                 &native_gpu_addon2_status ? native_gpu_addon2_status : -1,
                 &native_gpu_addon3_stage ? native_gpu_addon3_stage : -1,
                 &native_gpu_addon3_status ? native_gpu_addon3_status : -1);
        s.reply.writeStr(buf);
        snprintf(buf, sizeof(buf), "[usb] ADDONFRONT: addr=%p addr_written=%p addr_same=%p plugin_path_status=%d gpu_request_status=%d source=actual-vnode-lookup-and-request\r\n",
                 (void *)&native_gpu_addon_probe_status,
                 (void *)&native_gpu_addon_written,
                 (void *)&native_gpu_addon_same,
                 &native_gpu_addon_probe_status ? native_gpu_addon_probe_status : -1,
                 &native_gpu_addon_autostart_status ? native_gpu_addon_autostart_status : -1);
        s.reply.writeStr(buf);
        snprintf(buf, sizeof(buf), "[usb] OWNER: data=%d/%d readonly=%d cache=%d/%d\r\n",
                 &native_owner_data_stage ? native_owner_data_stage : -1,
                 &native_owner_data_status ? native_owner_data_status : -1,
                 &native_owner_data_readonly ? native_owner_data_readonly : -1,
                 &native_owner_cache_stage ? native_owner_cache_stage : -1,
                 &native_owner_cache_status ? native_owner_cache_status : -1);
        s.reply.writeStr(buf);
    } else if (strEq(raw, "addon.inspect")) {
        if (&nio_addon_handoff) {
            snprintf(buf, sizeof(buf),
                     "[usb] ADDONBOOT: stage=%llu va=%llx bytes=%llu magic=%016llx count=%llu total=%llu entry=%llu offset=%llu\r\n",
                     (unsigned long long)nio_addon_handoff[0], (unsigned long long)nio_addon_handoff[1],
                     (unsigned long long)nio_addon_handoff[2], (unsigned long long)nio_addon_handoff[3],
                     (unsigned long long)nio_addon_handoff[4], (unsigned long long)nio_addon_handoff[5],
                     (unsigned long long)nio_addon_handoff[6], (unsigned long long)nio_addon_handoff[7]);
            s.reply.writeStr(buf);
            snprintf(buf, sizeof(buf), "[usb] ADDONENTRY: namebytes=%llu mode=%llo size=%llu packed=%llu\r\n",
                     (unsigned long long)nio_addon_handoff[8], (unsigned long long)nio_addon_handoff[9],
                     (unsigned long long)nio_addon_handoff[10], (unsigned long long)nio_addon_handoff[11]);
            s.reply.writeStr(buf);
        }
        // Follow the same bounded boot-memory provider as kern_exec, but do
        // not install, mount, decompress, or alter anything from this thread.
        const uint8_t *data = nullptr;
        uint64_t bytes = 0;
        if (!&native_ram_block_gpu_addon || !native_ram_block_gpu_addon(&data, &bytes) ||
            !data || bytes < 24 || bytes > (64ULL << 20)) {
            snprintf(buf, sizeof(buf), "[usb] ADDONWIRE: provider unavailable bytes=%llu\r\n", (unsigned long long)bytes);
            s.reply.writeStr(buf);
        } else {
            uint64_t magic = 0, total = 0;
            uint32_t count = 0, reserved = 0;
            memcpy(&magic, data, 8);
            memcpy(&count, data + 8, 4);
            memcpy(&reserved, data + 12, 4);
            memcpy(&total, data + 16, 8);
            snprintf(buf, sizeof(buf),
                     "[usb] ADDONWIRE: va=%p bytes=%llu magic=%016llx count=%u reserved=%u total=%llu\r\n",
                     data, (unsigned long long)bytes, (unsigned long long)magic,
                     count, reserved, (unsigned long long)total);
            s.reply.writeStr(buf);
            uint64_t at = 24;
            unsigned failure = memcmp(data, "NGPUADD2", 8) ? 1u :
                ((total != bytes || !count || count > 4096) ? 2u : 0u);
            uint32_t index = 0;
            for (; !failure && index < count; ++index) {
                uint32_t nameBytes = 0, mode = 0;
                uint64_t size = 0, packed = 0;
                if (at > bytes || bytes - at < 24) { failure = 3; break; }
                memcpy(&nameBytes, data + at, 4);
                memcpy(&mode, data + at + 4, 4);
                memcpy(&size, data + at + 8, 8);
                memcpy(&packed, data + at + 16, 8);
                at += 24;
                const uint64_t namePadded = (uint64_t(nameBytes) + 7) & ~7ULL;
                const uint64_t packedPadded = (packed + 7) & ~7ULL;
                if (nameBytes < 2 || nameBytes > 160 || namePadded > bytes - at) {
                    failure = 4;
                } else {
                    const char *name = reinterpret_cast<const char *>(data + at);
                    if (name[nameBytes - 1] || strnlen(name, nameBytes) != nameBytes - 1 || name[0] == '/') {
                        failure = 5;
                    } else if ((mode & ~0777u) || size > 0x7fffffffULL ||
                               !packed || packed > 0x7fffffffULL || packedPadded > bytes - at - namePadded) {
                        failure = 6;
                    } else {
                        for (uint32_t k = 0; k + 2 < nameBytes; ++k) {
                            if (name[k] == '.' && name[k + 1] == '.') { failure = 7; break; }
                        }
                    }
                }
                if (failure) {
                    snprintf(buf, sizeof(buf),
                             "[usb] ADDONBAD: entry=%u namebytes=%u mode=%o size=%llu packed=%llu\r\n",
                             index, nameBytes, mode, (unsigned long long)size, (unsigned long long)packed);
                    s.reply.writeStr(buf);
                    break;
                }
                at += namePadded + packedPadded;
            }
            if (!failure && at != bytes) failure = 8;
            snprintf(buf, sizeof(buf), "[usb] ADDONCHECK: fail=%u entry=%u offset=%llu bytes=%llu\r\n",
                     failure, index, (unsigned long long)at, (unsigned long long)bytes);
            s.reply.writeStr(buf);
        }
    } else if (strEq(raw, "gpu.clients")) {
        if (!&native_adreno_metal_diag) {
            s.reply.writeStr("[usb] METALCLIENT: unavailable\r\n");
        } else {
            const nio_metal_diag_usb &d = native_adreno_metal_diag;
            snprintf(buf, sizeof(buf),
                     "[usb] METALCLIENT: properties=%u plugin_reads=%u opens=%u busy=%u bad=%u closes=%u foreign=%u/%x calls=%u marks=%u grants=%u\r\n",
                     d.property_reads, d.name_reads, d.opens, d.busy, d.bad,
                     d.closes, d.foreign_opens, d.foreign_type, d.calls,
                     d.marks_total, d.grants);
            s.reply.writeStr(buf);
            snprintf(buf, sizeof(buf),
                     "[usb] METALCHECK: type=%x macf=%x resolver=%x attach=%u sel=%x status=%x ext=%u/%x/%x\r\n",
                     d.chk_type, d.chk_macf, d.chk_res, d.attach_status,
                     d.last_selector, d.last_status, d.ext_entries,
                     d.ext_selector, d.ext_status);
            s.reply.writeStr(buf);
            snprintf(buf, sizeof(buf),
                     "[usb] METALNAMES: plugin_reader=%.16s openers=%.16s,%.16s,%.16s starters=%.16s,%.16s,%.16s\r\n",
                     d.name_reader, d.opener[0], d.opener[1], d.opener[2],
                     d.starter[0], d.starter[1], d.starter[2]);
            s.reply.writeStr(buf);
            snprintf(buf, sizeof(buf), "[usb] METALTEXT: report=%.63s phase=%.63s\r\n", d.report, d.report2);
            s.reply.writeStr(buf);
            for (unsigned i = 0; i < 16; ++i) {
                snprintf(buf, sizeof(buf), "[usb] METALMARK[%u]=%x\r\n", i, d.marks[i]);
                s.reply.writeStr(buf);
            }
        }
        if (&native_adreno_metal_askers) {
            for (unsigned i = 0; i < 12; ++i) {
                const nio_metal_asker_usb &a = native_adreno_metal_askers[i];
                if (!a.name[0]) continue;
                snprintf(buf, sizeof(buf), "[usb] METALASK[%u]: name=%.19s reads=%u\r\n", i, a.name, a.reads);
                s.reply.writeStr(buf);
            }
        }
    } else if (strEq(raw, "gpu.connections")) {
        if (&native_adreno_open_log && &native_adreno_open_log_count) {
            const uint32_t total = native_adreno_open_log_count;
            const uint32_t count = total < 16 ? total : 16;
            snprintf(buf,sizeof(buf),"[usb] GPUOPEN: total=%u newest=%u snapshot=1\r\n",total,count);
            s.reply.writeStr(buf);
            for (uint32_t i=0; i<count; ++i) {
                nio_metal_open_usb r = {};
                memcpy(&r,&native_adreno_open_log[(total-count+i)&15],sizeof(r));
                snprintf(buf,sizeof(buf),"[usb] GPUOPEN[%u]: name=%.19s type=%x macf=%x resolver=%x attach=%u foreign=%u\r\n",
                         i,r.name,r.type,r.macf,r.res,r.attach,r.foreign);
                s.reply.writeStr(buf);
            }
        }
        if (&native_adreno_client_log) for (unsigned i=0; i<16; ++i) {
            nio_metal_client_usb r = {};
            memcpy(&r,&native_adreno_client_log[i],sizeof(r));
            if (!r.name[0]) continue;
            snprintf(buf,sizeof(buf),"[usb] GPUCLIENT[%u]: name=%.19s opens=%u refused=%u closes=%u slot=%u peak_mib=%u last_refusal=%x\r\n",
                     i,r.name,r.opens,r.refused,r.closes,r.slot,r.peak_mib,r.last_refusal);
            s.reply.writeStr(buf);
        }
        if (&native_adreno_client_text) for (unsigned i=0; i<8; ++i) {
            nio_metal_text_usb r = {};
            memcpy(&r,&native_adreno_client_text[i],sizeof(r));
            if (!r.name[0]) continue;
            snprintf(buf,sizeof(buf),"[usb] GPUTEXT[%u]: name=%.19s text=%.63s\r\n",i,r.name,r.text);
            s.reply.writeStr(buf);
        }
    } else if (strEq(raw, "desktop.tasks")) {
        if (nio_desktop_process_report) {
            // Heap storage keeps this bounded report off the kernel thread stack.
            constexpr size_t capacity = 16384;
            char *report = static_cast<char *>(IOMallocZero(capacity));
            if (report) {
                nio_desktop_process_report(report,capacity);
                s.reply.writeStr(report);
                IOFree(report,capacity);
            } else s.reply.writeStr("[usb] TASKS: allocation failed\r\n");
        } else s.reply.writeStr("[usb] TASKS: unavailable\r\n");
    } else if(strStarts(raw,"service.user.pid ")) {
        const char *p=raw+17;while(*p==' ' || *p=='\t')++p;
        unsigned pid=0,digits=0;bool valid=true;
        while(*p>='0' && *p<='9') {
            if(++digits>4){valid=false;break;}pid=pid*10u+unsigned(*p++-'0');
        }
        while(*p==' ' || *p=='\t')++p;
        if(!valid || !digits || *p || pid>1024)s.reply.writeStr("USERTRACE invalid-pid range=0..1024\r\n");
        else if(nio_service_user_pid_report) {
            constexpr size_t capacity=65536;char *report=static_cast<char *>(IOMallocZero(capacity));
            if(report){nio_service_user_pid_report(report,capacity,pid);s.reply.writeStr(report);IOFree(report,capacity);}
            else s.reply.writeStr("USERTRACE allocation-failed\r\n");
        } else s.reply.writeStr("USERTRACE unavailable\r\n");
    } else if (strEq(raw, "service.waits") || strEq(raw, "service.handshake") || strEq(raw, "service.user") || strEq(raw, "service.user.refresh")) {
        const bool waits = strEq(raw,"service.waits");
        const bool user = strEq(raw,"service.user");
        const bool refresh = strEq(raw,"service.user.refresh");
        auto reportFn = refresh ? nio_service_user_refresh_report : (user ? nio_service_user_report : (waits ? nio_service_wait_report : nio_service_handshake_report));
        if (reportFn) {
            constexpr size_t capacity = 65536;
            char *report = static_cast<char *>(IOMallocZero(capacity));
            if (report) {
                reportFn(report,capacity);
                s.reply.writeStr(report);
                IOFree(report,capacity);
            } else s.reply.writeStr("[usb] HANDSHAKE: allocation failed\r\n");
        } else s.reply.writeStr("[usb] HANDSHAKE: unavailable\r\n");
    } else if (strEq(raw, "data.fs")) {
        if (nio_data_vfs_report) {
            char report[2600] = {};
            nio_data_vfs_report(report,sizeof(report));
            s.reply.writeStr(report);
        } else s.reply.writeStr("[usb] DATAFS: unavailable\r\n");
    } else if (strEq(raw, "data.status")) {
        if (&native_data_persist_state) {
            snprintf(buf,sizeof(buf),"[usb] DATAPERSIST: state=%u header=%u bytes=%llu pages=%llu loaded=%llu present=%llu writes=%llu errors=%llu\r\n",
                     native_data_persist_state, &native_data_persist_header ? native_data_persist_header : 9u,
                     (unsigned long long)(&native_ram_block_bytes ? native_ram_block_bytes : 0),
                     (unsigned long long)(&native_data_persist_pages ? native_data_persist_pages : 0),
                     (unsigned long long)(&native_data_persist_loaded ? native_data_persist_loaded : 0),
                     (unsigned long long)(&native_data_persist_present ? native_data_persist_present : 0),
                     (unsigned long long)(&native_data_persist_writes ? native_data_persist_writes : 0),
                     (unsigned long long)(&native_data_persist_errors ? native_data_persist_errors : 0));
            s.reply.writeStr(buf);
        } else s.reply.writeStr("[usb] DATAPERSIST: unavailable\r\n");
        // Data volume / UFS root diagnostic. A closed or read-only Data window
        // is the documented cause of usermanagerd/lsd/securityd/mobileassetd
        // crash-loops that keep SpringBoard on the boot spinner.
        unsigned mode = &native_ufs_store_mode ? native_ufs_store_mode() : 0u;
        snprintf(buf, sizeof(buf), "[usb] DATA: store_mode=%u (0=off 1=read 2=read/write)\r\n", mode);
        s.reply.writeStr(buf);
        char diag[2600] = {0};
        if (&native_ufs_progress_text) {
            native_ufs_progress_text(diag, sizeof(diag));
            // Emit line by line with CRLF. Split in place so no extra
            // libc dependency is introduced into this diagnostic path.
            size_t start = 0;
            for (size_t i = 0; i < sizeof(diag); ++i) {
                if (diag[i] == '\n' || diag[i] == '\0') {
                    // Terminate this line before formatting it. Previously
                    // every row printed the entire remaining snapshot.
                    const bool end = diag[i] == '\0';
                    diag[i] = '\0';
                    snprintf(buf, sizeof(buf), "[usb] DATA %s\r\n", diag + start);
                    s.reply.writeStr(buf);
                    if (end) { start = sizeof(diag); break; }
                    start = i + 1;
                }
            }
            if (start < sizeof(diag)) {
                snprintf(buf, sizeof(buf), "[usb] DATA %s\r\n", diag + start);
                s.reply.writeStr(buf);
            }
        } else {
            s.reply.writeStr("[usb] DATA: native_ufs_progress_text unavailable\r\n");
        }
    } else if (strEq(raw, "exitlog")) {
        if (!(&nio_exit_log)) {
            s.reply.writeStr("[usb] EXITLOG: unavailable (kernel has no exit ring)\r\n");
        } else {
            uint32_t wr = &nio_exit_wr ? nio_exit_wr : 0u;
            snprintf(buf, sizeof(buf), "[usb] EXITLOG: writes=%u\r\n", wr);
            s.reply.writeStr(buf);
            uint32_t n = wr < 32u ? wr : 32u;
            for (uint32_t k = 0; k < n; ++k) {
                uint32_t slot = (wr - n + k) & 31u;
                struct nio_exit_rec_usb *r = &nio_exit_log[slot];
                snprintf(buf, sizeof(buf),
                         "[usb] EXIT pid=%u sig=%u code=%u ns=%u rcode=0x%llx cs=0x%x name=%s\r\n",
                         r->pid, r->signal, r->exitcode, r->reason_ns,
                         (unsigned long long)r->reason_code, r->csflags, r->name);
                s.reply.writeStr(buf);
            }
        }
    } else if (strEq(raw, "ping")) {
        s.reply.writeStr("[usb] PONG TB-J716F\r\n");
    } else if (strEq(raw, "features")) {
        s.reply.writeStr("FEATURES: boot.state procs process.state execution.state exit.state desktop.exit abort.state sysctl.state cache.state ramdata.state aes.state exitlog display2 diag wp.dump ioclient.state vsync addon.status addon.inspect gpu.clients panel.probe ping status info smp metal metal.abi uptime bootargs display usb touch gpu.status gpu.start data.status iconstate apps wcn wcn.wifi wcn.wifi.smmu wcn.wifi.fw wcn.wifi.qmi wcn.wifi.stack wcn.wifi.scan wcn.wifi.diag replay screen.snapshot screen.start screen.stop screen.configure reboot.fastboot\r\n");
    } else if (strEq(raw, "help")) {
        s.reply.writeStr("Commands: ping exitlog vsync addon.status addon.inspect gpu.clients features info smp uptime bootargs status display usb gpu.status data.status input.status panel.probe wp.dump replay screen.snapshot screen.start screen.stop screen.configure reboot.fastboot\r\n");
    } else if (strEq(raw, "info") || strEq(raw, "uptime") || strEq(raw, "status")) {
        const uint32_t cpus = &armcpu_smp_running ? armcpu_smp_running : 0u;
        const uint64_t ms = nowMs();
        snprintf(buf, sizeof(buf),
                 "[usb] board=TB-J716F soc=SM8250 uptime=%llu.%03llus cpus=%u usb_events=%u resets=%u\r\n",
                 ms / 1000ULL, ms % 1000ULL, cpus, s.hw.usbEvents, s.hw.usbResets);
        s.reply.writeStr(buf);
        if (&native_touch_stage) {
            snprintf(buf, sizeof(buf), "[usb] TOUCH: stage=%u strokes=%u %s\r\n",
                     native_touch_stage, &native_touch_stroke_count ? native_touch_stroke_count : 0u,
                     &native_touch_rows ? native_touch_rows[0] : "");
            s.reply.writeStr(buf);
        }
        if (&nio_skip_setup_passes) {
            snprintf(buf, sizeof(buf), "[usb] SEED: passes=%u written=%u failed=%u\r\n",
                     nio_skip_setup_passes, nio_skip_setup_written, nio_skip_setup_failed);
            s.reply.writeStr(buf);
        }
        if (&nio_keyevents_stage) {
            snprintf(buf, sizeof(buf), "[usb] AKS: stage=%u status=%d opens=%u calls=%u\r\n",
                     nio_keyevents_stage,
                     &nio_keyevents_status ? nio_keyevents_status : -1,
                     &nio_aks_opens ? nio_aks_opens : 0u,
                     &nio_aks_calls ? nio_aks_calls : 0u);
            s.reply.writeStr(buf);
        }
    } else if (strEq(raw, "smp")) {
        const uint32_t req = &armcpu_smp_requested ? armcpu_smp_requested : 0u;
        const uint32_t run = &armcpu_smp_running ? armcpu_smp_running : 0u;
        const uint32_t con = &armcpu_smp_conduit ? armcpu_smp_conduit : 0u;
        snprintf(buf, sizeof(buf), "[usb] SMP requested=%u running=%u conduit=%u\r\n", req, run, con);
        s.reply.writeStr(buf);
        snprintf(buf,sizeof(buf),"[usb] IPI sent=%llu taken=%llu\r\n",
                 &armcpu_ipi_sent ? (unsigned long long)armcpu_ipi_sent : 0ULL,
                 &armcpu_ipi_interrupts ? (unsigned long long)armcpu_ipi_interrupts : 0ULL);
        s.reply.writeStr(buf);
        for (unsigned i=0;i<8;++i) {
            snprintf(buf,sizeof(buf),"[usb] IRQ[%u] timer=%u ipi=%u gic=%08x\r\n",i,
                     &armcpu_core_timer ? armcpu_core_timer[i] : 0u,
                     &armcpu_core_sgi ? armcpu_core_sgi[i] : 0u,
                     &armcpu_gic_boot ? armcpu_gic_boot[i] : 0u);
            s.reply.writeStr(buf);
        }
        for (unsigned i = 0; i < 8; ++i) {
            const uint32_t st = &armcpu_smp_step ? armcpu_smp_step[i] : 0u;
            const uint32_t mp = &armcpu_smp_mpidr ? armcpu_smp_mpidr[i] : 0u;
            const uint32_t sm = &armcpu_smp_seen_mpidr ? armcpu_smp_seen_mpidr[i] : 0u;
            const uint32_t fa = &armcpu_smp_fail ? armcpu_smp_fail[i] : 0u;
            const int32_t rc = &armcpu_smp_psci_rc ? armcpu_smp_psci_rc[i] : 0;
            snprintf(buf, sizeof(buf), "[usb] SMP[%u] step=%u mpidr=%08x seen=%08x fail=%u psci_rc=%d\r\n", i, st, mp, sm, fa, (int)rc);
            s.reply.writeStr(buf);
        }
    } else if (strEq(raw, "metal.abi")) {
        // Read-only 20F66 ABI measurement. This does not allocate, construct,
        // register or change any GPU service. It dumps the actual metaclass
        // layout and vtable words so an accelerator binding can be derived
        // from this kernel instead of the old 21H461 absolute addresses.
        const OSReturn krc = OSKextLoadKextWithIdentifier("com.apple.iokit.IOGPUFamily");
        snprintf(buf, sizeof(buf), "[usb] ABI: IOGPUFamily load rc=%d\r\n", (int)krc);
        s.reply.writeStr(buf);
        static const char *const names[] = {
            "IOAcceleratorES", "IOAccelerator", "IOGPUDevice", "AGXAccelerator", "IOService"};
        for (unsigned i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
            const OSSymbol *sym = OSSymbol::withCString(names[i]);
            const OSMetaClass *mc = sym ? OSMetaClass::getMetaClassWithName(sym) : nullptr;
            snprintf(buf, sizeof(buf), "[usb] ABI: class %s = %s\r\n", names[i], mc ? "present" : "absent");
            s.reply.writeStr(buf);
            if (sym) sym->release();
            if (!mc) continue;
            const OSMetaClass *super = mc->getSuperClass();
            const uintptr_t *fields = reinterpret_cast<const uintptr_t *>(mc);
            const uint32_t *packed = reinterpret_cast<const uint32_t *>(&fields[4]);
            snprintf(buf, sizeof(buf),
                     "[usb] ABI %s mc=%016llx size=%u super=%016llx(%s) super_size=%u name=%016llx reserved=%016llx count=%u\r\n",
                     names[i], (unsigned long long)(uintptr_t)mc, mc->getClassSize(),
                     (unsigned long long)(uintptr_t)super, super ? (super->getClassName() ? super->getClassName() : "?") : "none",
                     super ? super->getClassSize() : 0u,
                     (unsigned long long)fields[3], (unsigned long long)fields[1], packed ? packed[1] : 0u);
            s.reply.writeStr(buf);
            // Vtable words are read only. OSMetaClass's own virtual table has
            // reserved padding, so 32 words remain inside the generated table.
            const uintptr_t *vt = reinterpret_cast<const uintptr_t *>(fields[0]);
            for (unsigned base = 0; base < 32; base += 8) {
                snprintf(buf, sizeof(buf), "[usb] ABIVT %s %02u:", names[i], base);
                size_t used = strlen(buf);
                for (unsigned k = 0; k < 8 && used + 20 < sizeof(buf); ++k) {
                    snprintf(buf + used, sizeof(buf) - used, " %016llx",
                             (unsigned long long)vt[base + k]);
                    used += strlen(buf + used);
                }
                strlcat(buf, "\r\n", sizeof(buf));
                s.reply.writeStr(buf);
            }
        }
    } else if (strEq(raw, "metal")) {
        // Runtime probe of the Metal / IOAccelerator class availability (the mode12 gate).
        // Tells us whether IOGPUFamily / IOAcceleratorES are loadable/present at all, which
        // decides whether the desktop Metal work needs donor kext bodies or just a load+compile.
        const OSReturn krc = OSKextLoadKextWithIdentifier("com.apple.iokit.IOGPUFamily");
        snprintf(buf, sizeof(buf), "[usb] METAL: IOGPUFamily load rc=%d\r\n", (int)krc);
        s.reply.writeStr(buf);
        snprintf(buf, sizeof(buf), "[usb] METALACCEL: properties=%u opens=%u accepted=%u closes=%u methods=%u\r\n",
                 &nio_accel_property_reads ? nio_accel_property_reads : 0u,
                 &nio_accel_open_attempts ? nio_accel_open_attempts : 0u,
                 &nio_accel_uc_accepted ? nio_accel_uc_accepted : 0u,
                 &nio_accel_uc_closed ? nio_accel_uc_closed : 0u,
                 &nio_accel_uc_methods ? nio_accel_uc_methods : 0u);
        s.reply.writeStr(buf);
        snprintf(buf, sizeof(buf), "[usb] METALSUBMIT: last_selector=%u last_status=%x first_error=%x opener=%.16s report=%.64s source=real-user-client\r\n",
                 &nio_accel_uc_last_selector ? nio_accel_uc_last_selector : 0u,
                 &nio_accel_uc_last_status ? nio_accel_uc_last_status : 0u,
                 &nio_accel_uc_first_error ? nio_accel_uc_first_error : 0u,
                 &nio_accel_uc_opener ? nio_accel_uc_opener : "",
                 &nio_accel_uc_report ? nio_accel_uc_report : "");
        s.reply.writeStr(buf);
        if (&nio_accel_uc_calls && &nio_accel_uc_errors) {
            for (unsigned selector=1; selector<17; ++selector) {
                if (!nio_accel_uc_calls[selector]) continue;
                snprintf(buf, sizeof(buf), "[usb] METALMETHOD: selector=%u calls=%u errors=%u\r\n",
                         selector, nio_accel_uc_calls[selector], nio_accel_uc_errors[selector]);
                s.reply.writeStr(buf);
            }
        }
        if (&nio_fence_stats) {
            snprintf(buf,sizeof(buf),"[usb] GPUWAIT: poll=%llu timed=%llu pauses=%llu expired=%llu total_us=%llu max_us=%llu errors=%llu\r\n",
                     (unsigned long long)nio_fence_stats[0],(unsigned long long)nio_fence_stats[1],
                     (unsigned long long)nio_fence_stats[2],(unsigned long long)nio_fence_stats[3],
                     (unsigned long long)nio_fence_stats[4],(unsigned long long)nio_fence_stats[5],
                     (unsigned long long)nio_fence_stats[6]);
            s.reply.writeStr(buf);
        }
        snprintf(buf, sizeof(buf), "[usb] METALDISCOVERY: plugin_reads=%u source=actual-copyProperty\r\n",
                 &nio_accel_plugin_reads ? nio_accel_plugin_reads : 0u);
        s.reply.writeStr(buf);
        if (&nio_accel_property_log) {
            for (unsigned index = 0; index < 16; ++index) {
                char snapshot[128];
                memcpy(snapshot, nio_accel_property_log[index], sizeof(snapshot));
                snapshot[sizeof(snapshot) - 1] = 0;
                if (!snapshot[0]) continue;
                snprintf(buf, sizeof(buf), "[usb] METALPROP: slot=%u %.127s sample=racy\r\n", index, snapshot);
                s.reply.writeStr(buf);
            }
        }
        static const char *mnames[] = {"IOAcceleratorES", "IOAccelerator", "IOGPUDevice",
                                       "AGXAccelerator", "IOGPUFamily", "NativeAdreno"};
        for (unsigned i = 0; i < sizeof(mnames) / sizeof(mnames[0]); ++i) {
            const OSSymbol *sym = OSSymbol::withCString(mnames[i]);
            const OSMetaClass *mc = sym ? OSMetaClass::getMetaClassWithName(sym) : nullptr;
            snprintf(buf, sizeof(buf), "[usb] METAL: class %s = %s size=%u\r\n",
                     mnames[i], mc ? "present" : "absent", mc ? mc->getClassSize() : 0u);
            s.reply.writeStr(buf);
            if (sym) sym->release();
        }
        // OSPtr<T> is a raw pointer typedef in this kernel build, so manage refs manually.
        OSDictionary *mm = IOService::serviceMatching("IOAccelerator");
        OSIterator *it = mm ? IOService::getMatchingServices(mm) : nullptr;
        unsigned mn = 0;
        if (it) { while (it->getNextObject()) ++mn; it->release(); }
        if (mm) mm->release();
        snprintf(buf, sizeof(buf), "[usb] METAL: IOAccelerator services=%u\r\n", mn);
        s.reply.writeStr(buf);
    } else if (strEq(raw, "vsync.scan")) {
        if (&native_legacy_vsync_scan) {
            uint64_t bits[16]={};native_legacy_vsync_scan(bits);
            for (unsigned i=0;i<16;++i)
                snprintf(buf,sizeof(buf),"[usb] VSCAN %u %016llx\r\n",i,(unsigned long long)bits[i]),
                s.reply.writeStr(buf);
        } else s.reply.writeStr("[usb] VSCAN unavailable\r\n");
    } else if (strEq(raw, "vsync")) {
        if (&native_legacy_vsync_state) {
            uint64_t last=0,interval=0;unsigned rearms=0;
            const unsigned waiting=native_legacy_vsync_state(&last,&interval,&rearms);
            snprintf(buf,sizeof(buf),"[usb] VSYNCKICK: wait=%u last=%llu interval=%llu rearms=%u\r\n",
                     waiting,(unsigned long long)last,(unsigned long long)interval,rearms);
            s.reply.writeStr(buf);
        }
        snprintf(buf, sizeof(buf),
                 "[usb] VSYNC: hz=%u armed=%llu sent=%llu idle=%llu late=%llu start=%llu props=%llu\r\n",
                 &nio_vsync_hz ? nio_vsync_hz : 0u,
                 (unsigned long long)(&nio_vsync_events ? nio_vsync_events[0] : 0ULL),
                 (unsigned long long)(&nio_vsync_events ? nio_vsync_events[1] : 0ULL),
                 (unsigned long long)(&nio_vsync_events ? nio_vsync_events[2] : 0ULL),
                 (unsigned long long)(&nio_vsync_events ? nio_vsync_events[3] : 0ULL),
                 (unsigned long long)(&nio_vsync_events ? nio_vsync_events[4] : 0ULL),
                 (unsigned long long)(&nio_vsync_events ? nio_vsync_events[5] : 0ULL));
        s.reply.writeStr(buf);
        snprintf(buf, sizeof(buf),
                 "[usb] SWAPT: n=%u first=%llu last=%llu done=%llu gpu_fb=%u gpu_st=%d\r\n",
                 &nio_swap_count ? nio_swap_count : 0u,
                 (unsigned long long)(&nio_swap_first_submitted ? nio_swap_first_submitted : 0ULL),
                 (unsigned long long)(&nio_swap_last_submitted ? nio_swap_last_submitted : 0ULL),
                 (unsigned long long)(&nio_swap_last_done ? nio_swap_last_done : 0ULL),
                 &nio_gpu_fallbacks ? nio_gpu_fallbacks : 0u,
                 &nio_gpu_last_status ? nio_gpu_last_status : 0);
        s.reply.writeStr(buf);
    } else if (strEq(raw, "bootargs")) {
        // Do not truncate the actual command line to the short status buffer:
        // that hid enabled display/vsync flags and misled boot comparisons.
        s.reply.writeStr("[usb] bootargs=");
        s.reply.writeStr(PE_boot_args());
        s.reply.writeStr("\r\n");
    } else if (strEq(raw, "gop.ring")) {
        // Diagnostics-only: last 16 waitSwap timeout records and last 16
        // offer -> waitSwap return -> completeSwap phase timestamps (us).
        // Read-only; no display, pacing or bootargs change.
        const uint32_t wc = &native_gop_wait_ring_count ? native_gop_wait_ring_count : 0u;
        for (unsigned i = 0; i < 16; ++i) {
            if (!&native_gop_wait_ring || i >= wc) break;
            const uint32_t idx = (wc - 1 - i) & 63;
            volatile uint64_t *at = native_gop_wait_ring[idx];
            const uint64_t ns = at[1] & 0x00ffffffffffffffULL;
            const uint64_t reason = at[1] >> 56;
            snprintf(buf, sizeof(buf),
                     "[usb] WAITRING n=%u end_us=%llu wait_ns=%llu reason=%llu state=%llx pid=%u\r\n",
                     wc - 1 - i, (unsigned long long)at[0], (unsigned long long)ns,
                     (unsigned long long)reason, (unsigned long long)(at[2] >> 32),
                     (unsigned)(at[2] & 0xffffffffu));
            s.reply.writeStr(buf);
        }
        const uint32_t pc = &native_gop_phase_ring_count ? native_gop_phase_ring_count : 0u;
        for (unsigned i = 0; i < 16; ++i) {
            if (!&native_gop_phase_ring || i >= pc) break;
            const uint32_t idx = (pc - 1 - i) & 15;
            volatile uint64_t *at = native_gop_phase_ring[idx];
            const uint64_t offer = at[1], wait = at[2], done = at[3];
            const long long w_off = (wait && offer && wait >= offer) ? (long long)(wait - offer) : -1;
            const long long c_wait = (done && wait && done >= wait) ? (long long)(done - wait) : -1;
            snprintf(buf, sizeof(buf),
                     "[usb] PHASERING n=%u seq=%llu offer_us=%llu wait_us=%llu complete_us=%llu wait-offer_us=%lld complete-wait_us=%lld status=%llu\r\n",
                     pc - 1 - i, (unsigned long long)at[0], (unsigned long long)offer,
                     (unsigned long long)wait, (unsigned long long)done, w_off, c_wait,
                     (unsigned long long)at[4]);
            s.reply.writeStr(buf);
        }
    } else if (strEq(raw, "display.handoff")) {
        // Read-only answer to "sheng-fb-gpu=1 is set but gpu_offers=0:拒收还是失败".
        // opens/calls tell whether the privileged scanout client ever reached
        // the presenter; wait_stats/reasons tell whether the presenter is
        // parked waiting for a frame or timing out with no client.
        snprintf(buf, sizeof(buf),
                 "[usb] HANDOFF: ready=%u opens=%u calls=%u errors=%u last_op=%x last_status=%x offers=%u completions=%u fails=%llu abandoned=%llu\r\n",
                 &native_gop_ready ? native_gop_ready : 0u,
                 &nio_handoff_opens ? nio_handoff_opens : 0u,
                 &nio_handoff_calls ? nio_handoff_calls : 0u,
                 &nio_handoff_errors ? nio_handoff_errors : 0u,
                 &nio_handoff_last_op ? nio_handoff_last_op : 0u,
                 &nio_handoff_last_status ? nio_handoff_last_status : 0u,
                 &native_gop_gpu_offers ? native_gop_gpu_offers : 0u,
                 &native_gop_gpu_completions ? native_gop_gpu_completions : 0u,
                 &native_gop_gpu_failures ? (unsigned long long)native_gop_gpu_failures : 0ULL,
                 &native_gop_gpu_abandoned ? (unsigned long long)native_gop_gpu_abandoned : 0ULL);
        s.reply.writeStr(buf);
        snprintf(buf, sizeof(buf),
                 "[usb] GOPWAIT: waits=%llu timeouts=%llu req_ms=%llu waited_ns=%llu min_ns=%llu max_ns=%llu\r\n",
                 &native_gop_wait_stats ? (unsigned long long)native_gop_wait_stats[0] : 0ULL,
                 &native_gop_wait_stats ? (unsigned long long)native_gop_wait_stats[1] : 0ULL,
                 &native_gop_wait_stats ? (unsigned long long)native_gop_wait_stats[2] : 0ULL,
                 &native_gop_wait_stats ? (unsigned long long)native_gop_wait_stats[6] : 0ULL,
                 &native_gop_wait_stats ? (unsigned long long)native_gop_wait_stats[4] : 0ULL,
                 &native_gop_wait_stats ? (unsigned long long)native_gop_wait_stats[5] : 0ULL);
        s.reply.writeStr(buf);
        snprintf(buf, sizeof(buf),
                 "[usb] GOPWHY: deadline=%u interrupted=%u other=%u woken=%u\r\n",
                 &native_gop_wait_reasons ? native_gop_wait_reasons[0] : 0u,
                 &native_gop_wait_reasons ? native_gop_wait_reasons[1] : 0u,
                 &native_gop_wait_reasons ? native_gop_wait_reasons[2] : 0u,
                 &native_gop_wait_reasons ? native_gop_wait_reasons[3] : 0u);
        s.reply.writeStr(buf);
    } else if (strEq(raw, "display")) {
        snprintf(buf, sizeof(buf),
                 "[usb] FB: stage=%u %ux%u phys=0x%llx virt=0x%llx xfer=%u retired=%u gpu_offers=%u gpu_completions=%u\r\n",
                 &native_legacy_stage ? native_legacy_stage : 0u,
                 &native_legacy_gop_width ? native_legacy_gop_width : 0u,
                 &native_legacy_gop_height ? native_legacy_gop_height : 0u,
                 &native_legacy_gop_physical ? (unsigned long long)native_legacy_gop_physical : 0ULL,
                 &native_legacy_gop_virtual ? (unsigned long long)native_legacy_gop_virtual : 0ULL,
                 &native_legacy_transfer_calls ? native_legacy_transfer_calls : 0u,
                 &native_legacy_retirement_calls ? native_legacy_retirement_calls : 0u,
                 &native_gop_gpu_offers ? native_gop_gpu_offers : 0u,
                 &native_gop_gpu_completions ? native_gop_gpu_completions : 0u);
        s.reply.writeStr(buf);
        snprintf(buf, sizeof(buf),
                 "[usb] CLIENT: calls=%u pid=%d class=%s swap_val=%u acc=%u rej=%u reason=%u\r\n",
                 &native_legacy_client_calls ? native_legacy_client_calls : 0u,
                 &native_legacy_client_pid ? native_legacy_client_pid : -1,
                 (&native_legacy_client_class && native_legacy_client_class[0]) ? native_legacy_client_class : "-",
                 &native_legacy_swap_validation_calls ? native_legacy_swap_validation_calls : 0u,
                 &native_legacy_swap_accepted_count ? native_legacy_swap_accepted_count : 0u,
                 &native_legacy_swap_rejected_count ? native_legacy_swap_rejected_count : 0u,
                 &native_legacy_swap_validation_reason ? native_legacy_swap_validation_reason : 0u);
        s.reply.writeStr(buf);
        if (&native_mdss_rows) {
            for (unsigned i = 0; i < 31; ++i) {
                if (!native_mdss_rows[i][0]) continue;
                snprintf(buf, sizeof(buf), "[usb] MDSS[%u]: %s\r\n", i, native_mdss_rows[i]);
                s.reply.writeStr(buf);
            }
        }
        if (&native_flip_rows) {
            for (unsigned i = 0; i < 16; ++i) {
                if (!native_flip_rows[i][0]) continue;
                snprintf(buf, sizeof(buf), "[usb] FLIP[%u]: %s\r\n", i, native_flip_rows[i]);
                s.reply.writeStr(buf);
            }
        }
    } else if (strEq(raw, "mdss") || strEq(raw, "mdss.status") || strEq(raw, "panel.probe")) {
        // Start the read-only SM8250 panel timing probe on first request (UMI/alioth phase 1).
        if ((&nio_panel_probe_start) && strEq(raw, "panel.probe")) nio_panel_probe_start();
        snprintf(buf, sizeof(buf), "[usb] MDSS: step=%u\r\n", &native_mdss_step ? native_mdss_step : 0u);
        s.reply.writeStr(buf);
        if (&native_mdss_rows) {
            for (unsigned i = 0; i < 31; ++i) {
                if (!native_mdss_rows[i][0]) continue;
                snprintf(buf, sizeof(buf), "[usb] MDSS[%u]: %s\r\n", i, native_mdss_rows[i]);
                s.reply.writeStr(buf);
            }
        }
    } else if(strEq(raw,"touch.matrix.capture") || strEq(raw,"touch.matrix.status")) {
        if(nio_nvt_matrix_report){constexpr size_t capacity=8192;char *report=static_cast<char *>(IOMallocZero(capacity));if(report){nio_nvt_matrix_report(report,capacity,strEq(raw,"touch.matrix.capture"));s.reply.writeStr(report);IOFree(report,capacity);}else s.reply.writeStr("NVTMATRIX allocation-failed\r\n");}
        else s.reply.writeStr("NVTMATRIX unavailable\r\n");
    } else if(strEq(raw,"touch.edge.status")) {
        if(nio_touch_edge_report){constexpr size_t capacity=8192;char *report=static_cast<char *>(IOMallocZero(capacity));if(report){nio_touch_edge_report(report,capacity);s.reply.writeStr(report);IOFree(report,capacity);}else s.reply.writeStr("NIOEDGE allocation-failed\r\n");}
        else s.reply.writeStr("NIOEDGE unavailable\r\n");
    } else if(strEq(raw,"touch.hid.tree")) {
        if(nio_touch_tree_report){constexpr size_t capacity=8192;char *report=static_cast<char *>(IOMallocZero(capacity));if(report){nio_touch_tree_report(report,capacity);s.reply.writeStr(report);IOFree(report,capacity);}else s.reply.writeStr("HIDTREE allocation-failed\r\n");}
        else s.reply.writeStr("HIDTREE unavailable\r\n");
    } else if(strEq(raw,"touch.test.settings") || strEq(raw,"touch.test.status")) {
        if(nio_touch_test_report){char report[512]={};nio_touch_test_report(report,sizeof(report),strEq(raw,"touch.test.settings"));s.reply.writeStr(report);}
        else s.reply.writeStr("HIDTEST unavailable\r\n");
    } else if(strEq(raw,"touch.hid.start") || strEq(raw,"touch.hid.status")) {
        if(nio_physical_hid_report){char report[512]={};nio_physical_hid_report(report,sizeof(report),strEq(raw,"touch.hid.start"));s.reply.writeStr(report);}
        else s.reply.writeStr("PHYSICALHID unavailable\r\n");
    } else if(strEq(raw,"touch.gesture") || strEq(raw,"touch.gesture.status")) {
        if(nio_touch_gesture_report){char report[512]={};nio_touch_gesture_report(report,sizeof(report));s.reply.writeStr(report);}
        else s.reply.writeStr("GESTURE unavailable\r\n");
    } else if(strEq(raw,"touch.unlock") || strStarts(raw,"touch.unlock ") ||
              strEq(raw,"touch.swipe") || strStarts(raw,"touch.swipe ") ||
              strEq(raw,"touch.tap") || strStarts(raw,"touch.tap ")) {
        // Parse up to five unsigned decimal arguments after the command word.
        // unlock: edge swipe bottom-centre(540,2460)->(540,700), 20 frames
        // tap:    x y             -> kind 0, 1 frame
        // swipe:  x0 y0 x1 y1 [steps] -> kind 1
        unsigned argv[5]={0,0,0,0,0};unsigned argc=0;bool valid=true;
        const char*p=raw;while(*p && *p!=' ')++p; // skip command word
        while(*p && argc<5){
            while(*p==' '||*p=='\t')++p;
            if(!*p)break;
            if(*p<'0'||*p>'9'){valid=false;break;}
            unsigned v=0;while(*p>='0'&&*p<='9'){v=v*10u+unsigned(*p-'0');++p;}
            argv[argc++]=v;
            if(*p && *p!=' ' && *p!='\t'){valid=false;break;}
        }
        unsigned kind=0,x0=0,y0=0,x1=0,y1=0,steps=1;
        if(strStarts(raw,"touch.unlock")){
            // 20F66 nio_edge20::mark latches edge origin only inside the 3 mm
            // band (48 px at 2520 height -> y >= 2472). Starting at 2460 sat
            // outside the band, so synthetic unlock swipes never got the 0x800
            // edge hint that iOS lock screen requires.
            kind=2;x0=540;y0=2505;x1=540;y1=700;steps=28;valid=valid&&argc==0;
        } else if(strStarts(raw,"touch.tap")){
            kind=0;valid=valid&&argc==2;if(valid){x0=argv[0];y0=argv[1];x1=x0;y1=y0;steps=1;}
        } else { // swipe
            kind=1;valid=valid&&(argc==4||argc==5);
            if(valid){x0=argv[0];y0=argv[1];x1=argv[2];y1=argv[3];steps=argc==5?argv[4]:16;}
        }
        // Synthetic gestures need the physical HID device and its IOHIDEventDriver
        // to be registered first; nio_physical_hid_report(...,true) is idempotent
        // (create() returns 0 when physicalDevice already exists). Without this,
        // touch.unlock/tap/swipe all returned -1 and unattended runs never left
        // the static lock screen.
        if(valid && nio_physical_hid_report) {
            char hidrep[512]={};
            nio_physical_hid_report(hidrep,sizeof(hidrep),true);
        }
        int rc=kIOReturnBadArgument;
        if(valid && nio_touch_gesture_start)
            rc=nio_touch_gesture_start(kind,x0,y0,x1,y1,steps);
        snprintf(buf,sizeof(buf),"[usb] GESTURESTART kind=%u %u,%u->%u,%u steps=%u rc=%x argc=%u valid=%u provider=%s\r\n",
            kind,x0,y0,x1,y1,steps,rc,argc,valid?1u:0u,
            nio_touch_gesture_start?"real":"stub");
        s.reply.writeStr(buf);
    } else if (strEq(raw, "touch.physical.start") || strEq(raw, "touch.physical.status") ||
               strEq(raw,"touch.read.vendor") || strEq(raw,"touch.read.local")) {
        if(nio_nvt_select_read_profile && (strEq(raw,"touch.read.vendor") || strEq(raw,"touch.read.local")))
            nio_nvt_select_read_profile(strEq(raw,"touch.read.local")?1u:0u);
        if(nio_nvt_report) {
            char report[1024]={};
            nio_nvt_report(report,sizeof(report),strEq(raw,"touch.physical.start"));
            s.reply.writeStr(report);
        } else s.reply.writeStr("NVTPHYS unavailable\r\n");
    } else if (strEq(raw, "touch") || strEq(raw, "touch.status")) {
        snprintf(buf, sizeof(buf), "[usb] TOUCH: stage=%u strokes=%u\r\n",
                 &native_touch_stage ? native_touch_stage : 0u,
                 &native_touch_stroke_count ? native_touch_stroke_count : 0u);
        s.reply.writeStr(buf);
        if (&native_touch_rows) {
            for (unsigned i = 0; i < 4; ++i) {
                if (!native_touch_rows[i][0]) continue;
                snprintf(buf, sizeof(buf), "[usb] TOUCH[%u]: %s\r\n", i, native_touch_rows[i]);
                s.reply.writeStr(buf);
            }
        }
    } else if (strEq(raw, "battery") || strEq(raw, "battery.status")) {
        snprintf(buf, sizeof(buf), "[usb] BATTERY: pub=%u err=%d %s\r\n",
                 &native_battery_published ? native_battery_published : 0u,
                 &native_battery_error ? native_battery_error : 0,
                 (&native_battery_row && native_battery_row[0]) ? native_battery_row : "(empty)");
        s.reply.writeStr(buf);
        // IOPMPowerSource publication status: ps=attached, match=1 when the
        // registered service is the one `IOService` matching returns.
        snprintf(buf, sizeof(buf), "[usb] BATTERY.PS: attached=%u match=%u ps_err=%d\r\n",
                 &native_battery_ps_published ? native_battery_ps_published : 0u,
                 &native_battery_ps_match ? native_battery_ps_match : 0u,
                 &native_battery_ps_error ? native_battery_ps_error : 0);
        s.reply.writeStr(buf);
    } else if (strEq(raw, "usb")) {
        snprintf(buf, sizeof(buf),
                 "[usb] USB: cfg=%u mps=%u dtr=%u dsts=0x%08x gctl=0x%08x dctl=0x%08x phy2=0x%08x qhs=0x%08x qss=0x%08x events=%u resets=%u\r\n",
                 s.hw.configured, s.hw.bulkMps, s.hw.lineState & 1u,
                 s.hw.rd(DWC3_DSTS), s.hw.rd(DWC3_GCTL), s.hw.rd(DWC3_DCTL),
                 s.hw.rd(DWC3_GUSB2PHYCFG(0)), s.hw.rd(QSCRATCH_HS_PHY_CTRL),
                 s.hw.rd(QSCRATCH_SS_PHY_CTRL),
                 s.hw.usbEvents, s.hw.usbResets);
        s.reply.writeStr(buf);
    } else if (strEq(raw, "gpu.start") || strStarts(raw, "gpu.start ")) {
        unsigned mode=11;bool valid=strEq(raw,"gpu.start");
        if(!valid) {
            const char*p=raw+10;while(*p==' ' || *p=='\t')++p;
            mode=0;valid=*p>='0' && *p<='9';
            while(*p>='0' && *p<='9') {
                const unsigned digit=static_cast<unsigned>(*p-'0');
                if(mode>1u || mode*10u+digit>12u)valid=false;
                if(valid)mode=mode*10u+digit;
                ++p;
            }
            while(*p==' ' || *p=='\t')++p;
            valid=valid && !*p;
        }
        const int rc=valid?nio_gpu_request(mode):kIOReturnBadArgument;
        snprintf(buf,sizeof(buf),"[usb] GPUSTART: mode=%u request_rc=%x provider=real-A650-hardware-only runtime_completion=separate-gpu.status\r\n",mode,rc);
        s.reply.writeStr(buf);
    } else if (strEq(raw, "gpu.cpufreq")) {
        // Re-issue the J716F EPSS/L3 top-frequency vote and refresh the live
        // CPUFREQ row. The early-boot vote can be reset by the later SMP
        // bring-up; re-probing here reports the real post-SMP state.
        int rc=0;
        if(&sheng_cpufreq_probe)sheng_cpufreq_probe();else rc=-1;
        snprintf(buf,sizeof(buf),"[usb] CPUFREQREPROBE rc=%d provider=%s\r\n",rc,&sheng_cpufreq_probe?"real":"stub");
        s.reply.writeStr(buf);
        if(&native_gpu_rows){const char*row=native_gpu_rows[33];if(row&&row[0]){snprintf(buf,sizeof(buf),"[usb] %s\r\n",row);s.reply.writeStr(buf);}}
    } else if (strEq(raw, "gpu") || strEq(raw, "gpu.status") || strEq(raw, "gpu.observe")) {
        snprintf(buf, sizeof(buf), "[usb] GPU: step=%u\r\n", &native_gpu_step ? native_gpu_step : 0u);
        s.reply.writeStr(buf);
        if (&native_gpu_rows) {
            for (unsigned i = 0; i < 34; ++i) {
                if (!native_gpu_rows[i][0]) continue;
                snprintf(buf, sizeof(buf), "[usb] GPU[%u]: %s\r\n", i, native_gpu_rows[i]);
                s.reply.writeStr(buf);
            }
        }
    } else if (strEq(raw, "buttons.hid.start") || strEq(raw, "buttons.hid.status")) {
        // Power/volume are carried by report 2 of the explicit Home HID, the
        // same service that already has a registered IOHIDEventDriver.
        if (strEq(raw, "buttons.hid.start") && nio_virtual_home_report) {
            char report[512]={};
            nio_virtual_home_report(report,sizeof(report),true);
        }
        if (nio_buttons_hid_report) {
            char report[256]={};
            nio_buttons_hid_report(report,sizeof(report));
            s.reply.writeStr(report);
        } else s.reply.writeStr("BUTTONSHID unavailable\r\n");
    } else if (strEq(raw, "input.status") || strEq(raw, "input.home") || strEq(raw, "input.virtual.status")) {
        s.reply.writeStr("GIULIA INPUT: physical_touch=separate-status physical_buttons=0 virtual_home=explicit\r\n");
        if(nio_virtual_home_report) {
            char report[512]={};
            nio_virtual_home_report(report,sizeof(report),strEq(raw,"input.home"));
            s.reply.writeStr(report);
        } else s.reply.writeStr("VIRTUALHOME unavailable\r\n");
        if (nio_buttons_hid_report) {
            char report[256]={};
            nio_buttons_hid_report(report,sizeof(report));
            s.reply.writeStr(report);
        }
    } else if (strEq(raw, "replay")) {
        replayRamoops(s, false);
    } else if (strEq(raw, "screen.snapshot")) {
        (void)usbCaptureAndQueueGsc1(s.screen, s.reply, true);
    } else if (strEq(raw, "screen.start")) {
        s.screen.streaming = true;
        s.screen.nextFrameTick = 0;
        s.reply.writeStr("GIULIA SCREEN: streaming enabled\r\n");
    } else if (strEq(raw, "screen.stop")) {
        s.screen.streaming = false;
        usbQueueGsc1Stop(s.screen, s.reply);
        s.reply.writeStr("GIULIA SCREEN: streaming stopped\r\n");
    } else if (strStarts(raw, "screen.configure")) {
        const char *p = raw + 16;
        bool ok1 = false, ok2 = false;
        const uint32_t edge = parseUint(p, &ok1);
        const uint32_t fps  = parseUint(p, &ok2);
        if (ok1 && edge >= 160u && edge <= 2780u) s.screen.maxEdge = edge;
        if (ok2 && fps >= 1u && fps <= 30u) s.screen.maxFps = fps;
        snprintf(buf, sizeof(buf), "GIULIA SCREEN: configured max_size=%u max_fps=%u\r\n",
                 s.screen.maxEdge, s.screen.maxFps);
        s.reply.writeStr(buf);
    } else if (strEq(raw, "reboot.status")) {
        snprintf(buf, sizeof(buf), "GIULIA REBOOT: pending=%u\r\n", s.pendingFastboot ? 1u : 0u);
        s.reply.writeStr(buf);
    } else if (strEq(raw, "reboot.fastboot")) {
        s.screen.streaming = false;
        s.pendingFastboot  = true;
        logStage("usb: reboot.fastboot requested by host");
        s.reply.writeStr("GIULIA REBOOT: resetting target=fastboot disks=shutdown-complete\r\n");
    } else {
        snprintf(buf, sizeof(buf), "[usb] unsupported command: %s\r\n", raw);
        s.reply.writeStr(buf);
    }
}

static void handleDepEvent(TerminalSession &s, uint32_t ev) {
    UsbHw &hw = s.hw;
    const unsigned dep    = (ev >> 1) & 0x1Fu;
    const unsigned kind   = (ev >> 6) & 0x0Fu;
    const unsigned status = (ev >> 12) & 0x0Fu;

    if (dep <= 1u) {
        if (kind == DWC3_DEPEVT_XFERNOTREADY) {
            if (status == DEPEVT_STATUS_CONTROL_STATUS && (hw.ep0Stage == 2 || hw.ep0Stage == 1)) {
                ep0StartStatus(hw, dep <= 1u ? dep : hw.ep0StatusDep);
            }
            return;
        }
        if (kind != DWC3_DEPEVT_XFERCOMPLETE) return;
        if (hw.ep0Stage == 0) {
            usbCacheRange(hw.dmaVirt + DMA_EP0_TRB_OFF, 64u, 2);
            usbCacheRange(hw.dmaVirt + DMA_EP0_BUF_OFF, 64u, 2);
            handleEp0Setup(hw);
        } else if (hw.ep0Stage == 1) {
            usbCacheRange(hw.dmaVirt + DMA_EP0_TRB_OFF, 64u, 2);
            bool setupPending = false;
            for (unsigned i = 0; i < hw.ep0Trbs; ++i) {
                if (DWC3_TRB_SIZE_TRBSTS(ep0TrbPtr(hw, i)[2]) == DWC3_TRBSTS_SETUP_PENDING) {
                    setupPending = true;
                }
            }
            if (!hw.ep0In && hw.ep0Armed == 7u) {
                usbCacheRange(hw.dmaVirt + DMA_EP0_BUF_OFF, 64u, 2);
                memcpy(hw.lineCoding, hw.dmaVirt + DMA_EP0_BUF_OFF, 7);
            }
            if (setupPending) {
                ep0ArmSetup(hw);
                return;
            }
            hw.ep0Stage = 2;
        } else if (hw.ep0Stage == 3) {
            ep0ArmSetup(hw);
        }
        return;
    }

    if (dep == 2u && kind == DWC3_DEPEVT_XFERCOMPLETE) {
        hw.ep2Armed = false;
        hw.ep2RscIdx = 0u;
        usbCacheRange(hw.dmaVirt + DMA_EP2_TRB_OFF, 64u, 2);
        usbCacheRange(hw.dmaVirt + DMA_EP2_BUF_OFF, hw.bulkMps, 2);
        volatile uint32_t *t = reinterpret_cast<volatile uint32_t *>(hw.dmaVirt + DMA_EP2_TRB_OFF);
        const uint32_t rem = t[2] & DWC3_TRB_SIZE_MASK;
        const uint32_t got = (rem <= hw.bulkMps) ? (hw.bulkMps - rem) : 0u;
        const uint8_t *rx = hw.dmaVirt + DMA_EP2_BUF_OFF;
        hw.hostReady = true;
        for (uint32_t i = 0; i < got; ++i) {
            const char c = static_cast<char>(rx[i]);
            if (c == '\r' || c == '\n') {
                if (s.cmdLen > 0) {
                    s.cmdLine[s.cmdLen] = '\0';
                    handleCommand(s, s.cmdLine);
                    s.cmdLen = 0;
                }
            } else if (c >= 0x20 && c < 0x7F && s.cmdLen + 1u < sizeof(s.cmdLine)) {
                s.cmdLine[s.cmdLen++] = c;
            }
        }
        armBulkOut(hw);
        return;
    }

    if (dep == 3u && kind == DWC3_DEPEVT_XFERCOMPLETE) {
        hw.ep3Busy   = false;
        hw.ep3RscIdx = 0u;
        return;
    }
}

static void pollUsbEvents(TerminalSession &s) {
    UsbHw &hw = s.hw;
    volatile uint32_t *ring = reinterpret_cast<volatile uint32_t *>(hw.dmaVirt + DMA_EVT_OFF);
    for (unsigned guard = 0; guard < 64; ++guard) {
        const uint32_t count = hw.rd(DWC3_GEVNTCOUNT(0)) & 0xFFFCu;
        if (!count) break;
        if (count > 4096u) {
            hw.evtOff = (hw.evtOff + count) % 4096u;
            hw.wr(DWC3_GEVNTCOUNT(0), count);
            continue;
        }
        usbCacheRange(hw.dmaVirt + DMA_EVT_OFF, 4096u, 2);
        uint32_t left = count;
        while (left >= 4u) {
            const uint32_t ev = ring[hw.evtOff / 4u];
            ++hw.usbEvents;
            if (ev & 1u) {
                const unsigned type = (ev >> 8) & 0x0Fu;
                if (type == DWC3_DEV_EVENT_RESET) {
                    ++hw.usbResets;
                    if (hw.usbResets == 1u) {
                        logStage("usb: first host USB_RESET received");
                    }
                    endDepTransfer(hw, 2, hw.ep2RscIdx, hw.ep2Armed);
                    endDepTransfer(hw, 3, hw.ep3RscIdx, hw.ep3Busy);
                    hw.configured = 0;
                    hw.hostReady  = false;
                    hw.wr(DWC3_DCFG, hw.rd(DWC3_DCFG) & ~DWC3_DCFG_DEVADDR_MASK);
                    ep0Restart(hw);
                } else if (type == DWC3_DEV_EVENT_CONNECT_DONE) {
                    const uint32_t spd = hw.rd(DWC3_DSTS) & DWC3_DSTS_CONNECTSPD_MASK;
                    hw.bulkMps = (spd == DWC3_DCFG_HIGHSPEED) ? 512u : 64u;
                } else if (type == DWC3_DEV_EVENT_DISCONNECT) {
                    endDepTransfer(hw, 2, hw.ep2RscIdx, hw.ep2Armed);
                    endDepTransfer(hw, 3, hw.ep3RscIdx, hw.ep3Busy);
                    hw.configured = 0;
                    hw.hostReady  = false;
                }
            } else {
                handleDepEvent(s, ev);
            }
            hw.evtOff = (hw.evtOff + 4u) % 4096u;
            left -= 4u;
        }
        hw.wr(DWC3_GEVNTCOUNT(0), count);
    }
}

__attribute__((noreturn)) static void executeWarmFastbootReboot(UsbHw &hw) {
    // Cleanly drop USB pull-up so host pyserial closes immediately and enters fastboot wait
    hw.wr(DWC3_DCTL, hw.rd(DWC3_DCTL) & ~DWC3_DCTL_RUN_STOP);
    IOSleep(100);

    // PM8150 PON_SOFT_RB_SPARE (0x8F) is already programmed to PON_REASON_BOOTLOADER (0x04)
    // with warm-reset retention by prepare_warm_fastboot() in BootRamoops.c.
    // On Lenovo TB-J716F, IMEM 0x146BF65C is TZ XPU-protected and SCM_HALT_PMIC_ARB hangs;
    // PSCI_SYSTEM_RESET (0x84000009) performs a direct warm reset into Fastboot.
    __asm__ volatile("msr daifset, #3" ::: "memory");
    {
        register uint64_t x0 __asm__("x0") = J716F_PSCI_SYSTEM_RESET;
        register uint64_t x1 __asm__("x1") = 0;
        register uint64_t x2 __asm__("x2") = 0;
        register uint64_t x3 __asm__("x3") = 0;
        __asm__ volatile("smc #0" : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3)
                         : : "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11",
                             "x12", "x13", "x14", "x15", "x16", "x17", "memory");
    }
    for (;;) __asm__ volatile("wfe");
}

static bool bringUpController(TerminalSession &s) {
    UsbHw &hw = s.hw;
    if (!hw.dmaDesc) {
        hw.dmaDesc = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(
            kernel_task,
            static_cast<IOOptionBits>(kIODirectionInOut) | static_cast<IOOptionBits>(kIOMemoryPhysicallyContiguous),
            DMA_TOTAL_BYTES, 0xFFFFFFF000ULL);
        if (!hw.dmaDesc || hw.dmaDesc->prepare() != kIOReturnSuccess) {
            logStage("usb: dmaDesc alloc/prepare failed");
            return false;
        }
        addr64_t segLen = 0;
        hw.dmaPhys = hw.dmaDesc->getPhysicalSegment(0, &segLen);
        hw.dmaVirt = static_cast<uint8_t *>(hw.dmaDesc->getBytesNoCopy());
        if (!hw.dmaVirt || !hw.dmaPhys || segLen < DMA_TOTAL_BYTES) {
            logStage("usb: dmaVirt/dmaPhys invalid");
            return false;
        }
    }
    memset(hw.dmaVirt, 0, DMA_TOTAL_BYTES);
    usbCacheRange(hw.dmaVirt, DMA_TOTAL_BYTES, 1);
    logStage("usb: dma cacheable buffer ready");

    if (!hw.smmu) {
        (void)usbConfigureSmmuBypass(hw);
    }
    if (!usbGccAndPhyInit(hw)) {
        logStage("usb: gcc/phy init failed");
        return false;
    }
    logStage("usb: gcc/phy ok");

    if (!hw.core) {
        hw.core = reinterpret_cast<volatile uint32_t *>(
            mapRangeUncached(J716F_USB0_CORE_BASE, J716F_USB0_CORE_SIZE, hw.coreMap));
        if (!hw.core) {
            logStage("usb: core map failed");
            return false;
        }
    }
    logStage("usb: core mapped");

    const uint32_t gsnpsid = hw.rd(DWC3_GSNPSID);
    const uint32_t sid = gsnpsid & DWC3_GSNPSID_MASK;
    if (sid != DWC3_GSNPSID_USB3 && sid != DWC3_GSNPSID_USB31 && sid != DWC3_GSNPSID_USB31_3331) {
        char msg[96];
        snprintf(msg, sizeof(msg), "usb: unexpected GSNPSID=0x%08x", gsnpsid);
        logStage(msg);
        return false;
    }

    // 1. Switch QSCRATCH_GENERAL_CFG PIPE_UTMI_CLK_SEL if QMP SS PHY pipe_clk is off OR if forced into HS-only fallback (phyInitMode == 1).
    //    During normal UEFI boot, SSUsb1InitSSPhy (0x9094) succeeds and leaves pipe_clk running with QSCRATCH_GENERAL_CFG = 0.
    const bool pipeClkOff = (hw.grd(GCC_USB3_PRIM_PHY_PIPE_CLK) & GCC_BRANCH_CLK_OFF) != 0u;
    if (pipeClkOff || hw.phyInitMode == 1u) {
        hw.wr(QSCRATCH_GENERAL_CFG, hw.rd(QSCRATCH_GENERAL_CFG) | QSCRATCH_PIPE_UTMI_CLK_DIS);
        IODelay(100);
        hw.wr(QSCRATCH_GENERAL_CFG,
              (hw.rd(QSCRATCH_GENERAL_CFG) & ~0x200u) |
              QSCRATCH_PIPE_UTMI_CLK_SEL | QSCRATCH_PIPE3_PHYSTATUS_SW);
        IODelay(100);
        hw.wr(QSCRATCH_GENERAL_CFG, hw.rd(QSCRATCH_GENERAL_CFG) & ~QSCRATCH_PIPE_UTMI_CLK_DIS);
    }
    hw.wr(QSCRATCH_CGCTL, hw.rd(QSCRATCH_CGCTL) | 0x02u);

    // 2. OEM UsbfnDwc3Dxe VBUS + power-present override (0xee48..0xee94):
    //    Set QSCRATCH_HS_PHY_CTRL bits 20 & 28 and QSCRATCH_SS_PHY_CTRL bit 24 (LANE0_PWR_PRESENT) before DwcInitialize!
    hw.wr(QSCRATCH_HS_PHY_CTRL, hw.rd(QSCRATCH_HS_PHY_CTRL) | QSCRATCH_UTMI_OTG_VBUS_VALID);
    hw.wr(QSCRATCH_HS_PHY_CTRL, hw.rd(QSCRATCH_HS_PHY_CTRL) | QSCRATCH_SW_SESSVLD_SEL);
    hw.wr(QSCRATCH_SS_PHY_CTRL, hw.rd(QSCRATCH_SS_PHY_CTRL) | QSCRATCH_LANE0_PWR_PRESENT);

    // 3. OEM UsbfnDwc3Dxe DwcInitialize (0x39cc..0x40e0): device CSFTRST, then configure DWC3 core
    hw.wr(DWC3_DCTL, (hw.rd(DWC3_DCTL) & ~DWC3_DCTL_RUN_STOP) | DWC3_DCTL_CSFTRST);
    for (unsigned i = 0; i < 100000; ++i) {
        if ((hw.rd(DWC3_DCTL) & DWC3_DCTL_CSFTRST) == 0u) break;
        IODelay(5);
    }

    hw.wr(DWC3_DCTL, (hw.rd(DWC3_DCTL) & ~(0x1F000000u | DWC3_DCTL_RUN_STOP)) | 0x10F00000u);
    hw.wr(DWC3_GSBUSCFG0, hw.rd(DWC3_GSBUSCFG0) | 0x0Eu);
    hw.wr(DWC3_GSBUSCFG1, (hw.rd(DWC3_GSBUSCFG1) & ~0xF00u) | 0xE00u);

    // Clear ENBLSLPM (bit 8) and SUSPHY (bit 6) ONLY; preserve hardware PHYIF/USBTRDTIM straps (0x3aa0..0x3ad4)
    hw.wr(DWC3_GUSB2PHYCFG(0), hw.rd(DWC3_GUSB2PHYCFG(0)) & ~DWC3_GUSB2PHYCFG_ENBLSLPM);
    hw.wr(DWC3_GUSB2PHYCFG(0), hw.rd(DWC3_GUSB2PHYCFG(0)) & ~DWC3_GUSB2PHYCFG_SUSPHY);
    // Clear ELASTIC_BUFFER_MODE (bit 0) (0x3ae0..0x3b00)
    hw.wr(DWC3_GUSB3PIPECTL(0), hw.rd(DWC3_GUSB3PIPECTL(0)) & ~1u);

    // OEM UsbfnDwc3Dxe DwcInitialize (0x3b10..0x3b7c): partition TX FIFOs 1..15
    {
        uint32_t fifoAddr = hw.rd(DWC3_GTXFIFOSIZ(0)) & 0xFFFFu;
        for (unsigned ep = 1; ep <= 15; ++ep) {
            const uint32_t depth = (ep < 7u) ? 0x0184u : 0x0082u;
            hw.wr(DWC3_GTXFIFOSIZ(ep), (fifoAddr << 16) | depth);
            fifoAddr += depth;
        }
    }

    // Exact UsbfnDwc3Dxe GCTL sequence (0x3cf0..0x3d3c): clear bit 16 (U2RSTECN), PRTCAPDIR=2 (Device), PWRDNSCALE=2
    hw.wr(DWC3_GCTL, hw.rd(DWC3_GCTL) & ~0x00010000u);
    hw.wr(DWC3_GCTL, (hw.rd(DWC3_GCTL) & ~0x00003000u) | DWC3_GCTL_PRTCAPDIR(DWC3_GCTL_PRTCAP_DEVICE));
    hw.wr(DWC3_GCTL, (hw.rd(DWC3_GCTL) & 0x0007FFFFu) | 0x00100000u);

    // Exact UsbfnDwc3Dxe DCFG + DEVTEN + DEPSTARTCFG + Event Buffer order (0x3d44..0x40e0)
    hw.wr(DWC3_DCFG,
          (hw.rd(DWC3_DCFG) & ~(DWC3_DCFG_SPEED_MASK | DWC3_DCFG_DEVADDR_MASK)) |
          (1u << 22) | DWC3_DCFG_HIGHSPEED);
    hw.wr(DWC3_DEVTEN, 0x07u);       // DISCONNEVTEN | USBRSTEN | CONNECTDONEEN

    // UsbfnDwc3Dxe 0x3dfc..0x3e58 issues DEPSTARTCFG(0) before programming GEVNTADR/SIZ/COUNT
    (void)epCmd(hw, 0, DWC3_DEPCMD_DEPSTARTCFG, 0, 0, 0);

    const uint64_t evtPa = hw.dmaPhys + DMA_EVT_OFF;
    hw.wr(DWC3_GEVNTADRLO(0), static_cast<uint32_t>(evtPa));
    hw.wr(DWC3_GEVNTADRHI(0), static_cast<uint32_t>(evtPa >> 32));
    hw.wr(DWC3_GEVNTSIZ(0), 4096u);  // bit 31 clear: event generation unmasked
    hw.wr(DWC3_GEVNTCOUNT(0), 0u);
    hw.evtOff = 0u;

    programEp0(hw);

    // Hold SE0 disconnect cleanly for 30ms before asserting D+ pull-up via RUN_STOP (0x6480..0x64ac)
    IOSleep(30);
    hw.wr(DWC3_DCTL, hw.rd(DWC3_DCTL) | DWC3_DCTL_RUN_STOP);
    {
        char msg[128];
        snprintf(msg, sizeof(msg),
                 "usb: DWC3 CDC-ACM running gsnpsid=0x%08x dsts=0x%08x qss=0x%08x",
                 gsnpsid, hw.rd(DWC3_DSTS), hw.rd(QSCRATCH_SS_PHY_CTRL));
        logStage(msg);
    }
    return true;
}

static TerminalSession *gSession = nullptr;

static void usbDebugThread(void *arg, int waitResult) {
    (void)arg;
    (void)waitResult;
    // J716F reference condition: RPMh rails are voted synchronously in
    // native_usb_debug_probe() before this worker starts. Do not vote twice.
    IOSleep(200);
    logStage("usb: debug thread started");

    void *rawMem = IOMalloc(sizeof(TerminalSession));
    if (!rawMem) return;
    memset(rawMem, 0, sizeof(TerminalSession));
    TerminalSession *s = new (rawMem, UsbPlaceTag{}) TerminalSession();
    s->hw.initDefaults();

    const uint32_t kReplyBytes = 3u * 1024u * 1024u;
    const uint32_t kRgbBytes   = 2u * 1024u * 1024u;
    s->replyMem = IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task, kIODirectionInOut, kReplyBytes, 4096);
    s->rgbMem   = IOBufferMemoryDescriptor::inTaskWithOptions(kernel_task, kIODirectionInOut, kRgbBytes, 4096);
    if (!s->replyMem || !s->rgbMem ||
        s->replyMem->prepare() != kIOReturnSuccess ||
        s->rgbMem->prepare() != kIOReturnSuccess) {
        logStage("usb: reply/rgb buffer alloc failed");
        return;
    }

    s->reply.buf = static_cast<uint8_t *>(s->replyMem->getBytesNoCopy());
    s->reply.cap = kReplyBytes;
    s->reply.reset();
    s->screen.init(static_cast<uint8_t *>(s->rgbMem->getBytesNoCopy()), kRgbBytes);
    s->ramoops = reinterpret_cast<volatile const uint8_t *>(
        mapRangeUncached(J716F_RAMOOPS_BASE, J716F_RAMOOPS_SIZE, s->ramoopsMap));

    // A failed bring-up used to return here and leave nothing behind: no CDC
    // port, no console row, no stage. Retry while the display mapping is still
    // being published (it arrives during the display driver's late probe), and
    // keep repainting the last stage so the failure is visible on the panel
    // instead of being guessed at from the host side.
    bool up = bringUpController(*s);
    for (unsigned attempt = 0; !up && attempt < 5u; ++attempt) {
        renderHudOverlay();
        IOSleep(2000);
        up = bringUpController(*s);
    }
    if (!up) {
        for (;;) {
            renderHudOverlay();
            IOSleep(1000);
        }
    }
    gSession = s;

    uint8_t *txScratch = static_cast<uint8_t *>(IOMalloc(DMA_EP3_MAX_CHUNK));
    if (!txScratch) return;

    uint64_t bootTick = nowMs();
    uint64_t hudTick  = 0;
    uint64_t vsyncKickTick = 0;
    uint64_t batteryTick = 0;
    unsigned hidAutoAttempts = 0;
    unsigned replugs  = 0;

    for (;;) {
        pollUsbEvents(*s);

        const uint64_t now = nowMs();
        // Live battery/charger observation (pure SPMI reads, no writes). Every
        // 3 s so `battery` shows real percent/charging/VBUS while XNU runs.
        if (&nio_battery_observe && now >= batteryTick) {
            batteryTick = now + 3000ULL;
            nio_battery_observe();
            // Publish the verified sample as a real IOPMPowerSource so the
            // status-bar battery icon reads live charge state once SpringBoard
            // is up. Attach-once, then refresh in place every tick.
            if (&nio_battery_publish_power_source) nio_battery_publish_power_source();
        }
        // Publish the explicit Home HID automatically once the IOHID family
        // is ready. Its report 2 is the physical power/volume Consumer Control
        // channel, so the system sees real buttons without a USB command.
        // Bounded to eight attempts; no retry storm on a failed family load.
        if (hidAutoAttempts < 8 && nio_virtual_home_report && &nio_hid_stage &&
            nio_hid_stage == 3 && &nio_hid_family_status && nio_hid_family_status == 0 &&
            &nio_hid_event_status && nio_hid_event_status == 0) {
            char report[512]={};
            ++hidAutoAttempts;
            nio_virtual_home_report(report,sizeof(report),true);
        }
        // J716F Phase4b watchdog: re-arm the display's refresh tick if it
        // stopped while a client waits (no swap -> no family kick). Cheap while
        // ticks arrive; the GOP side checks last-tick/interval before acting.
        if (now >= vsyncKickTick) {
            vsyncKickTick = now + 100ULL;
            if (&native_legacy_vsync_kick) (void)native_legacy_vsync_kick();
        }
        if (now >= hudTick) {
            hudTick = now + 250ULL;
            const uint32_t dsts = s->hw.rd(DWC3_DSTS);
            const uint32_t dctl = s->hw.rd(DWC3_DCTL);
            const uint32_t gctl = s->hw.rd(DWC3_GCTL);
            const uint32_t qcfg = s->hw.rd(QSCRATCH_GENERAL_CFG);
            const uint32_t qhs  = s->hw.rd(QSCRATCH_HS_PHY_CTRL);
            const uint32_t pclk = s->hw.grd(GCC_USB3_PRIM_PHY_PIPE_CLK);
            const uint32_t gcnt = s->hw.rd(DWC3_GEVNTCOUNT(0));
            snprintf(gUsbHudLine0, sizeof(gUsbHudLine0),
                     "USB: ev=%u rst=%u cfg=%u ep0=%d cmd=%d phy=%u smmu=%u(smr=%08x/%02x) rplg=%u",
                     s->hw.usbEvents, s->hw.usbResets, s->hw.configured,
                     s->hw.ep0Stage, s->hw.lastCmdSt, s->hw.phyInitMode,
                     s->hw.smmuBank, s->hw.smmuOrigSmr, s->hw.smmuOrigS2cr & 0xFFu, replugs);
            snprintf(gUsbHudLine1, sizeof(gUsbHudLine1),
                     "REG: dsts=%08x dctl=%08x gctl=%08x qcfg=%08x qhs=%08x pclk=%08x gcnt=%u",
                     dsts, dctl, gctl, qcfg, qhs, pclk, gcnt);
            renderHudOverlay();
            if (&boot_progress_ext) {
                snprintf(boot_progress_ext[1], sizeof(boot_progress_ext[1]),
                         "usb e=%u r=%u c=%u d=%x q=%x",
                         s->hw.usbEvents, s->hw.usbResets, s->hw.configured, dsts, qcfg);
            }
        }
        if (s->hw.ep3Busy && now > s->hw.ep3ArmTick + 2000ULL) {
            endDepTransfer(s->hw, 3, s->hw.ep3RscIdx, s->hw.ep3Busy);
        }

        // Fallback Stage 1 at t+4s: if no events arrived on UEFI-preserved PHY state,
        // run full Femto v2 HS PHY re-init + glitch-free QSCRATCH UTMI clock mux + DwcInitialize!
        if (replugs == 0 && s->hw.usbEvents == 0 && now > bootTick + 4000ULL) {
            ++replugs;
            s->hw.phyInitMode = 1u;
            s->hw.wr(DWC3_DCTL, s->hw.rd(DWC3_DCTL) & ~DWC3_DCTL_RUN_STOP);
            IOSleep(50);
            (void)bringUpController(*s);
            logStage("usb: fallback Femto v2 HS PHY + UTMI mux replug issued");
        }

        if (s->hw.configured && s->hw.hostReady) {
            if (s->hw.needReplay) {
                s->hw.needReplay = false;
                replayRamoops(*s, true);
            }
            if (s->screen.streaming && s->reply.used == 0 && now >= s->screen.nextFrameTick) {
                const uint32_t interval = 1000u / (s->screen.maxFps ? s->screen.maxFps : 1u);
                s->screen.nextFrameTick = now + interval;
                (void)usbCaptureAndQueueGsc1(s->screen, s->reply, false);
            }
            if (!s->hw.ep3Busy) {
                if (s->reply.used > 0) {
                    const uint32_t n = s->reply.pop(txScratch, DMA_EP3_MAX_CHUNK);
                    (void)startBulkIn(s->hw, txScratch, n);
                } else if (s->ramoops) {
                    volatile const uint32_t *hdr = reinterpret_cast<volatile const uint32_t *>(s->ramoops);
                    const uint32_t sig = hdr[0], start = hdr[1];
                    if (sig == J716F_RAMOOPS_SIG && start < J716F_RAMOOPS_DATA && start != s->lastRamoopsPos) {
                        const volatile uint8_t *ring = s->ramoops + J716F_RAMOOPS_HEAD;
                        uint32_t avail = (start >= s->lastRamoopsPos)
                            ? (start - s->lastRamoopsPos)
                            : (J716F_RAMOOPS_DATA - s->lastRamoopsPos);
                        if (avail > DMA_EP3_MAX_CHUNK) avail = DMA_EP3_MAX_CHUNK;
                        for (uint32_t i = 0; i < avail; ++i) {
                            txScratch[i] = ring[s->lastRamoopsPos + i];
                        }
                        if (startBulkIn(s->hw, txScratch, avail)) {
                            s->lastRamoopsPos = (s->lastRamoopsPos + avail) % J716F_RAMOOPS_DATA;
                        }
                    }
                }
            }
        }

        if (s->pendingFastboot && (!s->hw.configured || !s->hw.hostReady || (s->reply.used == 0 && !s->hw.ep3Busy))) {
            IOSleep(50);
            executeWarmFastbootReboot(s->hw);
        }

        if (!s->hw.configured) {
            IODelay(200);  // fast poll (~0.2ms) during USB enumeration
        } else if (s->hw.ep3Busy || s->reply.used > 0 || s->screen.streaming) {
            IOSleep(1);
        } else {
            IOSleep(5);
        }
    }
}

} // namespace

extern "C" void usb_debug_draw_hud(void) {
    renderHudOverlay();
}

extern "C" void native_usb_debug_probe(void) {
    unsigned enable = 1;
    (void)PE_parse_boot_argn("j716f-usb", &enable, sizeof(enable));
    if (!enable) return;
    static int started = 0;
    if (__atomic_exchange_n(&started, 1, __ATOMIC_ACQ_REL)) return;
    // Verified J716F condition: vote xo/cx/LDO rails on the probe thread
    // before the 200ms PHY settle. Moving this MMIO to the worker left the
    // DWC3 core unclocked during early enumeration and COM4 never appeared.
    usbVoteRpmhRailsOnce();
    thread_t th = nullptr;
    const kern_return_t rc = kernel_thread_start(usbDebugThread, nullptr, &th);
    // Keep the exact "NIOUSB probe enable=" descriptor: check-ios16-target.py
    // requires this marker in the linked kernel (verified by run18). ba1509c's
    // full-driver port replaced it with "NIOUSB probe started" and made the
    // candidate audit fail with exit 2 on run26/run27. Restore the marker.
    IOLog("NIOUSB probe enable=%u thread_rc=%d thread=%p\n", enable, (int)rc, th);
    if (rc == KERN_SUCCESS && th) {
        thread_deallocate(th);
    } else {
        __atomic_store_n(&started, 0, __ATOMIC_RELEASE);
    }
}

// 8796-only: install the unmodified J716F probe into the IOKit startup slot.
// This does not change the probe or worker; it only gives the 8796 port a
// second, idempotent trigger in addition to NativeUfs::start().
extern "C" __attribute__((constructor, used)) void nio_usb_debug_register(void) {
    nio_usb_debug_startup = native_usb_debug_probe;
}
