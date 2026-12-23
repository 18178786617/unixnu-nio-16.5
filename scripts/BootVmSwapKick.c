// SPDX-License-Identifier: MIT
// J716F-aligned first-boot VM swap wakeup (ported from j716f-vm-exit-diag.patch
// and j716f-skip-setup.patch to XNU 8796.101.5).
// Runs in load_init_program right after the scratch Data mount and before
// launchd exec: creates /private/var/vm plus the early launchd/container
// directories, clears the pre-Data-mount EROFS retry throttle, and wakes
// vm_swapfile_create_needed so swap files are created immediately.
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/proc.h>
#include <sys/sysproto.h>
#include <sys/fcntl.h>
#include <sys/stat.h>
#include <pexpert/pexpert.h>
#include <kern/locks.h>
#include <kern/thread.h>

extern int vm_swap_enabled;
extern clock_sec_t vm_swapfile_last_failed_to_create_ts;
extern lck_mtx_t vm_swap_data_lock;
extern boolean_t vm_swapfile_create_needed;
extern void thread_wakeup(event_t);

volatile int sheng_boot_vm_swap_kick_status = -1;

static int
sheng_boot_vm_mkdir(proc_t p, user_addr_t scratch, const char *path)
{
	int32_t result = 0;
	int error = copyout(path, scratch, strlen(path) + 1);
	if (error) return error;
	struct mkdir_args md = { .path = scratch, .mode = 0755 };
	error = mkdir(p, &md, &result);
	if (error && error != EEXIST) return error;
	return 0;
}

int
sheng_boot_vm_swap_kick(void *process, uint64_t scratch)
{
	proc_t p = (proc_t)process;
	static const char * const dirs[] = {
		"/private/var/vm",
		"/private/var/db",
		"/private/var/db/com.apple.xpc.launchd",
		"/private/var/containers",
		"/private/var/containers/Bundle",
		"/private/var/containers/Data",
		"/private/var/containers/Shared",
		"/private/var/tmp",
	};
	int err = 0;
	for (unsigned i = 0; i < sizeof(dirs) / sizeof(dirs[0]); ++i) {
		int e = sheng_boot_vm_mkdir(p, (user_addr_t)scratch, dirs[i]);
		if (e && !err) err = e;
	}
	if (vm_swap_enabled) {
		lck_mtx_lock(&vm_swap_data_lock);
		vm_swapfile_last_failed_to_create_ts = 0;
		lck_mtx_unlock(&vm_swap_data_lock);
		thread_wakeup((event_t)&vm_swapfile_create_needed);
	}
	sheng_boot_vm_swap_kick_status = err;
	printf("sheng J716F-aligned vm swap kick: err=%d enabled=%d\n", err, vm_swap_enabled);
	return err;
}
