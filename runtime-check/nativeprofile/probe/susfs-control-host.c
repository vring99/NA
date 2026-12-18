/* Exercise the actual ioctl dispatch with mocked kernel APIs; this is not an in-kernel test. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include "../susfs_control_protocol.h"
typedef uint8_t u8;
typedef uint64_t u64;
typedef uintptr_t np_ctl_argument_t;
typedef long long loff_t;
#ifndef ESTALE
#define ESTALE 116
#endif
#define CONFIG_COMPAT 1
#define __user
#define CAP_SYS_ADMIN 21
#define UID_UMOUNTED_APP_PROC 3
#define SUS_OR_MAX 64
#define THIS_MODULE ((void *)1)
#define MISC_DYNAMIC_MINOR 255
#define module_param_string(...)
#define __kuid_val(value) (value)
#define no_llseek 0
#define BUILD_BUG_ON(condition) _Static_assert(!(condition), "wire ABI mismatch")
#define _IOWR(type, nr, value) ((3U << 30) | ((unsigned)sizeof(value) << 16) | ((type) << 8) | (nr))
struct cred { unsigned uid, euid, fsuid; };
struct inode { int unused; };
struct file { int unused; };
struct pid { int nr; };
struct file_operations {
    void *owner;
    int (*open)(struct inode *, struct file *);
    long (*unlocked_ioctl)(struct file *, unsigned, np_ctl_argument_t);
    long (*compat_ioctl)(struct file *, unsigned, np_ctl_argument_t);
    loff_t (*llseek)(struct file *, loff_t, int);
};
struct miscdevice { int minor; const char *name; const struct file_operations *fops; unsigned mode; };
struct sus_or_entry {
    struct pid *owner;
    u64 owner_ticks;
    unsigned owner_uid;
    u8 install_id[16];
    char target_pathname[256];
};
static struct cred caller;
static bool capability, copy_in_error, copy_out_error, or_exiting;
static unsigned copied, additions, removals, registrations, deregistrations;
static int register_error, or_lock, or_allocated, or_readers;
static struct sus_or_entry *or_entries[SUS_OR_MAX];
/** Provide the current caller's actual credentials to the production authorization helper. */
static const struct cred *current_cred(void) { return &caller; }
/** Model the capability check independently of the Unix root credentials. */
static bool capable(int capability_number) { return capability_number == CAP_SYS_ADMIN && capability; }
/** Keep mutex calls visible at the real dispatch seam; lifecycle concurrency is tested separately. */
static void mutex_lock(int *lock) { (void)lock; }
/** Balance the mocked dispatch lock. */
static void mutex_unlock(int *lock) { (void)lock; }
/** Return the observable lifecycle counter. */
static int atomic_read(const int *value) { return *value; }
/** Read a retained PID object without substituting the request's current PID. */
static int pid_nr(const struct pid *pid) { return pid->nr; }
/** Model an ioctl input copy failure before any state transition. */
static int copy_from_user(void *to, const void *from, size_t size) {
    if (copy_in_error) return 1;
    ++copied;
    memcpy(to, from, size);
    return 0;
}
/** Model output copy without weakening ioctl error propagation. */
static int copy_to_user(void *to, const void *from, size_t size) {
    if (copy_out_error) return 1;
    memcpy(to, from, size);
    return 0;
}
/** Translate a compat pointer; no native pointers are present inside the wire payload. */
static void *compat_ptr(np_ctl_argument_t value) { return (void *)(uintptr_t)value; }
/** Count successful opens after authorization. */
static int nonseekable_open(struct inode *inode, struct file *file) { (void)inode; (void)file; return 0; }
/** Return an explicit misc registration failure instead of pretending a channel exists. */
static int misc_register(struct miscdevice *device) { (void)device; ++registrations; return register_error; }
/** Count the real control transport's teardown call. */
static void misc_deregister(struct miscdevice *device) { (void)device; ++deregistrations; }
/** Preserve the production helper's bounded NUL requirement. */
static bool susfs_abi_path_ok(const char *path, size_t length) { return path[0] == '/' && memchr(path, 0, length); }
/** Owner pruning belongs to the separately retained lifecycle implementation. */
static void or_prune_owners(void) {}
/** Find a fixture by its target, just as the real transport locates a lifecycle entry. */
static struct sus_or_entry *or_find_by_path(const char *target) {
    for (unsigned i = 0; i < SUS_OR_MAX; ++i)
        if (or_entries[i] && !strcmp(or_entries[i]->target_pathname, target)) return or_entries[i];
    return NULL;
}
/** Observe whether validated ownership arguments reach the existing add operation. */
static int or_add(const char *target, const char *source, int scheme, int pid, unsigned uid, u64 ticks, const u8 *scope) {
    if (!target[0] || !source[0] || scheme != 3 || pid <= 1 || uid < 10000 || !ticks || !scope) return -EINVAL;
    ++additions;
    return 0;
}
/** Retire exactly one slot, preserving all unselected entries. */
static void or_retire(int slot) { if (or_entries[slot]) { or_entries[slot] = NULL; ++removals; } }
/** Delete the matched target through the same retirement operation. */
static void or_del(const char *target) {
    for (int i = 0; i < SUS_OR_MAX; ++i)
        if (or_entries[i] && !strcmp(or_entries[i]->target_pathname, target)) { or_retire(i); return; }
}
#include "../susfs-control/source/susfs_control.inc"
static unsigned checks, failures;
/** Report assertions without printing private generated installation paths. */
static void check(bool ok, const char *label) {
    ++checks;
    if (!ok) ++failures;
    printf("%s %s\n", ok ? "PASS" : "FAIL", label);
}
/** Build a fresh request so output fields are never inadvertently reused as input. */
static struct np_susfs_control request(unsigned operation) {
    struct np_susfs_control r = {0};
    r.version = NP_SUSFS_CONTROL_VERSION;
    r.size = sizeof(r);
    r.operation = operation;
    r.pid = 100;
    r.uid = 10001;
    r.scheme = 3;
    r.start_ticks = 123;
    r.install_id[0] = 1;
    strcpy(r.target, "/proc/100/root/proc/cpuinfo");
    strcpy(r.source, "/proc/test_source");
    return r;
}
/** Exercise authorization, strict versions, scoped retirement, and lifecycle transport setup. */
int main(void) {
    struct inode inode = {0};
    struct file file = {0};
    struct np_susfs_control r;
    struct pid pid = {100};
    struct sus_or_entry ordinary = {0}, foreign = {0}, owned = {0};
    caller = (struct cred){0, 0, 0};
    capability = true;
    check(or_control_open(&inode, &file) == 0, "root_can_open_control");
    check(or_control_seek(&file, 0, 0) == -ESPIPE, "ioctl_only_channel_is_nonseekable");
    for (unsigned which = 0; which < 4; ++which) {
        caller = (struct cred){0, 0, 0};
        capability = true;
        if (which == 0) caller.uid = 10001;
        if (which == 1) caller.euid = 10001;
        if (which == 2) caller.fsuid = 10001;
        if (which == 3) capability = false;
        r = request(NP_SUSFS_CONTROL_CLEAR_INSTALL);
        unsigned before = copied;
        check(or_control_open(&inode, &file) == -EPERM &&
              or_control_ioctl(&file, NP_SUSFS_CONTROL_IOCTL, (np_ctl_argument_t)(uintptr_t)&r) == -EPERM &&
              copied == before && !removals, "drop_or_transfer_does_not_retain_authorization");
    }
    caller = (struct cred){0, 0, 0};
    capability = true;
    r = request(NP_SUSFS_CONTROL_QUERY);
    check(or_control_ioctl(&file, 1, (np_ctl_argument_t)(uintptr_t)&r) == -ENOTTY, "unknown_ioctl_refused");
    copy_in_error = true;
    check(or_control_ioctl(&file, NP_SUSFS_CONTROL_IOCTL, (np_ctl_argument_t)(uintptr_t)&r) == -EFAULT,
          "failed_input_copy_has_no_side_effect");
    copy_in_error = false;
    for (unsigned which = 0; which < 8; ++which) {
        r = request(NP_SUSFS_CONTROL_ADD);
        if (which == 0) ++r.version;
        if (which == 1) --r.size;
        if (which == 2) r.flags = 1;
        if (which == 3) r.reserved[0] = 1;
        if (which == 4) memset(r.install_id, 0, 16);
        if (which == 5) r.uid = 0;
        if (which == 6) memset(r.target, 'a', sizeof(r.target));
        if (which == 7) r.capabilities = 1;
        check(or_control_apply(&r) == -EINVAL && additions == 0, "malformed_request_cannot_add_rule");
    }
    strcpy(ordinary.target_pathname, "/ordinary");
    foreign.owner = &pid; foreign.owner_ticks = 123; foreign.owner_uid = 10001; foreign.install_id[0] = 2;
    strcpy(foreign.target_pathname, "/foreign");
    owned.owner = &pid; owned.owner_ticks = 123; owned.owner_uid = 10001; owned.install_id[0] = 1;
    strcpy(owned.target_pathname, "/proc/100/root/proc/cpuinfo");
    or_entries[0] = &ordinary; or_entries[1] = &foreign; or_entries[2] = &owned;
    r = request(NP_SUSFS_CONTROL_ADD);
    strcpy(r.target, "/foreign");
    check(or_control_apply(&r) == -EEXIST && additions == 0, "cannot_replace_another_installation");
    r = request(NP_SUSFS_CONTROL_ADD);
    strcpy(r.target, "/ordinary");
    check(or_control_apply(&r) == -EEXIST && additions == 0, "cannot_replace_an_ordinary_susfs_rule");
    r = request(NP_SUSFS_CONTROL_ADD);
    check(or_control_apply(&r) == 0 && additions == 1, "matching_owner_reaches_existing_lifecycle");
    r = request(NP_SUSFS_CONTROL_DELETE);
    ++r.start_ticks;
    check(or_control_apply(&r) == -ESTALE && or_entries[2] == &owned, "pid_reuse_does_not_authorize_retirement");
    r = request(NP_SUSFS_CONTROL_QUERY);
    or_allocated = 7; or_readers = 3;
    check(or_control_apply(&r) == 0 && r.live == 1 && r.allocated == 7 && r.readers == 3 &&
          r.capabilities == 7, "query_reports_actual_scoped_and_retained_state");
    r = request(NP_SUSFS_CONTROL_CLEAR_INSTALL);
    check(or_control_apply(&r) == 0 && !or_entries[2] && or_entries[0] == &ordinary &&
          or_entries[1] == &foreign && removals == 1, "clear_install_preserves_all_foreign_and_ordinary_rules");
    r = request(NP_SUSFS_CONTROL_DELETE);
    check(or_control_apply(&r) == -ENOENT, "missing_target_is_explicit");
    r = request(NP_SUSFS_CONTROL_QUERY);
    check(or_control_compat_ioctl(&file, NP_SUSFS_CONTROL_IOCTL, (np_ctl_argument_t)(uintptr_t)&r) == 0 &&
          r.error == 0, "compat_payload_uses_the_same_dispatch");
    or_exiting = true;
    r = request(NP_SUSFS_CONTROL_ADD);
    check(or_control_apply(&r) == -ENODEV, "teardown_refuses_new_rules");
    or_exiting = false;
    or_control_name[0] = 0;
    check(or_control_init() == 0 && registrations == 0, "legacy_mode_does_not_create_an_extra_device");
    strcpy(or_control_name, "../outside");
    check(or_control_init() == -EINVAL && registrations == 0, "invalid_device_basename_refused");
    strcpy(or_control_name, "abcdefghijkl");
    register_error = -ENOMEM;
    check(or_control_init() == -ENOMEM && !or_control_registered, "registration_failure_is_not_advertised_as_success");
    register_error = 0;
    check(or_control_init() == 0 && or_control_registered, "explicit_channel_is_registered");
    or_control_exit();
    or_control_exit();
    check(!or_control_registered && deregistrations == 1, "channel_teardown_is_idempotent");
    printf("checks=%u failures=%u\n", checks, failures);
    return failures ? 1 : 0;
}

