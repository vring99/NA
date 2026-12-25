// SPDX-License-Identifier: GPL-2.0-only
// Read-only live namespace ownership verification; no hooks, mounts or filtering.
#include <linux/module.h>
#include <linux/fs.h>
#include "../na_genl_channel.h"
#include <linux/file.h>
#include <linux/magic.h>
#include <linux/cred.h>
#include <linux/capability.h>
#include <linux/compat.h>
#include <linux/pid.h>
#include <linux/proc_ns.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/vmalloc.h>
#include <linux/jiffies.h>
#include <linux/math64.h>
#include <linux/time64.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include "../namespace_verifier_protocol.h"

#define NA_NAMESPACE_MAX_TASKS 16384

/** Read the checked namespace's actual type from the field used by each supported GKI generation. */
static bool na_is_mount_namespace(const struct ns_common *ns)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
    return ns->ns_type == CLONE_NEWNS;
#else
    return ns->ops->type == CLONE_NEWNS;
#endif
}

/** Recheck every Unix identity and CAP_SYS_ADMIN for each call, including transferred open FDs. */
static bool na_allowed(void)
{
    const struct cred *cred = current_cred();
    return __kuid_val(cred->uid) == 0 && __kuid_val(cred->euid) == 0 &&
        __kuid_val(cred->fsuid) == 0 && capable(CAP_SYS_ADMIN);
}

/** Match the actual process identity before and after enumeration; no successful decision is retained. */
static bool na_identity_matches(struct task_struct *task, const struct na_namespace_request *request)
{
    const struct cred *cred;
    bool matches;
    u64 ticks = div_u64(READ_ONCE(task->start_boottime), NSEC_PER_SEC / USER_HZ);
    rcu_read_lock();
    cred = __task_cred(task);
    matches = task_tgid_nr(task) == request->pid && !READ_ONCE(task->exit_state) &&
        ticks == request->start_ticks && __kuid_val(cred->uid) == request->uid &&
        __kuid_val(cred->euid) == request->uid && __kuid_val(cred->fsuid) == request->uid;
    rcu_read_unlock();
    return matches;
}

/** Snapshot bounded task references under RCU, then release all potentially sleeping namespace refs outside RCU. */
static int na_exclusive(struct ns_common *expected, int requested_tgid, bool *exclusive)
{
    struct task_struct **tasks, *leader, *task;
    size_t count = 0, index;
    int result = 0;
    *exclusive = true;
    tasks = kvmalloc_array(NA_NAMESPACE_MAX_TASKS, sizeof(*tasks), GFP_KERNEL);
    if (!tasks)
        return -ENOMEM;
    rcu_read_lock();
    for_each_process_thread(leader, task) {
        if (count == NA_NAMESPACE_MAX_TASKS) {
            result = -EOVERFLOW;
            break;
        }
        get_task_struct(task);
        tasks[count++] = task;
    }
    rcu_read_unlock();
    for (index = 0; !result && *exclusive && index < count; ++index) {
        struct ns_common *candidate;
        task = tasks[index];
        if (task_tgid_nr(task) == requested_tgid)
            continue;
        /* Only nsfs mount-namespace operations reach here; no private mnt_namespace layout is used. */
        candidate = expected->ops->get(task);
        if (!candidate)
            continue;
        if (candidate == expected)
            *exclusive = false;
        expected->ops->put(candidate);
        cond_resched();
    }
    for (index = 0; index < count; ++index)
        put_task_struct(tasks[index]);
    kvfree(tasks);
    return result;
}

/** Bind the caller's namespace FD to a live target and conservatively inspect every thread's namespace. */
static int na_check(struct na_namespace_request *request)
{
    struct pid *pid;
    struct task_struct *target;
    struct file *namespace_file;
    struct inode *inode;
    struct ns_common *expected, *actual;
    bool exclusive = false;
    int result;
    if (request->version != NA_NAMESPACE_VERSION)
        return -EPROTO;
    if (request->pid <= 0 || request->uid < 10000 || !request->start_ticks ||
        !request->namespace_inode || request->exclusive || request->reserved)
        return -EINVAL;
    namespace_file = fget(request->namespace_fd);
    if (!namespace_file)
        return -EBADF;
    inode = file_inode(namespace_file);
    result = -EINVAL;
    if (inode->i_sb->s_magic != NSFS_MAGIC || !S_ISREG(inode->i_mode))
        goto close_file;
    expected = get_proc_ns(inode);
    if (!expected || !expected->ops || !na_is_mount_namespace(expected) ||
        !expected->ops->get || !expected->ops->put)
        goto close_file;
    result = -ESTALE;
    if (inode->i_ino != request->namespace_inode || expected->inum != request->namespace_inode)
        goto close_file;
    pid = find_get_pid(request->pid);
    target = pid ? get_pid_task(pid, PIDTYPE_TGID) : NULL;
    if (pid)
        put_pid(pid);
    result = -ESRCH;
    if (!target)
        goto close_file;
    result = -ESTALE;
    if (!na_identity_matches(target, request))
        goto put_target;
    actual = expected->ops->get(target);
    if (actual != expected) {
        if (actual)
            expected->ops->put(actual);
        goto put_target;
    }
    expected->ops->put(actual);
    /* namespace_file retains expected throughout enumeration, even if the target exits. */
    result = na_exclusive(expected, request->pid, &exclusive);
    if (result)
        goto put_target;
    actual = expected->ops->get(target);
    if (actual != expected || !na_identity_matches(target, request))
        result = -ESTALE;
    if (actual)
        expected->ops->put(actual);
    if (!result)
        request->exclusive = exclusive ? 1 : 0;
put_target:
    put_task_struct(target);
close_file:
    fput(namespace_file);
    return result;
}

/** Accept one fixed-width request, rechecking privilege even for an already opened device. */
static long na_ioctl(struct file *file, unsigned int command, unsigned long argument)
{
    struct na_namespace_request request;
    int result;
    if (!na_allowed())
        return -EPERM;
    if (command != NA_NAMESPACE_CHECK)
        return -ENOTTY;
    if (copy_from_user(&request, (void __user *)argument, sizeof(request)))
        return -EFAULT;
    result = na_check(&request);
    if (result)
        return result;
    if (copy_to_user((void __user *)argument, &request, sizeof(request)))
        return -EFAULT;
    return 0;
}

#ifdef CONFIG_COMPAT
/** Translate only the compat pointer; the message itself has the same layout on both ABIs. */
static long na_compat_ioctl(struct file *file, unsigned int command, unsigned long argument)
{
    return na_ioctl(file, command, (unsigned long)compat_ptr(argument));
}
#endif

static const struct file_operations na_operations = {
    .owner = THIS_MODULE,
    .unlocked_ioctl = na_ioctl,
#ifdef CONFIG_COMPAT
    .compat_ioctl = na_compat_ioctl,
#endif
};

static char na_device_name[32] = "na_namespace_verifier";
module_param_string(device_name, na_device_name, sizeof(na_device_name), 0400);

static struct na_genl_channel na_control_channel;

/** Validate a boot-time device basename before control registration. */
static bool na_device_name_valid(void)
{
    size_t i, length = strnlen(na_device_name, sizeof(na_device_name));
    if (!length || length == sizeof(na_device_name) || na_device_name[0] < 'a' || na_device_name[0] > 'z')
        return false;
    for (i = 0; i < length; ++i)
        if (!((na_device_name[i] >= 'a' && na_device_name[i] <= 'z') ||
              (na_device_name[i] >= '0' && na_device_name[i] <= '9') || na_device_name[i] == '_'))
            return false;
    return true;
}

/** Register Generic Netlink control without creating /dev or /sys/dev/char nodes, then hide /sys/module. */
static int __init na_init(void)
{
    int result;
    if (!na_device_name_valid())
        return -EINVAL;
    BUILD_BUG_ON(sizeof(struct na_namespace_request) != 40);
    result = na_genl_channel_register(&na_control_channel, NA_GENL_FAMILY_NS_VERIFIER,
                                      "[eventpoll]", &na_operations,
                                      NULL, NULL, NA_NAMESPACE_VERSION, 0);
    if (result)
        return result;
    na_hide_module_sysfs();
    return 0;
}

/** Normal module ownership prevents unloading while an anonymous ioctl FD remains open. */
static void __exit na_exit(void)
{
    na_genl_channel_unregister(&na_control_channel);
}

module_init(na_init);
module_exit(na_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Read-only process mount-namespace exclusivity verifier");
MODULE_VERSION("0.1.1");

