// SPDX-License-Identifier: GPL-2.0-only
// Immutable, bounded procfs CPU snapshots. No hooks, filtering or SUSFS implementation.
#include <linux/module.h>
#include <linux/uio.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/fs.h>
#include <linux/slab.h>
#include <linux/cred.h>
#include <linux/capability.h>
#include <linux/mutex.h>
#include <linux/pid.h>
#include <linux/sched/task.h>
#include <linux/jiffies.h>
#include <linux/math64.h>
#include <linux/time64.h>
#include <linux/uaccess.h>
#include <linux/version.h>
#include <linux/workqueue.h>
#include <linux/random.h>
#include "../na_genl_channel.h"
#include "../cpu_provider_protocol.h"

struct na_channel {
    unsigned int id, uid;
    u64 start_ticks;
    struct pid *owner;
    struct mutex lock;
    char *bytes;
    size_t length;
    struct proc_dir_entry *entry;
};

struct na_session {
    struct mutex lock;
    struct na_cpu_ack reply;
    bool published;
};

static DEFINE_MUTEX(na_registry_lock);
static struct na_channel *na_channels[NA_CPU_MAX_CHANNELS];
static u32 na_last_id, na_name_salt;
static struct na_genl_channel na_control_channel;
static bool na_control_ready;
static char na_control_name[NA_CPU_NODE_HEX_LENGTH + 1];
static bool na_stopping, na_boot_pinned, na_control_configured;
static char na_data_prefix[32];
static bool managed_lifetime;
module_param(managed_lifetime, bool, 0400);
MODULE_PARM_DESC(managed_lifetime, "Use procfs callback rundown for original-inode content views; legacy redirects keep the default boot pin");

/** Declare the periodic dead-owner collector before its delayed-work object. */
static void na_collect_expired(struct work_struct *work);
static DECLARE_DELAYED_WORK(na_reaper, na_collect_expired);

/** Validate all Unix credentials; setfsuid and partially dropped credentials must not cross the boundary. */
static bool na_credentials_match(const struct cred *cred, unsigned int uid)
{
    return __kuid_val(cred->uid) == uid && __kuid_val(cred->euid) == uid &&
        __kuid_val(cred->fsuid) == uid;
}

/** Recheck root privilege on every operation, even when a root-opened control FD changes hands. */
static bool na_writer_allowed(void)
{
    bool root;
    rcu_read_lock();
    root = na_credentials_match(current_cred(), 0);
    rcu_read_unlock();
    return root && capable(CAP_SYS_ADMIN);
}

/** Reveal the ephemeral control name only to a currently privileged reader, including transferred FDs. */
static int na_control_name_get(char *buffer, const struct kernel_param *parameter)
{
    if (!na_writer_allowed())
        return -EPERM;
    return scnprintf(buffer, PAGE_SIZE, "%s\n", (const char *)parameter->arg);
}

/** Accept a boot-time installation control name; the read-only sysfs parameter cannot change it later. */
static int na_control_name_set(const char *value, const struct kernel_param *parameter)
{
    size_t i;
    if (na_control_ready || strlen(value) != NA_CPU_NODE_HEX_LENGTH)
        return -EINVAL;
    for (i = 0; i < NA_CPU_NODE_HEX_LENGTH; ++i)
        if (!((value[i] >= '0' && value[i] <= '9') || (value[i] >= 'a' && value[i] <= 'f')))
            return -EINVAL;
    memcpy(parameter->arg, value, NA_CPU_NODE_HEX_LENGTH + 1);
    na_control_configured = true;
    return 0;
}

/** Accept only the bounded installation prefix; SELinux labeling is applied by the boot consumer. */
static int na_data_prefix_set(const char *value, const struct kernel_param *parameter)
{
    size_t i, length = strnlen(value, sizeof(na_data_prefix));
    if (na_control_ready || !length || length >= sizeof(na_data_prefix) || value[0] < 'a' || value[0] > 'z')
        return -EINVAL;
    for (i = 0; i < length; ++i)
        if (!((value[i] >= 'a' && value[i] <= 'z') || (value[i] >= '0' && value[i] <= '9') || value[i] == '_'))
            return -EINVAL;
    memcpy(parameter->arg, value, length + 1);
    return 0;
}

static const struct kernel_param_ops na_data_prefix_ops = {
    .set = na_data_prefix_set,
    .get = na_control_name_get,
};
module_param_cb(data_prefix, &na_data_prefix_ops, na_data_prefix, 0400);

static const struct kernel_param_ops na_control_name_ops = {
    .set = na_control_name_set,
    .get = na_control_name_get,
};
module_param_cb(control_name, &na_control_name_ops, na_control_name, 0400);

/** Keep 96 random name bits and an opaque, boot-salted generation; names cannot repeat without retaining old names.
 *  The salt is for naming only, not authorization. Process identity and credentials still gate every read. */
static void na_random_name(char *name, u32 generation)
{
    u8 random[NA_CPU_NODE_HEX_LENGTH / 2];
    const u32 unique = generation ^ na_name_salt;
    get_random_bytes(random, sizeof(random));
    memcpy(random + sizeof(random) - sizeof(unique), &unique, sizeof(unique));
    bin2hex(name, random, sizeof(random));
    name[NA_CPU_NODE_HEX_LENGTH] = 0;
}

/** Match the requested creation tick before retaining a PID; later reads also reject exited or changed-UID owners. */
static bool na_owner_alive(const struct na_channel *channel)
{
    struct task_struct *task = get_pid_task(channel->owner, PIDTYPE_TGID);
    bool alive;
    u64 start_ticks;
    if (!task)
        return false;
    start_ticks = div_u64(READ_ONCE(task->start_boottime), NSEC_PER_SEC / USER_HZ);
    /* __task_cred is inline: it borrows task->cred under RCU, so no extra symbol is imported. */
    rcu_read_lock();
    alive = channel->start_ticks && start_ticks == channel->start_ticks &&
        !READ_ONCE(task->exit_state) && na_credentials_match(__task_cred(task), channel->uid);
    rcu_read_unlock();
    put_task_struct(task);
    return alive;
}

/** Require a live owner and matching caller credentials before even buffered seq_file data can be returned. */
static bool na_reader_allowed(const struct na_channel *channel)
{
    bool allowed;
    rcu_read_lock();
    allowed = na_credentials_match(current_cred(), 0) || na_credentials_match(current_cred(), channel->uid);
    rcu_read_unlock();
    return allowed && na_owner_alive(channel);
}

/** Emit one immutable stream under its own lock; no global current-profile buffer exists. */
static int na_show(struct seq_file *seq, void *unused)
{
    struct na_channel *channel = seq->private;
    int result;
    if (!na_reader_allowed(channel))
        return -EACCES;
    mutex_lock(&channel->lock);
    result = channel->bytes ? seq_write(seq, channel->bytes, channel->length) : -ENODATA;
    mutex_unlock(&channel->lock);
    return result;
}

/** Bind an authorized live channel using the procfs data accessor for this kernel API. */
static int na_open(struct inode *inode, struct file *file)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 17, 0)
    struct na_channel *channel = pde_data(inode);
#else
    struct na_channel *channel = PDE_DATA(inode);
#endif
    if (!channel || !na_reader_allowed(channel))
        return -EACCES;
    return single_open(file, na_show, channel);
}

/** Revalidate before seq_read serves any previously filled buffer. */
static ssize_t na_read(struct file *file, char __user *buffer, size_t length, loff_t *offset)
{
    struct seq_file *seq = file->private_data;
    if (!na_reader_allowed(seq->private))
        return -EACCES;
    return seq_read(file, buffer, length, offset);
}

/** Preserve live-owner authorization for iterator reads through an original-inode CPU content view. */
static ssize_t na_read_iter(struct kiocb *request, struct iov_iter *destination)
{
    struct seq_file *seq = request->ki_filp->private_data;
    struct na_channel *channel = seq->private;
    size_t wanted, copied;
    if (!na_reader_allowed(channel))
        return -EACCES;
    if (request->ki_pos < 0)
        return -EINVAL;
    mutex_lock(&channel->lock);
    if (!channel->bytes || request->ki_pos >= channel->length) {
        mutex_unlock(&channel->lock);
        return 0;
    }
    wanted = min_t(size_t, iov_iter_count(destination), channel->length - request->ki_pos);
    copied = copy_to_iter(channel->bytes + request->ki_pos, wanted, destination);
    request->ki_pos += copied;
    mutex_unlock(&channel->lock);
    return wanted && !copied ? -EFAULT : copied;
}

/** Deny foreign or expired holders access to an authorized reader's shared cursor. */
static loff_t na_seek(struct file *file, loff_t offset, int whence)
{
    struct seq_file *seq = file->private_data;
    if (!na_reader_allowed(seq->private))
        return -EACCES;
    return seq_lseek(file, offset, whence);
}

static const struct proc_ops na_data_ops = {
    .proc_open = na_open,
    .proc_read = na_read,
    .proc_read_iter = na_read_iter,
    .proc_lseek = na_seek,
    .proc_release = single_release,
};

/** Drain this exact proc entry before freeing its immutable payload and PID reference; the registry caller serializes ownership. */
static void na_destroy_channel(struct na_channel *channel)
{
    proc_remove(channel->entry);
    put_pid(channel->owner);
    kfree(channel->bytes);
    kfree(channel);
}

/** Free dead owners' slots only after procfs drains their callbacks; published generations and names stay unique. */
static void na_reap_expired(void)
{
    unsigned int index;
    for (index = 0; index < NA_CPU_MAX_CHANNELS; ++index) {
        struct na_channel *channel = na_channels[index];
        if (!channel || na_owner_alive(channel))
            continue;
        na_channels[index] = NULL;
        na_destroy_channel(channel);
    }
}

/** Reclaim expired entries without another publication; the scan is bounded by maximum simultaneous channels. */
static void na_collect_expired(struct work_struct *work)
{
    mutex_lock(&na_registry_lock);
    na_reap_expired();
    if (!na_stopping)
        schedule_delayed_work(&na_reaper, HZ);
    mutex_unlock(&na_registry_lock);
}

/** Reuse a drained slot; legacy redirects retain their boot pin while managed content views use normal procfs rundown. */
static int na_publish(const struct na_cpu_publish *header, const char *bytes, struct na_cpu_ack *reply)
{
    struct na_channel *channel;
    char name[NA_CPU_NODE_HEX_LENGTH + 1];
    char node[sizeof(na_data_prefix) + NA_CPU_NODE_HEX_LENGTH];
    unsigned int slot;
    bool new_pin = false;
    int result = 0;
    channel = kzalloc(sizeof(*channel), GFP_KERNEL);
    if (!channel)
        return -ENOMEM;
    channel->uid = header->uid;
    channel->start_ticks = header->start_ticks;
    channel->owner = find_get_pid(header->pid);
    if (!channel->owner || !na_owner_alive(channel)) {
        result = -ESRCH;
        goto failed;
    }
    channel->bytes = kmemdup(bytes, header->length, GFP_KERNEL);
    if (!channel->bytes) {
        result = -ENOMEM;
        goto failed;
    }
    channel->length = header->length;
    mutex_init(&channel->lock);
    mutex_lock(&na_registry_lock);
    if (na_stopping) {
        result = -ENODEV;
        goto unlock;
    }
    na_reap_expired();
    for (slot = 0; slot < NA_CPU_MAX_CHANNELS && na_channels[slot]; ++slot) {}
    if (slot == NA_CPU_MAX_CHANNELS) {
        result = -ENOSPC;
        goto unlock;
    }
    if (na_last_id == U32_MAX) {
        result = -EOVERFLOW;
        goto unlock;
    }
    if (!managed_lifetime && !na_boot_pinned) {
        if (!try_module_get(THIS_MODULE)) {
            result = -ENODEV;
            goto unlock;
        }
        new_pin = true;
    }
    channel->id = ++na_last_id;
    na_random_name(name, channel->id);
    snprintf(node, sizeof(node), "%s%s", na_data_prefix, name);
    channel->entry = proc_create_data(node, 0444, NULL, &na_data_ops, channel);
    if (!channel->entry) {
        if (new_pin)
            module_put(THIS_MODULE);
        result = -ENOMEM;
        goto unlock;
    }
    if (new_pin)
        na_boot_pinned = true;
    na_channels[slot] = channel;
    reply->magic = NA_CPU_MAGIC;
    reply->version = NA_CPU_VERSION;
    reply->id = channel->id;
    reply->uid = channel->uid;
    memcpy(reply->name, name, sizeof(reply->name));
unlock:
    mutex_unlock(&na_registry_lock);
    if (!result)
        return 0;
failed:
    if (channel->owner)
        put_pid(channel->owner);
    kfree(channel->bytes);
    kfree(channel);
    return result;
}

/** 分配一次性的 CPU 快照发布会话，供匿名 FD 控制通道复用。 */
static void *na_session_alloc(void)
{
    struct na_session *session;
    if (!na_writer_allowed())
        return ERR_PTR(-EPERM);
    session = kzalloc(sizeof(*session), GFP_KERNEL);
    if (!session)
        return NULL;
    mutex_init(&session->lock);
    return session;
}

/** 释放未移交给 file 的发布会话。 */
static void na_session_free(void *priv)
{
    kfree(priv);
}

/** Give each authorized open its own one-shot publication/acknowledgment transaction. */
static int na_control_open(struct inode *inode, struct file *file)
{
    void *session = na_session_alloc();
    if (IS_ERR(session))
        return PTR_ERR(session);
    if (!session)
        return -ENOMEM;
    file->private_data = session;
    return 0;
}

/** Accept only one complete bounded binary message; malformed or repeated writes never overwrite a channel. */
static ssize_t na_control_write(struct file *file, const char __user *buffer, size_t length, loff_t *offset)
{
    struct na_session *session = file->private_data;
    struct na_cpu_publish *header;
    char *packet;
    int result;
    if (!na_writer_allowed())
        return -EPERM;
    if (length < sizeof(*header) + 128 || length > sizeof(*header) + NA_CPU_MAX_BYTES)
        return -EINVAL;
    packet = memdup_user(buffer, length);
    if (IS_ERR(packet))
        return PTR_ERR(packet);
    header = (struct na_cpu_publish *)packet;
    if (header->magic != NA_CPU_MAGIC || header->version != NA_CPU_VERSION || header->reserved ||
        header->uid < 10000 || header->uid > 2147483647U || header->pid < 2 || header->pid > 2147483647U ||
        !header->start_ticks || header->length != length - sizeof(*header) ||
        memchr(packet + sizeof(*header), 0, header->length)) {
        kfree(packet);
        return -EINVAL;
    }
    mutex_lock(&session->lock);
    result = session->published ? -EBUSY : na_publish(header, packet + sizeof(*header), &session->reply);
    if (!result)
        session->published = true;
    mutex_unlock(&session->lock);
    kfree(packet);
    return result ? result : length;
}

/** Return only this control FD's receipt; root checks still apply after descriptor transfer. */
static ssize_t na_control_read(struct file *file, char __user *buffer, size_t length, loff_t *offset)
{
    struct na_session *session = file->private_data;
    ssize_t result;
    if (!na_writer_allowed())
        return -EPERM;
    mutex_lock(&session->lock);
    result = session->published ? simple_read_from_buffer(buffer, length, offset, &session->reply, sizeof(session->reply)) : -ENODATA;
    mutex_unlock(&session->lock);
    return result;
}

/** Release the one-shot receipt; generations do not depend on the lifetime of the control descriptor. */
static int na_control_release(struct inode *inode, struct file *file)
{
    kfree(file->private_data);
    return 0;
}

/** Preserve non-seekable control descriptors even on kernels that removed the no_llseek helper. */
static loff_t na_control_seek(struct file *file, loff_t offset, int whence)
{
    return -ESPIPE;
}

static const struct file_operations na_control_fops = {
    .owner = THIS_MODULE,
    .open = na_control_open,
    .read = na_control_read,
    .write = na_control_write,
    .release = na_control_release,
    .llseek = na_control_seek,
};

/** Expose Generic Netlink control without creating /proc/<32位随机名>, start bounded collection, and hide /sys/module. */
static int __init na_init(void)
{
    int result;
    BUILD_BUG_ON(sizeof(struct na_cpu_publish) != 32);
    BUILD_BUG_ON(sizeof(struct na_cpu_ack) != 48);
    BUILD_BUG_ON(NSEC_PER_SEC % USER_HZ);
    get_random_bytes(&na_name_salt, sizeof(na_name_salt));
    if (!na_control_configured || !na_data_prefix[0])
        return -EINVAL;
    result = na_genl_channel_register(&na_control_channel, NA_GENL_FAMILY_CPU_PROVIDER,
                                      "[eventpoll]", &na_control_fops,
                                      na_session_alloc, na_session_free,
                                      NA_CPU_VERSION, managed_lifetime ? 1U : 0U);
    if (result)
        return result;
    na_control_ready = true;
    schedule_delayed_work(&na_reaper, HZ);
    na_hide_module_sysfs();
    pr_info("na_cpu_provider: protocol=%u capacity=%u ready\n", NA_CPU_VERSION, NA_CPU_MAX_CHANNELS);
    return 0;
}

/** Stop new publications, unregister Generic Netlink control, drain procfs callbacks, and release all instance data. */
static void __exit na_exit(void)
{
    unsigned int index;
    mutex_lock(&na_registry_lock);
    na_stopping = true;
    mutex_unlock(&na_registry_lock);
    cancel_delayed_work_sync(&na_reaper);
    na_genl_channel_unregister(&na_control_channel);
    na_control_ready = false;
    mutex_lock(&na_registry_lock);
    for (index = 0; index < NA_CPU_MAX_CHANNELS; ++index) {
        struct na_channel *channel = na_channels[index];
        if (!channel)
            continue;
        na_channels[index] = NULL;
        na_destroy_channel(channel);
    }
    mutex_unlock(&na_registry_lock);
}

module_init(na_init);
module_exit(na_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Bounded immutable process-owned procfs CPU data provider");
MODULE_VERSION("0.1.7");
