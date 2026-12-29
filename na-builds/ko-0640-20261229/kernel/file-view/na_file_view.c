// SPDX-License-Identifier: GPL-2.0-only
// Feasibility candidate: scoped read-only file content without creating mounts.
#include <linux/module.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/fdtable.h>
#include <linux/magic.h>
#include <linux/cred.h>
#include <linux/capability.h>
#include <linux/compat.h>
#include <linux/kprobes.h>
#include <linux/kref.h>
#include <linux/hashtable.h>
#include <linux/mutex.h>
#include <linux/pid.h>
#include <linux/proc_ns.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/sched/task_stack.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/mm.h>
#include <linux/pagemap.h>
#include <linux/elf.h>
#include <linux/sched/mm.h>
#include <linux/shmem_fs.h>
#include <asm/cacheflush.h>
#include <linux/math64.h>
#include <linux/time64.h>
#include <linux/uaccess.h>
#include <linux/utsname.h>
#include <linux/overflow.h>
#include <linux/version.h>
#include <linux/namei.h>
#include <linux/anon_inodes.h>
#include "../na_genl_channel.h"
#include "na_file_view_protocol.h"
#include "cpu-path.h"

#define NA_VIEW_MAX_TASKS 16384
#define NA_VIEW_MAX_SESSIONS 128
/* Allow monolithic GPU drivers (e.g. ARM Mali libGLES_mali.so ~30-75MB) for read-only memfd file views. */
#define NA_VIEW_MAX_FILE (96UL * 1024 * 1024)
/* Match complete property-directory snapshots plus dual-ABI monolithic GPU views. */
#define NA_VIEW_MAX_BYTES (384UL * 1024 * 1024)

/* Standard Linux superblock magic constants (uapi/linux/magic.h) for read-only .prop files. */
#ifndef NA_EROFS_SUPER_MAGIC_V1
#define NA_EROFS_SUPER_MAGIC_V1 0xE0F5E1E2UL
#endif
#ifndef NA_EXT4_SUPER_MAGIC
#define NA_EXT4_SUPER_MAGIC 0xEF53UL
#endif
#ifndef NA_F2FS_SUPER_MAGIC
#define NA_F2FS_SUPER_MAGIC 0xF2F52010UL
#endif
#ifndef NA_OVERLAYFS_SUPER_MAGIC
#define NA_OVERLAYFS_SUPER_MAGIC 0x794C7630UL
#endif
#ifndef NA_SQUASHFS_MAGIC
#define NA_SQUASHFS_MAGIC 0x73717368UL
#endif

/** 判定原文件是否为受允许的分区只读 .so 常规文件（如 erofs/ext4/f2fs/overlayfs/squashfs），支持等长可映射视图。 */
static bool na_is_readonly_so_file(const struct file *file)
{
    const struct inode *inode = file_inode(file);
    const char *name = file->f_path.dentry->d_name.name;
    size_t len = strlen(name);
    unsigned long magic = inode->i_sb->s_magic;
    if (!S_ISREG(inode->i_mode) || (file->f_mode & FMODE_WRITE))
        return false;
    if (len <= 3 || strcmp(name + len - 3, ".so") != 0)
        return false;
    return magic == NA_EROFS_SUPER_MAGIC_V1 || magic == NA_EXT4_SUPER_MAGIC ||
           magic == NA_F2FS_SUPER_MAGIC || magic == NA_OVERLAYFS_SUPER_MAGIC ||
           magic == NA_SQUASHFS_MAGIC;
}

/** 判定原文件是否为受允许的分区只读 .prop 常规文件（如 erofs/ext4/f2fs/overlayfs/squashfs）。 */
static bool na_is_readonly_prop_file(const struct file *file)
{
    const struct inode *inode = file_inode(file);
    const char *name = file->f_path.dentry->d_name.name;
    size_t len = strlen(name);
    unsigned long magic = inode->i_sb->s_magic;
    if (!S_ISREG(inode->i_mode) || (file->f_mode & FMODE_WRITE))
        return false;
    if (len <= 5 || strcmp(name + len - 5, ".prop") != 0)
        return false;
    return magic == NA_EROFS_SUPER_MAGIC_V1 || magic == NA_EXT4_SUPER_MAGIC ||
           magic == NA_F2FS_SUPER_MAGIC || magic == NA_OVERLAYFS_SUPER_MAGIC ||
           magic == NA_SQUASHFS_MAGIC;
}

/** 判定原文件是否为允许只读视图覆盖的内核版本 proc 节点（/proc/version、/proc/sys/kernel/{osrelease,version}）。 */
static bool na_is_readonly_kernel_proc_file(const struct file *file)
{
    const struct inode *inode = file_inode(file);
    const struct dentry *dentry = file->f_path.dentry;
    const struct dentry *parent, *grandparent, *great;
    const char *name;
    if (!S_ISREG(inode->i_mode) || inode->i_sb->s_magic != PROC_SUPER_MAGIC)
        return false;
    if (!(file->f_mode & FMODE_READ) || (file->f_mode & FMODE_WRITE))
        return false;
    name = dentry->d_name.name;
    parent = dentry->d_parent;
    if (!parent)
        return false;
    if (!strcmp(name, "version") && parent == parent->d_parent)
        return true;
    if (strcmp(name, "osrelease") != 0 && strcmp(name, "version") != 0)
        return false;
    grandparent = parent->d_parent;
    great = grandparent ? grandparent->d_parent : NULL;
    return !strcmp(parent->d_name.name, "kernel") &&
           grandparent && !strcmp(grandparent->d_name.name, "sys") &&
           great && great == great->d_parent;
}

/** 判定原文件是否为受允许的只读 SELinux 平台策略版本文件（/vendor/etc/selinux/plat_sepolicy_vers.txt）。 */
static bool na_is_readonly_selinux_vers_file(const struct file *file)
{
    const struct inode *inode = file_inode(file);
    const struct dentry *dentry = file->f_path.dentry;
    const struct dentry *parent, *grandparent;
    unsigned long magic = inode->i_sb->s_magic;
    if (!S_ISREG(inode->i_mode) || (file->f_mode & FMODE_WRITE))
        return false;
    if (strcmp(dentry->d_name.name, "plat_sepolicy_vers.txt") != 0)
        return false;
    parent = dentry->d_parent;
    grandparent = parent ? parent->d_parent : NULL;
    if (!parent || !grandparent ||
        strcmp(parent->d_name.name, "selinux") != 0 ||
        strcmp(grandparent->d_name.name, "etc") != 0)
        return false;
    return magic == NA_EROFS_SUPER_MAGIC_V1 || magic == NA_EXT4_SUPER_MAGIC ||
           magic == NA_F2FS_SUPER_MAGIC || magic == NA_OVERLAYFS_SUPER_MAGIC ||
           magic == NA_SQUASHFS_MAGIC;
}

/** 判定原文件是否为应用 oat/{arm64,arm} 目录下的 AOT 文件（*.odex / *.art），仅允许按进程 deny_read。 */
static bool na_is_app_odex_file(const struct file *file)
{
    const struct inode *inode = file_inode(file);
    const struct dentry *dentry = file->f_path.dentry;
    const struct dentry *parent, *grandparent;
    const char *name = dentry->d_name.name;
    const char *abi;
    size_t len = strlen(name);
    unsigned long magic = inode->i_sb->s_magic;
    bool ext_ok;
    if (!S_ISREG(inode->i_mode) || (file->f_mode & FMODE_WRITE))
        return false;
    ext_ok = (len > 5 && strcmp(name + len - 5, ".odex") == 0) ||
             (len > 4 && strcmp(name + len - 4, ".art") == 0);
    if (!ext_ok)
        return false;
    parent = dentry->d_parent;
    grandparent = parent ? parent->d_parent : NULL;
    if (!parent || !grandparent || strcmp(grandparent->d_name.name, "oat") != 0)
        return false;
    abi = parent->d_name.name;
    if (strcmp(abi, "arm64") != 0 && strcmp(abi, "arm") != 0 &&
        strcmp(abi, "arm64-v8a") != 0 && strcmp(abi, "armeabi-v7a") != 0)
        return false;
    return magic == NA_F2FS_SUPER_MAGIC || magic == NA_EXT4_SUPER_MAGIC ||
           magic == NA_EROFS_SUPER_MAGIC_V1 || magic == NA_OVERLAYFS_SUPER_MAGIC;
}

struct na_view_session;
struct na_view_alias {
    struct list_head staged;
    struct hlist_node active;
    struct na_view_session *session;
    struct file *original, *alias;
};
struct na_view_rule {
    struct list_head staged;
    struct hlist_node active;
    struct kref references;
    struct na_view_session *session;
    struct file *original, *replacement;
    struct mutex seek_lock;
    size_t length;
    bool mappable, deny_read, so_file;
    char cpu_path[NA_CPU_PATH_LIMIT + 1U];
};

struct na_view_session {
    struct mutex lock;
    struct hlist_node active;
    struct list_head rules;
    struct list_head aliases;
    struct file *namespace_file;
    struct task_struct *owner;
    struct ns_common *space;
    struct na_file_view_target identity;
    unsigned int count;
    unsigned int alias_count;
    unsigned int cpu_paths;
    size_t bytes;
    unsigned long missed_at_commit;
    u64 failed_at_commit;
    u64 path_missed_at_commit;
    atomic64_t substitutions;
    bool committed;
    bool has_uname;
    char uname_release[NA_FILE_VIEW_UNAME_FIELD_MAX];
    char uname_version[NA_FILE_VIEW_UNAME_FIELD_MAX];
};

struct na_view_open {
    struct na_view_rule *rule;
    const struct file_operations *original_operations;
    struct address_space *original_mapping;
    void *original_private;
};

struct na_cpu_directory_open {
    struct file_operations operations;
    const struct file_operations *original_operations;
    char relative[NA_CPU_PATH_LIMIT + 1U];
};
struct na_open_call {
    struct na_view_rule *cpu_rule;
    bool cpu_path;
    char relative[NA_CPU_PATH_LIMIT + 1U];
};
struct na_uname_call {
    struct new_utsname __user *ubuf;
    char release[NA_FILE_VIEW_UNAME_FIELD_MAX];
    char version[NA_FILE_VIEW_UNAME_FIELD_MAX];
};

static DEFINE_MUTEX(na_registry_lock);
static DEFINE_HASHTABLE(na_targets, 8);
static DEFINE_HASHTABLE(na_rules, 10);
static DEFINE_HASHTABLE(na_aliases, 8);
static unsigned int na_active_sessions;
static unsigned int na_alias_sessions;
static unsigned int na_uname_sessions;
static atomic64_t na_failed_opens = ATOMIC64_INIT(0);
static struct kretprobe na_probe;
static struct kretprobe na_uname_probe;
static const struct file_operations na_view_operations;
static bool na_path_available;
static bool na_uname_available;
static u64 na_path_missed(void);

/** Require unchanged Unix root credentials and CAP_SYS_ADMIN on every control operation. */
static bool na_admin(void)
{
    const struct cred *cred = current_cred();
    return __kuid_val(cred->uid) == 0 && __kuid_val(cred->euid) == 0 &&
        __kuid_val(cred->fsuid) == 0 && capable(CAP_SYS_ADMIN);
}

/** Bind all identity fields to the same still-live task, including its creation tick. */
static bool na_owner_matches(const struct na_view_session *session)
{
    const struct task_struct *task = session->owner;
    const struct cred *cred;
    bool matches;
    if (!task || READ_ONCE(task->exit_state))
        return false;
    rcu_read_lock();
    cred = __task_cred(task);
    matches = task_tgid_nr((struct task_struct *)task) == session->identity.pid &&
        div_u64(READ_ONCE(task->start_boottime), NSEC_PER_SEC / USER_HZ) == session->identity.start_ticks &&
        __kuid_val(cred->uid) == session->identity.uid && __kuid_val(cred->euid) == session->identity.uid &&
        __kuid_val(cred->fsuid) == session->identity.uid;
    rcu_read_unlock();
    return matches;
}

/** Use the public nsfs operations rather than any private mnt_namespace structure layout. */
static bool na_mount_namespace(const struct ns_common *space)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
    return space->ns_type == CLONE_NEWNS;
#else
    return space->ops->type == CLONE_NEWNS;
#endif
}

/** Check namespace ownership from retained task references, never from procfs text. */
static int na_exclusive(struct na_view_session *session)
{
    struct task_struct **tasks, *leader, *task;
    size_t count = 0, index;
    int result = 0;
    tasks = kvmalloc_array(NA_VIEW_MAX_TASKS, sizeof(*tasks), GFP_KERNEL);
    if (!tasks)
        return -ENOMEM;
    rcu_read_lock();
    for_each_process_thread(leader, task) {
        if (count == NA_VIEW_MAX_TASKS) {
            result = -EOVERFLOW;
            break;
        }
        get_task_struct(task);
        tasks[count++] = task;
    }
    rcu_read_unlock();
    for (index = 0; !result && index < count; ++index) {
        struct ns_common *candidate;
        task = tasks[index];
        if (task_tgid_nr(task) == session->identity.pid)
            continue;
        candidate = session->space->ops->get(task);
        if (!candidate)
            continue;
        if (candidate == session->space)
            result = -EBUSY;
        session->space->ops->put(candidate);
        cond_resched();
    }
    for (index = 0; index < count; ++index)
        put_task_struct(tasks[index]);
    kvfree(tasks);
    return result;
}

/** Confirm the target still owns the pinned namespace immediately around an exclusivity scan. */
static int na_validate_target(struct na_view_session *session, bool exclusive)
{
    struct ns_common *actual;
    int result;
    if (!na_owner_matches(session))
        return -ESTALE;
    actual = session->space->ops->get(session->owner);
    result = actual == session->space ? 0 : -ESTALE;
    if (actual)
        session->space->ops->put(actual);
    if (result || !exclusive)
        return result;
    result = na_exclusive(session);
    return result ? result : na_validate_target(session, false);
}

/** Match both the caller's full UID identity and its actual pinned mount namespace. */
static bool na_scope_matches(const struct na_view_session *session)
{
    const struct cred *cred = current_cred();
    struct ns_common *actual;
    bool matches;
    if (__kuid_val(cred->uid) != session->identity.uid ||
        __kuid_val(cred->euid) != session->identity.uid ||
        __kuid_val(cred->fsuid) != session->identity.uid || !na_owner_matches(session))
        return false;
    /* Mount ns get/put only use task_lock and refcounts here. The current task retains its namespace. */
    actual = session->space->ops->get(current);
    matches = actual == session->space;
    if (actual)
        session->space->ops->put(actual);
    return matches;
}

/** Release pinned source and optional replacement references after the last file view or denial rule. */
static void na_rule_free(struct kref *reference)
{
    struct na_view_rule *rule = container_of(reference, struct na_view_rule, references);
    if (rule->replacement)
        fput(rule->replacement);
    fput(rule->original);
    kfree(rule);
}

/** Remove new-open routing before releasing any session, inode or namespace references. */
static void na_clear(struct na_view_session *session)
{
    struct na_view_rule *rule, *next;
    struct na_view_alias *alias, *following;
    mutex_lock(&na_registry_lock);
    if (session->committed) {
        hash_del_rcu(&session->active);
        list_for_each_entry(rule, &session->rules, staged)
            hash_del_rcu(&rule->active);
        list_for_each_entry(alias, &session->aliases, staged)
            hash_del_rcu(&alias->active);
        session->committed = false;
        --na_active_sessions;
        if (session->alias_count) --na_alias_sessions;
        if (session->has_uname) --na_uname_sessions;
        mutex_unlock(&na_registry_lock);
        synchronize_rcu();
    } else {
        mutex_unlock(&na_registry_lock);
    }
    list_for_each_entry_safe(rule, next, &session->rules, staged) {
        list_del(&rule->staged);
        kref_put(&rule->references, na_rule_free);
    }
    list_for_each_entry_safe(alias, following, &session->aliases, staged) {
        list_del(&alias->staged);
        fput(alias->original);
        if (alias->alias)
            fput(alias->alias);
        kfree(alias);
    }
    if (session->owner)
        put_task_struct(session->owner);
    if (session->namespace_file)
        fput(session->namespace_file);
    session->owner = NULL;
    session->namespace_file = NULL;
    session->space = NULL;
    session->has_uname = false;
    memset(session->uname_release, 0, sizeof(session->uname_release));
    memset(session->uname_version, 0, sizeof(session->uname_version));
    session->count = 0;
    session->alias_count = 0;
    session->cpu_paths = 0;
    session->bytes = 0;
}

/** Pin normal or O_PATH descriptors using public fdtable locking, preserving normal modpost export checks. */
static struct file *na_pin_path_descriptor(int descriptor)
{
    struct files_struct *files = current->files;
    struct fdtable *table;
    struct file *file = NULL;
    if (descriptor < 0)
        return NULL;
    spin_lock(&files->file_lock);
    table = files_fdtable(files);
    if ((unsigned int)descriptor < table->max_fds) {
        file = rcu_dereference_raw(table->fd[descriptor]);
        if (file)
            get_file(file);
    }
    spin_unlock(&files->file_lock);
    return file;
}


/** Stage a real same-inode bind alias; copied files, writable descriptors and unchanged paths are rejected. */
static int na_add_path_alias(struct na_view_session *session, const struct na_file_view_path_alias *request)
{
    struct na_view_alias *alias, *existing;
    struct file *original, *replacement;
    struct inode *inode;
    int result = -EINVAL;
    if (!na_path_available)
        return -EOPNOTSUPP;
    if (request->version != NA_FILE_VIEW_VERSION)
        return -EPROTO;
    if (request->reserved || !session->owner || session->committed || session->alias_count >= 32)
        return -EINVAL;
    original = na_pin_path_descriptor(request->original_fd);
    replacement = na_pin_path_descriptor(request->alias_fd);
    if (!original || !replacement) {
        result = -EBADF;
        goto failed;
    }
    inode = file_inode(original);
    if (inode != file_inode(replacement) || !(S_ISREG(inode->i_mode) || S_ISCHR(inode->i_mode)) ||
        ((original->f_mode | replacement->f_mode) & FMODE_WRITE) ||
        (original->f_path.mnt == replacement->f_path.mnt && original->f_path.dentry == replacement->f_path.dentry))
        goto failed;
    list_for_each_entry(existing, &session->aliases, staged) {
        if (file_inode(existing->original) == inode) {
            result = -EEXIST;
            goto failed;
        }
    }
    alias = kzalloc(sizeof(*alias), GFP_KERNEL);
    if (!alias) {
        result = -ENOMEM;
        goto failed;
    }
    alias->session = session;
    alias->original = original;
    alias->alias = replacement;
    list_add_tail(&alias->staged, &session->aliases);
    ++session->alias_count;
    return 0;
failed:
    if (original) fput(original);
    if (replacement) fput(replacement);
    return result;
}

/** Pin an exact live task and namespace; legacy BIND also checks exclusivity before staging. */
static int na_bind(struct na_view_session *session, const struct na_file_view_target *request, bool exclusive)
{
    struct file *file;
    struct inode *inode;
    struct ns_common *space;
    struct pid *pid;
    int result;
    if (session->owner || session->committed || session->count)
        return -EBUSY;
    if (request->version != NA_FILE_VIEW_VERSION)
        return -EPROTO;
    if (request->pid <= 0 || request->uid < 10000 || !request->start_ticks || !request->namespace_inode ||
        request->reserved[0] || request->reserved[1])
        return -EINVAL;
    file = fget(request->namespace_fd);
    if (!file)
        return -EBADF;
    inode = file_inode(file);
    if (inode->i_sb->s_magic != NSFS_MAGIC || !S_ISREG(inode->i_mode)) {
        fput(file);
        return -EINVAL;
    }
    space = get_proc_ns(inode);
    if (!space || !space->ops || !na_mount_namespace(space) || !space->ops->get || !space->ops->put ||
        inode->i_ino != request->namespace_inode || space->inum != request->namespace_inode) {
        fput(file);
        return -EINVAL;
    }
    pid = find_get_pid(request->pid);
    session->owner = pid ? get_pid_task(pid, PIDTYPE_TGID) : NULL;
    if (pid)
        put_pid(pid);
    if (!session->owner) {
        fput(file);
        return -ESRCH;
    }
    session->namespace_file = file;
    session->space = space;
    session->identity = *request;
    result = na_validate_target(session, exclusive);
    if (result)
        na_clear(session);
    return result;
}

/** Keep legacy inode rules exclusive; two CPU rules conflict by their requested path, including shared-inode aliases. */
static bool na_rule_conflicts(const struct na_view_rule *existing, const struct inode *inode, const char *cpu_path)
{
    if (cpu_path && existing->cpu_path[0])
        return !strcmp(existing->cpu_path, cpu_path);
    return file_inode(existing->original) == inode;
}

/** Stage existing file classes, a CPU proc stream or a CPU path read while retaining original access checks and file identity. */
static int na_add(struct na_view_session *session, const struct na_file_view_rule *request, bool deny_read,
                 unsigned int stream_length, const char *cpu_path)
{
    struct na_view_rule *rule, *existing;
    struct inode *original, *replacement;
    loff_t length = 0;
    int result = -EINVAL;
    bool prop_file = false;
    bool so_file = false;
    bool odex_file = false;
    if (!session->owner || session->committed)
        return -EBUSY;
    if (request->version != NA_FILE_VIEW_VERSION)
        return -EPROTO;
    if (request->reserved || stream_length > NA_VIEW_MAX_FILE || session->count >= NA_FILE_VIEW_MAX_RULES ||
        (deny_read && request->replacement_fd != -1))
        return -EINVAL;
    rule = kzalloc(sizeof(*rule), GFP_KERNEL);
    if (!rule)
        return -ENOMEM;
    rule->original = cpu_path ? na_pin_path_descriptor(request->original_fd) : fget(request->original_fd);
    if (!rule->original) {
        result = -EBADF;
        goto failed;
    }
    original = file_inode(rule->original);
    if (!S_ISREG(original->i_mode))
        goto failed;
    if (cpu_path && (original->i_sb->s_magic != SYSFS_MAGIC || stream_length))
        goto failed;
    if (stream_length) {
        if (deny_read || original->i_sb->s_magic != PROC_SUPER_MAGIC ||
            strcmp(rule->original->f_path.dentry->d_name.name, "cpuinfo") ||
            !(rule->original->f_mode & FMODE_READ) || (rule->original->f_mode & FMODE_WRITE))
            goto failed;
    } else if (original->i_sb->s_magic == TMPFS_MAGIC || original->i_sb->s_magic == SYSFS_MAGIC) {
        /* Existing property-area and sysfs classes keep their strict rules. */
    } else if (!deny_read && !cpu_path && na_is_readonly_prop_file(rule->original)) {
        prop_file = true;
    } else if (!deny_read && !cpu_path && na_is_readonly_so_file(rule->original)) {
        so_file = true;
    } else if (!deny_read && !cpu_path && na_is_readonly_kernel_proc_file(rule->original)) {
        prop_file = true;
    } else if (!deny_read && !cpu_path && na_is_readonly_selinux_vers_file(rule->original)) {
        prop_file = true;
    } else if (deny_read && !cpu_path && na_is_app_odex_file(rule->original)) {
        odex_file = true;
    } else {
        goto failed;
    }
    if (deny_read) {
        if (original->i_sb->s_magic != SYSFS_MAGIC && !odex_file)
            goto failed;
    } else {
        rule->replacement = fget(request->replacement_fd);
        if (!rule->replacement) {
            result = -EBADF;
            goto failed;
        }
        replacement = file_inode(rule->replacement);
        length = stream_length ? stream_length : i_size_read(replacement);
        if (!S_ISREG(replacement->i_mode) || original == replacement ||
            !(rule->replacement->f_mode & FMODE_READ) || !rule->replacement->f_op->read_iter ||
            (stream_length && (rule->replacement->f_mode & FMODE_WRITE)) || length < 0 || (!length && !cpu_path && !prop_file) || length > NA_VIEW_MAX_FILE ||
            ((original->i_sb->s_magic == TMPFS_MAGIC || so_file) && i_size_read(original) != length))
            goto failed;
        if (stream_length) {
            if (replacement->i_sb->s_magic != PROC_SUPER_MAGIC ||
                replacement->i_sb != original->i_sb || i_size_read(replacement))
                goto failed;
        } else if (replacement->i_sb->s_magic != TMPFS_MAGIC)
            goto failed;
    }
    if (session->bytes > NA_VIEW_MAX_BYTES - (size_t)length) {
        result = -E2BIG;
        goto failed;
    }
    list_for_each_entry(existing, &session->rules, staged) {
        if (na_rule_conflicts(existing, original, cpu_path)) {
            result = -EEXIST;
            goto failed;
        }
    }
    rule->session = session;
    rule->length = length;
    rule->deny_read = deny_read;
    rule->so_file = so_file;
    if (cpu_path)
        memcpy(rule->cpu_path, cpu_path, strlen(cpu_path) + 1U);
    rule->mappable = (original->i_sb->s_magic == TMPFS_MAGIC || so_file) && rule->original->f_op->mmap;
    mutex_init(&rule->seek_lock);
    kref_init(&rule->references);
    list_add_tail(&rule->staged, &session->rules);
    ++session->count;
    if (cpu_path) ++session->cpu_paths;
    session->bytes += length;
    return 0;
failed:
    if (rule->replacement)
        fput(rule->replacement);
    if (rule->original)
        fput(rule->original);
    kfree(rule);
    return result;
}

#if defined(CONFIG_ARM64)
#ifndef __nocfi
#define __nocfi
#endif
#define NA_VDSO_CACHE_SLOTS 8

struct na_vdso_cache_slot {
    u32 ver_code;
    struct page *page;
};

static DEFINE_MUTEX(na_vdso_cache_lock);
static struct na_vdso_cache_slot na_vdso_cache[NA_VDSO_CACHE_SLOTS];

#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 12, 0)
typedef void (*na_zap_range_t)(struct vm_area_struct *vma, unsigned long start, unsigned long size);
typedef void (*na_zap_single_t)(struct vm_area_struct *vma, unsigned long address,
                                unsigned long size, struct zap_details *details);
static na_zap_range_t na_zap_range_fn;
static na_zap_single_t na_zap_single_fn;

/** 通过瞬时 kprobe 引导解析未导出内核符号地址并立即注销，零长期探针残留。 */
static void *na_resolve_symbol_once(const char *symbol)
{
    struct kprobe kp;
    void *addr = NULL;
    memset(&kp, 0, sizeof(kp));
    kp.symbol_name = symbol;
    if (register_kprobe(&kp) == 0) {
        addr = kp.addr;
        unregister_kprobe(&kp);
    }
    return addr;
}

/** 在模块初始化阶段按内核版本解析 5.10~6.6 的 VMA 局部页清理函数。 */
static void na_vdso_init(void)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
    na_zap_single_fn = (na_zap_single_t)na_resolve_symbol_once("zap_page_range_single");
#else
    na_zap_range_fn = (na_zap_range_t)na_resolve_symbol_once("zap_page_range");
    if (!na_zap_range_fn)
        na_zap_single_fn = (na_zap_single_t)na_resolve_symbol_once("zap_page_range_single");
#endif
}

/** 确认当前内核已具备安全清理单页 [vdso] PTE 的能力。 */
static bool na_vdso_zap_ready(void)
{
    return na_zap_single_fn != NULL || na_zap_range_fn != NULL;
}

/** 在关闭间接调用 CFI 检查下清理目标进程 [vdso] 第 0 页映射，保持 rmap 与 RSS 计数一致。 */
static void __nocfi na_vdso_zap_page(struct vm_area_struct *vma, unsigned long addr)
{
    if (na_zap_single_fn)
        na_zap_single_fn(vma, addr, PAGE_SIZE, NULL);
    else if (na_zap_range_fn)
        na_zap_range_fn(vma, addr, PAGE_SIZE);
}
#else
static inline void na_vdso_init(void) {}
static inline bool na_vdso_zap_ready(void) { return true; }
static inline void na_vdso_zap_page(struct vm_area_struct *vma, unsigned long addr)
{
    zap_page_range_single(vma, addr, PAGE_SIZE, NULL);
}
#endif

/** 持有 mmap_write_lock 查找 [vdso] VMA；5.15 GKI 未导出 find_vma，直接遍历 mm->mmap 链表。 */
static struct vm_area_struct *na_find_vdso_vma(struct mm_struct *mm, unsigned long vdso_base)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 15, 0) && LINUX_VERSION_CODE < KERNEL_VERSION(6, 1, 0)
    struct vm_area_struct *vma;
    for (vma = mm->mmap; vma; vma = vma->vm_next) {
        if (vma->vm_start == vdso_base)
            return vma;
        if (vma->vm_start > vdso_base)
            break;
    }
    return NULL;
#else
    return find_vma(mm, vdso_base);
#endif
}

/** 将目标 uname.release（如 "6.6.66"）解析为 Linux LINUX_VERSION_CODE 编码。 */
static bool na_parse_linux_version_code(const char *release, u32 *out)
{
    unsigned int vals[3] = {0, 0, 0};
    unsigned int idx = 0;
    const char *p = release;
    if (!p || !*p)
        return false;
    while (idx < 3 && *p >= '0' && *p <= '9') {
        unsigned int v = 0;
        while (*p >= '0' && *p <= '9') {
            if (v < 100000U)
                v = v * 10U + (unsigned int)(*p - '0');
            ++p;
        }
        vals[idx++] = v;
        if (*p == '.')
            ++p;
        else
            break;
    }
    if (idx < 2 || vals[0] == 0 || vals[0] > 255U || vals[1] > 255U)
        return false;
    if (vals[2] > 255U)
        vals[2] = 255U;
    *out = (vals[0] << 16) | (vals[1] << 8) | vals[2];
    return true;
}

/** 在 [vdso] 第 0 页 ELF64 PT_NOTE 中定位 Linux NT_LINUX(type=0, descsz=4) 版本号偏移。 */
static bool na_vdso_find_linux_note_offset(const u8 *buf, size_t len, size_t *desc_off_out)
{
    const Elf64_Ehdr *eh;
    u16 i;
    if (len < sizeof(*eh))
        return false;
    eh = (const Elf64_Ehdr *)buf;
    if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 ||
        eh->e_ident[EI_CLASS] != ELFCLASS64 ||
        eh->e_ident[EI_DATA] != ELFDATA2LSB)
        return false;
    if (eh->e_phentsize < sizeof(Elf64_Phdr) || !eh->e_phnum || eh->e_phnum > 32U)
        return false;
    if (eh->e_phoff > len || (size_t)eh->e_phnum * eh->e_phentsize > len - eh->e_phoff)
        return false;
    for (i = 0; i < eh->e_phnum; ++i) {
        const Elf64_Phdr *ph = (const Elf64_Phdr *)(buf + eh->e_phoff + (size_t)i * eh->e_phentsize);
        size_t off, end;
        if (ph->p_type != PT_NOTE)
            continue;
        if (ph->p_offset > len || ph->p_filesz > len - ph->p_offset)
            continue;
        off = (size_t)ph->p_offset;
        end = off + (size_t)ph->p_filesz;
        while (off + sizeof(Elf64_Nhdr) <= end) {
            const Elf64_Nhdr *nh = (const Elf64_Nhdr *)(buf + off);
            size_t name_off, desc_off, next_off;
            if (nh->n_namesz > 64U || nh->n_descsz > 256U)
                break;
            name_off = off + sizeof(Elf64_Nhdr);
            desc_off = name_off + round_up((size_t)nh->n_namesz, 4U);
            next_off = desc_off + round_up((size_t)nh->n_descsz, 4U);
            if (next_off > end)
                break;
            if (nh->n_namesz == 6U && nh->n_descsz == 4U && nh->n_type == 0U &&
                memcmp(buf + name_off, "Linux\0", 6U) == 0 && desc_off + 4U <= len) {
                *desc_off_out = desc_off;
                return true;
            }
            off = next_off;
        }
    }
    return false;
}

/** 获取或构造改写了 LINUX_VERSION_CODE 的只读 [vdso] 第 0 页（按版本号复用以保持零脏页与 Shared_Clean）。 */
static struct page *na_vdso_get_patched_page(struct task_struct *task, unsigned long vdso_base, u32 ver_code)
{
    struct page *page = NULL;
    void *kaddr;
    size_t desc_off = 0;
    u32 current_ver = 0;
    int i, copied;

    mutex_lock(&na_vdso_cache_lock);
    for (i = 0; i < NA_VDSO_CACHE_SLOTS; ++i) {
        if (na_vdso_cache[i].page && na_vdso_cache[i].ver_code == ver_code) {
            page = na_vdso_cache[i].page;
            get_page(page);
            mutex_unlock(&na_vdso_cache_lock);
            return page;
        }
    }
    mutex_unlock(&na_vdso_cache_lock);

    page = alloc_page(GFP_KERNEL);
    if (!page)
        return NULL;
    kaddr = page_address(page);
    copied = access_process_vm(task, vdso_base, kaddr, PAGE_SIZE, 0);
    if (copied != (int)PAGE_SIZE || !na_vdso_find_linux_note_offset((const u8 *)kaddr, PAGE_SIZE, &desc_off)) {
        put_page(page);
        return NULL;
    }
    memcpy(&current_ver, (const u8 *)kaddr + desc_off, sizeof(current_ver));
    if (current_ver == ver_code) {
        put_page(page);
        return NULL;
    }
    memcpy((u8 *)kaddr + desc_off, &ver_code, sizeof(ver_code));
    flush_dcache_page(page);
    flush_icache_range((unsigned long)kaddr, (unsigned long)kaddr + PAGE_SIZE);

    mutex_lock(&na_vdso_cache_lock);
    for (i = 0; i < NA_VDSO_CACHE_SLOTS; ++i) {
        if (na_vdso_cache[i].page && na_vdso_cache[i].ver_code == ver_code) {
            struct page *cached = na_vdso_cache[i].page;
            get_page(cached);
            mutex_unlock(&na_vdso_cache_lock);
            put_page(page);
            return cached;
        }
    }
    for (i = 0; i < NA_VDSO_CACHE_SLOTS; ++i) {
        if (!na_vdso_cache[i].page) {
            na_vdso_cache[i].ver_code = ver_code;
            na_vdso_cache[i].page = page;
            get_page(page);
            break;
        }
    }
    mutex_unlock(&na_vdso_cache_lock);
    return page;
}

/** 为配置了 uname.release 的目标进程无痕替换 [vdso] 第 0 页，保持 r-xp、VmFlags 与零脏页不变。 */
static void na_patch_target_vdso(struct task_struct *task, const char *release)
{
    struct mm_struct *mm;
    struct vm_area_struct *vma;
    struct page *page;
    unsigned long vdso_base;
    u32 ver_code = 0;
    bool had_mixed;

    if (!task || !na_vdso_zap_ready() || !na_parse_linux_version_code(release, &ver_code))
        return;
    mm = get_task_mm(task);
    if (!mm)
        return;
    vdso_base = (unsigned long)mm->context.vdso;
    if (!vdso_base || (vdso_base & ~PAGE_MASK)) {
        mmput(mm);
        return;
    }
    page = na_vdso_get_patched_page(task, vdso_base, ver_code);
    if (!page) {
        mmput(mm);
        return;
    }
    mmap_write_lock(mm);
    vma = na_find_vdso_vma(mm, vdso_base);
    if (vma && vma->vm_start == vdso_base && vma->vm_end >= vdso_base + PAGE_SIZE &&
        !vma->vm_file && vma->vm_ops &&
        (vma->vm_flags & (VM_READ | VM_EXEC | VM_WRITE | VM_PFNMAP)) == (VM_READ | VM_EXEC)) {
        had_mixed = !!(vma->vm_flags & VM_MIXEDMAP);
        na_vdso_zap_page(vma, vdso_base);
        (void)vm_insert_page(vma, vdso_base, page);
        if (!had_mixed && (vma->vm_flags & VM_MIXEDMAP)) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
            vm_flags_clear(vma, VM_MIXEDMAP);
#else
            vma->vm_flags &= ~VM_MIXEDMAP;
#endif
        }
    }
    mmap_write_unlock(mm);
    put_page(page);
    mmput(mm);
}

/** 释放模块持有的只读 [vdso] 共享页缓存引用；已被存活进程页表映射的页由内核随进程退出自动回收。 */
static void na_vdso_cache_release(void)
{
    int i;
    mutex_lock(&na_vdso_cache_lock);
    for (i = 0; i < NA_VDSO_CACHE_SLOTS; ++i) {
        if (na_vdso_cache[i].page) {
            put_page(na_vdso_cache[i].page);
            na_vdso_cache[i].page = NULL;
            na_vdso_cache[i].ver_code = 0;
        }
    }
    mutex_unlock(&na_vdso_cache_lock);
}
#else
static inline void na_patch_target_vdso(struct task_struct *task, const char *release)
{
    (void)task;
    (void)release;
}

static inline void na_vdso_init(void)
{
}

static inline void na_vdso_cache_release(void)
{
}
#endif

/** Publish the complete rule set only after another live identity and exclusivity check. */
static int na_commit(struct na_view_session *session)
{
    struct na_view_session *other;
    struct na_view_rule *rule;
    struct na_view_alias *alias;
    int result;
    if (!session->owner || (!session->count && !session->alias_count && !session->has_uname) || session->committed)
        return -EINVAL;
    result = na_validate_target(session, true);
    if (result)
        return result;
    mutex_lock(&na_registry_lock);
    if (na_active_sessions >= NA_VIEW_MAX_SESSIONS) {
        result = -ENOSPC;
        goto unlock;
    }
    hash_for_each_possible(na_targets, other, active, session->identity.uid) {
        if (other->space == session->space && other->identity.uid == session->identity.uid) {
            struct na_view_rule *previous;
            /* Independent CPU/property transactions can share one exact live owner, never an inode. */
            if (other->owner != session->owner ||
                other->identity.start_ticks != session->identity.start_ticks) {
                result = -EEXIST;
                goto unlock;
            }
            list_for_each_entry(rule, &session->rules, staged) {
                list_for_each_entry(previous, &other->rules, staged) {
                    if (na_rule_conflicts(previous, file_inode(rule->original), rule->cpu_path[0] ? rule->cpu_path : NULL)) {
                        result = -EEXIST;
                        goto unlock;
                    }
                }
            }
            list_for_each_entry(alias, &session->aliases, staged) {
                struct na_view_alias *previous;
                list_for_each_entry(previous, &other->aliases, staged) {
                    if (file_inode(alias->original) == file_inode(previous->original)) {
                        result = -EEXIST;
                        goto unlock;
                    }
                }
            }
        }
    }
    session->missed_at_commit = READ_ONCE(na_probe.nmissed);
    session->failed_at_commit = atomic64_read(&na_failed_opens);
    session->path_missed_at_commit = na_path_missed();
    /* Readers require the target entry, so partially inserted rule nodes cannot become visible. */
    list_for_each_entry(rule, &session->rules, staged)
        hash_add_rcu(na_rules, &rule->active, (unsigned long)file_inode(rule->original));
    list_for_each_entry(alias, &session->aliases, staged)
        hash_add_rcu(na_aliases, &alias->active, (unsigned long)file_inode(alias->original));
    session->committed = true;
    hash_add_rcu(na_targets, &session->active, session->identity.uid);
    ++na_active_sessions;
    if (session->alias_count) ++na_alias_sessions;
    if (session->has_uname) ++na_uname_sessions;
unlock:
    mutex_unlock(&na_registry_lock);
    if (!result && session->has_uname && session->uname_release[0])
        na_patch_target_vdso(session->owner, session->uname_release);
    return result;
}

/** Forward replacement reads through its public read_iter operation after the original access checks. */
static ssize_t na_read_iter(struct kiocb *request, struct iov_iter *destination)
{
    struct na_view_open *view = request->ki_filp->private_data;
    struct kiocb inner = *request;
    ssize_t result;
    inner.ki_filp = view->rule->replacement;
    result = inner.ki_filp->f_op->read_iter(&inner, destination);
    request->ki_pos = inner.ki_pos;
    return result;
}

/** Preserve original seek semantics and sparse-file queries without mutating the app's private state. */
static loff_t na_llseek(struct file *file, loff_t offset, int whence)
{
    struct na_view_open *view = file->private_data;
    struct na_view_rule *rule = view->rule;
    loff_t requested = offset, result;
    if (whence == SEEK_CUR) {
        if (check_add_overflow(file->f_pos, offset, &requested))
            return -EINVAL;
        whence = SEEK_SET;
    }
    mutex_lock(&rule->seek_lock);
    result = vfs_llseek(file_inode(rule->original)->i_sb->s_magic == TMPFS_MAGIC ? rule->original : rule->replacement,
                        requested, whence);
    mutex_unlock(&rule->seek_lock);
    return result < 0 ? result : generic_file_llseek(file, result, SEEK_SET);
}

/** Supply real shmem pages for modified pages while passing through clean original disk pages for unchanged SO pages. */
static vm_fault_t na_fault(struct vm_fault *fault)
{
    struct na_view_open *view = fault->vma->vm_file->private_data;
    struct file *replacement = view->rule->replacement;
    struct page *page;
    if (fault->pgoff >= DIV_ROUND_UP(i_size_read(file_inode(replacement)), PAGE_SIZE))
        return VM_FAULT_SIGBUS;
    page = shmem_read_mapping_page_gfp(replacement->f_mapping, fault->pgoff, GFP_HIGHUSER_MOVABLE);
    if (IS_ERR(page))
        return PTR_ERR(page) == -ENOMEM ? VM_FAULT_OOM : VM_FAULT_SIGBUS;
    if (view->rule->so_file && view->original_mapping) {
        struct page *orig = read_mapping_page(view->original_mapping, fault->pgoff, view->rule->original);
        if (!IS_ERR(orig)) {
            const void *raddr = page_address(page);
            const void *oaddr = page_address(orig);
            if (raddr && oaddr && memcmp(raddr, oaddr, PAGE_SIZE) == 0) {
                put_page(page);
                fault->page = orig;
                return 0;
            }
            put_page(orig);
        }
    }
    fault->page = page;
    return 0;
}

static const struct vm_operations_struct na_vm_operations = {
    .fault = na_fault,
};

/** Permit only the original read-only mappable file class; sysfs never gains a new mmap capability. */
static int na_mmap(struct file *file, struct vm_area_struct *area)
{
    struct na_view_open *view = file->private_data;
    if (!view->rule->mappable)
        return -ENODEV;
    if ((area->vm_flags & VM_SHARED) && (area->vm_flags & VM_WRITE))
        return -EACCES;
    area->vm_ops = &na_vm_operations;
    return 0;
}

/** Forward splice content through the pinned shmem file without changing the visible descriptor path. */
static ssize_t na_splice_read(struct file *file, loff_t *position, struct pipe_inode_info *pipe,
                             size_t length, unsigned int flags)
{
    struct na_view_open *view = file->private_data;
    struct file *replacement = view->rule->replacement;
    if (!replacement->f_op->splice_read)
        return -EOPNOTSUPP;
    return replacement->f_op->splice_read(replacement, position, pipe, length, flags);
}

/** Restore the original per-open state for its filesystem release, then drop both owners' references. */
static int na_file_release(struct inode *inode, struct file *file)
{
    struct na_view_open *view = file->private_data;
    int result = 0;
    file->private_data = view->original_private;
    file->f_mapping = view->original_mapping;
    if (view->original_operations->release)
        result = view->original_operations->release(inode, file);
    file->private_data = NULL;
    fops_put(view->original_operations);
    kref_put(&view->rule->references, na_rule_free);
    kfree(view);
    /* __fput drops this module's f_op reference after returning from release. */
    return result;
}

static const struct file_operations na_view_operations = {
    .owner = THIS_MODULE,
    .read_iter = na_read_iter,
    .llseek = na_llseek,
    .mmap = na_mmap,
    .splice_read = na_splice_read,
    .release = na_file_release,
};

static const struct file_operations na_cpu_directory_retired_operations = { .owner = THIS_MODULE };

/** Restore the original directory release and keep a stable owner table for the VFS's final fops_put. */
static int na_cpu_directory_release(struct inode *inode, struct file *file)
{
    struct na_cpu_directory_open *view = container_of(file->f_op, struct na_cpu_directory_open, operations);
    int result = view->original_operations->release ? view->original_operations->release(inode, file) : 0;
    file->f_op = &na_cpu_directory_retired_operations;
    fops_put(view->original_operations);
    kfree(view);
    return result;
}

/** Retain the opened CPU directory's requested path; every original directory operation and private field stays intact. */
static bool na_cpu_directory_remember(struct file *file, const char *relative)
{
    struct na_cpu_directory_open *view;
    if (!file->f_op)
        return false;
    view = kzalloc(sizeof(*view), GFP_ATOMIC);
    if (!view)
        return false;
    if (!try_module_get(THIS_MODULE)) { kfree(view); return false; }
    view->original_operations = file->f_op;
    view->operations = *file->f_op;
    view->operations.owner = THIS_MODULE;
    view->operations.release = na_cpu_directory_release;
    memcpy(view->relative, relative, strlen(relative) + 1U);
    file->f_op = &view->operations;
    return true;
}

/** Recover absolute CPU paths or relative paths from this backend's own live directory descriptors, including O_PATH. */
static bool na_cpu_requested_path(struct pt_regs *registers, char relative[NA_CPU_PATH_LIMIT + 1U])
{
    const struct filename *filename = (void *)registers->regs[1];
    struct file *directory;
    const char *name;
    bool matched = false;
    int descriptor = (int)registers->regs[0];
    if (!filename || !filename->name)
        return false;
    name = filename->name;
    if (name[0] == '/')
        return na_cpu_path_absolute(name, relative);
    if (descriptor < 0)
        return false;
    directory = na_pin_path_descriptor(descriptor);
    if (!directory)
        return false;
    if (directory->f_op && directory->f_op->owner == THIS_MODULE &&
        directory->f_op->release == na_cpu_directory_release) {
        const struct na_cpu_directory_open *view = container_of(directory->f_op, struct na_cpu_directory_open, operations);
        matched = na_cpu_path_append(view->relative, name, relative);
    }
    fput(directory);
    return matched;
}

/** Reserve return probes for a verified scope and select configured CPU path values before symlink resolution loses the spelling. */
static int na_open_entry(struct kretprobe_instance *instance, struct pt_regs *registers)
{
    struct na_open_call *call = (void *)instance->data;
    struct na_view_session *session;
    unsigned int uid = __kuid_val(current_uid());
    bool selected = false;
    call->cpu_rule = NULL;
    call->cpu_path = false;
    call->relative[0] = 0;
    rcu_read_lock();
    hash_for_each_possible_rcu(na_targets, session, active, uid) {
        if (na_scope_matches(session)) {
            selected = true;
            if (session->cpu_paths && na_cpu_requested_path(registers, call->relative)) {
                struct na_view_rule *rule;
                call->cpu_path = true;
                list_for_each_entry(rule, &session->rules, staged) {
                    if (rule->cpu_path[0] && !strcmp(rule->cpu_path, call->relative) &&
                        kref_get_unless_zero(&rule->references)) {
                        call->cpu_rule = rule;
                        break;
                    }
                }
            }
            if (call->cpu_rule) break;
        }
    }
    rcu_read_unlock();
    return selected ? 0 : 1;
}

/** Apply scoped content or EACCES rules after original checks; expected read denial is not a backend failure. */
static int na_open_return(struct kretprobe_instance *instance, struct pt_regs *registers)
{
    struct na_open_call *call = (void *)instance->data;
    struct file *file = (struct file *)regs_return_value(registers);
    struct na_view_rule *candidate, *selected = call->cpu_rule;
    struct na_view_open *view;
    call->cpu_rule = NULL;
    if (IS_ERR_OR_NULL(file)) {
        if (selected) kref_put(&selected->references, na_rule_free);
        return 0;
    }
    if (call->cpu_path && S_ISDIR(file_inode(file)->i_mode) && !na_cpu_directory_remember(file, call->relative)) {
        atomic64_inc(&na_failed_opens);
        registers->regs[0] = (unsigned long)ERR_PTR(-EIO);
        fput(file);
        if (selected) kref_put(&selected->references, na_rule_free);
        return 0;
    }
    if (file->f_mode & FMODE_PATH) {
        if (selected) kref_put(&selected->references, na_rule_free);
        return 0;
    }
    if (selected && file_inode(selected->original) != file_inode(file))
        goto denied;
    if (!selected) {
        rcu_read_lock();
        hash_for_each_possible_rcu(na_rules, candidate, active, (unsigned long)file_inode(file)) {
            if (!candidate->cpu_path[0] && file_inode(candidate->original) == file_inode(file) && na_scope_matches(candidate->session) &&
                kref_get_unless_zero(&candidate->references)) {
                selected = candidate;
                break;
            }
        }
        rcu_read_unlock();
    }
    if (!selected)
        return 0;
    if (selected->deny_read) {
        kref_put(&selected->references, na_rule_free);
        if (file->f_mode & FMODE_READ) {
            registers->regs[0] = (unsigned long)ERR_PTR(-EACCES);
            fput(file);
        }
        return 0;
    }
    if (!(file->f_mode & FMODE_READ) || (file->f_mode & FMODE_WRITE))
        goto denied;
    view = kzalloc(sizeof(*view), GFP_ATOMIC);
    if (!view)
        goto denied;
    if (!try_module_get(THIS_MODULE)) {
        kfree(view);
        goto denied;
    }
    view->rule = selected;
    view->original_operations = file->f_op;
    view->original_mapping = file->f_mapping;
    view->original_private = file->private_data;
    file->private_data = view;
    /* SO 视图保留原磁盘 mapping，使未改动的只读/可执行页可透传原生 page cache，避免 shmem PageDirty 触发 smaps Private_Dirty。 */
    if (!selected->so_file)
        file->f_mapping = selected->replacement->f_mapping;
    file->f_op = &na_view_operations;
    return 0;
denied:
    atomic64_inc(&na_failed_opens);
    kref_put(&selected->references, na_rule_free);
    /* arm64 is the only supported module architecture; fput defers final teardown outside probe context. */
    registers->regs[0] = (unsigned long)ERR_PTR(-EIO);
    fput(file);
    return 0;
}

/** Allocate an isolated uncommitted transaction for the anonymous FD control channel. */
static void *na_session_alloc(void)
{
    struct na_view_session *session;
    if (!na_admin())
        return ERR_PTR(-EPERM);
    session = kzalloc(sizeof(*session), GFP_KERNEL);
    if (!session)
        return NULL;
    mutex_init(&session->lock);
    INIT_LIST_HEAD(&session->rules);
    INIT_LIST_HEAD(&session->aliases);
    atomic64_set(&session->substitutions, 0);
    return session;
}

/** Release an uncommitted transaction that was not transferred to a file object. */
static void na_session_free(void *priv)
{
    struct na_view_session *session = priv;
    if (!session)
        return;
    mutex_lock(&session->lock);
    na_clear(session);
    mutex_unlock(&session->lock);
    kfree(session);
}

/** Open an isolated uncommitted transaction; a transferred FD still faces per-ioctl root checks. */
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

/** Retire every new-open rule before releasing the session's root-owned control descriptor. */
static int na_control_release(struct inode *inode, struct file *file)
{
    struct na_view_session *session = file->private_data;
    mutex_lock(&session->lock);
    na_clear(session);
    mutex_unlock(&session->lock);
    kfree(session);
    return 0;
}

/** Accept only fixed ABI messages, complete transactions and explicit health observations. */




/** Keep every file-view transaction change restricted to the root controller. */
static long na_ioctl(struct file *file, unsigned int command, unsigned long argument)
{
    struct na_view_session *session = file->private_data;
    struct na_file_view_target target;
    struct na_file_view_rule rule;
    struct na_file_view_proc_stream stream;
    struct na_file_view_status status;
    struct na_file_view_path_alias alias;
    struct na_file_view_features features;
    struct na_file_view_path_status path_status;
    struct na_file_view_cpu_path cpu_path;
    struct na_file_view_uname uname_req;
    long result = -ENOTTY;
    if (!na_admin())
        return -EPERM;
    mutex_lock(&session->lock);
    switch (command) {
    case NA_FILE_VIEW_BIND:
    case NA_FILE_VIEW_STAGE:
        result = copy_from_user(&target, (void __user *)argument, sizeof(target)) ? -EFAULT :
            na_bind(session, &target, command == NA_FILE_VIEW_BIND);
        break;
    case NA_FILE_VIEW_ADD:
    case NA_FILE_VIEW_DENY_READ:
        result = copy_from_user(&rule, (void __user *)argument, sizeof(rule)) ? -EFAULT :
            na_add(session, &rule, command == NA_FILE_VIEW_DENY_READ, 0, NULL);
        break;
    case NA_FILE_VIEW_ADD_PROC_STREAM:
        if (copy_from_user(&stream, (void __user *)argument, sizeof(stream))) {
            result = -EFAULT;
        } else if (!stream.length) {
            result = -EINVAL;
        } else {
            rule.version = stream.version;
            rule.original_fd = stream.original_fd;
            rule.replacement_fd = stream.replacement_fd;
            rule.reserved = 0;
            result = na_add(session, &rule, false, stream.length, NULL);
        }
        break;
    case NA_FILE_VIEW_FEATURES:
        memset(&features, 0, sizeof(features));
        features.version = NA_FILE_VIEW_VERSION;
        features.flags = (na_path_available ? NA_FILE_VIEW_FEATURE_PATH_ALIAS : 0) |
            NA_FILE_VIEW_FEATURE_CPU_PATH_READ | NA_FILE_VIEW_FEATURE_PROC_STREAM |
            (na_uname_available ? NA_FILE_VIEW_FEATURE_UNAME : 0);
        result = copy_to_user((void __user *)argument, &features, sizeof(features)) ? -EFAULT : 0;
        break;
    case NA_FILE_VIEW_SET_UNAME:
        if (!na_uname_available) {
            result = -ENOTTY;
        } else if (!session->owner || session->committed) {
            result = -EBUSY;
        } else if (copy_from_user(&uname_req, (void __user *)argument, sizeof(uname_req))) {
            result = -EFAULT;
        } else if (uname_req.version != NA_FILE_VIEW_VERSION || uname_req.flags ||
                   uname_req.reserved[0] || uname_req.reserved[1] ||
                   uname_req.release[NA_FILE_VIEW_UNAME_FIELD_MAX - 1] ||
                   uname_req.version_str[NA_FILE_VIEW_UNAME_FIELD_MAX - 1] ||
                   (!uname_req.release[0] && !uname_req.version_str[0])) {
            result = -EINVAL;
        } else {
            memcpy(session->uname_release, uname_req.release, sizeof(session->uname_release));
            memcpy(session->uname_version, uname_req.version_str, sizeof(session->uname_version));
            session->has_uname = true;
            result = 0;
        }
        break;
    case NA_FILE_VIEW_ADD_CPU_PATH:
        if (copy_from_user(&cpu_path, (void __user *)argument, sizeof(cpu_path))) {
            result = -EFAULT;
        } else if (cpu_path.version != NA_FILE_VIEW_VERSION ||
                   (cpu_path.flags & ~NA_FILE_VIEW_CPU_PATH_DENY_READ) ||
                   cpu_path.reserved[0] || cpu_path.reserved[1] || cpu_path.reserved[2] ||
                   !na_cpu_path_record(cpu_path.relative)) {
            result = -EINVAL;
        } else {
            rule.version = cpu_path.version;
            rule.original_fd = cpu_path.original_fd;
            rule.replacement_fd = cpu_path.replacement_fd;
            rule.reserved = 0;
            result = na_add(session, &rule, cpu_path.flags & NA_FILE_VIEW_CPU_PATH_DENY_READ, 0, cpu_path.relative);
        }
        break;
    case NA_FILE_VIEW_ADD_PATH_ALIAS:
        result = copy_from_user(&alias, (void __user *)argument, sizeof(alias)) ? -EFAULT :
            na_add_path_alias(session, &alias);
        break;
    case NA_FILE_VIEW_PATH_STATUS:
        memset(&path_status, 0, sizeof(path_status));
        path_status.version = NA_FILE_VIEW_VERSION;
        path_status.active = session->committed && !na_validate_target(session, false);
        path_status.aliases = session->alias_count;
        path_status.substitutions = atomic64_read(&session->substitutions);
        if (session->committed)
            path_status.missed = na_path_missed() - session->path_missed_at_commit;
        result = copy_to_user((void __user *)argument, &path_status, sizeof(path_status)) ? -EFAULT : 0;
        break;
    case NA_FILE_VIEW_COMMIT:
        result = argument ? -EINVAL : na_commit(session);
        break;
    case NA_FILE_VIEW_CLEAR:
        if (argument) {
            result = -EINVAL;
        } else {
            na_clear(session);
            result = 0;
        }
        break;
    case NA_FILE_VIEW_STATUS:
        memset(&status, 0, sizeof(status));
        status.version = NA_FILE_VIEW_VERSION;
        status.active = session->committed && !na_validate_target(session, false);
        status.rules = session->count;
        if (session->committed) {
            status.missed_opens = READ_ONCE(na_probe.nmissed) - session->missed_at_commit;
            status.failed_opens = atomic64_read(&na_failed_opens) - session->failed_at_commit;
        }
        result = copy_to_user((void __user *)argument, &status, sizeof(status)) ? -EFAULT : 0;
        break;
    }
    mutex_unlock(&session->lock);
    return result;
}

#ifdef CONFIG_COMPAT
/** Translate only the pointer because both fixed-width messages retain their native layout. */
static long na_compat_ioctl(struct file *file, unsigned int command, unsigned long argument)
{
    return na_ioctl(file, command, (unsigned long)compat_ptr(argument));
}
#endif

static const struct file_operations na_control_operations = {
    .owner = THIS_MODULE,
    .open = na_control_open,
    .release = na_control_release,
    .unlocked_ioctl = na_ioctl,
#ifdef CONFIG_COMPAT
    .compat_ioctl = na_compat_ioctl,
#endif
};

struct na_path_call {
    struct file *held;
};

/** Substitute only a pinned owner's presentation argument with another genuine path to the same inode. */
static int na_path_route(struct kretprobe_instance *instance, struct pt_regs *registers,
                         unsigned int index, bool file_argument)
{
    struct na_path_call *call = (void *)instance->data;
    struct na_view_alias *alias;
    const struct path *path;
    struct inode *inode;
    call->held = NULL;
    if (!READ_ONCE(na_alias_sessions) || __kuid_val(current_uid()) < 10000) return 1;
    if (!registers->regs[index]) return 1;
    path = file_argument ? &((struct file *)registers->regs[index])->f_path : (void *)registers->regs[index];
    if (!path->dentry || !path->mnt) return 1;
    inode = d_inode(path->dentry);
    if (!inode) return 1;
    rcu_read_lock();
    hash_for_each_possible_rcu(na_aliases, alias, active, (unsigned long)inode) {
        struct na_view_session *session = alias->session;
        if (!alias->alias || file_inode(alias->original) != inode || current->group_leader != session->owner ||
            !na_scope_matches(session)) continue;
        call->held = get_file(alias->alias);
        registers->regs[index] = file_argument ? (unsigned long)call->held : (unsigned long)&call->held->f_path;
        atomic64_inc(&session->substitutions);
        break;
    }
    rcu_read_unlock();
    return call->held ? 0 : 1;
}


/** Observe file-backed sequence paths, including kernels that call the public file formatter. */
static int na_seq_file_path_entry(struct kretprobe_instance *instance, struct pt_regs *registers)
{ return na_path_route(instance, registers, 1, true); }
/** Observe maps/smaps kernels that call seq_path directly rather than seq_file_path. */
static int na_seq_path_entry(struct kretprobe_instance *instance, struct pt_regs *registers)
{ return na_path_route(instance, registers, 1, false); }
/** Retain the genuine path for d_path's path argument throughout the original formatter. */
static int na_d_path_entry(struct kretprobe_instance *instance, struct pt_regs *registers)
{ return na_path_route(instance, registers, 0, false); }
/** Retain the genuine path for file_path's file argument throughout the original formatter. */
static int na_file_path_entry(struct kretprobe_instance *instance, struct pt_regs *registers)
{ return na_path_route(instance, registers, 0, true); }
/** Retain a real file reference, propagate its actual length or retry, and release the in-flight inode. */
static int na_path_return(struct kretprobe_instance *instance, struct pt_regs *registers)
{
    struct na_path_call *call = (void *)instance->data;
    if (call->held) fput(call->held);
    return 0;
}

static struct kretprobe na_path_probes[] = {
    { .kp.symbol_name="seq_file_path", .entry_handler=na_seq_file_path_entry, .handler=na_path_return, .data_size=sizeof(struct na_path_call), .maxactive=256 },
    { .kp.symbol_name="seq_path", .entry_handler=na_seq_path_entry, .handler=na_path_return, .data_size=sizeof(struct na_path_call), .maxactive=256 },
    { .kp.symbol_name="d_path", .entry_handler=na_d_path_entry, .handler=na_path_return, .data_size=sizeof(struct na_path_call), .maxactive=256 },
    { .kp.symbol_name="file_path", .entry_handler=na_file_path_entry, .handler=na_path_return, .data_size=sizeof(struct na_path_call), .maxactive=256 },
};










/** Report actual path-formatter capacity misses independently of ordinary file-content opens. */
static u64 na_path_missed(void)
{
    unsigned int i;
    u64 total = 0;
    for (i = 0; i < ARRAY_SIZE(na_path_probes); ++i) total += READ_ONCE(na_path_probes[i].nmissed);
    return total;
}

/** Require every formatter before advertising the additive feature; unsupported kernels retain prior operations. */
static void na_path_register(void)
{
    int i;
    for (i = 0; i < ARRAY_SIZE(na_path_probes); ++i)
        if (register_kretprobe(&na_path_probes[i])) goto failed;
    na_path_available = true;
    return;
failed:
    while (i--) unregister_kretprobe(&na_path_probes[i]);
}

/** 仅在目标会话配置了 uname 视图时截获 __arm64_sys_newuname 入口，对宿主机和其他进程零影响。 */
static int na_uname_entry(struct kretprobe_instance *instance, struct pt_regs *registers)
{
    struct na_uname_call *call = (void *)instance->data;
    const struct pt_regs *uregs;
    struct na_view_session *session;
    unsigned int uid;
    bool matched = false;
    if (!READ_ONCE(na_uname_sessions))
        return 1;
    uid = __kuid_val(current_uid());
    if (uid < 10000)
        return 1;
    uregs = (const struct pt_regs *)registers->regs[0];
    if (!uregs)
        return 1;
    call->ubuf = (struct new_utsname __user *)uregs->regs[0];
    if (!call->ubuf)
        return 1;
    rcu_read_lock();
    hash_for_each_possible_rcu(na_targets, session, active, uid) {
        if (session->has_uname && na_scope_matches(session)) {
            memcpy(call->release, session->uname_release, sizeof(call->release));
            memcpy(call->version, session->uname_version, sizeof(call->version));
            matched = true;
            break;
        }
    }
    rcu_read_unlock();
    return matched ? 0 : 1;
}

/** 在 newuname 成功返回前以无缺页拷贝写回目标 Profile 的 release/version，兼容裸 svc #0(160)。 */
static int na_uname_return(struct kretprobe_instance *instance, struct pt_regs *registers)
{
    struct na_uname_call *call = (void *)instance->data;
    if (regs_return_value(registers) != 0 || !call->ubuf)
        return 0;
    if (!access_ok(call->ubuf, sizeof(*call->ubuf)))
        return 0;
    pagefault_disable();
    if (call->release[0])
        (void)__copy_to_user(call->ubuf->release, call->release, sizeof(call->ubuf->release));
    if (call->version[0])
        (void)__copy_to_user(call->ubuf->version, call->version, sizeof(call->ubuf->version));
    pagefault_enable();
    return 0;
}

/** 注册可选的 ARM64 newuname 视图探针；若内核符号不可用则保持其余文件视图功能正常加载。 */
static void na_uname_register(void)
{
    memset(&na_uname_probe, 0, sizeof(na_uname_probe));
    na_uname_probe.kp.symbol_name = "__arm64_sys_newuname";
    na_uname_probe.entry_handler = na_uname_entry;
    na_uname_probe.handler = na_uname_return;
    na_uname_probe.data_size = sizeof(struct na_uname_call);
    na_uname_probe.maxactive = 256;
    if (register_kretprobe(&na_uname_probe) == 0)
        na_uname_available = true;
}

static void na_uname_unregister(void)
{
    if (!na_uname_available) return;
    na_uname_available = false;
    unregister_kretprobe(&na_uname_probe);
}

/** Remove only a fully installed optional path formatter set after all session controls have closed. */
static void na_path_unregister(void)
{
    int i;
    if (!na_path_available) return;
    na_path_available = false;
    for (i = ARRAY_SIZE(na_path_probes) - 1; i >= 0; --i) unregister_kretprobe(&na_path_probes[i]);
}

static char na_device_name[32] = "na_file_view";
module_param_string(device_name, na_device_name, sizeof(na_device_name), 0400);

static struct na_genl_channel na_control_channel;

/** Validate a boot-time device basename before any probe or misc device becomes active. */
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

/** Install an initially inactive bounded probe and then expose the root-only control device. */
static int __init na_init(void)
{
    int result;
    if (!na_device_name_valid())
        return -EINVAL;
    BUILD_BUG_ON(sizeof(struct na_file_view_target) != 40);
    BUILD_BUG_ON(sizeof(struct na_file_view_rule) != 16);
    BUILD_BUG_ON(sizeof(struct na_file_view_proc_stream) != 16);
    BUILD_BUG_ON(sizeof(struct na_file_view_status) != 32);
    BUILD_BUG_ON(sizeof(struct na_file_view_path_alias) != 16);
    BUILD_BUG_ON(sizeof(struct na_file_view_features) != 16);
    BUILD_BUG_ON(sizeof(struct na_file_view_path_status) != 32);
    BUILD_BUG_ON(sizeof(struct na_file_view_cpu_path) != 148);
    BUILD_BUG_ON(sizeof(struct na_file_view_uname) != 140);
    na_probe.kp.symbol_name = "do_filp_open";
    na_probe.entry_handler = na_open_entry;
    na_probe.handler = na_open_return;
    na_probe.data_size = sizeof(struct na_open_call);
    na_probe.maxactive = 2048;
    result = register_kretprobe(&na_probe);
    if (result)
        return result;
    na_path_register();
    na_uname_register();
    na_vdso_init();
    result = na_genl_channel_register(&na_control_channel, NA_GENL_FAMILY_FILE_VIEW,
                                      "[eventpoll]", &na_control_operations,
                                      na_session_alloc, na_session_free,
                                      NA_FILE_VIEW_VERSION,
                                      NA_FILE_VIEW_FEATURE_PROC_STREAM |
                                      (na_path_available ? NA_FILE_VIEW_FEATURE_PATH_ALIAS : 0) |
                                      NA_FILE_VIEW_FEATURE_CPU_PATH_READ |
                                      (na_uname_available ? NA_FILE_VIEW_FEATURE_UNAME : 0));
    if (result) {
        na_uname_unregister();
        na_path_unregister();
        unregister_kretprobe(&na_probe);
        return result;
    }
    na_hide_module_sysfs();
    return 0;
}

/** Module references from controls and view files guarantee no active session or VMA reaches this point. */
static void __exit na_exit(void)
{
    na_genl_channel_unregister(&na_control_channel);
    na_uname_unregister();
    na_path_unregister();
    unregister_kretprobe(&na_probe);
    na_vdso_cache_release();
}

module_init(na_init);
module_exit(na_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Experimental namespace-scoped read-only file view");
MODULE_VERSION("0.1.9");
