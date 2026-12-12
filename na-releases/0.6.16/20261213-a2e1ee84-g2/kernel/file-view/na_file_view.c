// SPDX-License-Identifier: GPL-2.0-only
// Feasibility candidate: scoped read-only file content without creating mounts.
#include <linux/module.h>
#include <linux/miscdevice.h>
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
#include <linux/shmem_fs.h>
#include <linux/math64.h>
#include <linux/time64.h>
#include <linux/uaccess.h>
#include <linux/overflow.h>
#include <linux/version.h>
#include <linux/namei.h>
#include <linux/seq_file.h>
#include <linux/anon_inodes.h>
#include "na_file_view_protocol.h"
#include "cpu-path.h"
#include "gpu-mapping-paths.h"
#include "gpu-maps-format.h"
#include "gpu-device-metadata.h"

#define NA_VIEW_MAX_TASKS 16384
#define NA_VIEW_MAX_SESSIONS 128
#define NA_GPU_DRIVER_THREADS 64
#define NA_VIEW_MAX_FILE (2UL * 1024 * 1024)
/* Match the existing complete property-directory snapshot's logical-byte ceiling. */
#define NA_VIEW_MAX_BYTES (256UL * 1024 * 1024)

struct na_view_session;
struct na_view_alias {
    struct list_head staged;
    struct hlist_node active;
    struct na_view_session *session;
    struct file *original, *alias;
    bool gpu_device_metadata;
};
struct na_view_rule {
    struct list_head staged;
    struct hlist_node active;
    struct kref references;
    struct na_view_session *session;
    struct file *original, *replacement;
    struct mutex seek_lock;
    size_t length;
    bool mappable, deny_read;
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
    bool gpu_metadata_enabled;
    spinlock_t gpu_driver_lock;
    struct {
        struct task_struct *task;
        unsigned int depth;
    } gpu_driver_threads[NA_GPU_DRIVER_THREADS];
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

static DEFINE_MUTEX(na_registry_lock);
static DEFINE_HASHTABLE(na_targets, 8);
static DEFINE_HASHTABLE(na_rules, 10);
static DEFINE_HASHTABLE(na_aliases, 8);
static unsigned int na_active_sessions;
static unsigned int na_alias_sessions;
static atomic64_t na_failed_opens = ATOMIC64_INIT(0);
static struct kretprobe na_probe;
static const struct file_operations na_view_operations;
static bool na_path_available;
static bool na_gpu_metadata_available;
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
    unsigned int i;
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
    WRITE_ONCE(session->gpu_metadata_enabled, false);
    for (i = 0; i < NA_GPU_DRIVER_THREADS; ++i) {
        if (session->gpu_driver_threads[i].task)
            put_task_struct(session->gpu_driver_threads[i].task);
        session->gpu_driver_threads[i].task = NULL;
        session->gpu_driver_threads[i].depth = 0;
    }
    if (session->owner)
        put_task_struct(session->owner);
    if (session->namespace_file)
        fput(session->namespace_file);
    session->owner = NULL;
    session->namespace_file = NULL;
    session->space = NULL;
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

/** Pin an allowlisted GPU inode; device metadata privacy additionally requires a character device and live hooks. */
static int na_redact_gpu_mapping(struct na_view_session *session, const struct na_file_view_rule *request,
                                 bool device_metadata)
{
    struct na_view_alias *entry, *existing;
    struct file *original;
    char *storage, *path;
    int result = -EINVAL;
    if (!na_path_available)
        return -EOPNOTSUPP;
    if (device_metadata && !na_gpu_metadata_available)
        return -EOPNOTSUPP;
    if (request->version != NA_FILE_VIEW_VERSION || request->replacement_fd != -1 || request->reserved ||
        !session->owner || session->committed || session->alias_count >= 32)
        return -EINVAL;
    original = na_pin_path_descriptor(request->original_fd);
    if (!original)
        return -EBADF;
    if ((original->f_mode & FMODE_WRITE) ||
        (!S_ISREG(file_inode(original)->i_mode) && !S_ISCHR(file_inode(original)->i_mode)))
        goto release;
    if (device_metadata && !S_ISCHR(file_inode(original)->i_mode))
        goto release;
    storage = kmalloc(PATH_MAX, GFP_KERNEL);
    if (!storage) {
        result = -ENOMEM;
        goto release;
    }
    path = d_path(&original->f_path, storage, PATH_MAX);
    result = IS_ERR(path) ? PTR_ERR(path) : na_gpu_mapping_path_allowed(path) ? 0 : -EINVAL;
    kfree(storage);
    if (result)
        goto release;
    list_for_each_entry(existing, &session->aliases, staged) {
        if (file_inode(existing->original) == file_inode(original)) {
            result = -EEXIST;
            goto release;
        }
    }
    entry = kzalloc(sizeof(*entry), GFP_KERNEL);
    if (!entry) {
        result = -ENOMEM;
        goto release;
    }
    entry->original = original;
    entry->session = session;
    entry->gpu_device_metadata = device_metadata;
    /* A null alias means withhold the entire pathname, never substitute another identity. */
    list_add_tail(&entry->staged, &session->aliases);
    ++session->alias_count;
    return 0;
release:
    fput(original);
    return result;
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
    } else if (original->i_sb->s_magic != TMPFS_MAGIC && original->i_sb->s_magic != SYSFS_MAGIC)
        goto failed;
    if (deny_read) {
        if (original->i_sb->s_magic != SYSFS_MAGIC)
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
            (stream_length && (rule->replacement->f_mode & FMODE_WRITE)) || length < 0 || (!length && !cpu_path) || length > NA_VIEW_MAX_FILE ||
            (original->i_sb->s_magic == TMPFS_MAGIC && i_size_read(original) != length))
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
    if (cpu_path)
        memcpy(rule->cpu_path, cpu_path, strlen(cpu_path) + 1U);
    rule->mappable = original->i_sb->s_magic == TMPFS_MAGIC && rule->original->f_op->mmap;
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

/** Publish the complete rule set only after another live identity and exclusivity check. */
static int na_commit(struct na_view_session *session)
{
    struct na_view_session *other;
    struct na_view_rule *rule;
    struct na_view_alias *alias;
    int result;
    if (!session->owner || (!session->count && !session->alias_count) || session->committed)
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
unlock:
    mutex_unlock(&na_registry_lock);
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
    result = vfs_llseek(rule->original, requested, whence);
    mutex_unlock(&rule->seek_lock);
    return result < 0 ? result : generic_file_llseek(file, result, SEEK_SET);
}

/** Supply real shmem pages while the VMA retains the original file, path and inode. */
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

/** Open an isolated uncommitted transaction; a transferred FD still faces per-ioctl root checks. */
static int na_control_open(struct inode *inode, struct file *file)
{
    struct na_view_session *session;
    if (!na_admin())
        return -EPERM;
    session = kzalloc(sizeof(*session), GFP_KERNEL);
    if (!session)
        return -ENOMEM;
    mutex_init(&session->lock);
    spin_lock_init(&session->gpu_driver_lock);
    INIT_LIST_HEAD(&session->rules);
    INIT_LIST_HEAD(&session->aliases);
    atomic64_set(&session->substitutions, 0);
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
/** Accept only the exact session owner's bounded driver scope, without any privileged rule mutation. */
static long na_gpu_driver_ioctl(struct file *file, unsigned int command, unsigned long argument)
{
    struct file *transaction = file->private_data;
    struct na_view_session *session = transaction->private_data;
    struct task_struct *released = NULL;
    unsigned long flags;
    unsigned int i, free_slot = NA_GPU_DRIVER_THREADS;
    long result = -ENOTTY;
    if (argument)
        return -EINVAL;
    mutex_lock(&session->lock);
    if (!session->committed || current->group_leader != session->owner || !na_scope_matches(session)) {
        result = -EPERM;
        goto done;
    }
    spin_lock_irqsave(&session->gpu_driver_lock, flags);
    if (command == NA_GPU_DRIVER_ENABLE || command == NA_GPU_DRIVER_DISABLE) {
        WRITE_ONCE(session->gpu_metadata_enabled, command == NA_GPU_DRIVER_ENABLE);
        result = 0;
    } else if (command == NA_GPU_DRIVER_ENTER || command == NA_GPU_DRIVER_LEAVE) {
        result = -EINVAL;
        for (i = 0; i < NA_GPU_DRIVER_THREADS; ++i) {
            if (!session->gpu_driver_threads[i].task && free_slot == NA_GPU_DRIVER_THREADS)
                free_slot = i;
            if (session->gpu_driver_threads[i].task != current)
                continue;
            if (command == NA_GPU_DRIVER_ENTER) {
                if (session->gpu_driver_threads[i].depth == 65535U) {
                    result = -EOVERFLOW;
                } else {
                    ++session->gpu_driver_threads[i].depth;
                    result = 0;
                }
            } else {
                if (!--session->gpu_driver_threads[i].depth) {
                    released = session->gpu_driver_threads[i].task;
                    session->gpu_driver_threads[i].task = NULL;
                }
                result = 0;
            }
            goto unlocked;
        }
        if (command == NA_GPU_DRIVER_ENTER) {
            result = -ENOSPC;
            if (free_slot < NA_GPU_DRIVER_THREADS) {
                get_task_struct(current);
                session->gpu_driver_threads[free_slot].task = current;
                session->gpu_driver_threads[free_slot].depth = 1;
                result = 0;
            }
        }
    }
unlocked:
    spin_unlock_irqrestore(&session->gpu_driver_lock, flags);
    if (released)
        put_task_struct(released);
done:
    mutex_unlock(&session->lock);
    return result;
}

/** Disarm metadata before releasing this token's reference to its privileged parent transaction. */
static int na_gpu_driver_release(struct inode *inode, struct file *file)
{
    struct file *transaction = file->private_data;
    struct na_view_session *session = transaction->private_data;
    mutex_lock(&session->lock);
    WRITE_ONCE(session->gpu_metadata_enabled, false);
    mutex_unlock(&session->lock);
    fput(transaction);
    return 0;
}

static const struct file_operations na_gpu_driver_operations = {
    .owner = THIS_MODULE,
    .unlocked_ioctl = na_gpu_driver_ioctl,
#ifdef CONFIG_COMPAT
    .compat_ioctl = na_gpu_driver_ioctl,
#endif
    .release = na_gpu_driver_release,
};

/** Mint a separate restricted token only for a committed transaction with explicit GPU-device rules. */
static int na_gpu_driver_control(struct file *transaction)
{
    struct na_view_session *session = transaction->private_data;
    struct na_view_alias *entry;
    int result;
    if (!session->committed || !na_gpu_metadata_available)
        return -EINVAL;
    list_for_each_entry(entry, &session->aliases, staged) {
        if (!entry->gpu_device_metadata)
            continue;
        get_file(transaction);
        result = anon_inode_getfd("na-gpu-driver", &na_gpu_driver_operations, transaction, O_CLOEXEC);
        if (result < 0)
            fput(transaction);
        return result;
    }
    return -ENOENT;
}

/** Keep all transaction changes root-only; export only a distinct limited driver token to an owner. */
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
        features.flags = (na_path_available ? NA_FILE_VIEW_FEATURE_PATH_ALIAS | NA_FILE_VIEW_FEATURE_GPU_MAPS : 0) |
            NA_FILE_VIEW_FEATURE_CPU_PATH_READ | NA_FILE_VIEW_FEATURE_PROC_STREAM |
            (na_gpu_metadata_available ? NA_FILE_VIEW_FEATURE_GPU_DEVICE_METADATA |
                NA_FILE_VIEW_FEATURE_GPU_DRIVER_CONTROL : 0);
        result = copy_to_user((void __user *)argument, &features, sizeof(features)) ? -EFAULT : 0;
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
    case NA_FILE_VIEW_REDACT_GPU_MAPPING:
    case NA_FILE_VIEW_REDACT_GPU_DEVICE_METADATA:
        result = copy_from_user(&rule, (void __user *)argument, sizeof(rule)) ? -EFAULT :
            na_redact_gpu_mapping(session, &rule, command == NA_FILE_VIEW_REDACT_GPU_DEVICE_METADATA);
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
    case NA_FILE_VIEW_GPU_DRIVER_CONTROL:
        result = argument ? -EINVAL : na_gpu_driver_control(file);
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
    struct seq_file *sequence;
    size_t before;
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
    call->sequence = NULL;
    call->before = 0;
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

/** Limit withholding to an owner's maps/smaps stream, including its current task alias. */
static bool na_gpu_maps_sequence(const struct seq_file *sequence)
{
    struct dentry *entry;
    if (!sequence || !sequence->file || file_inode(sequence->file)->i_sb->s_magic != PROC_SUPER_MAGIC)
        return false;
    entry = sequence->file->f_path.dentry;
    if (!entry || (strcmp(entry->d_name.name, "maps") && strcmp(entry->d_name.name, "smaps")))
        return false;
    return na_gpu_maps_pid_owned(entry->d_parent->d_name.name,
                                 task_tgid_nr(current), task_pid_nr(current));
}

/** Cover direct seq_path and seq_file_path callers while preserving the genuine formatter and exact owner scope. */
static int na_gpu_sequence_entry(struct kretprobe_instance *instance, struct pt_regs *registers,
                                 bool file_argument)
{
    struct na_path_call *call = (void *)instance->data;
    struct seq_file *sequence = (void *)registers->regs[0];
    const struct path *path;
    struct na_view_alias *entry;
    struct inode *inode;
    if (!na_path_route(instance, registers, 1, file_argument))
        return 0;
    if (!READ_ONCE(na_alias_sessions) || __kuid_val(current_uid()) < 10000 ||
        !registers->regs[1] || !na_gpu_maps_sequence(sequence))
        return 1;
    path = file_argument ? &((struct file *)registers->regs[1])->f_path : (void *)registers->regs[1];
    if (!path->dentry || !path->mnt)
        return 1;
    inode = d_inode(path->dentry);
    if (!inode)
        return 1;
    rcu_read_lock();
    hash_for_each_possible_rcu(na_aliases, entry, active, (unsigned long)inode) {
        struct na_view_session *session = entry->session;
        if (entry->alias || file_inode(entry->original) != inode ||
            current->group_leader != session->owner || !na_scope_matches(session))
            continue;
        call->held = get_file(entry->original);
        call->sequence = sequence;
        call->before = sequence->count;
        atomic64_inc(&session->substitutions);
        break;
    }
    rcu_read_unlock();
    return call->held ? 0 : 1;
}
/** Observe file-backed sequence paths, including kernels that call the public file formatter. */
static int na_seq_file_path_entry(struct kretprobe_instance *instance, struct pt_regs *registers)
{ return na_gpu_sequence_entry(instance, registers, true); }
/** Observe maps/smaps kernels that call seq_path directly rather than seq_file_path. */
static int na_seq_path_entry(struct kretprobe_instance *instance, struct pt_regs *registers)
{ return na_gpu_sequence_entry(instance, registers, false); }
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
    if (call->sequence &&
        na_gpu_maps_withhold(call->sequence->buf, call->sequence->size, &call->sequence->count,
                             call->before, (long)registers->regs[0]))
        registers->regs[0] = call->sequence->count == call->sequence->size ?
            (unsigned long)-1 : call->sequence->count - call->before;
    if (call->held) fput(call->held);
    return 0;
}

static struct kretprobe na_path_probes[] = {
    { .kp.symbol_name="seq_file_path", .entry_handler=na_seq_file_path_entry, .handler=na_path_return, .data_size=sizeof(struct na_path_call), .maxactive=256 },
    { .kp.symbol_name="seq_path", .entry_handler=na_seq_path_entry, .handler=na_path_return, .data_size=sizeof(struct na_path_call), .maxactive=256 },
    { .kp.symbol_name="d_path", .entry_handler=na_d_path_entry, .handler=na_path_return, .data_size=sizeof(struct na_path_call), .maxactive=256 },
    { .kp.symbol_name="file_path", .entry_handler=na_file_path_entry, .handler=na_path_return, .data_size=sizeof(struct na_path_call), .maxactive=256 },
};

/** Exempt a live driver call on this exact task while keeping other application threads private. */
static bool na_gpu_driver_active(struct na_view_session *session)
{
    unsigned long flags;
    unsigned int i;
    bool active = false;
    spin_lock_irqsave(&session->gpu_driver_lock, flags);
    for (i = 0; i < NA_GPU_DRIVER_THREADS; ++i)
        if (session->gpu_driver_threads[i].task == current) {
            active = true;
            break;
        }
    spin_unlock_irqrestore(&session->gpu_driver_lock, flags);
    return active;
}

/** Match only an armed device inode in its exact live owner, outside a genuine driver's call scope. */
static bool na_gpu_device_metadata_matches(struct inode *inode)
{
    struct na_view_alias *entry;
    bool matched = false;
    if (!inode || !S_ISCHR(inode->i_mode) || !READ_ONCE(na_alias_sessions) ||
        __kuid_val(current_uid()) < 10000)
        return false;
    rcu_read_lock();
    hash_for_each_possible_rcu(na_aliases, entry, active, (unsigned long)inode) {
        if (!entry->gpu_device_metadata || entry->alias || file_inode(entry->original) != inode ||
            !READ_ONCE(entry->session->gpu_metadata_enabled) ||
            current->group_leader != entry->session->owner || !na_scope_matches(entry->session) ||
            na_gpu_driver_active(entry->session))
            continue;
        matched = true;
        break;
    }
    rcu_read_unlock();
    return matched;
}

/** Read the original userspace syscall class without intercepting or replacing the syscall. */
static int na_gpu_current_query(void)
{
    struct pt_regs *user = task_pt_regs(current);
    int compat = 0;
#ifdef CONFIG_COMPAT
    compat = compat_user_mode(user);
#endif
    return na_gpu_device_query(user->syscallno, compat, user->regs[2], user->regs[3]);
}

/** Mark only pathname attribute queries; descriptor attributes and every driver operation stay unchanged. */
static int na_gpu_getattr_entry(struct kretprobe_instance *instance, struct pt_regs *registers)
{
    const struct path *path = (void *)registers->regs[0];
    bool *withhold = (void *)instance->data;
    if (!READ_ONCE(na_alias_sessions) || __kuid_val(current_uid()) < 10000)
        return 1;
    *withhold = na_gpu_current_query() == NA_GPU_QUERY_STAT && path && path->dentry &&
        na_gpu_device_metadata_matches(d_inode(path->dentry));
    return *withhold ? 0 : 1;
}

/** Restrict permission-query privacy to access syscalls, leaving open and GPU ioctl permissions genuine. */
static int na_gpu_permission_entry(struct kretprobe_instance *instance, struct pt_regs *registers)
{
    bool *withhold = (void *)instance->data;
    if (!READ_ONCE(na_alias_sessions) || __kuid_val(current_uid()) < 10000)
        return 1;
    *withhold = na_gpu_current_query() == NA_GPU_QUERY_ACCESS &&
        na_gpu_device_metadata_matches((void *)registers->regs[0]);
    return *withhold ? 0 : 1;
}

/** Preserve original failures and replace only a successful selected metadata query with unavailable. */
static int na_gpu_metadata_return(struct kretprobe_instance *instance, struct pt_regs *registers)
{
    const bool *withhold = (void *)instance->data;
    if (*withhold && (long)registers->regs[0] == 0)
        registers->regs[0] = (unsigned long)-ENOENT;
    return 0;
}

static struct kretprobe na_gpu_metadata_probes[] = {
    { .kp.symbol_name="vfs_getattr", .entry_handler=na_gpu_getattr_entry, .handler=na_gpu_metadata_return, .data_size=sizeof(bool), .maxactive=256 },
    { .kp.symbol_name="security_inode_permission", .entry_handler=na_gpu_permission_entry, .handler=na_gpu_metadata_return, .data_size=sizeof(bool), .maxactive=256 },
};

/** Advertise device metadata privacy only after both original VFS query interfaces are installed. */
static void na_gpu_metadata_register(void)
{
    int i;
    if (!na_path_available)
        return;
    for (i = 0; i < ARRAY_SIZE(na_gpu_metadata_probes); ++i)
        if (register_kretprobe(&na_gpu_metadata_probes[i]))
            goto failed;
    na_gpu_metadata_available = true;
    return;
failed:
    while (i--)
        unregister_kretprobe(&na_gpu_metadata_probes[i]);
}

/** Remove only this optional complete query set after its privileged session controls have closed. */
static void na_gpu_metadata_unregister(void)
{
    int i;
    if (!na_gpu_metadata_available)
        return;
    na_gpu_metadata_available = false;
    for (i = ARRAY_SIZE(na_gpu_metadata_probes) - 1; i >= 0; --i)
        unregister_kretprobe(&na_gpu_metadata_probes[i]);
}

/** Report actual path-formatter capacity misses independently of ordinary file-content opens. */
static u64 na_path_missed(void)
{
    unsigned int i;
    u64 total = 0;
    for (i = 0; i < ARRAY_SIZE(na_path_probes); ++i) total += READ_ONCE(na_path_probes[i].nmissed);
    if (na_gpu_metadata_available)
        for (i = 0; i < ARRAY_SIZE(na_gpu_metadata_probes); ++i)
            total += READ_ONCE(na_gpu_metadata_probes[i].nmissed);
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

static struct miscdevice na_device = {
    .minor = MISC_DYNAMIC_MINOR,
    .name = na_device_name,
    .fops = &na_control_operations,
    .mode = 0600,
};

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
    na_probe.kp.symbol_name = "do_filp_open";
    na_probe.entry_handler = na_open_entry;
    na_probe.handler = na_open_return;
    na_probe.data_size = sizeof(struct na_open_call);
    na_probe.maxactive = 2048;
    result = register_kretprobe(&na_probe);
    if (result)
        return result;
    na_path_register();
    na_gpu_metadata_register();
    result = misc_register(&na_device);
    if (result) {
        na_gpu_metadata_unregister();
        na_path_unregister();
        unregister_kretprobe(&na_probe);
    }
    return result;
}

/** Module references from controls and view files guarantee no active session or VMA reaches this point. */
static void __exit na_exit(void)
{
    misc_deregister(&na_device);
    na_gpu_metadata_unregister();
    na_path_unregister();
    unregister_kretprobe(&na_probe);
}

module_init(na_init);
module_exit(na_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Experimental namespace-scoped read-only file view");
MODULE_VERSION("0.1.9");
