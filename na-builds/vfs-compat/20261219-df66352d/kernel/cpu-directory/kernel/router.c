// SPDX-License-Identifier: GPL-2.0-only
#include <linux/module.h>
#include <linux/cred.h>
#include <linux/err.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/hashtable.h>
#include <linux/kprobes.h>
#include <linux/magic.h>
#include <linux/math64.h>
#include <linux/mutex.h>
#include <linux/namei.h>
#include <linux/ns_common.h>
#include <linux/nsproxy.h>
#include <linux/pid.h>
#include <linux/proc_ns.h>
#include <linux/rculist.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/version.h>
#include "filesystem.h"
#include "router.h"

struct na_cpu_route {
    struct hlist_node active;
    struct task_struct *task;
    struct file *tree, *namespace_file;
    struct ns_common *space;
    unsigned int uid;
    int descriptor;
    u64 start_ticks;
    const char *prefix;
    size_t prefix_length;
};
static DEFINE_HASHTABLE(na_cpu_routes, 8);
static DEFINE_MUTEX(na_cpu_routes_lock);
static unsigned int na_cpu_route_count;
static bool na_cpu_router_ready;
struct na_cpu_route_scratch {
    char base[PATH_MAX];
    char joined[PATH_MAX];
};
static struct na_cpu_route_scratch na_cpu_route_scratch;
static DEFINE_RAW_SPINLOCK(na_cpu_route_scratch_lock);

/** Resolve a relative open's existing directory under its owner's lock without allocating or dropping references in a probe. */
static const char *na_cpu_route_base(int descriptor, char *buffer)
{
    struct files_struct *files;
    struct fdtable *table;
    struct file *file;
    char *result = ERR_PTR(-EBADF);
    if (descriptor == AT_FDCWD) {
        struct fs_struct *fs = current->fs;
        if (!fs)
            return result;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
        read_seqlock_excl(&fs->seq);
#else
        spin_lock(&fs->lock);
#endif
        result = d_path(&fs->pwd, buffer, PATH_MAX);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
        read_sequnlock_excl(&fs->seq);
#else
        spin_unlock(&fs->lock);
#endif
        return result;
    }
    if (descriptor < 0 || !(files = current->files))
        return result;
    spin_lock(&files->file_lock);
    table = files_fdtable(files);
    if ((unsigned int)descriptor < table->max_fds) {
        file = rcu_dereference_raw(table->fd[descriptor]);
        if (file && S_ISDIR(file_inode(file)->i_mode))
            result = d_path(&file->f_path, buffer, PATH_MAX);
    }
    spin_unlock(&files->file_lock);
    return result;
}

/** Leave parent traversal outside the CPU subtree to the native filesystem instead of trapping it at a detached root. */
static bool na_cpu_route_inside(const char *relative)
{
    unsigned int depth = 0;
    while (*relative) {
        const char *end;
        size_t length;
        while (*relative == '/')
            ++relative;
        if (!*relative)
            break;
        end = strchr(relative, '/');
        length = end ? end - relative : strlen(relative);
        if (length == 2U && relative[0] == '.' && relative[1] == '.') {
            if (!depth)
                return false;
            --depth;
        } else if (!(length == 1U && relative[0] == '.')) {
            ++depth;
        }
        relative += length;
    }
    return true;
}

/** Pin an already installed descriptor while its owner's files pointer and fdtable are both stable. */
static struct file *na_cpu_route_descriptor(struct task_struct *task, int descriptor)
{
    struct file *file = NULL;
    struct files_struct *files;
    struct fdtable *table;
    if (descriptor < 0)
        return NULL;
    task_lock(task);
    files = task->files;
    if (files) {
        spin_lock(&files->file_lock);
        table = files_fdtable(files);
        if ((unsigned int)descriptor < table->max_fds) {
            file = rcu_dereference_raw(table->fd[descriptor]);
            if (file)
                get_file(file);
        }
        spin_unlock(&files->file_lock);
    }
    task_unlock(task);
    return file;
}

/** Check the current process's descriptor without acquiring a transient reference inside the probe. */
static bool na_cpu_route_current_descriptor(const struct na_cpu_route *route)
{
    struct files_struct *files = current->files;
    struct fdtable *table;
    bool matches = false;
    spin_lock(&files->file_lock);
    table = files_fdtable(files);
    if ((unsigned int)route->descriptor < table->max_fds)
        matches = rcu_dereference_raw(table->fd[route->descriptor]) == route->tree;
    spin_unlock(&files->file_lock);
    return matches;
}

/** Match one exact still-live process and its current Unix identity and namespace; inherited children do not match. */
static bool na_cpu_route_matches(const struct na_cpu_route *route)
{
    const struct cred *cred = current_cred();
    struct ns_common *actual;
    bool matches;
    if (current->group_leader != route->task || READ_ONCE(route->task->exit_state) ||
        div_u64(READ_ONCE(route->task->start_boottime), NSEC_PER_SEC / USER_HZ) != route->start_ticks ||
        __kuid_val(cred->uid) != route->uid || __kuid_val(cred->euid) != route->uid ||
        __kuid_val(cred->fsuid) != route->uid || !na_cpu_route_current_descriptor(route))
        return false;
    actual = route->space->ops->get(current);
    matches = actual == route->space;
    if (actual)
        route->space->ops->put(actual);
    return matches;
}

/** Rebase only a bound caller's name within its snapshot's fixed sysfs scope; native failures remain intact. */
static int na_cpu_route_path(struct kprobe *probe, struct pt_regs *registers)
{
    struct filename *name = (void *)registers->regs[1];
    struct na_cpu_route_scratch *scratch;
    struct na_cpu_route *route;
    const char *relative, *base;
    size_t length, base_length, capacity;
    bool scratch_locked = false;
    if (!READ_ONCE(na_cpu_route_count) || IS_ERR_OR_NULL(name))
        return 0;
    rcu_read_lock();
    hash_for_each_possible_rcu(na_cpu_routes, route, active, (unsigned long)current->group_leader) {
        if (!na_cpu_route_matches(route))
            continue;
        if (!name->name || !name->uptr || !name->name[0])
            break;
        raw_spin_lock(&na_cpu_route_scratch_lock);
        scratch_locked = true;
        scratch = &na_cpu_route_scratch;
        if (name->name[0] == '/') {
            base = name->name;
        } else {
            base = na_cpu_route_base((int)registers->regs[0], scratch->base);
            if (IS_ERR(base))
                break;
        }
        if (strncmp(base, route->prefix, route->prefix_length) ||
            (base[route->prefix_length] && base[route->prefix_length] != '/'))
            break;
        relative = base + route->prefix_length;
        while (*relative == '/')
            ++relative;
        if (name->name[0] != '/') {
            base_length = strlen(relative);
            length = strnlen(name->name, PATH_MAX);
            if (base_length + length + 2U > PATH_MAX)
                break;
            memcpy(scratch->joined, relative, base_length);
            if (base_length)
                scratch->joined[base_length++] = '/';
            memcpy(scratch->joined + base_length, name->name, length + 1U);
            relative = scratch->joined;
        }
        length = strnlen(relative, PATH_MAX);
        capacity = name->name == name->iname ? PATH_MAX - offsetof(struct filename, iname) : PATH_MAX;
        if (length >= capacity || !na_cpu_route_inside(relative))
            break;
        /* Keep the original allocation pointer for putname; the replacement always fits its existing buffer. */
        if (length)
            memmove((char *)name->name, relative, length + 1U);
        else
            memcpy((char *)name->name, ".", 2);
        registers->regs[0] = route->descriptor;
        break;
    }
    if (scratch_locked)
        raw_spin_unlock(&na_cpu_route_scratch_lock);
    rcu_read_unlock();
    return 0;
}
static struct kprobe na_cpu_route_probes[] = {
    { .symbol_name = "do_filp_open", .pre_handler = na_cpu_route_path },
    { .symbol_name = "filename_lookup", .pre_handler = na_cpu_route_path },
};

/** Validate the complete binding before publishing it; root control never grants the target extra source-node permissions. */
int na_cpu_router_bind(const struct na_cpu_model_route *request, struct na_cpu_route **output)
{
    struct na_cpu_route *route, *other;
    struct file *target_tree = NULL;
    struct ns_common *actual;
    const struct cred *cred;
    struct pid *pid;
    int result = -EINVAL;
    if (!na_cpu_router_ready)
        return -EOPNOTSUPP;
    if (*output)
        return -EBUSY;
    if (!request->pid || request->uid % 100000U < 10000U || !request->start_ticks)
        return -EINVAL;
    route = kzalloc(sizeof(*route), GFP_KERNEL);
    if (!route)
        return -ENOMEM;
    route->uid = request->uid;
    route->descriptor = request->target_root_fd;
    route->start_ticks = request->start_ticks;
    pid = find_get_pid(request->pid);
    if (!pid) { result = -ESRCH; goto failed; }
    route->task = get_pid_task(pid, PIDTYPE_TGID);
    put_pid(pid);
    if (!route->task) { result = -ESRCH; goto failed; }
    if (READ_ONCE(route->task->exit_state) ||
        div_u64(READ_ONCE(route->task->start_boottime), NSEC_PER_SEC / USER_HZ) != request->start_ticks) {
        result = -ESTALE;
        goto failed;
    }
    rcu_read_lock();
    cred = __task_cred(route->task);
    result = __kuid_val(cred->uid) == route->uid && __kuid_val(cred->euid) == route->uid &&
        __kuid_val(cred->fsuid) == route->uid ? 0 : -ESTALE;
    rcu_read_unlock();
    if (result)
        goto failed;
    result = -EINVAL;
    route->tree = na_cpu_route_descriptor(current, request->root_fd);
    if (!route->tree || !na_cpu_filesystem_is_root(route->tree))
        goto failed;
    route->prefix = na_cpu_filesystem_route_prefix(route->tree);
    if (!route->prefix)
        goto failed;
    route->prefix_length = strlen(route->prefix);
    target_tree = na_cpu_route_descriptor(route->task, request->target_root_fd);
    if (target_tree != route->tree)
        goto failed;
    route->namespace_file = na_cpu_route_descriptor(current, request->namespace_fd);
    if (!route->namespace_file ||
        file_inode(route->namespace_file)->i_sb->s_magic != NSFS_MAGIC ||
        !S_ISREG(file_inode(route->namespace_file)->i_mode))
        goto failed;
    route->space = get_proc_ns(file_inode(route->namespace_file));
    if (!route->space || !route->space->ops || !route->space->ops->get ||
        !route->space->ops->put || route->space->inum != file_inode(route->namespace_file)->i_ino)
        goto failed;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
    if (route->space->ns_type != CLONE_NEWNS)
#else
    if (route->space->ops->type != CLONE_NEWNS)
#endif
        goto failed;
    actual = route->space->ops->get(route->task);
    result = actual == route->space ? 0 : -ESTALE;
    if (actual)
        route->space->ops->put(actual);
    if (result)
        goto failed;
    mutex_lock(&na_cpu_routes_lock);
    hash_for_each_possible(na_cpu_routes, other, active, (unsigned long)route->task) {
        if (other->task == route->task) { result = -EBUSY; goto unlocked; }
    }
    if (na_cpu_route_count >= 256U) { result = -ENOSPC; goto unlocked; }
    hash_add_rcu(na_cpu_routes, &route->active, (unsigned long)route->task);
    ++na_cpu_route_count;
    *output = route;
unlocked:
    mutex_unlock(&na_cpu_routes_lock);
    if (!result) {
        fput(target_tree);
        return 0;
    }
failed:
    if (target_tree)
        fput(target_tree);
    if (route->namespace_file)
        fput(route->namespace_file);
    if (route->tree)
        fput(route->tree);
    if (route->task)
        put_task_struct(route->task);
    kfree(route);
    return result;
}

/** Stop new rewrites, wait for current probe readers, then release only this control's references. */
void na_cpu_router_free(struct na_cpu_route *route)
{
    if (!route)
        return;
    mutex_lock(&na_cpu_routes_lock);
    hash_del_rcu(&route->active);
    --na_cpu_route_count;
    mutex_unlock(&na_cpu_routes_lock);
    synchronize_rcu();
    fput(route->namespace_file);
    fput(route->tree);
    put_task_struct(route->task);
    kfree(route);
}

/** Require both original pathname entry points before reporting any routing capability. */
int na_cpu_router_init(void)
{
    unsigned int index;
    int result;
    for (index = 0; index < ARRAY_SIZE(na_cpu_route_probes); ++index) {
        result = register_kprobe(&na_cpu_route_probes[index]);
        if (result)
            goto failed;
    }
    na_cpu_router_ready = true;
    return 0;
failed:
    while (index--)
        unregister_kprobe(&na_cpu_route_probes[index]);
    return result;
}

/** Unregister only this module's probes after all root sessions have released their routes. */
void na_cpu_router_exit(void)
{
    unsigned int index = ARRAY_SIZE(na_cpu_route_probes);
    na_cpu_router_ready = false;
    while (index--)
        unregister_kprobe(&na_cpu_route_probes[index]);
}
