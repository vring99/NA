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
#ifdef CONFIG_ARM64
#include <linux/compat.h>
#include <linux/sched/task_stack.h>
#include <asm/ptrace.h>
#include <asm/sysreg.h>
#include <asm/unistd.h>
#ifndef SYS_MIDR_EL1
#define SYS_MIDR_EL1 sys_reg(3, 0, 0, 0, 0)
#endif
#ifndef SYS_REVIDR_EL1
#define SYS_REVIDR_EL1 sys_reg(3, 0, 0, 0, 6)
#endif
#endif
#include "filesystem.h"
#include "router.h"

#ifdef CONFIG_ARM64
struct na_cpu_mrs_entry {
    u64 midr;
    u64 revidr;
    u8 has_midr;
    u8 has_revidr;
};

struct na_cpu_mrs_table {
    unsigned int count;
    struct na_cpu_mrs_entry cpus[];
};

struct na_cpu_mrs_state {
    struct pt_regs *target_regs;
    u64 value;
    u32 rt;
};
#endif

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
#ifdef CONFIG_ARM64
    struct na_cpu_mrs_table *mrs;
#endif
};
static DEFINE_HASHTABLE(na_cpu_routes, 8);
static DEFINE_MUTEX(na_cpu_routes_lock);
static unsigned int na_cpu_route_count;
static bool na_cpu_router_ready;
#ifdef CONFIG_ARM64
static unsigned int na_cpu_mrs_count;
static bool na_cpu_mrs_ready;
#endif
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

static struct kprobe na_cpu_route_probes[2];

/** 仅在 stat/lstat/fstatat/statx 系统调用上下文返回 true；放行 openat 与 faccessat 以保留 GPU 驱动初始化。 */
static bool na_is_stat_syscall(void)
{
#ifdef CONFIG_ARM64
    const struct pt_regs *uregs = task_pt_regs(current);
    long nr;
    if (!uregs)
        return false;
    nr = uregs->syscallno;
#ifdef CONFIG_COMPAT
    if (is_compat_task())
        return nr == 106L || nr == 107L || nr == 195L || nr == 196L || nr == 327L || nr == 397L;
#endif
    return nr == __NR_newfstatat || nr == __NR_statx;
#else
    return false;
#endif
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
            (base[route->prefix_length] && base[route->prefix_length] != '/')) {
            if (route->prefix_length == 17U && !strcmp(route->prefix, "/vendor/etc/vintf") &&
                ((!strncmp(base, "/odm/etc/vintf", 14U) && (!base[14U] || base[14U] == '/')) ||
                 (!strncmp(base, "/sys/class/kgsl/kgsl-3d0", 24U) && (!base[24U] || base[24U] == '/')) ||
                 (probe == &na_cpu_route_probes[1] && !strcmp(base, "/dev/kgsl-3d0") && na_is_stat_syscall()))) {
                capacity = name->name == name->iname ? PATH_MAX - offsetof(struct filename, iname) : PATH_MAX;
                if (capacity > 12U) {
                    memcpy((char *)name->name, ".absent_odm", 12U);
                    registers->regs[0] = route->descriptor;
                }
                break;
            }
            raw_spin_unlock(&na_cpu_route_scratch_lock);
            scratch_locked = false;
            continue;
        }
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
        if (length >= capacity)
            break;
        if (!na_cpu_route_inside(relative)) {
            /* 同一进程可能同时绑定 /sys 与 /vendor/etc/vintf（负责隐藏 /sys/class/kgsl/kgsl-3d0），
             * 未命中 CPU/soc0 白名单时必须继续检查后续路由，避免提前 break 导致 KGSL 节点泄漏。 */
            raw_spin_unlock(&na_cpu_route_scratch_lock);
            scratch_locked = false;
            continue;
        }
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
static struct kprobe na_cpu_route_probes[2] = {
    { .symbol_name = "do_filp_open", .pre_handler = na_cpu_route_path },
    { .symbol_name = "filename_lookup", .pre_handler = na_cpu_route_path },
};

#ifdef CONFIG_ARM64
/** Parse one bounded hexadecimal or decimal register snapshot value without synthesizing missing values. */
static bool na_cpu_mrs_parse_value(const struct na_cpu_directory_view *view, u64 *output)
{
    char text[33];
    size_t start = 0, end;
    const char *bytes;
    if (view->kind != NA_CPU_DIRECTORY_VALUE || !view->bytes || !view->length || view->length > 32U)
        return false;
    bytes = view->bytes;
    end = view->length;
    while (start < end && (bytes[start] == ' ' || bytes[start] == '\t'))
        ++start;
    while (end > start && (bytes[end - 1U] == '\n' || bytes[end - 1U] == '\r' ||
                           bytes[end - 1U] == ' ' || bytes[end - 1U] == '\t'))
        --end;
    if (end <= start)
        return false;
    memcpy(text, bytes + start, end - start);
    text[end - start] = 0;
    return kstrtou64(text, 0, output) == 0;
}

/** Snapshot configured per-core MIDR_EL1/REVIDR_EL1 values from the immutable directory tree at bind time. */
static struct na_cpu_mrs_table *na_cpu_mrs_build(const struct na_cpu_directory_tree *tree, bool system_root)
{
    const char *prefix = system_root ? "devices/system/cpu/" : "";
    struct na_cpu_mrs_table *table;
    char path[NA_CPU_DIRECTORY_MAX_PATH + 1U];
    unsigned int cpu, limit = 0;
    bool found_any = false;
    if (!tree)
        return NULL;
    for (cpu = 0; cpu < 256U; ++cpu) {
        struct na_cpu_directory_view view;
        int len = snprintf(path, sizeof(path), "%scpu%u/regs/identification/midr_el1", prefix, cpu);
        if (len > 0 && len < (int)sizeof(path) && !na_cpu_directory_lookup(tree, path, &view) &&
            view.kind == NA_CPU_DIRECTORY_VALUE) {
            limit = cpu + 1U;
            found_any = true;
            continue;
        }
        len = snprintf(path, sizeof(path), "%scpu%u/regs/identification/revidr_el1", prefix, cpu);
        if (len > 0 && len < (int)sizeof(path) && !na_cpu_directory_lookup(tree, path, &view) &&
            view.kind == NA_CPU_DIRECTORY_VALUE) {
            limit = cpu + 1U;
            found_any = true;
        }
    }
    if (!found_any)
        return NULL;
    table = kzalloc(struct_size(table, cpus, limit), GFP_KERNEL);
    if (!table)
        return NULL;
    table->count = limit;
    found_any = false;
    for (cpu = 0; cpu < limit; ++cpu) {
        struct na_cpu_directory_view view;
        u64 value = 0;
        int len = snprintf(path, sizeof(path), "%scpu%u/regs/identification/midr_el1", prefix, cpu);
        if (len > 0 && len < (int)sizeof(path) && !na_cpu_directory_lookup(tree, path, &view) &&
            na_cpu_mrs_parse_value(&view, &value)) {
            table->cpus[cpu].midr = value;
            table->cpus[cpu].has_midr = 1U;
            found_any = true;
        }
        len = snprintf(path, sizeof(path), "%scpu%u/regs/identification/revidr_el1", prefix, cpu);
        if (len > 0 && len < (int)sizeof(path) && !na_cpu_directory_lookup(tree, path, &view) &&
            na_cpu_mrs_parse_value(&view, &value)) {
            table->cpus[cpu].revidr = value;
            table->cpus[cpu].has_revidr = 1U;
            found_any = true;
        }
    }
    if (!found_any) {
        kfree(table);
        return NULL;
    }
    return table;
}

/** Match current's UID and mount namespace against a parent route for MRS emulation in forked children. */
static bool na_cpu_mrs_cred_ns_match(const struct na_cpu_route *route)
{
    const struct cred *cred = current_cred();
    struct ns_common *actual;
    bool matches;
    if (READ_ONCE(route->task->exit_state) ||
        div_u64(READ_ONCE(route->task->start_boottime), NSEC_PER_SEC / USER_HZ) != route->start_ticks ||
        __kuid_val(cred->uid) != route->uid || __kuid_val(cred->euid) != route->uid ||
        __kuid_val(cred->fsuid) != route->uid)
        return false;
    actual = route->space->ops->get(current);
    matches = actual == route->space;
    if (actual)
        route->space->ops->put(actual);
    return matches;
}

/** Find an active route for current or its recent real_parent chain; path routing remains exact-process only. */
static struct na_cpu_route *na_cpu_mrs_find_route(void)
{
    struct task_struct *leader = current->group_leader;
    struct task_struct *task;
    struct na_cpu_route *route;
    unsigned int depth;
    hash_for_each_possible_rcu(na_cpu_routes, route, active, (unsigned long)leader) {
        if (route->mrs && na_cpu_route_matches(route))
            return route;
    }
    task = leader;
    for (depth = 0; depth < 8U; ++depth) {
        struct task_struct *parent = rcu_dereference(task->real_parent);
        struct task_struct *parent_leader;
        if (!parent || parent == task || parent->tgid <= 1)
            break;
        parent_leader = parent->group_leader;
        if (!parent_leader)
            break;
        hash_for_each_possible_rcu(na_cpu_routes, route, active, (unsigned long)parent_leader) {
            if (route->mrs && route->task == parent_leader && na_cpu_mrs_cred_ns_match(route))
                return route;
        }
        task = parent_leader;
    }
    return NULL;
}

/** Capture a bound process's (or its forked child's) emulated MIDR_EL1/REVIDR_EL1 read for the executing CPU. */
static int na_cpu_mrs_entry(struct kretprobe_instance *instance, struct pt_regs *registers)
{
    struct na_cpu_mrs_state *state = (struct na_cpu_mrs_state *)instance->data;
    struct pt_regs *target_regs;
    struct na_cpu_route *route;
    u32 sys_reg, rt;
    unsigned int cpu;
    bool matched = false;
    if (!READ_ONCE(na_cpu_mrs_count))
        return 1;
    target_regs = (struct pt_regs *)registers->regs[0];
    sys_reg = (u32)registers->regs[1];
    rt = (u32)registers->regs[2];
    if (!target_regs || !user_mode(target_regs) || compat_user_mode(target_regs) || rt >= 31U)
        return 1;
    if (sys_reg != SYS_MIDR_EL1 && sys_reg != SYS_REVIDR_EL1)
        return 1;
    cpu = raw_smp_processor_id();
    rcu_read_lock();
    route = na_cpu_mrs_find_route();
    if (route && route->mrs && cpu < route->mrs->count) {
        const struct na_cpu_mrs_entry *entry = &route->mrs->cpus[cpu];
        if (sys_reg == SYS_MIDR_EL1 && entry->has_midr) {
            state->target_regs = target_regs;
            state->value = entry->midr;
            state->rt = rt;
            matched = true;
        } else if (sys_reg == SYS_REVIDR_EL1 && entry->has_revidr) {
            state->target_regs = target_regs;
            state->value = entry->revidr;
            state->rt = rt;
            matched = true;
        }
    }
    rcu_read_unlock();
    return matched ? 0 : 1;
}

/** Apply the captured per-core register value only when do_emulate_mrs succeeded and skipped the faulting instruction. */
static int na_cpu_mrs_ret(struct kretprobe_instance *instance, struct pt_regs *registers)
{
    struct na_cpu_mrs_state *state = (struct na_cpu_mrs_state *)instance->data;
    if (regs_return_value(registers) != 0 || !state->target_regs || state->rt >= 31U)
        return 0;
    state->target_regs->regs[state->rt] = state->value;
    return 0;
}

static struct kretprobe na_cpu_mrs_probe = {
    .kp.symbol_name = "do_emulate_mrs",
    .entry_handler = na_cpu_mrs_entry,
    .handler = na_cpu_mrs_ret,
    .data_size = sizeof(struct na_cpu_mrs_state),
    .maxactive = 64,
};
#endif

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
#ifdef CONFIG_ARM64
    route->mrs = (route->prefix_length == 17U && !strcmp(route->prefix, "/vendor/etc/vintf")) ? NULL :
        na_cpu_mrs_build(na_cpu_filesystem_tree(route->tree), route->prefix_length == 4U);
#endif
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
        if (other->task == route->task && !strcmp(other->prefix, route->prefix)) { result = -EBUSY; goto unlocked; }
    }
    if (na_cpu_route_count >= 256U) { result = -ENOSPC; goto unlocked; }
    hash_add_rcu(na_cpu_routes, &route->active, (unsigned long)route->task);
    ++na_cpu_route_count;
#ifdef CONFIG_ARM64
    if (route->mrs)
        ++na_cpu_mrs_count;
#endif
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
#ifdef CONFIG_ARM64
    kfree(route->mrs);
#endif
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
#ifdef CONFIG_ARM64
    if (route->mrs)
        --na_cpu_mrs_count;
#endif
    mutex_unlock(&na_cpu_routes_lock);
    synchronize_rcu();
#ifdef CONFIG_ARM64
    kfree(route->mrs);
#endif
    fput(route->namespace_file);
    fput(route->tree);
    put_task_struct(route->task);
    kfree(route);
}

/** Require both original pathname entry points before reporting any routing capability; MRS probe is best-effort. */
int na_cpu_router_init(void)
{
    unsigned int index;
    int result;
    for (index = 0; index < ARRAY_SIZE(na_cpu_route_probes); ++index) {
        result = register_kprobe(&na_cpu_route_probes[index]);
        if (result)
            goto failed;
    }
#ifdef CONFIG_ARM64
    if (register_kretprobe(&na_cpu_mrs_probe) == 0)
        na_cpu_mrs_ready = true;
    else
        na_cpu_mrs_ready = false;
#endif
    na_cpu_router_ready = true;
    return 0;
failed:
    while (index--)
        unregister_kprobe(&na_cpu_route_probes[index]);
    return result;
}

/** Report whether the best-effort arm64 do_emulate_mrs kretprobe registered successfully. */
bool na_cpu_router_mrs_ready(void)
{
#ifdef CONFIG_ARM64
    return READ_ONCE(na_cpu_mrs_ready);
#else
    return false;
#endif
}

/** Unregister only this module's probes after all root sessions have released their routes. */
void na_cpu_router_exit(void)
{
    unsigned int index = ARRAY_SIZE(na_cpu_route_probes);
    na_cpu_router_ready = false;
#ifdef CONFIG_ARM64
    if (na_cpu_mrs_ready) {
        unregister_kretprobe(&na_cpu_mrs_probe);
        na_cpu_mrs_ready = false;
    }
#endif
    while (index--)
        unregister_kprobe(&na_cpu_route_probes[index]);
}
