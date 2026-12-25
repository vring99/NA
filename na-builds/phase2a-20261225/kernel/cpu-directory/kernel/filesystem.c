// SPDX-License-Identifier: GPL-2.0-only
#include <linux/module.h>
#include <linux/err.h>
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/file.h>
#include <linux/fdtable.h>
#include <linux/fs.h>
#include <linux/fs_context.h>
#include <linux/idr.h>
#include <linux/kprobes.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/slab.h>
#include <linux/magic.h>
#include <linux/mm.h>
#include <linux/sched.h>
#include <linux/uaccess.h>
#include <linux/uio.h>
#include <linux/version.h>
#include "filesystem.h"

#define NA_CPU_FS_MAGIC 0x4e414350UL
struct na_cpu_fs_absent_aliases {
    char *paths[NA_CPU_DIRECTORY_EXTERNAL_PATHS];
    unsigned int count;
};
struct na_cpu_fs_snapshot {
    struct na_cpu_directory_tree *tree;
    struct path source;
    struct file *source_reference;
    bool source_system_root;
    struct na_cpu_fs_absent_aliases absent_aliases;
};
static DEFINE_IDA(na_cpu_fs_devices);
static dev_t na_cpu_fs_device_base;
static const struct file_operations na_cpu_fs_directory_file_operations;
static const struct inode_operations na_cpu_fs_directory_operations;
static const struct inode_operations na_cpu_fs_source_operations;
static const struct inode_operations na_cpu_fs_source_directory_operations;
static const struct inode_operations na_cpu_fs_source_link_operations;
static struct file *na_cpu_fs_source_open(struct inode *inode, const char *relative, int flags);

/* NA_CPU_VFS_COMPAT_BEGIN */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0) && LINUX_VERSION_CODE < KERNEL_VERSION(6, 2, 0)
#define NA_CPU_VFS_COMPAT_61 1
#else
#define NA_CPU_VFS_COMPAT_61 0
#endif
#if NA_CPU_VFS_COMPAT_61 || (LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0) && LINUX_VERSION_CODE < KERNEL_VERSION(6, 7, 0))
static __typeof__(&file_open_root) na_cpu_native_open_root __ro_after_init;
static __typeof__(&inode_permission) na_cpu_native_permission __ro_after_init;
static __typeof__(&vfs_get_link) na_cpu_native_get_link __ro_after_init;
#if NA_CPU_VFS_COMPAT_61
static __typeof__(&dentry_open) na_cpu_native_dentry_open __ro_after_init;
static __typeof__(&vfs_getattr) na_cpu_native_getattr __ro_after_init;
static __typeof__(&vfs_iter_read) na_cpu_native_iter_read __ro_after_init;
#endif

/** Resolve the original core VFS functions before publication; disabled probes leave no active hooks or partial table. */
static int na_cpu_fs_vfs_init(void)
{
    static const char *const symbols[] = {
        "file_open_root", "inode_permission", "vfs_get_link",
#if NA_CPU_VFS_COMPAT_61
        "dentry_open", "vfs_getattr", "vfs_iter_read",
#endif
    };
    void *addresses[ARRAY_SIZE(symbols)];
    unsigned int index;
    for (index = 0; index < ARRAY_SIZE(symbols); ++index) {
        struct kprobe probe = {
            .symbol_name = symbols[index],
            .flags = KPROBE_FLAG_DISABLED,
        };
        int result = register_kprobe(&probe);
        if (result) {
            pr_err("cpu_directory_vfs_resolve_failed symbol=%s error=%d\n", symbols[index], result);
            return result;
        }
        addresses[index] = (void *)probe.addr;
        unregister_kprobe(&probe);
        if (!addresses[index]) {
            pr_err("cpu_directory_vfs_resolve_failed symbol=%s error=%d\n", symbols[index], -ENOENT);
            return -ENOENT;
        }
    }
    na_cpu_native_open_root = (__typeof__(&file_open_root))addresses[0];
    na_cpu_native_permission = (__typeof__(&inode_permission))addresses[1];
    na_cpu_native_get_link = (__typeof__(&vfs_get_link))addresses[2];
#if NA_CPU_VFS_COMPAT_61
    na_cpu_native_dentry_open = (__typeof__(&dentry_open))addresses[3];
    na_cpu_native_getattr = (__typeof__(&vfs_getattr))addresses[4];
    na_cpu_native_iter_read = (__typeof__(&vfs_iter_read))addresses[5];
#endif
    return 0;
}
#define file_open_root na_cpu_native_open_root
#define inode_permission na_cpu_native_permission
#define vfs_get_link na_cpu_native_get_link
#if NA_CPU_VFS_COMPAT_61
#define dentry_open na_cpu_native_dentry_open
#define vfs_getattr na_cpu_native_getattr
#define vfs_iter_read na_cpu_native_iter_read
#endif
#else
/** Keep the existing exported VFS calls and loading behavior for every other kernel family. */
static int na_cpu_fs_vfs_init(void)
{
    return 0;
}
#endif
/* NA_CPU_VFS_COMPAT_END */

/** Pin normal or O_PATH descriptors under the owning process's public fdtable lock. */
static struct file *na_cpu_fs_pin_descriptor(int descriptor)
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

/** Acquire only a fully published immutable generation; the source reference is initialized before publication. */
static const struct na_cpu_directory_tree *na_cpu_fs_tree(struct super_block *super)
{
    struct na_cpu_fs_snapshot *snapshot = super->s_fs_info;
    return smp_load_acquire(&snapshot->tree);
}

/** Resolve a lower node in the current caller's real credentials; never override to the installing root credentials. */
static int na_cpu_fs_source_path(struct inode *inode, const char *relative,
                                unsigned int flags, struct path *output, struct file **reference)
{
    struct file *source = na_cpu_fs_source_open(inode, relative,
        O_PATH | O_CLOEXEC | (flags & LOOKUP_FOLLOW ? 0 : O_NOFOLLOW));
    if (IS_ERR(source))
        return PTR_ERR(source);
    *output = source->f_path;
    *reference = source;
    return 0;
}

/** Resolve a path under a pinned source using the current caller's normal DAC and SELinux checks. */
static struct file *na_cpu_fs_open_source_root(const struct path *source, const char *relative, int flags)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0) && LINUX_VERSION_CODE < KERNEL_VERSION(6, 13, 0)
    struct path path;
    struct inode *inode;
    struct file *result;
    unsigned int lookup = flags & O_NOFOLLOW ? 0 : LOOKUP_FOLLOW;
    int error;
    if ((flags & O_ACCMODE) != O_RDONLY || (flags & (O_CREAT | O_TRUNC)))
        return ERR_PTR(-EROFS);
    if (flags & O_DIRECTORY)
        lookup |= LOOKUP_DIRECTORY;
    error = vfs_path_lookup(source->dentry, source->mnt, *relative ? relative : ".", lookup, &path);
    if (error)
        return ERR_PTR(error);
    inode = d_inode(path.dentry);
    if (!inode) {
        error = -ENOENT;
        goto failed;
    }
    if (!(flags & O_PATH)) {
        if (S_ISLNK(inode->i_mode)) {
            error = -ELOOP;
            goto failed;
        }
        error = inode_permission(mnt_idmap(path.mnt), inode, MAY_OPEN | MAY_READ);
        if (error)
            goto failed;
        if ((flags & O_NOATIME) && !inode_owner_or_capable(mnt_idmap(path.mnt), inode)) {
            error = -EPERM;
            goto failed;
        }
    }
    result = dentry_open(&path, flags, current_cred());
    path_put(&path);
    return result;
failed:
    path_put(&path);
    return ERR_PTR(error);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
    return file_open_root(source, *relative ? relative : ".", flags, 0);
#else
    {
        char *buffer = kmalloc(PATH_MAX, GFP_KERNEL), *base, *name;
        struct file *result;
        if (!buffer)
            return ERR_PTR(-ENOMEM);
        base = d_path(source, buffer, PATH_MAX);
        if (IS_ERR(base)) {
            result = ERR_CAST(base);
        } else {
            name = kasprintf(GFP_KERNEL, "%s/%s", base, *relative ? relative : ".");
            result = name ? filp_open(name, flags, 0) : ERR_PTR(-ENOMEM);
            kfree(name);
        }
        kfree(buffer);
        return result;
    }
#endif
}

/** Open the original path normally under this actual caller, without retaining an installer-opened content FD. */
static struct file *na_cpu_fs_source_open(struct inode *inode, const char *relative, int flags)
{
    struct na_cpu_fs_snapshot *snapshot = inode->i_sb->s_fs_info;
    if (!na_cpu_fs_tree(inode->i_sb) || !snapshot->source.dentry)
        return ERR_PTR(-EOPNOTSUPP);
    return na_cpu_fs_open_source_root(&snapshot->source, relative, flags);
}

/** Check source permissions afresh even when a different caller populated the wrapper dentry cache. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
static int na_cpu_fs_source_permission(struct mnt_idmap *idmap, struct inode *inode, int mask)
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
static int na_cpu_fs_source_permission(struct user_namespace *ns, struct inode *inode, int mask)
#else
static int na_cpu_fs_source_permission(struct inode *inode, int mask)
#endif
{
    struct path source;
    struct file *reference;
    int result;
    if (mask & MAY_NOT_BLOCK)
        return -ECHILD;
    result = na_cpu_fs_source_path(inode, inode->i_private, 0, &source, &reference);
    if (result)
        return result;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
    result = inode_permission(mnt_idmap(source.mnt), d_inode(source.dentry), mask);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
    result = inode_permission(mnt_user_ns(source.mnt), d_inode(source.dentry), mask);
#else
    result = inode_permission(d_inode(source.dentry), mask);
#endif
    fput(reference);
    return result;
}

/** Traverse configured virtual parents while native directory reads and every SOURCE leaf keep full caller checks. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
static int na_cpu_fs_directory_permission(struct mnt_idmap *idmap, struct inode *inode, int mask)
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
static int na_cpu_fs_directory_permission(struct user_namespace *ns, struct inode *inode, int mask)
#else
static int na_cpu_fs_directory_permission(struct inode *inode, int mask)
#endif
{
    struct na_cpu_fs_snapshot *snapshot = inode->i_sb->s_fs_info;
    const char *relative = inode->i_private;
    struct path source;
    struct file *reference;
    int result;
    if (!snapshot->source_system_root ||
        (!strncmp(relative, "devices/system/cpu", 18U) &&
         (!relative[18] || relative[18] == '/')))
        return mask & MAY_WRITE ? -EACCES : 0;
    if ((mask & MAY_EXEC) && !(mask & (MAY_READ | MAY_WRITE)))
        return 0;
    if (mask & MAY_NOT_BLOCK)
        return -ECHILD;
    result = na_cpu_fs_source_path(inode, relative, LOOKUP_FOLLOW, &source, &reference);
    if (result)
        return result == -ENOENT || result == -EOPNOTSUPP ? 0 : result;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
    result = inode_permission(mnt_idmap(source.mnt), d_inode(source.dentry), mask);
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
    result = inode_permission(mnt_user_ns(source.mnt), d_inode(source.dentry), mask);
#else
    result = inode_permission(d_inode(source.dentry), mask);
#endif
    fput(reference);
    return result;
}

/** Recheck native metadata through its LSM hook, forwarding only public sync flags and retaining this filesystem's identity. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 3, 0)
static int na_cpu_fs_source_getattr(struct mnt_idmap *idmap, const struct path *path,
                                  struct kstat *stat, u32 mask, unsigned int flags)
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
static int na_cpu_fs_source_getattr(struct user_namespace *ns, const struct path *path,
                                  struct kstat *stat, u32 mask, unsigned int flags)
#else
static int na_cpu_fs_source_getattr(const struct path *path, struct kstat *stat,
                                  u32 mask, unsigned int flags)
#endif
{
    struct inode *inode = d_inode(path->dentry);
    struct path source;
    struct file *reference;
    int result = na_cpu_fs_source_path(inode, inode->i_private, 0, &source, &reference);
    if (result)
        return result;
    result = vfs_getattr(&source, stat, mask, flags & AT_STATX_SYNC_TYPE);
    fput(reference);
    if (!result) {
        stat->dev = inode->i_sb->s_dev;
        stat->ino = inode->i_ino;
    }
    return result;
}

/** Reopen original content in this actual opener's credentials, without retaining an installer-opened file. */
static int na_cpu_fs_source_file_open(struct inode *inode, struct file *file)
{
    struct file *source = na_cpu_fs_source_open(inode, inode->i_private, file->f_flags);
    if (IS_ERR(source))
        return PTR_ERR(source);
    file->private_data = source;
    return 0;
}

/** Release exactly the lower file opened by this caller, including directory descriptors. */
static int na_cpu_fs_source_release(struct inode *inode, struct file *file)
{
    if (file->private_data)
        fput(file->private_data);
    return 0;
}

/** Forward native sysfs reads with caller permissions, user-buffer faults and offsets checked by the public VFS. */
static ssize_t na_cpu_fs_source_read(struct file *file, char __user *output,
                                   size_t capacity, loff_t *offset)
{
    struct file *source = file->private_data;
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 12, 0)
    struct iovec vector = { .iov_base = output, .iov_len = capacity };
    struct iov_iter iterator;
    struct kiocb request;
    ssize_t result;
    if (*offset < 0)
        return -EINVAL;
    result = inode_permission(file_inode(source), MAY_READ);
    if (result)
        return result;
    if (source->f_op->read)
        return source->f_op->read(source, output, capacity, offset);
    if (!source->f_op->read_iter)
        return -EINVAL;
    init_sync_kiocb(&request, source);
    request.ki_pos = *offset;
    memset(&iterator, 0, sizeof(iterator));
    iterator.type = ITER_IOVEC | READ;
    iterator.iov = &vector;
    iterator.nr_segs = 1;
    iterator.count = capacity;
    result = call_read_iter(source, &request, &iterator);
    if (result >= 0)
        *offset = request.ki_pos;
    return result;
#else
    struct iovec vector = {
        .iov_base = output,
        .iov_len = min_t(size_t, capacity, MAX_RW_COUNT)
    };
    struct iov_iter iterator;
    iov_iter_init(&iterator, READ, &vector, 1, vector.iov_len);
    return vfs_iter_read(source, &iterator, offset, 0);
#endif
}

/** Forward native seek restrictions while using the wrapper's file position for SEEK_CUR. */
static loff_t na_cpu_fs_source_seek(struct file *file, loff_t offset, int whence)
{
    struct file *source = file->private_data;
    loff_t result;
    source->f_pos = file->f_pos;
    result = vfs_llseek(source, offset, whence);
    if (result >= 0)
        file->f_pos = result;
    return result;
}

static const struct file_operations na_cpu_fs_source_file_operations = {
    .owner = THIS_MODULE,
    .open = na_cpu_fs_source_file_open,
    .release = na_cpu_fs_source_release,
    .read = na_cpu_fs_source_read,
    .llseek = na_cpu_fs_source_seek,
};

/** Release one copied symlink string through the VFS delayed-call ownership protocol. */
static void na_cpu_fs_free_link(void *link)
{
    kfree(link);
}

/** Keep readlink text unchanged and let a real path walk follow the original source with its native checks. */
static const char *na_cpu_fs_source_link(struct dentry *dentry, struct inode *inode,
                                       struct delayed_call *done)
{
    struct path source;
    struct file *reference;
    struct delayed_call lower_done = {};
    const char *target;
    char *copy;
    int result;
    if (!dentry)
        return ERR_PTR(-ECHILD);
    result = na_cpu_fs_source_path(inode, inode->i_private, 0, &source, &reference);
    if (result)
        return ERR_PTR(result);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
    target = vfs_get_link(source.dentry, &lower_done);
#else
    result = inode_permission(d_inode(source.dentry), MAY_READ);
    target = result ? ERR_PTR(result) :
        d_inode(source.dentry)->i_op->get_link(source.dentry, d_inode(source.dentry), &lower_done);
#endif
    copy = IS_ERR(target) ? ERR_CAST(target) : kstrdup(target, GFP_KERNEL);
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 12, 0)
    if (!IS_ERR_OR_NULL(copy) && current->nameidata && copy[0] != '/') {
        const char *relative = inode->i_private, *part = relative, *cursor = copy;
        int depth = 0;
        bool escaped = false;
        while ((part = strchr(part, '/'))) { ++depth; ++part; }
        while (*cursor) {
            const char *slash = strchr(cursor, '/');
            size_t length = slash ? slash - cursor : strlen(cursor);
            if (length == 2 && cursor[0] == '.' && cursor[1] == '.') {
                if (!depth) { escaped = true; break; }
                --depth;
            } else if (length && !(length == 1 && cursor[0] == '.')) {
                ++depth;
            }
            if (!slash) break;
            cursor = slash + 1;
        }
        if (escaped) {
            struct na_cpu_fs_snapshot *snapshot = inode->i_sb->s_fs_info;
            char *buffer = kmalloc(PATH_MAX, GFP_KERNEL), *base;
            char *absolute = NULL;
            size_t parent = strrchr(relative, '/') ? strrchr(relative, '/') - relative : 0;
            if (buffer) {
                base = d_path(&snapshot->source, buffer, PATH_MAX);
                if (!IS_ERR(base))
                    absolute = kasprintf(GFP_KERNEL, "%s/%.*s/%s", base, (int)parent, relative, copy);
            }
            kfree(buffer);
            kfree(copy);
            copy = absolute ? absolute : ERR_PTR(-ENOMEM);
        }
    }
#endif
    do_delayed_call(&lower_done);
    fput(reference);
    if (!copy)
        return ERR_PTR(-ENOMEM);
    if (!IS_ERR(copy))
        set_delayed_call(done, na_cpu_fs_free_link, copy);
    return copy;
}

/** Never reuse a source lookup across callers or a live source removal/recreation. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
static int na_cpu_fs_source_revalidate(struct inode *directory, const struct qstr *name,
                                     struct dentry *dentry, unsigned int flags)
#else
static int na_cpu_fs_source_revalidate(struct dentry *dentry, unsigned int flags)
#endif
{
    return flags & LOOKUP_RCU ? -ECHILD : 0;
}

static const struct dentry_operations na_cpu_fs_source_dentry_operations = {
    .d_revalidate = na_cpu_fs_source_revalidate,
};

/** Keep configured input bounds while allowing longer unconfigured native sysfs paths to remain delegated. */
static int na_cpu_fs_classify(const struct na_cpu_directory_tree *tree,
                             const struct na_cpu_fs_snapshot *snapshot, const char *path,
                             struct na_cpu_directory_view *view)
{
    unsigned int index;
    int result;
    for (index = 0; index < snapshot->absent_aliases.count; ++index) {
        const char *alias = snapshot->absent_aliases.paths[index];
        size_t length = strlen(alias);
        if (!strncmp(path, alias, length) && (!path[length] || path[length] == '/')) {
            memset(view, 0, sizeof(*view));
            view->path = path;
            view->kind = NA_CPU_DIRECTORY_ABSENT;
            return 0;
        }
    }
    if (strnlen(path, NA_CPU_DIRECTORY_MAX_PATH + 1U) > NA_CPU_DIRECTORY_MAX_PATH) {
        memset(view, 0, sizeof(*view));
        view->path = path;
        view->kind = NA_CPU_DIRECTORY_SOURCE;
        return 0;
    }
    result = na_cpu_directory_lookup(tree, path, view);
    if (result == -EINVAL) {
        /* Native VFS components may include punctuation outside the configuration grammar. */
        memset(view, 0, sizeof(*view));
        view->path = path;
        view->kind = NA_CPU_DIRECTORY_SOURCE;
        return 0;
    }
    return result;
}

/** Initialize ordinary inode timestamps using the API supplied by the unchanged target kernel. */
static void na_cpu_fs_init_times(struct inode *inode)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
    simple_inode_init_ts(inode);
#else
    inode->i_atime = inode->i_mtime = inode->i_ctime = current_time(inode);
#endif
}

/** Read only this inode's immutable configured bytes, keeping ordinary offset and user-copy error semantics. */
static ssize_t na_cpu_fs_read(struct file *file, char __user *output, size_t capacity, loff_t *offset)
{
    struct inode *inode = file_inode(file);
    return simple_read_from_buffer(output, capacity, offset, inode->i_private, i_size_read(inode));
}

/** Keep an explicitly denied configured node present while denying reads even to a privileged test caller. */
static int na_cpu_fs_deny_open(struct inode *inode, struct file *file)
{
    return -EACCES;
}

static const struct file_operations na_cpu_fs_value_operations = {
    .owner = THIS_MODULE,
    .read = na_cpu_fs_read,
    .llseek = generic_file_llseek,
};
static const struct file_operations na_cpu_fs_denied_operations = {
    .owner = THIS_MODULE,
    .open = na_cpu_fs_deny_open,
};

/** Allocate a real inode only after a configured lookup, retaining its immutable bytes or parent path for ordinary VFS calls. */
static struct inode *na_cpu_fs_inode(struct super_block *super, const struct na_cpu_directory_view *view)
{
    struct inode *inode = new_inode(super);
    if (!inode)
        return NULL;
    inode->i_ino = view->identity;
    na_cpu_fs_init_times(inode);
    if (view->kind == NA_CPU_DIRECTORY_DIRECTORY) {
        inode->i_mode = S_IFDIR | 0555;
        inode->i_op = &na_cpu_fs_directory_operations;
        inode->i_fop = &na_cpu_fs_directory_file_operations;
        inode->i_private = (void *)view->path;
        set_nlink(inode, 2);
    } else {
        inode->i_mode = S_IFREG | (view->kind == NA_CPU_DIRECTORY_VALUE ? 0444 : 0);
        inode->i_fop = view->kind == NA_CPU_DIRECTORY_VALUE ?
            &na_cpu_fs_value_operations : &na_cpu_fs_denied_operations;
        inode->i_private = (void *)view->bytes;
        i_size_write(inode, view->length);
    }
    return inode;
}

/** Construct only a caller-resolved source inode; native source ownership and access bits stay intact. */
static struct inode *na_cpu_fs_source_inode(struct inode *directory, const char *relative)
{
    struct path source;
    struct file *reference;
    struct inode *inode, *lower;
    int result = na_cpu_fs_source_path(directory, relative, 0, &source, &reference);
    if (result)
        return ERR_PTR(result);
    lower = d_inode(source.dentry);
    if (!S_ISDIR(lower->i_mode) && !S_ISREG(lower->i_mode) && !S_ISLNK(lower->i_mode)) {
        fput(reference);
        return ERR_PTR(-EOPNOTSUPP);
    }
    inode = new_inode(directory->i_sb);
    if (!inode) {
        fput(reference);
        return ERR_PTR(-ENOMEM);
    }
    inode->i_private = kstrdup(relative, GFP_KERNEL);
    if (!inode->i_private) {
        iput(inode);
        fput(reference);
        return ERR_PTR(-ENOMEM);
    }
    inode->i_ino = lower->i_ino | 0x80000000UL;
    inode->i_mode = lower->i_mode;
    inode->i_uid = lower->i_uid;
    inode->i_gid = lower->i_gid;
    i_size_write(inode, i_size_read(lower));
    na_cpu_fs_init_times(inode);
    if (S_ISDIR(lower->i_mode)) {
        inode->i_op = &na_cpu_fs_source_directory_operations;
        inode->i_fop = &na_cpu_fs_directory_file_operations;
        set_nlink(inode, 2);
    } else if (S_ISLNK(lower->i_mode)) {
        inode->i_op = &na_cpu_fs_source_link_operations;
    } else {
        inode->i_op = &na_cpu_fs_source_operations;
        inode->i_fop = &na_cpu_fs_source_file_operations;
    }
    fput(reference);
    return inode;
}

/** Allocate a bounded relative path without placing PATH_MAX bytes on a kernel stack. */
static char *na_cpu_fs_relative(const char *parent, const char *name, size_t length)
{
    size_t prefix = strlen(parent);
    char *relative;
    if (prefix >= PATH_MAX - 1U ||
        length > PATH_MAX - 1U - prefix - (prefix ? 1U : 0U))
        return ERR_PTR(-ENAMETOOLONG);
    relative = kmalloc(prefix + (prefix ? 1U : 0U) + length + 1U, GFP_KERNEL);
    if (!relative)
        return ERR_PTR(-ENOMEM);
    memcpy(relative, parent, prefix);
    if (prefix)
        relative[prefix++] = '/';
    memcpy(relative + prefix, name, length);
    relative[prefix + length] = 0;
    return relative;
}

/** Resolve one configured or native child and release its temporary path on every outcome. */
static struct dentry *na_cpu_fs_lookup(struct inode *directory, struct dentry *dentry, unsigned int flags)
{
    const struct na_cpu_directory_tree *tree = na_cpu_fs_tree(directory->i_sb);
    const char *parent = directory->i_private;
    struct na_cpu_directory_view view;
    char *relative;
    struct inode *inode;
    int result;
    if (!tree)
        return ERR_PTR(-ENODATA);
    relative = na_cpu_fs_relative(parent, dentry->d_name.name, dentry->d_name.len);
    if (IS_ERR(relative))
        return ERR_CAST(relative);
    result = na_cpu_fs_classify(tree, directory->i_sb->s_fs_info, relative, &view);
    if (result)
        goto failed;
    if (view.kind == NA_CPU_DIRECTORY_SOURCE) {
        inode = na_cpu_fs_source_inode(directory, relative);
        if (IS_ERR(inode)) {
            result = PTR_ERR(inode);
            goto failed;
        }
    } else if (view.kind == NA_CPU_DIRECTORY_ABSENT) {
        inode = NULL;
    } else {
        inode = na_cpu_fs_inode(directory->i_sb, &view);
        if (!inode) {
            result = -ENOMEM;
            goto failed;
        }
    }
    d_add(dentry, inode);
    kfree(relative);
    return NULL;
failed:
    kfree(relative);
    return ERR_PTR(result);
}

static const struct inode_operations na_cpu_fs_directory_operations = {
    .lookup = na_cpu_fs_lookup,
    .permission = na_cpu_fs_directory_permission,
};

static const struct inode_operations na_cpu_fs_source_operations = {
    .permission = na_cpu_fs_source_permission,
    .getattr = na_cpu_fs_source_getattr,
};
static const struct inode_operations na_cpu_fs_source_directory_operations = {
    .lookup = na_cpu_fs_lookup,
    .permission = na_cpu_fs_source_permission,
    .getattr = na_cpu_fs_source_getattr,
};
static const struct inode_operations na_cpu_fs_source_link_operations = {
    .get_link = na_cpu_fs_source_link,
    .getattr = na_cpu_fs_source_getattr,
};

struct na_cpu_fs_source_iterator {
    struct dir_context context;
    struct dir_context *output;
    const struct na_cpu_directory_tree *tree;
    const struct na_cpu_fs_snapshot *snapshot;
    const char *parent;
    loff_t base;
    int error;
};

/** Merge only original SOURCE children; configured values, denials and absences always own their exact names. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
static bool na_cpu_fs_source_emit(struct dir_context *context, const char *name, int length,
                                loff_t offset, u64 ino, unsigned int type)
#else
static int na_cpu_fs_source_emit(struct dir_context *context, const char *name, int length,
                               loff_t offset, u64 ino, unsigned int type)
#endif
{
    struct na_cpu_fs_source_iterator *iterator =
        container_of(context, struct na_cpu_fs_source_iterator, context);
    struct na_cpu_directory_view view;
    char *relative;
    bool emitted;
    if ((length == 1 && name[0] == '.') ||
        (length == 2 && name[0] == '.' && name[1] == '.'))
        goto skipped;
    relative = na_cpu_fs_relative(iterator->parent, name, length);
    if (IS_ERR(relative)) {
        iterator->error = PTR_ERR(relative);
        goto stopped;
    }
    iterator->error = na_cpu_fs_classify(iterator->tree, iterator->snapshot, relative, &view);
    kfree(relative);
    if (iterator->error)
        goto stopped;
    if (view.kind != NA_CPU_DIRECTORY_SOURCE)
        goto skipped;
    iterator->output->pos = iterator->base + offset;
    emitted = dir_emit(iterator->output, name, length, ino | 0x80000000ULL, type);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
    return emitted;
#else
    return emitted ? 0 : -EINVAL;
#endif
skipped:
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
    return true;
#else
    return 0;
#endif
stopped:
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
    return false;
#else
    return -EINVAL;
#endif
}

/** Open the native directory in the enumerating caller's credentials; purely configured new directories need no source. */
static int na_cpu_fs_directory_open(struct inode *inode, struct file *file)
{
    struct file *source = na_cpu_fs_source_open(inode, inode->i_private,
                                                O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (IS_ERR(source)) {
        int result = PTR_ERR(source);
        return result == -EOPNOTSUPP || result == -ENOENT ? 0 : result;
    }
    fput(source);
    return 0;
}

/** Merge configured and native children, restoring each reopened source's VFS file position before enumeration. */
static int na_cpu_fs_iterate(struct file *file, struct dir_context *context)
{
    struct inode *inode = file_inode(file);
    const struct na_cpu_directory_tree *tree = na_cpu_fs_tree(inode->i_sb);
    const char *path = inode->i_private;
    unsigned int *identities = NULL;
    size_t needed = 0, index;
    int result;
    if (!tree)
        return -ENODATA;
    if (!dir_emit_dots(file, context))
        return 0;
    result = strlen(path) > NA_CPU_DIRECTORY_MAX_PATH ? -EOPNOTSUPP :
        na_cpu_directory_children(tree, path, NULL, 0, &needed);
    if (result == -EINVAL)
        result = -EOPNOTSUPP;
    if (result && result != -EOPNOTSUPP)
        return result;
    if (needed) {
        identities = kcalloc(needed, sizeof(*identities), GFP_KERNEL);
        if (!identities)
            return -ENOMEM;
        result = na_cpu_directory_children(tree, path, identities, needed, &needed);
        if (result)
            goto done;
    }
    for (index = 0; index < needed; ++index) {
        struct na_cpu_directory_view view;
        const char *name;
        if ((loff_t)index + 2 < context->pos)
            continue;
        result = na_cpu_directory_get(tree, identities[index], &view);
        if (result)
            goto done;
        name = strrchr(view.path, '/');
        name = name ? name + 1U : view.path;
        if (!dir_emit(context, name, strlen(name), view.identity,
                      view.kind == NA_CPU_DIRECTORY_DIRECTORY ? DT_DIR : DT_REG))
            goto done;
        context->pos = (loff_t)index + 3;
    }
    result = 0;
    {
        struct file *source = na_cpu_fs_source_open(inode, path,
                                                    O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        struct na_cpu_fs_source_iterator iterator = {
            .context = { .actor = na_cpu_fs_source_emit },
            .output = context,
            .tree = tree,
            .snapshot = inode->i_sb->s_fs_info,
            .parent = path,
            .base = (loff_t)needed + 2,
        };
        if (IS_ERR(source)) {
            result = PTR_ERR(source);
            if (result == -EOPNOTSUPP || result == -ENOENT)
                result = 0;
            goto done;
        }
        iterator.context.pos = context->pos > iterator.base ? context->pos - iterator.base : 0;
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 12, 0)
        result = inode_permission(file_inode(source), MAY_READ);
        if (!result && source->f_op->iterate_shared) {
            inode_lock_shared(file_inode(source));
            result = source->f_op->iterate_shared(source, &iterator.context);
            inode_unlock_shared(file_inode(source));
        } else if (!result && source->f_op->iterate) {
            inode_lock(file_inode(source));
            result = source->f_op->iterate(source, &iterator.context);
            inode_unlock(file_inode(source));
        } else if (!result) {
            result = -ENOTDIR;
        }
#else
        source->f_pos = iterator.context.pos;
        result = iterate_dir(source, &iterator.context);
#endif
        fput(source);
        context->pos = iterator.base + iterator.context.pos;
        if (iterator.error)
            result = iterator.error;
    }
done:
    kfree(identities);
    return result;
}

static const struct file_operations na_cpu_fs_directory_file_operations = {
    .owner = THIS_MODULE,
    .open = na_cpu_fs_directory_open,
    .release = na_cpu_fs_source_release,
    .read = generic_read_dir,
    .iterate_shared = na_cpu_fs_iterate,
    .llseek = generic_file_llseek,
};

/** Release only source aliases allocated for this unpublished or retired snapshot. */
static void na_cpu_fs_clear_aliases(struct na_cpu_fs_absent_aliases *aliases)
{
    while (aliases->count)
        kfree(aliases->paths[--aliases->count]);
}

/** Release an independent generation only after VFS has evicted the filesystem's borrowed inode data. */
static void na_cpu_fs_put_super(struct super_block *super)
{
    struct na_cpu_fs_snapshot *snapshot = super->s_fs_info;
    if (snapshot) {
        na_cpu_directory_free(snapshot->tree);
        na_cpu_fs_clear_aliases(&snapshot->absent_aliases);
        if (snapshot->source_reference)
            fput(snapshot->source_reference);
        kfree(snapshot);
    }
    super->s_fs_info = NULL;
}

/** Free only duplicated SOURCE paths after normal VFS inode teardown; configured bytes remain snapshot-owned. */
static void na_cpu_fs_evict_inode(struct inode *inode)
{
    clear_inode(inode);
    if (inode->i_op == &na_cpu_fs_source_operations ||
        inode->i_op == &na_cpu_fs_source_directory_operations ||
        inode->i_op == &na_cpu_fs_source_link_operations)
        kfree(inode->i_private);
}

static const struct super_operations na_cpu_fs_super_operations = {
    .statfs = simple_statfs,
    .put_super = na_cpu_fs_put_super,
    .evict_inode = na_cpu_fs_evict_inode,
};

/** Initialize a distinct read-only filesystem root before its private snapshot is populated and returned. */
static int na_cpu_fs_fill_super(struct super_block *super, void *data, int silent)
{
    struct inode *root;
    super->s_blocksize = PAGE_SIZE;
    super->s_blocksize_bits = PAGE_SHIFT;
    super->s_magic = NA_CPU_FS_MAGIC;
    super->s_op = &na_cpu_fs_super_operations;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
    set_default_d_op(super, &na_cpu_fs_source_dentry_operations);
#else
    super->s_d_op = &na_cpu_fs_source_dentry_operations;
#endif
    super->s_flags |= SB_RDONLY;
    super->s_maxbytes = MAX_LFS_FILESIZE;
    super->s_time_gran = 1;
    super->s_fs_info = kzalloc(sizeof(struct na_cpu_fs_snapshot), GFP_KERNEL);
    if (!super->s_fs_info)
        return -ENOMEM;
    root = new_inode(super);
    if (!root)
        return -ENOMEM;
    root->i_ino = 1;
    root->i_mode = S_IFDIR | 0555;
    root->i_op = &na_cpu_fs_directory_operations;
    root->i_fop = &na_cpu_fs_directory_file_operations;
    root->i_private = (void *)"";
    na_cpu_fs_init_times(root);
    set_nlink(root, 2);
    super->s_root = d_make_root(root);
    if (!super->s_root)
        return -ENOMEM;
    return 0;
}

/** Allocate a distinct dev_t from this filesystem's reserved identifier range using public allocator APIs. */
static int na_cpu_fs_set_super(struct super_block *super, struct fs_context *context)
{
    int identity = ida_alloc_range(&na_cpu_fs_devices, 0, 4095, GFP_KERNEL);
    if (identity < 0)
        return identity;
    super->s_dev = MKDEV(MAJOR(na_cpu_fs_device_base), identity);
    return 0;
}

/** Use the normal fs_context path, preserving LSM mount parsing and independent superblocks without mount_nodev. */
static int na_cpu_fs_get_tree(struct fs_context *context)
{
    struct super_block *super = sget_fc(context, NULL, na_cpu_fs_set_super);
    int result;
    if (IS_ERR(super))
        return PTR_ERR(super);
    result = na_cpu_fs_fill_super(super, NULL, 0);
    if (result) {
        deactivate_locked_super(super);
        return result;
    }
    super->s_flags |= SB_ACTIVE;
    context->root = dget(super->s_root);
    return 0;
}

static const struct fs_context_operations na_cpu_fs_context_operations = {
    .get_tree = na_cpu_fs_get_tree,
};

/** Require normal administrative mount authorization before exposing the honest custom filesystem. */
static int na_cpu_fs_init_context(struct fs_context *context)
{
    if (!capable(CAP_SYS_ADMIN))
        return -EPERM;
    context->ops = &na_cpu_fs_context_operations;
    return 0;
}

/** Pair only this filesystem's dev_t allocator with ordinary superblock teardown. */
static void na_cpu_fs_kill_super(struct super_block *super)
{
    unsigned int identity = MINOR(super->s_dev);
    generic_shutdown_super(super);
    ida_free(&na_cpu_fs_devices, identity);
}

static struct file_system_type na_cpu_fs_type = {
    .owner = THIS_MODULE,
    .name = NULL,
    .init_fs_context = na_cpu_fs_init_context,
    .kill_sb = na_cpu_fs_kill_super,
};

/** Return a detached tree FD only where normal dentry_open is exported; 5.10 requires the supported mount/attach path. */
int na_cpu_filesystem_open(const struct na_cpu_directory_tree *tree)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 12, 0)
    return tree ? -EOPNOTSUPP : -ENODATA;
#else
    struct na_cpu_directory_tree *copy = NULL;
    struct na_cpu_directory_view root;
    struct vfsmount *mount;
    struct file *file;
    struct path path;
    int descriptor, result;
    if (!tree)
        return -ENODATA;
    result = na_cpu_directory_clone(tree, &copy);
    if (result)
        return result;
    descriptor = get_unused_fd_flags(O_CLOEXEC);
    if (descriptor < 0) {
        na_cpu_directory_free(copy);
        return descriptor;
    }
    mount = kern_mount(&na_cpu_fs_type);
    if (IS_ERR(mount)) {
        put_unused_fd(descriptor);
        na_cpu_directory_free(copy);
        return PTR_ERR(mount);
    }
    mount->mnt_flags |= MNT_READONLY | MNT_NOSUID | MNT_NODEV | MNT_NOEXEC;
    smp_store_release(&((struct na_cpu_fs_snapshot *)mount->mnt_sb->s_fs_info)->tree, copy);
    result = na_cpu_directory_lookup(copy, "", &root);
    if (!result)
        d_inode(mount->mnt_root)->i_private = (void *)root.path;
    if (result)
        goto failed;
    path.mnt = mount;
    path.dentry = mount->mnt_root;
    file = dentry_open(&path, O_RDONLY | O_DIRECTORY | O_CLOEXEC, current_cred());
    if (IS_ERR(file)) { result = PTR_ERR(file); goto failed; }
    fd_install(descriptor, file);
    kern_unmount(mount);
    return descriptor;
failed:
    put_unused_fd(descriptor);
    kern_unmount(mount);
    return result;
#endif
}

/** Restrict source attachment to the original CPU root or the explicitly supported /sys root. */
static int na_cpu_fs_source_scope(struct file *source, bool *system_root)
{
    char *buffer = kmalloc(PATH_MAX, GFP_KERNEL);
    char *path;
    int result = 0;
    if (!buffer)
        return -ENOMEM;
    path = d_path(&source->f_path, buffer, PATH_MAX);
    if (IS_ERR(path))
        result = PTR_ERR(path);
    else if (!strcmp(path, "/sys"))
        *system_root = true;
    else if (strcmp(path, "/sys/devices/system/cpu"))
        result = -EINVAL;
    kfree(buffer);
    return result;
}

/** Resolve only selected fixed missing leaves through native parent symlinks before publishing a /sys snapshot. */
static int na_cpu_fs_prepare_aliases(struct file *source, const struct na_cpu_directory_tree *tree,
                                    struct na_cpu_fs_absent_aliases *aliases)
{
    char *buffer = kmalloc(PATH_MAX, GFP_KERNEL);
    unsigned int index;
    int result = 0;
    if (!buffer)
        return -ENOMEM;
    for (index = 0; index < NA_CPU_DIRECTORY_EXTERNAL_PATHS; ++index) {
        const char *path = na_cpu_directory_external_path(index), *slash;
        struct na_cpu_directory_view view;
        struct file *parent;
        char *directory, *canonical, *alias;
        result = na_cpu_directory_lookup(tree, path, &view);
        if (result == -ENOENT) {
            result = 0;
            continue;
        }
        if (result)
            break;
        if (view.kind != NA_CPU_DIRECTORY_ABSENT)
            continue;
        slash = strrchr(path, '/');
        directory = kstrndup(path, slash - path, GFP_KERNEL);
        if (!directory) { result = -ENOMEM; break; }
        parent = na_cpu_fs_open_source_root(&source->f_path, directory,
                                           O_PATH | O_DIRECTORY | O_CLOEXEC);
        kfree(directory);
        if (IS_ERR(parent)) {
            result = PTR_ERR(parent);
            if (result == -ENOENT || result == -ENOTDIR) { result = 0; continue; }
            break;
        }
        canonical = d_path(&parent->f_path, buffer, PATH_MAX);
        if (IS_ERR(canonical)) {
            result = PTR_ERR(canonical);
        } else if (file_inode(parent)->i_sb != file_inode(source)->i_sb ||
                   strncmp(canonical, "/sys/", 5U)) {
            result = -EXDEV;
        } else if (strlen(canonical + 5U) + strlen(slash) >= PATH_MAX) {
            result = -ENAMETOOLONG;
        } else {
            alias = kasprintf(GFP_KERNEL, "%s%s", canonical + 5U, slash);
            if (!alias)
                result = -ENOMEM;
            else if (!strcmp(alias, path))
                kfree(alias);
            else
                aliases->paths[aliases->count++] = alias;
        }
        fput(parent);
        if (result)
            break;
    }
    kfree(buffer);
    if (result)
        na_cpu_fs_clear_aliases(aliases);
    return result;
}

/** Publish a copied generation and validated sysfs reference without capturing the installer's credentials. */
int na_cpu_filesystem_attach_source(const struct na_cpu_directory_tree *tree, int root_fd, int source_fd)
{
    struct na_cpu_directory_tree *copy = NULL;
    struct na_cpu_fs_absent_aliases aliases = {};
    struct super_block *super;
    struct file *root, *source = NULL;
    struct na_cpu_fs_snapshot *snapshot;
    bool system_root = false;
    int result;
    if (!tree)
        return -ENODATA;
    root = na_cpu_fs_pin_descriptor(root_fd);
    if (!root)
        return -EBADF;
    super = file_inode(root)->i_sb;
    if (super->s_type != &na_cpu_fs_type || root->f_path.dentry != super->s_root ||
        !S_ISDIR(file_inode(root)->i_mode)) {
        result = -EINVAL;
        goto done;
    }
    snapshot = super->s_fs_info;
    if (source_fd >= 0) {
        source = na_cpu_fs_pin_descriptor(source_fd);
        if (!source) { result = -EBADF; goto done; }
        if (!S_ISDIR(file_inode(source)->i_mode) ||
            file_inode(source)->i_sb->s_magic != SYSFS_MAGIC) {
            result = -EINVAL;
            goto done;
        }
        result = na_cpu_fs_source_scope(source, &system_root);
        if (result)
            goto done;
    }
    result = na_cpu_directory_clone(tree, &copy);
    if (result)
        goto done;
    if (source && system_root) {
        result = na_cpu_fs_prepare_aliases(source, copy, &aliases);
        if (result) {
            na_cpu_directory_free(copy);
            goto done;
        }
    }
    inode_lock(file_inode(root));
    if (READ_ONCE(snapshot->tree)) {
        na_cpu_directory_free(copy);
        result = -EBUSY;
    } else {
        if (source) {
            snapshot->source = source->f_path;
            snapshot->source_reference = get_file(source);
            snapshot->source_system_root = system_root;
        }
        snapshot->absent_aliases = aliases;
        aliases.count = 0;
        smp_store_release(&snapshot->tree, copy);
    }
    inode_unlock(file_inode(root));
done:
    na_cpu_fs_clear_aliases(&aliases);
    if (source)
        fput(source);
    fput(root);
    return result;
}

/** Keep the original configured-only attachment ABI unchanged. */
int na_cpu_filesystem_attach(const struct na_cpu_directory_tree *tree, int root_fd)
{
    return na_cpu_filesystem_attach_source(tree, root_fd, -1);
}

/** Validate a route's already-owned directory descriptor without changing any filesystem identity. */
bool na_cpu_filesystem_is_root(struct file *file)
{
    struct super_block *super = file_inode(file)->i_sb;
    return super->s_type == &na_cpu_fs_type && file->f_path.dentry == super->s_root &&
        S_ISDIR(file_inode(file)->i_mode) && na_cpu_fs_tree(super);
}

/** Return the immutable validated route prefix while the caller retains the root descriptor. */
const char *na_cpu_filesystem_route_prefix(struct file *file)
{
    struct na_cpu_fs_snapshot *snapshot;
    if (!na_cpu_filesystem_is_root(file))
        return NULL;
    snapshot = file_inode(file)->i_sb->s_fs_info;
    return snapshot->source_system_root ? "/sys" : "/sys/devices/system/cpu";
}

/** Borrow the immutable committed directory tree while the caller retains the pinned root descriptor. */
const struct na_cpu_directory_tree *na_cpu_filesystem_tree(struct file *file)
{
    if (!na_cpu_filesystem_is_root(file))
        return NULL;
    return na_cpu_fs_tree(file_inode(file)->i_sb);
}

/** Expose the filesystem under the installation-owned random name while keeping root-only control authorization. */
int na_cpu_filesystem_init(const char *name)
{
    int result;
    if (!name || !name[0])
        return -EINVAL;
    result = na_cpu_fs_vfs_init();
    if (result)
        return result;
    result = alloc_chrdev_region(&na_cpu_fs_device_base, 0, 4096, name);
    if (result)
        return result;
    na_cpu_fs_type.name = name;
    result = register_filesystem(&na_cpu_fs_type);
    if (result)
        unregister_chrdev_region(na_cpu_fs_device_base, 4096);
    return result;
}

/** Normal filesystem references prevent this call from running while an issued snapshot FD remains open. */
void na_cpu_filesystem_exit(void)
{
    unregister_filesystem(&na_cpu_fs_type);
    unregister_chrdev_region(na_cpu_fs_device_base, 4096);
    ida_destroy(&na_cpu_fs_devices);
}
