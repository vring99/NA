// SPDX-License-Identifier: GPL-2.0-only
#include <linux/module.h>
#include <linux/err.h>
#include <linux/capability.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/mount.h>
#include <linux/namei.h>
#include <linux/slab.h>
#include <linux/version.h>
#include "filesystem.h"

#define NA_CPU_FS_MAGIC 0x4e414350UL
static const struct file_operations na_cpu_fs_directory_file_operations;
static const struct inode_operations na_cpu_fs_directory_operations;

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

/** Resolve a complete configured child without constructing or pinning a separate population of dentries. */
static struct dentry *na_cpu_fs_lookup(struct inode *directory, struct dentry *dentry, unsigned int flags)
{
    const struct na_cpu_directory_tree *tree = smp_load_acquire(&directory->i_sb->s_fs_info);
    const char *parent = directory->i_private;
    struct na_cpu_directory_view view;
    char relative[NA_CPU_DIRECTORY_MAX_PATH + 1U];
    size_t prefix = strlen(parent);
    struct inode *inode;
    int result;
    if (!tree)
        return ERR_PTR(-ENODATA);
    if (prefix >= NA_CPU_DIRECTORY_MAX_PATH ||
        dentry->d_name.len > NA_CPU_DIRECTORY_MAX_PATH - prefix - (prefix ? 1U : 0U))
        return ERR_PTR(-ENAMETOOLONG);
    memcpy(relative, parent, prefix);
    if (prefix)
        relative[prefix++] = '/';
    memcpy(relative + prefix, dentry->d_name.name, dentry->d_name.len);
    relative[prefix + dentry->d_name.len] = 0;
    result = na_cpu_directory_lookup(tree, relative, &view);
    if (result)
        return ERR_PTR(result);
    if (view.kind == NA_CPU_DIRECTORY_SOURCE)
        return ERR_PTR(-EOPNOTSUPP);
    if (view.kind == NA_CPU_DIRECTORY_ABSENT) {
        d_add(dentry, NULL);
        return NULL;
    }
    inode = na_cpu_fs_inode(directory->i_sb, &view);
    if (!inode)
        return ERR_PTR(-ENOMEM);
    d_add(dentry, inode);
    return NULL;
}

static const struct inode_operations na_cpu_fs_directory_operations = {
    .lookup = na_cpu_fs_lookup,
};

/** Enumerate the immutable immediate-child sequence independently of which dentries have already been looked up. */
static int na_cpu_fs_iterate(struct file *file, struct dir_context *context)
{
    struct inode *inode = file_inode(file);
    const struct na_cpu_directory_tree *tree = smp_load_acquire(&inode->i_sb->s_fs_info);
    const char *path = inode->i_private;
    unsigned int *identities = NULL;
    size_t needed = 0, index;
    int result;
    if (!tree)
        return -ENODATA;
    if (!dir_emit_dots(file, context))
        return 0;
    result = na_cpu_directory_children(tree, path, NULL, 0, &needed);
    if (result || !needed)
        return result;
    identities = kcalloc(needed, sizeof(*identities), GFP_KERNEL);
    if (!identities)
        return -ENOMEM;
    result = na_cpu_directory_children(tree, path, identities, needed, &needed);
    if (result)
        goto done;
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
            break;
        context->pos = (loff_t)index + 3;
    }
    result = 0;
done:
    kfree(identities);
    return result;
}

static const struct file_operations na_cpu_fs_directory_file_operations = {
    .owner = THIS_MODULE,
    .read = generic_read_dir,
    .iterate_shared = na_cpu_fs_iterate,
    .llseek = generic_file_llseek,
};

/** Release an independent generation only after VFS has evicted the filesystem's borrowed inode data. */
static void na_cpu_fs_put_super(struct super_block *super)
{
    na_cpu_directory_free(super->s_fs_info);
    super->s_fs_info = NULL;
}

static const struct super_operations na_cpu_fs_super_operations = {
    .statfs = simple_statfs,
    .put_super = na_cpu_fs_put_super,
};

/** Initialize a distinct read-only filesystem root before its private snapshot is populated and returned. */
static int na_cpu_fs_fill_super(struct super_block *super, void *data, int silent)
{
    struct inode *root;
    super->s_blocksize = PAGE_SIZE;
    super->s_blocksize_bits = PAGE_SHIFT;
    super->s_magic = NA_CPU_FS_MAGIC;
    super->s_op = &na_cpu_fs_super_operations;
    super->s_flags |= SB_RDONLY;
    super->s_maxbytes = MAX_LFS_FILESIZE;
    super->s_time_gran = 1;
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

/** Let the normal privileged mount API establish real filesystem labels before the root control attaches any configured data. */
static struct dentry *na_cpu_fs_mount(struct file_system_type *type, int flags,
                                    const char *name, void *data)
{
    if (!capable(CAP_SYS_ADMIN))
        return ERR_PTR(-EPERM);
    return mount_nodev(type, flags, data, na_cpu_fs_fill_super);
}

static struct file_system_type na_cpu_fs_type = {
    .owner = THIS_MODULE,
    .name = "na_cpu_directory",
    .mount = na_cpu_fs_mount,
    .kill_sb = kill_anon_super,
};

/** Copy the committed image, construct a private read-only tree and install only its ordinary directory descriptor. */
int na_cpu_filesystem_open(const struct na_cpu_directory_tree *tree)
{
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
    mount->mnt_sb->s_fs_info = copy;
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
}

/** Publish a copied generation to the exact empty filesystem root; no source path, mount identity or label is substituted. */
int na_cpu_filesystem_attach(const struct na_cpu_directory_tree *tree, int root_fd)
{
    struct na_cpu_directory_tree *copy = NULL;
    struct super_block *super;
    struct file *root;
    int result;
    if (!tree)
        return -ENODATA;
    root = fget(root_fd);
    if (!root)
        return -EBADF;
    super = file_inode(root)->i_sb;
    if (super->s_type != &na_cpu_fs_type || root->f_path.dentry != super->s_root ||
        !S_ISDIR(file_inode(root)->i_mode)) {
        result = -EINVAL;
        goto done;
    }
    if (READ_ONCE(super->s_fs_info)) {
        result = -EBUSY;
        goto done;
    }
    result = na_cpu_directory_clone(tree, &copy);
    if (result)
        goto done;
    if (cmpxchg_release(&super->s_fs_info, NULL, copy)) {
        na_cpu_directory_free(copy);
        result = -EBUSY;
    }
done:
    fput(root);
    return result;
}

/** Expose the filesystem's actual name while retaining the existing control's separate root-only authorization. */
int na_cpu_filesystem_init(void)
{
    return register_filesystem(&na_cpu_fs_type);
}

/** Normal filesystem references prevent this call from running while an issued snapshot FD remains open. */
void na_cpu_filesystem_exit(void)
{
    unregister_filesystem(&na_cpu_fs_type);
}
