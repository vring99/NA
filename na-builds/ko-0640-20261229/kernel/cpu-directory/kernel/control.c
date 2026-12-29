// SPDX-License-Identifier: GPL-2.0-only
#include <linux/module.h>
#include <linux/err.h>
#include <linux/mm.h>
#include "../../na_genl_channel.h"
#include <linux/fs.h>
#include <linux/cred.h>
#include <linux/capability.h>
#include <linux/compat.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>
#include <linux/version.h>
#include "../model-protocol.h"
#include "../transaction.h"
#include "filesystem.h"
#include "router.h"

struct na_cpu_model_session {
    struct mutex lock;
    struct na_cpu_directory_transaction *transaction;
    struct na_cpu_route *route;
};

/** Require the caller's current full root identity and administrative capability for every model operation. */
static bool na_cpu_model_admin(void)
{
    const struct cred *cred = current_cred();
    return __kuid_val(cred->uid) == 0 && __kuid_val(cred->euid) == 0 &&
        __kuid_val(cred->fsuid) == 0 && capable(CAP_SYS_ADMIN);
}

/** Copy one bounded relative input string; embedded NUL bytes are rejected instead of shortening an external request. */
static int na_cpu_model_path(__u64 address, __u32 length, char path[NA_CPU_MODEL_MAX_PATH + 1U])
{
    if (length > NA_CPU_MODEL_MAX_PATH)
        return -ENAMETOOLONG;
    if (length && copy_from_user(path, u64_to_user_ptr(address), length))
        return -EFAULT;
    if (length && memchr(path, 0, length))
        return -EINVAL;
    path[length] = 0;
    return 0;
}

/** Copy one entire staging input before committing it to the private transaction's pending record set. */
static int na_cpu_model_add(struct na_cpu_model_session *session, void __user *argument)
{
    struct na_cpu_model_record request;
    struct na_cpu_directory_record record;
    char path[NA_CPU_MODEL_MAX_PATH + 1U];
    void *bytes = NULL;
    int result;
    if (copy_from_user(&request, argument, sizeof(request)))
        return na_cpu_directory_transaction_fail(session->transaction, -EFAULT);
    if (request.version != NA_CPU_MODEL_VERSION || request.reserved[0] || request.reserved[1] ||
        !request.path_length || request.length > NA_CPU_MODEL_MAX_VALUE ||
        (request.kind != NA_CPU_MODEL_VALUE && request.kind != NA_CPU_MODEL_DENIED && request.kind != NA_CPU_MODEL_ABSENT) ||
        (request.kind != NA_CPU_MODEL_VALUE && (request.length || request.data_address)))
        return na_cpu_directory_transaction_fail(session->transaction, -EINVAL);
    result = na_cpu_model_path(request.path_address, request.path_length, path);
    if (result)
        return na_cpu_directory_transaction_fail(session->transaction, result);
    if (request.length) {
        bytes = kvzalloc(request.length, GFP_KERNEL);
        if (!bytes)
            return na_cpu_directory_transaction_fail(session->transaction, -ENOMEM);
        if (copy_from_user(bytes, u64_to_user_ptr(request.data_address), request.length)) {
            kvfree(bytes);
            return na_cpu_directory_transaction_fail(session->transaction, -EFAULT);
        }
    }
    record.path = path;
    record.bytes = bytes;
    record.length = request.length;
    record.kind = (enum na_cpu_directory_kind)request.kind;
    result = na_cpu_directory_transaction_add(session->transaction, &record);
    kvfree(bytes);
    return result;
}

/** Query the committed model only; no request is used to look up a real filesystem or select another process. */
static int na_cpu_model_query(struct na_cpu_model_session *session, void __user *argument)
{
    struct na_cpu_model_query request;
    struct na_cpu_directory_view view;
    const struct na_cpu_directory_tree *tree = na_cpu_directory_transaction_tree(session->transaction);
    char path[NA_CPU_MODEL_MAX_PATH + 1U];
    int result;
    if (copy_from_user(&request, argument, sizeof(request)))
        return -EFAULT;
    if (request.version != NA_CPU_MODEL_VERSION || request.reserved)
        return -EINVAL;
    if (!tree)
        return -ENODATA;
    result = na_cpu_model_path(request.path_address, request.path_length, path);
    if (result)
        return result;
    result = na_cpu_directory_lookup(tree, path, &view);
    if (result)
        return result;
    request.kind = view.kind;
    request.identity = view.identity;
    request.length = view.length;
    return copy_to_user(argument, &request, sizeof(request)) ? -EFAULT : 0;
}

/** Return bounded configured bytes with exact model errno values; original-source reads remain explicitly unsupported. */
static int na_cpu_model_read(struct na_cpu_model_session *session, void __user *argument)
{
    struct na_cpu_model_read request;
    const struct na_cpu_directory_tree *tree = na_cpu_directory_transaction_tree(session->transaction);
    char path[NA_CPU_MODEL_MAX_PATH + 1U];
    void *bytes = NULL;
    size_t copied = 0;
    int result;
    if (copy_from_user(&request, argument, sizeof(request)))
        return -EFAULT;
    if (request.version != NA_CPU_MODEL_VERSION || request.reserved[0] || request.reserved[1] ||
        request.capacity > NA_CPU_MODEL_MAX_VALUE)
        return -EINVAL;
    if (!tree)
        return -ENODATA;
    result = na_cpu_model_path(request.path_address, request.path_length, path);
    if (result)
        return result;
    if (request.capacity) {
        bytes = kmalloc(request.capacity, GFP_KERNEL);
        if (!bytes)
            return -ENOMEM;
    }
    result = na_cpu_directory_read(tree, path, request.offset, bytes, request.capacity, &copied);
    if (!result && copied && copy_to_user(u64_to_user_ptr(request.data_address), bytes, copied))
        result = -EFAULT;
    kfree(bytes);
    if (result)
        return result;
    request.copied = copied;
    return copy_to_user(argument, &request, sizeof(request)) ? -EFAULT : 0;
}

/** Enumerate only immutable model children; insufficient client capacity returns the needed size without partial entries. */
static int na_cpu_model_list(struct na_cpu_model_session *session, void __user *argument)
{
    struct na_cpu_model_list request;
    const struct na_cpu_directory_tree *tree = na_cpu_directory_transaction_tree(session->transaction);
    struct na_cpu_model_entry *entries = NULL;
    unsigned int *identities = NULL;
    char path[NA_CPU_MODEL_MAX_PATH + 1U];
    size_t needed = 0, index;
    int result;
    if (copy_from_user(&request, argument, sizeof(request)))
        return -EFAULT;
    if (request.version != NA_CPU_MODEL_VERSION || request.reserved[0] || request.reserved[1] ||
        request.capacity > NA_CPU_MODEL_MAX_CHILDREN)
        return -EINVAL;
    if (!tree)
        return -ENODATA;
    result = na_cpu_model_path(request.path_address, request.path_length, path);
    if (result)
        return result;
    result = na_cpu_directory_children(tree, path, NULL, 0, &needed);
    if (result)
        return result;
    if (needed > NA_CPU_MODEL_MAX_CHILDREN)
        return -EOVERFLOW;
    request.needed = needed;
    if (!request.capacity || request.capacity < needed) {
        if (copy_to_user(argument, &request, sizeof(request)))
            return -EFAULT;
        return request.capacity ? -ENOSPC : 0;
    }
    if (needed) {
        identities = kcalloc(needed, sizeof(*identities), GFP_KERNEL);
        entries = kvcalloc(needed, sizeof(*entries), GFP_KERNEL);
        if (!identities || !entries) { result = -ENOMEM; goto done; }
        result = na_cpu_directory_children(tree, path, identities, needed, &needed);
        if (result)
            goto done;
        for (index = 0; index < needed; ++index) {
            struct na_cpu_directory_view view;
            result = na_cpu_directory_get(tree, identities[index], &view);
            if (result)
                goto done;
            entries[index].identity = view.identity;
            entries[index].kind = view.kind;
            entries[index].length = view.length;
            if (strscpy(entries[index].path, view.path, sizeof(entries[index].path)) < 0) {
                result = -EOVERFLOW;
                goto done;
            }
        }
        if (copy_to_user(u64_to_user_ptr(request.entries_address), entries, needed * sizeof(*entries))) {
            result = -EFAULT;
            goto done;
        }
    }
    result = copy_to_user(argument, &request, sizeof(request)) ? -EFAULT : 0;
done:
    kfree(identities);
    kvfree(entries);
    return result;
}

/** 分配一条 CPU 目录事务会话，供匿名 FD 控制通道复用。 */
static void *na_cpu_model_session_alloc(void)
{
    struct na_cpu_model_session *session;
    if (!na_cpu_model_admin())
        return ERR_PTR(-EPERM);
    session = kzalloc(sizeof(*session), GFP_KERNEL);
    if (!session)
        return NULL;
    mutex_init(&session->lock);
    session->transaction = na_cpu_directory_transaction_create();
    if (!session->transaction) { kfree(session); return NULL; }
    return session;
}

/** 释放未移交给 file 的 CPU 目录事务会话。 */
static void na_cpu_model_session_free(void *priv)
{
    struct na_cpu_model_session *session = priv;
    if (session) {
        na_cpu_directory_transaction_free(session->transaction);
        kfree(session);
    }
}

/** Allocate private input and model ownership for one authenticated root control descriptor. */
static int na_cpu_model_open(struct inode *inode, struct file *file)
{
    void *session = na_cpu_model_session_alloc();
    if (IS_ERR(session))
        return PTR_ERR(session);
    if (!session)
        return -ENOMEM;
    file->private_data = session;
    return 0;
}

/** Release every committed and pending reference belonging to this private control. */
static int na_cpu_model_release(struct inode *inode, struct file *file)
{
    struct na_cpu_model_session *session = file->private_data;
    na_cpu_router_free(session->route);
    na_cpu_directory_transaction_free(session->transaction);
    kfree(session);
    return 0;
}

/** Serialize fixed-width snapshot operations and root-authorized routing to a tree FD already owned by the exact target. */
static long na_cpu_model_ioctl(struct file *file, unsigned int command, unsigned long value)
{
    struct na_cpu_model_session *session = file->private_data;
    void __user *argument = (void __user *)value;
    struct na_cpu_directory_transaction_status observed;
    struct na_cpu_model_status status;
    struct na_cpu_model_attach_tree attach;
    struct na_cpu_model_source_tree source_tree;
    struct na_cpu_model_features features;
    struct na_cpu_model_route route;
    long result = -ENOTTY;
    if (!na_cpu_model_admin())
        return -EPERM;
    mutex_lock(&session->lock);
    switch (command) {
    case NA_CPU_MODEL_FEATURES:
        memset(&features, 0, sizeof(features));
        features.version = NA_CPU_MODEL_VERSION;
        features.flags = NA_CPU_MODEL_FEATURE_SOURCE_TREE | NA_CPU_MODEL_FEATURE_PATH_ROUTE |
            NA_CPU_MODEL_FEATURE_SYSTEM_PATHS | NA_CPU_MODEL_FEATURE_VINTF_ROUTE;
        if (na_cpu_router_mrs_ready())
            features.flags |= NA_CPU_MODEL_FEATURE_MRS_EMU;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
        features.flags |= NA_CPU_MODEL_FEATURE_OPEN_TREE;
#endif
        result = copy_to_user(argument, &features, sizeof(features)) ? -EFAULT : 0;
        break;
    case NA_CPU_MODEL_ROUTE:
        if (copy_from_user(&route, argument, sizeof(route)))
            result = -EFAULT;
        else if (route.version != NA_CPU_MODEL_VERSION || route.reserved[0] || route.reserved[1])
            result = -EINVAL;
        else
            result = na_cpu_router_bind(&route, &session->route);
        break;
    case NA_CPU_MODEL_UNROUTE:
        if (value)
            result = -EINVAL;
        else {
            na_cpu_router_free(session->route);
            session->route = NULL;
            result = 0;
        }
        break;
    case NA_CPU_MODEL_BEGIN:
        result = value ? -EINVAL : na_cpu_directory_transaction_begin(session->transaction);
        break;
    case NA_CPU_MODEL_ADD:
        result = na_cpu_model_add(session, argument);
        break;
    case NA_CPU_MODEL_COMMIT:
        result = value ? -EINVAL : na_cpu_directory_transaction_commit(session->transaction);
        break;
    case NA_CPU_MODEL_ABORT:
        if (value) result = -EINVAL;
        else { na_cpu_directory_transaction_abort(session->transaction); result = 0; }
        break;
    case NA_CPU_MODEL_CLEAR:
        if (value) result = -EINVAL;
        else {
            na_cpu_router_free(session->route);
            session->route = NULL;
            na_cpu_directory_transaction_clear(session->transaction);
            result = 0;
        }
        break;
    case NA_CPU_MODEL_QUERY:
        result = na_cpu_model_query(session, argument);
        break;
    case NA_CPU_MODEL_READ:
        result = na_cpu_model_read(session, argument);
        break;
    case NA_CPU_MODEL_LIST:
        result = na_cpu_model_list(session, argument);
        break;
    case NA_CPU_MODEL_STATUS:
        memset(&status, 0, sizeof(status));
        na_cpu_directory_transaction_status(session->transaction, &observed);
        status.version = NA_CPU_MODEL_VERSION;
        status.active_records = observed.active_records;
        status.staged_records = observed.staged_records;
        status.staging = observed.staging;
        status.generation = observed.generation;
        status.staged_bytes = observed.staged_bytes;
        status.staging_error = observed.staging_error;
        result = copy_to_user(argument, &status, sizeof(status)) ? -EFAULT : 0;
        break;
    case NA_CPU_MODEL_OPEN_TREE:
        result = value ? -EINVAL :
            na_cpu_filesystem_open(na_cpu_directory_transaction_tree(session->transaction));
        break;
    case NA_CPU_MODEL_ATTACH_TREE:
        if (copy_from_user(&attach, argument, sizeof(attach)))
            result = -EFAULT;
        else if (attach.version != NA_CPU_MODEL_VERSION || attach.reserved[0] || attach.reserved[1])
            result = -EINVAL;
        else
            result = na_cpu_filesystem_attach(na_cpu_directory_transaction_tree(session->transaction), attach.root_fd);
        break;
    case NA_CPU_MODEL_ATTACH_SOURCE_TREE:
        if (copy_from_user(&source_tree, argument, sizeof(source_tree)))
            result = -EFAULT;
        else if (source_tree.version != NA_CPU_MODEL_VERSION || source_tree.reserved ||
                 source_tree.source_fd < 0)
            result = -EINVAL;
        else
            result = na_cpu_filesystem_attach_source(
                na_cpu_directory_transaction_tree(session->transaction),
                source_tree.root_fd, source_tree.source_fd);
        break;
    }
    mutex_unlock(&session->lock);
    return result;
}

#ifdef CONFIG_COMPAT
/** Translate only the outer ioctl pointer; all nested addresses and structures keep their fixed-width layout. */
static long na_cpu_model_compat_ioctl(struct file *file, unsigned int command, unsigned long value)
{
    return na_cpu_model_ioctl(file, command, (unsigned long)compat_ptr(value));
}
#endif

static const struct file_operations na_cpu_model_operations = {
    .owner = THIS_MODULE,
    .open = na_cpu_model_open,
    .release = na_cpu_model_release,
    .unlocked_ioctl = na_cpu_model_ioctl,
#ifdef CONFIG_COMPAT
    .compat_ioctl = na_cpu_model_compat_ioctl,
#endif
};
static struct na_genl_channel na_cpu_model_channel;
static char *device_name = "cpud_fs";
module_param(device_name, charp, 0400);
MODULE_PARM_DESC(device_name, "Installation-owned CPU directory filesystem basename");

/** Verify both client ABI layouts, register Generic Netlink control without /dev or 10:*, and hide /sys/module. */
static int __init na_cpu_model_init(void)
{
    int result;
    size_t index, length;
    if (!device_name)
        return -EINVAL;
    length = strlen(device_name);
    if (!length || length > 63U)
        return -EINVAL;
    for (index = 0; index < length; ++index) {
        char letter = device_name[index];
        if (!((letter >= 'a' && letter <= 'z') || (letter >= '0' && letter <= '9') || letter == '_'))
            return -EINVAL;
    }
    BUILD_BUG_ON(sizeof(struct na_cpu_model_record) != 40);
    BUILD_BUG_ON(sizeof(struct na_cpu_model_query) != 32);
    BUILD_BUG_ON(sizeof(struct na_cpu_model_read) != 48);
    BUILD_BUG_ON(sizeof(struct na_cpu_model_entry) != 148);
    BUILD_BUG_ON(sizeof(struct na_cpu_model_list) != 40);
    BUILD_BUG_ON(sizeof(struct na_cpu_model_status) != 32);
    BUILD_BUG_ON(sizeof(struct na_cpu_model_attach_tree) != 16);
    BUILD_BUG_ON(sizeof(struct na_cpu_model_source_tree) != 16);
    BUILD_BUG_ON(sizeof(struct na_cpu_model_features) != 16);
    BUILD_BUG_ON(sizeof(struct na_cpu_model_route) != 40);
    result = na_cpu_filesystem_init("cpud_fs");
    if (result)
        return result;
    result = na_cpu_router_init();
    if (result) {
        na_cpu_filesystem_exit();
        return result;
    }
    {
        __u32 caps = NA_CPU_MODEL_FEATURE_SOURCE_TREE |
                     NA_CPU_MODEL_FEATURE_PATH_ROUTE |
                     NA_CPU_MODEL_FEATURE_SYSTEM_PATHS;
        if (na_cpu_router_mrs_ready())
            caps |= NA_CPU_MODEL_FEATURE_MRS_EMU;
        result = na_genl_channel_register(&na_cpu_model_channel, NA_GENL_FAMILY_CPU_DIRECTORY,
                                          "[eventpoll]", &na_cpu_model_operations,
                                          na_cpu_model_session_alloc, na_cpu_model_session_free,
                                          NA_CPU_MODEL_VERSION, caps);
    }
    if (result) {
        na_cpu_router_exit();
        na_cpu_filesystem_exit();
        return result;
    }
    na_hide_module_sysfs();
    return 0;
}

/** File-operation module references require every anonymous control session to close before normal module unload. */
static void __exit na_cpu_model_exit(void)
{
    na_genl_channel_unregister(&na_cpu_model_channel);
    na_cpu_router_exit();
    na_cpu_filesystem_exit();
}

module_init(na_cpu_model_init);
module_exit(na_cpu_model_exit);
MODULE_LICENSE("GPL");
MODULE_INFO(import_ns, "VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 18, 0)
MODULE_IMPORT_NS("ANDROID_GKI_VFS_internal_I_am_really_a_filesystem_and_am_NOT_a_driver");
#endif
MODULE_DESCRIPTION("Independent read-only CPU directory model transaction device");
MODULE_VERSION("0.0.2");
