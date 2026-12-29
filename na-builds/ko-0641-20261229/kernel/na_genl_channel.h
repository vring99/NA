/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef NA_GENL_CHANNEL_H
#define NA_GENL_CHANNEL_H

#include <linux/anon_inodes.h>
#include <linux/capability.h>
#include <linux/cred.h>
#include <linux/err.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/kobject.h>
#include <linux/module.h>
#include <linux/version.h>
#include <net/genetlink.h>
#include <net/netlink.h>

#define NA_GENL_PROTO_VERSION 1U

#define NA_GENL_FAMILY_FILE_VIEW      "fv_ctrl"
#define NA_GENL_FAMILY_NS_VERIFIER    "nsv_ctrl"
#define NA_GENL_FAMILY_CPU_PROVIDER   "cpup_ctrl"
#define NA_GENL_FAMILY_CPU_DIRECTORY  "cpud_ctrl"

enum na_genl_cmd {
    NA_GENL_CMD_UNSPEC = 0,
    NA_GENL_CMD_PING = 1,
    NA_GENL_CMD_OPEN_SESSION = 2,
    __NA_GENL_CMD_MAX,
};
#define NA_GENL_CMD_MAX (__NA_GENL_CMD_MAX - 1)

enum na_genl_attr {
    NA_GENL_ATTR_UNSPEC = 0,
    NA_GENL_ATTR_VERSION = 1,
    NA_GENL_ATTR_FLAGS = 2,
    NA_GENL_ATTR_FD = 3,
    __NA_GENL_ATTR_MAX,
};
#define NA_GENL_ATTR_MAX (__NA_GENL_ATTR_MAX - 1)

#ifdef __KERNEL__

typedef void *(*na_genl_session_alloc_fn)(void);
typedef void (*na_genl_session_free_fn)(void *session);

struct na_genl_channel {
    struct genl_family family;
    struct genl_ops ops[2];
    const char *anon_name;
    const struct file_operations *fops;
    na_genl_session_alloc_fn alloc_session;
    na_genl_session_free_fn free_session;
    u32 proto_version;
    u32 flags;
    bool registered;
};

static const struct nla_policy na_genl_policy[NA_GENL_ATTR_MAX + 1] __maybe_unused = {
    [NA_GENL_ATTR_VERSION] = { .type = NLA_U32 },
    [NA_GENL_ATTR_FLAGS] = { .type = NLA_U32 },
    [NA_GENL_ATTR_FD] = { .type = NLA_S32 },
};

static struct na_genl_channel *na_genl_active_chan __maybe_unused;

/** 解析当前回调对应的 Generic Netlink 通道实例，兼容 Linux 5.10~6.1（无 info->family）。 */
static inline struct na_genl_channel *na_genl_channel_from_info(const struct genl_info *info)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 2, 0)
    return container_of(info->family, struct na_genl_channel, family);
#else
    (void)info;
    return READ_ONCE(na_genl_active_chan);
#endif
}

/** 仅允许完整 root 身份（uid/euid/fsuid==0 且持有 CAP_SYS_ADMIN）使用控制族。 */
static inline bool na_genl_caller_allowed(void)
{
    bool root;
    rcu_read_lock();
    root = __kuid_val(current_cred()->uid) == 0 &&
        __kuid_val(current_cred()->euid) == 0 &&
        __kuid_val(current_cred()->fsuid) == 0;
    rcu_read_unlock();
    return root && capable(CAP_SYS_ADMIN);
}

/** 响应协议探测请求，替代启动脚本对 /sys/module 与 /sys/class/misc 的就绪校验。 */
static inline int na_genl_do_ping(struct sk_buff *skb, struct genl_info *info)
{
    struct na_genl_channel *chan;
    struct sk_buff *reply;
    void *hdr;
    int err;

    if (!na_genl_caller_allowed())
        return -EPERM;
    chan = na_genl_channel_from_info(info);
    if (!chan || !chan->registered)
        return -ENODEV;
    reply = genlmsg_new(NLMSG_GOODSIZE, GFP_KERNEL);
    if (!reply)
        return -ENOMEM;
    hdr = genlmsg_put_reply(reply, info, &chan->family, 0, NA_GENL_CMD_PING);
    if (!hdr) {
        nlmsg_free(reply);
        return -EMSGSIZE;
    }
    err = nla_put_u32(reply, NA_GENL_ATTR_VERSION, chan->proto_version);
    if (!err)
        err = nla_put_u32(reply, NA_GENL_ATTR_FLAGS, chan->flags);
    if (err) {
        nlmsg_free(reply);
        return err;
    }
    genlmsg_end(reply, hdr);
    return genlmsg_reply(reply, info);
}

/** 为调用进程创建匿名控制 FD，先完成 Netlink 回复构建并在发送成功后才安装 FD。 */
static inline int na_genl_do_open_session(struct sk_buff *skb, struct genl_info *info)
{
    struct na_genl_channel *chan;
    struct sk_buff *reply;
    struct file *file;
    void *hdr, *priv = NULL;
    int fd, err;

    if (!na_genl_caller_allowed())
        return -EPERM;
    chan = na_genl_channel_from_info(info);
    if (!chan || !chan->registered)
        return -ENODEV;
    if (!chan->fops)
        return -EOPNOTSUPP;
    if (chan->alloc_session) {
        priv = chan->alloc_session();
        if (IS_ERR(priv))
            return PTR_ERR(priv);
        if (!priv)
            return -ENOMEM;
    }
    fd = get_unused_fd_flags(O_CLOEXEC);
    if (fd < 0) {
        err = fd;
        goto err_priv;
    }
    file = anon_inode_getfile(chan->anon_name ? chan->anon_name : "[eventpoll]",
                              chan->fops, priv, O_RDWR | O_CLOEXEC);
    if (IS_ERR(file)) {
        err = PTR_ERR(file);
        goto err_fd;
    }
    /* file 已接管 priv，后续只需释放 file 即可触发 release。 */
    priv = NULL;

    reply = genlmsg_new(NLMSG_GOODSIZE, GFP_KERNEL);
    if (!reply) {
        err = -ENOMEM;
        goto err_file;
    }
    hdr = genlmsg_put_reply(reply, info, &chan->family, 0, NA_GENL_CMD_OPEN_SESSION);
    if (!hdr) {
        err = -EMSGSIZE;
        goto err_reply;
    }
    err = nla_put_s32(reply, NA_GENL_ATTR_FD, fd);
    if (!err)
        err = nla_put_u32(reply, NA_GENL_ATTR_VERSION, chan->proto_version);
    if (err)
        goto err_reply;
    genlmsg_end(reply, hdr);

    err = genlmsg_reply(reply, info);
    if (err)
        goto err_file;
    fd_install(fd, file);
    return 0;

err_reply:
    nlmsg_free(reply);
err_file:
    fput(file);
err_fd:
    put_unused_fd(fd);
err_priv:
    if (priv && chan->free_session)
        chan->free_session(priv);
    return err;
}

/** 初始化并注册 Generic Netlink 控制族；不创建任何 /dev、/sys/dev/char 或 /proc 顶层节点。 */
static inline int na_genl_channel_register(struct na_genl_channel *chan,
                                           const char *family_name,
                                           const char *anon_name,
                                           const struct file_operations *fops,
                                           na_genl_session_alloc_fn alloc_session,
                                           na_genl_session_free_fn free_session,
                                           u32 proto_version,
                                           u32 flags)
{
    int err;

    if (!chan || !family_name || !family_name[0] || strlen(family_name) >= GENL_NAMSIZ)
        return -EINVAL;
    memset(chan, 0, sizeof(*chan));
    chan->anon_name = anon_name;
    chan->fops = fops;
    chan->alloc_session = alloc_session;
    chan->free_session = free_session;
    chan->proto_version = proto_version;
    chan->flags = flags;

    chan->ops[0].cmd = NA_GENL_CMD_PING;
    chan->ops[0].flags = GENL_ADMIN_PERM;
    chan->ops[0].doit = na_genl_do_ping;

    chan->ops[1].cmd = NA_GENL_CMD_OPEN_SESSION;
    chan->ops[1].flags = GENL_ADMIN_PERM;
    chan->ops[1].doit = na_genl_do_open_session;

    strscpy(chan->family.name, family_name, sizeof(chan->family.name));
    chan->family.version = NA_GENL_PROTO_VERSION;
    chan->family.maxattr = NA_GENL_ATTR_MAX;
    chan->family.policy = na_genl_policy;
    chan->family.netnsok = false;
    chan->family.module = THIS_MODULE;
    chan->family.ops = chan->ops;
    chan->family.n_ops = ARRAY_SIZE(chan->ops);

    chan->registered = true;
    WRITE_ONCE(na_genl_active_chan, chan);
    err = genl_register_family(&chan->family);
    if (err) {
        chan->registered = false;
        WRITE_ONCE(na_genl_active_chan, NULL);
    }
    return err;
}

/** 注销 Generic Netlink 控制族；已颁发的匿名 FD 继续由 file->f_op 持有模块引用。 */
static inline void na_genl_channel_unregister(struct na_genl_channel *chan)
{
    if (chan && chan->registered) {
        genl_unregister_family(&chan->family);
        chan->registered = false;
        if (READ_ONCE(na_genl_active_chan) == chan)
            WRITE_ONCE(na_genl_active_chan, NULL);
    }
}

/** 在模块完全初始化成功后摘除 /sys/module/<name> 目录，避免顶层随机名暴露。 */
static inline void na_hide_module_sysfs(void)
{
    kobject_del(&THIS_MODULE->mkobj.kobj);
}

#endif /* __KERNEL__ */

#endif /* NA_GENL_CHANNEL_H */
