/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef NA_CPU_DIRECTORY_FILESYSTEM_H
#define NA_CPU_DIRECTORY_FILESYSTEM_H

#include "../model.h"

/** Register the explicit read-only configured-tree filesystem under the installation-owned name. */
int na_cpu_filesystem_init(const char *name);

/** Unregister after all filesystem and control descriptors have released their normal module references. */
void na_cpu_filesystem_exit(void);

/** Return a configured-only tree FD where the target exports the required normal API, otherwise EOPNOTSUPP. */
int na_cpu_filesystem_open(const struct na_cpu_directory_tree *tree);

/** Initialize an empty, normally mounted instance exactly once; the mount API remains responsible for its real LSM labels. */
int na_cpu_filesystem_attach(const struct na_cpu_directory_tree *tree, int root_fd);

/** Pin a sysfs directory reference, then delegate original nodes under each actual caller's credentials. */
int na_cpu_filesystem_attach_source(const struct na_cpu_directory_tree *tree, int root_fd, int source_fd);

/** Accept only a live root directory from this filesystem, with a fully committed immutable generation. */
bool na_cpu_filesystem_is_root(struct file *file);
/** Borrow the fixed route prefix from a pinned, published snapshot. */
const char *na_cpu_filesystem_route_prefix(struct file *file);

/** Borrow the committed directory tree from a pinned root descriptor. */
const struct na_cpu_directory_tree *na_cpu_filesystem_tree(struct file *file);

#endif
