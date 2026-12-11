/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef NA_CPU_DIRECTORY_FILESYSTEM_H
#define NA_CPU_DIRECTORY_FILESYSTEM_H

#include "../model.h"

/** Register the explicit read-only configured-tree filesystem before exposing its root-only control. */
int na_cpu_filesystem_init(void);

/** Unregister after all filesystem and control descriptors have released their normal module references. */
void na_cpu_filesystem_exit(void);

/** Return a CLOEXEC directory FD to an independent committed snapshot; original-source delegation is not supplied here. */
int na_cpu_filesystem_open(const struct na_cpu_directory_tree *tree);

/** Initialize an empty, normally mounted instance exactly once; the mount API remains responsible for its real LSM labels. */
int na_cpu_filesystem_attach(const struct na_cpu_directory_tree *tree, int root_fd);

/** Pin a sysfs directory reference, then delegate original nodes under each actual caller's credentials. */
int na_cpu_filesystem_attach_source(const struct na_cpu_directory_tree *tree, int root_fd, int source_fd);

#endif
