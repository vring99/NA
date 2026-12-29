/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef NA_CPU_DIRECTORY_ROUTER_H
#define NA_CPU_DIRECTORY_ROUTER_H
#include "../model-protocol.h"
struct na_cpu_route;

/** Register only normal lookup/open probes; no scope is active until an authenticated root request binds it. */
int na_cpu_router_init(void);
/** Report whether the best-effort arm64 do_emulate_mrs kretprobe registered successfully. */
bool na_cpu_router_mrs_ready(void);
/** Remove probes after all control-owned scopes have been retired. */
void na_cpu_router_exit(void);
/** Bind an exact task, UID, namespace and its existing tree descriptor; never install a descriptor into another task. */
int na_cpu_router_bind(const struct na_cpu_model_route *request, struct na_cpu_route **output);
/** Retire new path routing before releasing pinned task, namespace and tree references. */
void na_cpu_router_free(struct na_cpu_route *route);
#endif
