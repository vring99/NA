"""Compile the actual router callback in a userspace fault boundary; no kernel hook is invoked."""
import argparse
import hashlib
from pathlib import Path
import subprocess


PRELUDE = r'''
#define _GNU_SOURCE
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <setjmp.h>
#define PATH_MAX 4096
#define READ_ONCE(value) (*(volatile __typeof__(value) *)&(value))
#define IS_ERR_OR_NULL(pointer) (!(pointer) || (uintptr_t)(pointer) >= (uintptr_t)-4095)
#define IS_ERR(pointer) ((uintptr_t)(pointer) >= (uintptr_t)-4095)
struct filename { const char *name; const void *uptr; char iname[1]; };
struct pt_regs { uintptr_t regs[31]; };
struct kprobe { unsigned int unused; };
struct na_cpu_route { int descriptor; };
struct na_cpu_route_scratch { char base[PATH_MAX], joined[PATH_MAX]; };
struct task_struct { void *group_leader; };
static struct task_struct task;
static struct task_struct *current = &task;
static struct na_cpu_route *volatile na_cpu_routes;
static struct na_cpu_route_scratch na_cpu_route_scratch;
static unsigned int na_cpu_route_count = 1;
static volatile unsigned int rcu_depth, lock_depth;
static int na_cpu_route_scratch_lock;
#define rcu_read_lock() (++rcu_depth)
#define rcu_read_unlock() (--rcu_depth)
#define raw_spin_lock(lock) ((void)(lock), ++lock_depth)
#define raw_spin_unlock(lock) ((void)(lock), --lock_depth)
#define hash_for_each_possible_rcu(table, entry, member, key) \
    for ((entry) = (table); (entry); (entry) = NULL)
/** Model an unrelated process: this callback must ignore failed names before any scope is selected. */
static bool na_cpu_route_matches(const struct na_cpu_route *route) { return false; }
/** This test never routes valid names; reaching relative-path resolution is a harness error. */
static const char *na_cpu_route_base(int descriptor, char *buffer) { return (void *)-EBADF; }
/** Keep the complete production function compilable without reimplementing its argument guard. */
static bool na_cpu_route_inside(const char *relative) { return false; }
'''

POSTLUDE = r'''
static sigjmp_buf fault_boundary;
static volatile sig_atomic_t armed;
static unsigned int checks, failures;
/** Convert only an intentional userspace callback fault into a regression failure. */
static void callback_fault(int signal) {
    if (armed) siglongjmp(fault_boundary, signal);
    _Exit(128 + signal);
}
/** Invoke the verbatim callback, requiring no fault, no register changes and no held harness locks. */
static void check_name(struct filename *name) {
    struct pt_regs registers = {0}, original;
    registers.regs[0] = (uintptr_t)-100;
    registers.regs[1] = (uintptr_t)name;
    original = registers;
    ++checks;
    if (sigsetjmp(fault_boundary, 1)) {
        armed = 0;
        ++failures;
        rcu_depth = lock_depth = 0;
        return;
    }
    armed = 1;
    int result = na_cpu_route_path(NULL, &registers);
    armed = 0;
    if (result || memcmp(&registers, &original, sizeof(registers)) || rcu_depth || lock_depth)
        ++failures;
}
/** Exercise every encoded Linux errno with a live unrelated route, plus zero and valid names. */
int main(void) {
    struct sigaction action = {0};
    action.sa_handler = callback_fault;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGSEGV, &action, NULL) || sigaction(SIGBUS, &action, NULL)) return 2;
    check_name(NULL);
    for (intptr_t error = 1; error <= 4095; ++error)
        check_name((struct filename *)-error);
    struct filename valid = {"/sys/devices/system/cpu", (void *)1, {0}};
    check_name(&valid);
    valid.name = "";
    check_name(&valid);
    valid.name = NULL;
    check_name(&valid);
    na_cpu_route_count = 0;
    check_name((struct filename *)-ENOENT);
    printf("PROBE_ARGUMENTS checks=%u failures=%u bits=%zu kernel_invoked=false real_ART=false\n",
           checks, failures, sizeof(void *) * 8);
    return failures ? 1 : 0;
}
'''


def callback(source):
    """Read the complete current callback rather than copying its guard into a test."""
    text = source.read_text(encoding="utf-8")
    start = text.index("static int na_cpu_route_path(")
    end = text.index("\nstatic struct kprobe na_cpu_route_probes", start)
    function = text[start:end].strip()
    if not function.endswith("}"):
        raise ValueError("Unexpected router callback boundary")
    return "__attribute__((noinline))\n" + function


def main():
    """Build a standalone Android regression executable; running it never loads or invokes a kernel module."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, default=Path(__file__).parent / "kernel/router.c")
    parser.add_argument("--cc", type=Path, required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    source = args.output.with_suffix(".c")
    source.write_text(PRELUDE + callback(args.source) + POSTLUDE, encoding="utf-8", newline="\n")
    subprocess.run([str(args.cc), "--target=" + args.target, "-std=c11", "-O2",
                    "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
                    "-Wno-unused-variable", "-fPIE", "-pie", "-Wl,-z,max-page-size=16384",
                    str(source), "-o", str(args.output)], check=True)
    print("router_sha256=" + hashlib.sha256(args.source.read_bytes()).hexdigest())
    print("binary_sha256=" + hashlib.sha256(args.output.read_bytes()).hexdigest())


if __name__ == "__main__":
    main()
