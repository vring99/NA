#include <cstdint>
#include <cstdio>

using u64 = uint64_t;
#define NSEC_PER_SEC 1000000000ULL
#define USER_HZ 100U
constexpr int PIDTYPE_TGID = 1;
struct cred { unsigned uid, euid, fsuid; };
struct task_struct { unsigned exit_state; cred credentials; uint64_t start_boottime; };
struct pid { task_struct *task; };
struct na_channel { unsigned uid; pid *owner; uint64_t start_ticks; };
int task_references = 0, credential_references = 0, failures = 0;

/** Model the retained PID handle; a missing task cannot acquire a reference. */
task_struct *get_pid_task(pid *owner, int) {
    if (!owner || !owner->task) return nullptr;
    ++task_references;
    return owner->task;
}
/** Expose credentials while recording the reference the production function must release. */
const cred *get_task_cred(task_struct *task) { ++credential_references; return &task->credentials; }
/** Release the credentials reference acquired by the real lifetime predicate. */
void put_cred(const cred *) { --credential_references; }
/** Release the task reference acquired by the real lifetime predicate. */
void put_task_struct(task_struct *) { --task_references; }
/** Use the fixture's literal UID as the initial-user-namespace kernel UID value. */
unsigned __kuid_val(unsigned value) { return value; }
/** Match the documented nanosecond-to-user-tick conversion used by this ARM64 provider. */
uint64_t div_u64(uint64_t value, unsigned divisor) { return value / divisor; }
#define READ_ONCE(value) (value)
#include "cpu-owner-under-test.inc"

/** Evaluate production authorization behavior and independently assert that no references escape. */
void check(bool ok, const char *name) {
    ok = ok && task_references == 0 && credential_references == 0;
    printf("%s: %s\n", ok ? "PASS" : "FAIL", name);
    if (!ok) ++failures;
}

/** Cover stale PID identity, rounded proc ticks, UID changes, and owner exit using the actual kernel predicate. */
int main() {
    task_struct task{0, {10409, 10409, 10409}, 98765432100ULL};
    pid identity{&task};
    na_channel channel{10409, &identity, 9876};
    check(na_owner_alive(&channel), "matching UID and proc start tick permit the owner");
    channel.start_ticks = 9875;
    check(!na_owner_alive(&channel), "stale start tick rejects a reused numeric PID");
    channel.start_ticks = 9877;
    check(!na_owner_alive(&channel), "future start tick is not accepted as the same owner");
    channel.start_ticks = 0;
    check(!na_owner_alive(&channel), "missing process creation identity is rejected");
    channel.start_ticks = 9876;
    task.start_boottime = 98760000000ULL;
    check(na_owner_alive(&channel), "exact proc tick boundary is accepted");
    task.start_boottime = 98769999999ULL;
    check(na_owner_alive(&channel), "sub-tick nanoseconds use proc-compatible truncation");
    task.start_boottime = 98770000000ULL;
    check(!na_owner_alive(&channel), "next tick no longer matches the published owner");
    task.start_boottime = 98765432100ULL;
    task.credentials.euid = 10410;
    check(!na_owner_alive(&channel), "changed effective UID rejects an otherwise matching owner");
    task.credentials = {10409, 10409, 10410};
    check(!na_owner_alive(&channel), "changed filesystem UID rejects an otherwise matching owner");
    task.credentials = {10410, 10409, 10409};
    check(!na_owner_alive(&channel), "changed real UID rejects an otherwise matching owner");
    task.credentials = {10409, 10409, 10409};
    task.exit_state = 1;
    check(!na_owner_alive(&channel), "exited task is rejected even while its PID object remains");
    task.exit_state = 0;
    identity.task = nullptr;
    check(!na_owner_alive(&channel), "retained PID without a live task is rejected");
    printf("cpu_owner_failures=%d\n", failures);
    return failures ? 1 : 0;
}
