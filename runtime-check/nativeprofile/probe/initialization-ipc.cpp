#include "cache_ipc.hpp"
#include "initialization_session.hpp"
#include <sched.h>
#include <signal.h>
#include <sys/wait.h>
#include <cstdio>

static int checks = 0, failures = 0;

/** Report only predicates and error codes, never configuration, ciphertext or key contents. */
static void expect(bool ok, const char *name) {
    ++checks;
    if (!ok) { ++failures; std::printf("FAIL %s\n", name); }
}

/** Exercise the actual daemon/client pair with ciphertext copies in a disposable network namespace. */
int main() {
    using namespace nativeprofile;
    const std::string scratch = auth::kStateDirectory;
    if (scratch != "/data/nativeprofile-state/.initialization-ipc-probe" || geteuid() != 0 ||
        unshare(CLONE_NEWNET) || mkdir(scratch.c_str(), 0700)) { std::printf("fixture_unavailable errno=%d\n", errno); return 2; }
    for (const char *name : {"config.enc", "config.key", "overrides.enc"}) {
        std::string bytes = auth::read_regular(std::string("/data/nativeprofile-state/") + name, 1048576);
        auth::WipeString wipe(bytes);
        if (bytes.empty() || !auth::atomic_write(scratch, name, bytes)) return 3;
    }
    const pid_t child = fork();
    if (child == 0) _exit(cache::run(auth::kActiveModule, false));
    if (child < 0) return 3;
    cache::Snapshot snapshot;
    std::string error, expected;
    bool ready = false;
    for (int i = 0; i < 40 && !ready; ++i) {
        ready = cache::get(auth::kActiveModule, snapshot, error, false, true);
        if (!ready) usleep(25000);
    }
    expect(ready, "authenticated transaction snapshot");
    expect(initialization::capture_state(scratch, expected) && snapshot.state_revision == expected,
        "daemon snapshot matches exact current ciphertext state");
    cache::Snapshot legacy;
    expect(cache::get(auth::kActiveModule, legacy, error) && legacy.config == snapshot.config &&
        legacy.cpu == snapshot.cpu && legacy.state_revision.empty(), "legacy reads retain existing behavior");
    cache::Json response;
    expect(!cache::call({{"operation","get"},{"transaction","true"}},response,error) && error == "invalid_request",
        "reject malformed transaction flag");
    expect(!cache::call({{"operation","unknown"},{"transaction",true}},response,error) && error == "invalid_request",
        "reject unknown operation");
    expect(auth::atomic_write(scratch,"overrides.enc","corrupted-copy"), "mutate only copied ciphertext");
    expect(!cache::get(auth::kActiveModule, legacy, error, false, true), "damaged ciphertext is never authorized");
    kill(child, SIGTERM);
    while (waitpid(child, nullptr, 0) < 0 && errno == EINTR) {}
    for (const char *name : {"config.enc","config.key","overrides.enc","cache.lock"}) unlink((scratch+"/"+name).c_str());
    expect(!rmdir(scratch.c_str()), "remove disposable encrypted state");
    std::printf("checks=%d failures=%d\n", checks, failures);
    return failures ? 1 : 0;
}
