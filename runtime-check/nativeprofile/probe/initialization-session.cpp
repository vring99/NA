#include SESSION_HEADER
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <cstdio>
#include <cstdlib>
#include <string>

using nativeprofile::initialization::Continuation;
using nativeprofile::initialization::Identity;
using nativeprofile::initialization::capture_state;
static int checks = 0, failures = 0;

/** Record independently observable acceptance and rejection behavior. */
static void expect(bool value, const char *name) {
    ++checks;
    if (!value) { ++failures; std::printf("FAIL %s\n", name); }
}

/** Write only a disposable root-owned fixture, never the installed configuration. */
static void write_file(const std::string &path, const std::string &bytes, mode_t mode = 0600) {
    const int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0 || write(fd, bytes.data(), bytes.size()) != static_cast<ssize_t>(bytes.size()) || fchmod(fd, mode)) std::abort();
    close(fd);
}

/** Exercise real protected files plus one-use identity, expiry and state-change boundaries. */
int main() {
    char directory[] = "/data/local/tmp/na-init-session-XXXXXX";
    if (geteuid() != 0 || !mkdtemp(directory)) return 2;
    const std::string root = directory;
    chmod(root.c_str(), 0700);
    write_file(root + "/config.enc", "signed-encrypted-original");
    write_file(root + "/config.key", std::string(32, 'k'));
    std::string original, next;
    expect(capture_state(root, original) && original.size() == 64, "protected state capture");
    expect(capture_state(root, next) && original == next, "identical state fingerprint");
    Identity app{123, 10123, 0, 987, 654, "example.application:service"};
    Continuation session;
    expect(session.begin(app, original, 100), "begin authenticated continuation");
    expect(!session.begin(app, original, 101), "cannot replace issued continuation");
    expect(session.consume(app, original, 101), "valid one-shot continuation");
    expect(!session.consume(app, original, 102), "reject reuse");
    auto reject_identity = [&](Identity changed, const char *name) {
        Continuation value; value.begin(app, original, 100);
        expect(!value.consume(changed, original, 101), name);
        expect(!value.consume(app, original, 102), "rejected continuation is consumed");
    };
    auto changed = app; ++changed.pid; reject_identity(changed, "reject different PID");
    changed = app; ++changed.uid; reject_identity(changed, "reject different UID");
    changed = app; ++changed.start; reject_identity(changed, "reject PID reuse");
    changed = app; ++changed.child_zygote; reject_identity(changed, "reject changed process category");
    changed = app; ++changed.config_hash; reject_identity(changed, "reject different configuration");
    changed = app; changed.process += ":other"; reject_identity(changed, "reject different process name");
    Continuation expired; expired.begin(app, original, 100);
    expect(!expired.consume(app, original, 2100), "reject expired continuation");
    Continuation backwards; backwards.begin(app, original, 100);
    expect(!backwards.consume(app, original, 99), "reject invalid monotonic interval");
    write_file(root + "/overrides.enc", "encrypted-selection");
    expect(capture_state(root, next) && next != original, "new override invalidates state");
    Continuation updated; updated.begin(app, original, 100);
    expect(!updated.consume(app, next, 101), "reject changed ciphertext");
    const auto with_override = next;
    struct stat info{}; stat((root + "/overrides.enc").c_str(), &info);
    write_file(root + "/overrides.enc", "encrypted-selectioN");
    const timespec times[] = {info.st_atim, info.st_mtim};
    utimensat(AT_FDCWD, (root + "/overrides.enc").c_str(), times, 0);
    expect(capture_state(root, next) && next != with_override, "same size and restored mtime cannot hide changed bytes");
    unlink((root + "/overrides.enc").c_str());
    expect(capture_state(root, next) && next == original, "optional override absence");
    write_file(root + "/config.key", std::string(32, 'K'));
    expect(capture_state(root, next) && next != original, "changed private key invalidates state");
    write_file(root + "/config.key", std::string(32, 'k'));
    chmod((root + "/config.key").c_str(), 0644);
    expect(!capture_state(root, next), "reject public private-key permissions");
    chmod((root + "/config.key").c_str(), 0600);
    rename((root + "/config.enc").c_str(), (root + "/saved.enc").c_str());
    symlink("saved.enc", (root + "/config.enc").c_str());
    expect(!capture_state(root, next), "reject ciphertext symlink");
    unlink((root + "/config.enc").c_str());
    rename((root + "/saved.enc").c_str(), (root + "/config.enc").c_str());
    chmod(root.c_str(), 0755);
    expect(!capture_state(root, next), "reject exposed state directory");
    chmod(root.c_str(), 0700);
    write_file(root + "/overrides.enc", "");
    expect(!capture_state(root, next), "reject empty override instead of treating as absent");
    unlink((root + "/overrides.enc").c_str());
    unlink((root + "/config.enc").c_str());
    expect(!capture_state(root, next), "reject missing original");
    unlink((root + "/config.key").c_str());
    rmdir(root.c_str());
    std::printf("checks=%d failures=%d\n", checks, failures);
    return failures ? 1 : 0;
}
