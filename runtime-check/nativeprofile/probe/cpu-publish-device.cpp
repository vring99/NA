#define NATIVEPROFILE_STANDALONE
#define main nativeprofile_standalone_main
#include "runtime.cpp"
#undef main

/** Replay the production publish step by step from the confined worker domain.
 *  Results travel through a shared page because the worker cannot write diagnostic files. */
namespace {
constexpr unsigned kOwnerUid = 10274;

/** Per-step outcome of the provider transaction. */
struct StepReport {
    int entered, open_fd, open_errno, write_result, write_errno, read_result, read_errno;
    unsigned ack_magic, ack_version, ack_id, ack_uid, sent_length;
    int client_ok;
};

/** Minimal snapshot that satisfies the production byte validation. */
std::string fixture() {
    std::string bytes = "processor\t: 0\nCPU architecture: 8\nCPU implementer\t: 0x41\nHardware\t: provider-probe\n";
    bytes.append(160, 'a');
    bytes.push_back('\n');
    return bytes;
}

/** Hold a disposable non-root owner so kernel-side ownership checks have something real to match. */
pid_t spawn_owner() {
    int ready[2];
    if (pipe(ready)) return -1;
    const pid_t child = fork();
    if (!child) {
        close(ready[0]);
        const bool dropped = !setgroups(0, nullptr) && !setresgid(kOwnerUid, kOwnerUid, kOwnerUid) &&
            !setresuid(kOwnerUid, kOwnerUid, kOwnerUid);
        if (!dropped || write(ready[1], "1", 1) != 1) _exit(2);
        for (;;) pause();
    }
    close(ready[1]);
    char byte = 0;
    const bool ok = child > 0 && read(ready[0], &byte, 1) == 1 && byte == '1';
    close(ready[0]);
    return ok ? child : -1;
}
} // namespace

/** Perform the exact control transaction and publish every errno to the shared page. */
int main() {
    if (getuid() != 0) return 2;
    auto *report = static_cast<StepReport *>(mmap(nullptr, 4096, PROT_READ | PROT_WRITE,
        MAP_SHARED | MAP_ANONYMOUS, -1, 0));
    if (report == MAP_FAILED) return 3;
    report->open_fd = report->write_result = report->read_result = -100;
    const pid_t owner = spawn_owner();
    if (owner < 0) return 4;
    const std::string bytes = fixture();
    const na_cpu_publish header{NA_CPU_MAGIC, NA_CPU_VERSION, kOwnerUid, static_cast<na_cpu_u32>(bytes.size()),
                                static_cast<na_cpu_u32>(owner), 0, process_start_time(owner)};
    std::string packet(reinterpret_cast<const char *>(&header), sizeof(header));
    packet.append(bytes);
    report->sent_length = static_cast<unsigned>(packet.size());
    const pid_t worker = fork();
    if (!worker) {
        report->entered = prepare_mount_worker();
        errno = 0;
        const auto control_path = nativeprofile::cpu_provider_control_path();
        const int fd = control_path.empty() ? -1 : open(control_path.c_str(), O_RDWR | O_CLOEXEC);
        report->open_fd = fd;
        report->open_errno = errno;
        if (fd >= 0) {
            errno = 0;
            report->write_result = static_cast<int>(write(fd, packet.data(), packet.size()));
            report->write_errno = errno;
            na_cpu_ack ack{};
            errno = 0;
            report->read_result = static_cast<int>(read(fd, &ack, sizeof(ack)));
            report->read_errno = errno;
            report->ack_magic = ack.magic;
            report->ack_version = ack.version;
            report->ack_id = ack.id;
            report->ack_uid = ack.uid;
            close(fd);
        }
        const auto published = nativeprofile::cpu_provider_publish(owner, kOwnerUid, header.start_ticks, bytes);
        const int snapshot = published.empty() ? -1 : open(published.c_str(), O_RDONLY | O_CLOEXEC);
        char output[1024]{};
        const ssize_t length = snapshot >= 0 ? read(snapshot, output, sizeof(output)) : -1;
        if (snapshot >= 0) close(snapshot);
        report->client_ok = length == static_cast<ssize_t>(bytes.size()) &&
            std::string(output, length > 0 ? length : 0) == bytes;
        _exit(0);
    }
    int status = 0;
    while (worker > 0 && waitpid(worker, &status, 0) < 0 && errno == EINTR) {}
    printf("entered=%d open_fd=%d open_errno=%d write_result=%d write_errno=%d read_result=%d read_errno=%d\n",
        report->entered, report->open_fd, report->open_errno, report->write_result, report->write_errno,
        report->read_result, report->read_errno);
    printf("sent_length=%u ack_magic=0x%08x ack_version=%u ack_id=%u ack_uid=%u owner_uid=%u owner_ticks=%llu\n",
        report->sent_length, report->ack_magic, report->ack_version, report->ack_id, report->ack_uid, kOwnerUid,
        static_cast<unsigned long long>(header.start_ticks));
    kill(owner, SIGTERM);
    while (waitpid(owner, nullptr, 0) < 0 && errno == EINTR) {}
    printf("production_client_in_worker=%d\n", report->client_ok);
    return report->entered && report->ack_magic == NA_CPU_MAGIC && report->ack_version == NA_CPU_VERSION &&
        report->ack_uid == kOwnerUid && report->read_result == sizeof(na_cpu_ack) && report->client_ok ? 0 : 1;
}
