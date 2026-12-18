#include <cerrno>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <fcntl.h>
#include <unistd.h>
#include "../cpu_provider_protocol.h"

namespace fixture {
std::string discovery, sent;
na_cpu_ack reply{};
size_t cursor;
int open_error, write_error, read_error, ack_bytes;
bool interrupt_read, interrupt_write;
constexpr const char *control = "/proc/0123456789abcdef0123456789abcdef";

/** Substitute the kernel endpoints so malformed metadata and receipts can be supplied deterministically. */
int open(const char *path, int) {
    if (open_error) { errno = open_error; return -1; }
    if (!strcmp(path, NA_CPU_DISCOVERY)) { cursor = 0; return 901; }
    if (!strcmp(path, control)) return 902;
    errno = ENOENT; return -1;
}

/** Model sequential sysfs reads and one binary receipt, including interrupted and truncated reads. */
ssize_t read(int fd, void *buffer, size_t size) {
    if (interrupt_read) { interrupt_read = false; errno = EINTR; return -1; }
    if (read_error) { errno = read_error; return -1; }
    if (fd == 901) {
        const size_t count = std::min(size, discovery.size() - cursor);
        memcpy(buffer, discovery.data() + cursor, count); cursor += count; return count;
    }
    const size_t count = std::min(size, static_cast<size_t>(ack_bytes));
    memcpy(buffer, &reply, count); return count;
}

/** Preserve the client's actual packet for wire-layout and payload assertions. */
ssize_t write(int, const void *buffer, size_t size) {
    if (interrupt_write) { interrupt_write = false; errno = EINTR; return -1; }
    if (write_error) { errno = write_error; return -1; }
    sent.assign(static_cast<const char *>(buffer), size); return size;
}

/** Fixture descriptors own no host resources. */
int close(int) { return 0; }

/** Reset a known v2 kernel response; expected names are literal, independent of the production validator. */
void reset() {
    discovery = "0123456789abcdef0123456789abcdef\n";
    reply = {0x4e414350U, 2, 17, 10409, {}};
    memcpy(reply.name, "fedcba9876543210fedcba9876543210", 32);
    open_error = write_error = read_error = 0;
    ack_bytes = 48; interrupt_read = interrupt_write = false; sent.clear(); cursor = 0;
}
}

#define open fixture::open
#define read fixture::read
#define write fixture::write
#define close fixture::close
#include "../cpu_provider.hpp"
#undef open
#undef read
#undef write
#undef close

namespace {
int failures, checks;
const std::string bytes = "processor\t: 0\nCPU architecture: 8\nCPU implementer\t: 0x41\nHardware\t: Client Test\n" + std::string(160, 'x') + "\n";

/** Report client-visible outcomes rather than asserting that a syscall mock was invoked. */
void check(bool value, const char *name) {
    ++checks;
    printf("%s: %s\n", value ? "PASS" : "FAIL", name);
    if (!value) ++failures;
}

/** Exercise the real production client against a deterministic live-owner identity. */
std::string publish() { return nativeprofile::cpu_provider_publish(1234, 10409, 4567, bytes); }
}

/** Reject malformed paths and identities while allowing monotonic receipt IDs beyond the live-channel capacity. */
int main() {
    fixture::reset();
    const auto path = publish();
    check(path == "/proc/meminfo_fedcba9876543210fedcba9876543210", "receipt name determines actual output path");
    na_cpu_publish request{};
    if (fixture::sent.size() >= 32) memcpy(&request, fixture::sent.data(), 32);
    check(fixture::sent.size() == bytes.size() + 32 && request.magic == 0x4e414350U && request.version == 2 &&
          request.uid == 10409 && request.pid == 1234 && request.start_ticks == 4567 && !request.reserved &&
          request.length == bytes.size() && fixture::sent.substr(32) == bytes, "v2 request retains owner identity and exact payload");
    for (const auto &name : std::vector<std::string>{"", "0123456789abcdef0123456789abcde\n",
             "0123456789abcdef0123456789abcdef0\n", "../3456789abcdef0123456789abcdef\n",
             "0123456789ABCDEF0123456789ABCDEF\n", "0123456789abcdef0123456789abcdef",
             "0123456789abcdef0123456789abcdef\nextra", std::string(32, '\0') + "\n"}) {
        fixture::reset(); fixture::discovery = name;
        check(publish().empty() && errno == EPROTO, "malformed discovery refused before path use");
    }
    for (unsigned id : {513U, 0xffffffffU}) {
        fixture::reset(); fixture::reply.id = id;
        check(publish() == "/proc/meminfo_fedcba9876543210fedcba9876543210",
              "receipt generation is independent of live-channel capacity");
    }
    for (int fault : {0, 1, 2, 4, 5, 6, 7, 8, 9}) {
        fixture::reset();
        if (fault == 0) fixture::reply.magic = 0;
        if (fault == 1) fixture::reply.version = 1;
        if (fault == 2) fixture::reply.id = 0;
        if (fault == 4) fixture::reply.uid = 10410;
        if (fault == 5) fixture::reply.name[0] = '/';
        if (fault == 6) fixture::reply.name[0] = '.';
        if (fault == 7) fixture::reply.name[0] = 'A';
        if (fault == 8) fixture::reply.name[0] = 0;
        if (fault == 9) fixture::ack_bytes = 47;
        check(publish().empty() && errno == EPROTO, "invalid or truncated receipt cannot become a proc path");
    }
    for (int fault = 0; fault < 3; ++fault) {
        fixture::reset();
        if (fault == 0) fixture::open_error = EACCES;
        if (fault == 1) fixture::write_error = EACCES;
        if (fault == 2) fixture::read_error = EACCES;
        check(publish().empty() && errno == EACCES, "kernel refusal errno is preserved");
    }
    fixture::reset(); fixture::interrupt_read = fixture::interrupt_write = true;
    check(publish() == "/proc/meminfo_fedcba9876543210fedcba9876543210", "interrupted discovery and publication retry normally");
    check(nativeprofile::cpu_provider_publish(1, 10409, 4567, bytes).empty() && errno == EINVAL,
          "invalid owner is rejected locally");
    printf("client_checks=%d failures=%d\n", checks, failures);
    return failures ? 1 : 0;
}
