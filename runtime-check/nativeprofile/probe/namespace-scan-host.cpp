#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

struct Peer { std::string name; uint64_t inode; int uid; std::string package; bool readable = true; };
struct DIR { size_t cursor = 0; };
struct dirent { char d_name[64]; };
struct ScanStat { uint64_t st_ino; };
static std::vector<Peer> peers;
static unsigned uid_reads, name_reads;
static bool directory_unavailable;

/** Supply a bounded proc listing without touching the host's process namespace. */
static DIR *opendir(const char *) { static DIR dir; dir.cursor = 0; return directory_unavailable ? nullptr : &dir; }
/** Return real fixture entries one at a time, including malformed process names. */
static dirent *readdir(DIR *dir) {
    static dirent entry;
    if (dir->cursor == peers.size()) return nullptr;
    snprintf(entry.d_name, sizeof(entry.d_name), "%s", peers[dir->cursor++].name.c_str());
    return &entry;
}
/** Fixture directory owns no external resources. */
static int closedir(DIR *) { return 0; }
/** Resolve only the requested proc namespace metadata, with explicit inaccessible fixtures. */
static int fixture_stat(const char *path, ScanStat *result) {
    long pid = 0;
    if (sscanf(path, "/proc/%ld/ns/mnt", &pid) != 1) return -1;
    for (const auto &peer : peers) if (peer.name == std::to_string(pid) && peer.readable) {
        result->st_ino = peer.inode; return 0;
    }
    return -1;
}
/** Count status-file reads so unrelated namespaces cannot silently reintroduce the expensive path. */
static int process_uid(int pid) {
    ++uid_reads;
    for (const auto &peer : peers) if (peer.name == std::to_string(pid)) return peer.uid;
    return -1;
}
/** Count command reads while preserving the production foreign-package decision. */
static std::string process_package(int pid) {
    ++name_reads;
    for (const auto &peer : peers) if (peer.name == std::to_string(pid)) return peer.package;
    return {};
}
#define ino_t uint64_t
#define stat ScanStat
#define ScanStat(...) fixture_stat(__VA_ARGS__)
#include "namespace-scan-under-test.inc"
#undef ScanStat
#undef stat
#undef ino_t

/** Check production routing results and observable I/O budgets independently. */
int main() {
    int failures = 0;
    const auto check = [&](bool ok, const char *name) {
        printf("%s %s\n", ok ? "PASS" : "FAIL", name); if (!ok) ++failures;
    };
    for (int pid = 100; pid < 1100; ++pid) peers.push_back({std::to_string(pid), 9000, 10100, "unrelated"});
    check(namespace_is_exclusive(42, 77, "selected"), "unrelated namespaces do not conflict");
    check(uid_reads == 0 && name_reads == 0, "unrelated namespaces require no status or command reads");
    peers = {{"77",42,10100,"selected"},{"78",42,10100,"selected"}};
    uid_reads = name_reads = 0;
    check(namespace_is_exclusive(42,77,"selected") && uid_reads == 1 && name_reads == 1, "same-package peer permitted and requested PID skipped");
    peers.push_back({"79",42,10200,"foreign"});
    check(!namespace_is_exclusive(42,77,"selected"), "foreign app sharing namespace is rejected");
    peers = {{"79",42,1000,"system"}};
    check(namespace_is_exclusive(42,77,"selected"), "existing system-UID policy is unchanged");
    peers = {{"79",42,10200,""}};
    check(!namespace_is_exclusive(42,77,"selected"), "unknown same-namespace app identity is rejected");
    peers = {{"79",42,10200,"foreign",false},{"80x",42,10200,"foreign"},{"self",42,10200,"foreign"}};
    check(namespace_is_exclusive(42,77,"selected"), "vanished and non-PID entries preserve existing behavior");
    directory_unavailable = true;
    check(!namespace_is_exclusive(42,77,"selected"), "unreadable process listing fails closed");
    printf("namespace_scan_failures=%d\n", failures);
    return failures ? 1 : 0;
}
