#include <cerrno>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <string>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <unistd.h>

namespace {
int failures = 0;

/** Report only structural test results, not system-property values or device identifiers. */
void check(bool ok, const char *name) {
    printf("%s: %s errno=%d\n", ok ? "PASS" : "FAIL", name, ok ? 0 : errno);
    if (!ok) ++failures;
}

struct Mapping {
    uintptr_t start = 0, end = 0;
    unsigned long offset = 0, inode = 0;
    std::string device, permissions, path;
};

/** Resolve one live VMA by address, retaining file identity for comparison across clone/restore. */
Mapping mapping_for(const void *address) {
    Mapping result;
    FILE *maps = fopen("/proc/self/maps", "re");
    if (!maps) return result;
    char line[4096];
    while (fgets(line, sizeof(line), maps)) {
        unsigned long start, end, offset, inode;
        char permissions[5]{}, device[32]{};
        int consumed = 0;
        if (sscanf(line, "%lx-%lx %4s %lx %31s %lu %n", &start, &end, permissions,
                &offset, device, &inode, &consumed) != 6) continue;
        const auto pointer = reinterpret_cast<uintptr_t>(address);
        if (pointer < start || pointer >= end) continue;
        result = {start, end, offset, inode, device, permissions, line + consumed};
        break;
    }
    fclose(maps);
    return result;
}

/** Compare backing-file identity and access flags independently of the clone's address. */
bool same_backing(const Mapping &a, const Mapping &b) {
    return a.start && b.start && a.inode == b.inode && a.device == b.device &&
        a.offset == b.offset && a.permissions == b.permissions && a.path == b.path;
}

/** Verify that the current Android kernel can clone a real shared bionic area without changing its live mapping. */
void real_property_clone() {
    const prop_info *info = __system_property_find("ro.product.model");
    const auto before = mapping_for(info);
    check(info && before.start && before.permissions == "r--s", "real bionic area is a readable shared VMA");
    if (!info || !before.start) return;
    const size_t size = before.end - before.start;
    void *copy = mremap(reinterpret_cast<void *>(before.start), 0, size, MREMAP_MAYMOVE);
    check(copy != MAP_FAILED, "old_size=0 duplicates the original bionic VMA");
    if (copy == MAP_FAILED) return;
    check(same_backing(before, mapping_for(copy)) && same_backing(before, mapping_for(info)),
          "both bionic mappings retain the original inode, path and flags");
    check(!memcmp(copy, reinterpret_cast<void *>(before.start), size), "clone exposes the same property-area bytes");
    check(!munmap(copy, size), "duplicate bionic VMA is released");
}

/** Exercise shared updates and rollback using two test-owned files; never write an Android property. */
void shared_restore() {
    const size_t size = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    char original_path[] = "/data/local/tmp/na-vma-original-XXXXXX";
    char replacement_path[] = "/data/local/tmp/na-vma-replacement-XXXXXX";
    const int original_fd = mkstemp(original_path), replacement_fd = mkstemp(replacement_path);
    void *live = MAP_FAILED, *backup = MAP_FAILED, *replacement = MAP_FAILED;
    const bool ready = original_fd >= 0 && replacement_fd >= 0 && !ftruncate(original_fd, size) &&
        !ftruncate(replacement_fd, size) && pwrite(original_fd, "A", 1, 0) == 1 &&
        pwrite(replacement_fd, "B", 1, 0) == 1;
    check(ready, "test-owned shared files prepared");
    if (ready) {
        live = mmap(nullptr, size, PROT_READ, MAP_SHARED, original_fd, 0);
        replacement = mmap(nullptr, size, PROT_READ, MAP_SHARED, replacement_fd, 0);
        check(live != MAP_FAILED && replacement != MAP_FAILED, "both shared fixtures mapped");
        if (live != MAP_FAILED && replacement != MAP_FAILED) {
            const auto original = mapping_for(live);
            backup = mremap(live, 0, size, MREMAP_MAYMOVE);
            check(backup != MAP_FAILED && same_backing(original, mapping_for(backup)),
                  "backup retains the original shared backing file");
            if (backup != MAP_FAILED) {
                check(pwrite(original_fd, "C", 1, 0) == 1 && *static_cast<char *>(live) == 'C' &&
                      *static_cast<char *>(backup) == 'C', "source writes remain live in both original and backup");
                const bool moved = mremap(replacement, size, size, MREMAP_MAYMOVE | MREMAP_FIXED, live) != MAP_FAILED;
                check(moved && *static_cast<char *>(live) == 'B', "replacement changes only the selected VMA");
                if (moved) {
                    replacement = MAP_FAILED;
                    const bool restored = mremap(backup, size, size, MREMAP_MAYMOVE | MREMAP_FIXED, live) != MAP_FAILED;
                    check(restored && *static_cast<char *>(live) == 'C' && same_backing(original, mapping_for(live)),
                          "rollback restores original bytes, inode, path and flags");
                    if (restored) {
                        backup = MAP_FAILED;
                        check(pwrite(original_fd, "D", 1, 0) == 1 && *static_cast<char *>(live) == 'D',
                              "restored mapping still observes later source updates");
                    }
                }
            }
        }
    }
    if (replacement != MAP_FAILED) munmap(replacement, size);
    if (backup != MAP_FAILED) munmap(backup, size);
    if (live != MAP_FAILED) munmap(live, size);
    if (original_fd >= 0) { close(original_fd); check(!unlink(original_path), "original test file removed"); }
    if (replacement_fd >= 0) { close(replacement_fd); check(!unlink(replacement_path), "replacement test file removed"); }
}
} // namespace

/** Run as the ordinary ADB shell UID; mount operations and writes to system properties are not used. */
int main() {
    setbuf(stdout, nullptr);
    printf("uid=%u\n", static_cast<unsigned>(getuid()));
    real_property_clone();
    shared_restore();
    printf("property_vma_failures=%d\n", failures);
    return failures ? 1 : 0;
}
