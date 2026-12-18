#include "../collector.hpp"
#include <dirent.h>
#include <cstdlib>
#include <iostream>

namespace {
int assertions = 0;

/** Stop on a failed invariant and leave the failing assertion visible to the caller. */
void require(bool condition, const char *message) {
    ++assertions;
    if (!condition) { std::cerr << "FAIL: " << message << '\n'; std::exit(1); }
}

/** Construct an isolated directory record; tests never need kernel control writes. */
std::vector<char> record(const std::string &name) {
    size_t offset = offsetof(nodevisibility::LinuxDirent64, name);
    unsigned short size = static_cast<unsigned short>((offset + name.size() + 1 + 7) & ~size_t(7));
    std::vector<char> out(size, 0);
    memcpy(out.data() + offsetof(nodevisibility::LinuxDirent64, length), &size, sizeof(size));
    memcpy(out.data() + offset, name.c_str(), name.size() + 1);
    return out;
}

/** Exercise malformed records and collection limits so partial scans cannot become a clean absence. */
void directory_tests() {
    using namespace nodevisibility;
    size_t count = 0; std::vector<std::string> matches; bool limited = false; int error = 0;
    auto a = record("meminfo_0123"), b = record("ordinary"); a.insert(a.end(), b.begin(), b.end());
    require(consume_dirents(a.data(), a.size(), "/proc", count, matches, limited, error), "valid directory records");
    require(count == 2 && matches.size() == 1 && matches[0] == "/proc/meminfo_0123", "bounded name extraction");
    auto bad = record("susfs_path"); unsigned short zero = 0;
    memcpy(bad.data() + offsetof(LinuxDirent64, length), &zero, sizeof(zero));
    require(!consume_dirents(bad.data(), bad.size(), "/proc", count, matches, limited, error) && error == EIO, "reject zero record length");
    bad = record("susfs_path"); std::fill(bad.begin() + offsetof(LinuxDirent64, name), bad.end(), 'x'); error = 0;
    require(!consume_dirents(bad.data(), bad.size(), "/proc", count, matches, limited, error) && error == EIO, "reject unterminated name");
    bad = record("meminfo_../bad"); error = 0;
    require(!consume_dirents(bad.data(), bad.size(), "/proc", count, matches, limited, error) && error == EIO, "reject name containing slash");
    a = record("meminfo_123"); count = kDirectoryLimit; error = 0; limited = false;
    require(!consume_dirents(a.data(), a.size(), "/proc", count, matches, limited, error) && limited && !error, "entry cap is incomplete, not error-free completion");
    count = 0; matches.assign(kMatchLimit, "/proc/meminfo_x"); limited = false;
    require(!consume_dirents(a.data(), a.size(), "/proc", count, matches, limited, error) && limited, "match cap is explicit");
    require(!name_matches("meminfo") && !name_matches("vendor_na_file_view") && name_matches("na_file_view"), "only disclosed patterns match");
}

/** Count the test process's own descriptors, including the same temporary directory FD each time. */
size_t fd_count() {
    DIR *dir = opendir("/proc/self/fd"); require(dir != nullptr, "test can inspect its own FD directory");
    size_t count = 0; while (readdir(dir)) ++count; closedir(dir); return count;
}

/** Check actual reads, exact boundary detection, missing-path errors, and automatic FD release. */
void file_tests(const char *directory) {
    using namespace nodevisibility;
    std::string pattern = std::string(directory) + "/nodevisibility-test-XXXXXX";
    std::vector<char> filename(pattern.begin(), pattern.end()); filename.push_back(0);
    int fd = mkstemp(filename.data()); require(fd >= 0, "create test-owned temporary file");
    require(write(fd, "abcd", 4) == 4, "write test fixture"); close(fd);
    TextRead exact = read_text(filename.data(), 4), short_limit = read_text(filename.data(), 3);
    require(exact.opened && !exact.error && !exact.truncated && exact.value == "abcd", "exact byte limit is complete");
    require(short_limit.opened && short_limit.truncated && short_limit.value == "abc", "one-byte overflow is reported");
    TextRead zero_limit = read_text(filename.data(), 0);
    require(zero_limit.truncated && zero_limit.value.empty(), "zero byte limit is bounded");
    std::string missing = std::string(filename.data()) + ".absent";
    TextRead absent = read_text(missing.c_str(), 4);
    require(!absent.opened && absent.error == ENOENT && !text_status(absent)["complete"].get<bool>(), "absent file does not become an empty success");
    Json negative = check_path(missing, "comparison", "test", true);
    for (const auto &op : negative["operations"]) require(op["errno"] == ENOENT, "every absent-path operation preserves ENOENT");
    Json positive = check_path(filename.data(), "comparison", "test", true);
    bool has_opath = false, has_link = false, has_info = false;
    for (const auto &op : positive["operations"]) {
        if (op["operation"] == "openat_O_PATH") has_opath = op["success"];
        if (op["operation"] == "readlink_self_fd") has_link = op["target"] == filename.data();
        if (op["operation"] == "read_self_fdinfo") has_info = op["complete"];
    }
    require(has_opath && has_link && has_info, "own O_PATH descriptor metadata is collected");
    Json metadata_only = check_path(filename.data(), "enumerated", "test", false);
    require(metadata_only["operations"].is_array() && metadata_only["content_read"] == "not_requested", "metadata-only path keeps its operations array valid");
    for (const auto &op : metadata_only["operations"]) require(op["operation"] != "openat_O_RDONLY", "metadata-only path does not open content");
    size_t before = fd_count();
    for (int i = 0; i < 64; ++i) { (void)check_path(filename.data(), "comparison", "test", true); (void)check_path(missing, "comparison", "test", true); (void)check_path(filename.data(), "enumerated", "test", false); }
    require(fd_count() == before, "success and failure paths release all descriptors");
    require(unlink(filename.data()) == 0, "remove only test-owned fixture");
}
}

/** Run bounded collector checks under the caller's existing credentials, normally ADB Shell. */
int main(int argc, char **argv) {
    require(argc == 2, "pass an explicit writable test directory");
    directory_tests(); file_tests(argv[1]);
    auto report = nodevisibility::collect();
    require(report["directories"].size() == 5 && report["text_checks"].size() == 5, "full collector covers directory and text groups");
    size_t fixed = 0;
    for (const auto &path : report["paths"]) {
        if (path["origin"] == "preset") ++fixed;
        require(path["operations"].is_array() && !path["operations"].empty(), "full report keeps every path's operations");
    }
    require(fixed == 25, "all previous fixed-path checks are preserved");
    require(!report.dump(-1, ' ', true, nodevisibility::Json::error_handler_t::replace).empty(), "full report serializes without exceptions");
    std::cout << "PASS assertions=" << assertions << " uid=" << getuid() << " euid=" << geteuid() << '\n';
}
