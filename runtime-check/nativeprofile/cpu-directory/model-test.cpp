/* SPDX-License-Identifier: GPL-2.0-only */
#include "model.h"
#include "runtime/cpu-filesystem.hpp"
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <memory>
#include <sstream>

namespace {
unsigned checks = 0, failures = 0;

/** Keep every failed independent contract in the exit status without changing any production verdict. */
void check(bool passed, const std::string &name) {
    ++checks;
    if (!passed) { ++failures; std::fprintf(stderr, "FAIL %s\n", name.c_str()); }
}

/** Own copied records while the C builder proves it does not depend on the original JSON storage. */
struct Records {
    std::vector<std::string> paths, values;
    std::vector<na_cpu_directory_record> records;
    /** Translate only the existing string/false/null CPU record semantics. */
    explicit Records(const nlohmann::ordered_json &nodes) {
        paths.reserve(nodes.size()); values.reserve(nodes.size()); records.reserve(nodes.size());
        for (auto it = nodes.begin(); it != nodes.end(); ++it) {
            paths.push_back(it.key());
            values.push_back(it->is_string() ? it->get<std::string>() : "");
            const auto kind = it->is_string() ? NA_CPU_DIRECTORY_VALUE :
                it->is_null() ? NA_CPU_DIRECTORY_ABSENT : NA_CPU_DIRECTORY_DENIED;
            records.push_back({paths.back().c_str(), it->is_string() ? values.back().data() : nullptr,
                               values.back().size(), kind});
        }
    }
};

using Tree = std::unique_ptr<na_cpu_directory_tree, decltype(&na_cpu_directory_free)>;

/** Build one model through its real public C entry point. */
Tree build(const std::vector<na_cpu_directory_record> &records, const std::string &name) {
    na_cpu_directory_tree *tree = nullptr;
    check(na_cpu_directory_build(records.data(), records.size(), &tree) == 0 && tree, name);
    return Tree(tree, na_cpu_directory_free);
}

/** Encode ordinary FUSE protocol requests for comparison with the existing production dispatcher. */
std::vector<char> packet(uint32_t operation, uint64_t node, const void *body = nullptr, size_t size = 0) {
    std::vector<char> bytes(sizeof(fuse_in_header) + size);
    fuse_in_header header{}; header.len = bytes.size(); header.opcode = operation;
    header.unique = checks + 1; header.nodeid = node; header.uid = header.gid = 10094;
    std::memcpy(bytes.data(), &header, sizeof(header));
    if (size) std::memcpy(bytes.data() + sizeof(header), body, size);
    return bytes;
}

/** Decode only a complete real response header. */
int status(const std::vector<char> &bytes) {
    if (bytes.size() < sizeof(fuse_out_header)) return -EPROTO;
    fuse_out_header header{}; std::memcpy(&header, bytes.data(), sizeof(header)); return header.error;
}

/** Decode successful fixed-size responses without alignment assumptions. */
template<class Value> Value body(const std::vector<char> &bytes) {
    Value result{};
    if (!status(bytes) && bytes.size() >= sizeof(fuse_out_header) + sizeof(result))
        std::memcpy(&result, bytes.data() + sizeof(fuse_out_header), sizeof(result));
    return result;
}

/** Resolve components with the production dispatcher, preserving the first actual lookup error. */
uint64_t lookup(nativeprofile::cpu_filesystem::Server &server, const std::string &path, int &error) {
    uint64_t node = FUSE_ROOT_ID; size_t offset = 0; error = 0;
    while (offset < path.size()) {
        const auto slash = path.find('/', offset);
        const auto part = path.substr(offset, slash == std::string::npos ? slash : slash - offset);
        const auto response = server.dispatch(packet(FUSE_LOOKUP, node, part.c_str(), part.size() + 1));
        error = status(response); if (error) return 0;
        node = body<fuse_entry_out>(response).nodeid;
        if (slash == std::string::npos) break;
        offset = slash + 1;
    }
    return node;
}

/** Read a literal through the existing production open/read/release protocol. */
std::string fuse_read(nativeprofile::cpu_filesystem::Server &server, uint64_t node, int &error) {
    fuse_open_in open{}; open.flags = O_RDONLY;
    const auto opened = server.dispatch(packet(FUSE_OPEN, node, &open, sizeof(open)));
    error = status(opened); if (error) return {};
    const auto handle = body<fuse_open_out>(opened).fh;
    fuse_read_in read{}; read.fh = handle; read.size = 8192;
    const auto response = server.dispatch(packet(FUSE_READ, node, &read, sizeof(read)));
    error = status(response);
    const auto bytes = error ? std::string() : std::string(response.data() + sizeof(fuse_out_header),
                                                        response.size() - sizeof(fuse_out_header));
    fuse_release_in release{}; release.fh = handle;
    check(!status(server.dispatch(packet(FUSE_RELEASE, node, &release, sizeof(release)))), "oracle release");
    return bytes;
}

/** Compare full profile reads, path identities, directories and all three record states with the production semantics. */
void profile(const std::string &name, const nlohmann::ordered_json &nodes, int original) {
    check(nativeprofile::valid_cpu_sysfs(nodes), name + " existing input validation");
    Records input(nodes); auto tree = build(input.records, name + " construct complete profile");
    if (!tree) return;
    na_cpu_directory_tree *copied_tree = nullptr;
    check(!na_cpu_directory_clone(tree.get(), &copied_tree) && copied_tree, name + " clone committed tree");
    Tree snapshot(copied_tree, na_cpu_directory_free);
    auto reverse = input.records; std::reverse(reverse.begin(), reverse.end());
    auto reordered = build(reverse, name + " construct reordered profile");
    nativeprofile::Profile configured;
    std::set<std::string> directories{""};
    for (auto it = nodes.begin(); it != nodes.end(); ++it) {
        if (it->is_null()) configured.cpu_sysfs_missing.insert(it.key());
        else {
            configured.cpu_sysfs.push_back({it.key(), it->is_string() ? it->get<std::string>() : "", it->is_string()});
            for (size_t slash = it.key().find('/'); slash != std::string::npos; slash = it.key().find('/', slash + 1))
                directories.insert(it.key().substr(0, slash));
        }
    }
    nativeprofile::cpu_filesystem::Server oracle(original, configured, 10094);
    fuse_init_in init{}; init.major = 7; init.minor = 35;
    check(!status(oracle.dispatch(packet(FUSE_INIT, 0, &init, sizeof(init)))), "oracle initialization");
    std::set<unsigned> independent;
    size_t readable = 0, denied = 0, absent = 0;
    for (auto it = nodes.begin(); it != nodes.end(); ++it) {
        const auto label = name + ":" + it.key();
        na_cpu_directory_view view{}, other{}, by_id{};
        check(!na_cpu_directory_lookup(tree.get(), it.key().c_str(), &view), label + " lookup");
        check(reordered && !na_cpu_directory_lookup(reordered.get(), it.key().c_str(), &other) &&
              view.kind == other.kind && view.identity == other.identity, label + " order-independent identity");
        int oracle_error = 0;
        const auto oracle_node = lookup(oracle, it.key(), oracle_error);
        char buffer[8192]; size_t copied = 777;
        const auto result = na_cpu_directory_read(tree.get(), it.key().c_str(), 0, buffer, sizeof(buffer), &copied);
        if (it->is_null()) {
            ++absent;
            check(view.kind == NA_CPU_DIRECTORY_ABSENT && !view.identity && result == -ENOENT && !copied &&
                  oracle_error == -ENOENT && !oracle_node, label + " genuinely absent");
            continue;
        }
        check(view.identity && independent.insert(view.identity).second &&
              !na_cpu_directory_get(tree.get(), view.identity, &by_id) && by_id.path && it.key() == by_id.path,
              label + " independent path object");
        check(!oracle_error && oracle_node, label + " oracle exists");
        const auto bytes = fuse_read(oracle, oracle_node, oracle_error);
        if (!it->is_string()) {
            ++denied;
            check(view.kind == NA_CPU_DIRECTORY_DENIED && result == -EACCES && !copied && oracle_error == -EACCES,
                  label + " denied remains present");
            continue;
        }
        ++readable;
        const auto expected = it->get<std::string>();
        check(view.kind == NA_CPU_DIRECTORY_VALUE && !result && copied == expected.size() &&
              std::string(buffer, copied) == expected && !oracle_error && bytes == expected,
              label + " exact bytes match existing dispatcher");
        size_t offset = 0; std::string chunks;
        do {
            copied = 999;
            check(!na_cpu_directory_read(tree.get(), it.key().c_str(), offset, buffer, 3, &copied), label + " chunk read");
            chunks.append(buffer, copied); offset += copied;
        } while (copied);
        check(chunks == expected, label + " partial reads retain every byte");
        check(!na_cpu_directory_read(tree.get(), it.key().c_str(), INT64_MAX, buffer, sizeof(buffer), &copied) && !copied,
              label + " large offset is EOF");
    }
    for (const auto &directory : directories) {
        size_t needed = 999;
        check(!na_cpu_directory_children(tree.get(), directory.c_str(), nullptr, 0, &needed), directory + " directory size");
        std::vector<unsigned> ids(needed); size_t count = 0;
        check(!na_cpu_directory_children(tree.get(), directory.c_str(), ids.data(), ids.size(), &count) && count == needed,
              directory + " directory enumeration");
        std::vector<std::string> actual;
        for (auto id : ids) {
            na_cpu_directory_view child{};
            check(!na_cpu_directory_get(tree.get(), id, &child) && child.kind != NA_CPU_DIRECTORY_ABSENT,
                  directory + " enumerated object exists");
            if (child.path) actual.emplace_back(child.path);
        }
        std::vector<std::string> expected;
        const auto prefix = directory.empty() ? "" : directory + "/";
        for (const auto &candidate : directories)
            if (candidate.compare(0, prefix.size(), prefix) == 0 && candidate.size() > prefix.size() &&
                candidate.find('/', prefix.size()) == std::string::npos) expected.push_back(candidate);
        for (auto it = nodes.begin(); it != nodes.end(); ++it)
            if (!it->is_null() && it.key().compare(0, prefix.size(), prefix) == 0 && it.key().size() > prefix.size() &&
                it.key().find('/', prefix.size()) == std::string::npos) expected.push_back(it.key());
        std::sort(expected.begin(), expected.end()); expected.erase(std::unique(expected.begin(), expected.end()), expected.end());
        check(actual == expected, directory + " complete configured directory children");
        if (needed) {
            std::vector<unsigned> short_buffer(needed, 0xfeedU);
            check(na_cpu_directory_children(tree.get(), directory.c_str(), short_buffer.data(), needed - 1, &count) == -ENOSPC &&
                  std::all_of(short_buffer.begin(), short_buffer.end(), [](unsigned v) { return v == 0xfeedU; }),
                  directory + " capacity failure publishes no partial directory");
        }
    }
    for (auto &value : input.values) std::fill(value.begin(), value.end(), 'X');
    for (auto it = nodes.begin(); it != nodes.end(); ++it) if (it->is_string()) {
        char bytes[8192]; size_t size = 0;
        check(!na_cpu_directory_read(tree.get(), it.key().c_str(), 0, bytes, sizeof(bytes), &size) &&
              std::string(bytes, size) == it->get<std::string>(), name + " owns copied bytes");
    }
    tree.reset();
    for (auto it = nodes.begin(); it != nodes.end(); ++it) {
        char bytes[8192]; size_t size = 999;
        if (!snapshot) break;
        const auto result = na_cpu_directory_read(snapshot.get(), it.key().c_str(), 0, bytes, sizeof(bytes), &size);
        if (it->is_string())
            check(!result && size == it->get_ref<const std::string &>().size() &&
                  std::string(bytes, size) == it->get<std::string>(), name + " snapshot outlives source generation");
        else
            check(result == (it->is_null() ? -ENOENT : -EACCES) && !size,
                  name + " snapshot preserves non-readable state");
    }
    std::printf("profile=%s records=%zu readable=%zu denied=%zu absent=%zu directories=%zu\n",
                name.c_str(), nodes.size(), readable, denied, absent, directories.size());
}

/** Exercise the /sys scope while retaining CPU grouping, exact missing leaves and unrelated source delegation. */
void system_paths() {
    nlohmann::ordered_json nodes = {
        {"devices/system/cpu/possible", "0\n"},
        {"devices/system/cpu/cpu0/online", "1\n"},
        {"devices/system/cpu/cpufreq/policy0/scaling_min_freq", "100\n"}
    };
    for (unsigned index = 0; index < NA_CPU_DIRECTORY_EXTERNAL_PATHS; ++index) {
        const char *path = na_cpu_directory_external_path(index);
        check(path && nativeprofile::cpu_sysfs_absent_path(std::string("/sys/") + path),
              "kernel and runtime accept the same fixed missing leaf");
        if (path) nodes[path] = nullptr;
    }
    check(!na_cpu_directory_external_path(NA_CPU_DIRECTORY_EXTERNAL_PATHS), "fixed missing-leaf catalog ends at its bound");
    Records input(nodes);
    auto tree = build(input.records, "system paths"); if (!tree) return;
    na_cpu_directory_view view{};
    for (const auto *path : {"devices/system/cpu/cpu9", "devices/system/cpu/cpu9/online",
                             "devices/system/cpu/cpufreq/policy7"}) {
        check(!na_cpu_directory_lookup(tree.get(), path, &view) && view.kind == NA_CPU_DIRECTORY_ABSENT,
              std::string("numeric absence under prefixed CPU root ") + path);
    }
    for (unsigned index = 0; index < NA_CPU_DIRECTORY_EXTERNAL_PATHS; ++index) {
        const auto path = std::string(na_cpu_directory_external_path(index));
        check(!na_cpu_directory_lookup(tree.get(), path.c_str(), &view) && view.kind == NA_CPU_DIRECTORY_ABSENT,
              "external leaf is absent " + path);
        check(!na_cpu_directory_lookup(tree.get(), (path + "/child").c_str(), &view) && view.kind == NA_CPU_DIRECTORY_ABSENT,
              "absent external leaf cannot expose descendants " + path);
        for (const auto kind : {NA_CPU_DIRECTORY_VALUE, NA_CPU_DIRECTORY_DENIED}) {
            const na_cpu_directory_record record{path.c_str(), nullptr, 0, kind};
            na_cpu_directory_tree *raw = nullptr;
            check(na_cpu_directory_build(&record, 1, &raw) == -EINVAL && !raw,
                  "external leaves accept only absence records " + path);
            na_cpu_directory_free(raw);
        }
    }
    for (const auto *path : {"devices/platform/soc/cpu9", "devices/system/cpu/uevent", "class/kgsl/kgsl-3d0/dev"}) {
        check(!na_cpu_directory_lookup(tree.get(), path, &view) && view.kind == NA_CPU_DIRECTORY_SOURCE,
              std::string("unconfigured source remains delegated ") + path);
    }
    for (const auto *path : {"devices/soc0", "devices/system/soc/soc0"}) {
        check(!na_cpu_directory_lookup(tree.get(), path, &view) && view.kind == NA_CPU_DIRECTORY_DIRECTORY,
              std::string("fixed external absence has traversable virtual parents ") + path);
        size_t children = 999;
        if (std::string(path) == "devices/soc0")
            check(!na_cpu_directory_children(tree.get(), path, nullptr, 0, &children) && !children,
                  std::string("absent leaves never appear in configured enumeration ") + path);
    }
    size_t needed = 0;
    check(!na_cpu_directory_children(tree.get(), "devices/system/cpu", nullptr, 0, &needed) && needed == 3,
          "prefixed CPU directory has only configured immediate children");
    for (const auto *path : {"devices/soc0/uevent", "class/kgsl/kgsl-3d0/reset", "devices/../soc0/soc_id",
                             "devices/system/cpu/cpu256/online", "devices/system/cpu/cpu00/online"}) {
        const na_cpu_directory_record record{path, nullptr, 0, NA_CPU_DIRECTORY_ABSENT};
        na_cpu_directory_tree *raw = nullptr;
        check(na_cpu_directory_build(&record, 1, &raw) == -EINVAL && !raw,
              std::string("out-of-scope absence rejected ") + path);
        na_cpu_directory_free(raw);
    }
}

/** Compare the directory and configuration grammars, including identification files and invalid boundaries. */
void boundaries() {
    Records input(nlohmann::ordered_json{{"online", ""}, {"cpu0/online", false}, {"cpu0/topology/cluster_id", nullptr},
                                      {"cpu0/cpufreq/scaling_cur_freq", "111\n"}, {"cpu1/cpufreq/scaling_cur_freq", "222\n"}});
    auto tree = build(input.records, "boundary model"); if (!tree) return;
    char bytes[32]; size_t copied = 99; na_cpu_directory_view view{};
    check(!na_cpu_directory_read(tree.get(), "online", 0, bytes, sizeof(bytes), &copied) && !copied, "empty file differs from missing");
    check(na_cpu_directory_read(tree.get(), "cpu0/online", 0, bytes, sizeof(bytes), &copied) == -EACCES, "denial differs from missing");
    check(na_cpu_directory_read(tree.get(), "cpu0/topology/cluster_id", 0, bytes, sizeof(bytes), &copied) == -ENOENT, "missing differs from denial");
    check(!na_cpu_directory_lookup(tree.get(), "cpu9", &view) && view.kind == NA_CPU_DIRECTORY_ABSENT, "unconfigured CPU group absent");
    check(!na_cpu_directory_lookup(tree.get(), "cpu9/online", &view) && view.kind == NA_CPU_DIRECTORY_ABSENT, "unconfigured group descendants absent");
    check(!na_cpu_directory_lookup(tree.get(), "cpufreq/policy7", &view) && view.kind == NA_CPU_DIRECTORY_ABSENT, "unconfigured policy absent");
    check(!na_cpu_directory_lookup(tree.get(), "uevent", &view) && view.kind == NA_CPU_DIRECTORY_SOURCE, "unconfigured original leaf delegates");
    check(na_cpu_directory_read(tree.get(), "uevent", 0, bytes, sizeof(bytes), &copied) == -EOPNOTSUPP && !copied,
          "source is never invented or silently passed");
    check(na_cpu_directory_read(tree.get(), "", 0, bytes, sizeof(bytes), &copied) == -EISDIR, "directory is not a file");
    check(na_cpu_directory_read(tree.get(), "online", -1, bytes, sizeof(bytes), &copied) == -EINVAL, "negative offset rejected");
    check(na_cpu_directory_lookup(tree.get(), "online/child", &view) == -ENOTDIR, "readable leaf cannot become parent");
    check(na_cpu_directory_lookup(tree.get(), "cpu0/online/child", &view) == -ENOTDIR, "denied leaf cannot become parent");
    for (const auto *path : {"../online", "cpu0/../online", "/online", "cpu0//online", "cpu0/", "cpu0/./online"})
        check(na_cpu_directory_lookup(tree.get(), path, &view) == -EINVAL, std::string("unsafe path rejected ") + path);
    for (const auto *path : {"online", "cpu0/online", "cpu0/topology/cluster_id", "cpu0/cpufreq/scaling_cur_freq",
                             "cpu255/online", "cpu256/online", "cpu01/online", "cpu/online", "cpufreq/policy255/scaling_driver",
                             "cpufreq/policy256/scaling_driver", "uevent", "cpu0/uevent", "cpu0/../../boot_id", "cpu0/topology",
                             "cpu0/regs/identification/midr_el1", "cpu7/regs/identification/revidr_el1",
                             "cpu255/regs/identification/smidr_el1", "cpu256/regs/identification/smidr_el1",
                             "cpu00/regs/identification/smidr_el1", "cpu0/regs/identification/smidr_EL1",
                             "cpu0/regs/identification/smidr_el10", "cpufreq/policy0/regs/identification/smidr_el1",
                             "cpu255/regs/identification/midr_el1", "cpu256/regs/identification/midr_el1",
                             "cpu00/regs/identification/revidr_el1", "cpu0/regs/identification/midr_EL1",
                             "cpu0/regs/identification/unknown", "cpu0/regs/../identification/midr_el1",
                             "cpufreq/policy0/regs/identification/midr_el1"}) {
        const na_cpu_directory_record record{path, "\n", 1, NA_CPU_DIRECTORY_VALUE};
        na_cpu_directory_tree *raw = nullptr;
        const int result = na_cpu_directory_build(&record, 1, &raw);
        check((result == 0) == nativeprofile::cpu_sysfs_path(path), std::string("existing CPU grammar ") + path);
        na_cpu_directory_free(raw);
    }
    auto duplicates = input.records; duplicates.push_back(duplicates.front());
    na_cpu_directory_tree *raw = reinterpret_cast<na_cpu_directory_tree *>(uintptr_t(1));
    check(na_cpu_directory_build(duplicates.data(), duplicates.size(), &raw) == -EEXIST && !raw, "duplicate path rejects transaction");
    char nul[] = {'a', 0, 'b'};
    na_cpu_directory_record bad{"online", nul, sizeof(nul), NA_CPU_DIRECTORY_VALUE};
    check(na_cpu_directory_build(&bad, 1, &raw) == -EINVAL && !raw, "embedded NUL retains current rejection");
    bad = {"online", nullptr, 1, NA_CPU_DIRECTORY_VALUE};
    check(na_cpu_directory_build(&bad, 1, &raw) == -EINVAL && !raw, "missing bytes rejected");
    bad = {"online", "x", 1, NA_CPU_DIRECTORY_DENIED};
    check(na_cpu_directory_build(&bad, 1, &raw) == -EINVAL && !raw, "denied input cannot retain payload bytes");
    check(na_cpu_directory_build(nullptr, 0, &raw) == -EINVAL && !raw, "empty transaction rejected");
    raw = reinterpret_cast<na_cpu_directory_tree *>(uintptr_t(1));
    check(na_cpu_directory_clone(nullptr, &raw) == -EINVAL && !raw, "missing clone source clears output");
    check(na_cpu_directory_clone(tree.get(), nullptr) == -EINVAL, "missing clone destination rejected");
}
}

/** Run the portable backend core against real public profile records and the existing production dispatcher, with no mounts. */
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    std::ifstream input(argv[1]); nlohmann::ordered_json fixtures;
    try { input >> fixtures; } catch (...) { return 3; }
    if (!fixtures.is_object() || fixtures.empty()) return 4;
    const char *temporary = std::getenv("TMPDIR");
#ifdef __ANDROID__
    if (!temporary || !*temporary) temporary = "/data/local/tmp";
#else
    if (!temporary || !*temporary) temporary = "/tmp";
#endif
    const std::string pattern = std::string(temporary) + "/na-cpu-directory-model-XXXXXX";
    std::vector<char> folder(pattern.begin(), pattern.end());
    folder.push_back(0);
    if (!mkdtemp(folder.data())) return 5;
    const int source = open(folder.data(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (source < 0) { rmdir(folder.data()); return 6; }
    boundaries();
    system_paths();
    for (auto it = fixtures.begin(); it != fixtures.end(); ++it) profile(it.key(), it.value(), source);
    close(source);
    check(rmdir(folder.data()) == 0, "fixture directory reclaimed");
    std::printf("checks=%u failures=%u scope=directory-model-only mounted=false syscall-routing=false\n", checks, failures);
    return failures ? 1 : 0;
}
