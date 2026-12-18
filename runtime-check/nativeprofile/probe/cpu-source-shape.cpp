/* SPDX-License-Identifier: GPL-2.0-only */
#include "../cpu_sysfs_config.hpp"
#include "../cpu-directory/fixture-child.hpp"
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <dirent.h>
#include <fcntl.h>
#include <fstream>
#include <grp.h>
#include <map>
#include <sched.h>
#include <set>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

namespace {
using Json = nlohmann::ordered_json;
constexpr const char *cpu_root = "/sys/devices/system/cpu";

/** Close inherited descriptors except standard output/error before the owned child drops its Unix identity. */
bool close_inherited() {
    DIR *opened = opendir("/proc/self/fd");
    if (!opened) return false;
    const int own = dirfd(opened);
    for (;;) {
        errno = 0;
        const auto *entry = readdir(opened);
        if (!entry) {
            const int error = errno;
            closedir(opened);
            return error == 0;
        }
        char *end = nullptr;
        const long value = std::strtol(entry->d_name, &end, 10);
        if (end && !*end && value > 2 && value != own) close(static_cast<int>(value));
    }
}

/** List only immediate CPU or policy groups; retain enumeration failures instead of treating them as an empty tree. */
Json groups(const std::string &directory, const std::string &prefix) {
    Json output{{"names", Json::array()}, {"errno", 0}};
    DIR *opened = opendir(directory.c_str());
    if (!opened) {
        output["errno"] = errno;
        return output;
    }
    for (;;) {
        errno = 0;
        const auto *entry = readdir(opened);
        if (!entry) {
            output["errno"] = errno;
            break;
        }
        const std::string name(entry->d_name);
        if (name.rfind(prefix, 0) != 0 || name.size() == prefix.size()) continue;
        bool numbered = true;
        for (size_t index = prefix.size(); index < name.size(); ++index)
            if (name[index] < '0' || name[index] > '9') numbered = false;
        if (numbered) output["names"].push_back(name);
    }
    closedir(opened);
    return output;
}

/** Record native existence and read access without changing a node, a profile, credentials, or a filesystem view. */
Json node(int source, const std::string &relative, const Json &expected) {
    Json output{{"path", relative}, {"expected", expected.is_null() ? "absent" :
        expected.is_string() ? "value" : "denied"}};
    struct stat info{};
    errno = 0;
    const int inspected = fstatat(source, relative.c_str(), &info, AT_SYMLINK_NOFOLLOW);
    output["stat_errno"] = inspected ? errno : 0;
    if (inspected) return output;
    output["regular"] = S_ISREG(info.st_mode);
    output["device"] = static_cast<uint64_t>(info.st_dev);
    output["inode"] = static_cast<uint64_t>(info.st_ino);
    errno = 0;
    const int opened = openat(source, relative.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    output["open_errno"] = opened < 0 ? errno : 0;
    if (opened >= 0) {
        char byte;
        ssize_t result;
        do { result = read(opened, &byte, 1); } while (result < 0 && errno == EINTR);
        output["read_errno"] = result < 0 ? errno : 0;
        close(opened);
    }
    return output;
}

/** Separate required new objects, existing absent-state conflicts and genuine access errors for one complete public profile. */
Json profile(int source, const std::string &name, const Json &nodes) {
    Json output{{"profile", name}, {"records", nodes.size()}, {"rows", Json::array()},
        {"required_nodes_absent", 0}, {"absent_nodes_present", 0}, {"probe_errors", 0},
        {"readable_source_denied", 0}, {"existing_nodes", 0}};
    std::set<std::string> cpu_groups, policy_groups;
    for (auto entry = nodes.begin(); entry != nodes.end(); ++entry) {
        auto observed = node(source, entry.key(), entry.value());
        const int error = observed["stat_errno"].get<int>();
        if (error == ENOENT && !entry->is_null())
            output["required_nodes_absent"] = output["required_nodes_absent"].get<unsigned>() + 1;
        else if (error && error != ENOENT)
            output["probe_errors"] = output["probe_errors"].get<unsigned>() + 1;
        else if (!error) {
            output["existing_nodes"] = output["existing_nodes"].get<unsigned>() + 1;
            if (entry->is_null())
                output["absent_nodes_present"] = output["absent_nodes_present"].get<unsigned>() + 1;
            const int access_error = observed.value("open_errno", 0);
            const int read_error = observed.value("read_errno", 0);
            if (entry->is_string() && (access_error || read_error))
                output["readable_source_denied"] = output["readable_source_denied"].get<unsigned>() + 1;
            if ((access_error && access_error != EACCES && access_error != EPERM) ||
                (read_error && read_error != EACCES && read_error != EPERM) ||
                !observed.value("regular", false))
                output["probe_errors"] = output["probe_errors"].get<unsigned>() + 1;
        }
        if (!entry->is_null()) {
            const auto slash = entry.key().find('/');
            if (slash != std::string::npos && entry.key().rfind("cpu", 0) == 0 &&
                entry.key().rfind("cpufreq/", 0) != 0)
                cpu_groups.insert(entry.key().substr(0, slash));
            if (entry.key().rfind("cpufreq/policy", 0) == 0) {
                const auto end = entry.key().find('/', 8);
                policy_groups.insert(entry.key().substr(8, end - 8));
            }
        }
        output["rows"].push_back(std::move(observed));
    }
    output["configured_cpu_groups"] = cpu_groups;
    output["configured_policy_groups"] = policy_groups;
    return output;
}

/** Inspect the real source only in an owned, isolated lower-UID child; its inherited SELinux domain is reported explicitly. */
int inspect(const Json &fixtures, pid_t parent) {
    if (!nativeprofile::cpu_directory::fixture::bind_parent(parent) || unshare(CLONE_NEWNS) ||
        !close_inherited() || setgroups(0, nullptr) || setresgid(65534, 65534, 65534) ||
        setresuid(65534, 65534, 65534) ||
        !nativeprofile::cpu_directory::fixture::bind_parent(parent)) return 10;
    const int source = open(cpu_root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (source < 0) return 11;
    std::ifstream current("/proc/self/attr/current");
    std::string context;
    std::getline(current, context, '\0');
    Json output{{"uid", getuid()}, {"gid", getgid()}, {"selinux_context", context},
        {"scope", "native-source-shape-only"}, {"application_domain_reproduced", false},
        {"cpu_groups", groups(cpu_root, "cpu")},
        {"policy_groups", groups(std::string(cpu_root) + "/cpufreq", "policy")},
        {"profiles", Json::array()}};
    for (auto entry = fixtures.begin(); entry != fixtures.end(); ++entry)
        output["profiles"].push_back(profile(source, entry.key(), entry.value()));
    close(source);
    const auto bytes = output.dump(2) + "\n";
    if (std::fwrite(bytes.data(), 1, bytes.size(), stdout) != bytes.size() || std::fflush(stdout)) return 12;
    return 0;
}
}

/** Load validated public fixtures before dropping identity; never read or modify the phone's active NA configuration. */
int main(int argc, char **argv) {
    if (argc != 2 || getuid() != 0) return 2;
    Json fixtures;
    {
        std::ifstream input(argv[1]);
        try { input >> fixtures; } catch (...) { return 3; }
    }
    if (!fixtures.is_object() || fixtures.empty()) return 4;
    for (auto entry = fixtures.begin(); entry != fixtures.end(); ++entry)
        if (!nativeprofile::valid_cpu_sysfs(entry.value())) return 5;
    const pid_t parent = getpid(), spawned = fork();
    if (spawned < 0) return 6;
    if (!spawned) _exit(inspect(fixtures, parent));
    nativeprofile::cpu_directory::fixture::Child owned(spawned);
    const auto result = owned.wait(15000);
    return result.reaped && !result.error && !result.timed_out && WIFEXITED(result.status) ?
        WEXITSTATUS(result.status) : 7;
}
