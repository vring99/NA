#include "mount-isolation.hpp"
#include <dirent.h>
#include <fstream>
#include <iostream>
#include <map>
#include <sched.h>
#include <sstream>
#include <stdexcept>
#include <vector>

/** Fail an isolated test explicitly instead of treating an unavailable syscall as a pass. */
static void require(bool value, const std::string &message) {
    if (!value) throw std::runtime_error(message + ": " + std::to_string(errno));
}

/** Count temporary descriptors with the same directory iterator present on both observations. */
static size_t descriptor_count() {
    DIR *directory = opendir("/proc/self/fd");
    require(directory != nullptr, "open descriptor directory");
    size_t count = 0;
    while (const auto *entry = readdir(directory)) {
        if (entry->d_name[0] != '.') ++count;
    }
    closedir(directory);
    return count;
}

/** Retain exact mount IDs, access flags and propagation fields for this test's four mountpoints. */
static std::map<std::string, std::string> mount_records(const std::string &root) {
    std::ifstream input("/proc/self/mountinfo");
    require(input.good(), "read fixture mountinfo");
    std::map<std::string, std::string> result;
    std::string line;
    while (std::getline(input, line)) {
        std::istringstream fields(line);
        std::string id, parent, device, source_root, point;
        fields >> id >> parent >> device >> source_root >> point;
        if (point.rfind(root + "/", 0) == 0) result[point] = line;
    }
    return result;
}

/** Identify propagation metadata without depending on peer-group numbers from another namespace or boot. */
static bool private_mount(const std::string &record) {
    const auto end = record.find(" - ");
    const auto fields = record.substr(0, end);
    return fields.find(" shared:") == std::string::npos && fields.find(" master:") == std::string::npos;
}

/** Own only generated fixture directories and mounts in a newly verified private mount namespace. */
class Fixture {
    std::vector<std::string> mounted_, directories_;
public:
    std::string root;
    /** Detach only recorded fixture mounts and remove their exact empty directories. */
    ~Fixture() {
        for (auto item = mounted_.rbegin(); item != mounted_.rend(); ++item) (void)umount2(item->c_str(), MNT_DETACH);
        if (!root.empty()) (void)unlink((root + "/sys").c_str());
        for (auto item = directories_.rbegin(); item != directories_.rend(); ++item) (void)rmdir(item->c_str());
        if (!root.empty()) (void)rmdir(root.c_str());
    }
    /** Contain every mutation before creating shared fixture mounts; never join or change an application's namespace. */
    void prepare(const std::string &mode) {
        require(getuid() == 0 && geteuid() == 0, "test requires an already-root caller");
        const int original = open("/proc/self/ns/mnt", O_RDONLY | O_CLOEXEC);
        struct stat old_space{}, new_space{};
        require(original >= 0 && fstat(original, &old_space) == 0, "pin original namespace");
        const int isolated = unshare(CLONE_NEWNS);
        const bool distinct = isolated == 0 && stat("/proc/self/ns/mnt", &new_space) == 0 &&
            old_space.st_ino != new_space.st_ino;
        close(original);
        require(distinct, "verify newly unshared namespace");
        require(mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) == 0, "contain fixture propagation");
#ifdef __ANDROID__
        char name[] = "/data/local/tmp/na-mount-gate-XXXXXX";
#else
        char name[] = "/tmp/na-mount-gate-XXXXXX";
#endif
        const char *created = mkdtemp(name);
        require(created != nullptr, "create fixture root");
        root = created;
        for (const char *leaf : {"dev", "sys", "proc", "unrelated"}) {
            const auto target = root + "/" + leaf;
            require(mkdir(target.c_str(), 0700) == 0, "create fixture directory");
            directories_.push_back(target);
            if (std::string(leaf) == "sys" && mode != "cpu" && mode != "legacy") continue;
            require(mount("tmpfs", target.c_str(), "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC,
                          "size=64k,mode=0700") == 0, "mount fixture tmpfs");
            mounted_.push_back(target);
            require(mount(nullptr, target.c_str(), nullptr, MS_SHARED, nullptr) == 0, "mark fixture shared");
        }
        if (mode == "symlink-parent") {
            require(rmdir((root + "/sys").c_str()) == 0, "replace empty sys fixture");
            require(symlink("unrelated", (root + "/sys").c_str()) == 0, "create rejected parent symlink");
        }
    }
};

/** Reproduce the legacy root-wide change or verify the exact production helper against real Linux mounts. */
int main(int argc, char **argv) {
    try {
        require(argc == 2, "one fixture mode required");
        const std::string mode = argv[1];
        require(mode == "cpu" || mode == "legacy" || mode == "missing-parent" || mode == "symlink-parent",
                "unknown fixture mode");
        Fixture fixture;
        fixture.prepare(mode);
        const auto before = mount_records(fixture.root);
        require(before.size() == ((mode == "cpu" || mode == "legacy") ? 4U : 3U), "all fixture mounts captured");
        for (const auto &entry : before) require(!private_mount(entry.second), "fixture propagation begins shared");
        const auto descriptors_before = descriptor_count();
        errno = 0;
        if (mode == "legacy") {
            require(mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr) == 0, "legacy root isolation");
        } else {
            const bool result = nativeprofile::mount_isolation::privatize_cpu_parents(fixture.root);
            const int error = errno;
            if (mode == "cpu") require(result, "production CPU parent isolation");
            else if (mode == "missing-parent") require(!result && error == EXDEV, "missing mountpoint rejected in preflight");
            else require(!result && (error == ENOTDIR || error == ELOOP), "symlink mountpoint rejected in preflight");
        }
        const auto after = mount_records(fixture.root);
        require(after.size() == before.size(), "isolation creates no new mounts");
        require(descriptor_count() == descriptors_before, "preflight descriptors all closed");
        if (mode == "cpu") {
            require(private_mount(after.at(fixture.root + "/dev")), "staging parent private");
            require(private_mount(after.at(fixture.root + "/sys")), "publication parent private");
            require(before.at(fixture.root + "/proc") == after.at(fixture.root + "/proc"), "unrelated proc fixture unchanged");
            require(before.at(fixture.root + "/unrelated") == after.at(fixture.root + "/unrelated"), "unrelated mount unchanged");
        } else if (mode == "legacy") {
            require(!private_mount(before.at(fixture.root + "/unrelated")) &&
                    private_mount(after.at(fixture.root + "/unrelated")), "legacy changes unrelated propagation");
        } else require(before == after, "preflight failure changes no propagation");
        std::cout << "PASS mount_isolation mode=" << mode << " fixture_mounts=" << after.size()
                  << " no_new_mounts=1 no_fd_leak=1\n";
        return 0;
    } catch (const std::exception &error) {
        std::cerr << "FAIL mount_isolation " << error.what() << '\n';
        return 1;
    }
}
