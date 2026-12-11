#pragma once
#include <cerrno>
#include <cstdlib>
#include <string>
#include <sstream>
#include <vector>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

namespace nativeprofile {
/** One replaceable /proc root plus the child mounts that have to survive the swap. */
struct ProcTree {
    bool replaceable = false;
    /** Paths relative to /proc (e.g. "/sys/fs/binfmt_misc"); overlapping entries are refused as ambiguous. */
    std::vector<std::string> nested;
};

/** Parse bounded mountinfo text; keep nested child mounts instead of discarding Android's own mounts. */
inline ProcTree parse_proc_tree(const std::string &mountinfo) {
    ProcTree tree;
    if (mountinfo.empty() || mountinfo.back() != '\n') return tree;
    std::istringstream lines(mountinfo);
    std::string line;
    size_t roots = 0;
    while (std::getline(lines, line)) {
        std::istringstream fields(line);
        std::string id, parent, device, root, point, options, token, filesystem, source, super_options;
        if (!(fields >> id >> parent >> device >> root >> point >> options)) return ProcTree{};
        while (fields >> token && token != "-") {}
        if (token != "-" || !(fields >> filesystem >> source >> super_options) || fields >> token) return ProcTree{};
        if (point == "/proc") {
            if (filesystem != "proc" || root != "/") return ProcTree{};
            ++roots;
            continue;
        }
        if (point.rfind("/proc/", 0) != 0) continue;
        // Store the path relative to /proc so the saved tree keeps the same layout as the live one.
        const std::string relative = point.substr(5);
        if (relative.size() < 2) return ProcTree{};
        for (const auto &other : tree.nested) {
            if (relative == other || relative.rfind(other + "/", 0) == 0 || other.rfind(relative + "/", 0) == 0) return ProcTree{};
        }
        tree.nested.push_back(relative);
    }
    tree.replaceable = roots == 1;
    return tree;
}

/** Replace one private proc mount without stacking; keep the original mount object until app verification. */
class ProcMountSwap {
    std::string directory_, saved_path_, fresh_path_;
    /** Child mounts currently re-attached to the live tree; returned to the saved tree on rollback. */
    std::vector<std::string> moved_;
    bool saved_ = false, fresh_ = false, current_ = false;
    const char *failure_stage_ = "none";
    int failure_errno_ = 0;

    /** Preserve the first preparation error before rollback or descriptor cleanup changes errno. */
    bool failed(const char *stage, int error) {
        failure_stage_ = stage;
        failure_errno_ = error;
        errno = error;
        return false;
    }
public:
    ProcMountSwap() = default;
    ProcMountSwap(const ProcMountSwap &) = delete;
    ProcMountSwap &operator=(const ProcMountSwap &) = delete;

    /** Identify the failed preparation step without exposing configuration contents. */
    const char *failure_stage() const { return failure_stage_; }
    /** Return the original preparation errno even after a rollback attempt. */
    int failure_errno() const { return failure_errno_; }

    /** Stage a new proc, move the original aside, attach the new mount, then restore child mounts. */
    bool begin(const std::string &options, const std::string &mountinfo) {
        char directory[] = "/data/local/tmp/na-proc-swap-XXXXXX";
        if (!directory_.empty()) return failed("already_started", EALREADY);
        const auto tree = parse_proc_tree(mountinfo);
        if (!tree.replaceable) return failed("parse_mountinfo", EINVAL);
        if (!mkdtemp(directory)) return failed("create_staging_directory", errno);
        directory_ = directory;
        saved_path_ = directory_ + "/original";
        fresh_path_ = directory_ + "/replacement";
        if (mkdir(saved_path_.c_str(), 0700)) return failed("create_original_directory", errno);
        if (mkdir(fresh_path_.c_str(), 0700)) return failed("create_replacement_directory", errno);
        if (mount("proc", fresh_path_.c_str(), "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC | MS_RELATIME, options.c_str()))
            return failed("mount_replacement_proc", errno);
        fresh_ = true;
        if (mount("/proc", saved_path_.c_str(), nullptr, MS_MOVE, nullptr)) return failed("move_original_proc", errno);
        saved_ = true;
        if (mount(fresh_path_.c_str(), "/proc", nullptr, MS_MOVE, nullptr)) return failed("activate_replacement_proc", errno);
        fresh_ = false;
        current_ = true;
        // Android mounts e.g. binfmt_misc under /proc; those objects move with the saved tree and must come back.
        for (const auto &relative : tree.nested) {
            if (mount((saved_path_ + relative).c_str(), ("/proc" + relative).c_str(), nullptr, MS_MOVE, nullptr))
                return failed("restore_proc_child", errno);
            moved_.push_back(relative);
        }
        return true;
    }

    /** Roll back with the same original mount object, preserving its SUSFS classification and child mounts. */
    bool rollback() {
        while (!moved_.empty()) {
            const std::string relative = moved_.back();
            if (mount(("/proc" + relative).c_str(), (saved_path_ + relative).c_str(), nullptr, MS_MOVE, nullptr)) return false;
            moved_.pop_back();
        }
        if (current_) {
            if (umount2("/proc", MNT_DETACH)) return false;
            current_ = false;
        }
        if (saved_) {
            if (mount(saved_path_.c_str(), "/proc", nullptr, MS_MOVE, nullptr)) return false;
            saved_ = false;
        }
        return true;
    }

    /** Release the saved original only after the app accepts the replacement; a failed release remains rollbackable. */
    bool commit() {
        if (!current_ || !saved_ || umount2(saved_path_.c_str(), MNT_DETACH)) return false;
        saved_ = false;
        current_ = false;
        moved_.clear();
        return true;
    }

    /** Remove only transaction-owned mountpoints; failed rollback retains the original for recovery. */
    ~ProcMountSwap() {
        if (!rollback()) return;
        if (fresh_ && umount2(fresh_path_.c_str(), MNT_DETACH)) return;
        if (!fresh_path_.empty()) rmdir(fresh_path_.c_str());
        if (!saved_path_.empty()) rmdir(saved_path_.c_str());
        if (!directory_.empty()) rmdir(directory_.c_str());
    }
};
} // namespace nativeprofile
