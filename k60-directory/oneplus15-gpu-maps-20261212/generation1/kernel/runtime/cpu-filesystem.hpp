#pragma once
#include "profile.hpp"
#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <functional>
#include <linux/fuse.h>
#include <map>
#include <poll.h>
#include <set>
#include <string>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <unistd.h>
#include <vector>

namespace nativeprofile::cpu_filesystem {
enum class SourceOperation { metadata, read, enumerate, link };
/** Serve a read-only reference tree and original CPU leaves through an ordinary, visible FUSE mount. */
class Server {
    struct Node { std::string path; };
    struct Literal { bool directory, readable; std::string bytes; };
    struct Handle { uint64_t node; int original = -1; bool directory = false; std::vector<std::string> entries; };
    int original_;
    uint32_t uid_;
    std::function<bool(const std::string &, SourceOperation)> source_access_;
    std::map<std::string, Literal> literals_;
    std::set<std::string> missing_;
    std::map<uint64_t, Node> nodes_{{FUSE_ROOT_ID, {""}}};
    std::map<std::string, uint64_t> identities_{{"", FUSE_ROOT_ID}};
    std::map<uint64_t, Handle> handles_;
    uint64_t next_node_ = FUSE_ROOT_ID + 1, next_handle_ = 1;
    uint32_t protocol_minor_ = 0;
    static constexpr size_t max_read_ = 8192, max_nodes_ = 8192, max_handles_ = 256;

    /** Reject malformed components before constructing any source-relative path. */
    static bool component(const std::string &name) {
        return !name.empty() && name != "." && name != ".." && name.size() <= 255 &&
            name.find('/') == std::string::npos && name.find('\0') == std::string::npos;
    }
    /** Keep the current profile's CPU and frequency groups while omitting other numbered groups. */
    static bool numbered(const std::string &name, const char *prefix) {
        const size_t length = std::strlen(prefix);
        return name.size() > length && name.compare(0, length, prefix) == 0 &&
            name.find_first_not_of("0123456789", length) == std::string::npos;
    }
    /** Apply explicit absence and the same unconfigured-group policy as the existing snapshot. */
    bool absent(const std::string &path) const {
        if (missing_.count(path)) return true;
        const auto slash = path.find_last_of('/');
        const auto parent = slash == std::string::npos ? "" : path.substr(0, slash);
        const auto name = slash == std::string::npos ? path : path.substr(slash + 1);
        return !literals_.count(path) && ((parent.empty() && numbered(name, "cpu")) ||
            (parent == "cpufreq" && numbered(name, "policy")));
    }
    /** Assign stable virtual-filesystem identities; never claim these are original sysfs inodes. */
    uint64_t identity(const std::string &path) {
        const auto found = identities_.find(path);
        if (found != identities_.end()) return found->second;
        if (nodes_.size() >= max_nodes_) { errno = E2BIG; return 0; }
        const auto id = next_node_++;
        nodes_.emplace(id, Node{path}); identities_.emplace(path, id);
        return id;
    }
    /** Supply literal metadata or actual lower-tree metadata without opening any source for writing. */
    bool attributes(uint64_t id, fuse_attr &attr) const {
        const auto node = nodes_.find(id);
        if (node == nodes_.end() || absent(node->second.path)) { errno = ENOENT; return false; }
        struct stat info{};
        const auto literal = literals_.find(node->second.path);
        if (literal != literals_.end()) {
            // Kernel-cached names/pages must retain the same UID boundary as uncached server requests.
            info.st_mode = literal->second.directory ? S_IFDIR | 0700 : S_IFREG | (literal->second.readable ? 0400 : 0000);
            info.st_uid = uid_; info.st_gid = uid_;
            info.st_nlink = literal->second.directory ? 2 : 1;
            info.st_size = literal->second.directory ? 0 : static_cast<off_t>(literal->second.bytes.size());
            info.st_blksize = 4096;
        } else {
            if (source_access_ && !source_access_(node->second.path, SourceOperation::metadata)) return false;
            if (fstatat(original_, node->second.path.empty() ? "." : node->second.path.c_str(), &info, AT_SYMLINK_NOFOLLOW)) return false;
        }
        if (!S_ISREG(info.st_mode) && !S_ISDIR(info.st_mode) && !S_ISLNK(info.st_mode)) { errno = EOPNOTSUPP; return false; }
        attr = {};
        attr.ino = id; attr.size = static_cast<uint64_t>(info.st_size); attr.blocks = static_cast<uint64_t>(info.st_blocks);
        attr.mode = info.st_mode; attr.nlink = info.st_nlink; attr.uid = info.st_uid; attr.gid = info.st_gid;
        attr.blksize = info.st_blksize; attr.atime = info.st_atim.tv_sec; attr.mtime = info.st_mtim.tv_sec; attr.ctime = info.st_ctim.tv_sec;
        attr.atimensec = info.st_atim.tv_nsec; attr.mtimensec = info.st_mtim.tv_nsec; attr.ctimensec = info.st_ctim.tv_nsec;
        return true;
    }
    /** Enumerate a bounded union with real EOF/error handling; no bind mounts are used for lower entries. */
    bool list(uint64_t id, std::vector<std::string> &names) const {
        const auto found = nodes_.find(id);
        if (found == nodes_.end()) { errno = ENOENT; return false; }
        const auto &path = found->second.path;
        std::set<std::string> selected;
        if (source_access_ && !source_access_(path, SourceOperation::enumerate)) return false;
        const int fd = openat(original_, path.empty() ? "." : path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (fd >= 0) {
            DIR *directory = fdopendir(fd);
            if (!directory) { const int error = errno; close(fd); errno = error; return false; }
            bool ok = true; unsigned interrupts = 0; size_t count = 0;
            for (;;) {
                errno = 0;
                auto *entry = readdir(directory);
                if (!entry) {
                    if (errno == EINTR && ++interrupts < 8) continue;
                    ok = errno == 0; break;
                }
                interrupts = 0;
                const std::string name = entry->d_name;
                if (name == "." || name == "..") continue;
                if (++count > 1024) { errno = E2BIG; ok = false; break; }
                if (!absent(path.empty() ? name : path + "/" + name)) selected.insert(name);
            }
            const int error = errno; closedir(directory); errno = error;
            if (!ok) return false;
        } else if (errno != ENOENT) return false;
        const auto prefix = path.empty() ? "" : path + "/";
        for (const auto &entry : literals_) {
            if (entry.first.compare(0, prefix.size(), prefix) != 0) continue;
            const auto name = entry.first.substr(prefix.size());
            if (!name.empty() && name.find('/') == std::string::npos) selected.insert(name);
        }
        names = {".", ".."}; names.insert(names.end(), selected.begin(), selected.end());
        return true;
    }
    /** Serialize one kernel reply, preserving the requested unique ID and ordinary errno values. */
    static std::vector<char> reply(uint64_t unique, int error = 0, const void *data = nullptr, size_t size = 0) {
        std::vector<char> result(sizeof(fuse_out_header) + size);
        fuse_out_header header{}; header.len = static_cast<uint32_t>(result.size()); header.error = error ? -error : 0; header.unique = unique;
        std::memcpy(result.data(), &header, sizeof(header));
        if (size) std::memcpy(result.data() + sizeof(header), data, size);
        return result;
    }
    /** Parse a fixed request body without unaligned reads or unchecked packet lengths. */
    template<class T> static bool unpack(const std::vector<char> &packet, T &value) {
        if (packet.size() < sizeof(fuse_in_header) + sizeof(T)) return false;
        std::memcpy(&value, packet.data() + sizeof(fuse_in_header), sizeof(T)); return true;
    }
public:
    /** Pin only the caller's existing source directory and materialize the already validated CPU records. */
    Server(int original, const Profile &profile, uint32_t uid,
           std::function<bool(const std::string &, SourceOperation)> source_access = {}) :
        original_(fcntl(original, F_DUPFD_CLOEXEC, 0)), uid_(uid), source_access_(std::move(source_access)), missing_(profile.cpu_sysfs_missing) {
        literals_.emplace("", Literal{true, true, {}});
        for (const auto &entry : profile.cpu_sysfs) {
            size_t slash = 0;
            while ((slash = entry.path.find('/', slash)) != std::string::npos)
                literals_.emplace(entry.path.substr(0, slash++), Literal{true, true, {}});
            literals_.emplace(entry.path, Literal{false, entry.readable, entry.value});
        }
    }
    Server(const Server &) = delete;
    Server &operator=(const Server &) = delete;
    /** Release only source descriptors and handles owned by this server instance. */
    ~Server() {
        for (const auto &entry : handles_) if (entry.second.original >= 0) close(entry.second.original);
        if (original_ >= 0) close(original_);
    }
    /** Negotiate independent read-only operations, cache fixed data, and retain live original-source checks. */
    std::vector<char> dispatch(const std::vector<char> &packet) {
        if (packet.size() < sizeof(fuse_in_header)) return {};
        fuse_in_header input{}; std::memcpy(&input, packet.data(), sizeof(input));
        if (input.len != packet.size()) return reply(input.unique, EPROTO);
        if (input.opcode == FUSE_FORGET || input.opcode == FUSE_BATCH_FORGET || input.opcode == FUSE_DESTROY) return {};
        if (input.opcode == FUSE_INIT) {
            fuse_init_in request{};
            const size_t available = packet.size() - sizeof(input);
            if (available < 2 * sizeof(uint32_t)) return reply(input.unique, EPROTO);
            std::memcpy(&request, packet.data() + sizeof(input), std::min(available, sizeof(request)));
            if (request.major < FUSE_KERNEL_VERSION) return reply(input.unique, EPROTO);
            fuse_init_out output{}; output.major = FUSE_KERNEL_VERSION; output.minor = std::min(request.minor, 35u);
            if (request.major > FUSE_KERNEL_VERSION) return reply(input.unique, 0, &output, 2 * sizeof(uint32_t));
            if (available < 4 * sizeof(uint32_t)) return reply(input.unique, EPROTO);
            protocol_minor_ = output.minor;
            // The event loop serializes its own state; independent kernel lookups need no global directory lock.
            if (output.minor >= 6) output.flags = request.flags & FUSE_ASYNC_READ;
            if (output.minor >= 25) output.flags |= request.flags & FUSE_PARALLEL_DIROPS;
            output.max_write = max_read_; output.max_background = 16; output.congestion_threshold = 12; output.time_gran = 1;
            return reply(input.unique, 0, &output, sizeof(output));
        }
        if (input.uid != 0 && input.uid != uid_) return reply(input.unique, EACCES);
        const auto node = nodes_.find(input.nodeid);
        if (node == nodes_.end()) return reply(input.unique, ENOENT);
        if (input.opcode == FUSE_LOOKUP) {
            fuse_attr parent{};
            if (!attributes(input.nodeid, parent)) return reply(input.unique, errno);
            if (!S_ISDIR(parent.mode)) return reply(input.unique, ENOTDIR);
            const auto begin = packet.data() + sizeof(input);
            const size_t room = packet.size() - sizeof(input);
            const auto length = strnlen(begin, room);
            const std::string name(begin, length);
            if (length == room || !component(name)) return reply(input.unique, EINVAL);
            const auto path = node->second.path.empty() ? name : node->second.path + "/" + name;
            if (path.size() > 4096 || absent(path)) return reply(input.unique, ENOENT);
            const auto id = identity(path);
            if (!id) return reply(input.unique, errno);
            fuse_entry_out output{}; output.nodeid = id; output.generation = 1;
            if (!attributes(id, output.attr)) return reply(input.unique, errno);
            if (literals_.count(path)) { output.entry_valid = 1; output.attr_valid = 1; }
            return reply(input.unique, 0, &output, sizeof(output));
        }
        if (input.opcode == FUSE_GETATTR) {
            fuse_attr_out output{};
            if (!attributes(input.nodeid, output.attr)) return reply(input.unique, errno);
            if (literals_.count(node->second.path)) output.attr_valid = 1;
            return reply(input.unique, 0, &output, sizeof(output));
        }
        if (input.opcode == FUSE_READLINK) {
            if (source_access_ && !source_access_(node->second.path, SourceOperation::link)) return reply(input.unique, errno);
            char value[4096];
            const auto size = readlinkat(original_, node->second.path.c_str(), value, sizeof(value));
            if (size < 0) return reply(input.unique, errno);
            if (static_cast<size_t>(size) == sizeof(value)) return reply(input.unique, ENAMETOOLONG);
            return reply(input.unique, 0, value, static_cast<size_t>(size));
        }
        if (input.opcode == FUSE_OPEN || input.opcode == FUSE_OPENDIR) {
            fuse_open_in request{}; fuse_attr attr{};
            if (!unpack(packet, request)) return reply(input.unique, EPROTO);
            if ((request.flags & O_ACCMODE) != O_RDONLY || (request.flags & (O_TRUNC | O_APPEND))) return reply(input.unique, EROFS);
            if (!attributes(input.nodeid, attr)) return reply(input.unique, errno);
            const bool directory = input.opcode == FUSE_OPENDIR;
            if (directory != !!S_ISDIR(attr.mode)) return reply(input.unique, directory ? ENOTDIR : EISDIR);
            if (handles_.size() >= max_handles_) return reply(input.unique, EMFILE);
            Handle handle{input.nodeid, -1, directory, {}};
            if (directory) { if (!list(input.nodeid, handle.entries)) return reply(input.unique, errno); }
            else {
                const auto literal = literals_.find(node->second.path);
                if (literal != literals_.end()) { if (!literal->second.readable) return reply(input.unique, EACCES); }
                else {
                    if (source_access_ && !source_access_(node->second.path, SourceOperation::read)) return reply(input.unique, errno);
                    handle.original = openat(original_, node->second.path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
                    if (handle.original < 0) return reply(input.unique, errno);
                }
            }
            fuse_open_out output{}; output.fh = next_handle_++;
            output.open_flags = directory ? 0 : handle.original >= 0 ? FOPEN_DIRECT_IO : FOPEN_KEEP_CACHE;
            if (!directory && handle.original < 0 && protocol_minor_ >= 35) output.open_flags |= FOPEN_NOFLUSH;
            handles_.emplace(output.fh, std::move(handle));
            return reply(input.unique, 0, &output, sizeof(output));
        }
        if (input.opcode == FUSE_READ || input.opcode == FUSE_READDIR) {
            fuse_read_in request{};
            if (!unpack(packet, request)) return reply(input.unique, EPROTO);
            const auto found = handles_.find(request.fh);
            if (found == handles_.end() || found->second.node != input.nodeid) return reply(input.unique, EBADF);
            auto &handle = found->second;
            if ((input.opcode == FUSE_READDIR) != handle.directory) return reply(input.unique, EBADF);
            const auto limit = std::min<size_t>(request.size, max_read_);
            std::vector<char> data;
            if (handle.directory) {
                for (uint64_t index = request.offset; index < handle.entries.size(); ++index) {
                    const auto &name = handle.entries[index];
                    const auto record_size = FUSE_DIRENT_ALIGN(FUSE_NAME_OFFSET + name.size());
                    if (data.size() + record_size > limit) break;
                    std::string path;
                    if (name == ".") path = node->second.path;
                    else if (name == "..") {
                        const auto slash = node->second.path.find_last_of('/');
                        path = slash == std::string::npos ? "" : node->second.path.substr(0, slash);
                    } else path = node->second.path.empty() ? name : node->second.path + "/" + name;
                    const auto id = identity(path); fuse_attr attr{};
                    if (!id || !attributes(id, attr)) return reply(input.unique, errno);
                    const auto start = data.size(); data.resize(start + record_size, 0);
                    fuse_dirent entry{}; entry.ino = id; entry.off = index + 1; entry.namelen = name.size(); entry.type = (attr.mode & S_IFMT) >> 12;
                    std::memcpy(data.data() + start, &entry, FUSE_NAME_OFFSET);
                    std::memcpy(data.data() + start + FUSE_NAME_OFFSET, name.data(), name.size());
                }
            } else if (handle.original >= 0) {
                if (source_access_ && !source_access_(node->second.path, SourceOperation::read)) return reply(input.unique, errno);
                data.resize(limit);
                if (request.offset > static_cast<uint64_t>(INT64_MAX)) return reply(input.unique, EINVAL);
                ssize_t count;
                do { count = pread(handle.original, data.data(), data.size(), static_cast<off_t>(request.offset)); } while (count < 0 && errno == EINTR);
                if (count < 0) return reply(input.unique, errno);
                data.resize(static_cast<size_t>(count));
            } else {
                const auto &value = literals_.at(node->second.path).bytes;
                const auto start = std::min<uint64_t>(request.offset, value.size());
                const auto count = std::min<uint64_t>(limit, value.size() - start);
                data.assign(value.begin() + start, value.begin() + start + count);
            }
            return reply(input.unique, 0, data.data(), data.size());
        }
        if (input.opcode == FUSE_RELEASE || input.opcode == FUSE_RELEASEDIR) {
            fuse_release_in request{};
            if (!unpack(packet, request)) return reply(input.unique, EPROTO);
            const auto found = handles_.find(request.fh);
            if (found == handles_.end() || found->second.node != input.nodeid) return reply(input.unique, EBADF);
            if (found->second.original >= 0) close(found->second.original);
            handles_.erase(found); return reply(input.unique);
        }
        if (input.opcode == FUSE_FLUSH) return reply(input.unique);
        if (input.opcode == FUSE_ACCESS) {
            fuse_access_in request{};
            if (!unpack(packet, request)) return reply(input.unique, EPROTO);
            if (request.mask & W_OK) return reply(input.unique, EROFS);
            const auto literal = literals_.find(node->second.path);
            if ((request.mask & R_OK) && literal != literals_.end() && !literal->second.readable) return reply(input.unique, EACCES);
            return reply(input.unique);
        }
        if (input.opcode == FUSE_GETXATTR || input.opcode == FUSE_LISTXATTR) {
            fuse_getxattr_in request{};
            if (!unpack(packet, request)) return reply(input.unique, EPROTO);
            std::vector<char> value;
            const bool synthetic = literals_.count(node->second.path);
            const bool list_names = input.opcode == FUSE_LISTXATTR;
            const auto begin = packet.data() + sizeof(input) + sizeof(request);
            const auto room = packet.size() - sizeof(input) - sizeof(request);
            const auto size = strnlen(begin, room);
            if (!list_names && (size == room || size > 255)) return reply(input.unique, EINVAL);
            const std::string name = list_names ? "" : std::string(begin, size);
            if (synthetic) {
                const char names[] = "security.selinux";
                const char context[] = "u:object_r:system_file:s0";
                if (!list_names && name != names) return reply(input.unique, ENODATA);
                const auto text = list_names ? names : context;
                const auto length = list_names ? sizeof(names) : sizeof(context);
                value.assign(text, text + length);
            } else {
                const int fd = openat(original_, node->second.path.empty() ? "." : node->second.path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
                if (fd < 0) return reply(input.unique, errno);
                char buffer[8192];
                const auto count = list_names ? flistxattr(fd, buffer, sizeof(buffer)) : fgetxattr(fd, name.c_str(), buffer, sizeof(buffer));
                const int error = errno; close(fd);
                if (count < 0) return reply(input.unique, error);
                value.assign(buffer, buffer + count);
            }
            if (!request.size) { fuse_getxattr_out output{}; output.size = value.size(); return reply(input.unique, 0, &output, sizeof(output)); }
            if (request.size < value.size()) return reply(input.unique, ERANGE);
            return reply(input.unique, 0, value.data(), value.size());
        }
        if (input.opcode == FUSE_STATFS) {
            fuse_statfs_out output{}; output.st.bsize = 4096; output.st.frsize = 4096; output.st.namelen = 255;
            output.st.files = literals_.size(); return reply(input.unique, 0, &output, sizeof(output));
        }
        if (input.opcode == FUSE_INTERRUPT) return reply(input.unique, EAGAIN);
        switch (input.opcode) {
        case FUSE_SETATTR: case FUSE_SYMLINK: case FUSE_MKNOD: case FUSE_MKDIR: case FUSE_UNLINK:
        case FUSE_RMDIR: case FUSE_RENAME: case FUSE_LINK: case FUSE_WRITE: case FUSE_SETXATTR:
        case FUSE_REMOVEXATTR: case FUSE_CREATE: case FUSE_FALLOCATE: return reply(input.unique, EROFS);
        default: return reply(input.unique, ENOSYS);
        }
    }
    /** Wait for explicit mount activation on the private lifecycle channel; the pinned owner's exit ends service. */
    int run(int connection, int owner, int lifecycle = -1) {
        std::vector<char> buffer(256 * 1024);
        bool attached = false; unsigned waiting = 0;
        const bool activation_channel = lifecycle >= 0;
        bool activated = !activation_channel, accepted = !activation_channel;
        for (;;) {
            pollfd descriptors[] = {{activated ? connection : -1, POLLIN, 0}, {owner, POLLIN, 0}, {accepted ? -1 : lifecycle, POLLIN, 0}};
            const int ready = poll(descriptors, 3, 500);
            if (ready < 0 && errno == EINTR) continue;
            if (ready < 0 || descriptors[1].revents) return ready < 0 ? 1 : 0;
            if (!accepted && descriptors[2].revents) {
                char token = 0;
                if (read(lifecycle, &token, 1) != 1) return 0;
                if (token == 'M' && !activated) activated = true;
                else if (token == 'A' && activated) { accepted = true; close(lifecycle); lifecycle = -1; }
                else return 0;
            }
            if (!(descriptors[0].revents & POLLIN)) {
                if (!activation_channel && descriptors[0].revents && !attached && ++waiting < 500) { usleep(10000); continue; }
                if (descriptors[0].revents) return 0;
                continue;
            }
            attached = true;
            const auto count = read(connection, buffer.data(), buffer.size());
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) return count < 0 && errno != ENODEV ? 1 : 0;
            std::vector<char> request(buffer.begin(), buffer.begin() + count);
            auto output = dispatch(request);
            if (!output.empty() && write(connection, output.data(), output.size()) != static_cast<ssize_t>(output.size())) {
                if (errno == ENOENT) continue;
                return 1;
            }
        }
    }
};
} // namespace nativeprofile::cpu_filesystem
