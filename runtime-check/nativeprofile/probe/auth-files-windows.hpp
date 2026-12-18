#pragma once
// Host-only syscall adapter. No authorization or crypto decision is replaced; this is never packaged.
#include <windows.h>
#include <io.h>
#include <process.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <cstdarg>
#include <cerrno>
#include <filesystem>
#include <map>
#include <string>
namespace np_host {
struct Stat { unsigned st_mode = 0; unsigned st_uid = 0; long long st_size = 0; struct { long tv_sec = 0, tv_nsec = 0; } st_mtim; };
inline std::map<int, std::string> descriptors;
inline int next_directory = 10000;
constexpr int directory_flag = 0x10000000, nofollow_flag = 0x20000000;
/** Open real Windows files or a retained directory path, rejecting direct symlinks. */
inline int open_file(const char *path, int flags, ...) {
    std::error_code error;
    if ((flags & nofollow_flag) && std::filesystem::is_symlink(path, error)) { errno = ELOOP; return -1; }
    if (flags & directory_flag) {
        if (!std::filesystem::is_directory(path, error)) { errno = ENOTDIR; return -1; }
        const int fd = next_directory++; descriptors[fd] = path; return fd;
    }
    const int fd = _open(path, (flags & ~(directory_flag | nofollow_flag)) | _O_BINARY, _S_IREAD | _S_IWRITE);
    if (fd >= 0) descriptors[fd] = path;
    return fd;
}
/** Resolve openat operations against an already retained fixture directory. */
inline int open_at(int dir, const char *name, int flags, ...) { return open_file((descriptors[dir] + "/" + name).c_str(), flags); }
/** Close a real file or fixture directory descriptor. */
inline int close_file(int fd) { descriptors.erase(fd); return fd >= 10000 ? 0 : _close(fd); }
/** Populate only the metadata fields used by the production bounded-read checks. */
inline int stat_file(int fd, Stat *value) {
    struct _stat64 info{};
    if (_fstat64(fd, &info)) return -1;
    value->st_mode = info.st_mode; value->st_size = info.st_size; value->st_mtim.tv_sec = info.st_mtime; return 0;
}
/** Inspect a path without following symlinks; report ENOENT distinctly from access failures. */
inline int lstat_file(const char *path, Stat *value) {
    std::error_code error;
    const auto status = std::filesystem::symlink_status(path, error);
    if (error || !std::filesystem::exists(status)) {
        errno = !error || error == std::errc::no_such_file_or_directory ? ENOENT : EACCES;
        return -1;
    }
    value->st_mode = std::filesystem::is_directory(status) ? _S_IFDIR : _S_IFREG;
    if (std::filesystem::is_symlink(status)) value->st_mode = 0;
    return 0;
}
/** Preserve the atomic replacement behavior using the real Windows rename primitive. */
inline int rename_at(int src, const char *name, int dst, const char *target) {
    const auto from = std::filesystem::path(descriptors[src] + "/" + name).wstring();
    const auto to = std::filesystem::path(descriptors[dst] + "/" + target).wstring();
    return MoveFileExW(from.c_str(), to.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) ? 0 : -1;
}
/** Unlink a file inside the retained fixture directory without following its target. */
inline int unlink_at(int dir, const char *name, int) { return _unlink((descriptors[dir] + "/" + name).c_str()); }
/** Flush actual file data; Windows has no POSIX directory-fsync equivalent. */
inline int sync_file(int fd) { return fd >= 10000 ? 0 : _commit(fd); }
/** Simulate root-owned POSIX permission metadata only; Android permissions need device verification. */
inline int chmod_file(const char *path, unsigned) { return _access(path, 0); }
/** Validate the descriptor rather than claiming Windows implements POSIX mode bits. */
inline int chmod_fd(int fd, unsigned) { return descriptors.count(fd) ? 0 : -1; }
/** Create the isolated fixture directory with native Windows filesystem operations. */
inline int mkdir_file(const char *path, unsigned) {
    std::error_code error;
    if (std::filesystem::create_directory(path, error)) return 0;
    errno = std::filesystem::is_directory(path) ? EEXIST : EACCES; return -1;
}
/** Use an actual exclusive Windows file lock for native transaction tests. */
inline int lock_file(int fd, int) {
    OVERLAPPED overlapped{};
    return LockFileEx(reinterpret_cast<HANDLE>(_get_osfhandle(fd)), LOCKFILE_EXCLUSIVE_LOCK, 0, MAXDWORD, MAXDWORD, &overlapped) ? 0 : -1;
}
/** Windows fixtures carry no SELinux labels; that platform boundary stays unverified. */
inline long get_label(const char *, const char *, void *, size_t) { return -1; }
/** No labels are applied when a fixture did not provide one. */
inline int set_label(int, const char *, const void *, size_t, int) { return 0; }
}
#define stat np_host::Stat
#define O_DIRECTORY np_host::directory_flag
#define O_NOFOLLOW np_host::nofollow_flag
#define O_CLOEXEC 0
#define LOCK_EX 2
#define LOCK_NB 4
#define open np_host::open_file
#define openat np_host::open_at
#define close np_host::close_file
#define read _read
#define write _write
#define fstat np_host::stat_file
#define lstat np_host::lstat_file
#define renameat np_host::rename_at
#define unlinkat np_host::unlink_at
#define fsync np_host::sync_file
#define fchmod np_host::chmod_fd
#define chmod np_host::chmod_file
#define mkdir np_host::mkdir_file
#define flock np_host::lock_file
#define lgetxattr np_host::get_label
#define fsetxattr np_host::set_label
#define geteuid() 0
#define getpid _getpid
#define access _access
#define F_OK 0
