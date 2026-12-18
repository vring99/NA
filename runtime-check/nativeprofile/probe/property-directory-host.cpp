#include <cstdint>
#include <cstring>
#include <cstdio>
#include <cerrno>
#include <map>
#include <set>
#include <string>
#include <vector>
#include "profile.hpp"
#include "property_area.hpp"
namespace area_fixture {
#include "property-area-fixture.inc"
}
constexpr const char *kTag = "test", *source = "/dev/__properties__", *staged = "/dev/.na_props_123_456";
constexpr int ANDROID_LOG_WARN = 5, O_RDONLY = 0, O_RDWR = 1, O_CREAT = 2, O_EXCL = 4, O_CLOEXEC = 0, O_NOFOLLOW = 0;
constexpr int MS_BIND = 0, MNT_DETACH = 0;
struct NamespaceRequest { int pid = 123; uint32_t property_reload = 1; };
struct SharedStatus {
    int property_result = -100, property_verified = 1, property_areas = 0, cpu_result = 0, cpu_verified = 0;
    int property_failure_stage = 0;
    char property_failure_area[256] = {}, property_failure_key[256] = {};
};
struct Edit { size_t offset; std::string key, value; bool remove = false; };
struct FixtureStat { unsigned st_uid = 0, st_gid = 0, st_mode = 0444; long long st_size = 0; };
using Meta = struct FixtureStat;
#ifdef _WIN32
using ssize_t = long long;
#endif
struct File { std::string bytes, label = "u:object_r:test_prop:s0"; Meta meta; };
struct Handle { std::string path; size_t offset = 0; };
struct FakeDirent { char d_name[128]; };
struct FakeDir { size_t index = 0; std::vector<std::string> names; FakeDirent entry{}; };
std::map<std::string, File> files;
std::map<int, Handle> handles;
std::vector<std::string> events;
int next_fd = 10, mounts = 0;
bool deny_final_label = false;
bool fail_bind = false, fail_detach = false;
/** Record diagnostics without an Android logd dependency. */
int __android_log_print(int, const char *, const char *, ...) { return 0; }
/** Model writing a previously-long property as a short value, retaining the detached allocation. */
bool write_property(char *bytes, size_t size, const Edit &edit) {
    if (edit.offset + 97 + edit.key.size() > size) return false;
    uint32_t serial = static_cast<uint32_t>(edit.value.size()) << 24;
    memcpy(bytes + edit.offset, &serial, 4);
    memset(bytes + edit.offset + 4, 0, 92);
    memcpy(bytes + edit.offset + 4, edit.value.c_str(), edit.value.size() + 1);
    return true;
}
/** Supply deterministic worker identity and nonblocking acknowledgement waits. */
int fake_getpid() { return 456; }
/** Make the shared-status wait deterministic. */
void fake_usleep(int) {}
/** Model private directory creation; source data never shares mutable fixture objects. */
int fake_mkdir(const char *path, int mode) { files[path] = {}; files[path].meta.st_mode = mode; events.push_back("mkdir"); return 0; }
/** Require the staging label before unlink, as the confined worker's policy does. */
int fake_unlink(const char *path) {
    if (files[staged].label != "u:object_r:system_file:s0") return -1;
    files.erase(path); events.push_back("unlink"); return 0;
}
/** Refuse removal of nonempty directories so rollback leaks are visible to assertions. */
int fake_rmdir(const char *path) {
    for (const auto &file : files) if (file.first.rfind(std::string(path) + "/", 0) == 0) return -1;
    files.erase(path); return 0;
}
/** Open immutable originals or create a new private copy. */
int fake_open(const char *path, int flags, int = 0) {
    if (!files.count(path) && !(flags & O_CREAT)) return -1;
    if (flags & O_CREAT) files[path] = {};
    const int fd = next_fd++; handles[fd] = {path}; return fd;
}
/** Release a fixture descriptor. */
int fake_close(int fd) { handles.erase(fd); return 0; }
/** Report current file length with saved owner/mode metadata. */
int FixtureStat(const char *path, Meta *out) {
    if (!files.count(path)) return -1;
    *out = files.at(path).meta; out->st_size = files.at(path).bytes.size(); return 0;
}
/** Query metadata through an open fixture descriptor. */
int fake_fstat(int fd, Meta *out) { return FixtureStat(handles.at(fd).path.c_str(), out); }
/** Read and write bounded fixture handles like ordinary file descriptors. */
long long fake_read(int fd, char *out, size_t count) {
    auto &h = handles.at(fd); const auto &bytes = files.at(h.path).bytes;
    count = std::min(count, bytes.size() - h.offset); memcpy(out, bytes.data() + h.offset, count); h.offset += count; return count;
}
/** Append bytes to the private copy without modifying its source. */
long long fake_write(int fd, const char *in, size_t count) {
    auto &h = handles.at(fd); files.at(h.path).bytes.append(in, count); h.offset += count; return count;
}
/** Preserve exact SELinux xattrs including the terminator supplied by the source. */
long long fake_getxattr(const char *path, const char *, char *out, size_t size) {
    if (!files.count(path) || files.at(path).label.size() + 1 > size) return -1;
    const auto &label = files.at(path).label; memcpy(out, label.c_str(), label.size() + 1); return label.size() + 1;
}
/** Read descriptor-relative labels from the same backing fixture. */
long long fake_fgetxattr(int fd, const char *name, char *out, size_t size) { return fake_getxattr(handles.at(fd).path.c_str(), name, out, size); }
/** Inject a final-label denial independently of the temporary writable label. */
int fake_setxattr(const char *path, const char *, const char *label, size_t, int) {
    if (deny_final_label && std::string(label) == "u:object_r:properties_device:s0") return -1;
    files.at(path).label = label; events.push_back(std::string("label:") + label); return 0;
}
/** Apply a label to the descriptor's backing fixture. */
int fake_fsetxattr(int fd, const char *name, const char *label, size_t size, int flags) { return fake_setxattr(handles.at(fd).path.c_str(), name, label, size, flags); }
/** Model owner/mode updates on the staging copy only. */
int fake_chown(const char *path, unsigned uid, unsigned gid) { files.at(path).meta.st_uid = uid; files.at(path).meta.st_gid = gid; return 0; }
/** Set the fixture's permission bits. */
int fake_chmod(const char *path, unsigned mode) { files.at(path).meta.st_mode = mode; return 0; }
/** Set descriptor-relative ownership. */
int fake_fchown(int fd, unsigned uid, unsigned gid) { return fake_chown(handles.at(fd).path.c_str(), uid, gid); }
/** Set descriptor-relative permission bits. */
int fake_fchmod(int fd, unsigned mode) { return fake_chmod(handles.at(fd).path.c_str(), mode); }
/** Enumerate source filenames without introducing OS-specific directory APIs. */
FakeDir *fake_opendir(const char *path) {
    auto *dir = new FakeDir;
    for (const auto &file : files) if (file.first.rfind(std::string(path) + "/", 0) == 0) dir->names.push_back(file.first.substr(strlen(path) + 1));
    return dir;
}
/** Return one deterministic directory entry at a time. */
FakeDirent *fake_readdir(FakeDir *dir) { if (dir->index == dir->names.size()) return nullptr; strcpy(dir->entry.d_name, dir->names[dir->index++].c_str()); return &dir->entry; }
/** Release the directory enumeration state. */
int fake_closedir(FakeDir *dir) { delete dir; return 0; }
/** Retain unchanged source data under the staged name. */
int fake_link(const char *from, const char *to) { files[to] = files.at(from); return 0; }
/** Track mount lifetime so failures cannot leave an active private view. */
int fake_mount(const char *, const char *, const char *, int, const char *) { if (fail_bind) return -1; ++mounts; return 0; }
/** Refuse detach without changing mount state when the injected syscall fails. */
int fake_umount2(const char *, int) { if (fail_detach) return -1; --mounts; return 0; }
#define NP_DEBUG_LOG(...) do {} while (0)
#define S_ISREG(mode) true
#define stat FixtureStat
#define fstat fake_fstat
#define getpid fake_getpid
#define usleep fake_usleep
#define mkdir fake_mkdir
#define rmdir fake_rmdir
#define unlink fake_unlink
#define open fake_open
#define close fake_close
#define read fake_read
#define write fake_write
#define getxattr fake_getxattr
#define fgetxattr fake_fgetxattr
#define setxattr fake_setxattr
#define fsetxattr fake_fsetxattr
#define chown fake_chown
#define chmod fake_chmod
#define fchown fake_fchown
#define fchmod fake_fchmod
#define DIR FakeDir
#define opendir fake_opendir
#define readdir fake_readdir
#define closedir fake_closedir
#define link fake_link
#define mount fake_mount
#define umount2 fake_umount2
#include "property-directory-under-test.inc"
int failures = 0;
/** Report independent transaction assertions. */
void check(bool ok, const char *name) { printf("%s: %s\n", ok ? "PASS" : "FAIL", name); failures += !ok; }
/** Prepare one edited long-value area and untouched serial metadata. */
std::map<std::string, std::vector<Edit>> fixture() {
    files.clear(); handles.clear(); events.clear(); mounts = 0; deny_final_label = fail_bind = fail_detach = false;
    files[source].label = "u:object_r:properties_device:s0"; files[source].meta = {11, 12, 0755, 0};
    area_fixture::Fixture area; area.add("ro.product.brand", std::string(100, 'X'), true);
    const auto path = std::string(source) + "/u:object_r:test_prop:s0";
    files[path].bytes = area.bytes; files[path].meta = {0, 0, 0444, 0};
    files[std::string(source) + "/properties_serial"].bytes = "serial";
    return {{path, {{128 + area.records.at("ro.product.brand"), "ro.product.brand", "HUAWEI"}}}};
}
/** Cover unsupported API, value-only compaction, exact metadata, rollback and relabel errors. */
int main() {
    nativeprofile::Profile profile; profile.properties = {{"ro.product.brand", "HUAWEI"}};
    auto edits = fixture(); auto request = NamespaceRequest{}; request.property_reload = 0; SharedStatus status;
    check(initialize_properties(request, profile, edits, &status) == -64 && events.empty() && mounts == 0,
          "unsupported reload refuses staging without filesystem changes");
    edits = fixture(); request.property_reload = 1; status = {};
    const auto original = files.at(edits.begin()->first).bytes;
    check(initialize_properties(request, profile, edits, &status) == 2, "verified directory commits");
    const auto &directory = files.at(staged);
    check(directory.label == files.at(source).label && directory.meta.st_uid == 11 && directory.meta.st_gid == 12 && directory.meta.st_mode == 0755,
          "private directory preserves SELinux label owner and mode");
    const auto &area = files.at(std::string(staged) + "/u:object_r:test_prop:s0");
    std::vector<nativeprofile::property_area::Entry> entries;
    check(nativeprofile::property_area::inspect(area.bytes.data(), area.bytes.size(), entries, true) && area.bytes.size() == original.size() && area.meta.st_mode == 0444,
          "value-only long-to-short edits produce a dense same-size read-only area");
    check(files.at(edits.begin()->first).bytes == original, "global source bytes remain unchanged");
    edits = fixture(); status = {}; status.property_verified = -1;
    check(initialize_properties(request, profile, edits, &status) == -60 && !files.count(staged) && mounts == 0 && files.size() == 3 && handles.empty(),
          "rejected view restores staging label before removing all private files");
    edits = fixture(); status = {}; deny_final_label = true;
    check(initialize_properties(request, profile, edits, &status) < 0 && !files.count(staged) && mounts == 0,
          "directory relabel failure rejects and cleans up before binding");
    edits = fixture(); status = {}; fail_bind = true;
    check(initialize_properties(request, profile, edits, &status) == -63 && !files.count(staged) && files.size() == 3 && mounts == 0,
          "bind failure cleans up an already relabelled directory");
    edits = fixture(); status = {}; status.property_verified = -1; fail_detach = true;
    check(initialize_properties(request, profile, edits, &status) == -65 && files.count(staged) &&
          files.at(staged).label == "u:object_r:properties_device:s0" && files.size() == 6 && mounts == 1,
          "detach failure is explicit and never deletes files from a still-mounted view");
    printf("property directory failures=%d\n", failures); return failures ? 1 : 0;
}
