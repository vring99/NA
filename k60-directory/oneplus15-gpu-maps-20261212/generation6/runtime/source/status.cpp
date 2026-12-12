#include <cstdio>
#include <algorithm>
#include <cerrno>
#include <cinttypes>
#include <cctype>
#include <chrono>
#include <cstring>
#include <cstdlib>
#include <dirent.h>
#include <fcntl.h>
#include <set>
#include <map>
#include <sstream>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>
#include "profile.hpp"
#include "android_version_sync.hpp"
#include "vendor_identity.hpp"
#include "susfs.hpp"
#include "susfs_rules.hpp"
#include "install_names.hpp"
#include "cpu_data.hpp"
#include "auth.hpp"
#include "cache.hpp"

namespace {
using Json = nlohmann::ordered_json;
constexpr const char *kModule = "/data/adb/modules/native_profile";
constexpr size_t kMaxConfig = 65536;

nativeprofile::cache::Snapshot cache_snapshot;
std::string cache_error;

/** Read SO-decrypted local configuration once per status operation, including settings while disabled. */
std::string cache_config() {
    if (!nativeprofile::cache::get(kModule,cache_snapshot,cache_error,true)) return {};
    return cache_snapshot.config.dump();
}

/** Start the local settings service while disabled and wait briefly for IPC readiness, without enabling or networking. */
void start_cache_for_config() {
    if (geteuid() != 0 || access((std::string(kModule) + "/remove").c_str(), F_OK) == 0) return;
    Json response; std::string ipc_error;
    if (nativeprofile::cache::call({{"operation","get"}}, response, ipc_error) || ipc_error != "cache_unavailable") return;
    std::string error;
    if (!nativeprofile::auth::verify_manifest(kModule, error)) return;
#if defined(__aarch64__)
        const auto loader = std::string(kModule) + "/bin/nativeprofile-boot-arm64";
#else
        const auto loader = std::string(kModule) + "/bin/nativeprofile-boot-armv7";
#endif
    const pid_t child = fork();
    if (child == 0) {
        const pid_t worker = fork();
        if (worker != 0) _exit(worker < 0 ? 1 : 0);
        setsid();
        const int nullfd = open("/dev/null", O_RDWR);
        if (nullfd < 0) _exit(1);
        for (int fd = 0; fd < 3; ++fd) if (dup2(nullfd, fd) < 0) _exit(1);
        if (nullfd > 2) close(nullfd);
        execl(loader.c_str(), loader.c_str(), "--for-config", static_cast<char *>(nullptr));
        _exit(1);
    }
    if (child > 0) while (waitpid(child, nullptr, 0) < 0 && errno == EINTR) {}
    if (child < 0) return;
    // The detached worker still has to load/verify the SO and open its socket after waitpid returns.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (std::chrono::steady_clock::now() < deadline) {
        if (nativeprofile::cache::call({{"operation","get"}}, response, ipc_error) || ipc_error != "cache_unavailable") return;
        usleep(25000);
    }
}

/** Emit one JSON result; malformed log text cannot terminate the helper. */
void emit(const Json &value) { puts(value.dump(-1, ' ', false, Json::error_handler_t::replace).c_str()); }

/** Resolve the configured Android major version for the boot-time OMK synchronizer. */
bool resolve_omk_version(const Json &document, std::string &value, std::string &error) {
    value = "auto";
    error.clear();
    if (!document.contains("enabled") || !document["enabled"].is_boolean() || !nativeprofile::model_requested(document)) return true;
    std::set<std::string> versions;
    for (const auto &target : document["targets"]) {
        if (target.contains("enabled") && target["enabled"].is_boolean() && !target["enabled"].get<bool>()) continue;
        const auto profile_key = target["profile"].get<std::string>();
        const auto &profile = document["profiles"][profile_key];
        const auto release = nativeprofile::configured_property(profile, "ro.build.version.release", "ANDROID_VERSION");
        if (release.empty()) { versions.insert("auto"); continue; }
        size_t cursor = 0, segments = 0;
        std::string major;
        while (cursor <= release.size()) {
            const auto end = release.find('.', cursor);
            const auto part = release.substr(cursor, end == std::string::npos ? end : end - cursor);
            if (part.empty() || part.size() > 2 || (part.size() > 1 && part[0] == '0') ||
                part.find_first_not_of("0123456789") != std::string::npos || ++segments > 3) {
                error = "invalid_android_version"; return false;
            }
            if (segments == 1) major = part;
            if (end == std::string::npos) break;
            cursor = end + 1;
        }
        versions.insert(major);
    }
    if (versions.size() > 1) { error = "conflicting_android_versions"; return false; }
    if (!versions.empty()) value = *versions.begin();
    return true;
}

/** Return a readable error while leaving config data intact. */
int fail(const char *code, const char *message) { emit({{"ok", false}, {"code", code}, {"message", message}}); return 1; }

/** Read a bounded regular file without following symlinks. */
std::string read_file(const std::string &path, size_t limit = kMaxConfig) {
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return {};
    struct stat info{};
    std::string bytes;
    if (fstat(fd, &info) == 0 && S_ISREG(info.st_mode) && info.st_size > 0 && static_cast<uint64_t>(info.st_size) <= limit) {
        bytes.resize(info.st_size);
        size_t offset = 0;
        while (offset < bytes.size()) {
            const auto count = read(fd, bytes.data() + offset, bytes.size() - offset);
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) { bytes.clear(); break; }
            offset += count;
        }
    }
    close(fd);
    return bytes;
}

/** Identify loaded bytes for optimistic concurrency; this is not an authentication token. */
std::string revision(const std::string &bytes) {
    uint64_t hash = UINT64_C(14695981039346656037);
    for (unsigned char ch : bytes) { hash ^= ch; hash *= UINT64_C(1099511628211); }
    char result[17];
    snprintf(result, sizeof(result), "%016" PRIx64, hash);
    return result;
}

/** Decode strictly padded Base64 stdin without evaluating any submitted shell text. */
bool decode_base64(const std::string &input, std::string &output) {
    if (input.empty() || input.size() % 4 || input.size() > (kMaxConfig + 4096) * 4 / 3 + 4) return false;
    const std::string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    output.clear();
    for (size_t i = 0; i < input.size(); i += 4) {
        int values[4]{};
        int padding = 0;
        for (int j = 0; j < 4; ++j) {
            const char ch = input[i + j];
            if (ch == '=') {
                if (j < 2 || i + 4 != input.size()) return false;
                ++padding;
            } else {
                const auto index = alphabet.find(ch);
                if (padding || index == std::string::npos) return false;
                values[j] = static_cast<int>(index);
            }
        }
        if (padding > 2 || (padding == 2 && (values[1] & 15)) || (padding == 1 && (values[2] & 3))) return false;
        const uint32_t bits = (values[0] << 18) | (values[1] << 12) | (values[2] << 6) | values[3];
        output.push_back(bits >> 16);
        if (padding < 2) output.push_back(bits >> 8);
        if (!padding) output.push_back(bits);
    }
    return output.size() <= kMaxConfig + 4096;
}

/** Require each selected CPU file to contain complete text. */
bool cpu_files_valid(const Json &document) {
    for (const auto &profile : document["profiles"]) {
        if (!profile.contains("cpu") || profile["cpu"] == "") continue;
        const auto name=profile["cpu"].get<std::string>();
        if (!cache_snapshot.cpu.is_object() || !cache_snapshot.cpu.contains(name) || !nativeprofile::valid_cpu_data(cache_snapshot.cpu[name].get<std::string>())) return false;
    }
    return true;
}

/** Summarize config coverage separately from CPU initialization evidence. */
Json config_summary(const Json &document) {
    std::set<std::string> packages;
    size_t cpus = 0;
    for (const auto &target : document["targets"]) {
        if (target.contains("enabled") && !target["enabled"].get<bool>()) continue;
        packages.insert(target["package"].get<std::string>());
        const auto &profile = document["profiles"][target["profile"].get<std::string>()];
        if ((!target.contains("cpu") || target["cpu"].get<bool>()) && profile.contains("cpu") && profile["cpu"] != "") ++cpus;
    }
    const bool cpu = nativeprofile::model_requested(document) && document.value("cpu_enabled", true);
    return {{"enabled", document["enabled"]}, {"model_enabled", nativeprofile::model_requested(document)},
        {"profiles", document["profiles"].size()}, {"packages", packages.size()},
        {"cpu_enabled", cpu}, {"cpu_targets", cpu && document["enabled"].get<bool>() ? cpus : 0}};
}

/** Collect this module's recent initialization logs without claiming running apps are continuously verified. */
Json recent_records() {
    Json result = Json::array();
    FILE *pipe = popen("/system/bin/logcat -d -v brief -s NATIVEPROFILE:I 2>/dev/null | /system/bin/tail -n 24", "r");
    if (!pipe) return result;
    char line[2048];
    while (fgets(line, sizeof(line), pipe)) {
        std::string text(line);
        while (!text.empty() && (text.back() == '\n' || text.back() == '\r')) text.pop_back();
        if (!text.empty()) result.push_back(text);
    }
    pclose(pipe);
    return result;
}

/** Read bounded proc text, whose reported file size is normally zero. */
std::string proc_text(const std::string &path, size_t limit = 8192) {
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return {};
    std::string bytes;
    char chunk[1024];
    while (bytes.size() < limit) {
        const auto count = read(fd, chunk, std::min(sizeof(chunk), limit - bytes.size()));
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) break;
        bytes.append(chunk, count);
    }
    close(fd);
    return bytes;
}

/** Read an exact numeric initialization field without accepting malformed log values. */
bool log_number(const std::string &line, const char *key, long &value) {
    const std::string marker = std::string(key) + "=";
    const auto offset = line.find(marker);
    if (offset == std::string::npos) return false;
    const char *start = line.c_str() + offset + marker.size();
    char *end = nullptr;
    errno = 0;
    value = strtol(start, &end, 10);
    return end != start && !errno && (!*end || *end == ' ' || *end == '\n');
}

/** Read one bounded log token for binding startup evidence to the current configuration revision. */
std::string log_token(const std::string &line, const char *key) {
    const std::string marker = std::string(key) + "=";
    const auto start = line.find(marker);
    if (start == std::string::npos) return {};
    const auto value = start + marker.size();
    const auto end = line.find_first_of(" \r\n", value);
    return line.substr(value, end == std::string::npos ? end : end - value);
}

/** Capture timestamped ready events; a reused PID is checked against its current start time below. */
std::map<long, Json> ready_events() {
    std::map<long, Json> result;
    FILE *pipe = popen("/system/bin/logcat -d -v epoch -s NATIVEPROFILE:I 2>/dev/null | /system/bin/tail -n 160", "r");
    if (!pipe) return result;
    char buffer[4096];
    while (fgets(buffer, sizeof(buffer), pipe)) {
        const std::string line(buffer);
        if (line.find("ready pid=") == std::string::npos) continue;
        char *end = nullptr;
        const double timestamp = strtod(line.c_str(), &end);
        long pid = 0, properties = 0, property_verified = 0, cpu = 0, cpu_verified = 0;
        if (end == line.c_str() || timestamp <= 0 || !log_number(line, "pid", pid) ||
            !log_number(line, "property_setup", properties) || !log_number(line, "property_verified", property_verified) ||
            !log_number(line, "cpu_setup", cpu) || !log_number(line, "cpu_verified", cpu_verified)) continue;
        result[pid] = {{"time", timestamp}, {"property_setup", properties}, {"property_verified", property_verified == 1},
            {"cpu_setup", cpu}, {"cpu_verified", cpu_verified == 1}};
        long policy = 0, mask = 0;
        if (log_number(line, "vendor_policy", policy) && policy >= 0 && policy <= 2)
            result[pid]["vendor_policy"] = policy;
        if (log_number(line, "vendor_mask", mask) && mask >= 0 && mask <= nativeprofile::oplus_identity_mask)
            result[pid]["vendor_mask"] = mask;
        long vivo_policy = 0, vivo_mask = 0;
        if (log_number(line, "vivo_policy", vivo_policy) && vivo_policy >= 0 && vivo_policy <= 2)
            result[pid]["vivo_policy"] = vivo_policy;
        if (log_number(line, "vivo_mask", vivo_mask) && vivo_mask >= 0 && vivo_mask <= nativeprofile::vivo_identity_mask)
            result[pid]["vivo_mask"] = vivo_mask;
        result[pid]["config_revision"] = log_token(line, "config_revision");
    }
    pclose(pipe);
    return result;
}

/** Convert the current PID's proc start ticks to wall time for matching this boot's ready event. */
double process_start(const std::string &path, double boot_wall) {
    const auto text = proc_text(path + "/stat");
    const auto end = text.rfind(')');
    if (end == std::string::npos) return 0;
    std::istringstream fields(text.substr(end + 2));
    std::string value;
    for (int index = 0; index <= 19; ++index) if (!(fields >> value)) return 0;
    char *number_end = nullptr;
    const auto ticks = strtoull(value.c_str(), &number_end, 10);
    const long frequency = sysconf(_SC_CLK_TCK);
    if (!number_end || *number_end || frequency <= 0) return 0;
    return boot_wall + static_cast<double>(ticks) / frequency;
}

/** Reject reused-PID, legacy, or older-config startup records before assigning live app evidence. */
bool startup_record_matches(const Json &event, double started, double now, const std::string &config_revision) {
    if (started <= 0 || !event.contains("time") || !event["time"].is_number() ||
        event.value("config_revision", std::string()) != config_revision) return false;
    const double time = event["time"].get<double>();
    return time >= started - 0.25 && time <= now + 1;
}

/** Inspect live Zygisk processes and configured app PIDs; only matching startup records count as verified. */
Json runtime_snapshot(const std::string &text, bool config_valid) {
    Json result = {{"zygisk_daemon", false}, {"companion_running", false}, {"apps", Json::array()}};
    const auto events = ready_events();
    timespec now{}, uptime{};
    clock_gettime(CLOCK_REALTIME, &now);
    clock_gettime(CLOCK_BOOTTIME, &uptime);
    const double wall = now.tv_sec + now.tv_nsec / 1e9;
    const double boot_wall = wall - uptime.tv_sec - uptime.tv_nsec / 1e9;
    DIR *directory = opendir("/proc");
    if (!directory) return result;
    while (const auto *entry = readdir(directory)) {
        char *end = nullptr;
        const long pid = strtol(entry->d_name, &end, 10);
        if (pid <= 0 || !end || *end) continue;
        const std::string path = std::string("/proc/") + entry->d_name;
        auto command = proc_text(path + "/cmdline", 4096);
        if (command.empty()) continue;
        std::replace(command.begin(), command.end(), '\0', ' ');
        if (command.find("zygisk") != std::string::npos || command.find("Zygisk") != std::string::npos ||
            command.rfind("zn-nsdaemon-zygote", 0) == 0) result["zygisk_daemon"] = true;
        if ((command.find("zygisk-companion") != std::string::npos || command.find("Zygisk-companion") != std::string::npos) &&
            command.find("native_profile") != std::string::npos) result["companion_running"] = true;
        if (!config_valid) continue;
        const auto process = command.substr(0, command.find(' '));
        const auto status = proc_text(path + "/status");
        const auto uid_start = status.find("\nUid:");
        if (uid_start == std::string::npos) continue;
        const long uid = strtol(status.c_str() + uid_start + 5, &end, 10);
        if (uid < 0 || uid > INT32_MAX || !end || (*end != '\t' && *end != ' ')) continue;
        const auto profile = nativeprofile::select_profile(text, process, uid / 100000);
        if (!profile.matched) continue;
        Json app = {{"pid", pid}, {"process", process}, {"user", uid / 100000}, {"profile", profile.key}, {"startup", nullptr}};
        const auto event = events.find(pid);
        const auto started = process_start(path, boot_wall);
        if (event != events.end() && startup_record_matches(event->second, started, wall, revision(text))) app["startup"] = event->second;
        result["apps"].push_back(app);
    }
    closedir(directory);
    return result;
}

/** Read the fixed Android property dump for residual vendor-family checks. */
std::map<std::string, std::string> property_dump() {
    std::map<std::string, std::string> result;
    FILE *pipe = popen("/system/bin/getprop 2>/dev/null", "r");
    if (!pipe) return result;
    char line[1024];
    while (fgets(line, sizeof(line), pipe)) {
        const std::string text(line);
        const auto key_start = text.find('[');
        const auto key_end = text.find("]:", key_start == std::string::npos ? 0 : key_start + 1);
        if (key_start == std::string::npos || key_end == std::string::npos) continue;
        const auto value_start = text.find('[', key_end + 2);
        const auto value_end = text.rfind(']');
        if (value_start == std::string::npos || value_end <= value_start) continue;
        result[text.substr(key_start + 1, key_end - key_start - 1)] = text.substr(value_start + 1, value_end - value_start - 1);
    }
    pclose(pipe);
    return result;
}

/** Split the Android fingerprint fields used by the independent consistency check. */
bool fingerprint_parts(const std::string &fingerprint, std::vector<std::string> &parts) {
    const char separators[] = {'/', '/', ':', '/', '/', ':', '/'};
    size_t cursor = 0;
    for (const char separator : separators) {
        const auto next = fingerprint.find(separator, cursor);
        if (next == std::string::npos || next == cursor) return false;
        parts.push_back(fingerprint.substr(cursor, next - cursor));
        cursor = next + 1;
    }
    if (cursor >= fingerprint.size()) return false;
    parts.push_back(fingerprint.substr(cursor));
    for (const auto &part : parts) if (part.empty() || part.find_first_of("/:\n\r\t ") != std::string::npos) return false;
    return parts.size() == 8;
}

/** Resolve fingerprints from root-side system properties and check identity independently of configured Android release. */
Json model_check(const Json &document, const Json &runtime) {
    Json result = {{"state", "not_checked"}, {"profile", ""}, {"build", Json::object()}, {"properties", Json::object()},
        {"residual_vendor_properties", Json::array()}, {"fingerprint_mismatches", Json::array()}, {"verified_apps", 0},
        {"source_vendor_properties", Json::array()}, {"source_identity", Json::object()}};
    if (!nativeprofile::valid_document(document)) {
        result["message"] = "配置无效，暂不能进行机型交叉检测。";
        return result;
    }
    if (!nativeprofile::model_requested(document)) {
        result["state"] = "disabled";
        result["message"] = "机型属性未启用，CPU 同步停用。";
        return result;
    }
    const Json *selected = nullptr;
    for (const auto &target : document["targets"]) {
        if (target.contains("enabled") && !target["enabled"].get<bool>()) continue;
        const auto profile = document["profiles"].find(target["profile"].get<std::string>());
        if (profile != document["profiles"].end()) { result["profile"] = target["profile"]; selected = &*profile; break; }
    }
    if (!selected) {
        result["message"] = "没有启用的完整机型配置。";
        return result;
    }
    const std::pair<const char *, const char *> fields[] = {
        {"FINGERPRINT", "ro.build.fingerprint"}, {"BRAND", "ro.product.brand"}, {"PRODUCT", "ro.product.name"},
        {"DEVICE", "ro.product.device"}, {"ANDROID_VERSION", "ro.build.version.release"}, {"ID", "ro.build.id"},
        {"INCREMENTAL", "ro.build.version.incremental"}, {"TYPE", "ro.build.type"}, {"TAGS", "ro.build.tags"}
    };
    Json device = Json::object();
    for (const auto &field : fields)
        device[field.first] = nativeprofile::configured_property(*selected, field.second, field.first);
    for (const auto &field : std::vector<std::pair<const char *, const char *>>{
        {"MODEL", "ro.product.model"}, {"MANUFACTURER", "ro.product.manufacturer"}})
        device[field.first] = nativeprofile::configured_property(*selected, field.second, field.first);
    const auto current = property_dump();
    const auto system_version = current.find("ro.build.version.release");
    std::vector<std::string> parts;
    auto fingerprint = device.contains("FINGERPRINT") && device["FINGERPRINT"].is_string() ? device["FINGERPRINT"].get<std::string>() : "";
    const bool expanded = nativeprofile::expand_fingerprint(fingerprint, system_version == current.end() ? "" : system_version->second);
    const bool fingerprint_valid = expanded && !fingerprint.empty() && fingerprint_parts(fingerprint, parts);
    const std::string expected[] = {fingerprint_valid ? parts[0] : "", fingerprint_valid ? parts[1] : "", fingerprint_valid ? parts[2] : "",
        fingerprint_valid ? parts[3] : "", fingerprint_valid ? parts[4] : "", fingerprint_valid ? parts[5] : "", fingerprint_valid ? parts[6] : "", fingerprint_valid ? parts[7] : ""};
    const char *component_keys[] = {"BRAND", "PRODUCT", "DEVICE", nullptr, "ID", "INCREMENTAL", "TYPE", "TAGS"};
    if (!fingerprint_valid) result["fingerprint_mismatches"].push_back({{"field", "FINGERPRINT"}, {"message", "Fingerprint 格式无法拆分"}});
    for (size_t index = 0; index < 8 && fingerprint_valid; ++index) {
        if (!component_keys[index]) continue;
        const auto it = device.find(component_keys[index]);
        if (it != device.end() && it->is_string() && !it->get<std::string>().empty() && it->get<std::string>() != expected[index])
            result["fingerprint_mismatches"].push_back({{"field", component_keys[index]}, {"expected", expected[index]}, {"actual", it->get<std::string>()}});
    }
    for (const auto &field : fields) {
        const auto it = current.find(field.second);
        result["build"][field.first] = device.contains(field.first) ? device[field.first] : "";
        result["properties"][field.second] = it == current.end() ? "" : it->second;
    }
    if (expanded) result["build"]["FINGERPRINT"] = fingerprint;
    for (const char *key : {"ro.product.brand", "ro.product.manufacturer", "ro.product.model"}) {
        const auto source = current.find(key);
        result["source_identity"][key] = source == current.end() ? "" : source->second;
    }
    for (const char *key : nativeprofile::oplus_identity_keys) {
        const auto source = current.find(key);
        if (source != current.end() && !source->second.empty())
            result["source_vendor_properties"].push_back({{"key", key}, {"value", source->second}});
    }
    for (const char *key : nativeprofile::vivo_identity_keys) {
        const auto source = current.find(key);
        if (source != current.end() && !source->second.empty())
            result["source_vendor_properties"].push_back({{"key", key}, {"value", source->second}});
    }
    nativeprofile::Profile identity_profile;
    identity_profile.matched = true;
    for (const auto &field : std::vector<std::pair<const char *, const char *>>{
        {"BRAND", "ro.product.brand"}, {"MANUFACTURER", "ro.product.manufacturer"}, {"MODEL", "ro.product.model"}}) {
        const auto identity = device.find(field.first);
        if (identity != device.end() && identity->is_string() && !identity->get<std::string>().empty())
            nativeprofile::set_property(identity_profile, field.second, identity->get<std::string>());
        else if (std::string(field.first) == "BRAND" && fingerprint_valid)
            nativeprofile::set_property(identity_profile, field.second, parts[0]);
    }
    const auto policy = nativeprofile::vendor_policy(identity_profile);
    const auto vivo_policy = nativeprofile::vivo_policy(identity_profile);
    int verified = 0;
    if (runtime.contains("apps") && runtime["apps"].is_array()) for (const auto &app : runtime["apps"]) {
        if (app.value("profile", std::string()) != result["profile"].get<std::string>() ||
            !app.contains("startup") || !app["startup"].is_object()) continue;
        const auto &startup = app["startup"];
        if (startup.value("property_verified", false) && startup.value("vendor_policy", -1) == static_cast<int>(policy) &&
            startup.value("vivo_policy", -1) == static_cast<int>(vivo_policy)) ++verified;
    }
    result["verified_apps"] = verified;
    const bool mismatched = !result["fingerprint_mismatches"].empty();
    if (mismatched) {
        result["state"] = "warning";
        result["message"] = "Fingerprint 与机型分量不一致。";
    } else if (verified == 0) {
        result["message"] = "配置分量一致，请重新启动目标应用验证；系统原始厂商属性不代表应用内读取结果。";
    } else {
        result["state"] = "pass";
        result["message"] = "Fingerprint 分量与厂商身份策略已通过目标应用启动验证。";
    }
    return result;
}

/** Read an Android property for root-side environment display without changing its value. */
std::string system_property(const char *key) {
    char value[PROP_VALUE_MAX]{};
    __system_property_get(key, value);
    return value;
}

/** Return environment health even when configuration is invalid, keeping readiness separate from app results. */
Json health_status(const std::string &text, const Json &document) {
    const bool valid = nativeprofile::valid_document(document);
    Json state = valid ? config_summary(document) : Json{{"enabled", false}, {"profiles", 0}, {"packages", 0}, {"cpu_enabled", false}, {"cpu_targets", 0}};
    const auto backend = nativeprofile::cpu_backend();
    utsname machine{};
    uname(&machine);
    const std::string abi = std::string(machine.machine) == "aarch64" ? "arm64-v8a" : "armeabi-v7a";
    const auto library = std::string(kModule) + "/zygisk/" + abi + ".so";
    const auto metadata = read_file(std::string(kModule) + "/.version", 1024);
    const auto version = metadata.substr(0, metadata.find_first_of("\r\n"));
    const auto header = proc_text(library, 4);
    const bool module_enabled = access((std::string(kModule) + "/disable").c_str(), F_OK) != 0;
    state["config_valid"] = valid;
    state["module_enabled"] = module_enabled;
    state["pending_remove"] = access((std::string(kModule) + "/remove").c_str(), F_OK) == 0;
    const auto authorization = nativeprofile::auth::check(kModule, text);
    state["authorization"] = {{"authorized", authorization.authorized}, {"code", authorization.code}, {"build", nativeprofile::auth::build_id()}};
    state["authorization"]["mode"]="local_install";
    state["config_source"]="encrypted_local";
    state["cache_ready"]=valid;
    state["cpu_backend"] = {{"available", backend.available}, {"version", backend.version}};
    state["cpu_files_valid"] = valid && cpu_files_valid(document);
    const bool cpu_condition = module_enabled && authorization.authorized && valid && document["enabled"].get<bool>() && state["cpu_files_valid"].get<bool>() && backend.available;
    state["cpu_configured_targets"] = state["cpu_targets"];
    state["cpu_condition_met"] = cpu_condition;
    if (!cpu_condition) state["cpu_targets"] = 0;
    if (!module_enabled) state["cpu_block_reason"] = "模块已停用";
    else if (valid && !document["enabled"].get<bool>()) state["cpu_block_reason"] = "NativeProfile 总开关已关闭";
    else if (!valid) state["cpu_block_reason"] = "配置无效";
    else if (!authorization.authorized) state["cpu_block_reason"] = "本地配置校验未通过：" + authorization.code;
    else if (!state["cpu_files_valid"].get<bool>()) state["cpu_block_reason"] = "CPU 数据缺失或不完整";
    else if (!backend.available) state["cpu_block_reason"] = "SUSFS open_redirect 后端不可用";
    else state["cpu_block_reason"] = "";
    state["environment"] = {{"root", geteuid() == 0}, {"module_version", version}, {"android", system_property("ro.build.version.release")},
        {"sdk", system_property("ro.build.version.sdk")}, {"model", system_property("ro.product.model")}, {"architecture", machine.machine},
        {"kernel", machine.release}, {"native_library", header == std::string("\177ELF", 4)}};
    state["runtime"] = runtime_snapshot(text, valid);
    state["model_check"] = model_check(document, state["runtime"]);
    if (!valid && !cache_error.empty()) state["model_check"]={{"state","waiting"},{"message","本地加密配置尚未就绪："+cache_error}};
    state["recent"] = recent_records();
    return state;
}

/** Inspect readiness; optional diagnostics exclude configured property values from saved reports. */
int web_health(bool diagnostics = false) {
    const auto text = cache_config();
    const auto document = Json::parse(text, nullptr, false);
    auto state=health_status(text,document);
    if (diagnostics) {
        const auto model=state["model_check"];
        state["model_check"]={{"state",model.value("state",std::string("waiting"))},{"message",model.value("message",std::string())}};
    }
    emit({{"ok", true}, {"status", state}});
    return 0;
}

/** Expose only complete independent CPU files as WebUI choices. */
Json cpu_choices() {
    Json result=Json::array();
    if (cache_snapshot.cpu.is_object()) for (auto it=cache_snapshot.cpu.begin();it!=cache_snapshot.cpu.end();++it) result.push_back(it.key());
    return result;
}

/** Return independent config, CPU choices, backend readiness, and initialization records. */
int web_read() {
    const auto text = cache_config();
    const auto document = Json::parse(text, nullptr, false);
    if (!nativeprofile::valid_document(document)) return fail(cache_error.c_str(), "配置尚未就绪，请刷新或重新安装。");
    const auto state = health_status(text, document);
    emit({{"ok", true}, {"config", document}, {"revision", cache_snapshot.revision}, {"status", state}, {"cpu_choices", cpu_choices()}});
    return 0;
}

/** Reject stale or invalid Base64 JSON saves under a lock, preserve a backup, and atomically commit. */
int web_save() {
    if (geteuid() != 0) return fail("root_required", "保存需要模块管理器提供 root 命令权限。");
    std::string input;
    char chunk[4096];
    while (input.size() <= (kMaxConfig + 4096) * 4 / 3 + 4) {
        const auto count = read(STDIN_FILENO, chunk, sizeof(chunk));
        if (count < 0 && errno == EINTR) continue;
        if (count < 0) return fail("read_failed", "未能读取保存数据，请重试。");
        if (count == 0) break;
        input.append(chunk, count);
    }
    while (!input.empty() && (input.back() == '\n' || input.back() == '\r')) input.pop_back();
    std::string decoded;
    if (!decode_base64(input, decoded)) return fail("invalid_payload", "保存数据编码错误或过大。");
    const auto request = Json::parse(decoded, nullptr, false);
    if (!request.is_object() || !request.contains("config") || !request.contains("revision") || !request["revision"].is_string() ||
        !nativeprofile::valid_document(request["config"])) return fail("invalid_config", "配置校验失败，请检查包名、机型字段、用户范围和重复规则。");
    if (cache_config().empty()) return fail(cache_error.c_str(),"本地加密配置尚未就绪，请稍后重试。");
    if (!cpu_files_valid(request["config"])) return fail("invalid_cpu","本地 CPU 数据不存在或不完整。");
    if (request["config"].dump().size()>kMaxConfig) return fail("too_large","配置超过 64 KB。");
    Json response; std::string error;
    if (!nativeprofile::cache::call({{"operation","save"},{"config",request["config"]},{"revision",request["revision"]}},response,error,true))
        return fail(error.c_str(),error=="conflict"?"本地加密配置已更新，请刷新后重新编辑。":"本地加密保存未完成，请刷新确认。");
    nativeprofile::auth::Binding binding; std::string key; nativeprofile::auth::WipeString wipe(key);
    nativeprofile::cache::Snapshot saved;
    if (!nativeprofile::auth::load_binding(nativeprofile::auth::collect_identity(),binding,key,error) ||
        !response.contains("envelope") || !response["envelope"].is_string() ||
        !nativeprofile::cache::verify(response["envelope"].get<std::string>(),nativeprofile::auth::public_key(),binding,saved,error) || !saved.allow)
        return fail("invalid_receipt","本地加密保存回执校验失败，请刷新确认。");
    emit({{"ok",true},{"revision",saved.revision},{"config",saved.config},{"message","已加密保存到本地。重新启动目标应用后生效。"}});
    return 0;
}

/** Report the install-scoped identity, its mapping and the live kernel objects it names.
 *  This is a read-only diagnostic; it never changes authorization, module state or rules. */
int install_identity() {
    const auto &names = nativeprofile::install_names();
    if (!names.valid) {
        puts("install_identity=invalid");
        puts("hint=reinstall the module so customize.sh can create names.env");
        return 1;
    }
    printf("install_identity=valid\n");
    printf("install_id=%s\n", names.install_id.c_str());
    printf("generation=%s\n", names.generation.c_str());
    printf("cpu_module=%s present=%d\n", names.cpu_module.c_str(),
        access((std::string("/sys/module/") + names.cpu_module).c_str(), F_OK) == 0);
    printf("cpu_control=%s present=%d\n", names.cpu_control.c_str(),
        access(names.cpu_control_path().c_str(), F_OK) == 0);
    printf("cpu_data_prefix=%s node_format=/proc/%s_%%08x\n", names.cpu_data_prefix.c_str(), names.cpu_data_prefix.c_str());
    printf("namespace_module=%s present=%d\n", names.namespace_module.c_str(),
        access((std::string("/sys/module/") + names.namespace_module).c_str(), F_OK) == 0);
    printf("namespace_device=%s present=%d\n", names.namespace_device.c_str(),
        access(names.namespace_device_path().c_str(), F_OK) == 0);
    unsigned int root_visible = 0;
    for (const char *candidate : {"/proc/susfs_kstat", "/proc/susfs_open_redirect", "/proc/susfs_enable_log",
             "/proc/susfs_avc_spoof", "/proc/susfs_hide_modules", "/proc/susfs_hide_mounts", "/proc/susfs_path",
             "/proc/susfs_opath"})
        if (access(candidate, F_OK) == 0) ++root_visible;
    // Root keeps the management view for diagnosis; ordinary callers see the paths hidden by the
    // reaper's sus_path rules. This line records the root view, not an app-visible result.
    printf("susfs_proc_root_visible=%u hidden_from_apps_by=rule-reaper\n", root_visible);
    const auto records = nativeprofile::rules::list_rules();
    printf("redirect_records=%zu\n", records.size());
    for (const auto &record : records)
        printf("redirect pid=%d start=%" PRIu64 " uid=%u target=%s\n", record.pid, record.start, record.uid, record.target.c_str());
    const std::string config_hash = nativeprofile::auth::read_regular("/data/nativeprofile-state/identity/config.sha256", 256);
    if (!config_hash.empty()) printf("config_sha256_at_install=%s", config_hash.c_str());
    return 0;
}

/** Remove every registered redirect and its journal; used by disable/uninstall and manual recovery. */
int clear_rules() {
    if (geteuid() != 0) return 3;
    const int control = nativeprofile::open_redirect_control();
    if (control < 0) {
        // The reaper hides the proc path after opening its private descriptor. Queue the same
        // operation for the running reaper instead of silently failing on an ENOENT open.
        nativeprofile::rules::ensure_directory();
        const int request = open("/data/nativeprofile-state/rules/.clear", O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
        if (request < 0) {
            printf("rule_clear=failed errno=%d\n", errno);
            return 1;
        }
        close(request);
        puts("rule_clear=queued");
        return 0;
    }
    const int result = nativeprofile::rules::clear_all(control);
    close(control);
    nativeprofile::rules::remove_all_records();
    if (result == 126 || result == -ENOTSUP || result == -EOPNOTSUPP) {
        puts("rule_clear=unsupported");
        return 0;
    }
    if (result && result != -ENOENT) {
        printf("rule_clear=failed err=%d\n", result);
        return 1;
    }
    puts("rule_clear=ok");
    return 0;
}
} // namespace

/** Provide Action coverage, package resolution, WebUI read/save, and actual kernel readiness commands. */
int main(int argc, char **argv) {
    if (argc==2 && !strcmp(argv[1],"--restore-previous")) return fail("encrypted_cache","配置使用本地加密缓存，请重新安装恢复固定配置。");
    if (argc == 3 && !strcmp(argv[1], "--install-init")) {
#if defined(__aarch64__)
        const auto loader = std::string(argv[2]) + "/bin/nativeprofile-boot-arm64";
#else
        const auto loader = std::string(argv[2]) + "/bin/nativeprofile-boot-armv7";
#endif
        const pid_t child = fork();
        if (child == 0) { execl(loader.c_str(),loader.c_str(),"--install-init",static_cast<char *>(nullptr)); _exit(3); }
        int status = 0;
        if (child < 0) return fail("loader_failed", "SO 安装初始化失败。");
        while (waitpid(child,&status,0) < 0 && errno == EINTR) {}
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) return fail("cache_init_failed", "SO 加密配置初始化失败。");
        emit({{"ok", true}}); return 0;
    }
    if (argc == 5 && !strcmp(argv[1], "--install-defaults")) {
        if ((strcmp(argv[3], "true") && strcmp(argv[3], "false")) || (strcmp(argv[4], "true") && strcmp(argv[4], "false"))) return 2;
        std::string error;
        if (!nativeprofile::auth::install_defaults(argv[2], !strcmp(argv[3], "true"), !strcmp(argv[4], "true"), error))
            return fail(error.c_str(), "安装默认开关写入失败。");
        emit({{"ok", true}, {"enabled", strcmp(argv[3], "true") == 0 || strcmp(argv[4], "true") == 0},
              {"model_enabled", strcmp(argv[3], "true") == 0}, {"cpu_enabled", strcmp(argv[4], "true") == 0}});
        return 0;
    }
    if (argc == 2 && !strcmp(argv[1], "--auth-status")) {
        const auto authorization = nativeprofile::auth::check(kModule, cache_config());
        emit({{"ok", true}, {"authorized", authorization.authorized}, {"code", authorization.code}, {"build", nativeprofile::auth::build_id()}});
        return 0;
    }
    if (argc == 2 && !strcmp(argv[1], "--boot-omk-version")) {
        if (access((std::string(kModule) + "/disable").c_str(), F_OK) == 0 ||
            access((std::string(kModule) + "/remove").c_str(), F_OK) == 0) { puts("os_version=auto"); return 0; }
        start_cache_for_config();
        const auto text = cache_config();
        const auto document = Json::parse(text, nullptr, false);
        if (!nativeprofile::valid_document(document)) return 1;
        std::string value, error;
        if (!resolve_omk_version(document, value, error)) return 1;
        printf("os_version=%s\n", value.c_str());
        return 0;
    }
    if (argc == 2 && !strcmp(argv[1], "--boot-rs-versions")) {
        if (geteuid() != 0) return 1;
        if (access((std::string(kModule) + "/disable").c_str(), F_OK) == 0 ||
            access((std::string(kModule) + "/remove").c_str(), F_OK) == 0) { puts("rs_versions=1"); return 0; }
        start_cache_for_config();
        std::string rules, error;
        if (!nativeprofile::version_sync::resolve_rs_versions(Json::parse(cache_config(), nullptr, false), rules, error)) {
            fprintf(stderr, "rs_version_sync_failed reason=%s\n", error.c_str()); return 1;
        }
        printf("rs_versions=1\n%s", rules.c_str());
        return 0;
    }
    if (argc == 2 && !strcmp(argv[1], "--install-identity")) return install_identity();
    if (argc == 2 && !strcmp(argv[1], "--rule-reaper")) return nativeprofile::rules::run_reaper();
    if (argc == 2 && !strcmp(argv[1], "--rule-clear")) return clear_rules();
    if (argc == 2 && !strcmp(argv[1], "--web-read")) { start_cache_for_config(); return web_read(); }
    if (argc == 2 && !strcmp(argv[1], "--web-health")) { start_cache_for_config(); return web_health(); }
    if (argc == 2 && !strcmp(argv[1], "--diagnostic-health")) { start_cache_for_config(); return web_health(true); }
    if (argc == 2 && !strcmp(argv[1], "--web-save")) return web_save();
    if (argc == 2 && !strcmp(argv[1], "--backend")) {
        const auto backend = nativeprofile::cpu_backend();
        printf("cpu_backend=%s version=%s\n", backend.available ? "available" : "unavailable", backend.version.c_str());
        return backend.available ? 0 : 1;
    }
    if (argc != 2 && argc != 4) return 2;
    const auto text = !strcmp(argv[1],"--cache-summary")?cache_config():read_file(argv[1],1024*1024);
    const auto document = Json::parse(text, nullptr, false);
    if (!nativeprofile::valid_document(document)) { puts("config=invalid"); return 4; }
    const auto summary = config_summary(document);
    printf("config=valid enabled=%d profiles=%zu packages=%zu cpu_enabled=%d cpu_targets=%zu\n", summary["enabled"].get<bool>(),
        summary["profiles"].get<size_t>(), summary["packages"].get<size_t>(), summary["cpu_enabled"].get<bool>(), summary["cpu_targets"].get<size_t>());
    const auto backend = nativeprofile::cpu_backend();
    const bool cpu_condition = access((std::string(kModule) + "/disable").c_str(), F_OK) != 0 &&
        nativeprofile::auth::check(kModule, text).authorized && nativeprofile::valid_document(document) && document["enabled"].get<bool>() && cpu_files_valid(document) && backend.available;
    printf("cpu_condition=%s backend=%s\n", cpu_condition ? "met" : "blocked", backend.available ? backend.version.c_str() : "unavailable");
    puts("reload=each_new_process source=encrypted_local");
    if (argc == 4) {
        char *end = nullptr;
        const long user = strtol(argv[3], &end, 10);
        if (!end || end == argv[3] || *end || user < 0 || user > 21474) return 2;
        const auto profile = nativeprofile::select_profile(text, argv[2], user);
        printf("matched=%d profile=%s properties=%zu cpu=%s\n", profile.matched, profile.key.c_str(), profile.properties.size(),
            profile.cpu_file.empty() ? "off" : profile.cpu_file.c_str());
    }
    return 0;
}
