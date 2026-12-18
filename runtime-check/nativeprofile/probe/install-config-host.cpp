// Included after production auth/cache store sources by the Windows fixture builder.
namespace fs = std::filesystem;
using namespace nativeprofile::auth;
namespace cache = nativeprofile::cache;
static std::string current_boot = "01234567-89ab-cdef-0123-456789abcdef";
static std::string current_cpuid = "none_0123456789abcdef0123456789abcdef";
namespace nativeprofile::auth {
/** Replace hardware identity only; real binding and cryptography remain unchanged. */
Identity collect_identity() { return {current_cpuid, device_hash(current_cpuid)}; }
/** Simulate reboot without changing the host kernel. */
std::string boot_id() { return current_boot; }
/** Produce unique test salt/nonces; production uses kernel randomness. */
bool random_bytes(size_t size, std::string &bytes) {
    static unsigned nonce = 0; bytes.assign(size, size == 16 ? '\xaa' : '\x23');
    if (size == 24 || size == 32) bytes[0] = static_cast<char>(++nonce);
    return true;
}
}
namespace nativeprofile::cache {
/** Replace only IPC transport while applying real local file, binding and signature checks. */
bool get(const std::string &module, Snapshot &snapshot, std::string &error, bool allow_disabled) {
    if ((!allow_disabled && fs::exists(module + "/disable")) || fs::exists(module + "/remove") || !auth::verify_manifest(module, error)) return false;
    auth::Binding binding; std::string key; Json payload;
    if (!auth::load_binding(auth::collect_identity(), binding, key, error) || !load_payload(binding, key, payload, error)) return false;
    return verify(Json{{"installation", auth::read_regular(std::string(auth::kStateDirectory) + "/config.enc", kInstallLimit)}, {"payload", payload}}.dump(), auth::public_key(), binding, snapshot, error);
}
}
/** Stop at the first broken production contract. */
static void require_files(bool ok, const char *name) {
    if (!ok) { std::cerr << "FAIL: " << name << '\n'; std::exit(1); }
    std::cout << "PASS: " << name << '\n';
}
/** Write intentionally corrupted fixture bytes through the host filesystem. */
static void fixture_write(const std::string &path, const std::string &bytes) {
    std::ofstream file(path, std::ios::binary|std::ios::trunc); file << bytes;
}
/** Normalize shared source groups and test real config crypto, installs, device checks and legacy cleanup. */
int main(int argc, char **argv) {
    require_files(argc == 5, "fixture arguments");
    const std::string module = argv[1], path = std::string(kStateDirectory) + "/config.enc";
    const std::string edits = std::string(kStateDirectory) + "/overrides.enc", fixtures = argv[4];
    const std::string identity_path = std::string(kStateDirectory) + "/identity.json";
    const std::string key_path = std::string(kStateDirectory) + "/config.key";
    auto catalog = Json::parse(read_regular(argv[3], cache::kPayloadLimit));
    if (catalog.contains("property_removal_groups")) {
        catalog["config"]["property_removal_groups"] = catalog["property_removal_groups"];
        catalog.erase("property_removal_groups");
    }
    const auto source = read_regular(fixtures + "/install.enc", cache::kInstallLimit);
    const auto second = read_regular(fixtures + "/install-second.enc", cache::kInstallLimit);
    std::string error, key; Binding binding; Json loaded;
    require_files(verify_manifest(module, error) && initialize(module, error), "manifest and private install initialization");
    require_files(!fs::exists(identity_path), "initialization never persists a device identity file");
    require_files(load_binding(collect_identity(), binding, key, error), "fresh device binding");
    const auto original_key = key;
    require_files(initialize(module, error) && read_regular(key_path, 32) == original_key && !fs::exists(identity_path),
        "repeated initialization preserves only the random local key");
    require_files(!cache::load_payload(binding, key, loaded, error), "missing server config has no built-in fallback");
    require_files(cache::import_payload(binding, source, error), "PHP Sodium signed config imported by SO Monocypher");
    require_files(read_regular(path, cache::kInstallLimit) == source, "server ciphertext preserved byte-for-byte");
    require_files(cache::load_payload(binding, key, loaded, error) && loaded == catalog, "complete model/CPU/targets roundtrip");
    fixture_write(identity_path, "corrupt or copied device identity");
    require_files(check(module, catalog["config"].dump()).authorized && initialize(module, error),
        "obsolete identity contents have no role in authorization or initialization");
    require_files(cache::install(module) == 0 && !fs::exists(identity_path) && read_regular(path, cache::kInstallLimit) == source,
        "explicit install unlinks old identity without changing the signed config");
    require_files(!cache::decode_install(source, binding.device_hash, public_key(), std::string(32, 'x'), loaded, error), "wrong transport key rejected");
    require_files(!cache::import_payload(binding, read_regular(fixtures + "/install-bad-inner.enc", cache::kInstallLimit), error), "signed mismatched inner CPUID rejected");
    auto foreign = binding; foreign.device_hash = device_hash("none_ffffffffffffffffffffffffffffffff");
    require_files(!cache::import_payload(foreign, source, error), "copied signed config cannot bind another device");
    auto damaged = source; damaged[damaged.size() / 2] ^= 1;
    require_files(!cache::import_payload(binding, damaged, error) && read_regular(path, cache::kInstallLimit) == source, "bad signature preserves installed config");
    require_files(!cache::import_payload(binding, source.substr(0, source.size() / 2), error), "truncated envelope rejected");
    require_files(check(module, catalog["config"].dump()).authorized, "installed signed config works without network receipt");
    auto altered = catalog; altered["config"]["cpu_enabled"] = false;
    require_files(cache::store_payload(binding, key, altered, error) && cache::load_payload(binding, key, loaded, error) && loaded == altered, "WebUI encrypted save/read");
    require_files(!fs::exists(identity_path) && read_regular(edits, cache::kCacheLimit + 68).compare(0, 4, "NPO2") == 0,
        "new local edits use NPO2 without persisting an identity");
    require_files(read_regular(path, cache::kInstallLimit) == source, "edits never replace server signature");
    require_files(check(module, altered["config"].dump()).authorized && !check(module, catalog["config"].dump()).authorized, "stale snapshot rejected");
    const auto staged = std::string(kStateDirectory) + "/.install-config.enc";
    fixture_write(staged, source);
    fixture_write(path, "damaged");
    require_files(cache::install(module) == 0 && read_regular(path, cache::kInstallLimit) == source,
        "installer imports only from the private state directory");
    fs::remove(staged);
    const auto saved = read_regular(edits, cache::kCacheLimit + 68);
    require_files(!cache::load_payload(binding, std::string(32, 'x'), loaded, error), "wrong local edit key rejected");
    auto other_build = binding; other_build.build += "x";
    require_files(!cache::load_payload(other_build, key, loaded, error), "edits bound to the compiled build");
    require_files(!cache::load_payload(foreign, key, loaded, error), "edits cannot authorize copied config on another device");
    fixture_write(identity_path, "not-json");
    require_files(cache::install(module) == 0 && !fs::exists(identity_path) && read_regular(edits, cache::kCacheLimit + 68) == saved,
        "install preserves current-format edits while removing legacy identity");
    require_files(cache::store_payload(binding, key, altered, error) && read_regular(edits, cache::kCacheLimit + 68) != saved, "edits randomize salt/nonce");
    auto corrupted = read_regular(edits, cache::kCacheLimit + 68); corrupted.back() ^= 1; fixture_write(edits, corrupted);
    require_files(!cache::load_payload(binding, key, loaded, error), "tampered edits rejected");
    require_files(cache::install(module) == 0 && read_regular(edits, cache::kCacheLimit + 68) == corrupted &&
        !cache::load_payload(binding, key, loaded, error), "legacy cleanup never discards tampered NPO2 edits to bypass validation");
    require_files(cache::defaults(module, true, false) == 0 && cache::load_payload(binding, key, loaded, error) && loaded == altered,
        "explicit installation repairs corrupted local edits using verified server config");
    auto legacy = saved; legacy.replace(0, 4, "NPO1");
    fixture_write(edits, legacy); fixture_write(identity_path, "obsolete-install-record");
    require_files(!cache::load_payload(binding, key, loaded, error) && fs::exists(identity_path) &&
        read_regular(edits, cache::kCacheLimit + 68) == legacy, "runtime rejects legacy format without deleting state");
    fixture_write(staged, "invalid-server-envelope");
    require_files(cache::install(module) != 0 && fs::exists(identity_path) && read_regular(edits, cache::kCacheLimit + 68) == legacy,
        "failed server import leaves legacy state available for retry");
    fs::remove(staged);
    require_files(cache::install(module) == 0 && !fs::exists(identity_path) && !fs::exists(edits) &&
        read_regular(path, cache::kInstallLimit) == source && read_regular(key_path, 32) == original_key &&
        cache::load_payload(binding, key, loaded, error) && loaded == catalog,
        "explicit upgrade removes legacy identity and edits, retaining signed defaults and local key");
    require_files(cache::install(module) == 0 && !fs::exists(identity_path), "legacy cleanup is idempotent");
    fixture_write(edits, saved);
    const auto temp = std::string(kStateDirectory) + "/.np-write-" + std::to_string(getpid()) + "-config.enc";
    fs::create_directory(temp);
    require_files(!cache::import_payload(binding, second, error) && read_regular(path, cache::kInstallLimit) == source, "failed atomic import preserves config");
    fs::remove(temp);
    require_files(cache::import_payload(binding, second, error) && cache::load_payload(binding, key, loaded, error) && loaded == catalog, "new install replaces prior edits");
    current_boot = "ffffffff-ffff-ffff-ffff-ffffffffffff";
    require_files(check(module, catalog["config"].dump()).authorized, "installed config works offline after reboot");
    require_files(load_binding(collect_identity(), binding, key, error) && cache::load_payload(binding, key, loaded, error), "config survives reboot");
    require_files(!fs::exists(identity_path), "offline reboot does not recreate an identity file");
    current_boot = "01234567-89ab-cdef-0123-456789abcdef";
    current_cpuid = "none_ffffffffffffffffffffffffffffffff";
    fixture_write(identity_path, "copied-original-identity");
    require_files(initialize(module, error) && load_binding(collect_identity(), binding, key, error) &&
        !cache::load_payload(binding, key, loaded, error) && !check(module, catalog["config"].dump()).authorized,
        "copied config, key and old identity cannot authorize a different current CPUID");
    current_cpuid = "none_0123456789abcdef0123456789abcdef";
    require_files(load_binding(collect_identity(), binding, key, error), "original binding still usable");
    require_files(cache::install(module) == 0 && !fs::exists(identity_path) && cache::store_payload(binding, key, catalog, error),
        "original device can save encrypted edits after legacy cleanup");
    fs::remove(key_path);
    require_files(!load_binding(collect_identity(), binding, key, error) && !initialize(module, error) && !fs::exists(key_path) &&
        !check(module, catalog["config"].dump()).authorized, "missing key never regenerates over existing encrypted state");
    fixture_write(key_path, "damaged");
    require_files(!initialize(module, error) && !check(module, catalog["config"].dump()).authorized,
        "damaged local key is rejected without replacement");
    fixture_write(key_path, std::string(32, 'x'));
    require_files(!check(module, catalog["config"].dump()).authorized, "replaced local key cannot decrypt existing edits");
    fixture_write(key_path, original_key);
    require_files(check(module, catalog["config"].dump()).authorized && !fs::exists(identity_path),
        "restored correct key works without any identity file");
    fixture_write(module + "/disable", "1");
    require_files(!check(module, catalog["config"].dump()).authorized && check(module, catalog["config"].dump(), true, true).authorized, "disabled runtime blocks apps but permits settings");
    fs::remove(module + "/disable"); fixture_write(module + "/remove", "1");
    require_files(!check(module, catalog["config"].dump(), true, true).authorized, "removal blocks settings");
    fs::remove(module + "/remove"); fixture_write(module + "/.auth_boot.json", "{\"allow\":false}");
    require_files(check(module, catalog["config"].dump()).authorized, "obsolete boot receipt has no effect on local config");
    auto invalid = catalog; invalid["cpu"] = Json::object();
    require_files(!cache::store_payload(binding, key, invalid, error), "missing CPU rejected");
    fixture_write(module + "/service.sh", "bad");
    require_files(!check(module, catalog["config"].dump()).authorized, "modified signed program rejected");
}
