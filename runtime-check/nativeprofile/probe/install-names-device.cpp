#include "install_names.hpp"
#include <cstdio>
#include <cstdlib>
#include <sys/wait.h>

static int failures = 0;
static int checks = 0;

/** Report contract failures without printing installation mappings or touching installed modules. */
static void check(bool accepted, const char *label) {
    ++checks;
    if (!accepted) ++failures;
    printf("%s %s\n", accepted ? "PASS" : "FAIL", label);
}

/** Exercise real entropy and atomic file helpers inside a disposable root-owned directory. */
int main(int argc, char **argv) {
    using namespace nativeprofile;
    if (geteuid() != 0) { printf("setup_requires_root euid=%u\n", static_cast<unsigned>(geteuid())); return 2; }
    std::string template_path = std::string(argc > 1 ? argv[1] : "/data/local/tmp") + "/np-install-names-XXXXXX";
    char *temporary = template_path.data();
    if (!mkdtemp(temporary)) { perror("test_directory"); return 2; }
    const std::string root = temporary;
    const auto first = root + "/first", second = root + "/second";
    mkdir(first.c_str(), 0700);
    mkdir(second.c_str(), 0700);
    const auto record = first + "/" + install_names::kFilename;
    const auto other_record = second + "/" + install_names::kFilename;
    std::string error;
    const std::string key(32, 'k');
    install_names::Names names, other;
    check(install_names::ensure(first, key, error), "create_with_production_entropy_and_atomic_write");
    if (!failures) {
        check(install_names::load_with_key(first, key, names, error), "read_complete_role_mapping");
        auto original = auth::read_regular(record, 8192);
        check(install_names::ensure(first, key, error) && auth::read_regular(record, 8192) == original,
              "retry_preserves_exact_installation_mapping");
        check(install_names::ensure(second, key, error) && install_names::load_with_key(second, key, other, error) &&
              names.install_id != other.install_id && names.values != other.values,
              "separate_installations_receive_different_mappings");
        std::set<std::string> all_names;
        for (unsigned upgrade = 0; upgrade < 16; ++upgrade) {
            const auto old_id = names.install_id;
            const auto old_values = names.values;
            check(install_names::ensure(first, key, error, true) &&
                  install_names::load_with_key(first, key, names, error) && names.install_id != old_id &&
                  names.values != old_values && all_names.insert(names.install_id).second,
                  "every_in_place_upgrade_rotates_the_mapping");
            for (const auto &name : names.values)
                check(all_names.insert(name).second, "names_remain_unique_across_installations");
        }
        original = auth::read_regular(record, 8192);
        check(!install_names::load_with_key(first, std::string(32, 'q'), other, error),
              "different_configuration_key_cannot_authenticate_mapping");
        struct stat info{};
        check(!lstat(record.c_str(), &info) && info.st_uid == 0 && (info.st_mode & 0777) == 0600,
              "mapping_is_root_owned_and_private");

        const auto document = auth::Json::parse(original);
        const auto unchanged = install_names::serialize(names);
        for (const auto &bad : {"../outside", "/proc/name", "a;reboot", "ABCDEF234567", "short"}) {
            auto invalid = document;
            invalid["names"]["module_file_view"] = bad;
            check(!install_names::parse(invalid.dump(), names) && install_names::serialize(names) == unchanged,
                  "reject_invalid_basename_without_partial_output");
        }
        auto invalid = document;
        invalid["names"]["device_file_view"] = invalid["names"]["module_file_view"];
        check(!install_names::parse(invalid.dump(), names), "reject_duplicate_role_names");
        invalid = document;
        invalid["names"].erase("module_susfs");
        check(!install_names::parse(invalid.dump(), names), "reject_missing_role");
        invalid = document;
        invalid["names"]["unexpected"] = "abcdefghijkl";
        check(!install_names::parse(invalid.dump(), names), "reject_unrecognized_role");
        invalid = document;
        invalid["protocol"] = "nativeprofile.install-names.v999";
        check(!install_names::parse(invalid.dump(), names), "reject_unknown_protocol");
        invalid = document;
        invalid["names"]["cpu_control"] = 42;
        check(!install_names::parse(invalid.dump(), names), "reject_wrong_field_type");
        check(!install_names::parse("{", names) && !install_names::parse(std::string(8193, ' '), names),
              "reject_truncated_and_oversized_records");

        chmod(record.c_str(), 0644);
        check(!install_names::ensure(first, key, error) && auth::read_regular(record, 8192) == original,
              "refuse_exposed_record_without_rotating_names");
        chmod(record.c_str(), 0600);
        auth::atomic_write(first, install_names::kFilename, "broken");
        check(!install_names::ensure(first, key, error) && auth::read_regular(record, 8192) == "broken",
              "corrupt_record_is_not_silently_replaced");
        unlink(record.c_str());
        symlink(other_record.c_str(), record.c_str());
        const auto other_before = auth::read_regular(other_record, 8192);
        check(!install_names::ensure(first, key, error) && auth::read_regular(other_record, 8192) == other_before,
              "symlink_record_cannot_redirect_writes");
        unlink(record.c_str());
        const auto alias = root + "/alias";
        symlink(second.c_str(), alias.c_str());
        check(!install_names::ensure(alias, key, error), "reject_symlink_module_directory");
        unlink(alias.c_str());
        chmod(first.c_str(), 0777);
        check(!install_names::ensure(first, key, error), "reject_writable_module_directory");
        chmod(first.c_str(), 0700);

        const auto child = fork();
        if (!child) {
            if (setgid(2000) || setuid(2000)) _exit(2);
            std::string denied;
            _exit(install_names::ensure(first, key, denied) ? 1 : 0);
        }
        int status = 0;
        check(child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status),
              "unprivileged_caller_cannot_initialize_state");
    }
    unlink(record.c_str());
    unlink(other_record.c_str());
    rmdir(first.c_str());
    rmdir(second.c_str());
    check(!rmdir(root.c_str()), "remove_only_test_owned_state");
    printf("checks=%d failures=%d\n", checks, failures);
    return failures ? 1 : 0;
}
