// Exercise the actual private-area writer, including no-op serial and byte preservation.
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include "property_area.hpp"

constexpr size_t PROP_VALUE_MAX = 92;
struct Edit { size_t offset; std::string key, value; bool remove = false; };
#include "property-write-under-test.inc"

namespace {
int checks, failures;
/** Report observable byte/serial behavior without altering the writer under test. */
void check(bool value, const char *name) {
    ++checks; failures += !value; std::printf("%s %s\n", value ? "PASS" : "FAIL", name);
}
/** Build an independently addressed record with recognizable padding and an explicit source serial. */
std::string record(const std::string &key, const std::string &value, uint32_t updates = 0) {
    std::string bytes(256, '\x5a');
    const uint32_t serial = (static_cast<uint32_t>(value.size()) << 24) | updates;
    std::memcpy(bytes.data(), &serial, sizeof(serial));
    std::memcpy(bytes.data() + 4, value.c_str(), value.size() + 1);
    std::memcpy(bytes.data() + 96, key.c_str(), key.size() + 1);
    return bytes;
}
/** Read only the serial field from independently initialized fixture bytes. */
uint32_t serial(const std::string &bytes) {
    uint32_t value; std::memcpy(&value, bytes.data(), sizeof(value)); return value;
}
}

/** Preserve unchanged sources, including prior update history, while retaining true writes and validation. */
int main() {
    for (const auto &item : {std::pair{"ro.build.type", "user"}, std::pair{"ro.build.tags", "release-keys"}}) {
        for (const uint32_t updates : {0U, 2U}) {
            auto bytes = record(item.first, item.second, updates);
            const auto before = bytes;
            check(write_property(bytes.data(), bytes.size(), {0, item.first, item.second}), "unchanged_value_is_successful");
            check(bytes == before, "unchanged_value_preserves_all_bytes_and_prior_serial");
        }
    }
    auto changed = record("ro.build.type", "userdebug");
    check(write_property(changed.data(), changed.size(), {0, "ro.build.type", "user"}) &&
          std::string(changed.data() + 4) == "user" && serial(changed) == 0x04000002U,
          "changed_value_still_writes_and_advances_serial");
    const auto once = changed;
    check(write_property(changed.data(), changed.size(), {0, "ro.build.type", "user"}) && changed == once,
          "repeated_same_value_does_not_advance_serial_again");
    auto dirty = record("ro.build.type", "user", 1);
    const auto dirty_before = dirty;
    check(!write_property(dirty.data(), dirty.size(), {0, "ro.build.type", "user"}) && dirty == dirty_before,
          "dirty_source_still_rejected_without_writes");
    auto mismatch = record("ro.build.type", "user");
    const auto mismatch_before = mismatch;
    check(!write_property(mismatch.data(), mismatch.size(), {0, "ro.build.tags", "user"}) && mismatch == mismatch_before,
          "wrong_key_still_rejected_without_writes");
    check(!write_property(mismatch.data(), 96, {0, "ro.build.type", "user"}) && mismatch == mismatch_before,
          "truncated_record_still_rejected_without_writes");
    std::printf("RESULT checks=%d failures=%d\n", checks, failures);
    return failures ? 1 : 0;
}
