#pragma once
#include <array>
#include <atomic>
#include <cstddef>
#include <cstring>

namespace nativeprofile::gpu_redaction::strings {
inline constexpr unsigned char blank[] = "";
struct VersionSlot {
    std::atomic<unsigned char> state{0};
    std::array<unsigned char, 64> value{};
};
inline std::array<VersionSlot, 128> versions{};

/** Retain a process-lifetime API version without allocation, blocking, or pointers into caller buffers.
 *  Published slots are immutable; a fork can skip an interrupted writer without waiting for another thread. */
inline const unsigned char *retain(const unsigned char *value, std::size_t bytes) {
    for (auto &slot : versions) {
        auto state = slot.state.load(std::memory_order_acquire);
        if (state == 2 && !std::memcmp(slot.value.data(), value, bytes + 1)) return slot.value.data();
        if (state == 0 && slot.state.compare_exchange_strong(state, 1, std::memory_order_acq_rel)) {
            std::memcpy(slot.value.data(), value, bytes + 1);
            slot.state.store(2, std::memory_order_release);
            return slot.value.data();
        }
    }
    return blank;
}

/** Keep the genuine standard version prefix and numeric token; omit only trailing driver information.
 *  Malformed or oversized provider strings remain unavailable rather than acquiring a fabricated version. */
inline const unsigned char *api_version(const unsigned char *value, bool shader) {
    if (!value) return nullptr;
    const auto *text = reinterpret_cast<const char *>(value);
    std::size_t offset = 0;
    if (shader && !std::strncmp(text, "OpenGL ES GLSL ES ", 18)) offset = 18;
    else if (!shader && !std::strncmp(text, "OpenGL ES ", 10)) offset = 10;
    else if (!shader && (!std::strncmp(text, "OpenGL ES-CM ", 13) || !std::strncmp(text, "OpenGL ES-CL ", 13))) offset = 13;
    else if (text[0] < '0' || text[0] > '9') return blank;
    std::size_t cursor = offset;
    unsigned components = 0;
    do {
        const auto start = cursor;
        while (cursor < 63 && text[cursor] >= '0' && text[cursor] <= '9') ++cursor;
        if (cursor == start || cursor == 63) return blank;
        ++components;
        if (text[cursor] != '.') break;
        if (components == 3) return blank;
        ++cursor;
    } while (true);
    if (components < 2 || (text[cursor] && text[cursor] != ' ')) return blank;
    if (!text[cursor]) return value;
    std::array<unsigned char, 64> public_value{};
    std::memcpy(public_value.data(), value, cursor);
    return retain(public_value.data(), cursor);
}
}
