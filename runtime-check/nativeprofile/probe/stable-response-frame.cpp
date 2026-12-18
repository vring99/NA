#include "json.hpp"
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <new>
#include <mutex>
#include <string>
#include <thread>
#include <vector>
using Json = nlohmann::ordered_json;

namespace {
bool count_allocations = false;
size_t allocations = 0;
int checks = 0, failures = 0;
thread_local int transfers = 0, fail_transfer = 0;
thread_local std::string transferred;
}

/** Count real JSON/string allocations only inside the measured response-encoding call. */
void *operator new(size_t size) {
    if (count_allocations) ++allocations;
    if (void *memory = std::malloc(size ? size : 1)) return memory;
    throw std::bad_alloc();
}
/** Return fixture allocations to the same allocator used by its new override. */
void operator delete(void *memory) noexcept { std::free(memory); }
/** Support C++17 sized deallocation without changing accounting. */
void operator delete(void *memory, size_t) noexcept { std::free(memory); }

/** Capture the real framing helper's write calls and independently inject prefix or payload failures. */
bool bytes(int fd, void *data, size_t size, bool writing, int milliseconds) {
    ++transfers;
    if (fd != 73 || !writing || milliseconds != 500 || transfers == fail_transfer) return false;
    transferred.append(static_cast<const char *>(data), size);
    return true;
}

#include "stable-response-under-test.inc"

namespace {
/** Record all independent failure cases instead of stopping at the first malformed frame. */
void check(bool ok, const char *label) {
    ++checks;
    if (!ok) { ++failures; std::fprintf(stderr, "FAIL %s\n", label); }
}

/** Construct the installed producer's response independently of the candidate memo. */
Json reference(const StablePayloadKey &key, const std::string &installation, const Json &payload) {
    const Json wire{{"installation", installation}, {"payload", payload}};
    return Json{{"ok", true}, {"envelope", wire.dump()}, {"state_revision", key.state}};
}

/** Check both transmitted bytes and independently decoded frame size against the unchanged JSON producer. */
void frame_check(const Json &expected, std::string encoded) {
    transfers = fail_transfer = 0;
    transferred.clear();
    check(send_json_reference(73, expected, 500), "original JSON frame sends");
    const auto original = transferred;
    transfers = 0;
    transferred.clear();
    check(send_transaction_frame(73, encoded, 500) && transferred == original, "encoded frame matches exact original prefix and body");
    uint32_t length = 0;
    if (transferred.size() >= sizeof(length)) memcpy(&length, transferred.data(), sizeof(length));
    check(length == encoded.size() && transferred.size() == length + sizeof(length), "receiver sees the unchanged bounded size prefix");
}
}

/** Compare real producer seams, failed guards, encoding work and wire compatibility using public fixtures only. */
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    std::ifstream input(argv[1]);
    if (!input) return 3;
    Json config;
    input >> config;
    const Json large_payload{{"config", config}, {"cpu", Json::object()}};
    StablePayloadKey key{std::string(64, 'd'), "0.6.7-debug", std::string(64, 's')};
    StableResponseFrame frame;
    std::string installation(70000, 'I');
    for (const auto &text : {std::string("plain"), std::string("quoted\"\\\n"), std::string("a\0b", 3), std::string("中文")}) {
        Json payload{{"value", text}};
        for (unsigned index = 0; index < 4; ++index) {
            key.state = std::string(64, static_cast<char>('a' + index));
            const auto fresh = installation + text;
            const auto expected = reference(key, fresh, payload);
            auto encoded = frame.encode(key, fresh, payload);
            check(encoded == expected.dump(), "new generation preserves response bytes including escapes");
            check(frame.encode(key, fresh, payload) == encoded, "same verified data preserves identical output");
            frame_check(expected, encoded);
        }
    }
    const auto changed_installation = installation + "current-original";
    check(frame.encode(key, changed_installation, large_payload) == reference(key, changed_installation, large_payload).dump(),
          "freshly reread installation bytes invalidate old encoding even under the same generation");
    auto device = key;
    device.device.assign(64, 'e');
    check(frame.encode(device, installation, large_payload) == reference(device, installation, large_payload).dump(), "new device encoding matches its own data");
    device.build = "0.6.7-release";
    check(frame.encode(device, installation, large_payload) == reference(device, installation, large_payload).dump(), "new build encoding matches its own data");
    frame.clear();
    check(frame.encode(key, installation, large_payload) == reference(key, installation, large_payload).dump(), "write invalidation renders a new exact response");
    auto invalid = key;
    invalid.state.clear();
    check(frame.encode(invalid, installation, large_payload).empty(), "unknown generation cannot produce a success frame");

    StablePayloadCache cache;
    Json current{{"value", 1}}, payload;
    int loads = 0, fresh_reads = 0, guards = 0;
    bool readable = true, stable = true;
    std::string error, encoded;
    const auto read = [&](const StablePayloadKey &generation) {
#ifdef NA_RESPONSE_BASELINE
        Json wire;
        const bool ok = cache.read(generation,
            [&](Json &selected) { ++loads; selected = current; return readable; },
            [&](const Json &selected) { ++fresh_reads; return Json{{"installation", installation}, {"payload", selected}}; },
            [&](const std::string &state) { ++guards; return stable && state == generation.state; }, payload, wire, error);
        encoded = ok ? Json{{"ok", true}, {"envelope", wire.dump()}, {"state_revision", generation.state}}.dump() : std::string{};
        return ok;
#else
        const bool ok = cache.read(generation,
            [&](Json &selected) { ++loads; if (!readable) { error = "signature_invalid"; return false; } selected = current; return true; },
            [&](const Json &selected) { ++fresh_reads; return frame.encode(generation, installation, selected); },
            [&](const std::string &state) { ++guards; return stable && state == generation.state; }, payload, encoded, error);
        if (!ok) frame.clear();
        return ok;
#endif
    };
    for (unsigned index = 0; index < 8; ++index) {
        check(read(key), "guarded transaction succeeds");
        check(encoded == reference(key, installation, current).dump(), "guarded transaction returns the installed wire format");
    }
    check(loads == 1 && fresh_reads == 8 && guards == 8, "every data hit still rereads the original and checks current state");
    stable = false;
    check(!read(key) && encoded.empty() && payload.is_null(), "late state race publishes no response or payload");
    stable = true;
    current["value"] = 2;
    check(read(key) && loads == 2 && encoded == reference(key, installation, current).dump(), "raced data cannot survive into a later accepted request");
    auto next = key;
    next.state.assign(64, 'n');
    readable = false;
    check(!read(next) && encoded.empty() && payload.is_null(), "failed load does not return an encoded earlier success");
    readable = true;
    check(read(next) && encoded == reference(next, installation, current).dump(), "changed generation is independently loaded and encoded");
    cache.clear(); frame.clear();
    check(read(next) && loads == 5, "write invalidation reloads both data and encoding");

    std::string empty;
    transfers = fail_transfer = 0; transferred.clear();
    check(!send_transaction_frame(73, empty, 500) && transfers == 0, "empty response is rejected before transport");
    std::string oversized(kEnvelopeLimit + 4097, 'x');
    check(!send_transaction_frame(73, oversized, 500) && transfers == 0, "oversized response is rejected before transport");
    auto valid = reference(key, installation, large_payload).dump();
    for (int failed : {1, 2}) {
        transfers = 0; fail_transfer = failed; transferred.clear();
        check(!send_transaction_frame(73, valid, 500) && transfers == failed, "transport prefix and body failures remain failures");
    }
    fail_transfer = 0;
    frame.clear();
    const auto warm = frame.encode(key, installation, large_payload);
    allocations = 0; count_allocations = true;
    const auto hit = frame.encode(key, installation, large_payload);
    count_allocations = false;
    const auto hit_allocations = allocations;
    check(hit == warm && hit_allocations <= 2, "same-data hit avoids rebuilding JSON trees and escaped strings");
    StableSnapshotFrame companion;
    const auto envelope = Json{{"installation", installation}, {"payload", large_payload}}.dump();
    const auto expected_companion = Json{{"ok", true}, {"envelope", envelope}, {"device_hash", key.device}};
    check(companion.encode(envelope, key.device) == expected_companion.dump(), "companion preserves the exact original response schema");
    allocations = 0; count_allocations = true;
    const auto companion_hit = companion.encode(envelope, key.device);
    count_allocations = false;
    const auto companion_allocations = allocations;
    check(companion_hit == expected_companion.dump() && companion_allocations <= 2,
          "same verified companion bytes avoid repeat JSON escaping");
    check(companion.encode(envelope + " ", key.device) ==
          Json({{"ok", true}, {"envelope", envelope + " "}, {"device_hash", key.device}}).dump(),
          "a freshly verified different envelope never returns an old companion frame");
    check(companion.encode(envelope, device.device) ==
          Json({{"ok", true}, {"envelope", envelope}, {"device_hash", device.device}}).dump(),
          "a freshly verified different device never returns an old companion frame");
    check(companion.encode({}, key.device).empty() && companion.encode(envelope, {}).empty(),
          "incomplete companion inputs cannot produce an earlier success");
#if !defined(NA_RESPONSE_BASELINE) && !defined(_WIN32)
    transfers = fail_transfer = 0; transferred.clear();
    check(send_snapshot_response(73, envelope, key.device, 500), "production companion wrapper sends freshly selected data");
    const auto first_companion_frame = transferred;
    transfers = 0; transferred.clear();
    check(send_snapshot_response(73, envelope, key.device, 500) && transferred == first_companion_frame,
          "production companion wrapper preserves exact frame bytes on a hit");
    frame_check(expected_companion, companion_hit);
    std::vector<int> concurrent_failures(2, 0);
    std::vector<std::thread> workers;
    for (unsigned index = 0; index < 2; ++index) workers.emplace_back([&, index] {
        for (unsigned call = 0; call < 16; ++call) {
            const auto own_envelope = envelope + std::string(index * 16 + call + 1, ' ');
            const auto own_device = std::string(64, static_cast<char>('a' + index));
            const auto expected = Json{{"ok", true}, {"envelope", own_envelope}, {"device_hash", own_device}}.dump();
            transfers = fail_transfer = 0; transferred.clear();
            if (!send_snapshot_response(73, own_envelope, own_device, 500) ||
                transferred.size() != sizeof(uint32_t) + expected.size() ||
                transferred.substr(sizeof(uint32_t)) != expected) ++concurrent_failures[index];
        }
    });
    for (auto &worker : workers) worker.join();
    check(concurrent_failures[0] == 0 && concurrent_failures[1] == 0,
          "concurrent companion responses retain their own verified bytes outside the encoding lock");
#endif
    constexpr unsigned repeat = 1024;
    size_t consumed = 0;
    const auto start = std::chrono::steady_clock::now();
    for (unsigned index = 0; index < repeat; ++index) {
        const auto response = reference(key, installation, large_payload).dump();
        consumed += response.size() + static_cast<unsigned char>(response[(index * 9973) % response.size()]);
    }
    const auto middle = std::chrono::steady_clock::now();
    for (unsigned index = 0; index < repeat; ++index) {
        const auto response = frame.encode(key, installation, large_payload);
        consumed += response.size() + static_cast<unsigned char>(response[(index * 9973) % response.size()]);
    }
    const auto finish = std::chrono::steady_clock::now();
    const double old_us = std::chrono::duration<double, std::micro>(middle - start).count() / repeat;
    const double new_us = std::chrono::duration<double, std::micro>(finish - middle).count() / repeat;
    std::printf("response_frame checks=%d failures=%d hit_allocations=%zu frame_bytes=%zu reference_us=%.3f candidate_us=%.3f speedup=%.3f consumed=%zu\n",
                checks, failures, hit_allocations, valid.size(), old_us, new_us, old_us / new_us, consumed);
    return failures ? 1 : 0;
}
