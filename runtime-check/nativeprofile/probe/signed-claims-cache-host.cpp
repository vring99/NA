#include "runtime/auth_protocol.hpp"
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <new>
#include <thread>
#if defined(__unix__)
#include <sys/wait.h>
#include <unistd.h>
#endif

thread_local bool count_allocations = false;
thread_local size_t allocations = 0;

/** Count real parser allocations independently in each caller, including concurrent callers. */
void *operator new(size_t size) {
    if (count_allocations) ++allocations;
    if (void *value = std::malloc(size ? size : 1)) return value;
    throw std::bad_alloc();
}
/** Release storage through the allocator used by the counted allocation hook. */
void operator delete(void *value) noexcept { std::free(value); }
/** Retain the compiler's sized deallocation contract. */
void operator delete(void *value, size_t) noexcept { std::free(value); }

namespace nativeprofile::auth {
#include "signed-claims-reference.hpp"
}
using namespace nativeprofile::auth;
std::atomic<unsigned> checks{0}, failures{0};

/** Retain each behavioral or allocation failure without suppressing subsequent cases. */
void check(bool condition, const char *name) {
    ++checks;
    if (!condition) { ++failures; std::fprintf(stderr, "FAIL %s\n", name); }
}

struct FixtureKey { uint8_t secret[64]{}, public_bytes[32]{}; std::string public_key; };

/** Generate deterministic test-only real Ed25519 keys; no installed keys or authorization state are used. */
FixtureKey key(unsigned byte) {
    FixtureKey result;
    uint8_t seed[32]; std::memset(seed, byte, sizeof(seed));
    crypto_ed25519_key_pair(result.secret, result.public_bytes, seed);
    result.public_key.assign(reinterpret_cast<char *>(result.public_bytes), sizeof(result.public_bytes));
    return result;
}

/** Sign the exact caller-supplied payload bytes, including malformed JSON used to verify rejection order. */
std::string receipt(const std::string &payload, const FixtureKey &signing) {
    uint8_t signature[64];
    crypto_ed25519_sign(signature, signing.secret, reinterpret_cast<const uint8_t *>(payload.data()), payload.size());
    return Json{{"ok", true}, {"payload", base64(payload)},
                {"signature", base64(std::string(reinterpret_cast<char *>(signature), sizeof(signature)))}}.dump();
}

/** Exercise the production function, with an explicit old-function control for the regression's red run. */
bool candidate(const std::string &wire, const std::string &public_key, Json &claims, std::string &error,
               size_t envelope_limit, size_t payload_limit) {
#ifdef NA_SIGNED_CLAIMS_REFERENCE_CONTROL
    return signed_claims_reference(wire, public_key, claims, error, envelope_limit, payload_limit);
#else
    return signed_claims(wire, public_key, claims, error, envelope_limit, payload_limit);
#endif
}

/** Compare the acceptance result, complete parsed output and exact failure code with the installed function. */
void compare(const std::string &wire, const std::string &public_key, size_t envelope_limit = 1048576,
             size_t payload_limit = 786432) {
    Json expected = {{"sentinel", "unchanged"}}, actual = expected;
    std::string old_error, new_error;
    const bool old_ok = signed_claims_reference(wire, public_key, expected, old_error, envelope_limit, payload_limit);
    const bool new_ok = candidate(wire, public_key, actual, new_error, envelope_limit, payload_limit);
    check(old_ok == new_ok && expected.type() == actual.type() && expected.dump() == actual.dump() && old_error == new_error,
          "reference result, claims and rejection order");
}

/** Reproduce repeated unchanged configuration parsing, then exercise changed keys, limits, values and concurrency. */
int main() {
    const auto first = key(7), second = key(11);
    const auto payload = Json{{"protocol", "fixture.install"}, {"device_hash", std::string(64, 'a')},
                              {"ciphertext", std::string(92000, 'x')}}.dump();
    const auto wire = receipt(payload, first);
    const auto other = receipt(Json{{"generation", 2}, {"ciphertext", std::string(91000, 'y')}}.dump(), second);
    for (const auto &input : {wire, other, std::string{}, std::string("{bad"), std::string("[]"),
            std::string("{\"payload\":1,\"signature\":\"AAAA\"}"), receipt("null", first), receipt("[1,2]", first),
            receipt("{bad", first), receipt("{}", first), receipt("{\"escaped\":\"\\u0000\"}", first)}) {
        compare(input, first.public_key); compare(input, second.public_key);
        compare(input, first.public_key, 90000, 65536);
        compare(input, first.public_key, input.size(), 786432);
        compare(input, first.public_key, input.empty() ? 0 : input.size() - 1, 786432);
    }
    for (size_t limit : {size_t(0), payload.size() - 1, payload.size(), payload.size() + 1})
        compare(wire, first.public_key, 1048576, limit);
    auto changed = Json::parse(wire);
    for (const auto &bad : {Json(false), Json(1), Json("true")}) {
        changed["ok"] = bad; compare(changed.dump(), first.public_key);
    }
    changed = Json::parse(wire);
    auto signature = changed["signature"].get<std::string>(); signature[5] = signature[5] == 'A' ? 'B' : 'A';
    changed["signature"] = signature; compare(changed.dump(), first.public_key);
    compare(wire, first.public_key); compare(wire, second.public_key); compare(wire, first.public_key);
    compare(wire, first.public_key.substr(1));
    for (unsigned index = 0; index != 12; ++index) {
        const auto generation = receipt(Json{{"generation", index}, {"bytes", std::string(index * 13, char('a' + index))}}.dump(), first);
        compare(generation, first.public_key); compare(wire, first.public_key); compare(other, second.public_key);
    }
    Json claims; std::string error;
    check(candidate(wire, first.public_key, claims, error, 1048576, 786432), "warm verified input");
    claims["ciphertext"] = "caller mutation";
    check(candidate(wire, first.public_key, claims, error, 1048576, 786432) && claims["ciphertext"] == std::string(92000, 'x'),
          "independent returned claims");
    std::thread threads[4];
    for (auto &thread : threads) thread = std::thread([&] {
        for (unsigned index = 0; index != 6; ++index) {
            compare(wire, first.public_key); compare(other, second.public_key); compare(wire, second.public_key);
        }
    });
    for (auto &thread : threads) thread.join();
    const auto wide_payload = Json{{"ciphertext", std::string(800000, 'w')}}.dump();
    const auto wide = receipt(wide_payload, first);
    compare(wide, first.public_key, 2 * 1048576, 1048576);
    compare(wide, first.public_key, 2 * 1048576, wide_payload.size() - 1);
    compare(wide, second.public_key, 2 * 1048576, 1048576);
#if defined(__unix__) && !defined(NA_SIGNED_CLAIMS_REFERENCE_CONTROL)
    SignedReceiptDataCache held;
    std::atomic<bool> locked{false}, release{false};
    std::thread holder([&] {
        held.with("held-generation", [](DecodedSignedReceipt &) { return true; }, [&](DecodedSignedReceipt &) {
            locked.store(true);
            while (!release.load()) std::this_thread::yield();
            return true;
        });
    });
    while (!locked.load()) std::this_thread::yield();
    const auto child = fork();
    if (!child) {
        alarm(3);
        unsigned decodes = 0, uses = 0;
        const bool ok = held.with("held-generation", [&](DecodedSignedReceipt &) { ++decodes; return true; },
            [&](DecodedSignedReceipt &) { ++uses; return true; });
        _exit(ok && decodes == 1 && uses == 1 ? 0 : 1);
    }
    release.store(true); holder.join();
    int status = 0;
    check(child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
          "inherited locked data cache uses independent decoding without waiting");
#endif
    signed_claims_reference(wire, first.public_key, claims, error, 1048576, 786432);
    candidate(wire, first.public_key, claims, error, 1048576, 786432);
    allocations = 0; count_allocations = true;
    for (unsigned index = 0; index != 12; ++index)
        signed_claims_reference(wire, first.public_key, claims, error, 1048576, 786432);
    count_allocations = false; const auto original_allocations = allocations;
    allocations = 0; count_allocations = true;
    for (unsigned index = 0; index != 12; ++index)
        candidate(wire, first.public_key, claims, error, 1048576, 786432);
    count_allocations = false; const auto candidate_allocations = allocations;
    check(candidate_allocations * 2 < original_allocations, "unchanged receipt avoids repeated decoding and parsing allocations");
    std::printf("signed_claims_cache checks=%u failures=%u original_allocations=%zu candidate_allocations=%zu\n",
                checks.load(), failures.load(), original_allocations, candidate_allocations);
    return failures ? 1 : 0;
}
