#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <sys/auxv.h>
#include "mbedtls/sha256.h"
#include "mbedtls/md.h"

static unsigned capability_queries;
static int force_portable;
unsigned long __real_getauxval(unsigned long type);

/** Test-only capability seam; never linked into the module or configuration service. */
unsigned long __wrap_getauxval(unsigned long type) {
    if (type == AT_HWCAP) {
        ++capability_queries;
        if (force_portable) return 0;
    }
    return __real_getauxval(type);
}

/** Compare a real digest with an independently supplied published test vector. */
static int matches(const unsigned char *digest, const char *expected) {
    static const char digits[] = "0123456789abcdef";
    char hex[65];
    for (unsigned i = 0; i < 32; ++i) { hex[2*i] = digits[digest[i] >> 4]; hex[2*i+1] = digits[digest[i] & 15]; }
    hex[64] = 0;
    return strcmp(hex, expected) == 0;
}

/** Measure only hash work, excluding vector creation and console output. */
static uint64_t monotonic_ns(void) {
    struct timespec value;
    if (clock_gettime(CLOCK_MONOTONIC, &value)) return 0;
    return (uint64_t)value.tv_sec * 1000000000ULL + value.tv_nsec;
}

/** Exercise actual SHA/HMAC and optional hardware dispatch with a portable fallback process. */
int main(int argc, char **argv) {
    if (argc != 2 || (strcmp(argv[1], "auto") && strcmp(argv[1], "portable"))) return 64;
    force_portable = !strcmp(argv[1], "portable");
    unsigned char digest[32];
    int failures = 0;
    const struct { const char *text; const char *hash; } cases[] = {
        {"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
        {"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
        {"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"}
    };
    for (unsigned i = 0; i < sizeof(cases)/sizeof(cases[0]); ++i) {
        const int ok = !mbedtls_sha256((const unsigned char *)cases[i].text, strlen(cases[i].text), digest, 0) && matches(digest, cases[i].hash);
        printf("%s sha256_vector_%u\n", ok ? "PASS" : "FAIL", i);
        failures += !ok;
    }
    unsigned char key[20]; memset(key, 0x0b, sizeof(key));
    const int hmac_ok = !mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), key, sizeof(key),
        (const unsigned char *)"Hi There", 8, digest) && matches(digest, "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    printf("%s hmac_rfc4231\n", hmac_ok ? "PASS" : "FAIL"); failures += !hmac_ok;
    static unsigned char data[1000000]; memset(data, 'a', sizeof(data));
    uint64_t elapsed = 0;
    for (unsigned repeat = 0; repeat < 8; ++repeat) {
        const uint64_t start = monotonic_ns();
        const int rc = mbedtls_sha256(data, sizeof(data), digest, 0);
        const uint64_t end = monotonic_ns();
        if (!start || end < start || rc || !matches(digest, "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0")) ++failures;
        elapsed += end - start;
    }
#if defined(__aarch64__)
    // The production configuration must select optional acceleration through a capability check.
    const int dispatch_ok = capability_queries > 0;
    printf("%s runtime_capability_dispatch\n", dispatch_ok ? "PASS" : "FAIL"); failures += !dispatch_ok;
#endif
    printf("mode=%s hw_sha2=%d capability_queries=%u hash_us=%llu failures=%d\n", argv[1],
        (__real_getauxval(AT_HWCAP) & (1UL << 6)) != 0, capability_queries,
        (unsigned long long)(elapsed / 1000), failures);
    return failures ? 1 : 0;
}
