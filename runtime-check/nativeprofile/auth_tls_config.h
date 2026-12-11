#pragma once
// Local hashes only. No TLS, certificates, HTTP or network transport is compiled.
#define MBEDTLS_SHA256_C
// Query ARM64 SHA2 capabilities at runtime; unsupported devices retain the portable implementation.
#if defined(__ANDROID__) && defined(__aarch64__)
#define MBEDTLS_SHA256_USE_ARMV8_A_CRYPTO_IF_PRESENT
#endif
#define MBEDTLS_MD5_C
#define MBEDTLS_MD_C
#define MBEDTLS_PLATFORM_C
