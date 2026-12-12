#pragma once
#include <string>
#include <cstddef>

namespace nativeprofile {
/** Store selected release endpoint strings as encoded bytes; this is obfuscation, not a secret-key scheme. */
template <size_t Size> struct EncodedLiteral {
    unsigned char bytes[Size]{};
    constexpr EncodedLiteral(const char (&value)[Size]) {
        for (size_t index = 0; index < Size; ++index) bytes[index] = static_cast<unsigned char>(value[index]) ^ (0xa7U + index * 13U);
    }
    /** Decode through volatile reads so release LTO cannot retain a plain string literal. */
    std::string decode() const {
        std::string result(Size - 1, '\0');
        const volatile unsigned char *encoded = bytes;
        for (size_t index = 0; index < Size - 1; ++index) result[index] = encoded[index] ^ static_cast<unsigned char>(0xa7U + index * 13U);
        return result;
    }
};
} // namespace nativeprofile
