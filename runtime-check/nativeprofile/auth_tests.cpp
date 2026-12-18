#include <fstream>
#include <iostream>
#include "auth_protocol.hpp"

/** Fail a named local cryptography contract rather than accepting malformed signed data. */
void require_auth(bool condition, const char *name) {
    if (!condition) { std::cerr << "FAIL: " << name << '\n'; std::exit(1); }
}

/** Check PHP-Sodium signatures and standard digest vectors without network or boot receipts. */
int main(int argc, char **argv) {
    require_auth(argc == 2, "fixture argument");
    std::ifstream file(argv[1]); nlohmann::ordered_json fixture; file >> fixture;
    using namespace nativeprofile::auth;
    require_auth(device_hash("none_0123456789abcdef0123456789abcdef") ==
        device_hash("01234567-89ab-cdef-0123-456789abcdef_0123456789abcdef0123456789abcdef"), "normalized identity");
    require_auth(device_hash("none_bad").empty(), "invalid identity rejected");
    std::string key, error; Json claims;
    require_auth(unhex(fixture["public"],key), "public key encoding");
    require_auth(signed_claims(fixture["signed"].dump(),key,claims,error) &&
        string_claim(claims,"value","local signature test"), "PHP signature accepted");
    auto changed=fixture["signed"]; auto signature=changed["signature"].get<std::string>();
    signature[5]=signature[5]=='A'?'B':'A'; changed["signature"]=signature;
    require_auth(!signed_claims(changed.dump(),key,claims,error), "changed signature rejected");
    require_auth(!signed_claims("{\"ok\":true}",key,claims,error), "unsigned success rejected");
    require_auth(sha256("abc")=="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "SHA256 standard vector");
    require_auth(hmac_sha256(std::string(20,'\x0b'),"Hi There")=="b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", "HMAC standard vector");
    std::cout << "NativeProfile local signature and crypto contracts passed\n";
}
