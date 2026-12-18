#include <cstdio>
#include <fstream>
#include "profile.hpp"

using Json = nlohmann::ordered_json;
#include "omk-resolver-under-test.inc"

/** Replay the packaged status resolver against a configuration file without Android services or device writes. */
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    std::ifstream input(argv[1]);
    const auto document = Json::parse(input, nullptr, false);
    if (!nativeprofile::valid_document(document)) return 1;
    std::string value, error;
    if (!resolve_omk_version(document, value, error)) return 1;
    printf("os_version=%s\n", value.c_str());
    return 0;
}
