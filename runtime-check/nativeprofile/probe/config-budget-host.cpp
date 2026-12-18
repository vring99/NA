#include "cache.hpp"
#include <fstream>
#include <iostream>

/** Verify retained-profile configurations above 64 KiB fit the new bound while larger valid documents stay rejected. */
int main(int argc, char **argv) {
    if (argc!=2) return 2;
    std::ifstream stream(argv[1]); nlohmann::ordered_json payload; stream>>payload;
    if (payload.contains("property_removal_groups")) {
        payload["config"]["property_removal_groups"]=payload["property_removal_groups"];
        payload.erase("property_removal_groups");
    }
    unsigned failures=0;
    const auto check=[&](bool ok,const char *message) {
        std::cout<<(ok?"PASS ":"FAIL ")<<message<<'\n';
        if (!ok) ++failures;
    };
    check(nativeprofile::cache::valid_payload(payload),"original catalog remains valid");
    const auto sample=payload["config"]["profiles"]["vivo_v2564a_iqoo15t_kirin9000s_android17"];
    unsigned index=0;
    while (payload["config"].dump().size()<=65536)
        payload["config"]["profiles"]["budget_"+std::to_string(index++)]=sample;
    check(payload["config"].dump().size()<=98304 &&
          nativeprofile::valid_document(payload["config"]) && nativeprofile::cache::valid_payload(payload),
          "semantically valid configuration above 64 KiB is accepted within 96 KiB");
    while (payload["config"].dump().size()<=98304)
        payload["config"]["profiles"]["budget_"+std::to_string(index++)]=sample;
    check(nativeprofile::valid_document(payload["config"]) && !nativeprofile::cache::valid_payload(payload),
          "semantically valid configuration above 96 KiB is rejected");
    std::cout<<"configuration budget failures="<<failures<<'\n';
    return failures?1:0;
}
