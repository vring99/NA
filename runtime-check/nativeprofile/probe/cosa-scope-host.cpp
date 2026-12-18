#include <cstdio>
#include <cstdlib>
#include <iostream>
#include "cosa_scope.hpp"

/** Exercise the production plan with a catalog or a read-only WebUI snapshot supplied on stdin. */
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    auto envelope = nlohmann::ordered_json::parse(std::cin, nullptr, false);
    if (!envelope.is_object() || !envelope.contains("config")) return 1;
    auto &config = envelope["config"];
    if (envelope.contains("property_removal_groups"))
        config["property_removal_groups"] = envelope["property_removal_groups"];
    if (!nativeprofile::valid_document(config)) return 1;
    puts(nativeprofile::cosa::needs_pause(config, std::atoi(argv[1])) ? "pause" : "restore");
    return 0;
}
