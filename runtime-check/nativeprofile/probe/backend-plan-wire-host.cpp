#include <cstdio>
#include <iostream>
#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif
#include "backend_plan.hpp"

/** Run the production selector and wire serializer; Windows stdout uses Android's literal LF bytes. */
int main() {
#ifdef _WIN32
    _setmode(_fileno(stdout), _O_BINARY);
#endif
    const auto document = nlohmann::ordered_json::parse(std::cin, nullptr, false);
    nativeprofile::BackendPlan plan;
    if (!nativeprofile::backend_plan(document, plan)) return 2;
    return std::fputs(nativeprofile::backend_plan_wire(plan).c_str(), stdout) == EOF ? 3 : 0;
}
