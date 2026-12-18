#include "profile.hpp"
#include "runtime/property-edit-plan-cache.hpp"
#include <cstdio>
#include <sys/stat.h>
#include <unistd.h>

struct Edit { size_t offset; std::string key, value; bool remove = false; };
static unsigned lookups, serial_reads, context_reads, namespace_reads, builds, checks, failures;

/** Count real property-generation requests at the boundary of the production wrapper. */
static uint32_t property_serial() { ++serial_reads; return 10; }
/** Supply only the property-generation symbol; no Android property API runs on the host. */
static void *resolve_symbol(void *, const char *) { ++lookups; return reinterpret_cast<void *>(property_serial); }
/** Keep the namespace observation stable so an actual unchanged model plan can be reused. */
static int inspect_namespace(const char *, struct stat *output) { ++namespace_reads; output->st_ino = 123; return 0; }
/** Record whether the production wrapper requests property routing bytes. */
static std::string read_property_contexts() { ++context_reads; return "fixture contexts"; }
/** Return a distinctive plan so a skipped calculation cannot pass as a computed empty plan. */
static std::map<std::string, std::vector<Edit>> profile_edits(const nativeprofile::Profile &profile) {
    ++builds;
    return {{"fixture-area", {{16, profile.key, "fixture-value", false}}}};
}
#define RTLD_DEFAULT nullptr
#define dlsym resolve_symbol
#define stat(path, output) inspect_namespace(path, output)
#include "cpu-only-property-plan-under-test.inc"
#undef stat
#undef dlsym
#undef RTLD_DEFAULT

/** Keep each result independent and name the observed side effect that must remain absent. */
static void check(bool ok, const char *name) {
    ++checks; failures += !ok;
    std::printf("%s %s\n", ok ? "PASS" : "FAIL", name);
}

/** Measure all property-only observations, not only the final edit vector. */
static unsigned observations() { return lookups + serial_reads + context_reads + namespace_reads + builds; }

/** Exercise production selection and the actual runtime wrapper across CPU, model and removal requests. */
int main() {
    const auto document = nlohmann::ordered_json::parse(R"({"schema":1,"enabled":true,
      "profiles":{"local":{"label":"Local CPU","follow_device":true,"cpu":"fixture_cpu",
        "sys_enabled":true,"cpu_sysfs":{"cpu0/regs/identification/midr_el1":"test\n"}},
        "model":{"properties":{"ro.product.model":"Model"}}},
      "targets":[{"package":"com.example.local","profile":"local"},
        {"package":"com.example.model","profile":"model"}]})");
    const auto cpu = nativeprofile::select_profile_document(document, "com.example.local", 0);
    check(cpu.matched && !cpu.cpu_file.empty() && cpu.cpu_sysfs.size() == 1,
          "CPU-only selection retains CPU text and requested SYS data");
    bool reused = true;
    check(cached_profile_edits(cpu, &reused).empty() && !reused && observations() == 0,
          "CPU-only skips symbol lookup, serial, namespace, contexts and edit calculation");
    const auto model = nativeprofile::select_profile_document(document, "com.example.model", 0);
    const auto plan = cached_profile_edits(model);
    check(!plan.empty() && builds == 1 && lookups == 1 && context_reads != 0,
          "model requests retain the existing property calculation");
    const auto before = observations();
    check(cached_profile_edits(cpu).empty() && observations() == before,
          "CPU-only still skips all property work after the model cache is populated");
    reused = false;
    check(!cached_profile_edits(model, &reused).empty() && reused && builds == 1,
          "CPU-only requests do not evict or alter a model plan");
    auto removal = nativeprofile::Profile{};
    removal.matched = true; removal.key = "removal"; removal.remove_properties = {"ro.fixture"};
    check(!cached_profile_edits(removal).empty() && builds == 2,
          "removal-only property requests still calculate their required edits");
    const auto after = observations();
    check(cached_profile_edits(nativeprofile::Profile{}).empty() && observations() == after,
          "unmatched requests do not inspect properties");
    std::printf("cpu-only initialization checks=%u failures=%u\n", checks, failures);
    return failures ? 1 : 0;
}
