#include <array>
#include <cstdio>
#include <cstring>
#include "../runtime/gpu-vulkan-redaction.hpp"

namespace {
unsigned checks = 0, failures = 0;

/** Count actual boundary assertions without treating unsupported live GPU setup as a policy pass. */
void check(bool passed, const char *name) {
    ++checks;
    if (!passed) { ++failures; std::printf("FAIL %s\n", name); }
}

/** Require that all bytes of a fixed-size identity field were withheld, including its old trailing bytes. */
template<class Value>
bool empty(const Value &value) {
    const auto bytes = reinterpret_cast<const unsigned char *>(&value);
    for (size_t index = 0; index < sizeof(value); ++index) if (bytes[index]) return false;
    return true;
}

/** Initialize recognizable reference identities and independent capability sentinels. */
VkPhysicalDeviceProperties reference() {
    VkPhysicalDeviceProperties value{};
    value.apiVersion = VK_MAKE_API_VERSION(0, 1, 1, 128);
    value.driverVersion = 2150002783u;
    value.vendorID = 20803;
    value.deviceID = 117637122;
    value.deviceType = VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU;
    std::memset(value.deviceName, 0xad, sizeof(value.deviceName));
    std::memcpy(value.deviceName, "Adreno (TM) 730", 15);
    std::memset(value.pipelineCacheUUID, 0xbc, sizeof(value.pipelineCacheUUID));
    value.limits.maxImageDimension2D = 16384;
    value.limits.maxComputeWorkGroupInvocations = 1024;
    value.limits.timestampPeriod = 52.0833f;
    value.sparseProperties.residencyStandard2DBlockShape = VK_TRUE;
    return value;
}

/** Model an unknown output extension whose entire payload and linkage must remain untouched. */
struct Unknown {
    VkStructureType sType = static_cast<VkStructureType>(0x7ffffffe);
    void *pNext = nullptr;
    std::array<unsigned long long, 4> payload{0x123456789abcdef0ULL, 2, 3, 0xfedcba9876543210ULL};
};
}

/** Exercise field completeness, version aliases, preservation, caller ownership and bounded chain handling. */
int main() {
    using namespace nativeprofile::gpu_redaction::vulkan_metadata;
    auto baseline = reference(), value = baseline;
    check(!properties(&value, false) && !std::memcmp(&value, &baseline, sizeof(value)),
          "disabled target retains the complete original property bytes");
    check(!properties(nullptr, true), "null policy output is left untouched");
    check(properties(&value, true), "enabled base property policy runs");
    check(!value.vendorID && !value.deviceID && !value.driverVersion, "all numeric identity fields withheld");
    check(empty(value.deviceName), "whole device name buffer withheld including trailing bytes");
    check(empty(value.pipelineCacheUUID), "whole pipeline cache identifier withheld");
    check(value.apiVersion == baseline.apiVersion && value.deviceType == baseline.deviceType,
          "actual API support and device class retained");
    check(!std::memcmp(&value.limits, &baseline.limits, sizeof(value.limits)) &&
          !std::memcmp(&value.sparseProperties, &baseline.sparseProperties, sizeof(value.sparseProperties)),
          "all limits and sparse capabilities retained");
    const auto first = value;
    properties(&value, true);
    check(!std::memcmp(&value, &first, sizeof(value)), "repeated identity withholding is stable");

    VkPhysicalDeviceIDProperties ids{};
    ids.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ID_PROPERTIES;
    std::memset(ids.deviceUUID, 0x11, sizeof(ids.deviceUUID));
    std::memset(ids.driverUUID, 0x22, sizeof(ids.driverUUID));
    std::memset(ids.deviceLUID, 0x33, sizeof(ids.deviceLUID));
    ids.deviceNodeMask = 0x55;
    ids.deviceLUIDValid = VK_TRUE;
    VkPhysicalDeviceDriverProperties driver_value{};
    driver_value.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DRIVER_PROPERTIES;
    driver_value.driverID = VK_DRIVER_ID_QUALCOMM_PROPRIETARY;
    std::memset(driver_value.driverName, 0x44, sizeof(driver_value.driverName));
    std::memset(driver_value.driverInfo, 0x66, sizeof(driver_value.driverInfo));
    driver_value.conformanceVersion = {1, 3, 1, 0};
    Unknown unknown;
    unknown.pNext = &ids;
    ids.pNext = &driver_value;
    VkPhysicalDeviceProperties2 combined{};
    combined.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2;
    combined.pNext = &unknown;
    combined.properties = baseline;
    const auto before_combined = combined;
    const auto before_unknown = unknown;
    const auto before_ids = ids;
    const auto before_driver = driver_value;
    check(!properties2(&combined, false) &&
          !std::memcmp(&combined, &before_combined, sizeof(combined)) &&
          !std::memcmp(&ids, &before_ids, sizeof(ids)) &&
          !std::memcmp(&driver_value, &before_driver, sizeof(driver_value)),
          "disabled properties2 leaves every linked output structure unchanged");
    check(properties2(&combined, true), "core and KHR-shaped properties2 chain processed");
    check(combined.sType == before_combined.sType && combined.pNext == before_combined.pNext &&
          ids.sType == before_ids.sType && ids.pNext == before_ids.pNext &&
          driver_value.sType == before_driver.sType && driver_value.pNext == before_driver.pNext,
          "all caller-owned structure tags and links retained");
    check(!std::memcmp(&unknown, &before_unknown, sizeof(unknown)), "unknown extension payload retained byte for byte");
    check(empty(ids.deviceUUID) && empty(ids.driverUUID) && empty(ids.deviceLUID) &&
          !ids.deviceNodeMask && ids.deviceLUIDValid == VK_FALSE, "complete ID extension group withheld");
    check(static_cast<unsigned>(driver_value.driverID) == 0 && empty(driver_value.driverName) &&
          empty(driver_value.driverInfo) && empty(driver_value.conformanceVersion),
          "complete driver name version and conformance group withheld");
    check(empty(combined.properties.deviceName) && combined.properties.limits.maxImageDimension2D == 16384,
          "base identity hidden while linked query preserves real image capabilities");

    VkPhysicalDeviceVulkan11Properties core11{};
    core11.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_1_PROPERTIES;
    std::memset(core11.deviceUUID, 0x77, sizeof(core11.deviceUUID));
    std::memset(core11.driverUUID, 0x88, sizeof(core11.driverUUID));
    std::memset(core11.deviceLUID, 0x99, sizeof(core11.deviceLUID));
    core11.deviceNodeMask = 3;
    core11.deviceLUIDValid = VK_TRUE;
    core11.subgroupSize = 64;
    core11.maxMultiviewViewCount = 6;
    VkPhysicalDeviceVulkan12Properties core12{};
    core12.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_PROPERTIES;
    core12.driverID = VK_DRIVER_ID_ARM_PROPRIETARY;
    std::memset(core12.driverName, 0xaa, sizeof(core12.driverName));
    std::memset(core12.driverInfo, 0xbb, sizeof(core12.driverInfo));
    core12.conformanceVersion = {1, 2, 3, 4};
    core12.denormBehaviorIndependence = VK_SHADER_FLOAT_CONTROLS_INDEPENDENCE_ALL;
    core12.maxTimelineSemaphoreValueDifference = 0x123456789abcdef0ULL;
    core11.pNext = &core12;
    combined.pNext = &core11;
    properties2(&combined, true);
    check(empty(core11.deviceUUID) && empty(core11.driverUUID) && empty(core11.deviceLUID) &&
          !core11.deviceNodeMask && !core11.deviceLUIDValid, "promoted Vulkan11 identity aliases withheld");
    check(core11.subgroupSize == 64 && core11.maxMultiviewViewCount == 6 && core11.pNext == &core12,
          "Vulkan11 subgroup multiview and chain values retained");
    check(!static_cast<unsigned>(core12.driverID) && empty(core12.driverName) &&
          empty(core12.driverInfo) && empty(core12.conformanceVersion), "promoted Vulkan12 driver aliases withheld");
    check(core12.denormBehaviorIndependence == VK_SHADER_FLOAT_CONTROLS_INDEPENDENCE_ALL &&
          core12.maxTimelineSemaphoreValueDifference == 0x123456789abcdef0ULL,
          "Vulkan12 float controls and timeline capabilities retained");

    Unknown cycle_a, cycle_b;
    cycle_a.pNext = &cycle_b;
    cycle_b.pNext = &cycle_a;
    const auto before_cycle_a = cycle_a, before_cycle_b = cycle_b;
    combined.pNext = &cycle_a;
    check(properties2(&combined, true) &&
          !std::memcmp(&cycle_a, &before_cycle_a, sizeof(cycle_a)) &&
          !std::memcmp(&cycle_b, &before_cycle_b, sizeof(cycle_b)), "malformed cyclic chain is bounded without rewriting it");
    check(!properties2(nullptr, true), "null extended output is untouched");
    std::printf("VULKAN_METADATA_POLICY checks=%u failures=%u live_GPU=false ART=false\n", checks, failures);
    return failures ? 1 : 0;
}
