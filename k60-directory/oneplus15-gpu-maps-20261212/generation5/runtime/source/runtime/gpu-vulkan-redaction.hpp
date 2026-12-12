#pragma once
#include <vulkan/vulkan_core.h>
#include <array>
#include <cstring>

namespace nativeprofile::gpu_redaction::vulkan_metadata {

/** Withhold complete identity fields while retaining the genuine API version, device type and capabilities. */
inline bool properties(VkPhysicalDeviceProperties *value, bool enabled) {
    if (!enabled || !value) return false;
    value->vendorID = 0;
    value->deviceID = 0;
    value->driverVersion = 0;
    std::memset(value->deviceName, 0, sizeof(value->deviceName));
    std::memset(value->pipelineCacheUUID, 0, sizeof(value->pipelineCacheUUID));
    return true;
}

/** Clear the complete UUID/LUID group shared by core 1.1 and ID-properties structures. */
template<class Properties>
inline void identifiers(Properties &value) {
    std::memset(value.deviceUUID, 0, sizeof(value.deviceUUID));
    std::memset(value.driverUUID, 0, sizeof(value.driverUUID));
    std::memset(value.deviceLUID, 0, sizeof(value.deviceLUID));
    value.deviceNodeMask = 0;
    value.deviceLUIDValid = VK_FALSE;
}

/** Clear the whole driver identity/version group shared by core 1.2 and driver-properties structures. */
template<class Properties>
inline void driver(Properties &value) {
    value.driverID = static_cast<VkDriverId>(0);
    std::memset(value.driverName, 0, sizeof(value.driverName));
    std::memset(value.driverInfo, 0, sizeof(value.driverInfo));
    value.conformanceVersion = {};
}

/** Redact known identity structures after the real provider; preserve every sType, pNext and capability field. */
inline bool properties2(VkPhysicalDeviceProperties2 *value, bool enabled) {
    if (!enabled || !value) return false;
    properties(&value->properties, true);
    std::array<VkBaseOutStructure *, 128> visited{};
    size_t count = 0;
    auto node = static_cast<VkBaseOutStructure *>(value->pNext);
    while (node && count < visited.size()) {
        for (size_t index = 0; index < count; ++index) if (visited[index] == node) return true;
        visited[count++] = node;
        switch (node->sType) {
        case VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ID_PROPERTIES:
            identifiers(*reinterpret_cast<VkPhysicalDeviceIDProperties *>(node));
            break;
        case VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DRIVER_PROPERTIES:
            driver(*reinterpret_cast<VkPhysicalDeviceDriverProperties *>(node));
            break;
        case VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_1_PROPERTIES:
            identifiers(*reinterpret_cast<VkPhysicalDeviceVulkan11Properties *>(node));
            break;
        case VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_VULKAN_1_2_PROPERTIES:
            driver(*reinterpret_cast<VkPhysicalDeviceVulkan12Properties *>(node));
            break;
        default:
            break;
        }
        node = node->pNext;
    }
    return true;
}

} // namespace nativeprofile::gpu_redaction::vulkan_metadata
