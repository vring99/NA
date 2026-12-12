#pragma once
#include "profile.hpp"

namespace nativeprofile::vulkan_startup {
struct Result {
    int state = 0;
    int create_result = 0;
    int enumerate_result = 0;
    unsigned devices = 0;
};

/** Initialize only a selected leaf application's explicitly changed Vulkan selector, never an elevated or child-Zygote caller. */
inline bool requested(const Profile &profile, bool child_zygote, unsigned uid, unsigned euid,
                      const std::string &original) {
    if (!profile.matched || child_zygote || uid < 10000 || uid != euid || original.empty()) return false;
    for (const auto &entry : profile.properties)
        if (entry.first == "ro.hardware.vulkan") return entry.second != original;
    return false;
}
} // namespace nativeprofile::vulkan_startup

#ifdef __ANDROID__
#include <dlfcn.h>
#include <sys/system_properties.h>
#include <unistd.h>
#include <vulkan/vulkan.h>

namespace nativeprofile::vulkan_startup {
/** Use the normal loader with the real app's permissions before the worker is allowed to replace its property view. */
inline Result initialize(const Profile &profile, bool child_zygote) {
    Result result;
    char original[PROP_VALUE_MAX]{};
    __system_property_get("ro.hardware.vulkan", original);
    if (!requested(profile, child_zygote, getuid(), geteuid(), original)) return result;
    result.state = -1;
    void *library = dlopen("libvulkan.so", RTLD_NOW | RTLD_LOCAL);
    if (!library) return result;
    const auto create = reinterpret_cast<PFN_vkCreateInstance>(dlsym(library, "vkCreateInstance"));
    const auto enumerate = reinterpret_cast<PFN_vkEnumeratePhysicalDevices>(dlsym(library, "vkEnumeratePhysicalDevices"));
    const auto destroy = reinterpret_cast<PFN_vkDestroyInstance>(dlsym(library, "vkDestroyInstance"));
    result.state = -2;
    if (!create || !enumerate || !destroy) { dlclose(library); return result; }
    VkApplicationInfo application{};
    application.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
    application.pApplicationName = "NativeProfileStartup";
    application.apiVersion = VK_API_VERSION_1_0;
    VkInstanceCreateInfo info{};
    info.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
    info.pApplicationInfo = &application;
    VkInstance instance = VK_NULL_HANDLE;
    result.create_result = create(&info, nullptr, &instance);
    result.state = -3;
    if (result.create_result != VK_SUCCESS || instance == VK_NULL_HANDLE) { dlclose(library); return result; }
    uint32_t devices = 0;
    result.enumerate_result = enumerate(instance, &devices, nullptr);
    destroy(instance, nullptr);
    result.devices = devices;
    result.state = -4;
    if (result.enumerate_result != VK_SUCCESS || !devices) { dlclose(library); return result; }
    // Retain one ordinary linker reference so the platform HAL remains initialized after this module unloads.
    // No callbacks, artificial GPU values, new permissions or root-opened device descriptors are published.
    result.state = 1;
    return result;
}
} // namespace nativeprofile::vulkan_startup
#endif
