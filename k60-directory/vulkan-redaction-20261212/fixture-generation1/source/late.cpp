#include <vulkan/vulkan.h>

/** Query through this separately loaded consumer's actual Vulkan imports without including any redaction implementation. */
extern "C" __attribute__((visibility("default")))
void na_vulkan_late_properties(VkPhysicalDevice device, VkPhysicalDeviceProperties *first,
                               VkPhysicalDeviceProperties2 *second) {
    vkGetPhysicalDeviceProperties(device, first);
    vkGetPhysicalDeviceProperties2(device, second);
}
