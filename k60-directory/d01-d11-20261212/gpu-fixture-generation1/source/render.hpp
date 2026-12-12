#pragma once
#include <vulkan/vulkan.h>
#include <array>
#include <cstring>
#include <vector>

namespace vulkan_fixture {
struct PixelResult {
    const char *stage = "queue_selection";
    VkResult result = VK_ERROR_INITIALIZATION_FAILED;
    bool complete = false, unsupported_device_query_null = false, pending = false;
    std::array<unsigned char, 4> pixel{};
};

struct GraphicsObjects {
    VkDevice device = VK_NULL_HANDLE;
    VkImage image = VK_NULL_HANDLE;
    VkBuffer buffer = VK_NULL_HANDLE;
    VkDeviceMemory image_memory = VK_NULL_HANDLE, buffer_memory = VK_NULL_HANDLE;
    VkCommandPool pool = VK_NULL_HANDLE;
    VkFence fence = VK_NULL_HANDLE;
    bool pending = false;

    /** Release completed or unsubmitted work; timed-out GPU work is retained until the owned process exits. */
    ~GraphicsObjects() {
        if (!device || pending) return;
        if (fence) vkDestroyFence(device, fence, nullptr);
        if (pool) vkDestroyCommandPool(device, pool, nullptr);
        if (image) vkDestroyImage(device, image, nullptr);
        if (buffer) vkDestroyBuffer(device, buffer, nullptr);
        if (image_memory) vkFreeMemory(device, image_memory, nullptr);
        if (buffer_memory) vkFreeMemory(device, buffer_memory, nullptr);
        vkDestroyDevice(device, nullptr);
    }
};

/** Select only memory types genuinely supported by this device and the requested resource. */
inline int memory_type(const VkPhysicalDeviceMemoryProperties &properties, uint32_t bits,
                       VkMemoryPropertyFlags required) {
    for (uint32_t index = 0; index < properties.memoryTypeCount; ++index)
        if ((bits & (1u << index)) && (properties.memoryTypes[index].propertyFlags & required) == required)
            return static_cast<int>(index);
    return -1;
}

/** Perform an actual GPU clear/copy/readback without substituting the driver, queue, capabilities or pixels. */
inline PixelResult render(VkPhysicalDevice physical) {
    PixelResult output;
    GraphicsObjects objects;
    uint32_t count = 0;
    vkGetPhysicalDeviceQueueFamilyProperties(physical, &count, nullptr);
    if (!count || count > 128) return output;
    std::vector<VkQueueFamilyProperties> families(count);
    vkGetPhysicalDeviceQueueFamilyProperties(physical, &count, families.data());
    uint32_t family = count;
    for (uint32_t index = 0; index < count; ++index)
        if (families[index].queueCount && (families[index].queueFlags & VK_QUEUE_GRAPHICS_BIT)) { family = index; break; }
    if (family == count) return output;
    float priority = 1;
    VkDeviceQueueCreateInfo queue_info{};
    queue_info.sType = VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO;
    queue_info.queueFamilyIndex = family;
    queue_info.queueCount = 1;
    queue_info.pQueuePriorities = &priority;
    VkDeviceCreateInfo device_info{};
    device_info.sType = VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO;
    device_info.queueCreateInfoCount = 1;
    device_info.pQueueCreateInfos = &queue_info;
    output.stage = "create_device";
    output.result = vkCreateDevice(physical, &device_info, nullptr, &objects.device);
    if (output.result != VK_SUCCESS) return output;
    output.unsupported_device_query_null =
        vkGetDeviceProcAddr(objects.device, "vkGetPhysicalDeviceProperties") == nullptr &&
        vkGetDeviceProcAddr(objects.device, "vkNAInvalidMetadataCommand") == nullptr;
    VkQueue queue = VK_NULL_HANDLE;
    vkGetDeviceQueue(objects.device, family, 0, &queue);
    if (!queue) return output;
    VkPhysicalDeviceMemoryProperties memory{};
    vkGetPhysicalDeviceMemoryProperties(physical, &memory);

    VkImageCreateInfo image_info{};
    image_info.sType = VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO;
    image_info.imageType = VK_IMAGE_TYPE_2D;
    image_info.format = VK_FORMAT_R8G8B8A8_UNORM;
    image_info.extent = {1, 1, 1};
    image_info.mipLevels = image_info.arrayLayers = 1;
    image_info.samples = VK_SAMPLE_COUNT_1_BIT;
    image_info.tiling = VK_IMAGE_TILING_OPTIMAL;
    image_info.usage = VK_IMAGE_USAGE_TRANSFER_DST_BIT | VK_IMAGE_USAGE_TRANSFER_SRC_BIT;
    image_info.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
    image_info.initialLayout = VK_IMAGE_LAYOUT_UNDEFINED;
    output.stage = "create_image";
    output.result = vkCreateImage(objects.device, &image_info, nullptr, &objects.image);
    if (output.result != VK_SUCCESS) return output;
    VkMemoryRequirements image_requirements{};
    vkGetImageMemoryRequirements(objects.device, objects.image, &image_requirements);
    int image_type = memory_type(memory, image_requirements.memoryTypeBits, 0);
    if (image_type < 0) return output;
    VkMemoryAllocateInfo allocation{};
    allocation.sType = VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO;
    allocation.allocationSize = image_requirements.size;
    allocation.memoryTypeIndex = static_cast<uint32_t>(image_type);
    output.stage = "allocate_image";
    output.result = vkAllocateMemory(objects.device, &allocation, nullptr, &objects.image_memory);
    if (output.result != VK_SUCCESS) return output;
    output.result = vkBindImageMemory(objects.device, objects.image, objects.image_memory, 0);
    if (output.result != VK_SUCCESS) return output;

    VkBufferCreateInfo buffer_info{};
    buffer_info.sType = VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO;
    buffer_info.size = 4;
    buffer_info.usage = VK_BUFFER_USAGE_TRANSFER_DST_BIT;
    buffer_info.sharingMode = VK_SHARING_MODE_EXCLUSIVE;
    output.stage = "create_readback_buffer";
    output.result = vkCreateBuffer(objects.device, &buffer_info, nullptr, &objects.buffer);
    if (output.result != VK_SUCCESS) return output;
    VkMemoryRequirements buffer_requirements{};
    vkGetBufferMemoryRequirements(objects.device, objects.buffer, &buffer_requirements);
    int buffer_type = memory_type(memory, buffer_requirements.memoryTypeBits, VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT);
    if (buffer_type < 0) return output;
    allocation.allocationSize = buffer_requirements.size;
    allocation.memoryTypeIndex = static_cast<uint32_t>(buffer_type);
    output.stage = "allocate_readback_buffer";
    output.result = vkAllocateMemory(objects.device, &allocation, nullptr, &objects.buffer_memory);
    if (output.result != VK_SUCCESS) return output;
    output.result = vkBindBufferMemory(objects.device, objects.buffer, objects.buffer_memory, 0);
    if (output.result != VK_SUCCESS) return output;

    VkCommandPoolCreateInfo pool_info{};
    pool_info.sType = VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO;
    pool_info.queueFamilyIndex = family;
    output.stage = "create_command_pool";
    output.result = vkCreateCommandPool(objects.device, &pool_info, nullptr, &objects.pool);
    if (output.result != VK_SUCCESS) return output;
    VkCommandBufferAllocateInfo command_info{};
    command_info.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO;
    command_info.commandPool = objects.pool;
    command_info.level = VK_COMMAND_BUFFER_LEVEL_PRIMARY;
    command_info.commandBufferCount = 1;
    VkCommandBuffer command = VK_NULL_HANDLE;
    output.result = vkAllocateCommandBuffers(objects.device, &command_info, &command);
    if (output.result != VK_SUCCESS) return output;
    VkCommandBufferBeginInfo begin{};
    begin.sType = VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO;
    begin.flags = VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
    output.stage = "record_clear_copy";
    output.result = vkBeginCommandBuffer(command, &begin);
    if (output.result != VK_SUCCESS) return output;
    VkImageMemoryBarrier image_barrier{};
    image_barrier.sType = VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER;
    image_barrier.oldLayout = VK_IMAGE_LAYOUT_UNDEFINED;
    image_barrier.newLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL;
    image_barrier.srcQueueFamilyIndex = image_barrier.dstQueueFamilyIndex = VK_QUEUE_FAMILY_IGNORED;
    image_barrier.image = objects.image;
    image_barrier.subresourceRange = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 1, 0, 1};
    image_barrier.dstAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
    vkCmdPipelineBarrier(command, VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT,
                         0, 0, nullptr, 0, nullptr, 1, &image_barrier);
    VkClearColorValue color{{0.25f, 0.5f, 0.75f, 1.0f}};
    vkCmdClearColorImage(command, objects.image, VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
                        &color, 1, &image_barrier.subresourceRange);
    image_barrier.oldLayout = VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL;
    image_barrier.newLayout = VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;
    image_barrier.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
    image_barrier.dstAccessMask = VK_ACCESS_TRANSFER_READ_BIT;
    vkCmdPipelineBarrier(command, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_TRANSFER_BIT,
                         0, 0, nullptr, 0, nullptr, 1, &image_barrier);
    VkBufferImageCopy copy{};
    copy.imageSubresource = {VK_IMAGE_ASPECT_COLOR_BIT, 0, 0, 1};
    copy.imageExtent = {1, 1, 1};
    vkCmdCopyImageToBuffer(command, objects.image, VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL, objects.buffer, 1, &copy);
    VkMemoryBarrier host{};
    host.sType = VK_STRUCTURE_TYPE_MEMORY_BARRIER;
    host.srcAccessMask = VK_ACCESS_TRANSFER_WRITE_BIT;
    host.dstAccessMask = VK_ACCESS_HOST_READ_BIT;
    vkCmdPipelineBarrier(command, VK_PIPELINE_STAGE_TRANSFER_BIT, VK_PIPELINE_STAGE_HOST_BIT,
                         0, 1, &host, 0, nullptr, 0, nullptr);
    output.result = vkEndCommandBuffer(command);
    if (output.result != VK_SUCCESS) return output;
    VkFenceCreateInfo fence_info{};
    fence_info.sType = VK_STRUCTURE_TYPE_FENCE_CREATE_INFO;
    output.result = vkCreateFence(objects.device, &fence_info, nullptr, &objects.fence);
    if (output.result != VK_SUCCESS) return output;
    VkSubmitInfo submit{};
    submit.sType = VK_STRUCTURE_TYPE_SUBMIT_INFO;
    submit.commandBufferCount = 1;
    submit.pCommandBuffers = &command;
    output.stage = "submit_and_wait";
    output.result = vkQueueSubmit(queue, 1, &submit, objects.fence);
    if (output.result != VK_SUCCESS) return output;
    objects.pending = true;
    output.result = vkWaitForFences(objects.device, 1, &objects.fence, VK_TRUE, 5000000000ULL);
    if (output.result != VK_SUCCESS) { output.pending = true; return output; }
    objects.pending = false;
    void *mapped = nullptr;
    output.stage = "map_readback";
    output.result = vkMapMemory(objects.device, objects.buffer_memory, 0, VK_WHOLE_SIZE, 0, &mapped);
    if (output.result != VK_SUCCESS) return output;
    if (!(memory.memoryTypes[buffer_type].propertyFlags & VK_MEMORY_PROPERTY_HOST_COHERENT_BIT)) {
        VkMappedMemoryRange range{};
        range.sType = VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE;
        range.memory = objects.buffer_memory;
        range.offset = 0;
        range.size = VK_WHOLE_SIZE;
        output.result = vkInvalidateMappedMemoryRanges(objects.device, 1, &range);
    }
    if (output.result == VK_SUCCESS) std::memcpy(output.pixel.data(), mapped, output.pixel.size());
    vkUnmapMemory(objects.device, objects.buffer_memory);
    output.complete = output.result == VK_SUCCESS;
    output.stage = "complete";
    return output;
}
} // namespace vulkan_fixture
