#include <jni.h>
#include <vulkan/vulkan.h>
#include <EGL/egl.h>
#include <GLES2/gl2.h>
#include <unistd.h>
#include <fcntl.h>
#include <dlfcn.h>
#include <array>
#include <cstring>
#include <string>
#include <vector>
#include <utility>
#include "render.hpp"

namespace {
/** Quote actual observed strings, retaining nulls and control bytes rather than editing identity text. */
std::string quote(const std::string &value) {
    static const char digits[] = "0123456789abcdef";
    std::string result = "\"";
    for (unsigned char byte : value) {
        if (byte == '"' || byte == '\\') { result += '\\'; result += byte; }
        else if (byte < 32) { result += "\\u00"; result += digits[byte >> 4]; result += digits[byte & 15]; }
        else result += byte;
    }
    return result + '"';
}

/** Encode the provider's complete fixed-size identity bytes without interpreting an all-zero result as a success. */
template<size_t Size>
std::string hex(const uint8_t (&value)[Size]) {
    static const char digits[] = "0123456789abcdef";
    std::string result;
    for (auto byte : value) { result += digits[byte >> 4]; result += digits[byte & 15]; }
    return result;
}

/** Copy bounded API strings exactly, including an empty string returned by the genuine query path. */
template<size_t Size>
std::string text(const char (&value)[Size]) {
    return std::string(value, strnlen(value, Size));
}

/** Report actual base properties and selected capabilities; no expected metadata values are supplied to queries. */
std::string properties_json(const VkPhysicalDeviceProperties &value) {
    return "{\"state\":\"ok\",\"device_name\":" + quote(text(value.deviceName)) +
        ",\"vendor_id\":" + std::to_string(value.vendorID) + ",\"device_id\":" + std::to_string(value.deviceID) +
        ",\"driver_version\":" + std::to_string(value.driverVersion) +
        ",\"pipeline_cache_uuid\":" + quote(hex(value.pipelineCacheUUID)) +
        ",\"api_version\":" + std::to_string(value.apiVersion) +
        ",\"device_type\":" + std::to_string(value.deviceType) +
        ",\"limits\":{\"max_image_2d\":" + std::to_string(value.limits.maxImageDimension2D) +
        ",\"max_compute_invocations\":" + std::to_string(value.limits.maxComputeWorkGroupInvocations) +
        ",\"max_push_constants\":" + std::to_string(value.limits.maxPushConstantsSize) +
        ",\"max_descriptor_sets\":" + std::to_string(value.limits.maxBoundDescriptorSets) +
        ",\"noncoherent_atom\":" + std::to_string(value.limits.nonCoherentAtomSize) +
        ",\"timestamp_period\":" + std::to_string(value.limits.timestampPeriod) + "}}";
}

/** Read only supported properties2 groups and preserve their actual type/linkage checks independently. */
std::string extended_json(VkPhysicalDevice device, PFN_vkGetPhysicalDeviceProperties2 query,
                          bool ids_supported, bool driver_supported) {
    if (!query) return "{\"state\":\"unsupported\"}";
    VkPhysicalDeviceProperties2 value{};
    value.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2;
    VkPhysicalDeviceSubgroupProperties subgroup{};
    subgroup.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SUBGROUP_PROPERTIES;
    VkPhysicalDeviceIDProperties ids{};
    ids.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_ID_PROPERTIES;
    VkPhysicalDeviceDriverProperties driver{};
    driver.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_DRIVER_PROPERTIES;
    if (ids_supported) {
        value.pNext = &subgroup;
        subgroup.pNext = &ids;
        ids.pNext = driver_supported ? &driver : nullptr;
    } else if (driver_supported) value.pNext = &driver;
    query(device, &value);
    const bool links = value.sType == VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2 &&
        value.pNext == (ids_supported ? static_cast<void *>(&subgroup) :
                       driver_supported ? static_cast<void *>(&driver) : nullptr) &&
        subgroup.pNext == (ids_supported ? static_cast<void *>(&ids) : nullptr) &&
        ids.pNext == (ids_supported && driver_supported ? static_cast<void *>(&driver) : nullptr);
    std::string result = "{\"state\":\"ok\",\"base\":" + properties_json(value.properties) +
        ",\"caller_chain_preserved\":" + (links ? "true" : "false");
    if (ids_supported) {
        result += ",\"id\":{\"state\":\"ok\",\"device_uuid\":" + quote(hex(ids.deviceUUID)) +
            ",\"driver_uuid\":" + quote(hex(ids.driverUUID)) + ",\"device_luid\":" + quote(hex(ids.deviceLUID)) +
            ",\"device_node_mask\":" + std::to_string(ids.deviceNodeMask) +
            ",\"device_luid_valid\":" + (ids.deviceLUIDValid ? "true" : "false") + "}";
        result += ",\"subgroup\":{\"size\":" + std::to_string(subgroup.subgroupSize) +
            ",\"stages\":" + std::to_string(subgroup.supportedStages) +
            ",\"operations\":" + std::to_string(subgroup.supportedOperations) + "}";
    } else result += ",\"id\":{\"state\":\"unsupported\"}";
    if (driver_supported) {
        result += ",\"driver\":{\"state\":\"ok\",\"id\":" + std::to_string(driver.driverID) +
            ",\"name\":" + quote(text(driver.driverName)) + ",\"info\":" + quote(text(driver.driverInfo)) +
            ",\"conformance\":[" + std::to_string(driver.conformanceVersion.major) + "," +
            std::to_string(driver.conformanceVersion.minor) + "," + std::to_string(driver.conformanceVersion.subminor) +
            "," + std::to_string(driver.conformanceVersion.patch) + "]}";
    } else result += ",\"driver\":{\"state\":\"unsupported\"}";
    return result + "}";
}

/** Keep native graphics failures explicit and retain complete device-extension capability lists. */
std::string extensions_json(VkPhysicalDevice device, bool &driver_supported) {
    uint32_t count = 0;
    VkResult result = vkEnumerateDeviceExtensionProperties(device, nullptr, &count, nullptr);
    if (result != VK_SUCCESS || count > 1024)
        return "{\"state\":\"error\",\"vk_result\":" + std::to_string(result) + "}";
    std::vector<VkExtensionProperties> values(count);
    result = vkEnumerateDeviceExtensionProperties(device, nullptr, &count, values.data());
    if (result != VK_SUCCESS)
        return "{\"state\":\"error\",\"vk_result\":" + std::to_string(result) + "}";
    std::string output = "{\"state\":\"ok\",\"values\":[";
    for (uint32_t index = 0; index < count; ++index) {
        if (index) output += ",";
        output += "{\"name\":" + quote(text(values[index].extensionName)) +
            ",\"version\":" + std::to_string(values[index].specVersion) + "}";
        if (!std::strcmp(values[index].extensionName, "VK_KHR_driver_properties")) driver_supported = true;
    }
    return output + "]}";
}

/** Observe direct imports, dlsym, instance resolvers, aliases and a separate late-loaded consumer using actual handles. */
std::string vulkan(const std::string &directory) {
    void *library = dlopen("libvulkan.so", RTLD_NOW | RTLD_LOCAL);
    if (!library) return "{\"state\":\"unavailable\",\"stage\":\"dlopen\"}";
    uint32_t api = VK_API_VERSION_1_0;
    const auto enumerate_version = reinterpret_cast<PFN_vkEnumerateInstanceVersion>(dlsym(library, "vkEnumerateInstanceVersion"));
    if (enumerate_version) enumerate_version(&api);
    uint32_t extension_count = 0;
    std::vector<VkExtensionProperties> instance_extensions;
    std::vector<const char *> requested_extensions;
    if (vkEnumerateInstanceExtensionProperties(nullptr, &extension_count, nullptr) == VK_SUCCESS && extension_count <= 1024) {
        instance_extensions.resize(extension_count);
        if (vkEnumerateInstanceExtensionProperties(nullptr, &extension_count, instance_extensions.data()) == VK_SUCCESS)
            for (uint32_t index = 0; index < extension_count; ++index)
                if (!std::strcmp(instance_extensions[index].extensionName, "VK_KHR_get_physical_device_properties2"))
                    requested_extensions.push_back("VK_KHR_get_physical_device_properties2");
    }
    VkApplicationInfo application{};
    application.sType = VK_STRUCTURE_TYPE_APPLICATION_INFO;
    application.pApplicationName = "Independent Vulkan observations";
    application.apiVersion = api >= VK_API_VERSION_1_1 ? VK_API_VERSION_1_1 : VK_API_VERSION_1_0;
    VkInstanceCreateInfo create{};
    create.sType = VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO;
    create.pApplicationInfo = &application;
    create.enabledExtensionCount = static_cast<uint32_t>(requested_extensions.size());
    create.ppEnabledExtensionNames = requested_extensions.data();
    VkInstance instance = VK_NULL_HANDLE;
    VkResult result = vkCreateInstance(&create, nullptr, &instance);
    if (result != VK_SUCCESS) {
        dlclose(library);
        return "{\"state\":\"unavailable\",\"stage\":\"create_instance\",\"vk_result\":" + std::to_string(result) + "}";
    }
    uint32_t count = 0;
    result = vkEnumeratePhysicalDevices(instance, &count, nullptr);
    if (result != VK_SUCCESS || count == 0 || count > 16) {
        vkDestroyInstance(instance, nullptr);
        dlclose(library);
        return "{\"state\":\"unavailable\",\"stage\":\"enumerate_devices\",\"vk_result\":" + std::to_string(result) +
            ",\"reported_devices\":" + std::to_string(count) + "}";
    }
    std::vector<VkPhysicalDevice> devices(count);
    result = vkEnumeratePhysicalDevices(instance, &count, devices.data());
    if (result != VK_SUCCESS) {
        vkDestroyInstance(instance, nullptr);
        dlclose(library);
        return "{\"state\":\"error\",\"stage\":\"read_devices\",\"vk_result\":" + std::to_string(result) + "}";
    }
    VkPhysicalDevice physical = devices[0];
    VkPhysicalDeviceProperties direct{};
    vkGetPhysicalDeviceProperties(physical, &direct);
    bool driver_supported = false;
    std::string extensions = extensions_json(physical, driver_supported);
    const bool ids_supported = direct.apiVersion >= VK_API_VERSION_1_1;
    std::string output = "{\"state\":\"ok\",\"loader_api_version\":" + std::to_string(api) +
        ",\"physical_device_count\":" + std::to_string(count) + ",\"routes\":{\"direct\":" + properties_json(direct);
    const auto dynamic = reinterpret_cast<PFN_vkGetPhysicalDeviceProperties>(dlsym(library, "vkGetPhysicalDeviceProperties"));
    VkPhysicalDeviceProperties actual{};
    if (dynamic) { dynamic(physical, &actual); output += ",\"dlsym\":" + properties_json(actual); }
    else output += ",\"dlsym\":{\"state\":\"unsupported\"}";
    const auto instance_query = reinterpret_cast<PFN_vkGetPhysicalDeviceProperties>(
        vkGetInstanceProcAddr(instance, "vkGetPhysicalDeviceProperties"));
    if (instance_query) { actual = {}; instance_query(physical, &actual); output += ",\"instance\":" + properties_json(actual); }
    else output += ",\"instance\":{\"state\":\"unsupported\"}";
    const auto dynamic_resolver = reinterpret_cast<PFN_vkGetInstanceProcAddr>(dlsym(library, "vkGetInstanceProcAddr"));
    const auto dynamic_query = dynamic_resolver ? reinterpret_cast<PFN_vkGetPhysicalDeviceProperties>(
        dynamic_resolver(instance, "vkGetPhysicalDeviceProperties")) : nullptr;
    if (dynamic_query) { actual = {}; dynamic_query(physical, &actual); output += ",\"dynamic_instance\":" + properties_json(actual); }
    else output += ",\"dynamic_instance\":{\"state\":\"unsupported\"}";
    output += "},\"routes2\":{\"direct\":" + extended_json(physical, vkGetPhysicalDeviceProperties2, ids_supported, driver_supported);
    const auto dynamic2 = reinterpret_cast<PFN_vkGetPhysicalDeviceProperties2>(dlsym(library, "vkGetPhysicalDeviceProperties2"));
    output += ",\"dlsym\":" + extended_json(physical, dynamic2, ids_supported, driver_supported);
    const auto instance2 = reinterpret_cast<PFN_vkGetPhysicalDeviceProperties2>(
        vkGetInstanceProcAddr(instance, "vkGetPhysicalDeviceProperties2"));
    output += ",\"instance\":" + extended_json(physical, instance2, ids_supported, driver_supported);
    const auto khr2 = reinterpret_cast<PFN_vkGetPhysicalDeviceProperties2>(
        vkGetInstanceProcAddr(instance, "vkGetPhysicalDeviceProperties2KHR"));
    output += ",\"khr\":" + extended_json(physical, khr2, ids_supported, driver_supported);
    const auto dynamic2_query = dynamic_resolver ? reinterpret_cast<PFN_vkGetPhysicalDeviceProperties2>(
        dynamic_resolver(instance, "vkGetPhysicalDeviceProperties2")) : nullptr;
    output += ",\"dynamic_instance\":" + extended_json(physical, dynamic2_query, ids_supported, driver_supported) + "}";
    void *late = dlopen((directory + "/libvulkanlate.so").c_str(), RTLD_NOW | RTLD_LOCAL);
    using Late = void (*)(VkPhysicalDevice, VkPhysicalDeviceProperties *, VkPhysicalDeviceProperties2 *);
    const auto late_query = late ? reinterpret_cast<Late>(dlsym(late, "na_vulkan_late_properties")) : nullptr;
    if (late_query) {
        VkPhysicalDeviceProperties first{};
        VkPhysicalDeviceProperties2 second{};
        second.sType = VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2;
        late_query(physical, &first, &second);
        output += ",\"late\":{\"state\":\"ok\",\"first\":" + properties_json(first) +
            ",\"second\":" + properties_json(second.properties) + "}";
    } else output += ",\"late\":{\"state\":\"unavailable\"}";
    if (late) dlclose(late);
    VkPhysicalDeviceFeatures features{};
    vkGetPhysicalDeviceFeatures(physical, &features);
    output += ",\"extensions\":" + extensions + ",\"features\":{\"geometry_shader\":" +
        std::to_string(features.geometryShader) + ",\"tessellation_shader\":" + std::to_string(features.tessellationShader) +
        ",\"shader_int64\":" + std::to_string(features.shaderInt64) + ",\"texture_bc\":" +
        std::to_string(features.textureCompressionBC) + "}";
    const auto pixel = vulkan_fixture::render(physical);
    output += ",\"render\":{\"state\":" + quote(pixel.complete ? "ok" : "error") +
        ",\"stage\":" + quote(pixel.stage) + ",\"vk_result\":" + std::to_string(pixel.result) +
        ",\"operation\":\"real GPU clear copy and host readback\",\"rgba8\":[" +
        std::to_string(pixel.pixel[0]) + "," + std::to_string(pixel.pixel[1]) + "," +
        std::to_string(pixel.pixel[2]) + "," + std::to_string(pixel.pixel[3]) + "]}";
    const bool unsupported = vkGetInstanceProcAddr(instance, "vkNAInvalidMetadataCommand") == nullptr &&
        vkGetInstanceProcAddr(VK_NULL_HANDLE, "vkGetPhysicalDeviceProperties") == nullptr &&
        pixel.unsupported_device_query_null;
    output += ",\"unsupported_resolver_results_preserved\":" + std::string(unsupported ? "true" : "false") + "}";
    if (!pixel.pending) {
        vkDestroyInstance(instance, nullptr);
        dlclose(library);
    }
    return output;
}

/** Read actual GLES identity, limits and extensions, then run a separate offscreen pixel regression. */
std::string gles() {
    EGLDisplay display = eglGetDisplay(EGL_DEFAULT_DISPLAY);
    if (display == EGL_NO_DISPLAY || !eglInitialize(display, nullptr, nullptr))
        return "{\"state\":\"unavailable\",\"egl_error\":" + std::to_string(eglGetError()) + "}";
    const EGLint attributes[] = {EGL_SURFACE_TYPE, EGL_PBUFFER_BIT, EGL_RENDERABLE_TYPE, EGL_OPENGL_ES2_BIT,
        EGL_RED_SIZE, 8, EGL_GREEN_SIZE, 8, EGL_BLUE_SIZE, 8, EGL_ALPHA_SIZE, 8, EGL_NONE};
    EGLConfig config{};
    EGLint count = 0;
    if (!eglChooseConfig(display, attributes, &config, 1, &count) || !count)
        return "{\"state\":\"unavailable\",\"egl_error\":" + std::to_string(eglGetError()) + "}";
    const EGLint size[] = {EGL_WIDTH, 1, EGL_HEIGHT, 1, EGL_NONE}, version[] = {EGL_CONTEXT_CLIENT_VERSION, 2, EGL_NONE};
    EGLSurface surface = eglCreatePbufferSurface(display, config, size);
    EGLContext context = eglCreateContext(display, config, EGL_NO_CONTEXT, version);
    std::string output;
    if (surface == EGL_NO_SURFACE || context == EGL_NO_CONTEXT || !eglMakeCurrent(display, surface, surface, context)) {
        output = "{\"state\":\"unavailable\",\"egl_error\":" + std::to_string(eglGetError()) + "}";
    } else {
        output = "{\"state\":\"ok\"";
        for (const auto &item : {std::pair<const char *, GLenum>{"vendor", GL_VENDOR},
                 {"renderer", GL_RENDERER}, {"version", GL_VERSION}, {"glsl", GL_SHADING_LANGUAGE_VERSION}}) {
            const auto value = glGetString(item.second);
            output += ",\"" + std::string(item.first) + "\":" +
                (value ? quote(reinterpret_cast<const char *>(value)) : "null");
        }
        GLint texture = 0, viewport[2] = {0, 0}, attributes_count = 0;
        glGetIntegerv(GL_MAX_TEXTURE_SIZE, &texture);
        glGetIntegerv(GL_MAX_VIEWPORT_DIMS, viewport);
        glGetIntegerv(GL_MAX_VERTEX_ATTRIBS, &attributes_count);
        const auto extensions = glGetString(GL_EXTENSIONS);
        output += ",\"limits\":{\"max_texture_size\":" + std::to_string(texture) +
            ",\"max_viewport_dims\":[" + std::to_string(viewport[0]) + "," + std::to_string(viewport[1]) +
            "],\"max_vertex_attribs\":" + std::to_string(attributes_count) +
            ",\"gl_error\":" + std::to_string(glGetError()) + "},\"extensions\":" +
            (extensions ? quote(reinterpret_cast<const char *>(extensions)) : "null");
        glClearColor(0.25f, 0.5f, 0.75f, 1.0f);
        glClear(GL_COLOR_BUFFER_BIT);
        std::array<unsigned char, 4> pixel{};
        glReadPixels(0, 0, 1, 1, GL_RGBA, GL_UNSIGNED_BYTE, pixel.data());
        output += ",\"rgba8\":[" + std::to_string(pixel[0]) + "," + std::to_string(pixel[1]) + "," +
            std::to_string(pixel[2]) + "," + std::to_string(pixel[3]) + "],\"gl_error\":" + std::to_string(glGetError()) + "}";
        eglMakeCurrent(display, EGL_NO_SURFACE, EGL_NO_SURFACE, EGL_NO_CONTEXT);
    }
    if (surface != EGL_NO_SURFACE) eglDestroySurface(display, surface);
    if (context != EGL_NO_CONTEXT) eglDestroyContext(display, context);
    eglReleaseThread();
    return output;
}

/** Read this actual process's SELinux context through its own proc permissions. */
std::string context() {
    int descriptor = open("/proc/self/attr/current", O_RDONLY | O_CLOEXEC);
    if (descriptor < 0) return {};
    char value[512]{};
    ssize_t count = read(descriptor, value, sizeof(value));
    close(descriptor);
    return count > 0 ? std::string(value, static_cast<size_t>(count)) : std::string();
}
}

/** Collect actual graphics results without linking, including or installing any metadata replacement implementation. */
extern "C" JNIEXPORT jstring JNICALL
Java_io_nativeprofile_vulkanfixture_VulkanProbe_nativeMeasurements(JNIEnv *env, jclass, jstring native_directory) {
    const char *characters = native_directory ? env->GetStringUTFChars(native_directory, nullptr) : nullptr;
    std::string directory = characters ? characters : "";
    if (characters) env->ReleaseStringUTFChars(native_directory, characters);
    std::string output = "{\"native_uid\":" + std::to_string(getuid()) + ",\"native_euid\":" + std::to_string(geteuid()) +
        ",\"native_pid\":" + std::to_string(getpid()) + ",\"pointer_bytes\":" + std::to_string(sizeof(void *)) +
        ",\"selinux\":" + quote(context()) + ",\"vulkan\":" + vulkan(directory) + ",\"gles\":" + gles() + "}";
    return env->NewStringUTF(output.c_str());
}
