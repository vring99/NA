#pragma once
// Bounded import-table walker; only metadata redaction and its loading observers are active.
#include <android/dlext.h>
#include <atomic>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <dlfcn.h>
#include <elf.h>
#include <link.h>
#include <string>
#include <sys/mman.h>
#include <unistd.h>
#include <utility>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <EGL/egl.h>
#include <EGL/eglext.h>
#include "../file-view/na_file_view_protocol.h"
#include "gpu-vulkan-redaction.hpp"

namespace nativeprofile::gpu_redaction::native {
using Open = void *(*)(const char *, int, const void *);
using OpenExt = void *(*)(const char *, int, const android_dlextinfo *, const void *);
using Lookup = void *(*)(void *, const char *, const void *);
using Procedure = void (*)();
using Resolve = Procedure (*)(const char *);
inline Open loader_open = nullptr;
inline OpenExt loader_ext = nullptr;
inline Lookup loader_lookup = nullptr;
inline std::array<std::atomic<GetString>, 16> originals{};
inline std::array<std::atomic<Resolve>, 16> resolver_originals{};
inline std::atomic_flag provider_lock = ATOMIC_FLAG_INIT, resolver_lock = ATOMIC_FLAG_INIT;
inline std::atomic<unsigned> patched{0}, java_patched{0}, observers{0}, rejected{0}, protection_errors{0};
inline std::atomic<unsigned> lookup_calls{0}, resolver_calls{0};
inline bool initialized = false;
inline thread_local bool scanning = false;
/** Revisit consumers after a successful library load, preserving the caller's errno. */
inline void refresh();

namespace driver {
inline std::atomic<int> control{-1};
inline std::atomic<unsigned> failures{0};
inline std::atomic<bool> renderer_ready{false};

/** Exempt only this thread's genuine GPU call; a failed guard disarms metadata instead of breaking rendering. */
class Scope {
    int fd_ = -1;
public:
    Scope() {
        const int saved = errno;
        const int fd = control.load(std::memory_order_acquire);
        if (fd >= 0) {
            if (!ioctl(fd, NA_GPU_DRIVER_ENTER, 0UL)) fd_ = fd;
            else { ++failures; (void)ioctl(fd, NA_GPU_DRIVER_DISABLE, 0UL); }
        }
        errno = saved;
    }
    /** End the exact nested task scope while preserving the genuine provider's errno. */
    ~Scope() {
        const int saved = errno;
        if (fd_ >= 0 && ioctl(fd_, NA_GPU_DRIVER_LEAVE, 0UL)) {
            ++failures;
            (void)ioctl(fd_, NA_GPU_DRIVER_DISABLE, 0UL);
        }
        errno = saved;
    }
    Scope(const Scope &) = delete;
    Scope &operator=(const Scope &) = delete;
};

/** Retain typed, independently resident callbacks for genuine GPU initialization providers. */
template<class Function> struct Calls;
template<class Return, class... Args> struct Calls<Return (*)(Args...)> {
    using Function = Return (*)(Args...);
    inline static std::array<std::atomic<Function>, 32> originals{};
    inline static std::atomic_flag lock = ATOMIC_FLAG_INIT;
    /** Preserve the complete real call and its result inside one balanced driver scope. */
    template<size_t I> static Return invoke(Args... args) {
        Scope scope;
        return originals[I].load(std::memory_order_acquire)(args...);
    }
    /** Materialize fixed typed callbacks without generated code or writable executable pages. */
    template<size_t... I> static constexpr auto callbacks(std::index_sequence<I...>) {
        return std::array<Function, sizeof...(I)>{invoke<I>...};
    }
    inline static constexpr auto replacements = callbacks(std::make_index_sequence<32>{});
    /** Reuse a published callback before consulting the dynamic linker. */
    static void *existing(void *previous) {
        for (size_t i = 0; i < originals.size(); ++i) {
            if (previous == reinterpret_cast<void *>(replacements[i])) return previous;
            if (previous == reinterpret_cast<void *>(originals[i].load(std::memory_order_acquire)))
                return reinterpret_cast<void *>(replacements[i]);
        }
        return nullptr;
    }
    /** Publish each immutable original under a per-signature registration lock. */
    static void *bind(void *previous) {
        while (lock.test_and_set(std::memory_order_acquire)) {}
        void *result = existing(previous);
        if (!result) for (size_t i = 0; i < originals.size(); ++i)
            if (!originals[i].load(std::memory_order_relaxed)) {
                originals[i].store(reinterpret_cast<Function>(previous), std::memory_order_release);
                result = reinterpret_cast<void *>(replacements[i]);
                break;
            }
        lock.clear(std::memory_order_release);
        return result;
    }
};
#if defined(__arm__)
/** Retain the ARM Vulkan hard-float function type separately from EGL platform calls. */
template<class Return, class... Args> struct Calls<Return (VKAPI_PTR *)(Args...)> {
    using Function = Return (VKAPI_PTR *)(Args...);
    inline static std::array<std::atomic<Function>, 32> originals{};
    inline static std::atomic_flag lock = ATOMIC_FLAG_INIT;
    /** Preserve the complete real call and its result inside one balanced driver scope. */
    template<size_t I> static VKAPI_ATTR Return VKAPI_CALL invoke(Args... args) {
        Scope scope;
        return originals[I].load(std::memory_order_acquire)(args...);
    }
    /** Materialize fixed typed callbacks without generated code or writable executable pages. */
    template<size_t... I> static constexpr auto callbacks(std::index_sequence<I...>) {
        return std::array<Function, sizeof...(I)>{invoke<I>...};
    }
    inline static constexpr auto replacements = callbacks(std::make_index_sequence<32>{});
    /** Reuse a published callback before consulting the dynamic linker. */
    static void *existing(void *previous) {
        for (size_t i = 0; i < originals.size(); ++i) {
            if (previous == reinterpret_cast<void *>(replacements[i])) return previous;
            if (previous == reinterpret_cast<void *>(originals[i].load(std::memory_order_acquire)))
                return reinterpret_cast<void *>(replacements[i]);
        }
        return nullptr;
    }
    /** Publish each immutable original under a per-signature registration lock. */
    static void *bind(void *previous) {
        while (lock.test_and_set(std::memory_order_acquire)) {}
        void *result = existing(previous);
        if (!result) for (size_t i = 0; i < originals.size(); ++i)
            if (!originals[i].load(std::memory_order_relaxed)) {
                originals[i].store(reinterpret_cast<Function>(previous), std::memory_order_release);
                result = reinterpret_cast<void *>(replacements[i]);
                break;
            }
        lock.clear(std::memory_order_release);
        return result;
    }
};
#endif

/** Cover device-discovery and context creation while leaving application identity queries separate. */
inline bool entry(const char *name) {
    return name && (!strcmp(name, "vkCreateInstance") || !strcmp(name, "vkEnumeratePhysicalDevices") ||
        !strcmp(name, "vkCreateDevice") || !strcmp(name, "eglGetDisplay") ||
        !strcmp(name, "eglGetPlatformDisplay") || !strcmp(name, "eglGetPlatformDisplayEXT") ||
        !strcmp(name, "eglInitialize") || !strcmp(name, "eglCreateContext") || !strcmp(name, "eglMakeCurrent"));
}

/** Pin only public platform exports or a result returned by an already authenticated GPU resolver. */
template<class Function> inline void *adapt(void *previous, bool from_resolver, bool egl) {
    if (void *found = Calls<Function>::existing(previous)) return found;
    Dl_info provider{};
    if (!loader_open || !dladdr(previous, &provider) || !provider.dli_fname) return nullptr;
    const std::string path(provider.dli_fname);
    if (!from_resolver && (egl ?
        path != "/system/lib64/libEGL.so" && path != "/system/lib/libEGL.so" :
        path != "/system/lib64/libvulkan.so" && path != "/system/lib/libvulkan.so")) return nullptr;
    if (!loader_open(path.c_str(), RTLD_NOW | RTLD_NOLOAD | RTLD_NODELETE, previous)) return nullptr;
    return Calls<Function>::bind(previous);
}

/** Select the exact original ABI for a known driver operation. */
inline void *replacement(const char *name, void *previous, bool from_resolver = false) {
    if (!previous || !entry(name)) return nullptr;
    if (!strcmp(name, "vkCreateInstance")) return adapt<PFN_vkCreateInstance>(previous, from_resolver, false);
    if (!strcmp(name, "vkEnumeratePhysicalDevices")) return adapt<PFN_vkEnumeratePhysicalDevices>(previous, from_resolver, false);
    if (!strcmp(name, "vkCreateDevice")) return adapt<PFN_vkCreateDevice>(previous, from_resolver, false);
    if (!strcmp(name, "eglGetDisplay")) return adapt<decltype(&eglGetDisplay)>(previous, from_resolver, true);
    if (!strcmp(name, "eglGetPlatformDisplay")) return adapt<EGLDisplay (*)(EGLenum, void *, const intptr_t *)>(previous, from_resolver, true);
    if (!strcmp(name, "eglGetPlatformDisplayEXT")) return adapt<PFNEGLGETPLATFORMDISPLAYEXTPROC>(previous, from_resolver, true);
    if (!strcmp(name, "eglInitialize")) return adapt<decltype(&eglInitialize)>(previous, from_resolver, true);
    if (!strcmp(name, "eglCreateContext")) return adapt<decltype(&eglCreateContext)>(previous, from_resolver, true);
    return adapt<decltype(&eglMakeCurrent)>(previous, from_resolver, true);
}

/** Preserve platform renderer metadata and dispatch, adapting only its genuine device-creation calls. */
template<class Owner> struct RendererResolver {
    using Function = PFN_vkVoidFunction (VKAPI_PTR *)(Owner, const char *);
    inline static std::array<std::atomic<Function>, 16> originals{};
    inline static std::atomic_flag lock = ATOMIC_FLAG_INIT;
    /** Keep all capability and identity providers genuine for the platform renderer. */
    template<size_t I> static VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL invoke(Owner owner, const char *name) {
        Scope scope;
        const auto result = originals[I].load(std::memory_order_acquire)(owner, name);
        const int saved = errno;
        void *next = result && entry(name) ? replacement(name, reinterpret_cast<void *>(result), true) : nullptr;
        errno = saved;
        return next ? reinterpret_cast<PFN_vkVoidFunction>(next) : result;
    }
    /** Materialize renderer-only callbacks without retaining main-module code. */
    template<size_t... I> static constexpr auto callbacks(std::index_sequence<I...>) {
        return std::array<Function, sizeof...(I)>{invoke<I>...};
    }
    inline static constexpr auto replacements = callbacks(std::make_index_sequence<16>{});
    /** Register only a pinned public Vulkan resolver, retaining its original metadata results. */
    static void *bind(void *previous) {
        while (lock.test_and_set(std::memory_order_acquire)) {}
        void *result = nullptr;
        for (size_t i = 0; i < originals.size(); ++i)
            if (previous == reinterpret_cast<void *>(replacements[i]) ||
                previous == reinterpret_cast<void *>(originals[i].load(std::memory_order_acquire))) {
                result = reinterpret_cast<void *>(replacements[i]); break;
            }
        if (!result) for (size_t i = 0; i < originals.size(); ++i)
            if (!originals[i].load(std::memory_order_relaxed)) {
                originals[i].store(reinterpret_cast<Function>(previous), std::memory_order_release);
                result = reinterpret_cast<void *>(replacements[i]); break;
            }
        lock.clear(std::memory_order_release);
        return result;
    }
};

/** Guard the platform renderer's resolver without redirecting its metadata into application redaction. */
inline void *renderer_resolver(const char *name, void *previous) {
    if (!previous || !name || (strcmp(name, "vkGetInstanceProcAddr") && strcmp(name, "vkGetDeviceProcAddr")))
        return nullptr;
    Dl_info provider{};
    if (!loader_open || !dladdr(previous, &provider) || !provider.dli_fname ||
        (strcmp(provider.dli_fname, "/system/lib64/libvulkan.so") &&
         strcmp(provider.dli_fname, "/system/lib/libvulkan.so"))) return nullptr;
    if (!loader_open(provider.dli_fname, RTLD_NOW | RTLD_NOLOAD | RTLD_NODELETE, previous)) return nullptr;
    return !strcmp(name, "vkGetInstanceProcAddr") ? RendererResolver<VkInstance>::bind(previous) :
        RendererResolver<VkDevice>::bind(previous);
}
} // namespace driver

namespace vulkan {
inline std::array<std::atomic<PFN_vkGetPhysicalDeviceProperties>, 16> property_originals{};
inline std::array<std::atomic<PFN_vkGetPhysicalDeviceProperties2>, 16> property2_originals{};
inline std::array<std::atomic<PFN_vkGetInstanceProcAddr>, 16> instance_originals{};
inline std::array<std::atomic<PFN_vkGetDeviceProcAddr>, 16> device_originals{};
inline std::atomic_flag table_lock = ATOMIC_FLAG_INIT;
inline std::atomic<unsigned> property_calls{0}, property2_calls{0}, resolver_calls{0}, exhausted{0};

/** Adapt only known identity queries or resolvers returned by a pinned genuine Vulkan provider. */
inline void *replacement(const char *name, void *previous, bool from_resolver = false);

/** Recognize only Vulkan metadata queries and their instance/device function-pointer entrypoints. */
inline bool entry(const char *name) {
    return name && (!std::strcmp(name, "vkGetPhysicalDeviceProperties") ||
        !std::strcmp(name, "vkGetPhysicalDeviceProperties2") ||
        !std::strcmp(name, "vkGetPhysicalDeviceProperties2KHR") ||
        !std::strcmp(name, "vkGetInstanceProcAddr") || !std::strcmp(name, "vkGetDeviceProcAddr") ||
        driver::entry(name));
}

/** Run the actual Vulkan 1.0 provider first and preserve its errno after withholding complete identity fields. */
template<size_t I> VKAPI_ATTR void VKAPI_CALL properties(VkPhysicalDevice device, VkPhysicalDeviceProperties *value) {
    const auto real = property_originals[I].load(std::memory_order_acquire);
    { driver::Scope scope; real(device, value); }
    const int saved_errno = errno;
    if (vulkan_metadata::properties(value, requested.load(std::memory_order_acquire)))
        identity_reads.fetch_add(1, std::memory_order_relaxed);
    ++property_calls;
    errno = saved_errno;
}

/** Keep core/KHR provider dispatch and all capabilities while redacting known pNext identity groups. */
template<size_t I> VKAPI_ATTR void VKAPI_CALL properties2(VkPhysicalDevice device, VkPhysicalDeviceProperties2 *value) {
    const auto real = property2_originals[I].load(std::memory_order_acquire);
    { driver::Scope scope; real(device, value); }
    const int saved_errno = errno;
    if (vulkan_metadata::properties2(value, requested.load(std::memory_order_acquire)))
        identity_reads.fetch_add(1, std::memory_order_relaxed);
    ++property2_calls;
    errno = saved_errno;
}

/** Preserve each instance resolver's unsupported/null results before adapting a successful known function pointer. */
template<size_t I> VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL instance(VkInstance owner, const char *name) {
    driver::Scope scope;
    const auto real = instance_originals[I].load(std::memory_order_acquire);
    const auto result = real(owner, name);
    const int saved_errno = errno;
    ++resolver_calls;
    const auto next = result && entry(name) ? replacement(name, reinterpret_cast<void *>(result), true) : nullptr;
    errno = saved_errno;
    return next ? reinterpret_cast<PFN_vkVoidFunction>(next) : result;
}

/** Retain device-specific dispatch and unsupported results rather than inventing instance functions on a device. */
template<size_t I> VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL device(VkDevice owner, const char *name) {
    driver::Scope scope;
    const auto real = device_originals[I].load(std::memory_order_acquire);
    const auto result = real(owner, name);
    const int saved_errno = errno;
    ++resolver_calls;
    const auto next = result && entry(name) ? replacement(name, reinterpret_cast<void *>(result), true) : nullptr;
    errno = saved_errno;
    return next ? reinterpret_cast<PFN_vkVoidFunction>(next) : result;
}

/** Materialize typed Vulkan 1.0 callbacks in the independently resident image without generated code. */
template<size_t... I> constexpr auto property_callbacks(std::index_sequence<I...>) {
    return std::array<PFN_vkGetPhysicalDeviceProperties, sizeof...(I)>{properties<I>...};
}

/** Materialize typed core/KHR properties2 callbacks with stable per-provider ownership. */
template<size_t... I> constexpr auto property2_callbacks(std::index_sequence<I...>) {
    return std::array<PFN_vkGetPhysicalDeviceProperties2, sizeof...(I)>{properties2<I>...};
}

/** Materialize instance resolver callbacks without changing Vulkan calling conventions. */
template<size_t... I> constexpr auto instance_callbacks(std::index_sequence<I...>) {
    return std::array<PFN_vkGetInstanceProcAddr, sizeof...(I)>{instance<I>...};
}

/** Materialize a separate device resolver callback family to retain its exact dispatch type. */
template<size_t... I> constexpr auto device_callbacks(std::index_sequence<I...>) {
    return std::array<PFN_vkGetDeviceProcAddr, sizeof...(I)>{device<I>...};
}

inline constexpr auto property_replacements = property_callbacks(std::make_index_sequence<16>{});
inline constexpr auto property2_replacements = property2_callbacks(std::make_index_sequence<16>{});
inline constexpr auto instance_replacements = instance_callbacks(std::make_index_sequence<16>{});
inline constexpr auto device_replacements = device_callbacks(std::make_index_sequence<16>{});

/** Find an existing provider or callback before acquiring the linker or registration lock. */
template<class Function, size_t Count>
inline void *existing(void *previous, const std::array<std::atomic<Function>, Count> &original,
                     const std::array<Function, Count> &callback) {
    for (size_t index = 0; index < Count; ++index) {
        if (previous == reinterpret_cast<void *>(callback[index])) return previous;
        if (previous == reinterpret_cast<void *>(original[index].load(std::memory_order_acquire)))
            return reinterpret_cast<void *>(callback[index]);
    }
    return nullptr;
}

/** Register a pinned provider atomically; a published callback never changes its corresponding genuine function. */
template<class Function, size_t Count>
inline void *bind(void *previous, std::array<std::atomic<Function>, Count> &original,
                  const std::array<Function, Count> &callback) {
    while (table_lock.test_and_set(std::memory_order_acquire)) {}
    if (void *found = existing(previous, original, callback)) {
        table_lock.clear(std::memory_order_release);
        return found;
    }
    for (size_t index = 0; index < Count; ++index) if (!original[index].load(std::memory_order_relaxed)) {
        original[index].store(reinterpret_cast<Function>(previous), std::memory_order_release);
        table_lock.clear(std::memory_order_release);
        return reinterpret_cast<void *>(callback[index]);
    }
    table_lock.clear(std::memory_order_release);
    ++exhausted;
    return nullptr;
}

/** Trust direct exports only from Android's Vulkan loader, or a result of an already authenticated resolver. */
inline void *replacement(const char *name, void *previous, bool from_resolver) {
    if (!previous || !entry(name)) return nullptr;
    if (driver::entry(name)) return driver::replacement(name, previous, from_resolver);
    const bool first = !std::strcmp(name, "vkGetPhysicalDeviceProperties");
    const bool second = !std::strcmp(name, "vkGetPhysicalDeviceProperties2") ||
        !std::strcmp(name, "vkGetPhysicalDeviceProperties2KHR");
    const bool instance_query = !std::strcmp(name, "vkGetInstanceProcAddr");
    void *found = first ? existing(previous, property_originals, property_replacements) :
        second ? existing(previous, property2_originals, property2_replacements) :
        instance_query ? existing(previous, instance_originals, instance_replacements) :
        existing(previous, device_originals, device_replacements);
    if (found) return found;
    Dl_info provider{};
    if (!loader_open || !dladdr(previous, &provider) || !provider.dli_fname) return nullptr;
    const std::string path(provider.dli_fname);
    if (!from_resolver && path != "/system/lib64/libvulkan.so" && path != "/system/lib/libvulkan.so")
        return nullptr;
    if (!loader_open(path.c_str(), RTLD_NOW | RTLD_NOLOAD | RTLD_NODELETE, previous)) return nullptr;
    return first ? bind(previous, property_originals, property_replacements) :
        second ? bind(previous, property2_originals, property2_replacements) :
        instance_query ? bind(previous, instance_originals, instance_replacements) :
        bind(previous, device_originals, device_replacements);
}
} // namespace vulkan

/** Keep one permanent callback per pinned GLES provider, preserving context and error semantics. */
template<size_t I> const unsigned char *query(unsigned int name) {
    const auto real = originals[I].load(std::memory_order_acquire);
    const unsigned char *value;
    { driver::Scope scope; value = real ? real(name) : nullptr; }
    if (!value) return value;
    const int saved_errno = errno;
    const auto redacted = metadata(name, value);
    errno = saved_errno;
    return redacted;
}

/** Materialize callbacks at compile time; no generated executable code is used. */
template<size_t... I> constexpr auto callbacks(std::index_sequence<I...>) {
    return std::array<GetString, sizeof...(I)>{query<I>...};
}
inline constexpr auto replacements = callbacks(std::make_index_sequence<16>{});

/** Preserve the original call site's Android namespace and patch before returning to its caller. */
__attribute__((noinline)) inline void *open(const char *name, int flags) {
    void *result = loader_open(name, flags, __builtin_return_address(0));
    if (result) refresh();
    return result;
}

/** Preserve explicit namespace information as well as the original native loader caller. */
__attribute__((noinline)) inline void *open_ext(const char *name, int flags, const android_dlextinfo *info) {
    void *result = loader_ext(name, flags, info, __builtin_return_address(0));
    if (result) refresh();
    return result;
}

/** Include ART's JNI symbol lookup while preserving the Java bridges' public library-loading chain. */
inline bool java_loading_bridge(const char *path) {
    if (!path || (strncmp(path, "/system/", 8) && strncmp(path, "/apex/", 6))) return false;
    const char *base = strrchr(path, '/');
    return base && (!strcmp(base, "/libnativeloader.so") || !strcmp(base, "/libandroid_runtime.so") ||
        !strcmp(base, "/libart.so"));
}

/** Limit GPU imports to app consumers and Android's Java bridge without admitting GPU drivers. */
inline bool eligible(const char *path) {
    if (!path) return false;
    if (!strncmp(path, "/data/app/", 10) || !strncmp(path, "/data/user/", 11) ||
        !strncmp(path, "/data/user_de/", 14)) return true;
#ifdef NATIVEPROFILE_GPU_REDACTION_TEST
    if (!strncmp(path, "/data/local/tmp/na-gpu-redaction-", 33)) return true;
#endif
    return java_loading_bridge(path) || !strcmp(path, "/system/lib64/libhwui.so") ||
        !strcmp(path, "/system/lib/libhwui.so");
}

/** Check every ELF read against readable mapped PT_LOAD ranges, with overflow-safe arithmetic. */
inline bool contains(const dl_phdr_info &info, uintptr_t address, size_t bytes, unsigned flags = PF_R) {
    if (!bytes || address > UINTPTR_MAX - bytes) return false;
    for (size_t i = 0; i < info.dlpi_phnum; ++i) {
        const auto &p = info.dlpi_phdr[i];
        if (p.p_type != PT_LOAD || (p.p_flags & flags) != flags) continue;
        if (p.p_vaddr > UINTPTR_MAX - info.dlpi_addr) continue;
        uintptr_t begin = info.dlpi_addr + p.p_vaddr;
        if (p.p_memsz <= UINTPTR_MAX - begin && address >= begin && address + bytes <= begin + p.p_memsz) return true;
    }
    return false;
}

/** Obtain actual page permissions rather than guessing them from pre-RELRO ELF segment flags. */
inline int permissions(uintptr_t address, size_t bytes) {
    FILE *file = fopen("/proc/self/maps", "re");
    if (!file) return -1;
    char line[4096], mode[5]; unsigned long begin, end; int result = -1;
    while (fgets(line, sizeof(line), file)) {
        if (sscanf(line, "%lx-%lx %4s", &begin, &end, mode) == 3 && address >= begin &&
            address <= UINTPTR_MAX - bytes && address + bytes <= end) {
            result = (mode[0] == 'r' ? PROT_READ : 0) | (mode[1] == 'w' ? PROT_WRITE : 0) |
                (mode[2] == 'x' ? PROT_EXEC : 0); break;
        }
    }
    fclose(file); return result;
}

/** Validate libdl's resolved loader address even when ART hides the linker from dladdr/dlsym. */
inline bool linker_address(void *pointer) {
    FILE *file = fopen("/proc/self/maps", "re");
    if (!file) return false;
    char line[4096], mode[5], path[1024]; unsigned long begin, end; bool result = false;
    const auto address = reinterpret_cast<uintptr_t>(pointer);
    while (fgets(line, sizeof(line), file)) {
        if (sscanf(line,"%lx-%lx %4s %*s %*s %*s %1023s",&begin,&end,mode,path) != 4 || address < begin || address >= end) continue;
        result = mode[0] == 'r' && mode[1] != 'w' && mode[2] == 'x' &&
            (!strcmp(path,"/system/bin/linker64") || !strcmp(path,"/system/bin/linker") ||
             !strcmp(path,"/apex/com.android.runtime/bin/linker64") || !strcmp(path,"/apex/com.android.runtime/bin/linker"));
        break;
    }
    fclose(file); return result;
}

/** Change only a non-executable aligned GOT slot and restore its exact previous page protection. */
inline bool replace(void **slot, void *expected, void *replacement) {
    const long page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0 || (page_size & (page_size - 1))) return false;
    const auto address = reinterpret_cast<uintptr_t>(slot);
    const auto page = address & ~(static_cast<uintptr_t>(page_size) - 1);
    int prot = permissions(page, page_size);
    if (prot < 0 || !(prot & PROT_READ) || (prot & PROT_EXEC)) return false;
    if (!(prot & PROT_WRITE) && mprotect(reinterpret_cast<void *>(page), page_size, prot | PROT_WRITE)) return false;
    bool changed = __atomic_compare_exchange_n(slot, &expected, replacement, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED);
    if (!(prot & PROT_WRITE) && mprotect(reinterpret_cast<void *>(page), page_size, prot)) {
        // A failed restoration is surfaced to diagnostics and never reported as a clean acceptance.
        ++protection_errors;
    }
    return changed;
}

/** Pin system GLES exports or a trusted EGL resolver's result before publishing a thread-safe provider callback. */
inline void *replacement_for(void *previous, bool from_resolver = false) {
    if (!previous) return nullptr;
    bool available = false;
    for (size_t i = 0; i < originals.size(); ++i) {
        if (previous == reinterpret_cast<void *>(replacements[i])) return nullptr;
        const auto original = originals[i].load(std::memory_order_acquire);
        if (original == reinterpret_cast<GetString>(previous))
            return reinterpret_cast<void *>(replacements[i]);
        if (!original) available = true;
    }
    if (!available) return nullptr;
    Dl_info provider{};
    if (!loader_open || !dladdr(previous, &provider) || !provider.dli_fname) return nullptr;
    const std::string path(provider.dli_fname);
    if (!from_resolver && (!provider.dli_sname || strcmp(provider.dli_sname, "glGetString") ||
        (path != "/system/lib64/libGLESv2.so" && path != "/system/lib/libGLESv2.so" &&
         path != "/system/lib64/libGLESv1_CM.so" && path != "/system/lib/libGLESv1_CM.so"))) return nullptr;
    // Never acquire the Android linker lock while holding our provider-table lock.
    if (!loader_open(path.c_str(), RTLD_NOW | RTLD_NOLOAD | RTLD_NODELETE, previous)) return nullptr;
    while (provider_lock.test_and_set(std::memory_order_acquire)) {}
    for (size_t i = 0; i < originals.size(); ++i) {
        if (originals[i].load(std::memory_order_acquire) == reinterpret_cast<GetString>(previous)) {
            provider_lock.clear(std::memory_order_release);
            return reinterpret_cast<void *>(replacements[i]);
        }
    }
    for (size_t i = 0; i < originals.size(); ++i) if (!originals[i].load(std::memory_order_relaxed)) {
        originals[i].store(reinterpret_cast<GetString>(previous), std::memory_order_release);
        provider_lock.clear(std::memory_order_release);
        return reinterpret_cast<void *>(replacements[i]);
    }
    provider_lock.clear(std::memory_order_release);
    return nullptr;
}

/** Preserve EGL resolver support and null results, adapting only its successful glGetString function pointer. */
template<size_t I> Procedure resolve(const char *name) {
    driver::Scope scope;
    const auto real = resolver_originals[I].load(std::memory_order_acquire);
    const auto result = real ? real(name) : nullptr;
    ++resolver_calls;
    if (!result || !name || (strcmp(name, "glGetString") && !driver::entry(name))) return result;
    const int saved_errno = errno;
    const auto next = !strcmp(name, "glGetString") ? replacement_for(reinterpret_cast<void *>(result), true) :
        driver::replacement(name, reinterpret_cast<void *>(result), true);
    errno = saved_errno;
    return next ? reinterpret_cast<Procedure>(next) : result;
}

/** Materialize permanent EGL resolver callbacks without generated code or writable executable memory. */
template<size_t... I> constexpr auto resolver_callbacks(std::index_sequence<I...>) {
    return std::array<Resolve, sizeof...(I)>{resolve<I>...};
}
inline constexpr auto resolver_replacements = resolver_callbacks(std::make_index_sequence<16>{});

/** Admit only Android's EGL loader export and pin each original before concurrent callers can retain it. */
inline void *resolver_for(void *previous) {
    if (!previous) return nullptr;
    bool available = false;
    for (size_t i = 0; i < resolver_originals.size(); ++i) {
        if (previous == reinterpret_cast<void *>(resolver_replacements[i])) return nullptr;
        const auto original = resolver_originals[i].load(std::memory_order_acquire);
        if (original == reinterpret_cast<Resolve>(previous))
            return reinterpret_cast<void *>(resolver_replacements[i]);
        if (!original) available = true;
    }
    if (!available) return nullptr;
    Dl_info provider{};
    if (!loader_open || !dladdr(previous, &provider) || !provider.dli_fname || !provider.dli_sname ||
        strcmp(provider.dli_sname, "eglGetProcAddress") ||
        (strcmp(provider.dli_fname, "/system/lib/libEGL.so") &&
         strcmp(provider.dli_fname, "/system/lib64/libEGL.so"))) return nullptr;
    if (!loader_open(provider.dli_fname, RTLD_NOW | RTLD_NOLOAD | RTLD_NODELETE, previous)) return nullptr;
    while (resolver_lock.test_and_set(std::memory_order_acquire)) {}
    for (size_t i = 0; i < resolver_originals.size(); ++i) {
        if (resolver_originals[i].load(std::memory_order_acquire) == reinterpret_cast<Resolve>(previous)) {
            resolver_lock.clear(std::memory_order_release);
            return reinterpret_cast<void *>(resolver_replacements[i]);
        }
    }
    for (size_t i = 0; i < resolver_originals.size(); ++i) if (!resolver_originals[i].load(std::memory_order_relaxed)) {
        resolver_originals[i].store(reinterpret_cast<Resolve>(previous), std::memory_order_release);
        resolver_lock.clear(std::memory_order_release);
        return reinterpret_cast<void *>(resolver_replacements[i]);
    }
    resolver_lock.clear(std::memory_order_release);
    return nullptr;
}

/** Refresh late JNI consumers without bypassing Java's public library-loading chain; preserve lookup results. */
__attribute__((noinline)) inline void *lookup(void *handle, const char *name) {
    if (name && !strcmp(name, "JNI_OnLoad")) refresh();
    void *result = loader_lookup(handle, name, __builtin_return_address(0));
    ++lookup_calls;
    if (!result || !name) return result;
    const int saved_errno = errno;
    void *next = nullptr;
    if (!strcmp(name, "glGetString")) next = replacement_for(result);
    else if (!strcmp(name, "eglGetProcAddress")) next = resolver_for(result);
    else if (vulkan::entry(name)) next = vulkan::replacement(name, result);
    else if (driver::entry(name)) next = driver::replacement(name, result);
    errno = saved_errno;
    return next ? next : result;
}

/** Preserve HWUI's real metadata, guarding only genuine driver operations returned by its loader. */
__attribute__((noinline)) inline void *renderer_lookup(void *handle, const char *name) {
    void *result = loader_lookup(handle, name, __builtin_return_address(0));
    const int saved = errno;
    void *next = result && driver::entry(name) ? driver::replacement(name, result) :
        result ? driver::renderer_resolver(name, result) : nullptr;
    errno = saved;
    return next ? next : result;
}

/** Adapt known imported functions in ordinary PLT/GOT tables; preserve other relocation kinds and providers. */
template<class Rel> inline void relocations(const dl_phdr_info &info, uintptr_t table, size_t bytes,
        uintptr_t symbols, uintptr_t strings, size_t string_bytes, bool discover_loader) {
    if (bytes % sizeof(Rel) || bytes > 16 * 1024 * 1024 || !contains(info, table, bytes)) return;
    const bool preserve_loaders = !discover_loader && java_loading_bridge(info.dlpi_name);
    const bool renderer = !strcmp(info.dlpi_name, "/system/lib64/libhwui.so") ||
        !strcmp(info.dlpi_name, "/system/lib/libhwui.so");
    for (size_t i = 0; i < bytes / sizeof(Rel); ++i) {
        const auto &r = reinterpret_cast<const Rel *>(table)[i];
#if defined(__aarch64__)
        const auto kind = ELF64_R_TYPE(r.r_info), index = ELF64_R_SYM(r.r_info);
        if (kind != R_AARCH64_JUMP_SLOT && kind != R_AARCH64_GLOB_DAT) continue;
#elif defined(__arm__)
        const auto kind = ELF32_R_TYPE(r.r_info), index = ELF32_R_SYM(r.r_info);
        if (kind != R_ARM_JUMP_SLOT && kind != R_ARM_GLOB_DAT) continue;
#else
#error Unsupported GPU PLT architecture
#endif
        if (index > (UINTPTR_MAX - symbols) / sizeof(ElfW(Sym))) continue;
        uintptr_t symbol = symbols + index * sizeof(ElfW(Sym));
        if (!contains(info, symbol, sizeof(ElfW(Sym)))) continue;
        const auto &s = *reinterpret_cast<const ElfW(Sym) *>(symbol);
        if (s.st_shndx != SHN_UNDEF || s.st_name >= string_bytes) continue;
        const char *name = reinterpret_cast<const char *>(strings + s.st_name);
        if (!memchr(name, 0, string_bytes - s.st_name)) continue;
        bool gpu = !strcmp(name, "glGetString");
        const bool vk = vulkan::entry(name);
        const bool driver_call = driver::entry(name);
        const bool egl = !strcmp(name, "eglGetProcAddress"), sym = !strcmp(name, "dlsym");
        bool dl = !strcmp(name, "dlopen"), ext = !strcmp(name, "android_dlopen_ext");
        if (preserve_loaders && (dl || ext)) continue;
        bool private_dl = !strcmp(name, "__loader_dlopen"), private_ext = !strcmp(name, "__loader_android_dlopen_ext");
        const bool private_sym = !strcmp(name, "__loader_dlsym");
        if (discover_loader ? (!private_dl && !private_ext && !private_sym) :
            (!gpu && !vk && !driver_call && !egl && !dl && !ext && !sym)) continue;
        if (renderer && !discover_loader && !driver_call && !sym &&
            strcmp(name, "vkGetInstanceProcAddr") && strcmp(name, "vkGetDeviceProcAddr")) continue;
        if (r.r_offset > UINTPTR_MAX - info.dlpi_addr) continue;
        uintptr_t address = info.dlpi_addr + r.r_offset;
        if (address % alignof(void *) || !contains(info, address, sizeof(void *), PF_R | PF_W)) continue;
        void **slot = reinterpret_cast<void **>(address);
        void *previous = __atomic_load_n(slot, __ATOMIC_ACQUIRE), *next = nullptr;
        if (discover_loader) {
            if (!linker_address(previous)) continue;
            if (private_sym) loader_lookup = reinterpret_cast<Lookup>(previous);
            if (private_dl) loader_open = reinterpret_cast<Open>(previous);
            if (private_ext) loader_ext = reinterpret_cast<OpenExt>(previous);
            continue;
        }
        if (renderer && sym && loader_lookup && previous == reinterpret_cast<void *>(dlsym))
            next = reinterpret_cast<void *>(renderer_lookup);
        else if (renderer && driver_call) next = driver::replacement(name, previous);
        else if (renderer) next = driver::renderer_resolver(name, previous);
        else if (gpu) next = replacement_for(previous);
        else if (vk) next = vulkan::replacement(name, previous);
        else if (driver_call) next = driver::replacement(name, previous);
        else if (egl) next = resolver_for(previous);
        else if (sym && loader_lookup && previous == reinterpret_cast<void *>(dlsym)) next = reinterpret_cast<void *>(lookup);
        else if (dl && previous == reinterpret_cast<void *>(dlopen)) next = reinterpret_cast<void *>(open);
        else if (ext && previous == reinterpret_cast<void *>(android_dlopen_ext)) next = reinterpret_cast<void *>(open_ext);
        if (!next || next == previous) continue;
        if (replace(slot, previous, next)) {
            if (renderer) driver::renderer_ready.store(true, std::memory_order_release);
            if (gpu || vk) {
                ++patched;
                const char *base = strrchr(info.dlpi_name, '/');
                if (base && !strcmp(base, "/libandroid_runtime.so")) ++java_patched;
            } else ++observers;
        }
        else ++rejected;
    }
}

/** Scan consumers under Bionic's linker lock while preserving this callback owner's genuine loader imports. */
inline int visit(dl_phdr_info *info, size_t, void *data) {
    const bool discover_loader = data != nullptr;
    if (discover_loader) {
        Dl_info provider{};
        if (!dladdr(reinterpret_cast<void *>(dlopen), &provider) || !provider.dli_fname ||
            !info->dlpi_name || strcmp(info->dlpi_name, provider.dli_fname)) return 0;
    } else {
        if (!eligible(info->dlpi_name)) return 0;
        if (contains(*info, reinterpret_cast<uintptr_t>(visit), 1, PF_R | PF_X)) return 0;
    }
    const ElfW(Dyn) *dynamic = nullptr; size_t count = 0;
    for (size_t i = 0; i < info->dlpi_phnum; ++i) if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) {
        const auto &p = info->dlpi_phdr[i];
        if (p.p_vaddr > UINTPTR_MAX - info->dlpi_addr) return 0;
        uintptr_t address = info->dlpi_addr + p.p_vaddr;
        if (!contains(*info, address, p.p_memsz)) return 0;
        dynamic = reinterpret_cast<const ElfW(Dyn) *>(address); count = p.p_memsz / sizeof(*dynamic); break;
    }
    uintptr_t table = 0, symbols = 0, strings = 0, rel = 0, rela = 0;
    size_t bytes = 0, string_bytes = 0, entry = 0, rel_bytes = 0, rela_bytes = 0, rel_entry = 0, rela_entry = 0;
    long type = 0;
    for (size_t i = 0; i < count && dynamic[i].d_tag != DT_NULL; ++i) {
        const auto &d = dynamic[i];
        switch (d.d_tag) {
        case DT_JMPREL: table = d.d_un.d_ptr; break;
        case DT_SYMTAB: symbols = d.d_un.d_ptr; break;
        case DT_STRTAB: strings = d.d_un.d_ptr; break;
        case DT_PLTRELSZ: bytes = d.d_un.d_val; break;
        case DT_STRSZ: string_bytes = d.d_un.d_val; break;
        case DT_SYMENT: entry = d.d_un.d_val; break;
        case DT_PLTREL: type = d.d_un.d_val; break;
        case DT_REL: rel = d.d_un.d_ptr; break;
        case DT_RELSZ: rel_bytes = d.d_un.d_val; break;
        case DT_RELENT: rel_entry = d.d_un.d_val; break;
        case DT_RELA: rela = d.d_un.d_ptr; break;
        case DT_RELASZ: rela_bytes = d.d_un.d_val; break;
        case DT_RELAENT: rela_entry = d.d_un.d_val; break;
        }
    }
    if (!symbols || !strings || entry != sizeof(ElfW(Sym))) return 0;
    if (symbols > UINTPTR_MAX - info->dlpi_addr || strings > UINTPTR_MAX - info->dlpi_addr) return 0;
    symbols += info->dlpi_addr; strings += info->dlpi_addr;
    if (!contains(*info, strings, string_bytes)) return 0;
    if (table && table <= UINTPTR_MAX - info->dlpi_addr) {
        if (type == DT_RELA) relocations<ElfW(Rela)>(*info, info->dlpi_addr + table, bytes, symbols, strings, string_bytes, discover_loader);
        if (type == DT_REL) relocations<ElfW(Rel)>(*info, info->dlpi_addr + table, bytes, symbols, strings, string_bytes, discover_loader);
    }
    if (rel && rel <= UINTPTR_MAX - info->dlpi_addr && rel_entry == sizeof(ElfW(Rel)))
        relocations<ElfW(Rel)>(*info, info->dlpi_addr + rel, rel_bytes, symbols, strings, string_bytes, discover_loader);
    if (rela && rela <= UINTPTR_MAX - info->dlpi_addr && rela_entry == sizeof(ElfW(Rela)))
        relocations<ElfW(Rela)>(*info, info->dlpi_addr + rela, rela_bytes, symbols, strings, string_bytes, discover_loader);
    return 0;
}

/** Rescan synchronously after successful loads; no background polling or Zygisk API is involved. */
inline void refresh() {
    if (!initialized || scanning) return;
    scanning = true;
    const int saved_errno = errno;
    dl_iterate_phdr(visit, nullptr);
    errno = saved_errno;
    scanning = false;
}

/** Read libdl's resolved imports; ART namespaces need not expose private loader symbols to dlsym. */
inline bool install() {
    if (initialized) return observers.load() != 0;
    bool discover_loader = true;
    dl_iterate_phdr(visit, &discover_loader);
    if (!loader_open || !loader_ext) return false;
    initialized = true;
    refresh();
    return observers.load() != 0;
}
}
