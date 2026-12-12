#pragma once
#include <vulkan/vulkan.h>
#include <array>
#include <atomic>
#include <cstring>
#include <dlfcn.h>
#include <utility>

#include "gpu-view-state.hpp"

namespace nativeprofile::gpu::vulkan_evaluation {
inline std::atomic<ViewState *> view_context{nullptr};
inline ViewState committed_view;
inline std::atomic<bool> view_committed{false};
inline std::atomic<unsigned> view_readers{0};
using Lookup=void *(*)(void *,const char *,const void *);
using Pin=void *(*)(const char *,int,const void *);
inline Lookup loader_lookup=nullptr;
inline Pin loader_pin=nullptr;
inline std::array<std::atomic<void *>,16> property_originals{},property2_originals{},resolver_originals{};
inline std::atomic_flag table_lock=ATOMIC_FLAG_INIT;
inline std::atomic<unsigned> property_calls{0},property2_calls{0},resolver_calls{0},lookup_calls{0};
inline void *replacement(const char *,void *,bool=false);
inline std::atomic<bool> evaluated_vendor_identity{false};
inline std::atomic<unsigned> bind_attempts{0}, bad_provider{0}, no_address{0}, pin_failed{0};

/** Pin temporary state only while initialization remains pending, closing its last-reader race before unmapping. */
inline int active_view() {
    if (view_committed.load()) return __atomic_load_n(&committed_view.active, __ATOMIC_ACQUIRE);
    // Sequential consistency across the gate and counter prevents a reader entering after the final drain.
    view_readers.fetch_add(1);
    int active = 0;
    if (view_committed.load()) active = __atomic_load_n(&committed_view.active, __ATOMIC_ACQUIRE);
    else {
        const auto state = view_context.load(std::memory_order_acquire);
        if (state) active = __atomic_load_n(&state->active, __ATOMIC_ACQUIRE);
    }
    view_readers.fetch_sub(1);
    return active;
}

/** Apply the committed identity while allowing genuinely pending startup to complete through its retained mapping. */
inline void model_name(VkPhysicalDeviceProperties &value) {
    if(active_view()!=1)return;
    const size_t length=strlen(model.c_str());
    if(model.empty()||length>=sizeof(value.deviceName))return;
    memset(value.deviceName,0,sizeof(value.deviceName));
    memcpy(value.deviceName,model.c_str(),length);
    if(evaluated_vendor_identity.load(std::memory_order_acquire))value.vendorID=0x19e5;
}

/** Retain only the terminal GPU decision before its caller releases the shared initialization mapping. */
inline bool release_initialization(ViewState *state) {
    if (!state || state->size != sizeof(ViewState) || state->protocol != view_protocol) return false;
    const auto current = view_context.load(std::memory_order_acquire);
    if (!current) return true;
    if (current != state || __atomic_load_n(&state->ready, __ATOMIC_ACQUIRE) != 1) return false;
    const int active = __atomic_load_n(&state->active, __ATOMIC_ACQUIRE);
    if (active == -100) return false;
    __atomic_store_n(&committed_view.active, active, __ATOMIC_RELEASE);
    view_committed.store(true);
    while (view_readers.load()) {}
    view_context.store(&committed_view, std::memory_order_release);
    return true;
}

/** Preserve the real provider and all capability fields for the Vulkan 1.0 entry. */
template<size_t I> VKAPI_ATTR void VKAPI_CALL properties(VkPhysicalDevice device,VkPhysicalDeviceProperties *value) {
    auto original=reinterpret_cast<PFN_vkGetPhysicalDeviceProperties>(property_originals[I].load(std::memory_order_acquire));
    original(device,value);model_name(*value);++property_calls;
}

/** Preserve core/KHR query semantics and the entire pNext chain without walking unknown extensions. */
template<size_t I> VKAPI_ATTR void VKAPI_CALL properties2(VkPhysicalDevice device,VkPhysicalDeviceProperties2 *value) {
    auto original=reinterpret_cast<PFN_vkGetPhysicalDeviceProperties2>(property2_originals[I].load(std::memory_order_acquire));
    original(device,value);model_name(value->properties);++property2_calls;
}

/** Respect the original instance's support/null result before selecting a permanent provider callback. */
template<size_t I> VKAPI_ATTR PFN_vkVoidFunction VKAPI_CALL resolve(VkInstance instance,const char *name) {
    auto original=reinterpret_cast<PFN_vkGetInstanceProcAddr>(resolver_originals[I].load(std::memory_order_acquire));
    auto result=original(instance,name);++resolver_calls;
    if(!result)return result;
    return reinterpret_cast<PFN_vkVoidFunction>(replacement(name,reinterpret_cast<void *>(result),true));
}

/** Keep callback addresses in compiled code; no generated executable memory is used. */
template<size_t... I> constexpr auto property_callbacks(std::index_sequence<I...>) {
    return std::array<PFN_vkGetPhysicalDeviceProperties,sizeof...(I)>{properties<I>...};
}
/** Keep a separate typed callback family for Vulkan v2 and its KHR alias. */
template<size_t... I> constexpr auto property2_callbacks(std::index_sequence<I...>) {
    return std::array<PFN_vkGetPhysicalDeviceProperties2,sizeof...(I)>{properties2<I>...};
}
/** Keep one resolver callback per actual provider address. */
template<size_t... I> constexpr auto resolver_callbacks(std::index_sequence<I...>) {
    return std::array<PFN_vkGetInstanceProcAddr,sizeof...(I)>{resolve<I>...};
}
inline constexpr auto property_replacements=property_callbacks(std::make_index_sequence<16>{});
inline constexpr auto property2_replacements=property2_callbacks(std::make_index_sequence<16>{});
inline constexpr auto resolver_replacements=resolver_callbacks(std::make_index_sequence<16>{});

/** Admit only real Android Vulkan loader exports; same-named application symbols retain original behavior. */
inline bool provider(void *value) {
    Dl_info info{};
    return dladdr(value,&info)&&info.dli_fname&&
        (!strcmp(info.dli_fname,"/system/lib/libvulkan.so")||!strcmp(info.dli_fname,"/system/lib64/libvulkan.so"));
}

/** Bind a callback to a pinned original exactly once; concurrent resolver calls share the stable slot. */
template<class T> inline void *bind(void *value,std::array<std::atomic<void *>,16> &originals,const T &callbacks,bool from_resolver) {
    for(size_t i=0;i<originals.size();++i) {
        if(value==reinterpret_cast<void *>(callbacks[i])||originals[i].load(std::memory_order_acquire)==value) {
            return reinterpret_cast<void *>(callbacks[i]);
        }
    }
    ++bind_attempts; if(!from_resolver&&!provider(value)){++bad_provider;return value;}
    // Trusted Vulkan instance resolvers can return actual vendor ICD entry points.
    // Pin their genuine image before taking our table lock, preserving linker lock order.
    Dl_info image{};
    if(!loader_pin||!dladdr(value,&image)||!image.dli_fname){++no_address;return value;}
    if(!loader_pin(image.dli_fname,RTLD_NOW|RTLD_NOLOAD|RTLD_NODELETE,value)){++pin_failed;return value;}
    while(table_lock.test_and_set(std::memory_order_acquire)){}
    for(size_t i=0;i<originals.size();++i)
        if(originals[i].load(std::memory_order_acquire)==value) {
            table_lock.clear(std::memory_order_release);return reinterpret_cast<void *>(callbacks[i]);
        }
    for(size_t i=0;i<originals.size();++i)if(!originals[i].load(std::memory_order_relaxed)) {
        originals[i].store(value,std::memory_order_release);table_lock.clear(std::memory_order_release);
        return reinterpret_cast<void *>(callbacks[i]);
    }
    table_lock.clear(std::memory_order_release);return value;
}

/** Restrict dynamic lookup adaptation to three identity queries and their Vulkan instance resolver. */
inline void *replacement(const char *name,void *value,bool from_resolver) {
    if(!value||!name)return value;
    if(!strcmp(name,"vkGetPhysicalDeviceProperties"))return bind(value,property_originals,property_replacements,from_resolver);
    if(!strcmp(name,"vkGetPhysicalDeviceProperties2")||!strcmp(name,"vkGetPhysicalDeviceProperties2KHR"))return bind(value,property2_originals,property2_replacements,from_resolver);
    if(!strcmp(name,"vkGetInstanceProcAddr"))return bind(value,resolver_originals,resolver_replacements,from_resolver);
    return value;
}

/** Preserve Bionic's real caller namespace and lookup errors; only successful whitelisted results are adapted. */
__attribute__((noinline)) inline void *lookup(void *handle,const char *name) {
    void *result=loader_lookup(handle,name,__builtin_return_address(0));++lookup_calls;
    return replacement(name,result);
}
}
