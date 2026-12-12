#include "gpu-redaction-api.hpp"
#include "gpu-redaction.hpp"

/** Own callbacks and a bounded copy of selected-profile metadata in this image; retain no pointer into Zygisk. */
extern "C" __attribute__((visibility("default")))
int nativeprofile_gpu_redaction_install(uint32_t protocol, int driver_control,
                                       const nativeprofile::gpu_redaction::RuntimeMetadata *metadata,
                                       nativeprofile::gpu_redaction::RuntimeResult *output) {
    using namespace nativeprofile::gpu_redaction;
    if (protocol != runtime_protocol || !output || output->size != sizeof(RuntimeResult) ||
        output->protocol != runtime_protocol) return -1;
    if (native::initialized) return -2;
    if (!metadata || !configure_metadata(*metadata)) return -3;
    // The token offers no transaction or rule ioctls; ownership is independently checked by the kernel.
    const int token = driver_control >= 0 ? fcntl(driver_control, F_DUPFD_CLOEXEC, 0) : -1;
    native::driver::control.store(token, std::memory_order_release);
    const auto result = install(true);
    output->status = result.status;
    output->resident = result.resident;
    output->imports = result.imports;
    output->observers = result.observers;
    output->protection_errors = result.protection_errors;
    if (token >= 0 && result.status == 1 && native::driver::renderer_ready.load(std::memory_order_acquire) &&
        !ioctl(token, NA_GPU_DRIVER_ENABLE, 0UL)) output->device_metadata = 1;
    else if (token >= 0) {
        (void)ioctl(token, NA_GPU_DRIVER_DISABLE, 0UL);
        native::driver::control.store(-1, std::memory_order_release);
        close(token);
    }
    return 0;
}
