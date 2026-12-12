#include "gpu-redaction-api.hpp"
#include "gpu-redaction.hpp"

/** Own every published callback in this independent image; retain no pointer into the Zygisk module. */
extern "C" __attribute__((visibility("default")))
int nativeprofile_gpu_redaction_install(uint32_t protocol, nativeprofile::gpu_redaction::RuntimeResult *output) {
    using namespace nativeprofile::gpu_redaction;
    if (protocol != runtime_protocol || !output || output->size != sizeof(RuntimeResult) ||
        output->protocol != runtime_protocol) return -1;
    if (native::initialized) return -2;
    const auto result = install(true);
    output->status = result.status;
    output->resident = result.resident;
    output->imports = result.imports;
    output->observers = result.observers;
    output->protection_errors = result.protection_errors;
    return 0;
}
