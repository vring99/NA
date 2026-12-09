int enter_file_view_namespace(const NamespaceRequest &request, const nativeprofile::file_view::Session &view,
                             bool mount_required) {
    const int target_ns = view.verified_namespace(request.pid, request.uid, request.start_time);
    struct stat target{}, worker{};
    const bool isolated = target_ns >= 0 && !fstat(target_ns, &target) &&
        !stat("/proc/self/ns/mnt", &worker) && target.st_ino != worker.st_ino;
    if (!isolated) { if (target_ns >= 0) close(target_ns); return -11; }
    // Content views are already bound to this exact namespace in the kernel; no mount operation is needed.
    if (!mount_required) { close(target_ns); return 3; }
    if (setns(target_ns, CLONE_NEWNS)) { close(target_ns); return -12; }
    close(target_ns);
    if (mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr)) return -13;
    return 3;
}

        const bool namespace_mounts_required = (!profile.cpu_sysfs.empty() && reserve_cpu && !request.child_zygote) ||
            (property_edits_requested && !status->file_view_properties) ||
            (reserve_cpu && !profile.cpu_file.empty() && !cpu_view_ready);
        /** Validate committed content views without changing propagation; retain isolation for real mount fallbacks. */
        const auto enter = [&] {
            const auto observed_ns = observed_clock_us();
            entered = !active ? -46 : status->file_view_properties ?
                enter_file_view_namespace(request, file_view, namespace_mounts_required) :
                !property_edits_requested && cpu_view_ready ?
                enter_file_view_namespace(request, cpu_view, namespace_mounts_required) :
                enter_app_namespace(request, name.substr(0, name.find(':')));
            namespace_check = entered;
            status->namespace_path = entered;
            status->namespace_inode = observed_namespace();
            status->namespace_us = observed_clock_us() - observed_ns;
            const auto observed_domain = observed_clock_us();
            if (entered > 0 && namespace_mounts_required) entered = prepare_mount_worker();
            status->domain_us = observed_clock_us() - observed_domain;
            return entered;
        };
