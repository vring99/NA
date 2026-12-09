int enter_file_view_namespace(const NamespaceRequest &request, const nativeprofile::file_view::Session &view,
                             bool mount_required,
                             nativeprofile::mount_isolation::Mode mode = nativeprofile::mount_isolation::Mode::legacy) {
    const int target_ns = view.verified_namespace(request.pid, request.uid, request.start_time);
    struct stat target{}, worker{};
    const bool isolated = target_ns >= 0 && !fstat(target_ns, &target) &&
        !stat("/proc/self/ns/mnt", &worker) && target.st_ino != worker.st_ino;
    if (!isolated) { if (target_ns >= 0) close(target_ns); return -11; }
    // Content views are already bound to this exact namespace in the kernel; no mount operation is needed.
    if (!mount_required) { close(target_ns); return 3; }
    if (setns(target_ns, CLONE_NEWNS)) { close(target_ns); return -12; }
    close(target_ns);
    if (mode == nativeprofile::mount_isolation::Mode::cpu_sysfs) {
        if (!nativeprofile::mount_isolation::privatize_cpu_parents()) return -13;
    } else if (mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr)) return -13;
    return 3;
}

        const bool cpu_sysfs_requested = !profile.cpu_sysfs.empty() && reserve_cpu && !request.child_zygote;
        const bool legacy_namespace_mounts = (property_edits_requested && !status->file_view_properties) ||
            (reserve_cpu && !profile.cpu_file.empty() && !cpu_view_ready);
        const bool namespace_mounts_required = cpu_sysfs_requested || legacy_namespace_mounts;
        const auto namespace_mount_mode = cpu_sysfs_requested && !legacy_namespace_mounts ?
            nativeprofile::mount_isolation::Mode::cpu_sysfs : nativeprofile::mount_isolation::Mode::legacy;
        /** Validate committed content views without changing propagation; retain isolation for real mount fallbacks. */
        const auto enter = [&] {
            const auto observed_ns = observed_clock_us();
            entered = !active ? -46 : status->file_view_properties ?
                enter_file_view_namespace(request, file_view, namespace_mounts_required, namespace_mount_mode) :
                !property_edits_requested && cpu_view_ready ?
                enter_file_view_namespace(request, cpu_view, namespace_mounts_required, namespace_mount_mode) :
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
