std::string prepared_properties_key_reference(const std::string &config, const NamespaceRequest &request,
                                    const nativeprofile::Profile &profile,
                                    const std::map<std::string, std::vector<Edit>> &edits) {
    auto areas = nlohmann::ordered_json::object();
    for (const auto &[path, changes] : edits) {
        auto &area = areas[path];
        area = nlohmann::ordered_json::array();
        for (const auto &edit : changes) area.push_back({{"key",edit.key},{"remove",edit.remove}});
    }
    return nlohmann::ordered_json{{"config",config},{"user",request.uid / 100000},{"profile",profile.key},
        {"properties",profile.properties},{"vendor",request.vendor_mask},{"vivo",request.vivo_mask},
        {"file_view",access(nativeprofile::install_names::device_path(nativeprofile::install_names::DeviceFileView).c_str(),F_OK) == 0},{"property_reload",request.property_reload},
        {"areas",std::move(areas)}}.dump();
}
