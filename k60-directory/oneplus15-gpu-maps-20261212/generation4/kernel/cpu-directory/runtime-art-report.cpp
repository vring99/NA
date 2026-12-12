#include "../json.hpp"
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <string>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

/** Receive real reports and verify actual ordinary/isolated identities; never supply a tree or alter target routing. */
int main(int argc, char **argv) {
    using Json = nlohmann::ordered_json;
    if (argc != 4 || getuid() || std::strlen(argv[1]) != 12 ||
        (std::strcmp(argv[3], "32") && std::strcmp(argv[3], "64"))) return 2;
    for (const char *part = argv[1]; *part; ++part)
        if (!(*part >= 'a' && *part <= 'f') && !(*part >= '0' && *part <= '9')) return 3;
    const int socket = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (socket < 0) return 4;
    const timeval timeout{25, 0};
    setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    const auto name = "na.sysfs.runtime." + std::string(argv[1]);
    std::memcpy(address.sun_path + 1, name.data(), name.size());
    if (connect(socket, reinterpret_cast<sockaddr *>(&address),
        offsetof(sockaddr_un, sun_path) + name.size() + 1)) { close(socket); return 5; }
    const int output = open(argv[2], O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (output < 0) { close(socket); return 6; }
    ucred peer{};
    socklen_t length = sizeof(peer);
    bool valid = !getsockopt(socket, SOL_SOCKET, SO_PEERCRED, &peer, &length) && length == sizeof(peer);
    unsigned failures = 0;
    for (const char *process : {"ordinary", "isolated"}) {
        std::string raw;
        char byte = 0;
        while (raw.size() < 1024 * 1024) {
            const auto count = read(socket, &byte, 1);
            if (count < 0 && errno == EINTR) continue;
            if (count != 1) break;
            raw += byte;
            if (byte == '\n') break;
        }
        if (raw.empty() || raw.back() != '\n') { valid = false; break; }
        size_t offset = 0;
        while (offset < raw.size()) {
            const auto count = write(output, raw.data() + offset, raw.size() - offset);
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) { valid = false; break; }
            offset += static_cast<size_t>(count);
        }
        try {
            const auto frame = Json::parse(raw);
            const auto &result = frame.at("result");
            const bool ordinary = std::string(process) == "ordinary";
            const int uid = result.value("uid", 0), pid = result.value("pid", 0);
            const auto context = result.value("selinux", std::string());
            const bool domain = ordinary ? context.rfind("u:r:untrusted_app", 0) == 0 :
                context.rfind("u:r:isolated_app", 0) == 0;
            const bool process_identity = ordinary ? pid == peer.pid && uid == static_cast<int>(peer.uid) :
                pid > 0 && pid != peer.pid && uid % 100000 >= 90000;
            const bool identity = result.value("real_ART", false) &&
                result.value("abi_bits", 0) == std::atoi(argv[3]) && uid >= 10000 && domain && process_identity;
            valid = valid && frame.value("process", "") == process && identity &&
                result.contains("checks") && result["checks"].is_number_unsigned() &&
                result.contains("failures") && result["failures"].is_number_unsigned();
            if (result.contains("failures") && result["failures"].is_number_unsigned())
                failures += result["failures"].get<unsigned>();
            else ++failures;
            std::printf("RUNTIME_ART process=%s pid=%d uid=%d bits=%d checks=%u failures=%u identity=%d\n",
                process, result.value("pid", 0), result.value("uid", 0), result.value("abi_bits", 0),
                result.value("checks", 0U), result.value("failures", 1U), identity);
        } catch (...) { valid = false; }
    }
    close(output); close(socket);
    std::printf("RUNTIME_ART reports_valid=%d failures=%u reader_supplied_tree=false duck_acceptance=false\n",
        valid, failures);
    return valid && !failures ? 0 : 1;
}
