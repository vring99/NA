"""Exercise the actual runtime redirect selection with prepared descriptors and built-in fallback errors."""
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent


def main():
    """Compile the production decision function; substitute only kernel transport and backend discovery."""
    out = ROOT / 'build/cpu-control-channel-tests'
    out.mkdir(parents=True, exist_ok=True)
    source = (ROOT / 'runtime/runtime_tail.inc').read_text(encoding='utf-8')
    function = source[source.index('int register_process_redirect('):source.index('/** Verify the kernel API')]
    harness = r'''
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <string>
struct NamespaceRequest { int pid, uid; uint64_t start_time; };
static bool loadable;
static int kernel_result, legacy_calls, observed_fd, checks;
static constexpr int NP_SUSFS_CONTROL_ADD = 1, ANDROID_LOG_WARN = 5;
static constexpr const char *kTag = "fixture";
namespace nativeprofile {
struct Backend { bool loadable; };
static Backend cpu_backend() { return {loadable}; }
namespace susfs_control {
static int call_channel(int fd, int, int, unsigned, uint64_t, const std::string &, const std::string &) {
    observed_fd = fd; return fd < 0 ? fd : kernel_result;
}
}
}
static int register_redirect(const std::string &, const std::string &) { ++legacy_calls; return 1; }
static void __android_log_print(int, const char *, const char *, ...) {}
'''
    harness += function
    harness += r'''
int main() {
    const NamespaceRequest owner{123, 10001, 456};
    for (bool lkm : {false, true}) {
        loadable = lkm;
        for (int fd : {17, -ENOENT, -ENODEV, -ENOTTY, -EOPNOTSUPP, -EACCES, -EPERM, -EKEYREJECTED}) {
            legacy_calls = 0; kernel_result = 0;
            const int result = register_process_redirect(owner, "/proc/123/root/proc/cpuinfo", "/proc/fixture", fd);
            const bool legacy = !lkm && (fd == -ENOENT || fd == -ENODEV || fd == -ENOTTY || fd == -EOPNOTSUPP);
            if (observed_fd != fd || result != (fd >= 0 ? 2 : legacy ? 1 : -33) || legacy_calls != legacy) return 1;
            ++checks;
        }
    }
    for (int error : {-EACCES, -ESTALE, -ENOSPC}) {
        kernel_result = error; legacy_calls = 0;
        if (register_process_redirect(owner, "/proc/123/root/proc/cpuinfo", "/proc/fixture", 17) != -33 || legacy_calls) return 2;
        ++checks;
    }
    printf("PASS prepared-channel routing checks=%d\n", checks);
}
'''
    path = out / 'routing.cpp'
    path.write_text(harness, encoding='utf-8')
    binary = out / 'routing.exe'
    zig = ROOT / 'build/toolchains/zig-windows-x86_64-0.13.0/zig.exe'
    # Linux-only errno values are protocol outcomes in this Windows decision test.
    result = subprocess.run([str(zig), 'c++', '-std=c++17', '-O2', '-DEKEYREJECTED=129', '-DESTALE=116',
                             str(path), '-o', str(binary)], capture_output=True)
    (out / 'compile.log').write_bytes(result.stdout + result.stderr)
    if result.returncode:
        raise RuntimeError(result.stderr.decode(errors='replace'))
    result = subprocess.run([str(binary)], capture_output=True)
    (out / 'result.log').write_bytes(result.stdout + result.stderr)
    print(result.stdout.decode(errors='replace'), end='')
    raise SystemExit(result.returncode)


if __name__ == '__main__':
    main()
