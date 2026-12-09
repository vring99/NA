"""Exercise actual backend discovery and restricted-worker routing with simulated kernel transports."""
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parent


def build_and_run(source, binary):
    """Use the available host compiler while preserving the real test code and its return status."""
    compiler = shutil.which('g++') or shutil.which('clang++')
    command = [compiler] if compiler else [str(ROOT/'build/toolchains/zig-windows-x86_64-0.13.0/zig.exe'),'c++']
    subprocess.run([*command,'-std=c++17','-O2','-I',str(ROOT),'-I',str(ROOT/'include'),str(source),'-o',str(binary)],check=True)
    subprocess.run([str(binary)],check=True)


def function(source, signature):
    """Extract a complete production gate instead of depending on the following comment's wording."""
    begin = source.index(signature)
    end = source.index('{',begin)+1
    depth = 1
    while depth:
        depth += (source[end]=='{')-(source[end]=='}')
        end += 1
    return source[begin:end]


def main():
    """Require ioctl-only discovery, descriptor reuse, built-in fallback, and truthful unavailable results."""
    out = ROOT/'build/plr110-612-20261110/backend-tests'
    out.mkdir(parents=True, exist_ok=True)
    source = (ROOT/'susfs.hpp').read_text().replace('#pragma once', '')
    source = source.replace('#include "runtime/susfs-control.hpp"', '')
    source = source.replace('#include <sys/syscall.h>', '').replace('#include <unistd.h>', '')
    harness = r'''
#include <cstdint>
#include <string>
#include <cstring>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#define CHECK(x) do { if (!(x)) { printf("failed line %d\n",__LINE__); return 1; } } while(0)
constexpr int SYS_reboot=142;
constexpr unsigned NP_SUSFS_CONTROL_QUERY=0;
struct np_susfs_control {};
static int managed_error, query_calls, fd_calls, legacy_calls, observed_fd;
static bool builtin, redirect=true;
namespace nativeprofile::susfs_control {
int query(np_susfs_control&) { ++query_calls; return managed_error; }
int call_channel(int fd, unsigned op, int, unsigned, uint64_t, const std::string&, const std::string&, np_susfs_control*) {
    ++fd_calls; observed_fd=fd; return managed_error;
}
}
long syscall(int, unsigned long, unsigned long, unsigned long command, void* data) {
    ++legacy_calls;
    if (builtin) {
        if(command==0x555e1UL) { memcpy(data,"v2.3.0",7); *(int32_t*)((char*)data+16)=0; }
        if(command==0x555e2UL) { if(redirect) strcpy((char*)data,"CONFIG_KSU_SUSFS_OPEN_REDIRECT"); *(int32_t*)((char*)data+8192)=0; }
    }
    return -1;
}
'''
    harness += source
    harness += r'''
int main() {
    auto result=nativeprofile::cpu_backend();
    CHECK(result.available && result.loadable && result.version=="installation-v1");
    CHECK(query_calls==1 && legacy_calls==0);
    result=nativeprofile::cpu_backend(37);
    CHECK(result.available && result.loadable && fd_calls==1 && observed_fd==37 && query_calls==1 && legacy_calls==0);
    managed_error=-2; builtin=true;
    result=nativeprofile::cpu_backend();
    CHECK(result.available && !result.loadable && result.version=="v2.3.0" && legacy_calls==2);
    redirect=false;
    CHECK(!nativeprofile::cpu_backend().available);
    builtin=false;
    for(int error : {-2,-13,-71,-129}) {
        managed_error=error;
        result=nativeprofile::cpu_backend();
        CHECK(!result.available && !result.loadable);
    }
    puts("PASS managed discovery, borrowed descriptor, built-in fallback, missing feature and errors");
}
'''
    cpp = out/'backend.cpp'
    cpp.write_text(harness)
    binary = out/'backend.exe'
    build_and_run(cpp,binary)
    runtime = (ROOT/'runtime/runtime_tail.inc').read_text()
    begin = runtime.index('int initialize_cpu(')
    end = runtime.index('#ifndef NATIVEPROFILE_STANDALONE',begin)
    assert 'supports_redirect(control)' in runtime[begin:end], 'worker must reuse its pre-opened control'
    condition = function(runtime,'bool cpu_condition_met_document(')+'\n'+function(runtime,'bool cpu_condition_met(')
    gating = r'''
#include <cstdio>
#include <string>
#include "profile.hpp"
#define CHECK(x) do { if (!(x)) { printf("failed line %d\n",__LINE__); return 1; } } while(0)
constexpr int F_OK=0;
static const char* kModule="/fixture";
static bool disabled, backend, data_valid=true;
static int probes;
// Substitute external state while executing the real configuration gate.
int access(const char*,int) { return disabled ? 0 : -1; }
bool supports_redirect(int=-1) { ++probes; return backend; }
bool valid_cpu(const std::string&) { return data_valid; }
namespace nativeprofile::cache { struct Snapshot { nlohmann::ordered_json cpu; }; }
'''+condition+r'''
int main() {
    auto config=nlohmann::ordered_json::parse(R"({"schema":1,"enabled":true,
        "profiles":{"fixture":{"label":"fixture","device":{"MODEL":"fixture"},"cpu":"fixture"}},
        "targets":[{"package":"com.example.fixture","profile":"fixture"}]})");
    nativeprofile::cache::Snapshot snapshot{ {{"fixture","CPU data"}} };
    CHECK(nativeprofile::valid_document(config));
    CHECK(cpu_condition_met(config.dump(),snapshot,false) && probes==0);
    CHECK(cpu_condition_met_document(config,snapshot,false) && probes==0);
    CHECK(!cpu_condition_met(config.dump(),snapshot) && probes==1);
    CHECK(!cpu_condition_met_document(config,snapshot) && probes==2);
    backend=true;
    CHECK(cpu_condition_met(config.dump(),snapshot) && probes==3);
    CHECK(cpu_condition_met_document(config,snapshot) && probes==4);
    config["enabled"]=false;
    CHECK(!cpu_condition_met(config.dump(),snapshot,false));
    CHECK(!cpu_condition_met_document(config,snapshot,false));
    config["enabled"]=true; disabled=true;
    CHECK(!cpu_condition_met(config.dump(),snapshot,false));
    CHECK(!cpu_condition_met_document(config,snapshot,false));
    disabled=false; data_valid=false;
    CHECK(!cpu_condition_met(config.dump(),snapshot,false));
    CHECK(!cpu_condition_met_document(config,snapshot,false));
    data_valid=true; snapshot.cpu.clear();
    CHECK(!cpu_condition_met(config.dump(),snapshot,false));
    CHECK(!cpu_condition_met_document(config,snapshot,false));
    CHECK(!cpu_condition_met("invalid json",snapshot,false));
    CHECK(!cpu_condition_met_document(nlohmann::ordered_json(),snapshot,false));
    CHECK(probes==4);
    puts("PASS app data-only gate and root live-backend enforcement");
}
'''
    cpp = out/'gate.cpp'
    cpp.write_text(gating)
    binary = out/'gate.exe'
    build_and_run(cpp,binary)
    assert 'cpu_condition_met_document(snapshot.config,snapshot,false)' in runtime
    assert 'cpu_condition_met_document(snapshot.config,snapshot)) profile.cpu_file.clear()' in runtime


if __name__ == '__main__':
    main()
