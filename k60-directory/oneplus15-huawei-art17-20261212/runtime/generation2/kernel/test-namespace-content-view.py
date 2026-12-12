"""Exercise actual runtime namespace-entry code with syscall spies; never mount or contact a phone."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent


def function(source, signature):
    """Extract one real production function body while retaining its actual syscall decisions."""
    start = source.index(signature)
    opening = source.index("{", start)
    depth = 1
    end = opening + 1
    while depth:
        if source[end] == "{":
            depth += 1
        elif source[end] == "}":
            depth -= 1
        end += 1
    return source[start:end]


class NamespaceContentViewTest(unittest.TestCase):
    """Require verified content views to preserve propagation while legacy mounts retain isolation."""

    def test_real_entry_and_worker_routes(self):
        """Run the real entry function and route lambda with failing identity and syscall controls."""
        source_path = Path(os.environ.get("NA_NAMESPACE_SOURCE", ROOT / "runtime/runtime_tail.inc"))
        source = source_path.read_text(encoding="utf-8")
        entry = function(source, "int enter_file_view_namespace(")
        opening = source.index("        const auto enter = [&]")
        closing = source.index("\n        };", opening) + len("\n        };")
        route = source[opening:closing].replace("const auto enter = [&]", "const auto enter_route = [&]")
        # The mount decision is part of the actual worker call site, rather than duplicated in the fixture.
        plan_start = source.find("        const bool legacy_namespace_mounts =")
        if plan_start < 0:
            plan_start = source.find("        const bool namespace_mounts_required =")
        plan = source[plan_start:opening] if plan_start >= 0 else ""
        fixture = r'''
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>
#define stat FixtureStat
#define fstat fixture_fstat
struct stat { uint64_t st_ino = 0; };
constexpr unsigned long MS_REC=16384, MS_PRIVATE=262144;
constexpr int CLONE_NEWNS=131072;
int namespace_calls=0, mount_calls=0, cpu_parent_calls=0, domain_calls=0, closed=0;
bool valid_owner=true, same_namespace=false, fail_stat=false, fail_enter=false, fail_mount=false;
struct NamespaceRequest { int pid=321, uid=10397; uint64_t start_time=99; unsigned child_zygote=0; };
namespace nativeprofile { namespace file_view {
struct Session {
    int verified_namespace(int, uint32_t, uint64_t) const { return valid_owner?17:-1; }
};
}}
namespace nativeprofile { namespace mount_isolation {
enum class Mode { legacy, cpu_sysfs };
bool privatize_cpu_parents() {++cpu_parent_calls;return !fail_mount;}
}}
int fstat(int, struct stat* value) {value->st_ino=42; return fail_stat?-1:0;}
int stat(const char*, struct stat* value) {value->st_ino=same_namespace?42:13;return 0;}
int close(int) {++closed;return 0;}
int setns(int,int) {++namespace_calls;return fail_enter?-1:0;}
int mount(const char*,const char*,const char*,unsigned long,const char*) {++mount_calls;return fail_mount?-1:0;}
uint64_t observed_clock_us(){return 10;}
uint64_t observed_namespace(){return 13;}
int prepare_mount_worker(){++domain_calls;return 3;}
int enter_app_namespace(const NamespaceRequest&,const std::string&) {
    ++namespace_calls; ++mount_calls; return 1;
}
''' + entry + r'''
struct Status {bool file_view_properties=false;int namespace_path=0;uint64_t namespace_inode=0,namespace_us=0,domain_us=0;};
int run_route(bool properties, bool file_properties, bool cpu, bool cpu_ready, bool active=true,
              bool sysfs=false, bool child_zygote=false) {
    const bool property_edits_requested=properties, reserve_cpu=cpu, cpu_view_ready=cpu_ready;
    struct Profile {std::string cpu_file;std::vector<int> cpu_sysfs;}
        profile{cpu?"cpu.txt":"",sysfs?std::vector<int>{1}:std::vector<int>{}};
    NamespaceRequest request;
    request.child_zygote=child_zygote;
    Status data;auto* status=&data;status->file_view_properties=file_properties;
    nativeprofile::file_view::Session file_view,cpu_view;
    std::string name="com.example.fixture:worker";
    int entered=-46,namespace_check=-46;
''' + plan + "\n" + route + r'''
    return enter_route();
}
void check(bool value,const char* label) {
    if(!value){std::fprintf(stderr,"FAIL %s\n",label);std::exit(1);}
}
void reset() {namespace_calls=mount_calls=cpu_parent_calls=domain_calls=closed=0;valid_owner=true;same_namespace=fail_stat=fail_enter=fail_mount=false;}
int main() {
    reset();check(run_route(false,false,true,true)>0,"CPU content view accepted");
    check(!namespace_calls&&!mount_calls&&!domain_calls,"CPU view performs no namespace/propagation/domain mutation");
    check(closed==1,"CPU view closes pinned namespace");
    reset();check(run_route(true,true,false,false)>0,"property content view accepted");
    check(!namespace_calls&&!mount_calls&&!domain_calls,"property view performs no mount mutation");
    reset();check(run_route(true,true,true,true)>0,"combined content views accepted");
    check(!namespace_calls&&!mount_calls&&!domain_calls,"combined content views preserve mount tree");
    reset();check(run_route(false,false,true,false)>0,"legacy CPU accepted");
    check(namespace_calls==1&&mount_calls==1&&domain_calls==1,"legacy CPU retains isolation");
    reset();check(run_route(true,false,true,true)>0,"property mount fallback accepted");
    check(namespace_calls==1&&mount_calls==1&&domain_calls==1,"property mount fallback retains isolation");
    reset();check(run_route(true,true,true,false)>0,"mixed property view and legacy CPU accepted");
    check(namespace_calls==1&&mount_calls==1&&domain_calls==1,"mixed legacy CPU retains isolation");
    reset();valid_owner=false;check(run_route(false,false,true,true)<0,"stale owner denied");
    check(!namespace_calls&&!mount_calls&&!domain_calls,"stale owner makes no mutation");
    reset();same_namespace=true;check(run_route(false,false,true,true)<0,"shared worker namespace denied");
    check(!namespace_calls&&!mount_calls&&!domain_calls,"shared namespace makes no mutation");
    reset();fail_stat=true;check(run_route(false,false,true,true)<0,"failed namespace stat denied");
    reset();check(run_route(false,false,true,true,false)<0,"disabled runtime denied");
    check(!namespace_calls&&!mount_calls&&!domain_calls,"disabled runtime makes no mutation");
    reset();fail_enter=true;check(run_route(true,true,true,false)==-12,"setns failure retained");
    check(!mount_calls&&!domain_calls,"failed setns makes no mount mutation");
    reset();fail_mount=true;check(run_route(true,true,true,false)==-13,"legacy isolation failure retained");
    check(!domain_calls,"failed legacy isolation never changes domain");
    reset();check(run_route(true,true,true,true,true,true)>0,"kernel CPU sysfs scope accepted");
    check(!namespace_calls&&!cpu_parent_calls&&!mount_calls&&!domain_calls,
          "kernel CPU tree adds no namespace or propagation mutation");
    reset();check(run_route(false,false,true,true,true,true)>0,"kernel CPU-only sysfs scope accepted");
    check(!namespace_calls&&!cpu_parent_calls&&!mount_calls&&!domain_calls,
          "kernel CPU-only tree avoids staging and root privatization");
    reset();check(run_route(true,true,true,false,true,true)>0,"CPU tree with legacy proc accepted");
    check(namespace_calls==1&&mount_calls==1&&!cpu_parent_calls&&domain_calls==1,
          "legacy proc keeps its existing isolation scope");
    reset();check(run_route(true,false,true,true,true,true)>0,"CPU tree with legacy properties accepted");
    check(namespace_calls==1&&mount_calls==1&&!cpu_parent_calls&&domain_calls==1,
          "legacy properties keep their existing isolation scope");
    reset();check(run_route(true,true,true,true,true,true,true)>0,"child zygote retains content-only route");
    check(!namespace_calls&&!mount_calls&&!cpu_parent_calls&&!domain_calls,
          "child zygote never receives CPU sysfs mount scope");
    reset();valid_owner=false;check(run_route(true,true,true,true,true,true)<0,"CPU tree rejects stale owner");
    check(!namespace_calls&&!mount_calls&&!cpu_parent_calls&&!domain_calls,
          "stale CPU tree owner makes no propagation change");
    reset();fail_enter=true;check(run_route(true,true,true,false,true,true)==-12,"legacy CPU retains setns failure");
    check(!mount_calls&&!cpu_parent_calls&&!domain_calls,"failed CPU tree entry makes no propagation change");
    reset();fail_mount=true;check(run_route(true,true,true,true,true,true)>0,"kernel CPU route needs no mount syscall");
    check(!cpu_parent_calls&&!mount_calls&&!domain_calls,
          "mount failure cannot trigger an unnecessary kernel CPU fallback");
    std::puts("PASS real worker routes: content views preserve mount propagation; legacy isolation and failure checks retained");
}
'''
        compiler = shutil.which("g++") or r"D:\mingw64\bin\g++.exe"
        with tempfile.TemporaryDirectory(prefix="na-content-view-") as temporary:
            folder = Path(temporary)
            file = folder / "fixture.cpp"
            file.write_text(fixture, encoding="utf-8")
            binary = folder / "fixture.exe"
            build = subprocess.run([compiler, "-std=c++17", "-O0", "-static",
                                    str(file), "-o", str(binary)], capture_output=True, timeout=90)
            self.assertEqual(build.returncode, 0, build.stderr.decode("utf-8", errors="replace"))
            print("namespace_fixture_compiled", flush=True)
            result = subprocess.run([str(binary)], capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", errors="replace"))
            print(result.stdout.decode("utf-8"))


if __name__ == "__main__":
    unittest.main()
