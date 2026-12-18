"""Exercise the real profile setup and verifier with the observed removed-vendor-key state."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent


# Extract a complete production function without replacing its verification logic.
def method(source, signature):
    start = source.index(signature)
    end = source.index("{", start) + 1
    depth = 1
    while depth:
        depth += (source[end] == "{") - (source[end] == "}")
        end += 1
    return source[start:end]


# Keep the actual setup statements from each runtime entry path under test.
def section(source, start, end, offset=0):
    first = source.index(start, offset)
    return source[first:source.index(end, first)]


class StartupPropertyContractTest(unittest.TestCase):
    """An absent removed key cannot also be a mandatory empty assignment."""

    # Compile complete guarded setup blocks and the real verifier against the captured lookup state.
    def test_setup_and_verification_agree_after_vendor_removal(self):
        runtime = (ROOT / "runtime/runtime.cpp").read_text(encoding="utf-8")
        tail = (ROOT / "runtime/runtime_tail.inc").read_text(encoding="utf-8")
        app = method(tail[tail.index("void preAppSpecialize("):],
                     "if (nativeprofile::property_view_requested(profile_))")
        companion = section(tail, "omit_unavailable_version_aliases(profile);",
                            "if (request.cpu_requested")
        standalone = section(tail, "omit_unavailable_version_aliases(profile);",
                             'printf("matched=', tail.index("#ifdef NATIVEPROFILE_STANDALONE"))
        fixture = r'''
#include <cstdio>
#include <cstdlib>
#include <map>
#include <string>
#include "vendor_identity.hpp"
std::map<std::string,std::string> observed;
int failures=0;
constexpr int ANDROID_LOG_WARN=1;
constexpr const char* kTag="test";
#define NP_DEBUG_LOG(...) ((void)0)
template<typename... T> void __android_log_print(T...) {}
/** Replay actual getter visibility without treating a missing key as an empty value. */
bool read_property_value(const char* key,std::string& value) {
    value.clear();const auto found=observed.find(key);
    if(found==observed.end())return false;
    value=found->second;return true;
}
/** Suppress diagnostic-only mapping inspection in this getter-contract fixture. */
void observe_property_view(const std::string&,const std::string&) {}
/** Keep unrelated version-alias probing outside the removed-vendor-key regression. */
void omit_unavailable_version_aliases(nativeprofile::Profile&) {}
/** Replay the root-side vendor keys observed on the OnePlus reproduction. */
uint32_t vendor_identity_mask(const nativeprofile::Profile&){return 7;}
/** Exercise the equivalent legacy Vivo route as well. */
uint32_t vivo_identity_mask(const nativeprofile::Profile&){return 15;}
''' + method(runtime, "bool properties_match(") + r'''
/** Use the exact app-side setup performed before UID/domain specialization. */
void setup_app(nativeprofile::Profile& profile_) {
    uint32_t vendor_mask_=0,vivo_mask_=0;
''' + app + r'''
    (void)vendor_mask_;(void)vivo_mask_;
}
/** Use the exact authenticated companion-side setup before generating its property view. */
void setup_companion(nativeprofile::Profile& profile) {
    struct {uint32_t vendor_mask=7,vivo_mask=15;} request;
''' + companion + r'''
    (void)request;
}
/** Use the exact standalone diagnostic setup so it follows the runtime contract. */
void setup_standalone(nativeprofile::Profile& profile) {
''' + standalone + r'''
}
/** Construct ordinary explicit assignments, preserving the distinction between missing and empty. */
nativeprofile::Profile configured(const char* brand="HUAWEI") {
    nativeprofile::Profile profile;profile.matched=true;
    nativeprofile::set_property(profile,"ro.product.brand",brand);
    nativeprofile::set_property(profile,"ro.product.model","VYG-AL00");
    for(const auto& item:profile.properties)profile.explicit_properties.insert(item.first);
    return profile;
}
/** Report every violated startup contract before terminating the fixture. */
void check(bool ok,const std::string& label) {
    if(!ok){std::fprintf(stderr,"FAIL %s\n",label.c_str());++failures;}
}
/** Replay assignment, removal, explicit-empty, missing-required and rollback cases at every entry. */
int main() {
    using Setup=void(*)(nativeprofile::Profile&);
    const std::pair<const char*,Setup> paths[]={{"app",setup_app},{"companion",setup_companion},{"standalone",setup_standalone}};
    for(const auto& path:paths) {
        auto profile=configured();path.second(profile);
        nativeprofile::VendorRemovalPolicy removal(profile);
        check(removal.removes("ro.vendor.oplus.regionmark","CN"),std::string(path.first)+" retains OPLUS removal");
        check(removal.removes("persist.sys.identifierid.supported","1"),std::string(path.first)+" retains Vivo removal");
        observed={{"ro.product.brand","HUAWEI"},{"ro.product.model","VYG-AL00"}};
        check(properties_match(profile),std::string(path.first)+" accepts actual successful removal");
        check(profile.properties.size()==2,std::string(path.first)+" keeps removal-only keys out of required assignments");
        observed.erase("ro.product.model");
        check(!properties_match(profile),std::string(path.first)+" rejects missing required assignment");

        profile=configured();
        nativeprofile::set_property(profile,"ro.vendor.oplus.regionmark","");
        profile.explicit_properties.insert("ro.vendor.oplus.regionmark");path.second(profile);
        observed={{"ro.product.brand","HUAWEI"},{"ro.product.model","VYG-AL00"}};
        check(!properties_match(profile),std::string(path.first)+" rejects absent explicit-empty assignment");
        observed["ro.vendor.oplus.regionmark"]="";
        check(properties_match(profile),std::string(path.first)+" accepts present explicit-empty assignment");
        observed["ro.vendor.oplus.regionmark"]="CN";
        check(!properties_match(profile),std::string(path.first)+" rejects wrong explicit value");
        check(!nativeprofile::VendorRemovalPolicy(profile).removes("ro.vendor.oplus.regionmark","CN"),
              std::string(path.first)+" keeps explicit assignments authoritative");

        auto original=configured("OnePlus");original.matched=false;original.explicit_properties.clear();
        path.second(original);
        observed={{"ro.product.brand","OnePlus"},{"ro.product.model","VYG-AL00"}};
        check(properties_match(original),std::string(path.first)+" restores unmodified original getters");
    }
    if(failures)return 1;
    std::puts("PASS 30 startup assignment/removal/verifier contracts across app, companion and standalone paths");
}
'''
        compiler = shutil.which("g++") or "D:/mingw64/bin/g++.exe"
        with tempfile.TemporaryDirectory(prefix="na-startup-contract-") as temporary:
            folder = Path(temporary)
            source = folder / "fixture.cpp"
            binary = folder / "fixture.exe"
            source.write_text(fixture, encoding="utf-8")
            built = subprocess.run([compiler, "-std=c++17", "-O0", "-static", "-I", str(ROOT),
                                    str(source), "-o", str(binary)], capture_output=True, timeout=90)
            self.assertEqual(built.returncode, 0, built.stderr.decode(errors="replace"))
            result = subprocess.run([str(binary)], capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
            print(result.stdout.decode())


if __name__ == "__main__":
    unittest.main()
