"""Check real startup selection metadata and prepared keys without touching a device."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent


def declaration(source, signature, semicolon=False):
    """Extract the actual production declaration, including all its bounds and fallback logic."""
    begin = source.index(signature)
    end = source.index('{', begin) + 1
    depth = 1
    while depth:
        depth += (source[end] == '{') - (source[end] == '}')
        end += 1
    return source[begin:end] + (';' if semicolon else '')


class StartupDataTest(unittest.TestCase):
    """Preserve selection/key semantics while bounding work for the real large-profile pattern."""

    def test_actual_mapping_selection_and_prepared_key(self):
        """Exercise long area lists, legacy metadata, malformed frames and every key component."""
        runtime = (ROOT / 'runtime/runtime.cpp').read_text(encoding='utf-8')
        prepared = (ROOT / 'runtime/prepared-properties.hpp').read_text(encoding='utf-8')
        implementation = declaration(runtime, 'struct PropertyMappingSelection {', True)
        key = declaration(prepared, 'std::string prepared_properties_key(')
        reference = (ROOT / 'prepared-key-reference.hpp').read_text(encoding='utf-8')
        fixture = r'''
#include "json.hpp"
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <map>
#include <new>
#include <string>
#include <vector>
std::atomic<size_t> allocations{0};
/** Count actual key-construction allocations, not an implementation-specific loop counter. */
void *operator new(size_t size) {++allocations;void *value=std::malloc(size?size:1);if(!value)throw std::bad_alloc();return value;}
/** Match ordinary and sized allocation cleanup used by the host standard library. */
void operator delete(void *value) noexcept {std::free(value);}
/** Match ordinary and sized allocation cleanup used by the host standard library. */
void operator delete(void *value,size_t) noexcept {std::free(value);}
struct Edit {size_t offset;std::string key,value;bool remove=false;};
struct NamespaceRequest {uint32_t uid=10094,vendor_mask=7,vivo_mask=0,property_reload=1;};
namespace nativeprofile {
struct Profile {std::string key;std::vector<std::pair<std::string,std::string>> properties;};
namespace install_names {enum {DeviceFileView};std::string device_path(int){return "/fixture";}}
}
bool backend_available=true;
constexpr int F_OK=0;
/** Substitute only backend availability; all key generation and selection decisions remain production code. */
int access(const char *,int) {return backend_available?0:-1;}
''' + implementation + '\n' + reference + '\n' + key + r'''
int checks=0,failures=0;
/** Keep every regression visible, including performance contracts that fail on the original implementation. */
void check(bool value,const char *name){++checks;if(!value){++failures;std::fprintf(stderr,"FAIL %s\n",name);}}
/** Compare the old and new key equivalence relation without assuming either wire representation. */
void compare_keys(const std::string &config,const NamespaceRequest &request,const nativeprofile::Profile &profile,
    const std::map<std::string,std::vector<Edit>> &edits,const std::string &old_key,const std::string &new_key) {
    check((prepared_properties_key_reference(config,request,profile,edits)==old_key)==
        (prepared_properties_key(config,request,profile,edits)==new_key),"key components retain original equivalence");
}
/** Drive the actual large-area condition, metadata compatibility and deterministic key allocation budget. */
int main(){
    std::map<std::string,std::vector<Edit>> edits;
    for(int i=0;i<53;++i){char path[160];std::snprintf(path,sizeof(path),"/dev/__properties__/u:object_r:vendor_profile_area_%02d_prop:s0",i);edits[path].push_back({0,"ro.fixture",std::to_string(i)});}
    PropertyMappingSelection selection;selection.assign(edits);
    check(selection.size>0,"53 valid long area names retain selective remapping");
    for(const auto &entry:edits)check(selection.contains(entry.first),"each selected alias path remains covered");
    check(!selection.contains("/dev/__properties__/u:object_r:unrelated_prop:s0"),"large valid selection omits unrelated remaps");
    PropertyMappingSelection empty;check(empty.contains("any"),"absent metadata retains complete fallback");
    selection.size=sizeof(selection.paths)+1;check(selection.contains("any"),"oversized metadata retains complete fallback");
    selection={};selection.size=4;memcpy(selection.paths,"oops",4);check(selection.contains("any"),"unterminated metadata retains complete fallback");
    selection={};const std::string legacy="/dev/__properties__/u:object_r:legacy_prop:s0";
    memcpy(selection.paths,legacy.c_str(),legacy.size()+1);selection.size=legacy.size()+1;
    check(selection.contains(legacy)&&!selection.contains("other"),"existing full-path metadata remains readable");
    edits["outside/private"].push_back({0,"bad","bad"});selection.assign(edits);
    check(selection.size==0&&selection.contains("any"),"invalid source path retains complete fallback");
    edits.erase("outside/private");
    nativeprofile::Profile profile;profile.key="fixture";
    for(int i=0;i<508;++i)profile.properties.emplace_back("ro.fixture."+std::to_string(i),"value-"+std::to_string(i));
    NamespaceRequest request;
    const std::string config(45000,'x');
    const auto old_key=prepared_properties_key_reference(config,request,profile,edits);
    const auto new_key=prepared_properties_key(config,request,profile,edits);
    compare_keys(config,request,profile,edits,old_key,new_key);
    compare_keys(config+"x",request,profile,edits,old_key,new_key);
    auto changed_request=request;changed_request.uid+=100000;compare_keys(config,changed_request,profile,edits,old_key,new_key);
    changed_request=request;changed_request.vendor_mask^=1;compare_keys(config,changed_request,profile,edits,old_key,new_key);
    changed_request=request;changed_request.vivo_mask=1;compare_keys(config,changed_request,profile,edits,old_key,new_key);
    changed_request=request;changed_request.property_reload=0;compare_keys(config,changed_request,profile,edits,old_key,new_key);
    backend_available=false;compare_keys(config,request,profile,edits,old_key,new_key);backend_available=true;
    auto changed_profile=profile;changed_profile.key+="2";compare_keys(config,request,changed_profile,edits,old_key,new_key);
    changed_profile=profile;changed_profile.properties[0].second+="2";compare_keys(config,request,changed_profile,edits,old_key,new_key);
    changed_profile=profile;std::swap(changed_profile.properties[0],changed_profile.properties[1]);compare_keys(config,request,changed_profile,edits,old_key,new_key);
    auto changed_edits=edits;changed_edits.begin()->second[0].key+="2";compare_keys(config,request,profile,changed_edits,old_key,new_key);
    changed_edits=edits;changed_edits.begin()->second[0].remove=true;compare_keys(config,request,profile,changed_edits,old_key,new_key);
    changed_edits=edits;changed_edits.begin()->second[0].offset+=1;compare_keys(config,request,profile,changed_edits,old_key,new_key);
    changed_edits=edits;changed_edits.begin()->second[0].value+="2";compare_keys(config,request,profile,changed_edits,old_key,new_key);
    changed_request=request;changed_request.uid+=1;compare_keys(config,changed_request,profile,edits,old_key,new_key);
    allocations=0;
    const auto measured=prepared_properties_key(config,request,profile,edits);
    const auto allocated=allocations.load();
    check(measured==new_key,"allocation measurement retains key bytes");
    check(allocated<256,"large-profile prepared key avoids rebuilding a JSON object tree");
    std::printf("startup_data checks=%d failures=%d key_allocations=%zu\n",checks,failures,allocated);
    return failures?1:0;
}
'''
        compiler = shutil.which('g++') or shutil.which('clang++')
        self.assertIsNotNone(compiler)
        with tempfile.TemporaryDirectory(prefix='na-startup-data-') as directory:
            path=Path(directory);source=path/'fixture.cpp';binary=path/'fixture'
            source.write_text(fixture,encoding='utf-8')
            compiled=subprocess.run([compiler,'-std=c++17','-O2','-I',str(ROOT),str(source),'-o',str(binary)],capture_output=True,text=True)
            self.assertEqual(compiled.returncode,0,compiled.stdout+compiled.stderr)
            result=subprocess.run([str(binary)],capture_output=True,text=True,timeout=20)
            print(result.stdout,end='')
            self.assertEqual(result.returncode,0,result.stderr)


if __name__=='__main__':
    unittest.main()
