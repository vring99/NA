"""Compile the actual manual-binding parser and cache read boundary with isolated file observations."""
import argparse
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent

# Extract the production function without replacing its selection, validation or failure branches.
def declaration(source, signature):
    start = source.index(signature)
    end = source.index('{', start) + 1
    depth = 1
    while depth:
        depth += (source[end] == '{') - (source[end] == '}')
        end += 1
    return source[start:end]


# Compile and execute only the host fixture; never read device state or create a real packages.conf.
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--compiler', default='D:/mingw64/bin/g++.exe')
    args = parser.parse_args()
    output = args.output.resolve()
    if output.drive.lower() == 'c:':
        raise ValueError('Use the approved E:/codex-store scratch volume')
    output.mkdir(parents=True, exist_ok=False)
    prefix = r'''
#include "profile.hpp"
#include "cpu_data.hpp"
#include <cerrno>
#include <cstring>
#include <fstream>
#include <iostream>
#include <sys/stat.h>
using Json=nlohmann::ordered_json;
std::string file_text;
int file_kind=0, file_uid=0, file_mode=0600, read_count=0;
long long file_size=-1;
bool read_failed=false;
int checks=0, failures=0;
/** Record every invariant without turning one failed case into a misleading success. */
void check(bool value,const char* label){++checks;if(!value){++failures;std::cerr<<"FAIL "<<label<<"\n";}}
/** Model only the operating-system file metadata boundary. */
int fixture_lstat(const char*,struct stat* info){
    if(file_kind==0){errno=ENOENT;return -1;}
    if(file_kind==1){errno=EACCES;return -1;}
    std::memset(info,0,sizeof(*info));
    info->st_mode=(file_kind==3?S_IFDIR:(file_kind==4?0120000:S_IFREG))|file_mode;
    info->st_uid=file_uid;
    info->st_size=file_size<0?static_cast<decltype(info->st_size)>(file_text.size()):file_size;
    return 0;
}
namespace nativeprofile::auth {
constexpr const char* kStateDirectory="/fixture";
/** Return only fixture bytes; production authorization and ciphertext are not replaced or opened. */
std::string read_regular(const std::string&,size_t limit){++read_count;return read_failed||file_text.size()>limit?std::string{}:file_text;}
}
namespace nativeprofile::cache {
using Json=nlohmann::ordered_json;
'''
    cache = (ROOT / 'runtime/cache.hpp').read_text(encoding='utf-8')
    store = (ROOT / 'runtime/cache_store.hpp').read_text(encoding='utf-8')
    code = prefix + declaration(cache, 'inline bool valid_payload(') + '\n#define lstat fixture_lstat\n' + \
        declaration(store, 'inline bool read_package_bindings(') + '\n' + \
        declaration(store, 'inline bool apply_package_bindings(') + '\n#undef lstat\n}\n'
    code += r'''
/** Drive the real parser and root cache gate with independent malformed, changed and missing input. */
int main(int argc,char** argv){
    if(argc!=2)return 2;
    Json catalog;std::ifstream input(argv[1]);input>>catalog;
    Json config=catalog["config"];config["property_removal_groups"]=catalog["property_removal_groups"];
    Json original={{"config",config},{"cpu",catalog["cpu"]}};
    const auto profiles=config["profiles"];
    Json targets;
    auto parse=[&](const std::string& text){return nativeprofile::parse_package_bindings(text,profiles,targets);};
    const std::string line="com.tencent.tmgp.dfm=local_kirin_9030s";
    check(parse(line)&&targets.size()==1,"one literal mapping");
    check(targets[0]["profile"]=="local_kirin_9030s"&&targets[0]["user"]=="all","profile ID and user scope");
    check(parse(std::string("\xef\xbb\xbf")+" # comment\r\n "+line+" \r\ncom.liuzh.deviceinfo = local_kirin_9030s\r\n")&&targets.size()==2,"BOM CRLF whitespace and comments");
    check(parse("")&&targets.empty(),"empty text selects nothing");
    check(parse(" \n# comment\n\t")&&targets.empty(),"comments select nothing");
    for(const std::string& bad:{std::string("invalid"),std::string("com.test="),std::string("=local_kirin_9030s"),
        std::string("com.*=local_kirin_9030s"),std::string("com.1test=local_kirin_9030s"),
        std::string("com.test=missing"),std::string("com.test=local_kirin_9030s=extra"),line+"\n"+line,
        std::string("com.test=local_kirin_9030s\0garbage",39)}){
        check(!parse(bad)&&targets.empty(),"invalid file has no partial bindings");
    }
    check(!parse(std::string(65537,' '))&&targets.empty(),"bounded file size");
    std::string many;
    for(int i=0;i<513;++i)many+="com.test"+std::to_string(i)+"=local_kirin_9030s\n";
    check(!parse(many)&&targets.empty(),"bounded binding count");
    check(nativeprofile::cache::valid_payload(original),"real catalog fixture is valid");
    std::string error;
    Json payload=original;
    check(nativeprofile::cache::apply_package_bindings(payload,error)&&payload==original&&read_count==0,"missing supplement preserves every built-in rule");
    check(payload["cpu"]==original["cpu"]&&payload["config"]["profiles"]==profiles,"CPU data and profiles unchanged");
    file_kind=2;file_text="com.tencent.tmgp.dfm=oppo_pad4_pro_coloros\ncom.example.extra=local_kirin_9030s";payload=original;
    check(nativeprofile::cache::apply_package_bindings(payload,error)&&payload["config"]["targets"].size()==original["config"]["targets"].size()+1,"manual-only package is added");
    bool overridden=false;
    for(const auto& t:payload["config"]["targets"])if(t["package"]=="com.tencent.tmgp.dfm")overridden=t["profile"]=="oppo_pad4_pro_coloros";
    check(overridden,"manual profile wins an existing package conflict");
    Json scoped=original["config"];
    scoped["targets"][0]["enabled"]=false;scoped["targets"][0]["user"]=10;scoped["targets"][0]["cpu"]=false;
    Json scoped_manual;const auto scoped_package=scoped["targets"][0]["package"].get<std::string>();
    check(nativeprofile::parse_package_bindings(scoped_package+"=oppo_pad4_pro_coloros",profiles,scoped_manual)&&
        nativeprofile::merge_package_bindings(scoped,scoped_manual)&&scoped["targets"][0]["profile"]=="oppo_pad4_pro_coloros"&&
        !scoped["targets"][0]["enabled"].get<bool>()&&scoped["targets"][0]["user"]==10&&!scoped["targets"][0]["cpu"].get<bool>(),
        "conflict changes only profile and retains built-in user, enabled and CPU choices");
    Json manual;check(parse(file_text),"manual merge fixture parses");manual=targets;
    Json edited=payload["config"];edited["cpu_enabled"]=false;
    nativeprofile::strip_package_binding_overlays(edited,original["config"],manual);
    check(edited["targets"]==original["config"]["targets"]&&!edited["cpu_enabled"].get<bool>(),"settings save does not promote supplementary rules into built-ins");
    file_kind=0;payload=original;
    check(nativeprofile::cache::apply_package_bindings(payload,error)&&payload==original,"deleting supplement restores the original built-in snapshot");
    file_kind=2;file_text="";payload=original;
    check(nativeprofile::cache::apply_package_bindings(payload,error)&&payload==original,"empty supplement preserves built-ins");
    file_text=line;
    for(int kind:{1,3,4}){
        file_kind=kind;payload=original;
        check(!nativeprofile::cache::read_package_bindings(profiles,targets),"unreadable or nonregular supplement rejects");
        check(nativeprofile::cache::apply_package_bindings(payload,error)&&payload==original,"unreadable or nonregular supplement cannot disable built-ins");
    }
    file_kind=2;file_uid=10000;payload=original;
    check(nativeprofile::cache::apply_package_bindings(payload,error)&&payload==original,"nonroot supplement is ignored without changing built-ins");
    file_uid=0;file_mode=0644;payload=original;
    check(nativeprofile::cache::apply_package_bindings(payload,error)&&payload==original,"public supplement permissions cannot change built-ins");
    file_mode=0600;file_size=65537;payload=original;
    check(nativeprofile::cache::apply_package_bindings(payload,error)&&payload==original,"oversized supplement preserves built-ins");
    file_size=-1;read_failed=true;payload=original;
    check(nativeprofile::cache::apply_package_bindings(payload,error)&&payload==original,"failed read preserves built-ins");
    read_failed=false;file_text="com.test=unknown";payload=original;
    check(nativeprofile::cache::apply_package_bindings(payload,error)&&payload==original,"unknown extra profile does not affect built-ins");
    std::cout<<"checks="<<checks<<" failures="<<failures<<"\n";
    return failures?1:0;
}
'''
    fixture = output / 'package-bindings-host.cpp'
    fixture.write_text(code, encoding='utf-8')
    binary = output / 'package-bindings-host.exe'
    command = [args.compiler, '-std=c++17', '-O2', '-Wall', '-Wextra', '-Werror',
               '-static', '-static-libstdc++', '-static-libgcc',
               '-I', str(ROOT), '-I', str(ROOT / 'third_party/json/single_include/nlohmann'),
               str(fixture), '-o', str(binary)]
    result = subprocess.run(command, capture_output=True, text=True, encoding='utf-8', errors='replace')
    (output / 'compile.log').write_text(result.stdout + result.stderr, encoding='utf-8')
    if result.returncode:
        raise RuntimeError(result.stderr)
    run = subprocess.run([str(binary), str(ROOT.parents[1] / 'res/nativeprofile/config.json')],
                         capture_output=True, text=True, encoding='utf-8', errors='replace',
                         env={**os.environ, 'PATH': str(Path(args.compiler).parent) + os.pathsep + os.environ.get('PATH', '')})
    (output / 'execution.log').write_text(run.stdout + run.stderr, encoding='utf-8')
    print(run.stdout, end='')
    if run.returncode:
        raise RuntimeError('Host fixture exit=' + str(run.returncode) + '\n' + run.stderr)


if __name__ == '__main__':
    main()
