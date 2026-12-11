"""Test exact snapshot orchestration; signature/digest spies check fresh calls, not cryptographic primitives."""
import argparse
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent


def declaration(source, signature, terminator=False):
    """Extract a complete production declaration without replacing its data or rejection branches."""
    begin = source.index(signature)
    end = source.index('{', begin) + 1
    depth = 1
    while depth:
        depth += (source[end] == '{') - (source[end] == '}')
        end += 1
    return source[begin:end] + (';' if terminator else '')


def main():
    """Compare real parser/verifier bodies and require less allocation work on identical repeated input."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference-control', action='store_true')
    parser.add_argument('--emit-only', action='store_true')
    parser.add_argument('--output', type=Path)
    parser.add_argument('--compiler', default=shutil.which('g++') or 'D:/mingw64/bin/g++.exe')
    args = parser.parse_args()
    source = (ROOT / 'runtime/cache.hpp').read_text(encoding='utf-8')
    constants = '\n'.join(re.findall(r'constexpr size_t k(?:Envelope|Install)Limit\s*=\s*[^;]+;', (ROOT / 'cache_crypto.hpp').read_text()))
    parts = [declaration(source, 'struct Snapshot {', True), declaration(source, 'inline bool valid_payload(')]
    has_cache = 'class ParsedSnapshotCache {' in source
    available = has_cache and not args.reference_control
    if has_cache:
        parts += [declaration(source, 'struct ParsedSnapshotWire {', True), declaration(source, 'class ParsedSnapshotCache {', True)]
    parts.append(declaration(source, 'inline bool verify('))
    fixture = r'''
#include "profile.hpp"
#include "cpu_data.hpp"
#include "compact_json.hpp"
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <new>
#include <string>
using Json=nlohmann::ordered_json;
bool count_allocations=false;size_t allocation_count=0;
/** Count actual allocations made by both unchanged and cached verifier paths. */
void* operator new(size_t size){if(count_allocations)++allocation_count;void* p=std::malloc(size?size:1);if(!p)throw std::bad_alloc();return p;}
/** Return fixture memory through the same allocator used by counted allocations. */
void operator delete(void* p)noexcept{std::free(p);}
/** Handle sized deallocation emitted by the host compiler. */
void operator delete(void* p,size_t)noexcept{std::free(p);}
namespace nativeprofile::auth {
using Json=nlohmann::ordered_json;
struct Binding{std::string device_hash,build;};
unsigned signature_calls=0;
/** Spy on the unchanged signature boundary; every verifier hit must still enter with the current key/token. */
bool signed_claims(const std::string& installation,const std::string& key,Json& claims,std::string& error,size_t limit,size_t){
    ++signature_calls;claims={};
    if(key!="fixture-key"||installation=="invalid-signature"||installation.size()>limit){error="signature_invalid";return false;}
    claims={{"protocol",installation=="wrong-protocol"?"other":"nativeprofile.install.v1"},
            {"module",installation=="wrong-module"?"other":"native_profile"},
            {"device_hash",std::string(64,installation=="wrong-device"?'b':'a')}};
    return true;
}
/** Keep claim comparison exact while allowing the test to change the live binding independently. */
bool string_claim(const Json& claims,const std::string& key,const std::string& expected){return claims.contains(key)&&claims[key].is_string()&&claims[key]==expected;}
/** Supply a deterministic revision oracle; this fixture does not claim to test SHA-256 itself. */
std::string sha256(const std::string& input){uint64_t value=1469598103934665603ULL;for(unsigned char c:input){value^=c;value*=1099511628211ULL;}char out[17];std::snprintf(out,sizeof(out),"%016llx",static_cast<unsigned long long>(value));return std::string(out)+out+out+out;}
}
namespace nativeprofile::cache {
''' + constants + '\n' + '\n'.join(parts) + r'''
}
#include "probe/snapshot-verify-reference.hpp"
using nativeprofile::cache::Snapshot;
#if HAS_PARSED_CACHE
nativeprofile::cache::ParsedSnapshotCache cache;
#endif
unsigned checks=0,failures=0;
/** Retain every invariant failure instead of hiding later rejection or ownership cases. */
void check(bool value,const char* label){++checks;if(!value){++failures;std::fprintf(stderr,"FAIL %s\n",label);}}
/** Exercise the production opt-in route, or the installed unmodified route for the red control. */
bool candidate(const std::string& wire,const std::string& key,const nativeprofile::auth::Binding& binding,Snapshot& snapshot,std::string& error){
#if HAS_PARSED_CACHE
    return nativeprofile::cache::verify(wire,key,binding,snapshot,error,&cache);
#else
    return nativeprofile::cache::verify(wire,key,binding,snapshot,error);
#endif
}
/** Compare every output field, error and signature-boundary call count with the installed source. */
void compare(const std::string& wire,const std::string& key,const nativeprofile::auth::Binding& binding){
    Snapshot expected,actual;expected.allow=actual.allow=true;expected.state_revision=actual.state_revision="stale";
    std::string old_error="old",new_error="new";
    const auto begin=nativeprofile::auth::signature_calls;
    const bool old_ok=nativeprofile::cache::verify_reference(wire,key,binding,expected,old_error);
    const auto middle=nativeprofile::auth::signature_calls;
    const bool new_ok=candidate(wire,key,binding,actual,new_error);
    const auto end=nativeprofile::auth::signature_calls;
    check(old_ok==new_ok&&old_error==new_error,"reference acceptance and error parity");
    check(expected.allow==actual.allow&&expected.config==actual.config&&expected.cpu==actual.cpu&&expected.envelope==actual.envelope&&expected.revision==actual.revision&&expected.state_revision==actual.state_revision,"complete independent snapshot parity");
    check(middle-begin==end-middle,"fresh signature boundary preserved on every hit and rejection");
}
/** Measure complete repeated verifier work; the public fixture replaces cryptography only at its existing boundary. */
double measure(bool reused,const std::string& wire,const nativeprofile::auth::Binding& binding){
    Snapshot output;std::string error;constexpr unsigned count=128;
    const auto start=std::chrono::steady_clock::now();
    for(unsigned i=0;i<count;++i){
        const bool ok=reused?candidate(wire,"fixture-key",binding,output,error):
            nativeprofile::cache::verify_reference(wire,"fixture-key",binding,output,error);
        if(!ok||!output.allow||output.envelope.size()!=wire.size())std::abort();
    }
    return std::chrono::duration<double,std::micro>(std::chrono::steady_clock::now()-start).count()/count;
}
/** Use a sizeable valid public-only fixture and independently mutate each trusted/untrusted boundary. */
int main(){
    Json properties=Json::object();for(unsigned i=0;i<400;++i)properties["ro.fixture.p"+std::to_string(i)]=std::string(64,'v');
    Json config={{"schema",1},{"enabled",true},{"cpu_enabled",true},{"profiles",{{"fixture",{{"label","fixture"},{"cpu","fixture"},{"properties",properties}}}}},
                 {"targets",Json::array({Json{{"package","io.nativeprofile.fixture"},{"profile","fixture"},{"user","all"}}})}};
    const std::string cpu="processor\t: 0\nCPU architecture: 8\nCPU implementer\t: 0x41\nHardware\t: Fixture\n"+std::string(128,' ');
    Json wire={{"installation","valid-installation"},{"payload",{{"config",config},{"cpu",{{"fixture",cpu}}}}}};
    const auto original=wire.dump();nativeprofile::auth::Binding binding{std::string(64,'a'),"fixture-build"};
    check(nativeprofile::cache::valid_payload(wire["payload"]),"large fixture is genuinely valid");
    for(unsigned i=0;i<8;++i)compare(original,"fixture-key",binding);
    compare(original,"different-key",binding);compare(original,"fixture-key",{std::string(64,'b'),"fixture-build"});
    compare(original,"fixture-key",{std::string(63,'a'),"fixture-build"});compare(original,"fixture-key",binding);
    for(const char* token:{"invalid-signature","wrong-protocol","wrong-module","wrong-device"}){auto changed=wire;changed["installation"]=token;compare(changed.dump(),"fixture-key",binding);compare(original,"fixture-key",binding);}
    for(const auto& malformed:std::vector<std::string>{"", "{", "null", "[]", "{}", std::string(nativeprofile::cache::kEnvelopeLimit+1,'x')})compare(malformed,"fixture-key",binding);
    for(unsigned variant=0;variant<9;++variant){auto changed=wire;
        if(variant==0)changed["installation"]=false;
        if(variant==1)changed.erase("payload");
        if(variant==2)changed["payload"]["extra"]=1;
        if(variant==3)changed["payload"]["config"]["enabled"]=false;
        if(variant==4)changed["payload"]["config"]["profiles"]["fixture"]["properties"]["ro.fixture.p0"]=std::string(92,'x');
        if(variant==5)changed["payload"]["cpu"]["fixture"]="short";
        if(variant==6)changed["payload"]["cpu"]["fixture"]=false;
        if(variant==7)changed["payload"]["cpu"].erase("fixture");
        if(variant==8)changed["extra"]=true;
        compare(changed.dump(),"fixture-key",binding);compare(original,"fixture-key",binding);
    }
    Json reordered={{"installation","valid-installation"},{"payload",{{"cpu",wire["payload"]["cpu"]},{"config",config}}}};
    compare(reordered.dump(),"fixture-key",binding);compare(" \n"+original+"\n ","fixture-key",binding);
    Snapshot first,second;std::string error;
    check(candidate(original,"fixture-key",binding,first,error),"first independent result exists");
    first.config["enabled"]=false;first.cpu["fixture"]="caller mutation";
    check(candidate(original,"fixture-key",binding,second,error)&&second.config==config&&second.cpu["fixture"]==cpu,"caller mutation cannot change cached data");
    Snapshot output;constexpr unsigned iterations=24;
    allocation_count=0;count_allocations=true;
    for(unsigned i=0;i<iterations;++i)nativeprofile::cache::verify_reference(original,"fixture-key",binding,output,error);
    count_allocations=false;const auto reference_allocations=allocation_count;
    candidate(original,"fixture-key",binding,output,error);
    allocation_count=0;const auto signatures_before=nativeprofile::auth::signature_calls;count_allocations=true;
    for(unsigned i=0;i<iterations;++i)candidate(original,"fixture-key",binding,output,error);
    count_allocations=false;const auto reused_allocations=allocation_count;
    check(nativeprofile::auth::signature_calls-signatures_before==iterations,"repeated reuse still verifies every signature boundary");
    check(reused_allocations*4<reference_allocations*3,"repeated identical input avoids reparsing and reserialization allocations");
    std::printf("snapshot_cache checks=%u failures=%u reference_allocations=%zu candidate_allocations=%zu signature_calls=%u cached_route=%d\n",checks,failures,reference_allocations,reused_allocations,nativeprofile::auth::signature_calls,HAS_PARSED_CACHE);
    const auto reference_a=measure(false,original,binding),candidate_a=measure(true,original,binding);
    const auto candidate_b=measure(true,original,binding),reference_b=measure(false,original,binding);
    std::printf("snapshot_parser_fixture_us reference_a=%.3f candidate_a=%.3f candidate_b=%.3f reference_b=%.3f crypto_boundary=spy\n",reference_a,candidate_a,candidate_b,reference_b);
    return failures?1:0;
}
'''
    if args.emit_only:
        if args.output is None:
            parser.error('--emit-only requires --output')
        args.output.mkdir(parents=True, exist_ok=True)
        (args.output / 'fixture.cpp').write_text('#define HAS_PARSED_CACHE ' + str(int(available)) + '\n' + fixture, encoding='utf-8')
        return 0
    with tempfile.TemporaryDirectory(prefix='na-snapshot-parser-') as temporary:
        folder = Path(temporary)
        cpp, binary = folder / 'fixture.cpp', folder / 'fixture.exe'
        cpp.write_text(fixture, encoding='utf-8')
        built = subprocess.run([args.compiler, '-std=c++17', '-O2', '-static', '-DHAS_PARSED_CACHE=' + str(int(available)), '-I', str(ROOT), str(cpp), '-o', str(binary)], capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=120)
        if built.returncode:
            print(built.stdout + built.stderr)
            return built.returncode
        result = subprocess.run([str(binary)], capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=30)
        print(result.stdout, end='')
        print(result.stderr, end='')
        return result.returncode


if __name__ == '__main__':
    raise SystemExit(main())
