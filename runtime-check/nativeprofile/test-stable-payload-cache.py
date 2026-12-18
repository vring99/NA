"""Exercise the exact transaction-data orchestration used by the root cache daemon."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent


# Extract complete production declarations, keeping all cache and guard behavior intact.
def declaration(source, signature):
    start = source.index(signature)
    end = source.index('{', start) + 1
    depth = 1
    while depth:
        depth += (source[end] == '{') - (source[end] == '}')
        end += 1
    return source[start:end] + ';'


class StablePayloadCacheTest(unittest.TestCase):
    """Reuse must preserve fresh wire reads, byte guards, rejection, and generation isolation."""

    # Compile the production transaction seam and inject state/load races at its real boundaries.
    def test_actual_transaction_cache(self):
        source = (ROOT / 'runtime/cache_daemon.cpp').read_text(encoding='utf8')
        fixture = r'''
#include "profile.hpp"
#include <cstdio>
#include <string>
using Json=nlohmann::ordered_json;
''' + declaration(source, 'struct StablePayloadKey {') + '\n' + declaration(source, 'class StablePayloadCache {') + r'''
int checks=0, failures=0;
/** Record every failed invariant instead of stopping at the first cache case. */
void check(bool value,const char* label){++checks;if(!value){++failures;std::fprintf(stderr,"FAIL %s\n",label);}}
/** Drive real transaction boundaries with independently mutable source and device state. */
int main(){
    StablePayloadCache cache;
    StablePayloadKey key{std::string(64,'a'),"0.6.8-debug",std::string(64,'b')};
    int loads=0,serializations=0,guards=0;
    bool readable=true,stable=true;
    Json current={{"value",1}},payload,wire;
    std::string error;
    auto read=[&](const StablePayloadKey& generation){return cache.read(generation,
        [&](Json& result){++loads;if(!readable){error="signature_invalid";return false;}result=current;return true;},
        [&](const Json& result){++serializations;return Json{{"installation","fresh-wire"},{"payload",result}};},
        [&](const std::string& state){++guards;return stable&&state==generation.state;},payload,wire,error);};
    for(int i=0;i<8;++i){check(read(key),"stable request succeeds");check(payload==current&&wire["payload"]==current,"stable wire matches validated data");}
    check(loads==1,"unchanged ciphertext is decoded once");
    check(serializations==8&&guards==8,"every hit rereads wire and checks current bytes");
    auto next=key;next.state=std::string(64,'c');current["value"]=2;
    check(read(next)&&loads==2&&payload==current,"changed ciphertext reloads");
    auto device=next;device.device=std::string(64,'d');
    check(read(device)&&loads==3,"changed device cannot reuse data");
    auto build=device;build.build="0.6.8-release";
    check(read(build)&&loads==4,"changed build cannot reuse data");
    cache.clear();check(read(build)&&loads==5,"write invalidation forces a reload");
    stable=false;
    check(!read(build)&&error=="state_changed"&&payload.is_null()&&wire.is_null(),"race during a hit publishes nothing");
    stable=true;check(read(build)&&loads==6,"a raced hit invalidates ready data");
    auto damaged=build;damaged.state=std::string(64,'e');readable=false;
    check(!read(damaged)&&error=="signature_invalid"&&payload.is_null()&&wire.is_null(),"changed invalid ciphertext fails closed");
    readable=true;check(read(build)&&loads==8,"failed decode cannot retain an old success");
    auto raced=build;raced.state=std::string(64,'f');stable=false;
    check(!read(raced)&&payload.is_null()&&wire.is_null(),"race during first decode publishes nothing");
    stable=true;check(read(raced)&&loads==10,"a raced generation is decoded again");
    auto invalid=raced;invalid.state.clear();int before=loads;
    check(!read(invalid)&&error=="state_unavailable"&&loads==before,"unknown state cannot be cached");
    check(read(raced)&&loads==before+1,"unknown state discards ready data");
    invalid=raced;invalid.device.clear();
    check(!read(invalid)&&error=="state_unavailable","unknown device cannot reuse data");
    invalid=raced;invalid.build.clear();
    check(!read(invalid)&&error=="state_unavailable","unknown build cannot reuse data");
    if(failures)return 1;
    std::printf("PASS %d real transaction cache invariants\n",checks);
}
'''
        compiler = shutil.which('g++') or 'D:/mingw64/bin/g++.exe'
        with tempfile.TemporaryDirectory(prefix='na-stable-payload-') as temporary:
            folder = Path(temporary)
            cpp, binary = folder / 'fixture.cpp', folder / 'fixture.exe'
            cpp.write_text(fixture, encoding='utf8')
            built = subprocess.run([compiler, '-std=c++17', '-O2', '-static', '-I', str(ROOT),
                                    str(cpp), '-o', str(binary)], capture_output=True, timeout=90)
            self.assertEqual(built.returncode, 0, built.stderr.decode(errors='replace'))
            result = subprocess.run([str(binary)], capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
            print(result.stdout.decode())


if __name__ == '__main__':
    unittest.main()
