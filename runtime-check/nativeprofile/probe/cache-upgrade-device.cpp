#include "cache_store.hpp"
#include <cstdio>
static int checks, failures;
/** Exercise real AEAD across version, device, key and tampering boundaries. */
static void check(bool pass, const char *name) { ++checks; if (!pass) { ++failures; printf("FAIL %s\n",name); } }
/** Verify old-format behavior and upgrade-readable new records without touching installed state. */
int main() {
    using namespace nativeprofile;
    auth::Binding old{std::string(64,'a'),"0.5.63-release"}, current{old.device_hash,"0.5.66-release"};
    std::string key(32,'k'),salt(32,'s'),nonce(24,'n'),source(64,'b'),plain="{\"enabled\":true}",record,decoded;
    bool superseded=false;
    check(cache::encode_local(plain,source,old,key,salt,nonce,record),"encode original build");
    check(cache::decode_local(record,source,current,key,decoded,superseded) && decoded==plain && !superseded,"new build retains edits");
    auto other=current;other.device_hash=std::string(64,'c');
    check(!cache::decode_local(record,source,other,key,decoded,superseded),"other device rejected");
    check(!cache::decode_local(record,source,current,std::string(32,'x'),decoded,superseded),"other install key rejected");
    auto corrupt=record;corrupt[6]^=1;
    check(!cache::decode_local(corrupt,source,current,key,decoded,superseded),"build header tamper rejected");
    corrupt=record;corrupt.back()^=1;
    check(!cache::decode_local(corrupt,source,current,key,decoded,superseded),"ciphertext tamper rejected");
    check(cache::decode_local(record,std::string(64,'d'),current,key,decoded,superseded) && superseded && decoded.empty(),"new signed source supersedes local edits");
    for(size_t n:{size_t(0),size_t(4),size_t(5),size_t(40),size_t(148)})
        check(!cache::decode_local(record.substr(0,n),source,current,key,decoded,superseded),"truncated record rejected");
    std::string sealed; auto derived=cache::cache_key(key,old,salt);
    check(cache::encrypt(plain,derived,nonce,cache::associated_data(old)+"\n"+source,sealed),"legacy fixture seal");
    auto legacy="NPO2"+source+"NPC2"+salt+sealed;
    check(!cache::decode_local(legacy,source,current,key,decoded,superseded),"reproduce NPO2 upgrade failure");
    check(cache::decode_local(legacy,source,old,key,decoded,superseded) && decoded==plain,"signed previous build can recover NPO2");
    check(cache::encode_local(decoded,source,current,key,salt,nonce,record),"migrate recovered edits");
    other=current;other.build="0.6.0-release";
    check(cache::decode_local(record,source,other,key,decoded,superseded) && decoded==plain,"subsequent upgrade remains readable");
    printf("cache_upgrade_checks=%d failures=%d\n",checks,failures);return failures?1:0;
}
