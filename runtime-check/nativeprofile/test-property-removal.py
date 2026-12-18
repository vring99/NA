"""Exercise configured property removals through the real C++ and PHP validators."""
import argparse
import json
import os
from pathlib import Path
import subprocess

ROOT = Path(__file__).resolve().parent


def main():
    """Verify source-only groups, original identity caching, production planning and signed payload round-trips."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--compiler', type=Path, default=Path('D:/mingw64/bin/g++.exe'))
    parser.add_argument('--php', default='D:/phpstudy_pro/Extensions/php/php8.0.2nts/php.exe')
    parser.add_argument('--runtime-source', type=Path, default=ROOT / 'runtime/runtime.cpp')
    parser.add_argument('--output', type=Path, default=ROOT / 'build/property-removal-tests')
    args = parser.parse_args()
    output = args.output
    output.mkdir(parents=True, exist_ok=True)
    binary = output / 'property-removal.exe'
    command = [str(args.compiler)]
    if args.compiler.stem.lower() == 'zig':
        command.append('c++')
    command += ['-std=c++17', '-O0', '-static-libgcc', '-static-libstdc++', '-I', str(ROOT),
                str(ROOT / 'probe/property-removal-host.cpp'), '-o', str(binary)]
    subprocess.run(command, check=True)
    environment = dict(os.environ)
    environment['PATH'] = str(args.compiler.parent) + os.pathsep + environment.get('PATH', '')
    subprocess.run([str(binary), str(ROOT.parents[1] / 'res/nativeprofile/config.json')], env=environment, check=True)
    source = args.runtime_source.read_text(encoding='utf-8')
    start = source.index('std::map<std::string, std::vector<Edit>> profile_edits(')
    end = source.index('/** Read a bounded regular config file', start)
    (output / 'property-removal-runtime.inc').write_text(source[start:end], encoding='utf-8')
    tail = (ROOT / 'runtime/runtime_tail.inc').read_text(encoding='utf-8')
    marker = '} else if (!property_edits_requested) {'
    start = tail.index(marker) + len(marker)
    end = tail.index('} else if (status->file_view_properties)', start)
    (output / 'property-removal-no-edits.inc').write_text(tail[start:end], encoding='utf-8')
    runtime_command = command[:]
    runtime_command[-3:] = [str(ROOT / 'probe/property-removal-runtime-host.cpp'), '-o',
                           str(output / 'property-removal-runtime.exe')]
    runtime_command += ['-I', str(output)]
    subprocess.run(runtime_command, check=True)
    subprocess.run([str(output / 'property-removal-runtime.exe')], env=environment, check=True)
    cache = (ROOT / 'runtime/property-edit-plan-cache.hpp').read_text(encoding='utf-8')
    start = cache.index('struct Key {')
    end = cache.index('\n};', start) + len('\n};')
    key_source = '#include "vendor_identity.hpp"\n#include <cstdio>\nnamespace nativeprofile::property_plan {\n'
    key_source += cache[start:end] + '\n}\n'
    key_source += r'''
static unsigned checks = 0, failures = 0;
/** Report real cache-key decisions against independently observed removal behavior. */
static void check(bool passed, const char *message) {
    ++checks; if (!passed) { ++failures; std::printf("FAIL %s\n", message); }
}
/** Prevent legacy/grouped views and different effective source-brand rules from sharing an edit plan. */
int main() {
    using Json = nlohmann::ordered_json;
    const nativeprofile::DeviceIdentity source{"Acme","Acme"};
    Json config = {{"schema",1},{"enabled",true},{"profiles",{{"test",{
        {"properties",{{"ro.product.brand","HUAWEI"}}},{"remove_property_keywords",Json::array()}}}}},
        {"targets",{{{"package","dev.test.app"},{"profile","test"},{"user",0}}}}};
    auto legacy = nativeprofile::select_profile(config.dump(),"dev.test.app",0,"",source);
    const nativeprofile::property_plan::Key legacy_key(legacy);
    check(nativeprofile::VendorRemovalPolicy(legacy).removes("ro.vivo.feature"),"legacy policy still requests vendor cleanup");
    config["profiles"]["test"]["remove_property_groups"] = Json::array();
    auto grouped = nativeprofile::select_profile(config.dump(),"dev.test.app",0,"",source);
    check(!nativeprofile::VendorRemovalPolicy(grouped).removes("ro.vivo.feature"),"empty group selection disables legacy vendor defaults");
    check(!legacy_key.matches(grouped),"group mode invalidates equal flat lists from legacy mode");
    const nativeprofile::property_plan::Key grouped_key(grouped);
    check(grouped_key.matches(grouped),"identical resolved group input can reuse its plan");
    config["property_removal_groups"]["arbitrary"] = {
        {"brands",{"HUAWEI"}},{"keywords",{"mystery_vendor"}},{"properties",{"ro.custom.hidden"}}};
    config["profiles"]["test"]["remove_property_groups"] = {"arbitrary"};
    auto own = nativeprofile::select_profile(config.dump(),"dev.test.app",0,"",source);
    check(grouped_key.matches(own),"a group outside the source brand retains the same effective policy");
    const nativeprofile::property_plan::Key own_key(own);
    config["property_removal_groups"]["arbitrary"]["brands"] = {"Acme"};
    auto foreign = nativeprofile::select_profile(config.dump(),"dev.test.app",0,"",source);
    check(nativeprofile::VendorRemovalPolicy(foreign).removes("ro.custom.hidden"),"matching source aliases activates that group's removals");
    check(!own_key.matches(foreign),"configured alias edits that activate a group invalidate the plan");
    const nativeprofile::property_plan::Key foreign_key(foreign);
    config["property_removal_groups"]["arbitrary"]["keywords"] = {"another_vendor"};
    check(!foreign_key.matches(nativeprofile::select_profile(config.dump(),"dev.test.app",0,"",source)),
        "editing a group keyword invalidates the plan");
    check(!foreign_key.matches(nativeprofile::select_profile(config.dump(),"dev.test.app",0,"",{})),
        "an unknown source cannot reuse another source brand's removal plan");
    auto resolved = nativeprofile::select_profile(config.dump(),"dev.test.app",0,"",source);
    const nativeprofile::property_plan::Key resolved_key(resolved);
    config["property_removal_groups"]["unrelated"] = {
        {"brands",{"Other"}},{"keywords",{"other_vendor"}},{"properties",{"ro.other.hidden"}}};
    config["profiles"]["test"]["remove_property_groups"].push_back("unrelated");
    check(resolved_key.matches(nativeprofile::select_profile(config.dump(),"dev.test.app",0,"",source)),
        "adding an unrelated referenced manufacturer does not change the source plan");
    std::printf("property-removal-cache-key: %u checks, %u failures\n",checks,failures);
    return failures ? 1 : 0;
}
'''
    (output / 'property-removal-key.cpp').write_text(key_source, encoding='utf-8')
    key_command = command[:]
    key_command[-3:] = [str(output / 'property-removal-key.cpp'), '-o', str(output / 'property-removal-key.exe')]
    subprocess.run(key_command, check=True)
    subprocess.run([str(output / 'property-removal-key.exe')], env=environment, check=True)
    identity_include = output / 'identity-stubs'
    (identity_include / 'sys').mkdir(parents=True, exist_ok=True)
    (identity_include / 'sys/system_properties.h').write_text(
        '#pragma once\n#define PROP_VALUE_MAX 92\nextern "C" int __system_property_get(const char *, char *);\n',
        encoding='utf-8')
    identity_source = r'''
#include <cstdio>
#include <cstring>
#include "vendor_identity.hpp"
#include "backend_plan.hpp"
static const char *brand = "OnePlus", *manufacturer = "OPPO";
static unsigned reads = 0, checks = 0, failures = 0;
/** Substitute only bionic reads so the production Android identity-cache path runs on the host. */
extern "C" int __system_property_get(const char *key, char *value) {
    ++reads;
    const char *result = !std::strcmp(key, "ro.product.brand") ? brand :
        !std::strcmp(key, "ro.product.manufacturer") ? manufacturer : "";
    std::strcpy(value, result);
    return static_cast<int>(std::strlen(result));
}
/** Report cache failures independently of the profile's effective rules. */
static void check(bool passed, const char *message) {
    ++checks; if (!passed) { ++failures; std::printf("FAIL %s\n", message); }
}
/** Ensure later replacement properties cannot change the original source group or trigger repeated identity reads. */
int main() {
    using Json = nlohmann::ordered_json;
    const auto &original = nativeprofile::system_device_identity();
    check(original.brand == "OnePlus" && original.manufacturer == "OPPO" && reads == 2,
        "initialization reads exactly the original brand and manufacturer");
    brand = "iQOO"; manufacturer = "vivo";
    check(&original == &nativeprofile::system_device_identity() && original.brand == "OnePlus" && reads == 2,
        "later identity values cannot replace the cached source device");
    Json config = {{"schema",1},{"enabled",true},{"property_removal_groups",{
        {"oplus",{{"brands",{"OnePlus","OPPO"}},{"keywords",{"oneplus"}}}},
        {"vivo",{{"brands",{"vivo","iQOO"}},{"keywords",{"iqoo"}}}}}},
        {"profiles",{{"test",{{"properties",{{"ro.product.brand","iQOO"}}},
            {"remove_property_groups",{"vivo","oplus"}}}}}},
        {"targets",{{{"package","dev.test.app"},{"profile","test"},{"user",0}}}}};
    for (unsigned attempt = 0; attempt < 3; ++attempt) {
        const auto profile = nativeprofile::select_profile(config.dump(),"dev.test.app",0,"");
        check(profile.remove_property_keywords && *profile.remove_property_keywords == std::vector<std::string>{"oneplus"} &&
            nativeprofile::VendorRemovalPolicy(profile).removes("log.tag.OnePlus") &&
            !nativeprofile::VendorRemovalPolicy(profile).removes("log.tag.Iqoo"),
            "default selector keeps using only the cached original device group");
    }
    nativeprofile::BackendPlan plan;
    check(nativeprofile::backend_plan(config, plan) && plan.file_view && reads == 2,
        "boot backend shares the cached original identity without reading replacement values");
    config["profiles"]["test"]["properties"]["ro.product.brand"] = "OPPO";
    const auto same = nativeprofile::select_profile(config.dump(),"dev.test.app",0,"");
    check(same.remove_property_keywords && same.remove_property_keywords->empty() && reads == 2,
        "same-family replacement adds no rules and performs no more identity reads");
    std::printf("property-removal-source-identity: %u checks, %u failures\n",checks,failures);
    return failures ? 1 : 0;
}
'''
    (output / 'property-removal-identity.cpp').write_text(identity_source, encoding='utf-8')
    identity_command = command[:]
    identity_command[-3:] = [str(output / 'property-removal-identity.cpp'), '-o',
                             str(output / 'property-removal-identity.exe')]
    identity_command += ['-D__ANDROID__', '-I', str(identity_include)]
    subprocess.run(identity_command, check=True)
    subprocess.run([str(output / 'property-removal-identity.exe')], env=environment, check=True)
    php = r'''<?php
require 'app/nativeprofile/InstallConfig.php';
require 'app/nativeprofile/AuthService.php';
/** Fail server-contract regressions with a precise expectation. */
function checkRemoval(bool $ok, string $message): void {
    if (!$ok) throw new LogicException($message);
}
$payload = (object)['config'=>(object)['schema'=>1,'enabled'=>true,
    'profiles'=>(object)['test'=>(object)['properties'=>(object)['ro.product.brand'=>'HUAWEI']]],
    'targets'=>[(object)['package'=>'dev.test.app','profile'=>'test','user'=>0]]], 'cpu'=>(object)[]];
$profile=$payload->config->profiles->test;
foreach ([[], ['ro.build.version.opporom','ro.build.version.oplusrom.*'], array_fill(0,512,'ro.key')] as $valid) {
    $profile->remove_properties=$valid;
    app\nativeprofile\InstallConfig::validate($payload);
}
$invalid=['ro.key',(object)[],null,7,[7],[null],[true],[(object)[]],[''],['*'],['ro.*.field'],
    ['ro.prop*'],['ro.**'],['.ro.key'],['ro..key'],['ro.key.'],['ro/key'],['ro.key?'],['ro key'],
    ["ro.\nkey"],["ro.\0key"],[str_repeat('a',1025)],array_fill(0,513,'ro.key')];
foreach ($invalid as $value) {
    $profile->remove_properties=$value;
    $rejected=false;
    try { app\nativeprofile\InstallConfig::validate($payload); } catch (RuntimeException $expected) { $rejected=true; }
    checkRemoval($rejected,'Invalid removal rule accepted: '.json_encode($value));
}
unset($profile->remove_properties);
app\nativeprofile\InstallConfig::validate($payload);
foreach ([[], ['NuBiA', '红魔', 'red magic'], array_fill(0,64,str_repeat('a',128))] as $valid) {
    $profile->remove_property_keywords=$valid;
    app\nativeprofile\InstallConfig::validate($payload);
}
foreach (['nubia',(object)[],null,7,[7],[null],[true],[(object)[]],[''],[' nubia'],['nubia '],
    ["\tnubia"],["nu\nbia"],["nu\0bia"],["nu\x7fbia"],[str_repeat('a',129)],array_fill(0,65,'nubia')] as $invalid) {
    $profile->remove_property_keywords=$invalid;
    $rejected=false;
    try { app\nativeprofile\InstallConfig::validate($payload); } catch (RuntimeException $expected) { $rejected=true; }
    checkRemoval($rejected,'Invalid keyword accepted: '.json_encode($invalid));
}
unset($profile->remove_property_keywords);
$payload->property_removal_groups=(object)['custom'=>(object)['brands'=>['Acme'],
    'keywords'=>['mystery_vendor'],'properties'=>['ro.custom.hidden','ro.custom.branch.*']]];
$profile->remove_property_groups=['custom'];
$before=json_encode($payload);
app\nativeprofile\InstallConfig::validate($payload);
checkRemoval(json_encode($payload)===$before,'Validation mutated the sibling group catalog');
foreach ([null,[],7,'groups',(object)['bad-name'=>(object)['brands'=>[]]],
    (object)['group'=>[]],(object)['group'=>(object)['keywords'=>['vivo']]],
    (object)['group'=>(object)['brands'=>['Acme'],'keywordz'=>['vivo']]],
    (object)['group'=>(object)['brands'=>['']]],(object)['group'=>(object)['brands'=>[7]]],
    (object)['group'=>(object)['brands'=>[' Acme']]],
    (object)['group'=>(object)['brands'=>[],'properties'=>['ro.*.bad']]],
    (object)['group'=>(object)['brands'=>[],'keywords'=>["bad\nword"]]]] as $invalid) {
    $candidate=json_decode($before); $candidate->property_removal_groups=$invalid; $rejected=false;
    try { app\nativeprofile\InstallConfig::validate($candidate); } catch (RuntimeException $expected) { $rejected=true; }
    checkRemoval($rejected,'Invalid group catalog accepted');
}
foreach ([null,(object)[],'custom',7,[7],['missing'],['bad-name'],array_fill(0,17,'custom')] as $invalid) {
    $candidate=json_decode($before); $candidate->config->profiles->test->remove_property_groups=$invalid; $rejected=false;
    try { app\nativeprofile\InstallConfig::validate($candidate); } catch (RuntimeException $expected) { $rejected=true; }
    checkRemoval($rejected,'Invalid group reference accepted');
}
$candidate=json_decode($before);
$candidate->config->property_removal_groups=$candidate->property_removal_groups;
$rejected=false;
try { app\nativeprofile\InstallConfig::validate($candidate); } catch (RuntimeException $expected) { $rejected=true; }
checkRemoval($rejected,'Conflicting sibling and device group catalogs accepted');
$catalog=json_decode(file_get_contents('res/nativeprofile/config.json'));
app\nativeprofile\InstallConfig::validate($catalog);
$encoded=json_encode($catalog,JSON_UNESCAPED_SLASHES|JSON_THROW_ON_ERROR);
$decoded=json_decode($encoded);
foreach (['vivo_v2564a_iqoo15t_kirin9000s_android17','xiaomi_m367fc_pad9_pro_max_android17'] as $key) {
    checkRemoval(in_array('oplus',$decoded->config->profiles->$key->remove_property_groups,true),'Catalog group reference dropped');
}
checkRemoval(in_array('ro.build.version.oplusrom.*',$decoded->property_removal_groups->oplus->properties,true),'Grouped version pattern dropped');
checkRemoval(!property_exists($decoded->config->profiles->oppo_pad4_pro_coloros,'remove_properties'),'OPPO catalog changed');
$pair=sodium_crypto_sign_keypair();
$secret=sodium_crypto_sign_secretkey($pair);
$public=sodium_crypto_sign_publickey($pair);
$key=random_bytes(32);
$cpuid='none_'.str_repeat('a',32);
$envelope=json_decode(app\nativeprofile\InstallConfig::seal($catalog,$cpuid,$key,$secret));
$claims=base64_decode($envelope->payload,true);
checkRemoval(sodium_crypto_sign_verify_detached(base64_decode($envelope->signature,true),$claims,$public),'Config signature round-trip failed');
$claims=json_decode($claims);
$device=app\nativeprofile\AuthService::deviceHash($cpuid);
$derived=hash_hmac('sha256',"nativeprofile.install.key.v1\n".$device."\n".$claims->salt,$key,true);
$sealed=base64_decode($claims->sealed,true);
$plain=sodium_crypto_aead_xchacha20poly1305_ietf_decrypt(substr($sealed,44).substr($sealed,28,16),
    "nativeprofile.install.v1\nnative_profile\n".$device,substr($sealed,4,24),$derived);
checkRemoval(is_string($plain),'Config encryption round-trip failed');
$restored=json_decode($plain);
$delivery=clone $catalog; $delivery->config=clone $catalog->config;
$delivery->config->property_removal_groups=$catalog->property_removal_groups;
unset($delivery->property_removal_groups);
checkRemoval($restored->device_hash===$device && $restored->payload==$delivery,'Signed encrypted payload lost grouped configuration');
checkRemoval(property_exists($catalog,'property_removal_groups') && !property_exists($catalog->config,'property_removal_groups'),
    'Sealing mutated the source catalog layout');
echo "PASS PHP grouped/legacy validation, sibling catalog and signed encryption round-trip\n";
'''
    (output / 'server-test.php').write_text(php, encoding='utf-8')
    subprocess.run([args.php, '-d', 'extension=sodium', str(output / 'server-test.php')], cwd=ROOT.parents[1], check=True)


if __name__ == '__main__':
    main()
