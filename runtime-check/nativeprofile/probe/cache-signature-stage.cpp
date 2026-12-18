#include "runtime/cache_ipc.hpp"
#include "cache-call-reference.hpp"
#include "runtime/worker-affinity.hpp"
#include <cstdio>
#include <fstream>
#include <pthread.h>
#include <time.h>

namespace nativeprofile::auth {
/** Select the installed debug service by its public build identifier; the probe embeds no private header or key. */
std::string build_id() { return "0.6.7-debug"; }
}

/** Read monotonic elapsed time without changing either device or detector clocks. */
static uint64_t clock_us() {
    timespec value{};
    return clock_gettime(CLOCK_MONOTONIC,&value) ? 0 :
        static_cast<uint64_t>(value.tv_sec)*1000000+value.tv_nsec/1000;
}

/** Own one ordinary verification job; results are observed only after its worker has joined. */
struct VerifyJob {
    const std::string &envelope, &key;
    const nativeprofile::auth::Binding &binding;
    nativeprofile::cache::Snapshot snapshot{};
    std::string error{};
    bool valid = false;
    /** Bind immutable input lifetimes and explicitly initialize the verification result for strict Android builds. */
    VerifyJob(const std::string &wire, const std::string &public_key, const nativeprofile::auth::Binding &identity)
        : envelope(wire), key(public_key), binding(identity) {}
    /** Keep the same complete verification on either the worker or the resource-exhaustion fallback. */
    void verify() { valid = nativeprofile::cache::verify(envelope,key,binding,snapshot,error) && snapshot.allow; }
    /** Apply existing capacity selection only on this owned CPU worker; the caller's affinity remains unchanged. */
    static void *run(void *context) {
        (void)apply_startup_worker_affinity();
        static_cast<VerifyJob *>(context)->verify();
        return nullptr;
    }
};

/** Measure signed-data decoding, actual curve verification and claims parsing on one live read-only response. */
int main(int argc,char **argv) {
    if (argc!=2 || geteuid()!=0) return 2;
    using namespace nativeprofile;
    using auth::Json;
    std::ifstream input(argv[1]);std::string encoded_key;std::getline(input,encoded_key);
    std::string key;
    if (!auth::unhex(encoded_key,key) || key.size()!=32) return 3;
    Json response;std::string error;
    if (!cache::call({{"operation","get"},{"transaction",true}},response,error) ||
        !response.contains("envelope") || !response["envelope"].is_string()) return 4;
    const auto envelope=response["envelope"].get<std::string>();
    const auto wire=Json::parse(envelope,nullptr,false);
    if (!wire.is_object() || !wire.contains("installation") || !wire["installation"].is_string()) return 5;
    const auto installation=wire["installation"].get<std::string>();
    Json samples=Json::array();
    for (unsigned index=0;index<8;++index) {
        const auto begin=clock_us();
        const auto signed_document=Json::parse(installation,nullptr,false);
        const auto decoded_envelope=clock_us();
        if (!signed_document.is_object() || !signed_document.contains("payload") ||
            !signed_document.contains("signature")) return 6;
        std::string payload,signature;
        if (!auth::unbase64(signed_document["payload"].get<std::string>(),payload,cache::kInstallLimit) ||
            !auth::unbase64(signed_document["signature"].get<std::string>(),signature) || signature.size()!=64) return 7;
        const auto decoded_bytes=clock_us();
        if (crypto_ed25519_check(reinterpret_cast<const uint8_t *>(signature.data()),
            reinterpret_cast<const uint8_t *>(key.data()),reinterpret_cast<const uint8_t *>(payload.data()),payload.size())) return 8;
        const auto signature_verified=clock_us();
        const auto claims=Json::parse(payload,nullptr,false);
        const auto parsed_claims=clock_us();
        if (!claims.is_object() || !claims.contains("device_hash") || !claims["device_hash"].is_string()) return 9;
        Json verified_claims;
        if (!auth::signed_claims(installation,key,verified_claims,error,cache::kInstallLimit,786432) ||
            verified_claims!=claims) return 10;
        const auto verified_claims_at=clock_us();
        cache::Snapshot snapshot;
        const auth::Binding binding{claims["device_hash"].get<std::string>(),auth::build_id()};
        if (!cache::verify(envelope,key,binding,snapshot,error) || !snapshot.allow) return 11;
        const auto verified_snapshot=clock_us();
        cpu_set_t before,after;CPU_ZERO(&before);CPU_ZERO(&after);
        if (sched_getaffinity(0,sizeof(before),&before)) return 12;
        VerifyJob job{envelope,key,binding};
        pthread_t worker;
        const auto worker_started=clock_us();
        if (!pthread_create(&worker,nullptr,VerifyJob::run,&job)) (void)pthread_join(worker,nullptr);
        else job.verify();
        const auto worker_finished=clock_us();
        if (!job.valid || sched_getaffinity(0,sizeof(after),&after) || memcmp(&before,&after,sizeof(before))) return 13;
        samples.push_back({{"iteration",index},{"envelope_json_us",decoded_envelope-begin},
            {"base64_us",decoded_bytes-decoded_envelope},{"raw_curve_us",signature_verified-decoded_bytes},
            {"claims_json_us",parsed_claims-signature_verified},{"complete_signed_claims_us",verified_claims_at-parsed_claims},
            {"complete_cache_verify_us",verified_snapshot-verified_claims_at},
            {"owned_worker_verify_us",worker_finished-worker_started},{"caller_affinity_preserved",true},
            {"signed_payload_bytes",payload.size()}});
    }
    std::puts(Json{{"protocol","na.signature.stage.v1"},{"read_only",true},{"samples",samples}}.dump().c_str());
    return 0;
}
