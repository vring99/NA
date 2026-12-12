/* SPDX-License-Identifier: GPL-2.0-only */
#include "transaction.h"
#include "model-protocol.h"
#include "json.hpp"
#include "cpu_sysfs_config.hpp"
#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <fstream>
#include <memory>
#include <string>
#include <vector>

static_assert(sizeof(na_cpu_model_record) == 40, "record ABI must match the ARM64 kernel");
static_assert(sizeof(na_cpu_model_query) == 32, "query ABI must match the ARM64 kernel");
static_assert(sizeof(na_cpu_model_read) == 48, "read ABI must match the ARM64 kernel");
static_assert(sizeof(na_cpu_model_entry) == 148, "entry ABI must match the ARM64 kernel");
static_assert(sizeof(na_cpu_model_list) == 40, "list ABI must match the ARM64 kernel");
static_assert(sizeof(na_cpu_model_status) == 32, "status ABI must match the ARM64 kernel");
static_assert(offsetof(na_cpu_model_read, data_address) == 24, "nested pointer ABI must be fixed-width");
static_assert(NA_CPU_MODEL_VALUE == NA_CPU_DIRECTORY_VALUE && NA_CPU_MODEL_DENIED == NA_CPU_DIRECTORY_DENIED &&
              NA_CPU_MODEL_ABSENT == NA_CPU_DIRECTORY_ABSENT, "client kinds must retain the model semantics");

namespace {
unsigned checks = 0, failures = 0;
using Transaction = std::unique_ptr<na_cpu_directory_transaction, decltype(&na_cpu_directory_transaction_free)>;

/** Preserve every failure and give a final nonzero result for any incorrect state transition or read. */
void check(bool passed, const std::string &name) {
    ++checks;
    if (!passed) { ++failures; std::fprintf(stderr, "FAIL %s\n", name.c_str()); }
}

/** Observe the public transaction status without reaching into implementation storage. */
struct na_cpu_directory_transaction_status state(const Transaction &transaction) {
    struct na_cpu_directory_transaction_status result{};
    na_cpu_directory_transaction_status(transaction.get(), &result);
    return result;
}

/** Append a complete trusted test record through the same state machine as the kernel adapter. */
int add(const Transaction &transaction, const char *path, const std::string &bytes,
        na_cpu_directory_kind kind = NA_CPU_DIRECTORY_VALUE) {
    na_cpu_directory_record record{path, kind == NA_CPU_DIRECTORY_VALUE ? bytes.data() : nullptr,
                                   kind == NA_CPU_DIRECTORY_VALUE ? bytes.size() : 0, kind};
    return na_cpu_directory_transaction_add(transaction.get(), &record);
}

/** Require an exact committed literal rather than treating an unavailable tree or failed read as a match. */
bool equals(const Transaction &transaction, const char *path, const std::string &bytes) {
    const auto *tree = na_cpu_directory_transaction_tree(transaction.get());
    if (!tree) return false;
    char output[8192]; size_t copied = 0;
    return !na_cpu_directory_read(tree, path, 0, output, sizeof(output), &copied) &&
        std::string(output, copied) == bytes;
}

/** Lock down atomic commit, previous-generation preservation, explicit abort and poisoned partial-request behavior. */
void transitions() {
    Transaction transaction(na_cpu_directory_transaction_create(), na_cpu_directory_transaction_free);
    Transaction independent(na_cpu_directory_transaction_create(), na_cpu_directory_transaction_free);
    check(bool(transaction) && bool(independent), "independent transaction allocations");
    if (!transaction || !independent) return;
    check(!na_cpu_directory_transaction_tree(transaction.get()) && !state(transaction).generation, "no implicit published model");
    check(na_cpu_directory_transaction_commit(transaction.get()) == -EINVAL, "commit requires begin");
    check(add(transaction, "online", "first\n") == -EINVAL, "append requires begin");
    check(!na_cpu_directory_transaction_begin(transaction.get()), "first staging begins");
    std::string original = "first\n";
    check(!add(transaction, "online", original), "literal staged");
    original.assign("changed caller memory");
    check(!add(transaction, "cpu0/online", "", NA_CPU_DIRECTORY_DENIED), "denial staged");
    check(!add(transaction, "cpu0/topology/cluster_id", "", NA_CPU_DIRECTORY_ABSENT), "absence staged");
    check(!na_cpu_directory_transaction_tree(transaction.get()) && state(transaction).staged_records == 3, "partial input is not visible");
    check(!na_cpu_directory_transaction_commit(transaction.get()), "first complete generation commits");
    check(state(transaction).generation == 1 && state(transaction).active_records == 3 && !state(transaction).staging,
          "committed status excludes reclaimed staging");
    check(equals(transaction, "online", "first\n"), "committed bytes own their original copy");
    check(!na_cpu_directory_transaction_tree(independent.get()), "another control remains independent");
    check(!na_cpu_directory_transaction_begin(transaction.get()) && !add(transaction, "online", "second\n"), "second generation staged");
    check(equals(transaction, "online", "first\n") && state(transaction).generation == 1, "reads retain committed generation during staging");
    check(add(transaction, "online", "duplicate\n") == -EEXIST, "duplicate request rejected");
    check(na_cpu_directory_transaction_commit(transaction.get()) == -EEXIST && equals(transaction, "online", "first\n"),
          "poisoned duplicate cannot publish partial generation");
    check(state(transaction).generation == 1 && state(transaction).staged_records == 1 && state(transaction).staging_error == -EEXIST,
          "first staging error and old generation retained");
    na_cpu_directory_transaction_abort(transaction.get());
    check(!state(transaction).staging && !state(transaction).staged_records && equals(transaction, "online", "first\n"),
          "explicit abort preserves active data");
    check(!na_cpu_directory_transaction_begin(transaction.get()) && !add(transaction, "not_a_cpu_leaf", "invalid\n"),
          "bounded staging does not invent path semantics");
    check(na_cpu_directory_transaction_commit(transaction.get()) == -EINVAL && equals(transaction, "online", "first\n"),
          "complete model rejects bad path without retiring active data");
    check(!na_cpu_directory_transaction_begin(transaction.get()) && !add(transaction, "online", "second\n"), "fresh begin clears failed input");
    check(!na_cpu_directory_transaction_commit(transaction.get()) && state(transaction).generation == 2 && equals(transaction, "online", "second\n"),
          "successful complete replacement advances once");
    check(!na_cpu_directory_transaction_begin(transaction.get()) && !add(transaction, "online", "third\n"), "external-copy case begins");
    check(na_cpu_directory_transaction_fail(transaction.get(), -EFAULT) == -EFAULT, "external copy error poisons staging");
    check(na_cpu_directory_transaction_fail(transaction.get(), -E2BIG) == -EFAULT, "first copy failure is stable");
    check(na_cpu_directory_transaction_commit(transaction.get()) == -EFAULT && state(transaction).generation == 2 &&
          equals(transaction, "online", "second\n"), "external-copy failure preserves the exact last good model");
    check(!na_cpu_directory_transaction_begin(transaction.get()), "empty-generation case begins");
    check(na_cpu_directory_transaction_commit(transaction.get()) == -EINVAL && state(transaction).active_records == 1,
          "empty commit is not an implicit clear");
    check(!na_cpu_directory_transaction_begin(transaction.get()), "aggregate-byte limit case begins");
    const std::string full(8192, 'a');
    for (const auto *path : {"possible", "present", "online", "offline"}) check(!add(transaction, path, full), "bounded value staged");
    check(state(transaction).staged_bytes == 32768, "pending byte count is exact");
    check(add(transaction, "kernel_max", "1") == -E2BIG && na_cpu_directory_transaction_commit(transaction.get()) == -E2BIG &&
          equals(transaction, "online", "second\n"), "oversized complete request cannot publish a valid prefix");
    check(!na_cpu_directory_transaction_begin(transaction.get()), "embedded-NUL case begins");
    check(add(transaction, "online", std::string("a\0b", 3)) == -EINVAL && state(transaction).staging_error == -EINVAL,
          "embedded NUL poisons the generation");
    na_cpu_directory_transaction_clear(transaction.get());
    check(!na_cpu_directory_transaction_tree(transaction.get()) && !state(transaction).active_records &&
          state(transaction).generation == 2 && !state(transaction).staging, "clear retires data without reusing a generation number");
    check(!na_cpu_directory_transaction_begin(transaction.get()) && !add(transaction, "online", "after-clear\n") &&
          !na_cpu_directory_transaction_commit(transaction.get()) && state(transaction).generation == 3,
          "a new model after clear has a new generation");
    check(!na_cpu_directory_transaction_begin(independent.get()), "record-count limit begins independently");
    for (unsigned cpu = 0; cpu < 256; ++cpu) {
        const auto prefix = "cpu" + std::to_string(cpu);
        check(!add(independent, (prefix + "/online").c_str(), "1"), "first counted leaf staged");
        check(!add(independent, (prefix + "/topology/core_id").c_str(), "0"), "second counted leaf staged");
    }
    check(state(independent).staged_records == 512 && state(independent).staged_bytes == 512,
          "record limit counts the complete request");
    check(add(independent, "online", "1") == -E2BIG && na_cpu_directory_transaction_commit(independent.get()) == -E2BIG &&
          !na_cpu_directory_transaction_tree(independent.get()), "record overflow cannot publish a valid prefix");
}

/** Load every real public profile through staging and commit, then independently compare every configured state and byte. */
void profile(const std::string &name, const nlohmann::ordered_json &nodes) {
    check(nativeprofile::valid_cpu_sysfs(nodes), name + " public input validation");
    if (!nativeprofile::valid_cpu_sysfs(nodes)) return;
    Transaction transaction(na_cpu_directory_transaction_create(), na_cpu_directory_transaction_free);
    check(bool(transaction), name + " allocation"); if (!transaction) return;
    check(!na_cpu_directory_transaction_begin(transaction.get()), name + " staging begins");
    for (auto it = nodes.begin(); it != nodes.end(); ++it) {
        const auto kind = it->is_string() ? NA_CPU_DIRECTORY_VALUE : it->is_null() ? NA_CPU_DIRECTORY_ABSENT : NA_CPU_DIRECTORY_DENIED;
        check(!add(transaction, it.key().c_str(), it->is_string() ? it->get<std::string>() : "", kind), name + ":stage:" + it.key());
        check(!na_cpu_directory_transaction_tree(transaction.get()), name + " staged prefix stays private");
    }
    check(!na_cpu_directory_transaction_commit(transaction.get()), name + " complete commit");
    const auto *tree = na_cpu_directory_transaction_tree(transaction.get());
    check(tree && state(transaction).generation == 1 && state(transaction).active_records == nodes.size(), name + " complete generation count");
    if (!tree) return;
    for (auto it = nodes.begin(); it != nodes.end(); ++it) {
        na_cpu_directory_view view{}; char bytes[8192]; size_t copied = 999;
        check(!na_cpu_directory_lookup(tree, it.key().c_str(), &view), name + ":lookup:" + it.key());
        const int observed = na_cpu_directory_read(tree, it.key().c_str(), 0, bytes, sizeof(bytes), &copied);
        if (it->is_string()) check(!observed && std::string(bytes, copied) == it->get<std::string>(), name + ":value:" + it.key());
        else check(!copied && observed == (it->is_null() ? -ENOENT : -EACCES), name + ":failure-state:" + it.key());
    }
    na_cpu_directory_view original{};
    check(!na_cpu_directory_lookup(tree, "uevent", &original) && original.kind == NA_CPU_DIRECTORY_SOURCE,
          name + " original-source state remains explicit");
    na_cpu_directory_transaction_abort(transaction.get());
    check(na_cpu_directory_transaction_tree(transaction.get()) == tree, name + " idle abort keeps committed model");
    std::printf("profile=%s records=%zu generation=1 transaction=passed\n", name.c_str(), nodes.size());
}
}

/** Verify portable transaction semantics and both client ABI layouts; this test does not load a kernel module or route file reads. */
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    std::ifstream input(argv[1]); nlohmann::ordered_json fixtures;
    try { input >> fixtures; } catch (...) { return 3; }
    if (!fixtures.is_object() || fixtures.empty()) return 4;
    transitions();
    for (auto it = fixtures.begin(); it != fixtures.end(); ++it) profile(it.key(), it.value());
    std::printf("checks=%u failures=%u scope=portable-transaction-and-client-abi kernel_loaded=false\n", checks, failures);
    return failures ? 1 : 0;
}
