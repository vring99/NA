/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef NA_CPU_DIRECTORY_TRANSACTION_H
#define NA_CPU_DIRECTORY_TRANSACTION_H
#include "model.h"
#ifdef __KERNEL__
typedef u64 na_cpu_generation;
#else
typedef uint64_t na_cpu_generation;
#endif

#ifdef __cplusplus
extern "C" {
#endif

struct na_cpu_directory_transaction;
struct na_cpu_directory_transaction_status {
    na_cpu_generation generation;
    unsigned int active_records, staged_records;
    size_t staged_bytes;
    int staging, staging_error;
};

/** Allocate one independent transaction; callers serialize mutations and borrowed-view access externally. */
struct na_cpu_directory_transaction *na_cpu_directory_transaction_create(void);

/** Release pending input and the last committed tree after all caller-owned readers have stopped. */
void na_cpu_directory_transaction_free(struct na_cpu_directory_transaction *transaction);

/** Start a fresh staging generation while preserving the currently committed tree. */
int na_cpu_directory_transaction_begin(struct na_cpu_directory_transaction *transaction);

/** Copy a bounded trusted-memory record; a failed append poisons only this staging generation. */
int na_cpu_directory_transaction_add(struct na_cpu_directory_transaction *transaction,
                                     const struct na_cpu_directory_record *record);

/** Mark an external staging-copy failure so a later commit cannot publish a partial request. */
int na_cpu_directory_transaction_fail(struct na_cpu_directory_transaction *transaction, int error);

/** Validate and replace the entire active tree atomically; failed commits preserve the previous generation. */
int na_cpu_directory_transaction_commit(struct na_cpu_directory_transaction *transaction);

/** Discard pending input while keeping the last committed tree and generation unchanged. */
void na_cpu_directory_transaction_abort(struct na_cpu_directory_transaction *transaction);

/** Retire both active and pending data; generation remains monotonic during this transaction's lifetime. */
void na_cpu_directory_transaction_clear(struct na_cpu_directory_transaction *transaction);

/** Borrow the active immutable model; absence means no generation has been committed or it was explicitly cleared. */
const struct na_cpu_directory_tree *na_cpu_directory_transaction_tree(const struct na_cpu_directory_transaction *transaction);

/** Observe the exact active generation and pending error without altering either. */
void na_cpu_directory_transaction_status(const struct na_cpu_directory_transaction *transaction,
                                         struct na_cpu_directory_transaction_status *output);

#ifdef __cplusplus
}
#endif
#endif
