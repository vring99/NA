/* SPDX-License-Identifier: GPL-2.0-only */
#include "transaction.h"
#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/vmalloc.h>
#else
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#endif

struct na_cpu_directory_transaction {
    struct na_cpu_directory_record *records;
    struct na_cpu_directory_tree *active;
    na_cpu_generation generation;
    size_t count, bytes;
    unsigned int active_records;
    int staging, error;
};

/** Allocate bounded zeroed transaction storage in an ordinary sleepable context. */
static void *na_cpu_transaction_allocate(size_t length)
{
#ifdef __KERNEL__
    return kvzalloc(length, GFP_KERNEL);
#else
    return calloc(1, length);
#endif
}

/** Release storage through the allocator that created it. */
static void na_cpu_transaction_release(const void *value)
{
#ifdef __KERNEL__
    kvfree(value);
#else
    free((void *)value);
#endif
}

/** Allocate only this private transaction's records; no source path or target process is opened. */
struct na_cpu_directory_transaction *na_cpu_directory_transaction_create(void)
{
    struct na_cpu_directory_transaction *transaction = na_cpu_transaction_allocate(sizeof(*transaction));
    if (!transaction)
        return NULL;
    transaction->records = na_cpu_transaction_allocate(NA_CPU_DIRECTORY_MAX_RECORDS * sizeof(*transaction->records));
    if (!transaction->records) {
        na_cpu_transaction_release(transaction);
        return NULL;
    }
    return transaction;
}

/** Reclaim every copied pending record and reset staging while retaining the exact committed view. */
void na_cpu_directory_transaction_abort(struct na_cpu_directory_transaction *transaction)
{
    size_t index;
    if (!transaction)
        return;
    for (index = 0; index < transaction->count; ++index) {
        na_cpu_transaction_release(transaction->records[index].path);
        na_cpu_transaction_release(transaction->records[index].bytes);
        memset(&transaction->records[index], 0, sizeof(transaction->records[index]));
    }
    transaction->count = transaction->bytes = 0;
    transaction->staging = transaction->error = 0;
}

/** Retire active data and every pending record without resetting the lifetime generation counter. */
void na_cpu_directory_transaction_clear(struct na_cpu_directory_transaction *transaction)
{
    if (!transaction)
        return;
    na_cpu_directory_transaction_abort(transaction);
    na_cpu_directory_free(transaction->active);
    transaction->active = NULL;
    transaction->active_records = 0;
}

/** Free only this transaction's memory after its external owner has serialized all readers. */
void na_cpu_directory_transaction_free(struct na_cpu_directory_transaction *transaction)
{
    if (!transaction)
        return;
    na_cpu_directory_transaction_clear(transaction);
    na_cpu_transaction_release(transaction->records);
    na_cpu_transaction_release(transaction);
}

/** Begin a new complete request without exposing a partial generation to readers. */
int na_cpu_directory_transaction_begin(struct na_cpu_directory_transaction *transaction)
{
    if (!transaction)
        return -EINVAL;
    na_cpu_directory_transaction_abort(transaction);
    transaction->staging = 1;
    return 0;
}

/** Preserve the first staging failure so recovery requires an explicit fresh begin or abort. */
int na_cpu_directory_transaction_fail(struct na_cpu_directory_transaction *transaction, int error)
{
    if (!transaction || !transaction->staging)
        return -EINVAL;
    if (error >= 0)
        error = -EINVAL;
    if (!transaction->error)
        transaction->error = error;
    return transaction->error;
}

/** Copy bounded input; path grammar is checked when the complete model is committed, never silently normalized. */
int na_cpu_directory_transaction_add(struct na_cpu_directory_transaction *transaction,
                                     const struct na_cpu_directory_record *record)
{
    struct na_cpu_directory_record copied;
    size_t length, index;
    char *path;
    void *bytes = NULL;
    if (!transaction || !transaction->staging)
        return -EINVAL;
    if (transaction->error)
        return transaction->error;
    if (!record || !record->path)
        return na_cpu_directory_transaction_fail(transaction, -EINVAL);
    length = strnlen(record->path, NA_CPU_DIRECTORY_MAX_PATH + 1U);
    if (!length || length > NA_CPU_DIRECTORY_MAX_PATH ||
        (record->kind != NA_CPU_DIRECTORY_VALUE && record->kind != NA_CPU_DIRECTORY_DENIED &&
         record->kind != NA_CPU_DIRECTORY_ABSENT) || record->length > NA_CPU_DIRECTORY_MAX_VALUE ||
        (record->length && (!record->bytes || memchr(record->bytes, 0, record->length))) ||
        (record->kind != NA_CPU_DIRECTORY_VALUE && (record->length || record->bytes)))
        return na_cpu_directory_transaction_fail(transaction, -EINVAL);
    if (transaction->count >= NA_CPU_DIRECTORY_MAX_RECORDS ||
        record->length > NA_CPU_DIRECTORY_MAX_BYTES - transaction->bytes)
        return na_cpu_directory_transaction_fail(transaction, -E2BIG);
    for (index = 0; index < transaction->count; ++index)
        if (!strcmp(transaction->records[index].path, record->path))
            return na_cpu_directory_transaction_fail(transaction, -EEXIST);
    path = na_cpu_transaction_allocate(length + 1U);
    if (!path)
        return na_cpu_directory_transaction_fail(transaction, -ENOMEM);
    memcpy(path, record->path, length);
    if (record->length) {
        bytes = na_cpu_transaction_allocate(record->length);
        if (!bytes) {
            na_cpu_transaction_release(path);
            return na_cpu_directory_transaction_fail(transaction, -ENOMEM);
        }
        memcpy(bytes, record->bytes, record->length);
    }
    copied = *record;
    copied.path = path;
    copied.bytes = bytes;
    transaction->records[transaction->count++] = copied;
    transaction->bytes += copied.length;
    return 0;
}

/** Publish a complete validated tree only after successful construction; old data survives any failed candidate. */
int na_cpu_directory_transaction_commit(struct na_cpu_directory_transaction *transaction)
{
    struct na_cpu_directory_tree *candidate = NULL, *previous;
    unsigned int count;
    int result;
    if (!transaction || !transaction->staging)
        return -EINVAL;
    if (transaction->error)
        return transaction->error;
    if (transaction->generation == (na_cpu_generation)-1)
        return na_cpu_directory_transaction_fail(transaction, -EOVERFLOW);
    result = na_cpu_directory_build(transaction->records, transaction->count, &candidate);
    if (result)
        return na_cpu_directory_transaction_fail(transaction, result);
    previous = transaction->active;
    count = (unsigned int)transaction->count;
    transaction->active = candidate;
    ++transaction->generation;
    transaction->active_records = count;
    na_cpu_directory_transaction_abort(transaction);
    na_cpu_directory_free(previous);
    return 0;
}

/** Return a borrowed committed tree under the caller's existing transaction lock. */
const struct na_cpu_directory_tree *na_cpu_directory_transaction_tree(const struct na_cpu_directory_transaction *transaction)
{
    return transaction ? transaction->active : NULL;
}

/** Expose exact generation and pending state; unknown transactions remain zeroed rather than successful. */
void na_cpu_directory_transaction_status(const struct na_cpu_directory_transaction *transaction,
                                         struct na_cpu_directory_transaction_status *output)
{
    if (!output)
        return;
    memset(output, 0, sizeof(*output));
    if (!transaction)
        return;
    output->generation = transaction->generation;
    output->active_records = transaction->active_records;
    output->staged_records = (unsigned int)transaction->count;
    output->staged_bytes = transaction->bytes;
    output->staging = transaction->staging;
    output->staging_error = transaction->error;
}
