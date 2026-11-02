/*
 * Runtime-built perfect hash for Valkey command names.
 * SPDX-License-Identifier: BSD-3-Clause
 */
#ifndef VALKEY_COMMAND_PH_H_INCLUDED
#define VALKEY_COMMAND_PH_H_INCLUDED

#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "sds.h"

#if CHAR_BIT != 8
#error "valkey_command_ph.h requires 8-bit bytes"
#endif

#if defined(__cplusplus)
extern "C" {
#endif

#define VKPH_MAX_INPUT_LEN 15u
#define VKPH_SLOTS 512u
#define VKPH_BUCKETS 128u
#define VKPH_BUCKET_SHIFT 57u
#define VKPH_BASE_SHIFT 48u

typedef struct vkph_runtime_slot {
    uint64_t lo;
    uint64_t hi;
    void *value;
} vkph_runtime_slot;

/* Keep the hash metadata and slots under one base address. The Valkey table is
 * aligned to 128 bytes, and this padding aligns the slots too. */
typedef struct vkph_table {
    uint64_t k0;
    uint8_t pilots[VKPH_BUCKETS];
    unsigned char slot_align_pad[128u - ((sizeof(uint64_t) + VKPH_BUCKETS) & 127u)];
    vkph_runtime_slot slots[VKPH_SLOTS];
} vkph_table;

typedef struct vkph_entry {
    const_sds name;
    void *value;
} vkph_entry;

/* Build all immutable keys, hash metadata, and initial values. Command names
 * outside the supported input-length range remain in the fallback table. */
int vkph_build(vkph_table *table, const vkph_entry *entries, size_t count);

/* A 64-bit SWAR (byte-parallel) ASCII A-Z -> a-z fold. */
static inline uint64_t vkph_ascii_fold64(uint64_t x) {
    const uint64_t high = UINT64_C(0x8080808080808080);
    uint64_t y = x | high;
    return x | (((y - UINT64_C(0x4141414141414141)) &
                 ~(y - UINT64_C(0x5b5b5b5b5b5b5b5b)) & ~x & high) >>
                2);
}

/* Byte-order-independent canonical LE lane representation. */
#if !defined(VKPH_PORTABLE_BYTE_LOADS) && ((defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)) || defined(_WIN32) || defined(__LITTLE_ENDIAN__))
#define VKPH_LITTLE_ENDIAN_LOADS 1
#else
#define VKPH_LITTLE_ENDIAN_LOADS 0
#endif

#if defined(unlikely)
#define VKPH_UNLIKELY(x) unlikely(x)
#else
#define VKPH_UNLIKELY(x) (x)
#endif

/* Precondition: p is an SDS and 3 <= len <= 7. At len == 3, p[3] is the
 * terminating NUL, so the first four-byte load is still in bounds. */
static inline uint64_t vkph_load_up_to_seven(const unsigned char *p, size_t len) {
#if VKPH_LITTLE_ENDIAN_LOADS
    uint32_t first;
    memcpy(&first, p, sizeof(first));
    if (len == 3u) return first;
    uint32_t last;
    memcpy(&last, p + len - sizeof(last), sizeof(last));
    return (uint64_t)first | ((uint64_t)last << (8u * (unsigned)(len - 4u)));
#else
    uint64_t x = 0;
    size_t i;
    for (i = 0; i != len; ++i) x |= (uint64_t)p[i] << (8u * (unsigned)i);
    return x;
#endif
}

/* Precondition: p is an SDS and 3 <= len <= VKPH_MAX_INPUT_LEN. */
static inline void vkph_load_key(const unsigned char *p, size_t len, uint64_t *lo, uint64_t *hi) {
    uint64_t first;
    if (len <= 7u) {
        first = vkph_load_up_to_seven(p, len);
        *lo = vkph_ascii_fold64(first);
        *hi = (uint64_t)len << 56;
        return;
    } else {
#if VKPH_LITTLE_ENDIAN_LOADS
        memcpy(&first, p, sizeof(first));
#else
        size_t i;
        first = 0;
        for (i = 0; i != 8u; ++i) first |= (uint64_t)p[i] << (8u * (unsigned)i);
#endif
    }
    *lo = vkph_ascii_fold64(first);
    *hi = (uint64_t)len << 56;
    if (len > 8u) {
        uint64_t rest;
#if VKPH_LITTLE_ENDIAN_LOADS
        uint64_t tail;
        memcpy(&tail, p + len - sizeof(tail), sizeof(tail));
        rest = tail >> (8u * (unsigned)(16u - len));
#else
        size_t i;
        rest = 0;
        for (i = 8u; i != len; ++i) rest |= (uint64_t)p[i] << (8u * (unsigned)(i - 8u));
#endif
        *hi |= vkph_ascii_fold64(rest);
    }
}

/* Returns NULL for a non-member, or its runtime slot otherwise. */
static inline const vkph_runtime_slot *vkph_lookup_slot(const vkph_table *table, const_sds key) {
    const unsigned char *p = (const unsigned char *)key;
    size_t len;
    uint64_t lo, hi, h;
    unsigned slot;
    const vkph_runtime_slot *entry;
    if (VKPH_UNLIKELY(!table || !p)) return NULL;
    len = sdslen(key);
    if (VKPH_UNLIKELY(len < 3u || len > VKPH_MAX_INPUT_LEN)) return NULL;
    vkph_load_key(p, len, &lo, &hi);
    h = (lo ^ hi) * table->k0;
    slot = (unsigned)(((h >> VKPH_BASE_SHIFT) + table->pilots[h >> VKPH_BUCKET_SHIFT]) &
                      (VKPH_SLOTS - 1u));
    entry = &table->slots[slot];
#if defined(__SIZEOF_INT128__) && VKPH_LITTLE_ENDIAN_LOADS
    __uint128_t stored;
    __uint128_t expected = ((__uint128_t)hi << 64) | lo;
    memcpy(&stored, entry, sizeof(stored));
    return stored == expected ? entry : NULL;
#else
    return entry->lo == lo && entry->hi == hi ? entry : NULL;
#endif
}

/* Bind/replace a value only for a builtin name. Pass NULL to invalidate it. */
static inline int vkph_bind(vkph_table *table, const_sds key, void *value) {
    vkph_runtime_slot *entry = (vkph_runtime_slot *)vkph_lookup_slot(table, key);
    if (!entry) return 0;
    entry->value = value;
    return 1;
}

static inline int vkph_invalidate(vkph_table *table, const_sds key) {
    return vkph_bind(table, key, NULL);
}

/* NULL means unknown OR known but inactive: caller must use the authoritative
 * mutable hash table as fallback. */
static inline void *vkph_find(const vkph_table *table, const_sds key) {
    const vkph_runtime_slot *entry = vkph_lookup_slot(table, key);
    return entry ? entry->value : NULL;
}

#undef VKPH_LITTLE_ENDIAN_LOADS
#undef VKPH_UNLIKELY

#if defined(__cplusplus)
} /* extern "C" */
#endif
#endif /* VALKEY_COMMAND_PH_H_INCLUDED */
