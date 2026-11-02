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

#define VKPH_THREE_BYTE_CAPACITY 26u
#define VKPH_SHORT_SLOTS 256u
#define VKPH_WIDE_SLOTS 128u
#define VKPH_SHORT_BUCKETS 128u
#define VKPH_WIDE_BUCKETS 64u

#define VKPH_SHORT_BUCKET_SHIFT 57u
#define VKPH_SHORT_BASE_SHIFT 49u
#define VKPH_WIDE_BUCKET_SHIFT 58u
#define VKPH_WIDE_BASE_SHIFT 51u

typedef struct vkph_runtime_short_slot {
    uint64_t key;
    void *value;
} vkph_runtime_short_slot;

typedef struct vkph_runtime_wide_slot {
    uint64_t lo;
    uint64_t hi;
    void *value;
} vkph_runtime_wide_slot;

/* Keep the runtime hash metadata and slots under one base address. The Valkey
 * instance is aligned to 128 bytes, and the padding aligns short_slots too. */
typedef struct vkph_table {
    uint64_t short_k0;
    uint64_t wide_k0;
    uint64_t wide_k1;
    uint8_t short_pilots[VKPH_SHORT_BUCKETS];
    uint8_t wide_pilots[VKPH_WIDE_BUCKETS];
    uint8_t three_byte_ids[256];
    uint32_t three_byte_keys[VKPH_THREE_BYTE_CAPACITY + 1u];
    void *three_byte_values[VKPH_THREE_BYTE_CAPACITY];
    unsigned char slot_align_pad[128u - ((3u * sizeof(uint64_t) + VKPH_SHORT_BUCKETS + VKPH_WIDE_BUCKETS + 256u + (VKPH_THREE_BYTE_CAPACITY + 1u) * sizeof(uint32_t) + VKPH_THREE_BYTE_CAPACITY * sizeof(void *)) & 127u)];
    vkph_runtime_short_slot short_slots[VKPH_SHORT_SLOTS];
    vkph_runtime_wide_slot wide_slots[VKPH_WIDE_SLOTS];
} vkph_table;

typedef struct vkph_entry {
    const_sds name;
    void *value;
} vkph_entry;

/* Build all immutable keys, seeds, pilots, and initial values. Returns 0 if an
 * entry is invalid or the fixed-capacity perfect hash cannot be constructed. */
int vkph_build(vkph_table *table, const vkph_entry *entries, size_t count);

/* Internal-only: a 64-bit SWAR (byte-parallel) ASCII A-Z -> a-z fold. */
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

/* Precondition: p is an SDS with sdslen(p) == 3, hence p[3] == NUL. */
static inline uint32_t vkph_load_three_byte(const unsigned char *p) {
#if VKPH_LITTLE_ENDIAN_LOADS
    uint32_t x;
    memcpy(&x, p, sizeof(x));
    return x;
#else
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16);
#endif
}

/* Precondition: 4 <= len <= 7. */
static inline uint64_t vkph_load_short(const unsigned char *p, size_t len) {
#if VKPH_LITTLE_ENDIAN_LOADS
    uint32_t first, last;
    memcpy(&first, p, sizeof(first));
    memcpy(&last, p + len - sizeof(last), sizeof(last));
    return (uint64_t)first | ((uint64_t)last << (8u * (unsigned)(len - 4u)));
#else
    uint64_t x = 0;
    size_t i;
    for (i = 0; i != len; ++i) x |= (uint64_t)p[i] << (8u * (unsigned)i);
    return x;
#endif
}

/* Precondition: 8 <= len <= 15. Correct at len == 8 (no shift by 64). */
static inline void vkph_load_wide(const unsigned char *p, size_t len, uint64_t *lo, uint64_t *hi) {
    uint64_t first, rest;
#if VKPH_LITTLE_ENDIAN_LOADS
    uint64_t tail;
    memcpy(&first, p, sizeof(first));
    memcpy(&tail, p + len - sizeof(tail), sizeof(tail));
    rest = (tail >> (8u * (unsigned)((16u - len) & 7u))) &
           (UINT64_C(0) - (uint64_t)(len != 8u));
#else
    size_t i;
    first = 0;
    rest = 0;
    for (i = 0; i != 8u; ++i) first |= (uint64_t)p[i] << (8u * (unsigned)i);
    for (i = 8u; i != len; ++i) rest |= (uint64_t)p[i] << (8u * (unsigned)(i - 8u));
#endif
    *lo = vkph_ascii_fold64(first);
    *hi = vkph_ascii_fold64(rest) | ((uint64_t)len << 56);
}

static inline int vkph_three_byte_slot(const vkph_table *table, const unsigned char *p) {
    unsigned id = table->three_byte_ids[p[0] | 0x20u];
    uint32_t x = vkph_load_three_byte(p) | UINT32_C(0x00202020);
    return x == table->three_byte_keys[id] ? (int)id - 1 : -1;
}

/* Returns -1 for a non-member, or its runtime slot otherwise. */
static inline int vkph_slot(const vkph_table *table, const_sds key) {
    const unsigned char *p = (const unsigned char *)key;
    size_t len;
    if (!table || !p) return -1;
    len = sdslen(key);
    if (len == 3u) return vkph_three_byte_slot(table, p);
    if (len >= 4u && len <= 7u) {
        uint64_t x = vkph_ascii_fold64(vkph_load_short(p, len)) |
                     ((uint64_t)len << 56);
        uint64_t h = x * table->short_k0;
        unsigned slot = (unsigned)(((h >> VKPH_SHORT_BASE_SHIFT) + table->short_pilots[h >> VKPH_SHORT_BUCKET_SHIFT]) & (VKPH_SHORT_SLOTS - 1u));
        return table->short_slots[slot].key == x ? (int)(VKPH_THREE_BYTE_CAPACITY + slot) : -1;
    }
    if (len >= 8u && len <= 15u) {
        uint64_t lo, hi, h;
        unsigned slot;
        vkph_load_wide(p, len, &lo, &hi);
        h = (lo * table->wide_k0) ^ (hi * table->wide_k1);
        slot = (unsigned)(((h >> VKPH_WIDE_BASE_SHIFT) + table->wide_pilots[h >> VKPH_WIDE_BUCKET_SHIFT]) & (VKPH_WIDE_SLOTS - 1u));
        return (table->wide_slots[slot].lo == lo && table->wide_slots[slot].hi == hi) ? (int)(VKPH_THREE_BYTE_CAPACITY + VKPH_SHORT_SLOTS + slot) : -1;
    }
    return -1;
}

/* Bind/replace a value only for a builtin name. Pass NULL to invalidate it. */
static inline int vkph_bind(vkph_table *table, const_sds key, void *value) {
    int slot = vkph_slot(table, key);
    unsigned u;
    if (slot < 0) return 0;
    u = (unsigned)slot;
    if (u < VKPH_THREE_BYTE_CAPACITY)
        table->three_byte_values[u] = value;
    else if (u < VKPH_THREE_BYTE_CAPACITY + VKPH_SHORT_SLOTS)
        table->short_slots[u - VKPH_THREE_BYTE_CAPACITY].value = value;
    else
        table->wide_slots[u - VKPH_THREE_BYTE_CAPACITY - VKPH_SHORT_SLOTS].value = value;
    return 1;
}

static inline int vkph_invalidate(vkph_table *table, const_sds key) {
    return vkph_bind(table, key, NULL);
}

static inline void *vkph_find_three_byte(const vkph_table *table, const unsigned char *p) {
    int slot = vkph_three_byte_slot(table, p);
    return slot < 0 ? NULL : table->three_byte_values[(unsigned)slot];
}

static inline void *vkph_find_short(const vkph_table *table, const unsigned char *p, size_t len) {
    uint64_t x = vkph_ascii_fold64(vkph_load_short(p, len)) |
                 ((uint64_t)len << 56);
    uint64_t h = x * table->short_k0;
    unsigned slot = (unsigned)(((h >> VKPH_SHORT_BASE_SHIFT) + table->short_pilots[h >> VKPH_SHORT_BUCKET_SHIFT]) & (VKPH_SHORT_SLOTS - 1u));
    return table->short_slots[slot].key == x ? table->short_slots[slot].value : NULL;
}

static inline void *vkph_find_wide(const vkph_table *table, const unsigned char *p, size_t len) {
    uint64_t lo, hi, h;
    unsigned slot;
    vkph_load_wide(p, len, &lo, &hi);
    h = (lo * table->wide_k0) ^ (hi * table->wide_k1);
    slot = (unsigned)(((h >> VKPH_WIDE_BASE_SHIFT) + table->wide_pilots[h >> VKPH_WIDE_BUCKET_SHIFT]) & (VKPH_WIDE_SLOTS - 1u));
    return (table->wide_slots[slot].lo == lo && table->wide_slots[slot].hi == hi) ? table->wide_slots[slot].value : NULL;
}

/* NULL means unknown OR known but inactive: caller must use the authoritative
 * mutable hash table as fallback. */
static inline void *vkph_find(const vkph_table *table, const_sds key) {
    const unsigned char *p = (const unsigned char *)key;
    size_t len;
    if (VKPH_UNLIKELY(!table || !p)) return NULL;
    len = sdslen(key);
    if (VKPH_UNLIKELY(len < 3u || len > 15u)) return NULL;
    if (len == 3u) return vkph_find_three_byte(table, p);
    if (len <= 7u) return vkph_find_short(table, p, len);
    return vkph_find_wide(table, p, len);
}

#undef VKPH_LITTLE_ENDIAN_LOADS
#undef VKPH_UNLIKELY

#if defined(__cplusplus)
} /* extern "C" */
#endif
#endif /* VALKEY_COMMAND_PH_H_INCLUDED */
