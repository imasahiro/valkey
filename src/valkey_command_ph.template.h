/*
 * valkey_command_ph.h -- portable, precomputed perfect hash for Valkey commands.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Header-only C99 perfect hash for Valkey SDS command names, with no
 * allocation, strlen(), or tolower() required.
 *
 * This is a FIXED-KEY-SET perfect hash, not a general-purpose hash table:
 *   len == 3:     acl, del, get, lcs, set, ttl (first-char dispatch)
 *   len == 4..7:  256-slot / 128-pilot perfect hash
 *   len == 8..15: 128-slot / 64-pilot perfect hash
 *   other keys:   no match (caller must use its ordinary hash table)
 * Key set and tables are generated from src/commands.def at BUILD time.
 * Do not edit this generated header directly.
 *
 * Each caller owns a vkph_table containing lookup metadata and mutable void*
 * values. This header never allocates, owns, or frees the values. Mutations
 * must be synchronized with concurrent lookups by the application.
 *
 * Typical use:
 *    vkph_table ph;
 *    vkph_init(&ph);
 *    sds name = sdsnew("GET");
 *    vkph_bind(&ph, name, get_server_command_ptr);
 *    void *cmd = vkph_find(&ph, name);
 *    if (!cmd) cmd = existing_hashtable_lookup(name, name_len);
 *    // After a successful rename/delete in the authoritative namespace:
 *    vkph_invalidate(&ph, old_name);
 *
 * Generated read-only tables are TU-local ('static const'). Including this
 * header in multiple TUs duplicates the immutable tables in each TU.
 *
 * Safety: names are SDS values, so key[sdslen(key)] is a readable NUL. For
 * 8..15 bytes, both 8-byte reads stay within [key,key+sdslen(key)).
 * Unaligned accesses use memcpy. Portable scalar loads are used on non-LE
 * architectures or if VKPH_PORTABLE_BYTE_LOADS is defined.
 */
#ifndef VALKEY_COMMAND_PH_H_INCLUDED
#define VALKEY_COMMAND_PH_H_INCLUDED

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>

#include "sds.h"

#if CHAR_BIT != 8
#error "valkey_command_ph.h requires 8-bit bytes"
#endif

#if defined(__cplusplus)
extern "C" {
#endif

/* clang-format off */
/* @VKPH_GENERATED@ */
/* clang-format on */

/* Internal-only: a 64-bit SWAR (byte-parallel) ASCII A-Z -> a-z fold.
 * Bytes outside ASCII uppercase are preserved, including NUL/non-ASCII. */
static inline uint64_t
vkph_ascii_fold64(uint64_t x) {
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
    memcpy(&first, p, 8u);
    memcpy(&tail, p + len - 8u, 8u);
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

/* Precondition: p is an SDS with sdslen(p) == 3. */
static inline int vkph_three_byte_slot(const unsigned char *p) {
    unsigned id = vkph_three_byte_ids[p[0] | 0x20u];
    uint32_t x = vkph_load_three_byte(p) | UINT32_C(0x00202020);
    return x == vkph_three_byte_keys[id] ? (int)id - 1 : -1;
}

/* Returns -1 for a non-member, or 0..(6+256+128-1) otherwise.
 * A slot can correspond to a static key regardless of whether it is bound. */
static inline int vkph_slot(const_sds key) {
    const unsigned char *p = (const unsigned char *)key;
    size_t len;
    if (!p) return -1;
    len = sdslen(key);
    if (len == 3u) return vkph_three_byte_slot(p);
    if (len >= 4u && len <= 7u) {
        uint64_t x = vkph_ascii_fold64(vkph_load_short(p, len)) |
                     ((uint64_t)len << 56);
        uint64_t h = x * VKPH_S_K0;
        unsigned slot = (unsigned)(((h >> VKPH_S_BASE_SHIFT) + vkph_short_data.pilots[h >> VKPH_S_BUCKET_SHIFT]) & (VKPH_SHORT_SLOTS - 1u));
        return vkph_short_data.lo[slot] == x ? (int)(VKPH_THREE_BYTE_COUNT + slot) : -1;
    }
    if (len >= 8u && len <= 15u) {
        uint64_t lo, hi, h;
        unsigned slot;
        vkph_load_wide(p, len, &lo, &hi);
        h = (lo * VKPH_W_K0) ^ (hi * VKPH_W_K1);
        slot = (unsigned)(((h >> VKPH_W_BASE_SHIFT) + vkph_wide_data.pilots[h >> VKPH_W_BUCKET_SHIFT]) & (VKPH_WIDE_SLOTS - 1u));
        return (vkph_wide_data.slots[slot].lo == lo && vkph_wide_data.slots[slot].hi == hi) ? (int)(VKPH_THREE_BYTE_COUNT + VKPH_SHORT_SLOTS + slot) : -1;
    }
    return -1;
}

/* Clear all bindings. Does not release any user objects. */
static inline void vkph_init(vkph_table *table) {
    unsigned i;
    if (!table) return;
    memset(table, 0, sizeof(*table));
    memcpy(table->short_pilots, vkph_short_data.pilots,
           sizeof(table->short_pilots));
    memcpy(table->wide_pilots, vkph_wide_data.pilots,
           sizeof(table->wide_pilots));
    for (i = 0; i != VKPH_SHORT_SLOTS; ++i)
        table->short_slots[i].key = vkph_short_data.lo[i];
    for (i = 0; i != VKPH_WIDE_SLOTS; ++i) {
        table->wide_slots[i].lo = vkph_wide_data.slots[i].lo;
        table->wide_slots[i].hi = vkph_wide_data.slots[i].hi;
    }
}

/* Bind/replace a value only for a precomputed builtin name. Returns 1 if the
 * name is known, 0 otherwise. Pass NULL to invalidate a known name. */
static inline int vkph_bind(vkph_table *table, const_sds key, void *value) {
    int slot;
    unsigned u;
    if (!table) return 0;
    slot = vkph_slot(key);
    if (slot < 0) return 0;
    u = (unsigned)slot;
    if (u < VKPH_THREE_BYTE_COUNT)
        table->three_byte_values[u] = value;
    else if (u < VKPH_THREE_BYTE_COUNT + VKPH_SHORT_SLOTS)
        table->short_slots[u - VKPH_THREE_BYTE_COUNT].value = value;
    else
        table->wide_slots[u - VKPH_THREE_BYTE_COUNT - VKPH_SHORT_SLOTS].value = value;
    return 1;
}

/* Invalidate a builtin command after successful removal from the authoritative
 * command namespace (e.g. rename-command). Returns 1 if known. */
static inline int vkph_invalidate(vkph_table *table, const_sds key) {
    return vkph_bind(table, key, NULL);
}

/* Preconditions: table and p are non-NULL. */
static inline void *vkph_find_three_byte(const vkph_table *table, const unsigned char *p) {
    int slot = vkph_three_byte_slot(p);
    return slot < 0 ? NULL : table->three_byte_values[(unsigned)slot];
}

/* Preconditions: table and p are non-NULL; 4 <= len <= 7. */
static inline void *vkph_find_short(const vkph_table *table, const unsigned char *p, size_t len) {
    uint64_t x = vkph_ascii_fold64(vkph_load_short(p, len)) |
                 ((uint64_t)len << 56);
    uint64_t h = x * VKPH_S_K0;
    unsigned slot = (unsigned)(((h >> VKPH_S_BASE_SHIFT) + table->short_pilots[h >> VKPH_S_BUCKET_SHIFT]) & (VKPH_SHORT_SLOTS - 1u));
    return table->short_slots[slot].key == x ? table->short_slots[slot].value : NULL;
}

/* Preconditions: table and p are non-NULL; 8 <= len <= 15. */
static inline void *vkph_find_wide(const vkph_table *table, const unsigned char *p, size_t len) {
    uint64_t lo, hi, h;
    unsigned slot;
    vkph_load_wide(p, len, &lo, &hi);
    h = (lo * VKPH_W_K0) ^ (hi * VKPH_W_K1);
    slot = (unsigned)(((h >> VKPH_W_BASE_SHIFT) + table->wide_pilots[h >> VKPH_W_BUCKET_SHIFT]) & (VKPH_WIDE_SLOTS - 1u));
    return (table->wide_slots[slot].lo == lo && table->wide_slots[slot].hi == hi) ? table->wide_slots[slot].value : NULL;
}

/* NULL means unknown OR known but inactive: caller should fall back to its
 * authoritative mutable hash table. No dynamic aliases are stored here. */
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


/* Generated builtin index -> PH slot mapping. Original serverCommandTable order.
 * For builtin names outside [3, 15], returns -1 (normal hashtable fallback).
 * Use vkph_bind_builtin_checked during Valkey startup to verify order/name.
 */
static inline int vkph_builtin_slot(size_t builtin_index) {
    if (builtin_index >= VKPH_BUILTIN_COUNT) return -1;
    return (int)vkph_builtin_slots[builtin_index];
}

static inline int vkph_bind_builtin_checked(vkph_table *table,
                                            size_t builtin_index,
                                            const_sds name,
                                            void *value) {
    int slot;
    unsigned u;
    if (!table || !name || builtin_index >= VKPH_BUILTIN_COUNT) return 0;
    slot = vkph_builtin_slot(builtin_index);
    /* Check that header and serverCommandTable refer to the SAME order and key.
     * A mismatch is an error, not an opportunity to bind an incorrect command.
     * -1 is reserved for the unsupported (e.g. >15-byte) names.
     */
    if (slot < 0) return vkph_slot(name) == -1;
    if (vkph_slot(name) != slot) return 0;
    u = (unsigned)slot;
    if (u < VKPH_THREE_BYTE_COUNT)
        table->three_byte_values[u] = value;
    else if (u < VKPH_THREE_BYTE_COUNT + VKPH_SHORT_SLOTS)
        table->short_slots[u - VKPH_THREE_BYTE_COUNT].value = value;
    else
        table->wide_slots[u - VKPH_THREE_BYTE_COUNT - VKPH_SHORT_SLOTS].value = value;
    return 1;
}

#undef VKPH_S_BASE_SHIFT
#undef VKPH_S_BUCKET_SHIFT
#undef VKPH_W_BASE_SHIFT
#undef VKPH_W_BUCKET_SHIFT
#undef VKPH_S_K0
#undef VKPH_W_K0
#undef VKPH_W_K1
#undef VKPH_LITTLE_ENDIAN_LOADS
#undef VKPH_UNLIKELY

#if defined(__cplusplus)
} /* extern "C" */
#endif
#endif /* VALKEY_COMMAND_PH_H_INCLUDED */
