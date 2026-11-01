/*
 * valkey_command_ph.h -- portable, precomputed perfect hash for Valkey commands.
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Header-only C99 perfect hash with optional Valkey robj/SDS adapter,
 * no compiler intrinsics, allocation, strlen(), or tolower() required.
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
 *    vkph_bind(&ph, "GET", 3, get_server_command_ptr);
 *    void *cmd = vkph_find(&ph, name, name_len);
 *    if (!cmd) cmd = existing_hashtable_lookup(name, name_len);
 *    // After a successful rename/delete in the authoritative namespace:
 *    vkph_invalidate(&ph, old_name, old_name_len);
 *
 * By default generated read-only tables are TU-local ('static const'), so
 * including this header in multiple TUs may duplicate the immutable tables in each TU.
 * Optional one-copy mode: define VKPH_SHARED_TABLES in ALL users of the header,
 * and define VKPH_IMPLEMENTATION in EXACTLY ONE of those translation units.
 * The implementation TU must include this header with those macros set.
 *
 * Safety: names are (pointer, length), not NUL-terminated. For 8..15 bytes,
 * the two 8-byte reads overlap and both stay entirely within [key,key+len).
 * Unaligned accesses use memcpy. Portable scalar loads are used on non-LE
 * architectures or if VKPH_PORTABLE_BYTE_LOADS is defined.
 */
#ifndef VALKEY_COMMAND_PH_H_INCLUDED
#define VALKEY_COMMAND_PH_H_INCLUDED

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>

#if CHAR_BIT != 8
#error "valkey_command_ph.h requires 8-bit bytes"
#endif

#if defined(__cplusplus)
extern "C" {
#endif

/* clang-format off */
/* @VKPH_GENERATED@ */
/* clang-format on */
#undef VKPH_PRIV_RO_DEF
#undef VKPH_PRIV_EMIT_TABLES

/* Internal-only: a 64-bit SWAR (byte-parallel) ASCII A-Z -> a-z fold.
 * Bytes outside ASCII uppercase are preserved, including NUL/non-ASCII. */
static inline uint64_t
vkph_priv_ascii_fold64(uint64_t x) {
    const uint64_t high = UINT64_C(0x8080808080808080);
    uint64_t y = x | high;
    return x | (((y - UINT64_C(0x4141414141414141)) &
                 ~(y - UINT64_C(0x5b5b5b5b5b5b5b5b)) & ~x & high) >>
                2);
}

/* Byte-order-independent canonical LE lane representation. */
#if !defined(VKPH_PORTABLE_BYTE_LOADS) && ((defined(__BYTE_ORDER__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)) || defined(_WIN32) || defined(__LITTLE_ENDIAN__))
#define VKPH_PRIV_LITTLE_ENDIAN_LOADS 1
#else
#define VKPH_PRIV_LITTLE_ENDIAN_LOADS 0
#endif

/* Precondition: 3 <= len <= 7. Safe even at page boundaries. */
static inline uint64_t vkph_priv_load_short(const unsigned char *p, size_t len) {
#if VKPH_PRIV_LITTLE_ENDIAN_LOADS
    if (len == 3u) {
        uint16_t first, last;
        memcpy(&first, p, 2u);
        memcpy(&last, p + 1u, 2u);
        return (uint64_t)first | ((uint64_t)last << 8);
    } else {
        uint32_t first, last;
        memcpy(&first, p, 4u);
        memcpy(&last, p + len - 4u, 4u);
        return (uint64_t)first | ((uint64_t)last << (8u * (unsigned)(len - 4u)));
    }
#else
    uint64_t x = 0;
    size_t i;
    for (i = 0; i != len; ++i) x |= (uint64_t)p[i] << (8u * (unsigned)i);
    return x;
#endif
}

/* Precondition: 8 <= len <= 15. Correct at len == 8 (no shift by 64). */
static inline void vkph_priv_load_wide(const unsigned char *p, size_t len, uint64_t *lo, uint64_t *hi) {
    uint64_t first, rest;
#if VKPH_PRIV_LITTLE_ENDIAN_LOADS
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
    *lo = vkph_priv_ascii_fold64(first);
    *hi = vkph_priv_ascii_fold64(rest) | ((uint64_t)len << 56);
}

/* Precondition: key points to exactly >=3 readable bytes. */
static inline int vkph_priv_three_slot(const unsigned char *p) {
    unsigned first = (unsigned)(p[0] | 0x20u);
    unsigned id;
    uint32_t x;
    if (first < (unsigned)'a' || first > (unsigned)'z') return -1;
    id = vkph_priv_three_first[first - (unsigned)'a'];
    if (!id) return -1;
    /* Only six lowercase ASCII strings can pass the exact comparison. */
    x = (uint32_t)vkph_priv_load_short(p, 3u) | UINT32_C(0x00202020);
    return x == vkph_priv_three_packed[id - 1u] ? (int)(id - 1u) : -1;
}

/* Returns -1 for a non-member, or 0..(6+256+128-1) otherwise.
 * A slot can correspond to a static key regardless of whether it is bound. */
static inline int vkph_slot(const void *key, size_t len) {
    const unsigned char *p = (const unsigned char *)key;
    if (!p) return -1;
    if (len == 3u) return vkph_priv_three_slot(p);
    if (len >= 4u && len <= 7u) {
        uint64_t x = vkph_priv_ascii_fold64(vkph_priv_load_short(p, len)) |
                     ((uint64_t)len << 56);
        uint64_t h = x * VKPH_PRIV_S_K0;
        unsigned slot = (unsigned)(((h >> VKPH_PRIV_S_BASE_SHIFT) + vkph_priv_s.pilots[h >> VKPH_PRIV_S_BUCKET_SHIFT]) & (VKPH_SHORT_SLOTS - 1u));
        return vkph_priv_s.lo[slot] == x ? (int)(VKPH_THREE_COUNT + slot) : -1;
    }
    if (len >= 8u && len <= 15u) {
        uint64_t lo, hi, h;
        unsigned slot;
        vkph_priv_load_wide(p, len, &lo, &hi);
        h = (lo * VKPH_PRIV_W_K0) ^ (hi * VKPH_PRIV_W_K1);
        slot = (unsigned)(((h >> VKPH_PRIV_W_BASE_SHIFT) + vkph_priv_w.pilots[h >> VKPH_PRIV_W_BUCKET_SHIFT]) & (VKPH_WIDE_SLOTS - 1u));
        return (vkph_priv_w.slots[slot].lo == lo && vkph_priv_w.slots[slot].hi == hi) ? (int)(VKPH_THREE_COUNT + VKPH_SHORT_SLOTS + slot) : -1;
    }
    return -1;
}

/* Clear all bindings. Does not release any user objects. */
static inline void vkph_init(vkph_table *table) {
    unsigned i;
    if (!table) return;
    memset(table, 0, sizeof(*table));
    memcpy(table->short_pilots, vkph_priv_s.pilots,
           sizeof(table->short_pilots));
    memcpy(table->wide_pilots, vkph_priv_w.pilots,
           sizeof(table->wide_pilots));
    for (i = 0; i != VKPH_SHORT_SLOTS; ++i)
        table->short_slots[i].key = vkph_priv_s.lo[i];
    for (i = 0; i != VKPH_WIDE_SLOTS; ++i) {
        table->wide_slots[i].lo = vkph_priv_w.slots[i].lo;
        table->wide_slots[i].hi = vkph_priv_w.slots[i].hi;
    }
}

/* Bind/replace a value only for a precomputed builtin name. Returns 1 if the
 * name is known, 0 otherwise. Pass NULL to invalidate a known name. */
static inline int vkph_bind(vkph_table *table, const void *key, size_t len, void *value) {
    int slot;
    unsigned u;
    if (!table) return 0;
    slot = vkph_slot(key, len);
    if (slot < 0) return 0;
    u = (unsigned)slot;
    if (u < VKPH_THREE_COUNT)
        table->three_values[u] = value;
    else if (u < VKPH_THREE_COUNT + VKPH_SHORT_SLOTS)
        table->short_slots[u - VKPH_THREE_COUNT].value = value;
    else
        table->wide_slots[u - VKPH_THREE_COUNT - VKPH_SHORT_SLOTS].value = value;
    return 1;
}

/* Invalidate a builtin command after successful removal from the authoritative
 * command namespace (e.g. rename-command). Returns 1 if known. */
static inline int vkph_invalidate(vkph_table *table, const void *key, size_t len) {
    return vkph_bind(table, key, len, NULL);
}

/* NULL means unknown OR known but inactive: caller should fall back to its
 * authoritative mutable hash table. No dynamic aliases are stored here. */
static inline void *vkph_find(const vkph_table *table, const void *key, size_t len) {
    const unsigned char *p = (const unsigned char *)key;
    if (!table || !p) return NULL;
    if (len == 3u) {
        int slot = vkph_priv_three_slot(p);
        return slot < 0 ? NULL : table->three_values[(unsigned)slot];
    }
    if (len >= 4u && len <= 7u) {
        uint64_t x = vkph_priv_ascii_fold64(vkph_priv_load_short(p, len)) |
                     ((uint64_t)len << 56);
        uint64_t h = x * VKPH_PRIV_S_K0;
        unsigned slot = (unsigned)(((h >> VKPH_PRIV_S_BASE_SHIFT) + table->short_pilots[h >> VKPH_PRIV_S_BUCKET_SHIFT]) & (VKPH_SHORT_SLOTS - 1u));
        return table->short_slots[slot].key == x ? table->short_slots[slot].value : NULL;
    }
    if (len >= 8u && len <= 15u) {
        uint64_t lo, hi, h;
        unsigned slot;
        vkph_priv_load_wide(p, len, &lo, &hi);
        h = (lo * VKPH_PRIV_W_K0) ^ (hi * VKPH_PRIV_W_K1);
        slot = (unsigned)(((h >> VKPH_PRIV_W_BASE_SHIFT) + table->wide_pilots[h >> VKPH_PRIV_W_BUCKET_SHIFT]) & (VKPH_WIDE_SLOTS - 1u));
        return (table->wide_slots[slot].lo == lo && table->wide_slots[slot].hi == hi) ? table->wide_slots[slot].value : NULL;
    }
    return NULL;
}


/* Generated builtin index -> PH slot mapping. Original serverCommandTable order.
 * For builtin names outside [3, 15], returns -1 (normal hashtable fallback).
 * Use vkph_bind_builtin_checked during Valkey startup to verify order/name.
 */
static inline int vkph_builtin_slot(size_t builtin_index) {
    if (builtin_index >= VKPH_BUILTIN_COUNT) return -1;
    return (int)vkph_priv_builtin_slots[builtin_index];
}

static inline int vkph_bind_builtin_checked(vkph_table *table,
                                            size_t builtin_index,
                                            const void *name,
                                            size_t len,
                                            void *value) {
    int slot;
    unsigned u;
    if (!table || !name || builtin_index >= VKPH_BUILTIN_COUNT) return 0;
    slot = vkph_builtin_slot(builtin_index);
    /* Check that header and serverCommandTable refer to the SAME order and key.
     * A mismatch is an error, not an opportunity to bind an incorrect command.
     * -1 is reserved for the unsupported (e.g. >15-byte) names.
     */
    if (slot < 0) return vkph_slot(name, len) == -1;
    if (vkph_slot(name, len) != slot) return 0;
    u = (unsigned)slot;
    if (u < VKPH_THREE_COUNT)
        table->three_values[u] = value;
    else if (u < VKPH_THREE_COUNT + VKPH_SHORT_SLOTS)
        table->short_slots[u - VKPH_THREE_COUNT].value = value;
    else
        table->wide_slots[u - VKPH_THREE_COUNT - VKPH_SHORT_SLOTS].value = value;
    return 1;
}

/* -------------------------------------------------------------------------
 * Valkey-specific SDS and robj adapters.
 * Enable with -DVKPH_WITH_VALKEY=1 in server.c (or define before include).
 * Include server.h before this generated header. No .c implementation needed.
 *
 * VKPH_VALKEY_INPUT_MODE:
 *  -1: disable PH lookup (hashtable-only reference)
 *   0: portable bounded loads, objectGetVal()+sdslen() (control)
 *   1: objectGetVal()+sdslen(), SDS NUL/TYPE_8 fast loads
 *   2: direct keyless EMBSTR extraction + SDS NUL/TYPE_8 fast loads
 *
 * The mutable PH is not a replacement for server.commands; on NULL match,
 * ALWAYS use the authoritative hashtableFind().
 */
#if defined(VKPH_WITH_VALKEY) && VKPH_WITH_VALKEY
#ifndef VKPH_VALKEY_INPUT_MODE
#define VKPH_VALKEY_INPUT_MODE 2
#endif
#if VKPH_VALKEY_INPUT_MODE < -1 || VKPH_VALKEY_INPUT_MODE > 2
#error "VKPH_VALKEY_INPUT_MODE must be -1, 0, 1 or 2"
#endif
/* Intentionally use Valkey's real robj/SDS definitions. In server.c, include
 * server.h before valkey_command_ph.h. This keeps the generated header usable
 * standalone without depending on Valkey in all other translation units. */

/* Precondition: p points to a valid SDS string with a readable p[len]==0.
 * If sds8 is true, the 3-byte SDS_TYPE_8 header is readable before p.
 * Returns NULL if no builtin matches or its mutable slot is invalidated.
 * Use little-endian optimizations only when proven safe. */
static inline void *vkph_priv_find_sds_bytes(const vkph_table *table,
                                             const unsigned char *p,
                                             size_t len,
                                             int sds8) {
    if (!table || !p) return NULL;
#if !VKPH_PRIV_LITTLE_ENDIAN_LOADS
    (void)sds8;
    return vkph_find(table, p, len);
#else
    if (len == 3u) {
        uint32_t x;
        unsigned first = (unsigned)(p[0] | 0x20u);
        unsigned id;
        if (first < (unsigned)'a' || first > (unsigned)'z') return NULL;
        id = vkph_priv_three_first[first - (unsigned)'a'];
        if (!id) return NULL;
        /* Valid SDS guarantees p[3] == NUL. OR-fold is valid here because
         * all six 3-byte builtin names consist exclusively of ASCII letters.
         * Other ASCII/non-ASCII bytes cannot fold to these keys. */
        memcpy(&x, p, sizeof x);
        x |= UINT32_C(0x00202020);
        return x == vkph_priv_three_packed[id - 1u]
                   ? table->three_values[id - 1u]
                   : NULL;
    }
    if (len >= 4u && len <= 7u) {
        uint64_t x, h;
        unsigned slot;
        if (sds8) {
            /* 8-byte window: (7-len) SDS header bytes + len name bytes
             * + one terminating NUL. The header bytes shift out. */
            uint64_t v;
            memcpy(&v, p - (7u - len), sizeof v);
            x = v >> (8u * (unsigned)(7u - len));
        } else {
            x = vkph_priv_load_short(p, len);
        }
        x = vkph_priv_ascii_fold64(x) | ((uint64_t)len << 56);
        h = x * VKPH_PRIV_S_K0;
        slot = (unsigned)(((h >> VKPH_PRIV_S_BASE_SHIFT) +
                           table->short_pilots[h >> VKPH_PRIV_S_BUCKET_SHIFT]) &
                          (VKPH_SHORT_SLOTS - 1u));
        return table->short_slots[slot].key == x
                   ? table->short_slots[slot].value
                   : NULL;
    }
    if (len >= 8u && len <= 15u) {
        uint64_t first, tail, lo, hi, h;
        unsigned slot;
        memcpy(&first, p, sizeof first);
        /* Includes p[len]==NUL. When len==8 the shift yields zero without
         * the conditional mask of the bounded-load implementation. */
        memcpy(&tail, p + len - 7u, sizeof tail);
        lo = vkph_priv_ascii_fold64(first);
        hi = vkph_priv_ascii_fold64(tail >> (8u * (unsigned)(15u - len))) |
             ((uint64_t)len << 56);
        h = (lo * VKPH_PRIV_W_K0) ^ (hi * VKPH_PRIV_W_K1);
        slot = (unsigned)(((h >> VKPH_PRIV_W_BASE_SHIFT) +
                           table->wide_pilots[h >> VKPH_PRIV_W_BUCKET_SHIFT]) &
                          (VKPH_WIDE_SLOTS - 1u));
        return (table->wide_slots[slot].lo == lo &&
                table->wide_slots[slot].hi == hi)
                   ? table->wide_slots[slot].value
                   : NULL;
    }
    return NULL;
#endif
}

/* Generic SDS: no assumptions about SDS type or object encoding. */
static inline void *vkph_find_sds(const vkph_table *table, const_sds name) {
    size_t len;
    if (!name) return NULL;
    len = sdslen(name);
    if (len < 3u || len > 15u) return NULL;
    return vkph_priv_find_sds_bytes(table, (const unsigned char *)name, len,
                                    sdsType(name) == SDS_TYPE_8);
}

/* Valkey request argv[0], including keyless EMBSTR with an optional expire
 * field. RAW and unusual object layouts retain the ordinary SDS accessors.
 * Valkey currently embeds SDS_TYPE_8 for EMBSTR strings. Keep the explicit
 * encoding check to guard against changes in future Valkey versions. */
static inline void *vkph_find_robj(const vkph_table *table, const robj *arg0) {
    if (!table || !arg0) return NULL;
#if VKPH_VALKEY_INPUT_MODE == -1
    (void)table;
    (void)arg0;
    return NULL;
#elif VKPH_VALKEY_INPUT_MODE == 0
    {
        sds s = (sds)objectGetVal(arg0);
        return vkph_find(table, s, sdslen(s));
    }
#elif VKPH_VALKEY_INPUT_MODE == 1
    return vkph_find_sds(table, (const_sds)objectGetVal(arg0));
#else
    if (arg0->hasembval && !arg0->hasembkey &&
        arg0->encoding == OBJ_ENCODING_EMBSTR) {
        const unsigned char *header =
            (const unsigned char *)arg0 + offsetof(struct serverObject, val_ptr) +
            (size_t)arg0->hasexpire * sizeof(long long);
        size_t len = header[0]; /* SDS_TYPE_8 len byte, always at header[0] */
        const unsigned char *p = header + sizeof(struct sdshdr8);
        return vkph_priv_find_sds_bytes(table, p, len, 1);
    }
    return vkph_find_sds(table, (const_sds)objectGetVal(arg0));
#endif
}
#endif /* VKPH_WITH_VALKEY */

#undef VKPH_PRIV_S_BASE_SHIFT
#undef VKPH_PRIV_S_BUCKET_SHIFT
#undef VKPH_PRIV_W_BASE_SHIFT
#undef VKPH_PRIV_W_BUCKET_SHIFT
#undef VKPH_PRIV_S_K0
#undef VKPH_PRIV_W_K0
#undef VKPH_PRIV_W_K1
#undef VKPH_PRIV_LITTLE_ENDIAN_LOADS

#if defined(__cplusplus)
} /* extern "C" */
#endif
#endif /* VALKEY_COMMAND_PH_H_INCLUDED */
