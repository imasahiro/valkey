/*
 * Runtime perfect-hash construction for Valkey command names.
 * SPDX-License-Identifier: BSD-3-Clause
 */
#include "valkey_command_ph.h"

#define VKPH_MAX_FAMILY_SLOTS VKPH_SHORT_SLOTS
#define VKPH_MAX_BUCKETS VKPH_SHORT_BUCKETS
#define VKPH_MAX_SEED_ATTEMPTS 20000u

typedef struct vkph_build_key {
    uint64_t lo;
    uint64_t hi;
    void *value;
} vkph_build_key;

static uint64_t vkph_next_seed(uint64_t *state) {
    uint64_t z;
    *state += UINT64_C(0x9e3779b97f4a7c15);
    z = *state;
    z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
    return z ^ (z >> 31);
}

static uint64_t vkph_key_hash(const vkph_build_key *key, uint64_t k0, uint64_t k1) {
    return (key->lo * k0) ^ (key->hi * k1);
}

static int vkph_place(const vkph_build_key *keys, unsigned key_count, unsigned slot_count, unsigned bucket_count, unsigned bucket_shift, unsigned base_shift, uint64_t k0, uint64_t k1, uint8_t *pilots, int16_t *owners) {
    uint64_t hashes[VKPH_MAX_FAMILY_SLOTS];
    int16_t bucket_heads[VKPH_MAX_BUCKETS];
    int16_t next[VKPH_MAX_FAMILY_SLOTS];
    uint16_t bucket_counts[VKPH_MAX_BUCKETS];
    uint16_t bucket_order[VKPH_MAX_BUCKETS];
    uint16_t positions[VKPH_MAX_FAMILY_SLOTS];
    uint16_t position_keys[VKPH_MAX_FAMILY_SLOTS];
    unsigned i, b;

    memset(bucket_heads, 0xff, bucket_count * sizeof(bucket_heads[0]));
    memset(bucket_counts, 0, bucket_count * sizeof(bucket_counts[0]));
    memset(owners, 0xff, slot_count * sizeof(owners[0]));
    memset(pilots, 0, bucket_count * sizeof(pilots[0]));

    for (i = 0; i < key_count; ++i) {
        hashes[i] = vkph_key_hash(&keys[i], k0, k1);
        b = (unsigned)(hashes[i] >> bucket_shift);
        next[i] = bucket_heads[b];
        bucket_heads[b] = (int16_t)i;
        ++bucket_counts[b];
    }

    for (b = 0; b < bucket_count; ++b) bucket_order[b] = (uint16_t)b;
    for (i = 1; i < bucket_count; ++i) {
        uint16_t current = bucket_order[i];
        unsigned j = i;
        while (j > 0) {
            uint16_t previous = bucket_order[j - 1u];
            if (bucket_counts[previous] > bucket_counts[current] ||
                (bucket_counts[previous] == bucket_counts[current] && previous < current))
                break;
            bucket_order[j] = previous;
            --j;
        }
        bucket_order[j] = current;
    }

    for (i = 0; i < bucket_count; ++i) {
        unsigned pilot;
        b = bucket_order[i];
        if (bucket_counts[b] == 0) break;
        for (pilot = 0; pilot < slot_count && pilot < 256u; ++pilot) {
            int16_t key_index;
            unsigned placed = 0;
            int valid = 1;
            for (key_index = bucket_heads[b]; key_index >= 0; key_index = next[key_index]) {
                unsigned pos = (unsigned)(((hashes[key_index] >> base_shift) + pilot) & (slot_count - 1u));
                unsigned j;
                if (owners[pos] >= 0) {
                    valid = 0;
                    break;
                }
                for (j = 0; j < placed; ++j) {
                    if (positions[j] == pos) {
                        valid = 0;
                        break;
                    }
                }
                if (!valid) break;
                positions[placed] = (uint16_t)pos;
                position_keys[placed] = (uint16_t)key_index;
                ++placed;
            }
            if (!valid) continue;
            pilots[b] = (uint8_t)pilot;
            while (placed > 0) {
                --placed;
                owners[positions[placed]] = (int16_t)position_keys[placed];
            }
            break;
        }
        if (pilot == slot_count || pilot == 256u) return 0;
    }
    return 1;
}

static int vkph_build_family(const vkph_build_key *keys, unsigned key_count, unsigned slot_count, unsigned bucket_count, unsigned bucket_shift, unsigned base_shift, int wide, uint8_t *pilots, int16_t *owners, uint64_t *k0, uint64_t *k1) {
    uint64_t state = UINT64_C(0x5155cb02) ^ key_count ^ slot_count ^ ((uint64_t)bucket_count << 11);
    unsigned attempt;
    for (attempt = 0; attempt < VKPH_MAX_SEED_ATTEMPTS; ++attempt) {
        uint64_t candidate_k0 = vkph_next_seed(&state) | 1u;
        uint64_t candidate_k1 = wide ? (vkph_next_seed(&state) | 1u) : 0;
        if (vkph_place(keys, key_count, slot_count, bucket_count,
                       bucket_shift, base_shift, candidate_k0, candidate_k1,
                       pilots, owners)) {
            *k0 = candidate_k0;
            *k1 = candidate_k1;
            return 1;
        }
    }
    return 0;
}

int vkph_build(vkph_table *table, const vkph_entry *entries, size_t count) {
    vkph_build_key short_keys[VKPH_SHORT_SLOTS];
    vkph_build_key wide_keys[VKPH_WIDE_SLOTS];
    int16_t short_owners[VKPH_SHORT_SLOTS];
    int16_t wide_owners[VKPH_WIDE_SLOTS];
    unsigned three_byte_count = 0;
    unsigned short_count = 0;
    unsigned wide_count = 0;
    uint64_t unused_k1;
    size_t i;

    if (!table || (!entries && count != 0)) return 0;
    memset(table, 0, sizeof(*table));
    for (i = 0; i < count; ++i) {
        const unsigned char *p = (const unsigned char *)entries[i].name;
        size_t len;
        if (!p) goto fail;
        len = sdslen(entries[i].name);
        if (len == 3u) {
            unsigned first = p[0] | 0x20u;
            unsigned id;
            if (table->three_byte_ids[first] != 0 || three_byte_count == VKPH_THREE_BYTE_CAPACITY) goto fail;
            id = ++three_byte_count;
            table->three_byte_ids[first] = (uint8_t)id;
            table->three_byte_keys[id] = vkph_load_three_byte(p) | UINT32_C(0x00202020);
            table->three_byte_values[id - 1u] = entries[i].value;
        } else if (len >= 4u && len <= 7u) {
            if (short_count == VKPH_SHORT_SLOTS) goto fail;
            short_keys[short_count].lo = vkph_ascii_fold64(vkph_load_short(p, len)) | ((uint64_t)len << 56);
            short_keys[short_count].hi = 0;
            short_keys[short_count].value = entries[i].value;
            ++short_count;
        } else if (len >= 8u && len <= 15u) {
            if (wide_count == VKPH_WIDE_SLOTS) goto fail;
            vkph_load_wide(p, len, &wide_keys[wide_count].lo, &wide_keys[wide_count].hi);
            wide_keys[wide_count].value = entries[i].value;
            ++wide_count;
        }
    }

    if (!vkph_build_family(short_keys, short_count, VKPH_SHORT_SLOTS,
                           VKPH_SHORT_BUCKETS, VKPH_SHORT_BUCKET_SHIFT,
                           VKPH_SHORT_BASE_SHIFT, 0, table->short_pilots,
                           short_owners, &table->short_k0, &unused_k1) ||
        !vkph_build_family(wide_keys, wide_count, VKPH_WIDE_SLOTS,
                           VKPH_WIDE_BUCKETS, VKPH_WIDE_BUCKET_SHIFT,
                           VKPH_WIDE_BASE_SHIFT, 1, table->wide_pilots,
                           wide_owners, &table->wide_k0, &table->wide_k1)) {
        goto fail;
    }

    for (i = 0; i < VKPH_SHORT_SLOTS; ++i) {
        int owner = short_owners[i];
        if (owner < 0) continue;
        table->short_slots[i].key = short_keys[owner].lo;
        table->short_slots[i].value = short_keys[owner].value;
    }
    for (i = 0; i < VKPH_WIDE_SLOTS; ++i) {
        int owner = wide_owners[i];
        if (owner < 0) continue;
        table->wide_slots[i].lo = wide_keys[owner].lo;
        table->wide_slots[i].hi = wide_keys[owner].hi;
        table->wide_slots[i].value = wide_keys[owner].value;
    }
    return 1;

fail:
    memset(table, 0, sizeof(*table));
    return 0;
}
