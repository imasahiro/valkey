/*
 * Runtime perfect-hash construction for Valkey command names.
 * SPDX-License-Identifier: BSD-3-Clause
 */
#include "valkey_command_ph.h"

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

static uint64_t vkph_key_hash(const vkph_build_key *key, uint64_t k0) {
    return (key->lo ^ key->hi) * k0;
}

static int vkph_place(const vkph_build_key *keys, unsigned key_count, uint64_t k0, uint8_t *pilots, int16_t *owners) {
    uint64_t hashes[VKPH_SLOTS];
    int16_t bucket_heads[VKPH_BUCKETS];
    int16_t next[VKPH_SLOTS];
    uint16_t bucket_counts[VKPH_BUCKETS];
    uint16_t bucket_order[VKPH_BUCKETS];
    uint16_t positions[VKPH_SLOTS];
    uint16_t position_keys[VKPH_SLOTS];
    unsigned i, b;

    memset(bucket_heads, 0xff, sizeof(bucket_heads));
    memset(bucket_counts, 0, sizeof(bucket_counts));
    memset(owners, 0xff, sizeof(*owners) * VKPH_SLOTS);
    memset(pilots, 0, sizeof(*pilots) * VKPH_BUCKETS);

    for (i = 0; i < key_count; ++i) {
        hashes[i] = vkph_key_hash(&keys[i], k0);
        b = (unsigned)(hashes[i] >> VKPH_BUCKET_SHIFT);
        next[i] = bucket_heads[b];
        bucket_heads[b] = (int16_t)i;
        ++bucket_counts[b];
    }

    for (b = 0; b < VKPH_BUCKETS; ++b) bucket_order[b] = (uint16_t)b;
    for (i = 1; i < VKPH_BUCKETS; ++i) {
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

    for (i = 0; i < VKPH_BUCKETS; ++i) {
        unsigned pilot;
        b = bucket_order[i];
        if (bucket_counts[b] == 0) break;
        for (pilot = 0; pilot < 256u; ++pilot) {
            int16_t key_index;
            unsigned placed = 0;
            int valid = 1;
            for (key_index = bucket_heads[b]; key_index >= 0; key_index = next[key_index]) {
                unsigned pos = (unsigned)(((hashes[key_index] >> VKPH_BASE_SHIFT) + pilot) &
                                          (VKPH_SLOTS - 1u));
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
        if (pilot == 256u) return 0;
    }
    return 1;
}

static int vkph_build_hash(const vkph_build_key *keys, unsigned key_count, uint8_t *pilots, int16_t *owners, uint64_t *k0) {
    uint64_t state = UINT64_C(0x5155cb02) ^ key_count ^ VKPH_SLOTS ^ ((uint64_t)VKPH_BUCKETS << 11);
    unsigned attempt;
    for (attempt = 0; attempt < VKPH_MAX_SEED_ATTEMPTS; ++attempt) {
        uint64_t candidate = vkph_next_seed(&state) | 1u;
        if (vkph_place(keys, key_count, candidate, pilots, owners)) {
            *k0 = candidate;
            return 1;
        }
    }
    return 0;
}

int vkph_build(vkph_table *table, const vkph_entry *entries, size_t count) {
    vkph_build_key keys[VKPH_SLOTS];
    int16_t owners[VKPH_SLOTS];
    unsigned key_count = 0;
    size_t i;

    if (!table || (!entries && count != 0)) return 0;
    memset(table, 0, sizeof(*table));
    for (i = 0; i < count; ++i) {
        const unsigned char *p = (const unsigned char *)entries[i].name;
        size_t len;
        if (!p) goto fail;
        len = sdslen(entries[i].name);
        if (len < 3u || len > VKPH_MAX_INPUT_LEN) continue;
        if (key_count == VKPH_SLOTS) goto fail;
        vkph_load_key(p, len, &keys[key_count].lo, &keys[key_count].hi);
        keys[key_count].value = entries[i].value;
        ++key_count;
    }

    if (!vkph_build_hash(keys, key_count, table->pilots, owners, &table->k0)) goto fail;

    for (i = 0; i < VKPH_SLOTS; ++i) {
        int owner = owners[i];
        if (owner < 0) continue;
        table->slots[i].lo = keys[owner].lo;
        table->slots[i].hi = keys[owner].hi;
        table->slots[i].value = keys[owner].value;
    }
    return 1;

fail:
    memset(table, 0, sizeof(*table));
    return 0;
}
