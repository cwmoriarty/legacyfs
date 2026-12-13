#include "internal.h"

/*
 * Self-Contained C11 RFC 8878 Zstandard (Zstd) Frame Decompressor
 *
 * Zero external library dependencies; strictly bounds-checked on every read/write.
 * Supports:
 * - Standard Zstd frames (magic 0xFD2FB528) and skippable frames (0x184D2A50..5F)
 * - Optional frame content size, single-segment mode, and xxHash-64 32-bit checksum
 * - Raw, RLE, and Compressed blocks (max 128 KiB block output)
 * - Raw, RLE, Huffman-compressed (direct & FSE weights, 1-stream & 4-stream), and
 *   treeless (repeated Huffman table) literal sections
 * - FSE sequence decoding (predefined, RLE, FSE-compressed, and repeat tables)
 * - Repeat offsets (1, 4, 8) and overlapping match copies
 */

#define ZSTD_MAGIC              0xFD2FB528U
#define ZSTD_SKIPPABLE_MASK     0xFFFFFFF0U
#define ZSTD_SKIPPABLE_MAGIC    0x184D2A50U
#define ZSTD_MAX_BLOCK_SIZE     131072U /* 128 KiB */
#define ZSTD_MAX_WINDOW_SIZE    (128ULL * 1024ULL * 1024ULL)

#define ZSTD_FSE_MAX_LOG        9U
#define ZSTD_FSE_MAX_SIZE       (1U << ZSTD_FSE_MAX_LOG) /* 512 */
#define ZSTD_HUF_MAX_BITS       11U
#define ZSTD_HUF_MAX_SIZE       (1U << ZSTD_HUF_MAX_BITS) /* 2048 */

/* ---------- xxHash-64 (for optional RFC 8878 32-bit content checksum) ---------- */

#define XXH64_P1 11400714785074694791ULL
#define XXH64_P2 14029467366897019727ULL
#define XXH64_P3  1609587929392839161ULL
#define XXH64_P4  9650029242287828579ULL
#define XXH64_P5  2870177450012600261ULL

static inline uint64_t xxh64_rotl(uint64_t x, unsigned r) {
    return (x << r) | (x >> (64U - r));
}

static inline uint64_t xxh64_round(uint64_t acc, uint64_t input) {
    acc += input * XXH64_P2;
    acc = xxh64_rotl(acc, 31U);
    acc *= XXH64_P1;
    return acc;
}

static inline uint64_t xxh64_merge(uint64_t acc, uint64_t val) {
    val = xxh64_round(0ULL, val);
    acc ^= val;
    acc = acc * XXH64_P1 + XXH64_P4;
    return acc;
}

static uint32_t zstd_xxhash64_low32(const uint8_t *data, size_t len) {
    uint64_t h64;
    size_t pos = 0;

    if (len >= 32U) {
        uint64_t v1 = XXH64_P1 + XXH64_P2;
        uint64_t v2 = XXH64_P2;
        uint64_t v3 = 0ULL;
        uint64_t v4 = 0ULL - XXH64_P1;

        while (pos + 32U <= len) {
            v1 = xxh64_round(v1, lfs_le64(data + pos + 0U));
            v2 = xxh64_round(v2, lfs_le64(data + pos + 8U));
            v3 = xxh64_round(v3, lfs_le64(data + pos + 16U));
            v4 = xxh64_round(v4, lfs_le64(data + pos + 24U));
            pos += 32U;
        }
        h64 = xxh64_rotl(v1, 1U) + xxh64_rotl(v2, 7U) + xxh64_rotl(v3, 12U) + xxh64_rotl(v4, 18U);
        h64 = xxh64_merge(h64, v1);
        h64 = xxh64_merge(h64, v2);
        h64 = xxh64_merge(h64, v3);
        h64 = xxh64_merge(h64, v4);
    } else {
        h64 = XXH64_P5;
    }

    h64 += (uint64_t)len;

    while (pos + 8U <= len) {
        uint64_t k1 = xxh64_round(0ULL, lfs_le64(data + pos));
        h64 ^= k1;
        h64 = xxh64_rotl(h64, 27U) * XXH64_P1 + XXH64_P4;
        pos += 8U;
    }
    while (pos + 4U <= len) {
        h64 ^= (uint64_t)lfs_le32(data + pos) * XXH64_P1;
        h64 = xxh64_rotl(h64, 23U) * XXH64_P2 + XXH64_P3;
        pos += 4U;
    }
    while (pos < len) {
        h64 ^= (uint64_t)data[pos] * XXH64_P5;
        h64 = xxh64_rotl(h64, 11U) * XXH64_P1;
        pos++;
    }

    h64 ^= h64 >> 33;
    h64 *= XXH64_P2;
    h64 ^= h64 >> 29;
    h64 *= XXH64_P3;
    h64 ^= h64 >> 32;
    return (uint32_t)(h64 & 0xFFFFFFFFULL);
}

/* ---------- Bitstream Readers ---------- */

/* Forward LSB-first bit reader (used for FSE distribution headers) */
typedef struct {
    const uint8_t *buf;
    size_t len;
    size_t bit_pos;
} zstd_fbit_t;

static inline size_t zstd_fbit_avail(const zstd_fbit_t *br) {
    size_t total = br->len * 8U;
    return (br->bit_pos <= total) ? (total - br->bit_pos) : 0U;
}

static inline uint32_t zstd_fbit_peek(const zstd_fbit_t *br, unsigned nbits) {
    if (nbits == 0U) return 0U;
    size_t byte_i = br->bit_pos >> 3;
    unsigned bit_off = (unsigned)(br->bit_pos & 7U);
    uint64_t w = 0ULL;
    if (byte_i + 8U <= br->len) {
        w = lfs_le64(br->buf + byte_i);
    } else if (byte_i < br->len) {
        size_t rem = br->len - byte_i;
        for (size_t k = 0U; k < rem; k++) {
            w |= ((uint64_t)br->buf[byte_i + k]) << (k * 8U);
        }
    }
    uint64_t mask = (nbits >= 32U) ? 0xFFFFFFFFULL : ((1ULL << nbits) - 1ULL);
    return (uint32_t)((w >> bit_off) & mask);
}

static inline int zstd_fbit_read(zstd_fbit_t *br, unsigned nbits, uint32_t *out) {
    if (nbits > 32U || zstd_fbit_avail(br) < nbits) return -EIO;
    *out = zstd_fbit_peek(br, nbits);
    br->bit_pos += nbits;
    return 0;
}

/* Backward MSB-first 64-bit word-refill bit reader (Huffman streams, FSE weights, sequences).
 * Valid bits are left-aligned at the MSB of `bit_buf`, with all lower bits guaranteed zero. */
typedef struct {
    const uint8_t *buf;
    size_t byte_pos;
    uint64_t bit_buf;
    unsigned bits_in_buf;
    size_t bits_left;
} zstd_bbit_t;

static inline void zstd_bbit_refill(zstd_bbit_t *br) {
    if (br->byte_pos >= 8U && br->bits_in_buf <= 56U) {
        unsigned can_load = (64U - br->bits_in_buf) >> 3;
        unsigned add_bits = can_load << 3;
        uint64_t raw = lfs_le64(br->buf + br->byte_pos - 8U);
        if (add_bits == 64U) {
            br->bit_buf = raw;
        } else {
            uint64_t mask = (~0ULL) << (64U - add_bits);
            br->bit_buf |= (raw & mask) >> br->bits_in_buf;
        }
        br->byte_pos -= can_load;
        br->bits_in_buf += add_bits;
        return;
    }
    while (br->byte_pos > 0U && br->bits_in_buf <= 56U) {
        br->byte_pos--;
        br->bit_buf |= ((uint64_t)br->buf[br->byte_pos]) << (56U - br->bits_in_buf);
        br->bits_in_buf += 8U;
    }
}

static int zstd_bbit_init(zstd_bbit_t *br, const uint8_t *buf, size_t len) {
    if (!buf || len == 0U) return -EIO;
    uint8_t last = buf[len - 1U];
    if (last == 0U) return -EIO; /* Missing sentinel '1' bit */
    unsigned high_bit = 7U;
    while ((last & (1U << high_bit)) == 0U) {
        high_bit--;
    }
    br->buf = buf;
    br->byte_pos = len - 1U;
    br->bits_in_buf = high_bit;
    br->bit_buf = (high_bit > 0U)
        ? (((uint64_t)last & ((1ULL << high_bit) - 1ULL)) << (64U - high_bit))
        : 0ULL;
    br->bits_left = br->byte_pos * 8U + high_bit;
    zstd_bbit_refill(br);
    return 0;
}

/* Read `nbits` (0..32) from the top of the backward bitstream. Returns -EIO on underflow. */
static inline int zstd_bbit_read(zstd_bbit_t *br, unsigned nbits, uint32_t *out) {
    if (nbits == 0U) {
        *out = 0U;
        return 0;
    }
    if (nbits > 32U || br->bits_left < nbits) return -EIO;
    if (br->bits_in_buf < nbits) {
        zstd_bbit_refill(br);
    }
    *out = (uint32_t)(br->bit_buf >> (64U - nbits));
    br->bit_buf <<= nbits;
    br->bits_in_buf -= nbits;
    br->bits_left -= nbits;
    return 0;
}

/* Peek `nbits` (1..16) from the top of the backward bitstream, zero-padded on the LSB side. */
static inline uint32_t zstd_bbit_peek_padded(zstd_bbit_t *br, unsigned nbits) {
    if (br->bits_in_buf < nbits && br->byte_pos > 0U) {
        zstd_bbit_refill(br);
    }
    return (uint32_t)(br->bit_buf >> (64U - nbits));
}

static unsigned zstd_high_bit_u32(uint32_t v) {
    unsigned b = 0U;
    while (v > 1U) {
        v >>= 1;
        b++;
    }
    return b;
}

/* ---------- FSE Tables ---------- */

typedef struct {
    uint8_t sym;
    uint8_t nb_bits;
    uint16_t base;
} zstd_fse_entry_t;

typedef struct {
    int valid;
    uint8_t log;
    zstd_fse_entry_t entries[ZSTD_FSE_MAX_SIZE];
} zstd_fse_table_t;

static void zstd_fse_build_rle(zstd_fse_table_t *tbl, uint8_t sym) {
    tbl->valid = 1;
    tbl->log = 0U;
    tbl->entries[0].sym = sym;
    tbl->entries[0].nb_bits = 0U;
    tbl->entries[0].base = 0U;
}

static int zstd_fse_build_table(
    zstd_fse_table_t *tbl,
    const int16_t *norm,
    unsigned max_sym,
    unsigned accuracy_log
) {
    if (accuracy_log > ZSTD_FSE_MAX_LOG || max_sym > 255U) return -EIO;
    unsigned table_size = 1U << accuracy_log;
    unsigned table_mask = table_size - 1U;
    unsigned step = (table_size >> 1) + (table_size >> 3) + 3U;
    unsigned high_thresh = table_size - 1U;

    uint16_t sym_next[256];
    memset(sym_next, 0, sizeof(sym_next));
    memset(tbl->entries, 0, table_size * sizeof(zstd_fse_entry_t));

    unsigned total_prob = 0U;
    for (unsigned s = 0U; s <= max_sym; s++) {
        if (norm[s] == -1) {
            if (high_thresh >= table_size) return -EIO;
            tbl->entries[high_thresh].sym = (uint8_t)s;
            if (high_thresh == 0U && total_prob + 1U < table_size) return -EIO;
            high_thresh--;
            sym_next[s] = 1U;
            total_prob += 1U;
        } else if (norm[s] > 0) {
            sym_next[s] = (uint16_t)norm[s];
            total_prob += (unsigned)norm[s];
        } else if (norm[s] < -1) {
            return -EIO;
        }
    }
    if (total_prob != table_size) return -EIO;

    unsigned pos = 0U;
    for (unsigned s = 0U; s <= max_sym; s++) {
        if (norm[s] <= 0) continue;
        for (int i = 0; i < norm[s]; i++) {
            tbl->entries[pos].sym = (uint8_t)s;
            do {
                pos = (pos + step) & table_mask;
            } while (pos > high_thresh);
        }
    }
    if (pos != 0U) return -EIO;

    for (unsigned i = 0U; i < table_size; i++) {
        uint8_t s = tbl->entries[i].sym;
        uint32_t next_state = sym_next[s]++;
        if (next_state == 0U) return -EIO;
        unsigned hb = zstd_high_bit_u32(next_state);
        if (hb > accuracy_log) return -EIO;
        unsigned nb = accuracy_log - hb;
        tbl->entries[i].nb_bits = (uint8_t)nb;
        tbl->entries[i].base = (uint16_t)((next_state << nb) - table_size);
    }

    tbl->log = (uint8_t)accuracy_log;
    tbl->valid = 1;
    return 0;
}

static int zstd_fse_read_table(
    const uint8_t *src,
    size_t src_len,
    unsigned max_sym,
    unsigned max_log,
    zstd_fse_table_t *tbl,
    size_t *out_consumed
) {
    if (src_len == 0U || max_sym > 255U || max_log > ZSTD_FSE_MAX_LOG) return -EIO;
    zstd_fbit_t br = { src, src_len, 0U };

    uint32_t alog_raw = 0U;
    if (zstd_fbit_read(&br, 4U, &alog_raw) != 0) return -EIO;
    unsigned accuracy_log = alog_raw + 5U;
    if (accuracy_log > max_log) return -EIO;

    int16_t norm[256];
    memset(norm, 0, sizeof(norm));

    int remaining = (int)(1U << accuracy_log) + 1;
    int threshold = (int)(1U << accuracy_log);
    unsigned nb_bits = accuracy_log + 1U;
    unsigned sym = 0U;
    int prev_zero = 0;

    while (remaining > 1 && sym <= max_sym) {
        if (prev_zero) {
            uint32_t rep = 0U;
            do {
                if (zstd_fbit_read(&br, 2U, &rep) != 0) return -EIO;
                sym += rep;
                if (sym > max_sym + 1U) return -EIO;
            } while (rep == 3U);
            if (sym > max_sym) break;
        }

        int max_val = (2 * threshold - 1) - remaining;
        if (nb_bits < 1U || zstd_fbit_avail(&br) < nb_bits - 1U) return -EIO;
        uint32_t small = zstd_fbit_peek(&br, nb_bits - 1U);
        int val;
        if ((int)small < max_val) {
            br.bit_pos += (nb_bits - 1U);
            val = (int)small;
        } else {
            uint32_t big = 0U;
            if (zstd_fbit_read(&br, nb_bits, &big) != 0) return -EIO;
            val = (int)big;
            if (val >= threshold) val -= max_val;
        }

        int prob = val - 1;
        norm[sym++] = (int16_t)prob;
        remaining -= (prob < 0) ? 1 : prob;
        if (remaining < 1) return -EIO;
        prev_zero = (prob == 0);

        while (remaining < threshold) {
            if (nb_bits <= 1U) return -EIO;
            nb_bits--;
            threshold >>= 1;
        }
    }

    if (remaining != 1) return -EIO;
    size_t consumed = (br.bit_pos + 7U) / 8U;
    if (consumed > src_len) return -EIO;

    int rc = zstd_fse_build_table(tbl, norm, sym > 0U ? (sym - 1U) : 0U, accuracy_log);
    if (rc != 0) return rc;
    *out_consumed = consumed;
    return 0;
}

/* ---------- Huffman Decoding ---------- */

typedef struct {
    uint8_t sym;
    uint8_t nb_bits;
} zstd_huf_entry_t;

typedef struct {
    int valid;
    uint8_t max_bits;
    zstd_huf_entry_t entries[ZSTD_HUF_MAX_SIZE];
} zstd_huf_table_t;

static int zstd_huf_read_table(
    const uint8_t *src,
    size_t src_len,
    zstd_huf_table_t *htbl,
    size_t *out_consumed
) {
    if (src_len == 0U) return -EIO;
    uint8_t hbyte = src[0];
    uint8_t weights[256];
    memset(weights, 0, sizeof(weights));
    size_t num_weights = 0U;
    size_t consumed = 0U;

    if (hbyte >= 128U) {
        /* Direct 4-bit weights */
        num_weights = (size_t)hbyte - 127U;
        size_t nbytes = (num_weights + 1U) / 2U;
        if (1U + nbytes > src_len) return -EIO;
        for (size_t i = 0U; i < num_weights; i++) {
            uint8_t b = src[1U + (i >> 1)];
            weights[i] = (i & 1U) ? (b & 0x0FU) : (b >> 4);
            if (weights[i] > ZSTD_HUF_MAX_BITS) return -EIO;
        }
        consumed = 1U + nbytes;
    } else {
        /* FSE-compressed weights */
        size_t csize = (size_t)hbyte;
        if (csize == 0U || 1U + csize > src_len) return -EIO;

        zstd_fse_table_t fse;
        size_t hdr_used = 0U;
        int rc = zstd_fse_read_table(src + 1U, csize, 255U, 6U, &fse, &hdr_used);
        if (rc != 0 || hdr_used >= csize) return -EIO;

        zstd_bbit_t br;
        if (zstd_bbit_init(&br, src + 1U + hdr_used, csize - hdr_used) != 0) return -EIO;

        uint32_t st1 = 0U, st2 = 0U;
        if (zstd_bbit_read(&br, fse.log, &st1) != 0) return -EIO;
        if (zstd_bbit_read(&br, fse.log, &st2) != 0) return -EIO;

        for (;;) {
            if (num_weights >= 255U) return -EIO;
            const zstd_fse_entry_t *e1 = &fse.entries[st1];
            weights[num_weights++] = e1->sym;
            if (br.bits_left < e1->nb_bits) {
                if (num_weights >= 255U) return -EIO;
                weights[num_weights++] = fse.entries[st2].sym;
                break;
            }
            uint32_t bits1 = 0U;
            if (zstd_bbit_read(&br, e1->nb_bits, &bits1) != 0) return -EIO;
            st1 = e1->base + bits1;
            if (st1 >= (1U << fse.log)) return -EIO;

            if (num_weights >= 255U) return -EIO;
            const zstd_fse_entry_t *e2 = &fse.entries[st2];
            weights[num_weights++] = e2->sym;
            if (br.bits_left < e2->nb_bits) {
                if (num_weights >= 255U) return -EIO;
                weights[num_weights++] = fse.entries[st1].sym;
                break;
            }
            uint32_t bits2 = 0U;
            if (zstd_bbit_read(&br, e2->nb_bits, &bits2) != 0) return -EIO;
            st2 = e2->base + bits2;
            if (st2 >= (1U << fse.log)) return -EIO;
        }
        consumed = 1U + csize;
    }

    if (num_weights == 0U || num_weights > 255U) return -EIO;

    uint32_t weight_total = 0U;
    uint32_t rank_count[ZSTD_HUF_MAX_BITS + 2U];
    memset(rank_count, 0, sizeof(rank_count));
    for (size_t i = 0U; i < num_weights; i++) {
        if (weights[i] > ZSTD_HUF_MAX_BITS) return -EIO;
        if (weights[i] > 0U) {
            weight_total += (1U << (weights[i] - 1U));
            rank_count[weights[i]]++;
        }
    }
    if (weight_total == 0U) return -EIO;

    unsigned max_bits = zstd_high_bit_u32(weight_total) + 1U;
    if (max_bits == 0U || max_bits > ZSTD_HUF_MAX_BITS) return -EIO;

    uint32_t left = (1U << max_bits) - weight_total;
    if (left == 0U || (left & (left - 1U)) != 0U) return -EIO;
    uint8_t last_weight = (uint8_t)(zstd_high_bit_u32(left) + 1U);
    if (last_weight > max_bits) return -EIO;

    weights[num_weights] = last_weight;
    rank_count[last_weight]++;
    size_t total_syms = num_weights + 1U;

    uint32_t rank_idx[ZSTD_HUF_MAX_BITS + 2U];
    rank_idx[1] = 0U;
    for (unsigned w = 1U; w < max_bits; w++) {
        rank_idx[w + 1U] = rank_idx[w] + (rank_count[w] << (w - 1U));
    }

    unsigned tbl_size = 1U << max_bits;
    for (size_t s = 0U; s < total_syms; s++) {
        uint8_t w = weights[s];
        if (w == 0U) continue;
        uint32_t len = 1U << (w - 1U);
        uint32_t start = rank_idx[w];
        if (start + len > tbl_size) return -EIO;
        uint8_t nb = (uint8_t)(max_bits + 1U - w);
        for (uint32_t j = 0U; j < len; j++) {
            htbl->entries[start + j].sym = (uint8_t)s;
            htbl->entries[start + j].nb_bits = nb;
        }
        rank_idx[w] += len;
    }

    htbl->max_bits = (uint8_t)max_bits;
    htbl->valid = 1;
    *out_consumed = consumed;
    return 0;
}

static int zstd_huf_decode_stream(
    const zstd_huf_table_t *htbl,
    const uint8_t *src,
    size_t src_len,
    uint8_t *dst,
    size_t dst_len
) {
    if (!htbl->valid) return -EIO;
    zstd_bbit_t br;
    if (zstd_bbit_init(&br, src, src_len) != 0) return -EIO;

    unsigned max_bits = htbl->max_bits;
    size_t out_pos = 0U;
    while (br.bits_left > 0U) {
        if (out_pos >= dst_len) return -EIO;
        uint32_t idx = zstd_bbit_peek_padded(&br, max_bits);
        zstd_huf_entry_t e = htbl->entries[idx];
        if (e.nb_bits == 0U || e.nb_bits > br.bits_left) return -EIO;
        dst[out_pos++] = e.sym;
        br.bit_buf <<= e.nb_bits;
        br.bits_in_buf -= e.nb_bits;
        br.bits_left -= e.nb_bits;
    }
    return (out_pos == dst_len) ? 0 : -EIO;
}

/* ---------- Predefined Sequence Tables (RFC 8878 §3.1.1.3.2) ---------- */

static const int16_t k_ll_default_dist[36] = {
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1,
    2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
    -1, -1, -1, -1
};

static const int16_t k_ml_default_dist[53] = {
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1,
    -1, -1, -1, -1, -1
};

static const int16_t k_of_default_dist[29] = {
    1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1
};

static const uint32_t k_ll_base[36] = {
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    16, 18, 20, 22, 24, 28, 32, 40, 48, 64, 128, 256,
    512, 1024, 2048, 4096, 8192, 16384, 32768, 65536
};

static const uint8_t k_ll_bits[36] = {
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8,
    9, 10, 11, 12, 13, 14, 15, 16
};

static const uint32_t k_ml_base[53] = {
    3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18,
    19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34,
    35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131,
    259, 515, 1027, 2051, 4099, 8195, 16387, 32771, 65539
};

static const uint8_t k_ml_bits[53] = {
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7,
    8, 9, 10, 11, 12, 13, 14, 15, 16
};

/* ---------- Frame State & Compressed Block Decoder ---------- */

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L && !defined(__STDC_NO_THREADS__)
#define LFS_ZSTD_TLS _Thread_local
#elif defined(__GNUC__) || defined(__clang__)
#define LFS_ZSTD_TLS __thread
#else
#define LFS_ZSTD_TLS
#endif

typedef struct {
    uint64_t window_size;
    size_t max_blk_size;
    size_t frame_start;
    uint64_t rep[3];
    zstd_huf_table_t huf;
    zstd_fse_table_t ll_tbl;
    zstd_fse_table_t of_tbl;
    zstd_fse_table_t ml_tbl;
    uint8_t *lit_heap;
    size_t lit_heap_cap;
    uint8_t lit_scratch[ZSTD_MAX_BLOCK_SIZE];
} zstd_frame_state_t;

/* Thread-local reusable Zstd decode workspace and cached predefined FSE tables:
 * eliminates per-call heap allocations and repeated predefined-table rebuilds. */
static LFS_ZSTD_TLS zstd_frame_state_t g_zstd_ws;
static LFS_ZSTD_TLS int g_zstd_predef_ready = 0;
static LFS_ZSTD_TLS zstd_fse_table_t g_zstd_predef_ll;
static LFS_ZSTD_TLS zstd_fse_table_t g_zstd_predef_of;
static LFS_ZSTD_TLS zstd_fse_table_t g_zstd_predef_ml;

static void zstd_ensure_predef_tables(void) {
    if (!g_zstd_predef_ready) {
        (void)zstd_fse_build_table(&g_zstd_predef_ll, k_ll_default_dist, 35U, 6U);
        (void)zstd_fse_build_table(&g_zstd_predef_of, k_of_default_dist, 28U, 5U);
        (void)zstd_fse_build_table(&g_zstd_predef_ml, k_ml_default_dist, 52U, 6U);
        g_zstd_predef_ready = 1;
    }
}

static uint8_t *zstd_get_lit_buf(zstd_frame_state_t *st, size_t need) {
    if (need <= ZSTD_MAX_BLOCK_SIZE) return st->lit_scratch;
    if (need > st->lit_heap_cap) {
        uint8_t *nb = (uint8_t *)realloc(st->lit_heap, need);
        if (!nb) return NULL;
        st->lit_heap = nb;
        st->lit_heap_cap = need;
    }
    return st->lit_heap;
}

static int zstd_load_seq_table(
    uint8_t mode,
    const uint8_t *src,
    size_t avail,
    const zstd_fse_table_t *predef_tbl,
    unsigned max_sym,
    unsigned max_log,
    zstd_fse_table_t *tbl,
    size_t *out_consumed
) {
    *out_consumed = 0U;
    if (mode == 0U) { /* Predefined (copy cached table) */
        *tbl = *predef_tbl;
        return 0;
    }
    if (mode == 1U) { /* RLE */
        if (avail < 1U || src[0] > max_sym) return -EIO;
        zstd_fse_build_rle(tbl, src[0]);
        *out_consumed = 1U;
        return 0;
    }
    if (mode == 2U) { /* FSE_Compressed */
        return zstd_fse_read_table(src, avail, max_sym, max_log, tbl, out_consumed);
    }
    /* mode == 3U: Repeat */
    return tbl->valid ? 0 : -EIO;
}

static int zstd_decode_compressed_block(
    zstd_frame_state_t *st,
    const uint8_t *blk,
    size_t blk_len,
    uint8_t *dst,
    size_t dst_cap,
    size_t *io_dst_pos
) {
    if (blk_len == 0U) return -EIO;
    size_t pos = 0U;

    /* 1. Literals Section */
    uint8_t lh0 = blk[pos];
    uint8_t lit_type = lh0 & 3U;
    uint8_t size_fmt = (lh0 >> 2) & 3U;

    const uint8_t *lits = NULL;
    size_t lit_total = 0U;

    if (lit_type == 0U || lit_type == 1U) { /* Raw or RLE literals */
        size_t hdr_len;
        if (size_fmt == 0U || size_fmt == 2U) {
            lit_total = (size_t)(lh0 >> 3);
            hdr_len = 1U;
        } else if (size_fmt == 1U) {
            if (blk_len < 2U) return -EIO;
            lit_total = (size_t)(lh0 >> 4) | ((size_t)blk[1] << 4);
            hdr_len = 2U;
        } else {
            if (blk_len < 3U) return -EIO;
            lit_total = (size_t)(lh0 >> 4) | ((size_t)blk[1] << 4) | ((size_t)blk[2] << 12);
            hdr_len = 3U;
        }
        pos += hdr_len;
        if (lit_total > st->max_blk_size) return -EIO;

        if (lit_type == 0U) {
            if (lit_total > blk_len - pos) return -EIO;
            lits = blk + pos;
            pos += lit_total;
        } else {
            if (pos >= blk_len) return -EIO;
            uint8_t *lbuf = zstd_get_lit_buf(st, lit_total);
            if (!lbuf) return -ENOMEM;
            if (lit_total > 0U) {
                memset(lbuf, blk[pos], lit_total);
            }
            pos += 1U;
            lits = lbuf;
        }
    } else { /* Compressed (2) or Treeless (3) Huffman literals */
        size_t hdr_len;
        size_t comp_size = 0U;
        int four_streams = 0;

        if (size_fmt == 0U || size_fmt == 1U) {
            if (blk_len < 3U) return -EIO;
            uint32_t v = (uint32_t)blk[0] | ((uint32_t)blk[1] << 8) | ((uint32_t)blk[2] << 16);
            lit_total = (size_t)((v >> 4) & 0x3FFU);
            comp_size = (size_t)((v >> 14) & 0x3FFU);
            hdr_len = 3U;
            four_streams = (size_fmt == 1U);
        } else if (size_fmt == 2U) {
            if (blk_len < 4U) return -EIO;
            uint32_t v = lfs_le32(blk);
            lit_total = (size_t)((v >> 4) & 0x3FFFU);
            comp_size = (size_t)((v >> 18) & 0x3FFFU);
            hdr_len = 4U;
            four_streams = 1;
        } else {
            if (blk_len < 5U) return -EIO;
            uint64_t v = (uint64_t)lfs_le32(blk) | ((uint64_t)blk[4] << 32);
            lit_total = (size_t)((v >> 4) & 0x3FFFFULL);
            comp_size = (size_t)((v >> 22) & 0x3FFFFULL);
            hdr_len = 5U;
            four_streams = 1;
        }

        pos += hdr_len;
        if (lit_total > st->max_blk_size || comp_size == 0U || comp_size > blk_len - pos) {
            return -EIO;
        }

        const uint8_t *cdata = blk + pos;
        size_t cpos = 0U;
        if (lit_type == 2U) {
            size_t tused = 0U;
            int rc = zstd_huf_read_table(cdata, comp_size, &st->huf, &tused);
            if (rc != 0 || tused >= comp_size) return -EIO;
            cpos = tused;
        } else {
            if (!st->huf.valid) return -EIO;
        }

        const uint8_t *streams = cdata + cpos;
        size_t streams_len = comp_size - cpos;
        uint8_t *lbuf = zstd_get_lit_buf(st, lit_total);
        if (!lbuf) return -ENOMEM;

        if (!four_streams) {
            int rc = zstd_huf_decode_stream(&st->huf, streams, streams_len, lbuf, lit_total);
            if (rc != 0) return rc;
        } else {
            if (streams_len < 6U || lit_total < 6U) return -EIO;
            size_t s1 = lfs_le16(streams + 0U);
            size_t s2 = lfs_le16(streams + 2U);
            size_t s3 = lfs_le16(streams + 4U);
            size_t body = streams_len - 6U;
            if (s1 > body || s2 > body - s1 || s3 > body - s1 - s2) return -EIO;
            size_t s4 = body - s1 - s2 - s3;
            if (s1 == 0U || s2 == 0U || s3 == 0U || s4 == 0U) return -EIO;

            size_t chunk = (lit_total + 3U) / 4U;
            if (chunk * 3U > lit_total) return -EIO;
            size_t last_chunk = lit_total - chunk * 3U;

            const uint8_t *sp = streams + 6U;
            if (zstd_huf_decode_stream(&st->huf, sp, s1, lbuf, chunk) != 0) return -EIO;
            sp += s1;
            if (zstd_huf_decode_stream(&st->huf, sp, s2, lbuf + chunk, chunk) != 0) return -EIO;
            sp += s2;
            if (zstd_huf_decode_stream(&st->huf, sp, s3, lbuf + chunk * 2U, chunk) != 0) return -EIO;
            sp += s3;
            if (zstd_huf_decode_stream(&st->huf, sp, s4, lbuf + chunk * 3U, last_chunk) != 0) return -EIO;
        }

        pos += comp_size;
        lits = lbuf;
    }

    /* 2. Sequences Section */
    if (pos >= blk_len) return -EIO;
    uint8_t b0 = blk[pos++];
    size_t num_seq = 0U;
    if (b0 == 0U) {
        num_seq = 0U;
    } else if (b0 < 128U) {
        num_seq = b0;
    } else if (b0 < 255U) {
        if (pos >= blk_len) return -EIO;
        num_seq = (((size_t)b0 - 128U) << 8) + blk[pos++];
    } else {
        if (pos + 2U > blk_len) return -EIO;
        num_seq = (size_t)lfs_le16(blk + pos) + 0x7F00U;
        pos += 2U;
    }

    size_t dst_pos = *io_dst_pos;
    size_t blk_out_start = dst_pos;

    if (num_seq == 0U) {
        if (pos != blk_len) return -EIO;
        if (lit_total > dst_cap - dst_pos) return -ENOSPC;
        if (lit_total > 0U) {
            memcpy(dst + dst_pos, lits, lit_total);
            dst_pos += lit_total;
        }
        *io_dst_pos = dst_pos;
        return 0;
    }

    if (pos >= blk_len) return -EIO;
    uint8_t modes = blk[pos++];
    if ((modes & 3U) != 0U) return -EIO; /* Reserved bits must be 0 */

    uint8_t ll_mode = (modes >> 6) & 3U;
    uint8_t of_mode = (modes >> 4) & 3U;
    uint8_t ml_mode = (modes >> 2) & 3U;

    size_t used = 0U;
    if (zstd_load_seq_table(ll_mode, blk + pos, blk_len - pos,
                            &g_zstd_predef_ll, 35U, 9U, &st->ll_tbl, &used) != 0) {
        return -EIO;
    }
    pos += used;
    if (zstd_load_seq_table(of_mode, blk + pos, blk_len - pos,
                            &g_zstd_predef_of, 31U, 8U, &st->of_tbl, &used) != 0) {
        return -EIO;
    }
    pos += used;
    if (zstd_load_seq_table(ml_mode, blk + pos, blk_len - pos,
                            &g_zstd_predef_ml, 52U, 9U, &st->ml_tbl, &used) != 0) {
        return -EIO;
    }
    pos += used;

    if (pos >= blk_len) return -EIO;
    zstd_bbit_t br;
    if (zstd_bbit_init(&br, blk + pos, blk_len - pos) != 0) return -EIO;

    uint32_t ll_st = 0U, of_st = 0U, ml_st = 0U;
    if (zstd_bbit_read(&br, st->ll_tbl.log, &ll_st) != 0) return -EIO;
    if (zstd_bbit_read(&br, st->of_tbl.log, &of_st) != 0) return -EIO;
    if (zstd_bbit_read(&br, st->ml_tbl.log, &ml_st) != 0) return -EIO;

    size_t lit_pos = 0U;
    for (size_t i = 0U; i < num_seq; i++) {
        uint8_t of_code = st->of_tbl.entries[of_st].sym;
        uint8_t ml_code = st->ml_tbl.entries[ml_st].sym;
        uint8_t ll_code = st->ll_tbl.entries[ll_st].sym;
        if (of_code > 31U || ml_code > 52U || ll_code > 35U) return -EIO;

        /* Extra bits order per RFC 8878 §3.1.1.3.2.1: Offset, Match_Length, Literal_Length */
        uint32_t of_extra = 0U, ml_extra = 0U, ll_extra = 0U;
        if (zstd_bbit_read(&br, of_code, &of_extra) != 0) return -EIO;
        if (zstd_bbit_read(&br, k_ml_bits[ml_code], &ml_extra) != 0) return -EIO;
        if (zstd_bbit_read(&br, k_ll_bits[ll_code], &ll_extra) != 0) return -EIO;

        uint64_t offset_val = (1ULL << of_code) + (uint64_t)of_extra;
        size_t match_len = (size_t)k_ml_base[ml_code] + (size_t)ml_extra;
        size_t lit_len = (size_t)k_ll_base[ll_code] + (size_t)ll_extra;

        /* State update order per RFC 8878: LL, ML, OF (skipped after final sequence) */
        if (i + 1U < num_seq) {
            const zstd_fse_entry_t *le = &st->ll_tbl.entries[ll_st];
            const zstd_fse_entry_t *me = &st->ml_tbl.entries[ml_st];
            const zstd_fse_entry_t *oe = &st->of_tbl.entries[of_st];
            uint32_t lb = 0U, mb = 0U, ob = 0U;
            if (zstd_bbit_read(&br, le->nb_bits, &lb) != 0) return -EIO;
            if (zstd_bbit_read(&br, me->nb_bits, &mb) != 0) return -EIO;
            if (zstd_bbit_read(&br, oe->nb_bits, &ob) != 0) return -EIO;
            ll_st = le->base + lb;
            ml_st = me->base + mb;
            of_st = oe->base + ob;
            if (ll_st >= (1U << st->ll_tbl.log) ||
                ml_st >= (1U << st->ml_tbl.log) ||
                of_st >= (1U << st->of_tbl.log)) {
                return -EIO;
            }
        }

        /* Resolve repeat offsets (RFC 8878 §3.1.1.5) */
        uint64_t offset;
        if (offset_val > 3ULL) {
            offset = offset_val - 3ULL;
            st->rep[2] = st->rep[1];
            st->rep[1] = st->rep[0];
            st->rep[0] = offset;
        } else if (lit_len == 0U) {
            if (offset_val == 1ULL) {
                offset = st->rep[1];
                st->rep[1] = st->rep[0];
                st->rep[0] = offset;
            } else if (offset_val == 2ULL) {
                offset = st->rep[2];
                st->rep[2] = st->rep[1];
                st->rep[1] = st->rep[0];
                st->rep[0] = offset;
            } else { /* offset_val == 3 */
                if (st->rep[0] <= 1ULL) return -EIO;
                offset = st->rep[0] - 1ULL;
                st->rep[2] = st->rep[1];
                st->rep[1] = st->rep[0];
                st->rep[0] = offset;
            }
        } else {
            if (offset_val == 1ULL) {
                offset = st->rep[0];
            } else if (offset_val == 2ULL) {
                offset = st->rep[1];
                st->rep[1] = st->rep[0];
                st->rep[0] = offset;
            } else { /* offset_val == 3 */
                offset = st->rep[2];
                st->rep[2] = st->rep[1];
                st->rep[1] = st->rep[0];
                st->rep[0] = offset;
            }
        }

        /* Execute literals copy */
        if (lit_len > lit_total - lit_pos) return -EIO;
        if (lit_len > dst_cap - dst_pos) return -ENOSPC;
        if ((dst_pos - blk_out_start) + lit_len > st->max_blk_size) return -EIO;
        if (lit_len > 0U) {
            memcpy(dst + dst_pos, lits + lit_pos, lit_len);
            lit_pos += lit_len;
            dst_pos += lit_len;
        }

        /* Execute match copy */
        size_t avail_hist = dst_pos - st->frame_start;
        if (offset == 0ULL || offset > avail_hist || offset > st->window_size) return -EIO;
        if (match_len > dst_cap - dst_pos) return -ENOSPC;
        if ((dst_pos - blk_out_start) + match_len > st->max_blk_size) return -EIO;

        size_t mpos = dst_pos - (size_t)offset;
        if (offset >= match_len) {
            memcpy(dst + dst_pos, dst + mpos, match_len);
            dst_pos += match_len;
        } else {
            for (size_t k = 0U; k < match_len; k++) {
                dst[dst_pos++] = dst[mpos + k];
            }
        }
    }

    if (br.bits_left != 0U) return -EIO;

    /* Copy trailing literals */
    size_t rem_lits = lit_total - lit_pos;
    if (rem_lits > dst_cap - dst_pos) return -ENOSPC;
    if ((dst_pos - blk_out_start) + rem_lits > st->max_blk_size) return -EIO;
    if (rem_lits > 0U) {
        memcpy(dst + dst_pos, lits + lit_pos, rem_lits);
        dst_pos += rem_lits;
    }

    *io_dst_pos = dst_pos;
    return 0;
}

/* ---------- Public Frame Decompressor ---------- */

static int zstd_all_zero_bytes(const uint8_t *buf, size_t len) {
    for (size_t i = 0U; i < len; i++) {
        if (buf[i] != 0U) return 0;
    }
    return 1;
}

int lfs_zstd_decompress(
    const uint8_t *src,
    size_t src_len,
    uint8_t *dst,
    size_t dst_cap,
    size_t *out_len
) {
    if (out_len) *out_len = 0U;
    if (!src || (!dst && dst_cap > 0U) || src_len < 4U) return -EINVAL;

    zstd_ensure_predef_tables();
    zstd_frame_state_t *st = &g_zstd_ws;
    st->huf.valid = 0;
    st->ll_tbl.valid = 0;
    st->of_tbl.valid = 0;
    st->ml_tbl.valid = 0;
    st->lit_heap = NULL;
    st->lit_heap_cap = 0U;

    size_t pos = 0U;
    size_t dst_pos = 0U;
    int decoded_frames = 0;
    int rc = 0;

    while (pos < src_len) {
        if (src_len - pos < 4U) {
            if (decoded_frames > 0 && zstd_all_zero_bytes(src + pos, src_len - pos)) break;
            rc = -EIO;
            break;
        }
        uint32_t magic = lfs_le32(src + pos);

        /* Skippable frame */
        if ((magic & ZSTD_SKIPPABLE_MASK) == ZSTD_SKIPPABLE_MAGIC) {
            if (src_len - pos < 8U) {
                rc = -EIO;
                break;
            }
            uint32_t skip_sz = lfs_le32(src + pos + 4U);
            pos += 8U;
            if ((size_t)skip_sz > src_len - pos) {
                rc = -EIO;
                break;
            }
            pos += (size_t)skip_sz;
            continue;
        }

        if (magic != ZSTD_MAGIC) {
            /* Stop cleanly only on sector-aligned all-zero padding after a decoded frame */
            if (decoded_frames > 0 && zstd_all_zero_bytes(src + pos, src_len - pos)) break;
            rc = -EIO;
            break;
        }

        pos += 4U;
        if (pos >= src_len) {
            rc = -EIO;
            break;
        }

        /* Frame Header Descriptor */
        uint8_t fhd = src[pos++];
        uint8_t fcs_flag = (fhd >> 6) & 3U;
        uint8_t single_seg = (fhd >> 5) & 1U;
        uint8_t unused_bit = (fhd >> 4) & 1U;
        uint8_t reserved_bit = (fhd >> 3) & 1U;
        uint8_t has_cksum = (fhd >> 2) & 1U;
        uint8_t dict_id_flag = fhd & 3U;

        /* RFC 8878 §3.1.1.1.1: Unused_bit (bit 4) is ignored by decoders; only Reserved_bit (bit 3) must be 0 */
        (void)unused_bit;
        if (reserved_bit != 0U) {
            rc = -EIO;
            break;
        }

        uint64_t window_size = 0ULL;
        if (!single_seg) {
            if (pos >= src_len) { rc = -EIO; break; }
            uint8_t wd = src[pos++];
            unsigned exp = wd >> 3;
            unsigned mant = wd & 7U;
            uint64_t wbase = 1ULL << (10U + exp);
            window_size = wbase + (wbase >> 3) * (uint64_t)mant;
            if (window_size == 0ULL || window_size > ZSTD_MAX_WINDOW_SIZE) {
                rc = -EIO;
                break;
            }
        }

        static const size_t k_dict_sizes[4] = { 0U, 1U, 2U, 4U };
        size_t dict_sz = k_dict_sizes[dict_id_flag];
        if (dict_sz > src_len - pos) { rc = -EIO; break; }
        uint32_t dict_id = 0U;
        if (dict_sz == 1U) dict_id = src[pos];
        else if (dict_sz == 2U) dict_id = lfs_le16(src + pos);
        else if (dict_sz == 4U) dict_id = lfs_le32(src + pos);
        pos += dict_sz;
        if (dict_id != 0U) {
            rc = -ENOTSUP;
            break;
        }

        int has_fcs = 0;
        uint64_t fcs = 0ULL;
        if (fcs_flag == 0U) {
            if (single_seg) {
                if (pos >= src_len) { rc = -EIO; break; }
                fcs = src[pos++];
                has_fcs = 1;
            }
        } else if (fcs_flag == 1U) {
            if (src_len - pos < 2U) { rc = -EIO; break; }
            fcs = (uint64_t)lfs_le16(src + pos) + 256ULL;
            pos += 2U;
            has_fcs = 1;
        } else if (fcs_flag == 2U) {
            if (src_len - pos < 4U) { rc = -EIO; break; }
            fcs = (uint64_t)lfs_le32(src + pos);
            pos += 4U;
            has_fcs = 1;
        } else {
            if (src_len - pos < 8U) { rc = -EIO; break; }
            fcs = lfs_le64(src + pos);
            pos += 8U;
            has_fcs = 1;
        }

        if (single_seg) {
            window_size = fcs;
        }
        if (has_fcs && fcs > (uint64_t)(dst_cap - dst_pos)) {
            rc = -ENOSPC;
            break;
        }

        /* Reset per-frame decoding state */
        st->window_size = window_size;
        st->max_blk_size = (window_size < (uint64_t)ZSTD_MAX_BLOCK_SIZE)
            ? (size_t)window_size
            : (size_t)ZSTD_MAX_BLOCK_SIZE;
        st->frame_start = dst_pos;
        st->rep[0] = 1U;
        st->rep[1] = 4U;
        st->rep[2] = 8U;
        st->huf.valid = 0;
        st->ll_tbl.valid = 0;
        st->of_tbl.valid = 0;
        st->ml_tbl.valid = 0;

        /* Decode data blocks */
        int last_block = 0;
        while (!last_block) {
            if (src_len - pos < 3U) { rc = -EIO; break; }
            uint32_t bh = (uint32_t)src[pos] |
                          ((uint32_t)src[pos + 1U] << 8) |
                          ((uint32_t)src[pos + 2U] << 16);
            pos += 3U;

            last_block = (int)(bh & 1U);
            uint32_t btype = (bh >> 1) & 3U;
            size_t bsize = (size_t)(bh >> 3);

            if (btype == 3U || bsize > st->max_blk_size) {
                rc = -EIO;
                break;
            }

            if (btype == 0U) { /* Raw block */
                if (bsize > src_len - pos) { rc = -EIO; break; }
                if (bsize > dst_cap - dst_pos) { rc = -ENOSPC; break; }
                if (bsize > 0U) {
                    memcpy(dst + dst_pos, src + pos, bsize);
                    dst_pos += bsize;
                }
                pos += bsize;
            } else if (btype == 1U) { /* RLE block */
                if (pos >= src_len) { rc = -EIO; break; }
                if (bsize > dst_cap - dst_pos) { rc = -ENOSPC; break; }
                uint8_t rbyte = src[pos++];
                if (bsize > 0U) {
                    memset(dst + dst_pos, rbyte, bsize);
                    dst_pos += bsize;
                }
            } else { /* Compressed block */
                if (bsize == 0U || bsize > src_len - pos) { rc = -EIO; break; }
                rc = zstd_decode_compressed_block(st, src + pos, bsize, dst, dst_cap, &dst_pos);
                if (rc != 0) break;
                pos += bsize;
            }
        }
        if (rc != 0) break;

        size_t frame_out = dst_pos - st->frame_start;
        if (has_fcs && frame_out != fcs) {
            rc = -EIO;
            break;
        }

        if (has_cksum) {
            if (src_len - pos < 4U) { rc = -EIO; break; }
            uint32_t expected_ck = lfs_le32(src + pos);
            pos += 4U;
            static const uint8_t k_empty_byte = 0U;
            const uint8_t *ck_src = (frame_out > 0U) ? (dst + st->frame_start) : &k_empty_byte;
            uint32_t got_ck = zstd_xxhash64_low32(ck_src, frame_out);
            if (got_ck != expected_ck) {
                rc = -EIO;
                break;
            }
        }

        decoded_frames++;
    }

    free(st->lit_heap);
    st->lit_heap = NULL;
    st->lit_heap_cap = 0U;

    if (rc != 0) return rc;
    if (decoded_frames == 0) return -EIO;
    if (out_len) *out_len = dst_pos;
    return 0;
}
