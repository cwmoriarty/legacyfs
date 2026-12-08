#include "internal.h"
#include <stdio.h>
#include <zlib.h>

/*
 * Bcachefs Read-Only Tree Reader
 *
 * Supports:
 * - Superblock validation at offset 4096 (16-byte magic, block_size, btree_node_size,
 *   variable-length bch_sb_field sections: clean, members_v1, members_v2)
 * - Btree root discovery from BCH_SB_FIELD_clean (BCH_JSET_ENTRY_btree_root)
 * - Multi-level btree_node traversal with appended bsets, unpacked & packed bkeys,
 *   KEY_TYPE_btree_ptr and KEY_TYPE_btree_ptr_v2, depth & visit-count cycle guards
 * - Inodes: KEY_TYPE_inode, KEY_TYPE_inode_v2, KEY_TYPE_inode_v3 (varint decoding)
 * - Directories: KEY_TYPE_dirent (BTREE_ID_dirents)
 * - File data & symlinks: KEY_TYPE_extent (multi-ptr, crc32/64/128, uncompressed /
 *   LZ4 / GZIP / Zstd decompression) and KEY_TYPE_inline_data
 */

#define BCH_SB_OFFSET               4096ULL
#define BCH_SB_FIXED_SIZE           752U
#define BCH_ROOT_INO                4096ULL
#define BCH_MAX_BTREE_DEPTH         12
#define BCH_MAX_NODE_VISITS         2048U
#define BCH_MAX_NODE_SIZE           (1024U * 1024U)
#define BCH_MAX_EXTENT_BYTES        (16U * 1024U * 1024U)
#define BCH_NODE_CACHE_SLOTS        8U

/* Superblock field types */
#define BCH_SB_FIELD_members_v1     1U
#define BCH_SB_FIELD_clean          11U
#define BCH_SB_FIELD_members_v2     16U

/* Journal / clean entry types */
#define BCH_JSET_ENTRY_btree_root   1U

/* Btree IDs */
#define BCH_BTREE_ID_extents        0U
#define BCH_BTREE_ID_inodes         1U
#define BCH_BTREE_ID_dirents        2U

/* Key formats */
#define BCH_KEY_FORMAT_LOCAL_BTREE  0U
#define BCH_KEY_FORMAT_CURRENT      1U

/* Key types */
#define BCH_KEY_TYPE_deleted        0U
#define BCH_KEY_TYPE_whiteout       1U
#define BCH_KEY_TYPE_hash_whiteout  4U
#define BCH_KEY_TYPE_btree_ptr      5U
#define BCH_KEY_TYPE_extent         6U
#define BCH_KEY_TYPE_inode          8U
#define BCH_KEY_TYPE_dirent         10U
#define BCH_KEY_TYPE_inline_data    17U
#define BCH_KEY_TYPE_btree_ptr_v2   18U
#define BCH_KEY_TYPE_inode_v2       23U
#define BCH_KEY_TYPE_inode_v3       29U

/* Compression types */
#define BCH_COMP_NONE               0U
#define BCH_COMP_LZ4_OLD            1U
#define BCH_COMP_GZIP               2U
#define BCH_COMP_LZ4                3U
#define BCH_COMP_ZSTD               4U
#define BCH_COMP_INCOMPRESSIBLE     5U

/* Extent entry tags (lowest set bit index) */
#define BCH_EXTENT_ENTRY_ptr        0U
#define BCH_EXTENT_ENTRY_crc32      1U
#define BCH_EXTENT_ENTRY_crc64      2U
#define BCH_EXTENT_ENTRY_crc128     3U
#define BCH_EXTENT_ENTRY_stripe_ptr 4U
#define BCH_EXTENT_ENTRY_rebalance  5U

static const uint8_t k_bch_magic[16] = {
    0xc6, 0x85, 0x73, 0xf6, 0x66, 0xce, 0x90, 0xa9,
    0xd9, 0x6a, 0x60, 0xcf, 0x80, 0x3d, 0xf7, 0xef
};

typedef struct {
    uint64_t inode;
    uint64_t offset;
    uint32_t snapshot;
} bch_bpos_t;

typedef struct {
    uint8_t type;
    uint32_t size; /* in 512B sectors */
    bch_bpos_t p;
    const uint8_t *val;
    size_t val_len;
} bch_key_t;

typedef struct {
    uint64_t offset_sec; /* 512B sectors */
    uint8_t dev;
    uint8_t unwritten;
} bch_ptr_t;

typedef struct {
    int present;
    uint8_t level;
    bch_ptr_t ptrs[4];
    size_t nr_ptrs;
} bch_tree_root_t;

typedef struct {
    uint8_t key_u64s;
    uint8_t nr_fields;
    uint8_t bits_per_field[6];
    uint64_t field_offset[6];
} bch_bkey_format_t;

typedef struct {
    int valid;
    int pin;
    uint8_t dev;
    uint64_t offset_sec;
    size_t size;
    uint64_t lru_tick;
    uint8_t *data;
} bch_node_cache_entry_t;

typedef struct {
    uint32_t block_size;
    uint32_t btree_node_size;
    uint64_t time_base_lo;
    uint32_t time_precision;
    uint64_t total_bytes;
    uint8_t nr_devices;
    uint8_t dev_idx;
    bch_tree_root_t roots[3]; /* 0=extents, 1=inodes, 2=dirents */
    bch_node_cache_entry_t node_cache[BCH_NODE_CACHE_SLOTS];
    uint64_t cache_tick;
} bch_priv_t;

static void bch_free_priv(bch_priv_t *priv) {
    if (!priv) return;
    for (size_t i = 0; i < BCH_NODE_CACHE_SLOTS; i++) {
        free(priv->node_cache[i].data);
    }
    free(priv);
}

static int bch_bpos_cmp(bch_bpos_t a, bch_bpos_t b) {
    if (a.inode != b.inode) return a.inode < b.inode ? -1 : 1;
    if (a.offset != b.offset) return a.offset < b.offset ? -1 : 1;
    if (a.snapshot != b.snapshot) return a.snapshot < b.snapshot ? -1 : 1;
    return 0;
}

static bch_bpos_t bch_read_bpos(const uint8_t *p) {
    bch_bpos_t pos;
    pos.snapshot = lfs_le32(p + 0U);
    pos.offset   = lfs_le64(p + 4U);
    pos.inode    = lfs_le64(p + 12U);
    return pos;
}

static size_t bch_align_up(size_t v, size_t align) {
    if (align == 0) return v;
    size_t rem = v % align;
    return rem == 0 ? v : (v + (align - rem));
}

/* Decode Bcachefs varint (trailing-zero byte count encoding).
 * Returns bytes consumed (1..9), or 0 on out-of-bounds. */
static size_t bch_varint_decode(const uint8_t *p, const uint8_t *end, uint64_t *out) {
    if (!p || p >= end) return 0;
    uint8_t b0 = p[0];
    size_t bytes = 9U;
    if (b0 != 0U) {
        bytes = 1U;
        uint8_t tmp = b0;
        while ((tmp & 1U) == 0U) {
            tmp >>= 1;
            bytes++;
        }
    }
    if ((size_t)(end - p) < bytes) return 0;

    if (bytes == 9U) {
        *out = lfs_le64(p + 1U);
        return 9U;
    }

    uint64_t v = 0;
    for (size_t i = 0; i < bytes; i++) {
        v |= ((uint64_t)p[i]) << (i * 8U);
    }
    *out = v >> bytes;
    return bytes;
}

/* Extract up to 64 bits from a little-endian byte buffer starting at bit offset `bit_pos`. */
static uint64_t bch_extract_bits_le(const uint8_t *buf, size_t buf_len, size_t bit_pos, uint8_t nbits) {
    if (nbits == 0 || nbits > 64U) return 0;
    size_t end_byte = (bit_pos + (size_t)nbits + 7U) / 8U;
    if (end_byte > buf_len) return 0;

    uint64_t val = 0;
    for (uint8_t i = 0; i < nbits; i++) {
        size_t bp = bit_pos + i;
        uint8_t bit = (buf[bp >> 3] >> (bp & 7U)) & 1U;
        val |= ((uint64_t)bit) << i;
    }
    return val;
}

static int bch_decode_bkey(
    const uint8_t *raw,
    size_t avail,
    const bch_bkey_format_t *fmt,
    bch_key_t *out,
    size_t *out_bytes
) {
    if (avail < 8U) return -EIO;
    uint8_t u64s = raw[0];
    if (u64s == 0) return -EIO;
    size_t total_bytes = (size_t)u64s * 8U;
    if (total_bytes > avail) return -EIO;

    uint8_t format = raw[1] & 0x7FU;
    out->type = raw[2];
    *out_bytes = total_bytes;

    if (format == BCH_KEY_FORMAT_CURRENT) {
        if (total_bytes < 40U) return -EIO;
        out->size = lfs_le32(raw + 16U);
        out->p = bch_read_bpos(raw + 20U);
        out->val = raw + 40U;
        out->val_len = total_bytes - 40U;
        return 0;
    }

    if (format == BCH_KEY_FORMAT_LOCAL_BTREE && fmt && fmt->key_u64s >= 1U && fmt->key_u64s <= 5U) {
        size_t hdr_bytes = (size_t)fmt->key_u64s * 8U;
        if (hdr_bytes > total_bytes) return -EIO;

        /* Packed fields in LE order from MSB (hdr_bytes * 8) downward:
         * unused padding sits just above bit 24, below field 5 (version_lo) .. field 0 (inode). */
        uint64_t fvals[6];
        size_t sum_bits = 0;
        for (int i = 0; i < 6; i++) {
            fvals[i] = fmt->field_offset[i];
            if (fmt->bits_per_field[i] > 64U) return -EIO;
            sum_bits += fmt->bits_per_field[i];
        }

        size_t hdr_bits = hdr_bytes * 8U;
        if (hdr_bits < 24U || sum_bits > hdr_bits - 24U) return -EIO;

        size_t bit_pos = hdr_bits - sum_bits;
        for (int f = 5; f >= 0; f--) {
            uint8_t bits = fmt->bits_per_field[f];
            if (bits > 0U) {
                fvals[f] = fmt->field_offset[f] + bch_extract_bits_le(raw, hdr_bytes, bit_pos, bits);
                bit_pos += bits;
            }
        }

        out->p.inode = fvals[0];
        out->p.offset = fvals[1];
        out->p.snapshot = (uint32_t)fvals[2];
        out->size = (uint32_t)fvals[3];
        out->val = raw + hdr_bytes;
        out->val_len = total_bytes - hdr_bytes;
        return 0;
    }

    return -EIO;
}

static int bch_decode_extent_ptr(uint64_t raw, bch_ptr_t *out) {
    if ((raw & 1ULL) == 0ULL) return -EINVAL; /* bit 0 must be 1 for BCH_EXTENT_ENTRY_ptr */
    out->unwritten = (uint8_t)((raw >> 3) & 1ULL);
    out->offset_sec = (raw >> 4) & ((1ULL << 44) - 1ULL);
    out->dev = (uint8_t)((raw >> 48) & 0xFFULL);
    return 0;
}

static size_t bch_extract_btree_ptrs(
    uint8_t key_type,
    const uint8_t *val,
    size_t val_len,
    bch_ptr_t out_ptrs[4],
    bch_bpos_t *out_min_key,
    int *out_has_min_key
) {
    size_t off = 0;
    if (out_has_min_key) *out_has_min_key = 0;

    if (key_type == BCH_KEY_TYPE_btree_ptr_v2) {
        if (val_len < 32U) return 0;
        if (out_min_key && out_has_min_key) {
            *out_min_key = bch_read_bpos(val + 12U);
            *out_has_min_key = 1;
        }
        off = 32U;
    } else if (key_type != BCH_KEY_TYPE_btree_ptr) {
        return 0;
    }

    size_t n = 0;
    while (off + 8U <= val_len && n < 4U) {
        uint64_t w = lfs_le64(val + off);
        if (bch_decode_extent_ptr(w, &out_ptrs[n]) == 0) {
            n++;
        }
        off += 8U;
    }
    return n;
}

/* Raw LZ4 block decompression (no length prefix; stops at iend or dst_len) */
static int bch_decompress_lz4_raw(const uint8_t *src, size_t src_len, uint8_t *dst, size_t dst_len) {
    memset(dst, 0, dst_len);
    const uint8_t *ip = src;
    const uint8_t *iend = src + src_len;
    size_t op = 0;

    while (ip < iend && op < dst_len) {
        uint8_t token = *ip++;
        size_t lit_len = (size_t)(token >> 4);
        if (lit_len == 15U) {
            uint8_t s;
            do {
                if (ip >= iend) return -EIO;
                s = *ip++;
                if ((size_t)s > dst_len || lit_len > dst_len - (size_t)s) return -EIO;
                lit_len += s;
            } while (s == 255U);
        }
        if (lit_len > (size_t)(iend - ip) || lit_len > dst_len - op) return -EIO;
        memcpy(dst + op, ip, lit_len);
        ip += lit_len;
        op += lit_len;

        if (ip >= iend || op >= dst_len) break;
        if (iend - ip < 2) return -EIO;
        uint16_t offset = lfs_le16(ip);
        ip += 2;
        if (offset == 0 || (size_t)offset > op) return -EIO;

        size_t match_len = (size_t)(token & 0x0FU) + 4U;
        if ((token & 0x0FU) == 15U) {
            uint8_t s;
            do {
                if (ip >= iend) return -EIO;
                s = *ip++;
                if ((size_t)s > dst_len || match_len > dst_len - (size_t)s) return -EIO;
                match_len += s;
            } while (s == 255U);
        }
        if (match_len > dst_len - op) return -EIO;
        size_t mpos = op - (size_t)offset;
        for (size_t k = 0; k < match_len; k++) {
            dst[op++] = dst[mpos + k];
        }
    }
    return 0;
}

static int bch_decompress_gzip(const uint8_t *src, size_t src_len, uint8_t *dst, size_t dst_len) {
    memset(dst, 0, dst_len);
    z_stream strm;
    memset(&strm, 0, sizeof(strm));
    strm.next_in = (Bytef *)src;
    strm.avail_in = (uInt)src_len;
    strm.next_out = (Bytef *)dst;
    strm.avail_out = (uInt)dst_len;

    /* Try zlib/gzip auto-detect first, then raw deflate */
    int rc = inflateInit2(&strm, 15 + 32);
    if (rc != Z_OK) return -EIO;
    rc = inflate(&strm, Z_FINISH);
    inflateEnd(&strm);
    if (rc == Z_STREAM_END || rc == Z_OK || rc == Z_BUF_ERROR) return 0;

    memset(&strm, 0, sizeof(strm));
    strm.next_in = (Bytef *)src;
    strm.avail_in = (uInt)src_len;
    strm.next_out = (Bytef *)dst;
    strm.avail_out = (uInt)dst_len;
    rc = inflateInit2(&strm, -15);
    if (rc != Z_OK) return -EIO;
    rc = inflate(&strm, Z_FINISH);
    inflateEnd(&strm);
    return (rc == Z_STREAM_END || rc == Z_OK || rc == Z_BUF_ERROR) ? 0 : -EIO;
}

static int bch_read_from_ptrs_ex(
    const legacyfs_t *fs,
    const bch_ptr_t *ptrs,
    size_t nr_ptrs,
    size_t length,
    void *dst,
    uint8_t *out_dev,
    uint64_t *out_off_sec
) {
    size_t ndevs = lfs_device_count(fs);
    int last_err = -EIO;
    for (size_t i = 0; i < nr_ptrs; i++) {
        if (ptrs[i].unwritten) {
            memset(dst, 0, length);
            if (out_dev) *out_dev = ptrs[i].dev;
            if (out_off_sec) *out_off_sec = ptrs[i].offset_sec;
            return 0;
        }
        if ((size_t)ptrs[i].dev >= ndevs) {
            last_err = -EIO;
            continue;
        }
        size_t di = (size_t)ptrs[i].dev;
        if (ptrs[i].offset_sec > UINT64_MAX >> 9) continue;
        uint64_t byte_off = ptrs[i].offset_sec << 9;
        last_err = lfs_read_dev_bytes(fs, di, byte_off, length, dst);
        if (last_err == 0) {
            if (out_dev) *out_dev = ptrs[i].dev;
            if (out_off_sec) *out_off_sec = ptrs[i].offset_sec;
            return 0;
        }
    }
    return last_err;
}

static int bch_read_from_ptrs(
    const legacyfs_t *fs,
    const bch_ptr_t *ptrs,
    size_t nr_ptrs,
    size_t length,
    void *dst
) {
    return bch_read_from_ptrs_ex(fs, ptrs, nr_ptrs, length, dst, NULL, NULL);
}

static int bch_node_get(
    const legacyfs_t *fs,
    bch_priv_t *priv,
    const bch_ptr_t *ptrs,
    size_t nr_ptrs,
    size_t nsz,
    const uint8_t **out_data,
    int *out_slot
) {
    size_t ndevs = lfs_device_count(fs);
    for (size_t i = 0; i < nr_ptrs; i++) {
        if (ptrs[i].unwritten || (size_t)ptrs[i].dev >= ndevs) continue;
        for (size_t s = 0; s < BCH_NODE_CACHE_SLOTS; s++) {
            bch_node_cache_entry_t *e = &priv->node_cache[s];
            if (e->valid && e->dev == ptrs[i].dev && e->offset_sec == ptrs[i].offset_sec && e->size == nsz) {
                e->lru_tick = ++priv->cache_tick;
                e->pin++;
                *out_data = e->data;
                *out_slot = (int)s;
                return 0;
            }
        }
    }

    int victim = -1;
    uint64_t best_tick = UINT64_MAX;
    for (size_t s = 0; s < BCH_NODE_CACHE_SLOTS; s++) {
        bch_node_cache_entry_t *e = &priv->node_cache[s];
        if (e->pin > 0) continue;
        if (!e->valid) {
            victim = (int)s;
            break;
        }
        if (e->lru_tick < best_tick) {
            best_tick = e->lru_tick;
            victim = (int)s;
        }
    }

    if (victim >= 0) {
        bch_node_cache_entry_t *e = &priv->node_cache[victim];
        if (!e->data || e->size != nsz) {
            uint8_t *nbuf = (uint8_t *)malloc(nsz);
            if (!nbuf) return -ENOMEM;
            free(e->data);
            e->data = nbuf;
            e->size = nsz;
            e->valid = 0;
        }
        uint8_t hit_dev = 0;
        uint64_t hit_off = 0;
        int rc = bch_read_from_ptrs_ex(fs, ptrs, nr_ptrs, nsz, e->data, &hit_dev, &hit_off);
        if (rc != 0) {
            e->valid = 0;
            return rc;
        }
        e->valid = 1;
        e->dev = hit_dev;
        e->offset_sec = hit_off;
        e->lru_tick = ++priv->cache_tick;
        e->pin = 1;
        *out_data = e->data;
        *out_slot = victim;
        return 0;
    }

    /* All cache slots are pinned (deep recursion); fall back to transient allocation */
    uint8_t *tmp = (uint8_t *)malloc(nsz);
    if (!tmp) return -ENOMEM;
    int rc = bch_read_from_ptrs(fs, ptrs, nr_ptrs, nsz, tmp);
    if (rc != 0) {
        free(tmp);
        return rc;
    }
    *out_data = tmp;
    *out_slot = -1;
    return 0;
}

static void bch_node_put(bch_priv_t *priv, const uint8_t *data, int slot) {
    if (slot >= 0 && (size_t)slot < BCH_NODE_CACHE_SLOTS) {
        if (priv->node_cache[slot].pin > 0) {
            priv->node_cache[slot].pin--;
        }
    } else {
        free((void *)data);
    }
}

/* Callback invoked for each leaf key overlapping the requested [min_pos, max_pos] range.
 * Return non-zero to stop traversal early. */
typedef int (*bch_key_cb)(void *ctx, const bch_key_t *k);

typedef struct {
    unsigned btree_id;
    bch_bpos_t min_pos;
    bch_bpos_t max_pos;
    bch_key_cb cb;
    void *user_ctx;
    uint32_t visits;
    int stopped;
} bch_walk_ctx_t;

typedef struct {
    bch_key_t k;
    uint32_t ord;
} bch_node_key_t;

static int bch_node_key_cmp(const void *pa, const void *pb) {
    const bch_node_key_t *a = (const bch_node_key_t *)pa;
    const bch_node_key_t *b = (const bch_node_key_t *)pb;
    int c = bch_bpos_cmp(a->k.p, b->k.p);
    if (c != 0) return c;
    /* Newer bset/key (higher ord) sorts first so it shadows older entries at the same bpos */
    if (a->ord != b->ord) return (a->ord > b->ord) ? -1 : 1;
    return 0;
}

static int bch_walk_node(
    const legacyfs_t *fs,
    bch_priv_t *priv,
    uint8_t level,
    const bch_ptr_t *ptrs,
    size_t nr_ptrs,
    int depth,
    bch_walk_ctx_t *w
);

static int bch_process_node_key(
    const legacyfs_t *fs,
    bch_priv_t *priv,
    uint8_t level,
    int depth,
    bch_walk_ctx_t *w,
    const bch_key_t *k
) {
    if (k->type == BCH_KEY_TYPE_deleted ||
        k->type == BCH_KEY_TYPE_whiteout ||
        k->type == BCH_KEY_TYPE_hash_whiteout) {
        return 0;
    }

    if (level == 0U) {
        /* Leaf node: check if key is in [min_pos, max_pos] (for extents, check interval overlap) */
        if (k->type == BCH_KEY_TYPE_extent || k->type == BCH_KEY_TYPE_inline_data) {
            if (k->p.inode < w->min_pos.inode || k->p.inode > w->max_pos.inode) return 0;
            uint64_t ext_end = k->p.offset;
            uint64_t ext_start = (k->p.offset >= k->size) ? (k->p.offset - k->size) : 0ULL;
            if (ext_end <= w->min_pos.offset || ext_start > w->max_pos.offset) return 0;
        } else {
            if (bch_bpos_cmp(k->p, w->min_pos) < 0 || bch_bpos_cmp(k->p, w->max_pos) > 0) {
                return 0;
            }
        }
        if (w->cb(w->user_ctx, k) != 0) {
            w->stopped = 1;
        }
        return 0;
    }

    /* Internal node: descend into child pointers overlapping [min_pos, max_pos] */
    if (k->type != BCH_KEY_TYPE_btree_ptr && k->type != BCH_KEY_TYPE_btree_ptr_v2) {
        return 0;
    }
    bch_ptr_t cptrs[4];
    bch_bpos_t cmin = { 0, 0, 0 };
    int has_cmin = 0;
    size_t nptrs = bch_extract_btree_ptrs(k->type, k->val, k->val_len, cptrs, &cmin, &has_cmin);
    if (nptrs == 0) return 0;

    /* k->p is child's max_key; skip if child_max < min_pos or (has_cmin && out of range) */
    if (bch_bpos_cmp(k->p, w->min_pos) < 0) return 0;
    if (has_cmin) {
        if (w->btree_id == BCH_BTREE_ID_extents) {
            /* Extents are end-keyed: do not prune on cmin.offset > max_pos.offset for same inode */
            if (cmin.inode > w->max_pos.inode) return 0;
        } else {
            if (bch_bpos_cmp(cmin, w->max_pos) > 0) return 0;
        }
    }

    return bch_walk_node(fs, priv, (uint8_t)(level - 1U), cptrs, nptrs, depth + 1, w);
}

static int bch_walk_node(
    const legacyfs_t *fs,
    bch_priv_t *priv,
    uint8_t level,
    const bch_ptr_t *ptrs,
    size_t nr_ptrs,
    int depth,
    bch_walk_ctx_t *w
) {
    if (depth > BCH_MAX_BTREE_DEPTH || nr_ptrs == 0) return -ELOOP;
    if (w->visits >= BCH_MAX_NODE_VISITS) return -ELOOP;
    w->visits++;

    size_t nsz = priv->btree_node_size;
    if (nsz < 512U || nsz > BCH_MAX_NODE_SIZE) return -EIO;

    const uint8_t *node = NULL;
    int cache_slot = -1;
    int rc = bch_node_get(fs, priv, ptrs, nr_ptrs, nsz, &node, &cache_slot);
    if (rc != 0) return rc;

    if (nsz < 160U) {
        bch_node_put(priv, node, cache_slot);
        return -EIO;
    }

    bch_bkey_format_t fmt;
    fmt.key_u64s = node[80];
    fmt.nr_fields = node[81];
    for (int i = 0; i < 6; i++) {
        fmt.bits_per_field[i] = node[82 + i];
        fmt.field_offset[i] = lfs_le64(node + 88U + (size_t)i * 8U);
    }

    uint64_t node_seq = lfs_le64(node + 136U);
    size_t bset_hdr_off = 136U;
    size_t bset_offs[256];
    size_t bset_lens[256];
    size_t nbsets = 0;

    while (bset_hdr_off + 24U <= nsz && nbsets < 256U) {
        uint64_t seq = lfs_le64(node + bset_hdr_off);
        uint16_t u64s = lfs_le16(node + bset_hdr_off + 22U);
        if (nbsets > 0 && (seq != node_seq || u64s == 0U)) {
            break;
        }
        size_t data_off = bset_hdr_off + 24U;
        size_t data_bytes = (size_t)u64s * 8U;
        if (data_off + data_bytes > nsz) {
            break;
        }
        bset_offs[nbsets] = data_off;
        bset_lens[nbsets] = data_bytes;
        nbsets++;

        size_t next_bne = bch_align_up(data_off + data_bytes, priv->block_size);
        if (next_bne + 40U > nsz) break;
        bset_hdr_off = next_bne + 16U; /* skip 16-byte btree_node_entry.csum */
    }

    if (nbsets == 1U) {
        /* Fast path: single bset, no cross-bset shadowing needed */
        size_t data_off = bset_offs[0];
        size_t data_bytes = bset_lens[0];
        size_t pos = 0;
        while (pos + 8U <= data_bytes && !w->stopped) {
            bch_key_t k;
            size_t kbytes = 0;
            if (bch_decode_bkey(node + data_off + pos, data_bytes - pos, &fmt, &k, &kbytes) != 0) {
                break;
            }
            pos += kbytes;
            rc = bch_process_node_key(fs, priv, level, depth, w, &k);
            if (rc != 0) {
                bch_node_put(priv, node, cache_slot);
                return rc;
            }
        }
    } else if (nbsets > 1U) {
        /* Multi-bset merge: newer bset entries (including whiteouts/deleted) shadow older entries at the same bpos */
        bch_node_key_t *keys = NULL;
        size_t kcount = 0;
        size_t kcap = 0;
        uint32_t ord = 0;

        for (size_t bi = 0; bi < nbsets; bi++) {
            size_t data_off = bset_offs[bi];
            size_t data_bytes = bset_lens[bi];
            size_t pos = 0;
            while (pos + 8U <= data_bytes) {
                bch_key_t k;
                size_t kbytes = 0;
                if (bch_decode_bkey(node + data_off + pos, data_bytes - pos, &fmt, &k, &kbytes) != 0) {
                    break;
                }
                pos += kbytes;
                if (kcount == kcap) {
                    size_t ncap = kcap ? kcap * 2U : 64U;
                    bch_node_key_t *nk = (bch_node_key_t *)realloc(keys, ncap * sizeof(bch_node_key_t));
                    if (!nk) {
                        free(keys);
                        bch_node_put(priv, node, cache_slot);
                        return -ENOMEM;
                    }
                    keys = nk;
                    kcap = ncap;
                }
                keys[kcount].k = k;
                keys[kcount].ord = ord++;
                kcount++;
            }
        }

        if (kcount > 1U) {
            qsort(keys, kcount, sizeof(bch_node_key_t), bch_node_key_cmp);
        }

        for (size_t i = 0; i < kcount && !w->stopped; i++) {
            if (i > 0U && bch_bpos_cmp(keys[i].k.p, keys[i - 1U].k.p) == 0) {
                continue;
            }
            rc = bch_process_node_key(fs, priv, level, depth, w, &keys[i].k);
            if (rc != 0) {
                free(keys);
                bch_node_put(priv, node, cache_slot);
                return rc;
            }
        }
        free(keys);
    }

    bch_node_put(priv, node, cache_slot);
    return 0;
}

static int bch_walk_tree(
    const legacyfs_t *fs,
    bch_priv_t *priv,
    unsigned btree_id,
    bch_bpos_t min_pos,
    bch_bpos_t max_pos,
    bch_key_cb cb,
    void *user_ctx
) {
    if (btree_id >= 3U || !priv->roots[btree_id].present) return -ENOENT;
    bch_walk_ctx_t w;
    memset(&w, 0, sizeof(w));
    w.btree_id = btree_id;
    w.min_pos = min_pos;
    w.max_pos = max_pos;
    w.cb = cb;
    w.user_ctx = user_ctx;
    return bch_walk_node(fs, priv, priv->roots[btree_id].level,
                         priv->roots[btree_id].ptrs, priv->roots[btree_id].nr_ptrs, 0, &w);
}

static int64_t bch_time_to_sec(const bch_priv_t *priv, uint64_t raw) {
    if (raw == 0) return 0;
    if (priv->time_precision > 0 && priv->time_base_lo > 0) {
        /* raw is signed offset in time_precision ns from time_base_lo */
        int64_t ns = (int64_t)priv->time_base_lo + (int64_t)raw * (int64_t)priv->time_precision;
        return ns / 1000000000LL;
    }
    if (raw >= 1000000000000ULL) return (int64_t)(raw / 1000000000ULL);
    return (int64_t)raw;
}

typedef struct {
    const bch_priv_t *priv;
    uint64_t target_ino;
    legacyfs_attr_t attr;
    int found;
} bch_inode_ctx_t;

static int bch_inode_cb(void *ctx_ptr, const bch_key_t *k) {
    bch_inode_ctx_t *c = (bch_inode_ctx_t *)ctx_ptr;
    if (k->p.inode != 0ULL || k->p.offset != c->target_ino) return 0;
    if (k->type != BCH_KEY_TYPE_inode &&
        k->type != BCH_KEY_TYPE_inode_v2 &&
        k->type != BCH_KEY_TYPE_inode_v3) {
        return 0;
    }

    legacyfs_attr_t a;
    memset(&a, 0, sizeof(a));
    a.ino = c->target_ino;

    const uint8_t *p = NULL;
    const uint8_t *end = k->val + k->val_len;

    if (k->type == BCH_KEY_TYPE_inode) {
        if (k->val_len < 14U) return 0;
        a.mode = lfs_le16(k->val + 12U);
        p = k->val + 14U;
    } else if (k->type == BCH_KEY_TYPE_inode_v2) {
        if (k->val_len < 22U) return 0;
        a.mode = lfs_le16(k->val + 20U);
        p = k->val + 22U;
    } else { /* BCH_KEY_TYPE_inode_v3 */
        if (k->val_len < 50U) return 0;
        a.blocks_512 = lfs_le64(k->val + 24U);
        a.size = lfs_le64(k->val + 32U);
        a.mode = lfs_le16(k->val + 48U);
        p = k->val + 50U;
    }

    uint64_t fields[16];
    memset(fields, 0, sizeof(fields));
    size_t nfields = (k->type == BCH_KEY_TYPE_inode_v3) ? 7U : 9U;
    for (size_t i = 0; i < nfields && p < end; i++) {
        size_t used = bch_varint_decode(p, end, &fields[i]);
        if (used == 0) break;
        p += used;
    }

    a.atime_sec = bch_time_to_sec(c->priv, fields[0]);
    a.ctime_sec = bch_time_to_sec(c->priv, fields[1]);
    a.mtime_sec = bch_time_to_sec(c->priv, fields[2]);

    uint64_t raw_nlink = 0;
    if (k->type == BCH_KEY_TYPE_inode_v3) {
        a.uid = (uint32_t)fields[4];
        a.gid = (uint32_t)fields[5];
        raw_nlink = fields[6];
    } else {
        a.size = fields[4];
        a.blocks_512 = fields[5];
        a.uid = (uint32_t)fields[6];
        a.gid = (uint32_t)fields[7];
        raw_nlink = fields[8];
    }

    a.ftype = lfs_mode_to_ftype(a.mode);
    a.nlink = (uint32_t)(a.ftype == LEGACYFS_FT_DIR ? (raw_nlink + 2ULL) : (raw_nlink + 1ULL));
    if (a.blocks_512 == 0 && a.size > 0) {
        a.blocks_512 = (a.size + 511ULL) / 512ULL;
    }

    c->attr = a;
    c->found = 1;
    /* Do not stop early: appended bsets may contain a newer version of this inode */
    return 0;
}

static int bch_mount(legacyfs_t *fs) {
    uint8_t sb_hdr[BCH_SB_FIXED_SIZE];
    int rc = lfs_read_bytes(fs, BCH_SB_OFFSET, sizeof(sb_hdr), sb_hdr);
    if (rc != 0) return rc;
    if (memcmp(sb_hdr + 24U, k_bch_magic, 16U) != 0) return -EINVAL;

    uint16_t bsize_sec = lfs_le16(sb_hdr + 120U);
    uint32_t block_size = (bsize_sec >= 1U && bsize_sec <= 128U) ? ((uint32_t)bsize_sec * 512U) : 4096U;
    if (!lfs_is_pow2_u32(block_size)) block_size = 4096U;

    uint64_t flags0 = lfs_le64(sb_hdr + 144U);
    uint32_t btree_node_sec = (uint32_t)((flags0 >> 12) & 0xFFFFULL);
    uint32_t btree_node_size = (btree_node_sec >= 8U && btree_node_sec <= 2048U)
        ? (btree_node_sec * 512U)
        : 262144U;

    uint32_t sb_u64s = lfs_le32(sb_hdr + 124U);
    if (sb_u64s == 0 || sb_u64s > (1024U * 1024U) / 8U) return -EINVAL;
    size_t var_bytes = (size_t)sb_u64s * 8U;

    uint8_t *var_buf = (uint8_t *)malloc(var_bytes);
    if (!var_buf) return -ENOMEM;
    rc = lfs_read_bytes(fs, BCH_SB_OFFSET + BCH_SB_FIXED_SIZE, var_bytes, var_buf);
    if (rc != 0) {
        free(var_buf);
        return rc;
    }

    bch_priv_t *priv = (bch_priv_t *)calloc(1, sizeof(bch_priv_t));
    if (!priv) {
        free(var_buf);
        return -ENOMEM;
    }
    priv->block_size = block_size;
    priv->btree_node_size = btree_node_size;
    priv->time_base_lo = lfs_le64(sb_hdr + 128U);
    priv->time_precision = lfs_le32(sb_hdr + 140U);
    priv->dev_idx = sb_hdr[122];
    priv->nr_devices = sb_hdr[123] ? sb_hdr[123] : 1U;
    priv->total_bytes = fs->part_size;

    /* Walk variable-length bch_sb_field sections */
    size_t pos = 0;
    while (pos + 8U <= var_bytes) {
        uint32_t fu64s = lfs_le32(var_buf + pos);
        uint32_t ftype = lfs_le32(var_buf + pos + 4U);
        if (fu64s == 0U) break;
        size_t fbytes = (size_t)fu64s * 8U;
        if (fbytes > var_bytes - pos) break;

        if (ftype == BCH_SB_FIELD_clean && fbytes >= 24U) {
            size_t jpos = 24U;
            while (jpos + 8U <= fbytes) {
                const uint8_t *je = var_buf + pos + jpos;
                uint16_t ju64s = lfs_le16(je + 0U);
                uint8_t btree_id = je[2];
                uint8_t level = je[3];
                uint8_t jtype = je[4];
                size_t jbytes = 8U + (size_t)ju64s * 8U;
                if (jbytes > fbytes - jpos) break;

                if (jtype == BCH_JSET_ENTRY_btree_root && btree_id < 3U && ju64s >= 5U) {
                    bch_key_t rk;
                    size_t rkbytes = 0;
                    if (bch_decode_bkey(je + 8U, (size_t)ju64s * 8U, NULL, &rk, &rkbytes) == 0) {
                        bch_ptr_t rptrs[4];
                        size_t nptrs = bch_extract_btree_ptrs(rk.type, rk.val, rk.val_len, rptrs, NULL, NULL);
                        if (nptrs > 0) {
                            priv->roots[btree_id].present = 1;
                            priv->roots[btree_id].level = level;
                            priv->roots[btree_id].nr_ptrs = nptrs;
                            for (size_t i = 0; i < nptrs; i++) {
                                priv->roots[btree_id].ptrs[i] = rptrs[i];
                            }
                        }
                    }
                }
                jpos += jbytes;
            }
        } else if (ftype == BCH_SB_FIELD_members_v1 && fbytes >= 8U + 56U) {
            uint64_t total = 0;
            for (size_t moff = 8U; moff + 56U <= fbytes; moff += 56U) {
                uint64_t nbuckets = lfs_le64(var_buf + pos + moff + 16U);
                uint16_t bsz_sec = lfs_le16(var_buf + pos + moff + 26U);
                if (nbuckets > 0 && bsz_sec > 0 && nbuckets <= UINT64_MAX / ((uint64_t)bsz_sec * 512ULL)) {
                    total += nbuckets * (uint64_t)bsz_sec * 512ULL;
                }
            }
            if (total > 0) priv->total_bytes = total;
        } else if (ftype == BCH_SB_FIELD_members_v2 && fbytes >= 16U) {
            uint16_t mbytes = lfs_le16(var_buf + pos + 8U);
            if (mbytes >= 28U) {
                uint64_t total = 0;
                for (size_t moff = 16U; moff + mbytes <= fbytes; moff += mbytes) {
                    uint64_t nbuckets = lfs_le64(var_buf + pos + moff + 16U);
                    uint16_t bsz_sec = lfs_le16(var_buf + pos + moff + 26U);
                    if (nbuckets > 0 && bsz_sec > 0 && nbuckets <= UINT64_MAX / ((uint64_t)bsz_sec * 512ULL)) {
                        total += nbuckets * (uint64_t)bsz_sec * 512ULL;
                    }
                }
                if (total > 0) priv->total_bytes = total;
            }
        }

        pos += fbytes;
    }
    free(var_buf);

    if (!priv->roots[BCH_BTREE_ID_inodes].present) {
        bch_free_priv(priv);
        return -EINVAL;
    }

    fs->priv = priv;
    fs->info.block_size = priv->block_size;
    fs->info.total_bytes = priv->total_bytes;

    /* Verify root inode (4096) exists */
    bch_inode_ctx_t rctx;
    memset(&rctx, 0, sizeof(rctx));
    rctx.priv = priv;
    rctx.target_ino = BCH_ROOT_INO;
    bch_bpos_t rmin = { 0ULL, BCH_ROOT_INO, 0U };
    bch_bpos_t rmax = { 0ULL, BCH_ROOT_INO, UINT32_MAX };
    rc = bch_walk_tree(fs, priv, BCH_BTREE_ID_inodes, rmin, rmax, bch_inode_cb, &rctx);
    if (rc != 0 || !rctx.found) {
        bch_free_priv(priv);
        fs->priv = NULL;
        return rc ? rc : -ENOENT;
    }

    return 0;
}

static void bch_unmount(legacyfs_t *fs) {
    if (fs && fs->priv) {
        bch_free_priv((bch_priv_t *)fs->priv);
        fs->priv = NULL;
    }
}

static uint64_t bch_root_ino(const legacyfs_t *fs) {
    (void)fs;
    return BCH_ROOT_INO;
}

static int bch_statfs(legacyfs_t *fs, legacyfs_statfs_t *out) {
    const bch_priv_t *priv = (const bch_priv_t *)fs->priv;
    memset(out, 0, sizeof(*out));
    out->block_size = priv->block_size ? priv->block_size : 4096U;
    out->total_blocks = priv->total_bytes / out->block_size;
    out->namemax = 512;
    return 0;
}

static int bch_getattr(legacyfs_t *fs, uint64_t ino, legacyfs_attr_t *out_attr) {
    bch_priv_t *priv = (bch_priv_t *)fs->priv;
    bch_inode_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.priv = priv;
    ctx.target_ino = ino;
    bch_bpos_t kmin = { 0ULL, ino, 0U };
    bch_bpos_t kmax = { 0ULL, ino, UINT32_MAX };
    int rc = bch_walk_tree(fs, priv, BCH_BTREE_ID_inodes, kmin, kmax, bch_inode_cb, &ctx);
    if (rc != 0) return rc;
    if (!ctx.found) return -ENOENT;
    *out_attr = ctx.attr;
    return 0;
}

static legacyfs_ftype_t bch_dt_to_ftype(uint8_t dt) {
    switch (dt) {
    case 8:  return LEGACYFS_FT_REG;
    case 4:  return LEGACYFS_FT_DIR;
    case 10: return LEGACYFS_FT_SYMLINK;
    case 2:  return LEGACYFS_FT_CHRDEV;
    case 6:  return LEGACYFS_FT_BLKDEV;
    case 1:  return LEGACYFS_FT_FIFO;
    case 12: return LEGACYFS_FT_SOCK;
    default: return LEGACYFS_FT_UNKNOWN;
    }
}

typedef struct {
    uint64_t dir_ino;
    legacyfs_readdir_cb cb;
    void *user_ctx;
} bch_dir_ctx_t;

static int bch_dirent_cb(void *ctx_ptr, const bch_key_t *k) {
    bch_dir_ctx_t *d = (bch_dir_ctx_t *)ctx_ptr;
    if (k->type != BCH_KEY_TYPE_dirent || k->p.inode != d->dir_ino) return 0;
    if (k->val_len <= 9U) return 0;

    uint64_t d_inum = lfs_le64(k->val + 0U);
    uint8_t d_type = k->val[8];
    const uint8_t *raw_name = k->val + 9U;
    size_t nlen = k->val_len - 9U;
    while (nlen > 0 && raw_name[nlen - 1U] == '\0') nlen--;
    if (nlen == 0 || nlen > 512U) return 0;

    char name[513];
    memcpy(name, raw_name, nlen);
    name[nlen] = '\0';
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) return 0;

    return d->cb(d->user_ctx, name, d_inum, bch_dt_to_ftype(d_type));
}

static int bch_readdir(legacyfs_t *fs, uint64_t dir_ino, legacyfs_readdir_cb cb, void *user_ctx) {
    bch_priv_t *priv = (bch_priv_t *)fs->priv;
    legacyfs_attr_t attr;
    int rc = bch_getattr(fs, dir_ino, &attr);
    if (rc != 0) return rc;
    if (attr.ftype != LEGACYFS_FT_DIR) return -ENOTDIR;

    if (cb(user_ctx, ".", dir_ino, LEGACYFS_FT_DIR) != 0) return 0;
    if (cb(user_ctx, "..", BCH_ROOT_INO, LEGACYFS_FT_DIR) != 0) return 0;

    if (!priv->roots[BCH_BTREE_ID_dirents].present) return 0;

    bch_dir_ctx_t dctx = { dir_ino, cb, user_ctx };
    bch_bpos_t kmin = { dir_ino, 0ULL, 0U };
    bch_bpos_t kmax = { dir_ino, UINT64_MAX, UINT32_MAX };
    return bch_walk_tree(fs, priv, BCH_BTREE_ID_dirents, kmin, kmax, bch_dirent_cb, &dctx);
}

typedef struct {
    const legacyfs_t *fs;
    uint64_t ino;
    uint64_t req_off;
    size_t req_len;
    uint8_t *dst;
    int err;
} bch_read_ctx_t;

static int bch_extent_cb(void *ctx_ptr, const bch_key_t *k) {
    bch_read_ctx_t *r = (bch_read_ctx_t *)ctx_ptr;
    if (k->p.inode != r->ino) return 0;

    uint64_t ext_end_sec = k->p.offset;
    uint64_t ext_start_sec = (ext_end_sec >= k->size) ? (ext_end_sec - k->size) : 0ULL;
    if (ext_start_sec > UINT64_MAX >> 9 || ext_end_sec > UINT64_MAX >> 9) return 0;
    uint64_t ext_start = ext_start_sec << 9;
    uint64_t ext_end = ext_end_sec << 9;

    uint64_t req_end = r->req_off + (uint64_t)r->req_len;
    if (ext_end <= r->req_off || ext_start >= req_end) return 0;

    if (k->type == BCH_KEY_TYPE_inline_data) {
        uint64_t ov_start = ext_start > r->req_off ? ext_start : r->req_off;
        uint64_t ov_end = ext_start + (uint64_t)k->val_len;
        if (ov_end > req_end) ov_end = req_end;
        if (ov_end > ov_start) {
            size_t src_off = (size_t)(ov_start - ext_start);
            size_t dst_off = (size_t)(ov_start - r->req_off);
            size_t cpy = (size_t)(ov_end - ov_start);
            memcpy(r->dst + dst_off, k->val + src_off, cpy);
        }
        return 0;
    }

    if (k->type != BCH_KEY_TYPE_extent) return 0;

    /* Parse tagged extent entries: pointers + optional CRC/compression descriptors */
    bch_ptr_t ptrs[4];
    size_t nptrs = 0;
    uint8_t comp_type = BCH_COMP_NONE;
    size_t comp_bytes = (size_t)(ext_end - ext_start);
    size_t uncomp_bytes = comp_bytes;
    size_t slice_off = 0;

    size_t pos = 0;
    while (pos + 8U <= k->val_len) {
        uint64_t w0 = lfs_le64(k->val + pos);
        if (w0 == 0ULL) break;
        unsigned tag = 0;
        uint64_t tmp = w0;
        while ((tmp & 1ULL) == 0ULL) {
            tmp >>= 1;
            tag++;
        }

        if (tag == BCH_EXTENT_ENTRY_ptr) {
            if (nptrs < 4U && bch_decode_extent_ptr(w0, &ptrs[nptrs]) == 0) {
                nptrs++;
            }
            pos += 8U;
        } else if (tag == BCH_EXTENT_ENTRY_crc32) {
            comp_type = (uint8_t)((w0 >> 9) & 0x7FULL);
            comp_bytes = (size_t)(((w0 >> 16) & 0x7FULL) + 1ULL) << 9;
            uncomp_bytes = (size_t)(((w0 >> 23) & 0x7FULL) + 1ULL) << 9;
            slice_off = (size_t)((w0 >> 30) & 0x7FULL) << 9;
            pos += 8U;
        } else if (tag == BCH_EXTENT_ENTRY_crc64) {
            if (pos + 16U > k->val_len) break;
            comp_type = (uint8_t)((w0 >> 10) & 0x7FULL);
            comp_bytes = (size_t)(((w0 >> 17) & 0x1FFULL) + 1ULL) << 9;
            uncomp_bytes = (size_t)(((w0 >> 26) & 0x1FFULL) + 1ULL) << 9;
            slice_off = (size_t)((w0 >> 35) & 0x1FFULL) << 9;
            pos += 16U;
        } else if (tag == BCH_EXTENT_ENTRY_crc128) {
            if (pos + 32U > k->val_len) break;
            uint64_t w1 = lfs_le64(k->val + pos + 8U);
            comp_bytes = (size_t)(((w0 >> 11) & 0x1FFFULL) + 1ULL) << 9;
            uncomp_bytes = (size_t)(((w0 >> 24) & 0x1FFFULL) + 1ULL) << 9;
            slice_off = (size_t)((w0 >> 37) & 0x1FFFULL) << 9;
            uint64_t live_sec = ((w0 >> 50) & 0x1FFFULL) + 1ULL;
            (void)live_sec;
            comp_type = (uint8_t)((w1 >> 13) & 0x7FULL);
            pos += 32U;
        } else if (tag == BCH_EXTENT_ENTRY_stripe_ptr || tag == BCH_EXTENT_ENTRY_rebalance) {
            pos += 8U;
        } else {
            pos += 8U;
        }
    }

    if (nptrs == 0) return 0;
    if (comp_bytes == 0 || comp_bytes > BCH_MAX_EXTENT_BYTES ||
        uncomp_bytes == 0 || uncomp_bytes > BCH_MAX_EXTENT_BYTES) {
        r->err = -EIO;
        return 1;
    }

    uint8_t *raw_buf = (uint8_t *)malloc(comp_bytes);
    if (!raw_buf) {
        r->err = -ENOMEM;
        return 1;
    }
    int rc = bch_read_from_ptrs(r->fs, ptrs, nptrs, comp_bytes, raw_buf);
    if (rc != 0) {
        free(raw_buf);
        r->err = rc;
        return 1;
    }

    uint8_t *plain = raw_buf;
    uint8_t *decomp = NULL;
    size_t plain_len = comp_bytes;

    if (comp_type == BCH_COMP_LZ4 || comp_type == BCH_COMP_LZ4_OLD) {
        decomp = (uint8_t *)malloc(uncomp_bytes);
        if (!decomp) { free(raw_buf); r->err = -ENOMEM; return 1; }
        /* Bcachefs LZ4 stores 4-byte LE compressed length prefix in newer format (comp_type == 3) */
        const uint8_t *csrc = raw_buf;
        size_t csrc_len = comp_bytes;
        if (comp_type == BCH_COMP_LZ4 && comp_bytes >= 4U) {
            uint32_t clen = lfs_le32(raw_buf);
            if (clen > 0 && (size_t)clen <= comp_bytes - 4U) {
                csrc = raw_buf + 4U;
                csrc_len = clen;
            }
        }
        rc = bch_decompress_lz4_raw(csrc, csrc_len, decomp, uncomp_bytes);
        if (rc != 0) { free(decomp); free(raw_buf); r->err = rc; return 1; }
        plain = decomp;
        plain_len = uncomp_bytes;
    } else if (comp_type == BCH_COMP_GZIP) {
        decomp = (uint8_t *)malloc(uncomp_bytes);
        if (!decomp) { free(raw_buf); r->err = -ENOMEM; return 1; }
        rc = bch_decompress_gzip(raw_buf, comp_bytes, decomp, uncomp_bytes);
        if (rc != 0) { free(decomp); free(raw_buf); r->err = rc; return 1; }
        plain = decomp;
        plain_len = uncomp_bytes;
    } else if (comp_type == BCH_COMP_ZSTD) {
        decomp = (uint8_t *)calloc(1, uncomp_bytes);
        if (!decomp) { free(raw_buf); r->err = -ENOMEM; return 1; }
        size_t out_len = 0U;
        rc = lfs_zstd_decompress(raw_buf, comp_bytes, decomp, uncomp_bytes, &out_len);
        if (rc != 0) { free(decomp); free(raw_buf); r->err = rc; return 1; }
        plain = decomp;
        plain_len = uncomp_bytes;
    } else if (comp_type != BCH_COMP_NONE && comp_type != BCH_COMP_INCOMPRESSIBLE) {
        free(raw_buf);
        r->err = -ENOTSUP;
        return 1;
    }

    uint64_t ov_start = ext_start > r->req_off ? ext_start : r->req_off;
    uint64_t ov_end = ext_end < req_end ? ext_end : req_end;
    if (ov_end > ov_start) {
        size_t src_off = slice_off + (size_t)(ov_start - ext_start);
        size_t dst_off = (size_t)(ov_start - r->req_off);
        size_t cpy = (size_t)(ov_end - ov_start);
        if (src_off < plain_len) {
            if (src_off + cpy > plain_len) cpy = plain_len - src_off;
            memcpy(r->dst + dst_off, plain + src_off, cpy);
        }
    }

    free(decomp);
    free(raw_buf);
    return 0;
}

static int bch_read_data(
    legacyfs_t *fs,
    uint64_t ino,
    uint64_t file_size,
    uint64_t offset,
    size_t length,
    void *buffer,
    size_t *out_read
) {
    if (out_read) *out_read = 0;
    if (offset >= file_size || length == 0) return 0;

    uint64_t rem = file_size - offset;
    size_t to_read = (length < rem) ? length : (size_t)rem;
    memset(buffer, 0, to_read);

    bch_priv_t *priv = (bch_priv_t *)fs->priv;
    if (!priv->roots[BCH_BTREE_ID_extents].present) {
        if (out_read) *out_read = to_read;
        return 0;
    }

    bch_read_ctx_t rctx;
    memset(&rctx, 0, sizeof(rctx));
    rctx.fs = fs;
    rctx.ino = ino;
    rctx.req_off = offset;
    rctx.req_len = to_read;
    rctx.dst = (uint8_t *)buffer;

    bch_bpos_t kmin = { ino, offset >> 9, 0U };
    bch_bpos_t kmax = { ino, (offset + (uint64_t)to_read + 511ULL) >> 9, UINT32_MAX };
    int rc = bch_walk_tree(fs, priv, BCH_BTREE_ID_extents, kmin, kmax, bch_extent_cb, &rctx);
    if (rctx.err != 0) return rctx.err;
    if (rc != 0) return rc;

    if (out_read) *out_read = to_read;
    return 0;
}

static int bch_read(legacyfs_t *fs, uint64_t ino, uint64_t offset, size_t length, void *buffer, size_t *out_read) {
    legacyfs_attr_t attr;
    int rc = bch_getattr(fs, ino, &attr);
    if (rc != 0) return rc;
    if (attr.ftype == LEGACYFS_FT_DIR) return -EISDIR;
    if (attr.ftype != LEGACYFS_FT_REG) return -EINVAL;
    return bch_read_data(fs, ino, attr.size, offset, length, buffer, out_read);
}

static int bch_readlink(legacyfs_t *fs, uint64_t ino, char *buffer, size_t buffer_size, size_t *out_len) {
    if (buffer_size == 0) return -EINVAL;
    legacyfs_attr_t attr;
    int rc = bch_getattr(fs, ino, &attr);
    if (rc != 0) return rc;
    if (attr.ftype != LEGACYFS_FT_SYMLINK) return -EINVAL;

    size_t got = 0;
    rc = bch_read_data(fs, ino, attr.size, 0, buffer_size - 1U, buffer, &got);
    if (rc != 0) return rc;
    buffer[got] = '\0';
    if (out_len) *out_len = got;
    return 0;
}

const legacyfs_ops_t lfs_bcachefs_ops = {
    .mount = bch_mount,
    .unmount = bch_unmount,
    .root_ino = bch_root_ino,
    .statfs = bch_statfs,
    .getattr = bch_getattr,
    .readdir = bch_readdir,
    .lookup = NULL,
    .read = bch_read,
    .readlink = bch_readlink,
};
