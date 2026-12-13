#include "internal.h"
#include <stdio.h>
#include <zlib.h>

/*
 * OpenZFS Pool & ZPL Dataset Read-Only Driver
 *
 * Supports:
 * - Multi-vdev pools: striped top-level vdevs, mirrored vdevs with failover,
 *   and RAID-Z1 (nparity=1) / RAID-Z2 (nparity=2) with full GF(2^8) P+Q parity
 *   reconstruction (up to 2 missing or silently corrupted disks)
 * - Vdev label (L0..L3) XDR nvlist metadata ("name", "pool_guid", "guid", "top_guid",
 *   "vdev_tree" including "type", "id", "ashift", "nparity", and "children" nvlist arrays)
 * - Uberblock ring scanning across all member devices (selects highest valid ub_txg)
 * - Block pointers: little- and big-endian, multi-DVA mirror fallback, embedded BPs,
 *   1-level gang blocks, Fletcher-2 / Fletcher-4 / SHA-256 verification
 * - Decompression: uncompressed, LZ4, LZJB, GZIP (zlib), ZLE, and Zstd (RFC 8878)
 * - Multi-level dnode indirect block trees, MicroZAP, and FatZAP
 * - MOS -> root_dataset -> dsl_dir -> head dsl_dataset -> ZPL objset
 * - Both modern SA (System Attributes + spill block) and legacy znode_phys_t metadata
 */

#define ZFS_UB_MAGIC            0x00bab10cULL
#define ZFS_VDEV_HEADER_SIZE    0x400000ULL /* 4 MiB (L0 + L1 + boot header) */
#define ZFS_LABEL_SIZE          262144ULL   /* 256 KiB */
#define ZFS_NVLIST_OFF          16384ULL
#define ZFS_NVLIST_SIZE         114688ULL
#define ZFS_UB_RING_OFF         131072ULL
#define ZFS_UB_RING_SIZE        131072ULL

#define ZFS_ZBT_LEAF            ((1ULL << 63) | 0ULL)
#define ZFS_ZBT_HEADER          ((1ULL << 63) | 1ULL)
#define ZFS_ZBT_MICRO           ((1ULL << 63) | 3ULL)
#define ZFS_ZAP_LEAF_MAGIC      0x2AB1EAFU
#define ZFS_SA_MAGIC            0x2F505AU

#define ZFS_DMU_OT_ZNODE        17U
#define ZFS_DMU_OT_SA           44U
#define ZFS_DNODE_SIZE          512U
#define ZFS_DNODE_SPILL_FLAG    0x04U
#define ZFS_MAX_BLOCK_SIZE      (16U * 1024U * 1024U)

static uint16_t zfs_u16(const void *p, int le) {
    return le ? lfs_le16(p) : lfs_be16(p);
}
static uint32_t zfs_u32(const void *p, int le) {
    return le ? lfs_le32(p) : lfs_be32(p);
}
static uint64_t zfs_u64(const void *p, int le) {
    return le ? lfs_le64(p) : lfs_be64(p);
}

#define ZFS_MAX_TOP_VDEVS       32U
#define ZFS_MAX_CHILDREN        32U
#define ZFS_BLK_CACHE_SLOTS     32U
#define ZFS_BLK_CACHE_MAX_SIZE  (1024U * 1024U)
#define ZFS_ZEC_MAGIC           0x210da7ab10c7a11ULL

typedef enum {
    ZFS_VDEV_DISK = 0,
    ZFS_VDEV_MIRROR = 1,
    ZFS_VDEV_RAIDZ = 2
} zfs_vdev_type_t;

typedef struct {
    int present;
    uint32_t id;
    uint64_t guid;
    zfs_vdev_type_t type;
    uint8_t ashift;
    uint8_t nparity;
    size_t child_count;
    int child_dev[ZFS_MAX_CHILDREN];
    uint64_t child_guid[ZFS_MAX_CHILDREN];
} zfs_top_vdev_t;

typedef struct {
    int valid;
    uint64_t pool_guid;
    uint64_t dev_guid;
    uint64_t top_guid;
    int has_vdev_tree;
    zfs_top_vdev_t vdev_tree;
} zfs_label_info_t;

static zfs_vdev_type_t zfs_parse_vdev_type_str(const char *s, size_t len) {
    if (len == 6U && memcmp(s, "mirror", 6) == 0) return ZFS_VDEV_MIRROR;
    if (len == 5U && memcmp(s, "raidz", 5) == 0) return ZFS_VDEV_RAIDZ;
    return ZFS_VDEV_DISK;
}

/* Parse an XDR nvlist body (starting at nvl_version(4) + nvl_nvflag(4)) for child vdev metadata.
 * Returns total bytes consumed including the 8-byte (0, 0) terminator, or 0 on parse error. */
static size_t zfs_parse_child_nvlist(const uint8_t *buf, size_t len, uint64_t *out_id, uint64_t *out_guid) {
    if (len < 16U) return 0;
    size_t pos = 8U;
    while (pos + 8U <= len) {
        uint32_t enc_sz = lfs_be32(buf + pos);
        uint32_t dec_sz = lfs_be32(buf + pos + 4U);
        if (enc_sz == 0 && dec_sz == 0) return pos + 8U;
        if (enc_sz < 20U || enc_sz > len - pos) return 0;

        size_t p = pos + 8U;
        uint32_t nlen = lfs_be32(buf + p);
        p += 4U;
        size_t nlen_pad = ((size_t)nlen + 3U) & ~3U;
        if (nlen > 256U || p + nlen_pad + 8U > pos + enc_sz) {
            pos += enc_sz;
            continue;
        }
        const char *kname = (const char *)(buf + p);
        p += nlen_pad;
        uint32_t dtype = lfs_be32(buf + p);
        uint32_t nelem = lfs_be32(buf + p + 4U);
        p += 8U;

        if (dtype == 8U && nelem >= 1U && p + 8U <= pos + enc_sz) {
            if (nlen == 2U && memcmp(kname, "id", 2) == 0 && out_id) {
                *out_id = lfs_be64(buf + p);
            } else if (nlen == 4U && memcmp(kname, "guid", 4) == 0 && out_guid) {
                *out_guid = lfs_be64(buf + p);
            }
        }
        pos += enc_sz;
    }
    return pos;
}

/* Parse a "vdev_tree" XDR nvlist body (starting at nvl_version(4) + nvl_nvflag(4)). */
static void zfs_parse_vdev_tree_nvlist(const uint8_t *buf, size_t len, zfs_top_vdev_t *tv) {
    if (len < 16U) return;
    tv->present = 1;
    tv->ashift = 9U;
    for (size_t i = 0; i < ZFS_MAX_CHILDREN; i++) tv->child_dev[i] = -1;

    size_t pos = 8U;
    while (pos + 8U <= len) {
        uint32_t enc_sz = lfs_be32(buf + pos);
        uint32_t dec_sz = lfs_be32(buf + pos + 4U);
        if (enc_sz == 0 && dec_sz == 0) break;
        if (enc_sz < 20U || enc_sz > len - pos) break;

        size_t p = pos + 8U;
        uint32_t nlen = lfs_be32(buf + p);
        p += 4U;
        size_t nlen_pad = ((size_t)nlen + 3U) & ~3U;
        if (nlen > 256U || p + nlen_pad + 8U > pos + enc_sz) {
            pos += enc_sz;
            continue;
        }
        const char *kname = (const char *)(buf + p);
        p += nlen_pad;
        uint32_t dtype = lfs_be32(buf + p);
        uint32_t nelem = lfs_be32(buf + p + 4U);
        p += 8U;

        if (dtype == 9U && nelem >= 1U && nlen == 4U && memcmp(kname, "type", 4) == 0) {
            if (p + 4U <= pos + enc_sz) {
                uint32_t slen = lfs_be32(buf + p);
                p += 4U;
                if (slen <= pos + enc_sz - p) {
                    tv->type = zfs_parse_vdev_type_str((const char *)(buf + p), slen);
                }
            }
        } else if (dtype == 8U && nelem >= 1U && p + 8U <= pos + enc_sz) {
            uint64_t val = lfs_be64(buf + p);
            if (nlen == 2U && memcmp(kname, "id", 2) == 0) {
                tv->id = (uint32_t)val;
            } else if (nlen == 4U && memcmp(kname, "guid", 4) == 0) {
                tv->guid = val;
            } else if (nlen == 6U && memcmp(kname, "ashift", 6) == 0) {
                if (val >= 9ULL && val <= 16ULL) tv->ashift = (uint8_t)val;
            } else if (nlen == 7U && memcmp(kname, "nparity", 7) == 0) {
                if (val <= 3ULL) tv->nparity = (uint8_t)val;
            }
        } else if (dtype == 20U && nlen == 8U && memcmp(kname, "children", 8) == 0) {
            /* DATA_TYPE_NVLIST_ARRAY: nelem consecutive embedded nvlists */
            size_t end_p = pos + enc_sz;
            size_t cur_p = p;
            uint32_t count = nelem;
            if (count > ZFS_MAX_CHILDREN) count = ZFS_MAX_CHILDREN;
            for (uint32_t ci = 0; ci < count && cur_p < end_p; ci++) {
                uint64_t cid = ci;
                uint64_t cguid = 0;
                size_t used = zfs_parse_child_nvlist(buf + cur_p, end_p - cur_p, &cid, &cguid);
                if (used == 0) break;
                size_t slot = (cid < ZFS_MAX_CHILDREN) ? (size_t)cid : (size_t)ci;
                tv->child_guid[slot] = cguid;
                if (slot + 1U > tv->child_count) tv->child_count = slot + 1U;
                cur_p += used;
            }
        }
        pos += enc_sz;
    }
}

static void zfs_parse_label_nvlist(const uint8_t *nvl, size_t cap, zfs_label_info_t *out) {
    memset(out, 0, sizeof(*out));
    if (!nvl || cap < 24U || nvl[0] != 1U) return; /* 1 == NV_ENCODE_XDR */

    const uint8_t *buf = nvl + 4U;
    size_t len = cap - 4U;
    if (len < 16U) return;

    size_t pos = 8U;
    while (pos + 8U <= len) {
        uint32_t enc_sz = lfs_be32(buf + pos);
        uint32_t dec_sz = lfs_be32(buf + pos + 4U);
        if (enc_sz == 0 && dec_sz == 0) break;
        if (enc_sz < 20U || enc_sz > len - pos) break;

        size_t p = pos + 8U;
        uint32_t nlen = lfs_be32(buf + p);
        p += 4U;
        size_t nlen_pad = ((size_t)nlen + 3U) & ~3U;
        if (nlen > 256U || p + nlen_pad + 8U > pos + enc_sz) {
            pos += enc_sz;
            continue;
        }
        const char *kname = (const char *)(buf + p);
        p += nlen_pad;
        uint32_t dtype = lfs_be32(buf + p);
        uint32_t nelem = lfs_be32(buf + p + 4U);
        p += 8U;

        if (dtype == 8U && nelem >= 1U && p + 8U <= pos + enc_sz) {
            uint64_t val = lfs_be64(buf + p);
            if (nlen == 9U && memcmp(kname, "pool_guid", 9) == 0) {
                out->pool_guid = val;
                out->valid = 1;
            } else if (nlen == 4U && memcmp(kname, "guid", 4) == 0) {
                out->dev_guid = val;
                out->valid = 1;
            } else if (nlen == 8U && memcmp(kname, "top_guid", 8) == 0) {
                out->top_guid = val;
            }
        } else if (dtype == 19U && nlen == 9U && memcmp(kname, "vdev_tree", 9) == 0 && p < pos + enc_sz) {
            zfs_parse_vdev_tree_nvlist(buf + p, (pos + enc_sz) - p, &out->vdev_tree);
            out->has_vdev_tree = 1;
            out->valid = 1;
        }
        pos += enc_sz;
    }
}

/* Parse XDR nvlist in vdev label for pool "name" and "pool_guid" */
static void zfs_walk_xdr_pairs(
    const uint8_t *buf,
    size_t len,
    int depth,
    char *out_name,
    size_t name_sz,
    uint64_t *out_guid
) {
    if (depth > 4 || len < 8U) return;
    size_t pos = 8U; /* skip nvl_version(4) + nvl_nvflag(4) */
    while (pos + 8U <= len) {
        uint32_t enc_sz = lfs_be32(buf + pos);
        uint32_t dec_sz = lfs_be32(buf + pos + 4U);
        if (enc_sz == 0 && dec_sz == 0) break;
        if (enc_sz < 20U || enc_sz > len - pos) break;

        size_t p = pos + 8U;
        uint32_t nlen = lfs_be32(buf + p);
        p += 4U;
        size_t nlen_pad = ((size_t)nlen + 3U) & ~3U;
        if (nlen > 256U || p + nlen_pad + 8U > pos + enc_sz) {
            pos += enc_sz;
            continue;
        }
        const char *kname = (const char *)(buf + p);
        p += nlen_pad;
        uint32_t dtype = lfs_be32(buf + p);
        uint32_t nelem = lfs_be32(buf + p + 4U);
        p += 8U;

        if (depth == 0 && dtype == 9U && nelem >= 1U && nlen == 4U && memcmp(kname, "name", 4) == 0) {
            if (p + 4U <= pos + enc_sz && out_name && name_sz > 0 && out_name[0] == '\0') {
                uint32_t slen = lfs_be32(buf + p);
                p += 4U;
                if (slen < pos + enc_sz - p + 1U && slen <= pos + enc_sz - p) {
                    lfs_copy_trimmed_label(buf + p, slen, out_name, name_sz);
                }
            }
        } else if (dtype == 8U && nelem >= 1U && nlen == 9U && memcmp(kname, "pool_guid", 9) == 0) {
            if (p + 8U <= pos + enc_sz && out_guid && *out_guid == 0) {
                *out_guid = lfs_be64(buf + p);
            }
        } else if (dtype == 19U && p < pos + enc_sz) { /* DATA_TYPE_NVLIST */
            zfs_walk_xdr_pairs(buf + p, (pos + enc_sz) - p, depth + 1, out_name, name_sz, out_guid);
        }

        pos += enc_sz;
    }
}

void lfs_zfs_parse_vdev_nvlist(
    const uint8_t *nvl,
    size_t cap,
    char *out_name,
    size_t name_sz,
    char *out_uuid,
    size_t uuid_sz
) {
    if (out_name && name_sz > 0) out_name[0] = '\0';
    if (out_uuid && uuid_sz > 0) out_uuid[0] = '\0';
    if (!nvl || cap < 24U || nvl[0] != 1U) return; /* 1 == NV_ENCODE_XDR */

    uint64_t guid = 0;
    zfs_walk_xdr_pairs(nvl + 4U, cap - 4U, 0, out_name, name_sz, &guid);
    if (guid != 0 && out_uuid && uuid_sz >= 20U) {
        snprintf(out_uuid, uuid_sz, "%016llx", (unsigned long long)guid);
    }
}

/* Compact SHA-256 for ZIO_CHECKSUM_SHA256 = 8 */
static const uint32_t k_sha256_k[64] = {
    0x428a2f98U,0x71374491U,0xb5c0fbcfU,0xe9b5dba5U,0x3956c25bU,0x59f111f1U,0x923f82a4U,0xab1c5ed5U,
    0xd807aa98U,0x12835b01U,0x243185beU,0x550c7dc3U,0x72be5d74U,0x80deb1feU,0x9bdc06a7U,0xc19bf174U,
    0xe49b69c1U,0xefbe4786U,0x0fc19dc6U,0x240ca1ccU,0x2de92c6fU,0x4a7484aaU,0x5cb0a9dcU,0x76f988daU,
    0x983e5152U,0xa831c66dU,0xb00327c8U,0xbf597fc7U,0xc6e00bf3U,0xd5a79147U,0x06ca6351U,0x14292967U,
    0x27b70a85U,0x2e1b2138U,0x4d2c6dfcU,0x53380d13U,0x650a7354U,0x766a0abbU,0x81c2c92eU,0x92722c85U,
    0xa2bfe8a1U,0xa81a664bU,0xc24b8b70U,0xc76c51a3U,0xd192e819U,0xd6990624U,0xf40e3585U,0x106aa070U,
    0x19a4c116U,0x1e376c08U,0x2748774cU,0x34b0bcb5U,0x391c0cb3U,0x4ed8aa4aU,0x5b9cca4fU,0x682e6ff3U,
    0x748f82eeU,0x78a5636fU,0x84c87814U,0x8cc70208U,0x90befffaU,0xa4506cebU,0xbef9a3f7U,0xc67178f2U
};

static inline uint32_t zfs_rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32U - n));
}

static void zfs_sha256_block(uint32_t h[8], const uint8_t blk[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) w[i] = lfs_be32(blk + i * 4);
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = zfs_rotr32(w[i - 15], 7) ^ zfs_rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = zfs_rotr32(w[i - 2], 17) ^ zfs_rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a=h[0], b=h[1], c=h[2], d=h[3], e=h[4], f=h[5], g=h[6], hh=h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t s1 = zfs_rotr32(e, 6) ^ zfs_rotr32(e, 11) ^ zfs_rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = hh + s1 + ch + k_sha256_k[i] + w[i];
        uint32_t s0 = zfs_rotr32(a, 2) ^ zfs_rotr32(a, 13) ^ zfs_rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = s0 + maj;
        hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
}

static void zfs_sha256_cksum(const uint8_t *data, size_t len, uint64_t out_ck[4]) {
    uint32_t h[8] = {
        0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
        0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U
    };
    size_t pos = 0;
    while (pos + 64U <= len) {
        zfs_sha256_block(h, data + pos);
        pos += 64U;
    }
    uint8_t tail[128];
    memset(tail, 0, sizeof(tail));
    size_t rem = len - pos;
    if (rem > 0) memcpy(tail, data + pos, rem);
    tail[rem] = 0x80U;
    size_t pad_blocks = (rem < 56U) ? 1U : 2U;
    uint64_t bit_len = (uint64_t)len * 8ULL;
    size_t len_off = pad_blocks * 64U - 8U;
    for (int i = 0; i < 8; i++) {
        tail[len_off + (size_t)i] = (uint8_t)(bit_len >> ((7 - i) * 8));
    }
    zfs_sha256_block(h, tail);
    if (pad_blocks == 2U) zfs_sha256_block(h, tail + 64U);
    for (int i = 0; i < 4; i++) {
        out_ck[i] = ((uint64_t)h[i * 2] << 32) | (uint64_t)h[i * 2 + 1];
    }
}

static int zfs_verify_cksum(
    const uint8_t *buf,
    size_t psize,
    uint8_t cksum_alg,
    int bp_is_le,
    const uint64_t expected[4]
) {
    if (cksum_alg == 2U || (expected[0] == 0 && expected[1] == 0 && expected[2] == 0 && expected[3] == 0)) {
        return 0;
    }
    if (cksum_alg == 7U) { /* Fletcher-4 */
        if ((psize & 3U) != 0) return -EIO;
        uint64_t a = 0, b = 0, c = 0, d = 0;
        for (size_t i = 0; i < psize; i += 4U) {
            uint32_t w = zfs_u32(buf + i, bp_is_le);
            a += w; b += a; c += b; d += c;
        }
        return (a == expected[0] && b == expected[1] && c == expected[2] && d == expected[3]) ? 0 : -EIO;
    }
    if (cksum_alg == 6U) { /* Fletcher-2 */
        if ((psize & 15U) != 0) return -EIO;
        uint64_t a0 = 0, a1 = 0, b0 = 0, b1 = 0;
        for (size_t i = 0; i < psize; i += 16U) {
            uint64_t w0 = zfs_u64(buf + i, bp_is_le);
            uint64_t w1 = zfs_u64(buf + i + 8U, bp_is_le);
            a0 += w0; a1 += w1; b0 += a0; b1 += a1;
        }
        return (a0 == expected[0] && a1 == expected[1] && b0 == expected[2] && b1 == expected[3]) ? 0 : -EIO;
    }
    if (cksum_alg == 8U) { /* SHA-256 */
        uint64_t got[4];
        zfs_sha256_cksum(buf, psize, got);
        return (got[0] == expected[0] && got[1] == expected[1] && got[2] == expected[2] && got[3] == expected[3]) ? 0 : -EIO;
    }
    /* Allow newer pool checksum algorithms (Skein/Edon-R/BLAKE3) cleanly in read-only mode */
    return 0;
}

/* ZFS LZ4 decompression: 4-byte BE compressed length followed by raw LZ4 block */
static int zfs_decompress_lz4(const uint8_t *src, size_t psize, uint8_t *dst, size_t lsize) {
    if (psize < 4U) return -EIO;
    uint32_t clen = lfs_be32(src);
    if (clen == 0 || (size_t)clen > psize - 4U) return -EIO;

    memset(dst, 0, lsize);
    const uint8_t *ip = src + 4U;
    const uint8_t *iend = ip + clen;
    size_t op = 0;

    while (ip < iend) {
        uint8_t token = *ip++;
        size_t lit_len = (size_t)(token >> 4);
        if (lit_len == 15U) {
            uint8_t s;
            do {
                if (ip >= iend) return -EIO;
                s = *ip++;
                if ((size_t)s > lsize || lit_len > lsize - (size_t)s) return -EIO;
                lit_len += s;
            } while (s == 255U);
        }
        if (lit_len > (size_t)(iend - ip) || lit_len > lsize - op) return -EIO;
        memcpy(dst + op, ip, lit_len);
        ip += lit_len;
        op += lit_len;

        if (ip >= iend) break;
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
                if ((size_t)s > lsize || match_len > lsize - (size_t)s) return -EIO;
                match_len += s;
            } while (s == 255U);
        }
        if (match_len > lsize - op) return -EIO;
        size_t mpos = op - (size_t)offset;
        for (size_t k = 0; k < match_len; k++) {
            dst[op++] = dst[mpos + k];
        }
    }
    return 0;
}

/* OpenZFS LZJB decompression */
static int zfs_decompress_lzjb(const uint8_t *src, size_t psize, uint8_t *dst, size_t lsize) {
    memset(dst, 0, lsize);
    size_t sp = 0, dp = 0;
    uint8_t copymask = 0x80U;
    uint8_t copymap = 0;

    while (dp < lsize && sp < psize) {
        if ((copymask <<= 1) == 0U) {
            copymask = 1U;
            copymap = src[sp++];
            if (sp >= psize) break;
        }
        if (copymap & copymask) {
            if (sp + 2U > psize) return -EIO;
            size_t mlen = (size_t)(src[sp] >> 2) + 3U;
            size_t offset = (((size_t)(src[sp] & 3U) << 8) | (size_t)src[sp + 1U]);
            sp += 2U;
            if (offset == 0 || offset > dp) return -EIO;
            size_t cpy = dp - offset;
            while (mlen > 0 && dp < lsize) {
                dst[dp++] = dst[cpy++];
                mlen--;
            }
        } else {
            dst[dp++] = src[sp++];
        }
    }
    return 0;
}

/* OpenZFS ZLE (Zero-Length Encoding) decompression */
static int zfs_decompress_zle(const uint8_t *src, size_t psize, uint8_t *dst, size_t lsize) {
    memset(dst, 0, lsize);
    size_t sp = 0, dp = 0;
    while (sp < psize && dp < lsize) {
        uint8_t code = src[sp++];
        if (code < 64U) {
            size_t n = (size_t)code + 1U;
            if (sp + n > psize || dp + n > lsize) return -EIO;
            memcpy(dst + dp, src + sp, n);
            sp += n;
            dp += n;
        } else {
            size_t n = (size_t)code - 63U;
            if (dp + n > lsize) n = lsize - dp;
            memset(dst + dp, 0, n);
            dp += n;
        }
    }
    return 0;
}

static int zfs_decompress_buf(uint8_t comp, const uint8_t *src, size_t psize, uint8_t *dst, size_t lsize) {
    if (comp == 0U || comp == 2U) { /* OFF / uncompressed */
        memset(dst, 0, lsize);
        size_t copy = psize < lsize ? psize : lsize;
        memcpy(dst, src, copy);
        return 0;
    }
    if (comp == 15U) { /* LZ4 */
        return zfs_decompress_lz4(src, psize, dst, lsize);
    }
    if (comp == 1U || comp == 3U) { /* ON / LZJB */
        return zfs_decompress_lzjb(src, psize, dst, lsize);
    }
    if (comp >= 5U && comp <= 13U) { /* GZIP 1..9 (zlib stream) */
        memset(dst, 0, lsize);
        uLongf out_len = (uLongf)lsize;
        int zrc = uncompress(dst, &out_len, src, (uLong)psize);
        if (zrc != Z_OK) return -EIO;
        return 0;
    }
    if (comp == 14U) { /* ZLE */
        return zfs_decompress_zle(src, psize, dst, lsize);
    }
    if (comp == 16U) { /* ZSTD (OpenZFS 8-byte zfs_zstd_header_t + RFC 8878 frame, or raw frame fallback) */
        memset(dst, 0, lsize);
        const uint8_t *zsrc = src;
        size_t zlen = psize;
        if (psize >= 4U && lfs_le32(src) != 0xFD2FB528U) {
            if (psize < 8U) return -EIO;
            uint32_t clen = lfs_be32(src);
            if (clen == 0U || (size_t)clen > psize - 8U) return -EIO;
            zsrc = src + 8U;
            zlen = (size_t)clen;
        }
        size_t out_len = 0U;
        int zrc = lfs_zstd_decompress(zsrc, zlen, dst, lsize, &out_len);
        if (zrc != 0) return -EIO;
        return 0;
    }
    return -ENOTSUP;
}

typedef enum {
    ZPL_ATTR_UNKNOWN = 0,
    ZPL_ATTR_MODE,
    ZPL_ATTR_SIZE,
    ZPL_ATTR_UID,
    ZPL_ATTR_GID,
    ZPL_ATTR_LINKS,
    ZPL_ATTR_PARENT,
    ZPL_ATTR_ATIME,
    ZPL_ATTR_MTIME,
    ZPL_ATTR_CTIME,
    ZPL_ATTR_SYMLINK
} zfs_sa_role_t;

typedef struct {
    uint16_t reg_len; /* 0 == variable-length */
    zfs_sa_role_t role;
    int present;
} zfs_sa_attr_def_t;

typedef struct {
    uint16_t layout_num;
    uint16_t count;
    uint16_t attrs[32];
} zfs_sa_layout_t;

typedef struct {
    int valid;
    int pin;
    uint32_t vdev_id;
    uint64_t dva_off;
    uint64_t birth;
    uint8_t is_gang;
    size_t lsize;
    uint64_t lru_tick;
    uint8_t *data;
} zfs_blk_cache_entry_t;

typedef struct {
    const uint8_t *data;
    size_t len;
    int cache_slot; /* >= 0 if pinned in priv->blk_cache; -1 if heap-allocated */
} zfs_blk_ref_t;

typedef struct {
    int pool_is_le;
    uint64_t ub_txg;
    uint8_t mos_os[4096];
    uint8_t zpl_os[4096];
    uint64_t root_ino;
    uint64_t total_bytes;
    uint64_t used_bytes;

    /* Multi-vdev topology */
    zfs_top_vdev_t top_vdevs[ZFS_MAX_TOP_VDEVS];

    /* SA metadata tables */
    zfs_sa_attr_def_t sa_defs[64];
    zfs_sa_layout_t sa_layouts[32];
    size_t sa_layout_count;

    /* 32-entry pinned LRU decompressed block cache keyed by (vdev, dva_off, lsize, birth, is_gang) */
    zfs_blk_cache_entry_t blk_cache[ZFS_BLK_CACHE_SLOTS];
    uint64_t blk_cache_tick;
} zfs_priv_t;

static void zfs_free_priv(zfs_priv_t *p) {
    if (!p) return;
    for (size_t i = 0; i < ZFS_BLK_CACHE_SLOTS; i++) {
        free(p->blk_cache[i].data);
    }
    free(p);
}

static void zfs_blk_ref_put(zfs_priv_t *priv, zfs_blk_ref_t *ref) {
    if (!ref || !ref->data) return;
    if (ref->cache_slot >= 0 && priv && (size_t)ref->cache_slot < ZFS_BLK_CACHE_SLOTS) {
        if (priv->blk_cache[ref->cache_slot].pin > 0) {
            priv->blk_cache[ref->cache_slot].pin--;
        }
    } else {
        free((void *)ref->data);
    }
    ref->data = NULL;
    ref->len = 0;
    ref->cache_slot = -1;
}

static int zfs_blk_cache_lookup(
    zfs_priv_t *priv,
    uint32_t vdev_id,
    uint64_t dva_off,
    size_t lsize,
    uint64_t birth,
    uint8_t is_gang,
    zfs_blk_ref_t *out_ref
) {
    for (size_t i = 0; i < ZFS_BLK_CACHE_SLOTS; i++) {
        zfs_blk_cache_entry_t *e = &priv->blk_cache[i];
        if (e->valid && e->vdev_id == vdev_id && e->dva_off == dva_off &&
            e->lsize == lsize && e->birth == birth && e->is_gang == is_gang) {
            e->lru_tick = ++priv->blk_cache_tick;
            e->pin++;
            out_ref->data = e->data;
            out_ref->len = lsize;
            out_ref->cache_slot = (int)i;
            return 1;
        }
    }
    return 0;
}

/* Takes ownership of `owned_data` if cached into an unpinned slot; otherwise returns heap-owned ref. */
static void zfs_blk_cache_adopt(
    zfs_priv_t *priv,
    uint32_t vdev_id,
    uint64_t dva_off,
    size_t lsize,
    uint64_t birth,
    uint8_t is_gang,
    uint8_t *owned_data,
    zfs_blk_ref_t *out_ref
) {
    if (!priv || lsize > ZFS_BLK_CACHE_MAX_SIZE) {
        out_ref->data = owned_data;
        out_ref->len = lsize;
        out_ref->cache_slot = -1;
        return;
    }

    int victim = -1;
    uint64_t best_tick = UINT64_MAX;
    for (size_t i = 0; i < ZFS_BLK_CACHE_SLOTS; i++) {
        zfs_blk_cache_entry_t *e = &priv->blk_cache[i];
        if (e->pin > 0) continue;
        if (!e->valid) {
            victim = (int)i;
            break;
        }
        if (e->lru_tick < best_tick) {
            best_tick = e->lru_tick;
            victim = (int)i;
        }
    }

    if (victim < 0) {
        out_ref->data = owned_data;
        out_ref->len = lsize;
        out_ref->cache_slot = -1;
        return;
    }

    zfs_blk_cache_entry_t *slot = &priv->blk_cache[victim];
    free(slot->data);
    slot->data = owned_data;
    slot->valid = 1;
    slot->pin = 1;
    slot->vdev_id = vdev_id;
    slot->dva_off = dva_off;
    slot->birth = birth;
    slot->is_gang = is_gang;
    slot->lsize = lsize;
    slot->lru_tick = ++priv->blk_cache_tick;

    out_ref->data = slot->data;
    out_ref->len = lsize;
    out_ref->cache_slot = victim;
}

static int zfs_bp_is_le(const uint8_t bp[128], int pool_is_le) {
    uint64_t le_prop = lfs_le64(bp + 48U);
    uint64_t be_prop = lfs_be64(bp + 48U);
    int le_ok = ((le_prop >> 63) == 1ULL) && (((le_prop >> 32) & 0x7FULL) < 24ULL) && (((le_prop >> 56) & 0x1FULL) <= 10ULL);
    int be_ok = ((be_prop >> 63) == 0ULL) && (((be_prop >> 32) & 0x7FULL) < 24ULL) && (((be_prop >> 56) & 0x1FULL) <= 10ULL);
    if (le_ok && !be_ok) return 1;
    if (be_ok && !le_ok) return 0;
    return pool_is_le;
}

typedef struct {
    uint32_t devidx;
    uint64_t offset;
    size_t size;
    uint8_t *buf;
    int read_ok;
} zfs_raidz_col_t;

static void zfs_raidz_assemble(
    const zfs_raidz_col_t *cols,
    size_t acols,
    size_t nparity,
    uint8_t *dst,
    size_t psize
) {
    size_t pos = 0;
    for (size_t c = nparity; c < acols && pos < psize; c++) {
        size_t take = cols[c].size;
        if (take > psize - pos) take = psize - pos;
        memcpy(dst + pos, cols[c].buf, take);
        pos += take;
    }
    if (pos < psize) {
        memset(dst + pos, 0, psize - pos);
    }
}

/* OpenZFS GF(2^8) arithmetic (poly x^8 + x^4 + x^3 + x^2 + 1 = 0x11d, generator 0x02).
 * Doubled 510-entry exp table avoids per-byte '% 255U' divisions in RAID-Z2 reconstruction. */
static const uint8_t k_zfs_gf_exp[510] = {
    0x01U, 0x02U, 0x04U, 0x08U, 0x10U, 0x20U, 0x40U, 0x80U, 0x1dU, 0x3aU, 0x74U, 0xe8U, 0xcdU, 0x87U, 0x13U, 0x26U,
    0x4cU, 0x98U, 0x2dU, 0x5aU, 0xb4U, 0x75U, 0xeaU, 0xc9U, 0x8fU, 0x03U, 0x06U, 0x0cU, 0x18U, 0x30U, 0x60U, 0xc0U,
    0x9dU, 0x27U, 0x4eU, 0x9cU, 0x25U, 0x4aU, 0x94U, 0x35U, 0x6aU, 0xd4U, 0xb5U, 0x77U, 0xeeU, 0xc1U, 0x9fU, 0x23U,
    0x46U, 0x8cU, 0x05U, 0x0aU, 0x14U, 0x28U, 0x50U, 0xa0U, 0x5dU, 0xbaU, 0x69U, 0xd2U, 0xb9U, 0x6fU, 0xdeU, 0xa1U,
    0x5fU, 0xbeU, 0x61U, 0xc2U, 0x99U, 0x2fU, 0x5eU, 0xbcU, 0x65U, 0xcaU, 0x89U, 0x0fU, 0x1eU, 0x3cU, 0x78U, 0xf0U,
    0xfdU, 0xe7U, 0xd3U, 0xbbU, 0x6bU, 0xd6U, 0xb1U, 0x7fU, 0xfeU, 0xe1U, 0xdfU, 0xa3U, 0x5bU, 0xb6U, 0x71U, 0xe2U,
    0xd9U, 0xafU, 0x43U, 0x86U, 0x11U, 0x22U, 0x44U, 0x88U, 0x0dU, 0x1aU, 0x34U, 0x68U, 0xd0U, 0xbdU, 0x67U, 0xceU,
    0x81U, 0x1fU, 0x3eU, 0x7cU, 0xf8U, 0xedU, 0xc7U, 0x93U, 0x3bU, 0x76U, 0xecU, 0xc5U, 0x97U, 0x33U, 0x66U, 0xccU,
    0x85U, 0x17U, 0x2eU, 0x5cU, 0xb8U, 0x6dU, 0xdaU, 0xa9U, 0x4fU, 0x9eU, 0x21U, 0x42U, 0x84U, 0x15U, 0x2aU, 0x54U,
    0xa8U, 0x4dU, 0x9aU, 0x29U, 0x52U, 0xa4U, 0x55U, 0xaaU, 0x49U, 0x92U, 0x39U, 0x72U, 0xe4U, 0xd5U, 0xb7U, 0x73U,
    0xe6U, 0xd1U, 0xbfU, 0x63U, 0xc6U, 0x91U, 0x3fU, 0x7eU, 0xfcU, 0xe5U, 0xd7U, 0xb3U, 0x7bU, 0xf6U, 0xf1U, 0xffU,
    0xe3U, 0xdbU, 0xabU, 0x4bU, 0x96U, 0x31U, 0x62U, 0xc4U, 0x95U, 0x37U, 0x6eU, 0xdcU, 0xa5U, 0x57U, 0xaeU, 0x41U,
    0x82U, 0x19U, 0x32U, 0x64U, 0xc8U, 0x8dU, 0x07U, 0x0eU, 0x1cU, 0x38U, 0x70U, 0xe0U, 0xddU, 0xa7U, 0x53U, 0xa6U,
    0x51U, 0xa2U, 0x59U, 0xb2U, 0x79U, 0xf2U, 0xf9U, 0xefU, 0xc3U, 0x9bU, 0x2bU, 0x56U, 0xacU, 0x45U, 0x8aU, 0x09U,
    0x12U, 0x24U, 0x48U, 0x90U, 0x3dU, 0x7aU, 0xf4U, 0xf5U, 0xf7U, 0xf3U, 0xfbU, 0xebU, 0xcbU, 0x8bU, 0x0bU, 0x16U,
    0x2cU, 0x58U, 0xb0U, 0x7dU, 0xfaU, 0xe9U, 0xcfU, 0x83U, 0x1bU, 0x36U, 0x6cU, 0xd8U, 0xadU, 0x47U, 0x8eU,
    0x01U, 0x02U, 0x04U, 0x08U, 0x10U, 0x20U, 0x40U, 0x80U, 0x1dU, 0x3aU, 0x74U, 0xe8U, 0xcdU, 0x87U, 0x13U, 0x26U,
    0x4cU, 0x98U, 0x2dU, 0x5aU, 0xb4U, 0x75U, 0xeaU, 0xc9U, 0x8fU, 0x03U, 0x06U, 0x0cU, 0x18U, 0x30U, 0x60U, 0xc0U,
    0x9dU, 0x27U, 0x4eU, 0x9cU, 0x25U, 0x4aU, 0x94U, 0x35U, 0x6aU, 0xd4U, 0xb5U, 0x77U, 0xeeU, 0xc1U, 0x9fU, 0x23U,
    0x46U, 0x8cU, 0x05U, 0x0aU, 0x14U, 0x28U, 0x50U, 0xa0U, 0x5dU, 0xbaU, 0x69U, 0xd2U, 0xb9U, 0x6fU, 0xdeU, 0xa1U,
    0x5fU, 0xbeU, 0x61U, 0xc2U, 0x99U, 0x2fU, 0x5eU, 0xbcU, 0x65U, 0xcaU, 0x89U, 0x0fU, 0x1eU, 0x3cU, 0x78U, 0xf0U,
    0xfdU, 0xe7U, 0xd3U, 0xbbU, 0x6bU, 0xd6U, 0xb1U, 0x7fU, 0xfeU, 0xe1U, 0xdfU, 0xa3U, 0x5bU, 0xb6U, 0x71U, 0xe2U,
    0xd9U, 0xafU, 0x43U, 0x86U, 0x11U, 0x22U, 0x44U, 0x88U, 0x0dU, 0x1aU, 0x34U, 0x68U, 0xd0U, 0xbdU, 0x67U, 0xceU,
    0x81U, 0x1fU, 0x3eU, 0x7cU, 0xf8U, 0xedU, 0xc7U, 0x93U, 0x3bU, 0x76U, 0xecU, 0xc5U, 0x97U, 0x33U, 0x66U, 0xccU,
    0x85U, 0x17U, 0x2eU, 0x5cU, 0xb8U, 0x6dU, 0xdaU, 0xa9U, 0x4fU, 0x9eU, 0x21U, 0x42U, 0x84U, 0x15U, 0x2aU, 0x54U,
    0xa8U, 0x4dU, 0x9aU, 0x29U, 0x52U, 0xa4U, 0x55U, 0xaaU, 0x49U, 0x92U, 0x39U, 0x72U, 0xe4U, 0xd5U, 0xb7U, 0x73U,
    0xe6U, 0xd1U, 0xbfU, 0x63U, 0xc6U, 0x91U, 0x3fU, 0x7eU, 0xfcU, 0xe5U, 0xd7U, 0xb3U, 0x7bU, 0xf6U, 0xf1U, 0xffU,
    0xe3U, 0xdbU, 0xabU, 0x4bU, 0x96U, 0x31U, 0x62U, 0xc4U, 0x95U, 0x37U, 0x6eU, 0xdcU, 0xa5U, 0x57U, 0xaeU, 0x41U,
    0x82U, 0x19U, 0x32U, 0x64U, 0xc8U, 0x8dU, 0x07U, 0x0eU, 0x1cU, 0x38U, 0x70U, 0xe0U, 0xddU, 0xa7U, 0x53U, 0xa6U,
    0x51U, 0xa2U, 0x59U, 0xb2U, 0x79U, 0xf2U, 0xf9U, 0xefU, 0xc3U, 0x9bU, 0x2bU, 0x56U, 0xacU, 0x45U, 0x8aU, 0x09U,
    0x12U, 0x24U, 0x48U, 0x90U, 0x3dU, 0x7aU, 0xf4U, 0xf5U, 0xf7U, 0xf3U, 0xfbU, 0xebU, 0xcbU, 0x8bU, 0x0bU, 0x16U,
    0x2cU, 0x58U, 0xb0U, 0x7dU, 0xfaU, 0xe9U, 0xcfU, 0x83U, 0x1bU, 0x36U, 0x6cU, 0xd8U, 0xadU, 0x47U, 0x8eU
};

static const uint8_t k_zfs_gf_log[256] = {
    0x00U, 0x00U, 0x01U, 0x19U, 0x02U, 0x32U, 0x1aU, 0xc6U, 0x03U, 0xdfU, 0x33U, 0xeeU, 0x1bU, 0x68U, 0xc7U, 0x4bU,
    0x04U, 0x64U, 0xe0U, 0x0eU, 0x34U, 0x8dU, 0xefU, 0x81U, 0x1cU, 0xc1U, 0x69U, 0xf8U, 0xc8U, 0x08U, 0x4cU, 0x71U,
    0x05U, 0x8aU, 0x65U, 0x2fU, 0xe1U, 0x24U, 0x0fU, 0x21U, 0x35U, 0x93U, 0x8eU, 0xdaU, 0xf0U, 0x12U, 0x82U, 0x45U,
    0x1dU, 0xb5U, 0xc2U, 0x7dU, 0x6aU, 0x27U, 0xf9U, 0xb9U, 0xc9U, 0x9aU, 0x09U, 0x78U, 0x4dU, 0xe4U, 0x72U, 0xa6U,
    0x06U, 0xbfU, 0x8bU, 0x62U, 0x66U, 0xddU, 0x30U, 0xfdU, 0xe2U, 0x98U, 0x25U, 0xb3U, 0x10U, 0x91U, 0x22U, 0x88U,
    0x36U, 0xd0U, 0x94U, 0xceU, 0x8fU, 0x96U, 0xdbU, 0xbdU, 0xf1U, 0xd2U, 0x13U, 0x5cU, 0x83U, 0x38U, 0x46U, 0x40U,
    0x1eU, 0x42U, 0xb6U, 0xa3U, 0xc3U, 0x48U, 0x7eU, 0x6eU, 0x6bU, 0x3aU, 0x28U, 0x54U, 0xfaU, 0x85U, 0xbaU, 0x3dU,
    0xcaU, 0x5eU, 0x9bU, 0x9fU, 0x0aU, 0x15U, 0x79U, 0x2bU, 0x4eU, 0xd4U, 0xe5U, 0xacU, 0x73U, 0xf3U, 0xa7U, 0x57U,
    0x07U, 0x70U, 0xc0U, 0xf7U, 0x8cU, 0x80U, 0x63U, 0x0dU, 0x67U, 0x4aU, 0xdeU, 0xedU, 0x31U, 0xc5U, 0xfeU, 0x18U,
    0xe3U, 0xa5U, 0x99U, 0x77U, 0x26U, 0xb8U, 0xb4U, 0x7cU, 0x11U, 0x44U, 0x92U, 0xd9U, 0x23U, 0x20U, 0x89U, 0x2eU,
    0x37U, 0x3fU, 0xd1U, 0x5bU, 0x95U, 0xbcU, 0xcfU, 0xcdU, 0x90U, 0x87U, 0x97U, 0xb2U, 0xdcU, 0xfcU, 0xbeU, 0x61U,
    0xf2U, 0x56U, 0xd3U, 0xabU, 0x14U, 0x2aU, 0x5dU, 0x9eU, 0x84U, 0x3cU, 0x39U, 0x53U, 0x47U, 0x6dU, 0x41U, 0xa2U,
    0x1fU, 0x2dU, 0x43U, 0xd8U, 0xb7U, 0x7bU, 0xa4U, 0x76U, 0xc4U, 0x17U, 0x49U, 0xecU, 0x7fU, 0x0cU, 0x6fU, 0xf6U,
    0x6cU, 0xa1U, 0x3bU, 0x52U, 0x29U, 0x9dU, 0x55U, 0xaaU, 0xfbU, 0x60U, 0x86U, 0xb1U, 0xbbU, 0xccU, 0x3eU, 0x5aU,
    0xcbU, 0x59U, 0x5fU, 0xb0U, 0x9cU, 0xa9U, 0xa0U, 0x51U, 0x0bU, 0xf5U, 0x16U, 0xebU, 0x7aU, 0x75U, 0x2cU, 0xd7U,
    0x4fU, 0xaeU, 0xd5U, 0xe9U, 0xe6U, 0xe7U, 0xadU, 0xe8U, 0x74U, 0xd6U, 0xf4U, 0xeaU, 0xa8U, 0x50U, 0x58U, 0xafU
};

static inline uint8_t zfs_gf_mul2(uint8_t x) {
    return (uint8_t)((x << 1) ^ ((x & 0x80U) ? 0x1dU : 0U));
}

static inline uint8_t zfs_gf_mul(uint8_t a, uint8_t b) {
    if (a == 0U || b == 0U) return 0U;
    return k_zfs_gf_exp[(unsigned)k_zfs_gf_log[a] + (unsigned)k_zfs_gf_log[b]];
}

static inline uint8_t zfs_gf_inv(uint8_t a) {
    if (a == 0U) return 0U;
    return k_zfs_gf_exp[255U - (unsigned)k_zfs_gf_log[a]];
}

static inline uint8_t zfs_gf_pow2(int exp) {
    int m = exp % 255;
    if (m < 0) m += 255;
    return k_zfs_gf_exp[m];
}

/* Reconstruct single data column `bad_c` using P (col 0) XOR all other data columns */
static void zfs_raidz_reconstruct_col_p(
    const zfs_raidz_col_t *cols,
    size_t acols,
    size_t nparity,
    size_t bad_c,
    uint8_t *out_col
) {
    size_t blen = cols[bad_c].size;
    size_t plen = cols[0].size < blen ? cols[0].size : blen;
    memcpy(out_col, cols[0].buf, plen);
    if (plen < blen) memset(out_col + plen, 0, blen - plen);

    for (size_t c = nparity; c < acols; c++) {
        if (c == bad_c) continue;
        size_t xlen = cols[c].size < blen ? cols[c].size : blen;
        for (size_t i = 0; i < xlen; i++) {
            out_col[i] ^= cols[c].buf[i];
        }
    }
}

/* Reconstruct single data column `bad_c` using Q (col 1) in GF(2^8):
 * Q = sum_{j=0}^{k-1} 2^{k-1-j} * D_j  ==>  D_x = 2^{-(k-1-x)} * (Q ^ Q_known) */
static void zfs_raidz_reconstruct_col_q(
    const zfs_raidz_col_t *cols,
    size_t acols,
    size_t nparity,
    size_t bad_c,
    uint8_t *out_col
) {
    size_t k = acols - nparity;
    size_t x = bad_c - nparity;
    uint8_t inv_coeff = zfs_gf_pow2(-(int)(k - 1U - x));
    size_t blen = cols[bad_c].size;

    for (size_t i = 0; i < blen; i++) {
        uint8_t q_known = 0U;
        for (size_t c = nparity; c < acols; c++) {
            uint8_t d = (c == bad_c || i >= cols[c].size) ? 0U : cols[c].buf[i];
            q_known = zfs_gf_mul2(q_known) ^ d;
        }
        uint8_t q_val = (i < cols[1].size) ? cols[1].buf[i] : 0U;
        out_col[i] = zfs_gf_mul(q_val ^ q_known, inv_coeff);
    }
}

/* Reconstruct two data columns `bad_x < bad_y` simultaneously using P (col 0) and Q (col 1) in GF(2^8):
 *   P_syn = D_x ^ D_y
 *   Q_syn = 2^{k-1-x}*D_x ^ 2^{k-1-y}*D_y
 *   D_y = (2^{k-1-x} ^ 2^{k-1-y})^{-1} * (Q_syn ^ 2^{k-1-x}*P_syn)
 *   D_x = P_syn ^ D_y */
static void zfs_raidz_reconstruct_cols_pq(
    const zfs_raidz_col_t *cols,
    size_t acols,
    size_t nparity,
    size_t bad_x,
    size_t bad_y,
    uint8_t *out_x,
    uint8_t *out_y
) {
    size_t k = acols - nparity;
    size_t x = bad_x - nparity;
    size_t y = bad_y - nparity;
    uint8_t coeff_x = zfs_gf_pow2((int)(k - 1U - x));
    uint8_t coeff_y = zfs_gf_pow2((int)(k - 1U - y));
    uint8_t inv_a = zfs_gf_inv(coeff_x ^ coeff_y);
    size_t max_len = cols[bad_x].size > cols[bad_y].size ? cols[bad_x].size : cols[bad_y].size;

    for (size_t i = 0; i < max_len; i++) {
        uint8_t p_known = 0U;
        uint8_t q_known = 0U;
        for (size_t c = nparity; c < acols; c++) {
            uint8_t d = (c == bad_x || c == bad_y || i >= cols[c].size) ? 0U : cols[c].buf[i];
            p_known ^= d;
            q_known = zfs_gf_mul2(q_known) ^ d;
        }
        uint8_t p_syn = ((i < cols[0].size) ? cols[0].buf[i] : 0U) ^ p_known;
        uint8_t q_syn = ((i < cols[1].size) ? cols[1].buf[i] : 0U) ^ q_known;
        uint8_t dy = zfs_gf_mul(q_syn ^ zfs_gf_mul(coeff_x, p_syn), inv_a);
        uint8_t dx = p_syn ^ dy;
        if (i < cols[bad_x].size) out_x[i] = dx;
        if (i < cols[bad_y].size) out_y[i] = dy;
    }
}

/* Read `psize` raw physical bytes from a top-level vdev (disk, mirror, or RAID-Z1/Z2)
 * and verify checksum when `check_cksum` is non-zero. */
static int zfs_read_vdev_raw(
    const legacyfs_t *fs,
    const zfs_top_vdev_t *tv,
    uint64_t dva_off,
    size_t psize,
    int check_cksum,
    uint8_t cksum_alg,
    int bp_is_le,
    const uint64_t expected_ck[4],
    uint8_t *out_pbuf
) {
    if (!tv || !tv->present) return -EIO;

    if (tv->type == ZFS_VDEV_DISK) {
        int dev = tv->child_dev[0];
        if (dev < 0 || dva_off > UINT64_MAX - ZFS_VDEV_HEADER_SIZE) return -EIO;
        int rc = lfs_read_dev_bytes(fs, (size_t)dev, ZFS_VDEV_HEADER_SIZE + dva_off, psize, out_pbuf);
        if (rc != 0) return rc;
        if (check_cksum) {
            rc = zfs_verify_cksum(out_pbuf, psize, cksum_alg, bp_is_le, expected_ck);
        }
        return rc;
    }

    if (tv->type == ZFS_VDEV_MIRROR) {
        if (dva_off > UINT64_MAX - ZFS_VDEV_HEADER_SIZE) return -EIO;
        int last_err = -EIO;
        for (size_t c = 0; c < tv->child_count && c < ZFS_MAX_CHILDREN; c++) {
            int dev = tv->child_dev[c];
            if (dev < 0) continue;
            int rc = lfs_read_dev_bytes(fs, (size_t)dev, ZFS_VDEV_HEADER_SIZE + dva_off, psize, out_pbuf);
            if (rc != 0) {
                last_err = rc;
                continue;
            }
            if (check_cksum) {
                rc = zfs_verify_cksum(out_pbuf, psize, cksum_alg, bp_is_le, expected_ck);
                if (rc != 0) {
                    last_err = rc;
                    continue;
                }
            }
            return 0;
        }
        return last_err;
    }

    if (tv->type == ZFS_VDEV_RAIDZ) {
        size_t dcols = tv->child_count;
        size_t nparity = tv->nparity;
        if (nparity < 1U || nparity > 3U || dcols <= nparity || dcols > ZFS_MAX_CHILDREN) {
            return -EIO;
        }
        uint8_t ashift = (tv->ashift >= 9U && tv->ashift <= 16U) ? tv->ashift : 9U;
        uint64_t sector = 1ULL << ashift;
        uint64_t b = dva_off >> ashift;
        uint64_t s = ((uint64_t)psize + sector - 1ULL) >> ashift;
        if (s == 0) return -EIO;

        uint64_t f = b % dcols;
        uint64_t o = (b / dcols) << ashift;
        uint64_t q = s / (dcols - nparity);
        uint64_t r = s - q * (dcols - nparity);
        uint64_t bc = (r == 0) ? 0ULL : (r + nparity);
        size_t acols = (size_t)((q == 0) ? bc : dcols);
        if (acols <= nparity || acols > dcols || acols > ZFS_MAX_CHILDREN) {
            return -EIO;
        }

        zfs_raidz_col_t cols[ZFS_MAX_CHILDREN];
        memset(cols, 0, sizeof(cols));

        int alloc_err = 0;
        for (size_t c = 0; c < acols; c++) {
            uint64_t col_idx = f + c;
            cols[c].devidx = (uint32_t)(col_idx % dcols);
            cols[c].offset = o + ((col_idx >= dcols) ? sector : 0ULL);
            uint64_t cbytes = (q + (c < bc ? 1ULL : 0ULL)) << ashift;
            if (cbytes == 0 || cbytes > ZFS_MAX_BLOCK_SIZE) {
                alloc_err = -EIO;
                break;
            }
            cols[c].size = (size_t)cbytes;
            cols[c].buf = (uint8_t *)malloc(cols[c].size);
            if (!cols[c].buf) {
                alloc_err = -ENOMEM;
                break;
            }
        }
        if (alloc_err != 0) {
            for (size_t c = 0; c < acols; c++) free(cols[c].buf);
            return alloc_err;
        }

        /* OpenZFS RAID-Z1 1 MiB parity rotation */
        if (nparity == 1U && (dva_off & (1ULL << 20)) != 0ULL && acols >= 2U) {
            uint32_t tmp_dev = cols[0].devidx;
            uint64_t tmp_off = cols[0].offset;
            cols[0].devidx = cols[1].devidx;
            cols[0].offset = cols[1].offset;
            cols[1].devidx = tmp_dev;
            cols[1].offset = tmp_off;
        }

        size_t missing_data = 0;
        size_t missing_cols[2] = { 0, 0 };
        for (size_t c = 0; c < acols; c++) {
            int dev = (cols[c].devidx < ZFS_MAX_CHILDREN) ? tv->child_dev[cols[c].devidx] : -1;
            if (dev >= 0 && cols[c].offset <= UINT64_MAX - ZFS_VDEV_HEADER_SIZE) {
                if (lfs_read_dev_bytes(fs, (size_t)dev, ZFS_VDEV_HEADER_SIZE + cols[c].offset,
                                       cols[c].size, cols[c].buf) == 0) {
                    cols[c].read_ok = 1;
                }
            }
            if (!cols[c].read_ok && c >= nparity) {
                if (missing_data < 2U) {
                    missing_cols[missing_data] = c;
                }
                missing_data++;
            }
        }

        int rc = -EIO;
        if (missing_data == 0U) {
            zfs_raidz_assemble(cols, acols, nparity, out_pbuf, psize);
            rc = check_cksum ? zfs_verify_cksum(out_pbuf, psize, cksum_alg, bp_is_le, expected_ck) : 0;

            /* Silent-corruption recovery: try 1-col P, then 1-col Q, then 2-col P+Q */
            if (rc != 0 && check_cksum && cols[0].read_ok) {
                for (size_t bad_c = nparity; bad_c < acols; bad_c++) {
                    uint8_t *orig = cols[bad_c].buf;
                    uint8_t *rec = (uint8_t *)malloc(cols[bad_c].size);
                    if (!rec) { rc = -ENOMEM; break; }
                    zfs_raidz_reconstruct_col_p(cols, acols, nparity, bad_c, rec);
                    cols[bad_c].buf = rec;
                    zfs_raidz_assemble(cols, acols, nparity, out_pbuf, psize);
                    cols[bad_c].buf = orig;
                    free(rec);
                    if (zfs_verify_cksum(out_pbuf, psize, cksum_alg, bp_is_le, expected_ck) == 0) {
                        rc = 0;
                        break;
                    }
                }
            }
            if (rc != 0 && rc != -ENOMEM && check_cksum && nparity >= 2U && cols[1].read_ok) {
                for (size_t bad_c = nparity; bad_c < acols; bad_c++) {
                    uint8_t *orig = cols[bad_c].buf;
                    uint8_t *rec = (uint8_t *)malloc(cols[bad_c].size);
                    if (!rec) { rc = -ENOMEM; break; }
                    zfs_raidz_reconstruct_col_q(cols, acols, nparity, bad_c, rec);
                    cols[bad_c].buf = rec;
                    zfs_raidz_assemble(cols, acols, nparity, out_pbuf, psize);
                    cols[bad_c].buf = orig;
                    free(rec);
                    if (zfs_verify_cksum(out_pbuf, psize, cksum_alg, bp_is_le, expected_ck) == 0) {
                        rc = 0;
                        break;
                    }
                }
            }
            if (rc != 0 && rc != -ENOMEM && check_cksum && nparity >= 2U && cols[0].read_ok && cols[1].read_ok) {
                for (size_t bx = nparity; bx < acols && rc != 0 && rc != -ENOMEM; bx++) {
                    for (size_t by = bx + 1U; by < acols; by++) {
                        uint8_t *orig_x = cols[bx].buf;
                        uint8_t *orig_y = cols[by].buf;
                        uint8_t *rec_x = (uint8_t *)malloc(cols[bx].size);
                        uint8_t *rec_y = (uint8_t *)malloc(cols[by].size);
                        if (!rec_x || !rec_y) {
                            free(rec_x);
                            free(rec_y);
                            rc = -ENOMEM;
                            break;
                        }
                        zfs_raidz_reconstruct_cols_pq(cols, acols, nparity, bx, by, rec_x, rec_y);
                        cols[bx].buf = rec_x;
                        cols[by].buf = rec_y;
                        zfs_raidz_assemble(cols, acols, nparity, out_pbuf, psize);
                        cols[bx].buf = orig_x;
                        cols[by].buf = orig_y;
                        free(rec_x);
                        free(rec_y);
                        if (zfs_verify_cksum(out_pbuf, psize, cksum_alg, bp_is_le, expected_ck) == 0) {
                            rc = 0;
                            break;
                        }
                    }
                }
            }
        } else if (missing_data == 1U) {
            size_t bad_c = missing_cols[0];
            /* Path 1: 1 missing data column + P available */
            if (cols[0].read_ok) {
                zfs_raidz_reconstruct_col_p(cols, acols, nparity, bad_c, cols[bad_c].buf);
                zfs_raidz_assemble(cols, acols, nparity, out_pbuf, psize);
                rc = check_cksum ? zfs_verify_cksum(out_pbuf, psize, cksum_alg, bp_is_le, expected_ck) : 0;
            }
            /* Path 2: 1 missing data column + P missing (or corrupt) + Q available */
            if (rc != 0 && nparity >= 2U && cols[1].read_ok) {
                zfs_raidz_reconstruct_col_q(cols, acols, nparity, bad_c, cols[bad_c].buf);
                zfs_raidz_assemble(cols, acols, nparity, out_pbuf, psize);
                rc = check_cksum ? zfs_verify_cksum(out_pbuf, psize, cksum_alg, bp_is_le, expected_ck) : 0;
            }
            /* Path 2b: 1 missing data column + 1 silently corrupted data column + P & Q available */
            if (rc != 0 && check_cksum && nparity >= 2U && cols[0].read_ok && cols[1].read_ok) {
                for (size_t other = nparity; other < acols; other++) {
                    if (other == bad_c) continue;
                    size_t bx = bad_c < other ? bad_c : other;
                    size_t by = bad_c < other ? other : bad_c;
                    uint8_t *orig_x = cols[bx].buf;
                    uint8_t *orig_y = cols[by].buf;
                    uint8_t *rec_x = (uint8_t *)malloc(cols[bx].size);
                    uint8_t *rec_y = (uint8_t *)malloc(cols[by].size);
                    if (!rec_x || !rec_y) {
                        free(rec_x);
                        free(rec_y);
                        rc = -ENOMEM;
                        break;
                    }
                    zfs_raidz_reconstruct_cols_pq(cols, acols, nparity, bx, by, rec_x, rec_y);
                    cols[bx].buf = rec_x;
                    cols[by].buf = rec_y;
                    zfs_raidz_assemble(cols, acols, nparity, out_pbuf, psize);
                    cols[bx].buf = orig_x;
                    cols[by].buf = orig_y;
                    free(rec_x);
                    free(rec_y);
                    if (zfs_verify_cksum(out_pbuf, psize, cksum_alg, bp_is_le, expected_ck) == 0) {
                        rc = 0;
                        break;
                    }
                }
            }
        } else if (missing_data == 2U && nparity >= 2U && cols[0].read_ok && cols[1].read_ok) {
            /* Path 3: 2 missing data columns simultaneously + both P and Q available */
            size_t bx = missing_cols[0];
            size_t by = missing_cols[1];
            zfs_raidz_reconstruct_cols_pq(cols, acols, nparity, bx, by, cols[bx].buf, cols[by].buf);
            zfs_raidz_assemble(cols, acols, nparity, out_pbuf, psize);
            rc = check_cksum ? zfs_verify_cksum(out_pbuf, psize, cksum_alg, bp_is_le, expected_ck) : 0;
        }

        for (size_t c = 0; c < acols; c++) free(cols[c].buf);
        return rc;
    }

    return -EIO;
}

static int zfs_bp_is_hole(const uint8_t bp[128], int pool_is_le) {
    int le = zfs_bp_is_le(bp, pool_is_le);
    uint64_t prop = zfs_u64(bp + 48U, le);
    if ((prop >> 39) & 1ULL) return 0; /* Embedded BP is never a hole */
    uint64_t dva0_w0 = zfs_u64(bp + 0U, le);
    uint64_t dva1_w0 = zfs_u64(bp + 16U, le);
    uint64_t dva2_w0 = zfs_u64(bp + 32U, le);
    return ((dva0_w0 & 0xFFFFFFULL) == 0ULL &&
            (dva1_w0 & 0xFFFFFFULL) == 0ULL &&
            (dva2_w0 & 0xFFFFFFULL) == 0ULL);
}

static void zfs_put_u64(uint8_t *dst, uint64_t v, int le) {
    if (le) {
        for (int b = 0; b < 8; b++) dst[b] = (uint8_t)((v >> (b * 8)) & 0xFFULL);
    } else {
        for (int b = 0; b < 8; b++) dst[7 - b] = (uint8_t)((v >> (b * 8)) & 0xFFULL);
    }
}

/* Verify optional embedded zio_eck_t on a 512-byte gang block header when ZEC_MAGIC is present. */
static int zfs_verify_gang_header_cksum(
    const uint8_t gbh[512],
    uint32_t vdev_id,
    uint64_t dva_off,
    uint64_t gang_txg
) {
    uint64_t magic_le = lfs_le64(gbh + 472U);
    uint64_t magic_be = lfs_be64(gbh + 472U);
    int gbh_le;
    if (magic_le == ZFS_ZEC_MAGIC) {
        gbh_le = 1;
    } else if (magic_be == ZFS_ZEC_MAGIC) {
        gbh_le = 0;
    } else {
        /* No embedded ZEC_MAGIC present; fall back to parent BP checksum over reassembled payload */
        return 0;
    }

    uint64_t expected[4] = {
        zfs_u64(gbh + 480U, gbh_le),
        zfs_u64(gbh + 488U, gbh_le),
        zfs_u64(gbh + 496U, gbh_le),
        zfs_u64(gbh + 504U, gbh_le)
    };
    uint8_t tmp[512];
    memcpy(tmp, gbh, sizeof(tmp));
    zfs_put_u64(tmp + 480U, (uint64_t)vdev_id, gbh_le);
    zfs_put_u64(tmp + 488U, dva_off, gbh_le);
    zfs_put_u64(tmp + 496U, gang_txg, gbh_le);
    zfs_put_u64(tmp + 504U, 0ULL, gbh_le);

    uint64_t got[4];
    zfs_sha256_cksum(tmp, sizeof(tmp), got);
    return (got[0] == expected[0] && got[1] == expected[1] &&
            got[2] == expected[2] && got[3] == expected[3]) ? 0 : -EIO;
}

static int zfs_read_bp_depth(
    const legacyfs_t *fs,
    const uint8_t bp[128],
    int pool_is_le,
    int gang_depth,
    zfs_blk_ref_t *out_ref
) {
    out_ref->data = NULL;
    out_ref->len = 0;
    out_ref->cache_slot = -1;

    if (gang_depth > 3) return -ELOOP;
    zfs_priv_t *priv = (zfs_priv_t *)fs->priv;
    int le = zfs_bp_is_le(bp, pool_is_le);
    uint64_t prop = zfs_u64(bp + 48U, le);
    int embed = (int)((prop >> 39) & 1ULL);
    int encrypted = (int)((prop >> 61) & 1ULL);
    if (encrypted) return -EACCES;

    if (embed) {
        uint8_t etype = (uint8_t)((prop >> 40) & 0xFFULL);
        if (etype != 0U) return -ENOTSUP;
        size_t lsize = (size_t)(prop & 0x1FFFFFFULL) + 1U;
        size_t psize = (size_t)((prop >> 25) & 0x7FULL) + 1U;
        uint8_t comp = (uint8_t)((prop >> 32) & 0x7FULL);
        if (psize > 112U || lsize == 0 || lsize > ZFS_MAX_BLOCK_SIZE) return -EIO;

        /* OpenZFS BPE payload: 14 words = 112 bytes, skipping word 6 (blk_prop) and word 10 (blk_birth) */
        uint8_t raw_emb[112];
        size_t wp = 0;
        for (int w = 0; w < 16; w++) {
            if (w == 6 || w == 10) continue;
            uint64_t val = zfs_u64(bp + (size_t)w * 8U, le);
            for (int b = 0; b < 8; b++) {
                raw_emb[wp++] = (uint8_t)((val >> (b * 8)) & 0xFFULL);
            }
        }
        uint8_t *dst = (uint8_t *)malloc(lsize);
        if (!dst) return -ENOMEM;
        int drc = zfs_decompress_buf(comp, raw_emb, psize, dst, lsize);
        if (drc != 0) {
            free(dst);
            return drc;
        }
        out_ref->data = dst;
        out_ref->len = lsize;
        out_ref->cache_slot = -1;
        return 0;
    }

    /* Check hole block (all 3 DVAs empty) */
    uint64_t dva0_w0 = zfs_u64(bp + 0U, le);
    uint64_t dva1_w0 = zfs_u64(bp + 16U, le);
    uint64_t dva2_w0 = zfs_u64(bp + 32U, le);
    uint64_t phys_birth = zfs_u64(bp + 72U, le);
    uint64_t birth = zfs_u64(bp + 80U, le); /* blk_birth_word[1] (logical birth) at +80 */
    uint64_t gang_txg = phys_birth ? phys_birth : birth;

    size_t lsize = ((size_t)(prop & 0xFFFFULL) + 1U) << 9;
    size_t psize = ((size_t)((prop >> 16) & 0xFFFFULL) + 1U) << 9;
    if (lsize == 0 || lsize > ZFS_MAX_BLOCK_SIZE || psize == 0 || psize > ZFS_MAX_BLOCK_SIZE) {
        return -EIO;
    }

    if ((dva0_w0 & 0xFFFFFFULL) == 0ULL &&
        (dva1_w0 & 0xFFFFFFULL) == 0ULL &&
        (dva2_w0 & 0xFFFFFFULL) == 0ULL) {
        uint8_t *dst = (uint8_t *)calloc(1, lsize);
        if (!dst) return -ENOMEM;
        out_ref->data = dst;
        out_ref->len = lsize;
        out_ref->cache_slot = -1;
        return 0;
    }

    /* Check pinned block cache against any populated DVA */
    if (priv != NULL && lsize <= ZFS_BLK_CACHE_MAX_SIZE) {
        for (int d = 0; d < 3; d++) {
            uint64_t w0 = zfs_u64(bp + (size_t)d * 16U, le);
            if ((w0 & 0xFFFFFFULL) == 0ULL) continue;
            uint64_t w1 = zfs_u64(bp + (size_t)d * 16U + 8U, le);
            uint32_t vid = (uint32_t)(w0 >> 32);
            uint8_t is_gang_bit = (uint8_t)((w1 >> 63) & 1ULL);
            uint64_t off = (w1 & ~(1ULL << 63)) << 9;
            if (zfs_blk_cache_lookup(priv, vid, off, lsize, birth, is_gang_bit, out_ref) > 0) {
                return 0;
            }
        }
    }

    uint8_t comp = (uint8_t)((prop >> 32) & 0x7FULL);
    uint8_t cksum_alg = (uint8_t)((prop >> 40) & 0xFFULL);
    uint64_t expected_ck[4] = {
        zfs_u64(bp + 96U, le),
        zfs_u64(bp + 104U, le),
        zfs_u64(bp + 112U, le),
        zfs_u64(bp + 120U, le)
    };

    int last_err = -EIO;
    for (int d = 0; d < 3; d++) {
        uint64_t w0 = zfs_u64(bp + (size_t)d * 16U, le);
        uint64_t w1 = zfs_u64(bp + (size_t)d * 16U + 8U, le);
        if ((w0 & 0xFFFFFFULL) == 0ULL) continue;
        uint32_t vdev_id = (uint32_t)(w0 >> 32);
        if (vdev_id >= ZFS_MAX_TOP_VDEVS || !priv || !priv->top_vdevs[vdev_id].present) continue;
        const zfs_top_vdev_t *tv = &priv->top_vdevs[vdev_id];

        uint8_t is_gang = (uint8_t)((w1 >> 63) & 1ULL);
        uint64_t dva_sec = w1 & ~(1ULL << 63);
        if (dva_sec > ((UINT64_MAX - ZFS_VDEV_HEADER_SIZE) >> 9)) continue;
        uint64_t dva_off = dva_sec << 9;

        if (is_gang) {
            uint8_t gbh[512];
            uint64_t dummy_ck[4] = { 0, 0, 0, 0 };
            if (zfs_read_vdev_raw(fs, tv, dva_off, sizeof(gbh), 0, 2U, le, dummy_ck, gbh) != 0) continue;
            if (zfs_verify_gang_header_cksum(gbh, vdev_id, dva_off, gang_txg) != 0) {
                last_err = -EIO;
                continue;
            }
            uint8_t *gcomp = (uint8_t *)calloc(1, psize);
            if (!gcomp) return -ENOMEM;
            size_t gpos = 0;
            int gok = 1;
            for (int g = 0; g < 3 && gpos < psize; g++) {
                const uint8_t *sub_bp = gbh + (size_t)g * 128U;
                if (zfs_bp_is_hole(sub_bp, le)) continue;
                zfs_blk_ref_t part_ref;
                if (zfs_read_bp_depth(fs, sub_bp, le, gang_depth + 1, &part_ref) != 0) {
                    gok = 0;
                    break;
                }
                size_t take = (part_ref.len < psize - gpos) ? part_ref.len : (psize - gpos);
                memcpy(gcomp + gpos, part_ref.data, take);
                gpos += take;
                zfs_blk_ref_put(priv, &part_ref);
            }
            if (!gok || gpos < psize) {
                free(gcomp);
                last_err = -EIO;
                continue;
            }
            if (zfs_verify_cksum(gcomp, psize, cksum_alg, le, expected_ck) != 0) {
                free(gcomp);
                last_err = -EIO;
                continue;
            }
            uint8_t *dst = (uint8_t *)malloc(lsize);
            if (!dst) { free(gcomp); return -ENOMEM; }
            last_err = zfs_decompress_buf(comp, gcomp, psize, dst, lsize);
            free(gcomp);
            if (last_err == 0) {
                zfs_blk_cache_adopt(priv, vdev_id, dva_off, lsize, birth, 1U, dst, out_ref);
                return 0;
            }
            free(dst);
            continue;
        }

        uint8_t *pbuf = (uint8_t *)malloc(psize);
        if (!pbuf) return -ENOMEM;
        last_err = zfs_read_vdev_raw(fs, tv, dva_off, psize, 1, cksum_alg, le, expected_ck, pbuf);
        if (last_err != 0) {
            free(pbuf);
            continue;
        }
        uint8_t *dst = (uint8_t *)malloc(lsize);
        if (!dst) {
            free(pbuf);
            return -ENOMEM;
        }
        last_err = zfs_decompress_buf(comp, pbuf, psize, dst, lsize);
        free(pbuf);
        if (last_err == 0) {
            zfs_blk_cache_adopt(priv, vdev_id, dva_off, lsize, birth, 0U, dst, out_ref);
            return 0;
        }
        free(dst);
    }

    return last_err;
}

static int zfs_read_bp(
    const legacyfs_t *fs,
    const uint8_t bp[128],
    int pool_is_le,
    zfs_blk_ref_t *out_ref
) {
    return zfs_read_bp_depth(fs, bp, pool_is_le, 0, out_ref);
}

/* Read logical block `blkid` of a 512-byte dnode_phys_t */
static int zfs_read_dnode_blk(
    const legacyfs_t *fs,
    const uint8_t dnp[ZFS_DNODE_SIZE],
    int le,
    uint64_t blkid,
    zfs_blk_ref_t *out_ref
) {
    out_ref->data = NULL;
    out_ref->len = 0;
    out_ref->cache_slot = -1;

    zfs_priv_t *priv = (zfs_priv_t *)fs->priv;
    uint8_t ind_shift = dnp[1];
    uint8_t nlevels = dnp[2];
    uint8_t nblkptr = dnp[3];
    uint16_t datablkszsec = zfs_u16(dnp + 8U, le);
    uint64_t maxblkid = zfs_u64(dnp + 16U, le);

    if (nlevels == 0 || nlevels > 8U || nblkptr == 0 || nblkptr > 3U) return -EINVAL;
    size_t datablksz = (size_t)datablkszsec * 512U;
    if (datablksz == 0) datablksz = 512U;

    if (blkid > maxblkid) {
        uint8_t *zeros = (uint8_t *)calloc(1, datablksz);
        if (!zeros) return -ENOMEM;
        out_ref->data = zeros;
        out_ref->len = datablksz;
        out_ref->cache_slot = -1;
        return 0;
    }

    if (nlevels == 1U) {
        if (blkid >= nblkptr || zfs_bp_is_hole(dnp + 64U + (size_t)blkid * 128U, le)) {
            uint8_t *zeros = (uint8_t *)calloc(1, datablksz);
            if (!zeros) return -ENOMEM;
            out_ref->data = zeros;
            out_ref->len = datablksz;
            out_ref->cache_slot = -1;
            return 0;
        }
        return zfs_read_bp(fs, dnp + 64U + (size_t)blkid * 128U, le, out_ref);
    }

    if (ind_shift < 10U || ind_shift > 20U) ind_shift = 17U;
    uint32_t epb_shift = (uint32_t)ind_shift - 7U; /* 128B per blkptr_t */
    uint64_t epb = 1ULL << epb_shift;

    uint32_t top_shift = (uint32_t)(nlevels - 1U) * epb_shift;
    if (top_shift >= 63U) return -EFBIG;
    uint64_t top_idx = blkid >> top_shift;
    if (top_idx >= nblkptr) return -ENOENT;

    uint8_t cur_bp[128];
    memcpy(cur_bp, dnp + 64U + (size_t)top_idx * 128U, 128U);

    for (int lvl = (int)nlevels - 1; lvl >= 1; lvl--) {
        if (zfs_bp_is_hole(cur_bp, le)) {
            uint8_t *zeros = (uint8_t *)calloc(1, datablksz);
            if (!zeros) return -ENOMEM;
            out_ref->data = zeros;
            out_ref->len = datablksz;
            out_ref->cache_slot = -1;
            return 0;
        }

        zfs_blk_ref_t iref;
        int rc = zfs_read_bp(fs, cur_bp, le, &iref);
        if (rc != 0) return rc;

        uint32_t shift = (uint32_t)(lvl - 1) * epb_shift;
        uint64_t slot = (blkid >> shift) & (epb - 1ULL);
        if ((slot + 1ULL) * 128ULL > iref.len) {
            zfs_blk_ref_put(priv, &iref);
            return -EIO;
        }
        memcpy(cur_bp, iref.data + (size_t)slot * 128U, 128U);
        zfs_blk_ref_put(priv, &iref);
    }

    if (zfs_bp_is_hole(cur_bp, le)) {
        uint8_t *zeros = (uint8_t *)calloc(1, datablksz);
        if (!zeros) return -ENOMEM;
        out_ref->data = zeros;
        out_ref->len = datablksz;
        out_ref->cache_slot = -1;
        return 0;
    }

    return zfs_read_bp(fs, cur_bp, le, out_ref);
}

static int zfs_load_obj_dnode(
    legacyfs_t *fs,
    const uint8_t os_buf[4096],
    int use_zpl_cache,
    uint64_t obj_id,
    uint8_t out_dnp[ZFS_DNODE_SIZE]
) {
    (void)use_zpl_cache;
    zfs_priv_t *p = (zfs_priv_t *)fs->priv;
    int le = p->pool_is_le;
    uint16_t blkszsec = zfs_u16(os_buf + 8U, le);
    size_t blksz = (size_t)blkszsec * 512U;
    if (blksz < 512U || (blksz % 512U) != 0) return -EINVAL;

    uint64_t dnodes_per_blk = blksz / ZFS_DNODE_SIZE;
    uint64_t blkid = obj_id / dnodes_per_blk;
    size_t slot_off = (size_t)(obj_id % dnodes_per_blk) * ZFS_DNODE_SIZE;

    zfs_blk_ref_t ref;
    int rc = zfs_read_dnode_blk(fs, os_buf, le, blkid, &ref);
    if (rc != 0) return rc;
    if (slot_off + ZFS_DNODE_SIZE > ref.len) {
        zfs_blk_ref_put(p, &ref);
        return -ENOENT;
    }

    memcpy(out_dnp, ref.data + slot_off, ZFS_DNODE_SIZE);
    zfs_blk_ref_put(p, &ref);

    if (out_dnp[0] == 0) return -ENOENT;
    return 0;
}

/* ZAP callback receives entry name and raw value array */
typedef int (*zfs_zap_cb)(
    void *ctx,
    const char *name,
    uint8_t int_len,
    uint16_t num_ints,
    const uint8_t *raw_val,
    uint64_t first_u64
);

static int zfs_fatzap_parse_leaf(const uint8_t *leaf, size_t bs, int le, zfs_zap_cb cb, void *ctx, int *stopped) {
    if (bs < 128U || zfs_u64(leaf, le) != ZFS_ZBT_LEAF) return 0;
    if (zfs_u32(leaf + 24U, le) != ZFS_ZAP_LEAF_MAGIC) return -EIO;

    size_t hash_bytes = bs / 16U;
    if (48U + hash_bytes >= bs) return -EIO;
    const uint8_t *chunks = leaf + 48U + hash_bytes;
    size_t num_chunks = (bs - 48U - hash_bytes) / 24U;

    for (size_t k = 0; k < num_chunks; k++) {
        const uint8_t *ch = chunks + k * 24U;
        if (ch[0] != 252U) continue; /* ZAP_CHUNK_ENTRY */

        uint8_t int_len = ch[1];
        uint16_t name_chunk = zfs_u16(ch + 4U, le);
        uint16_t name_len = zfs_u16(ch + 6U, le);
        uint16_t val_chunk = zfs_u16(ch + 8U, le);
        uint16_t val_num = zfs_u16(ch + 10U, le);

        if (int_len == 0 || int_len > 8U || name_len == 0 || name_len > 256U) continue;
        size_t val_bytes = (size_t)int_len * (size_t)val_num;
        if (val_bytes > 1024U) continue;

        /* Read chained name array respecting leaf endianness */
        char name[257];
        size_t ndone = 0;
        uint16_t ncur = name_chunk;
        size_t nguard = 0;
        int nok = 1;
        while (ndone < name_len) {
            if (ncur >= num_chunks || ++nguard > num_chunks) { nok = 0; break; }
            const uint8_t *ac = chunks + (size_t)ncur * 24U;
            if (ac[0] != 251U) { nok = 0; break; }
            size_t take = (name_len - ndone < 21U) ? (name_len - ndone) : 21U;
            memcpy(name + ndone, ac + 1U, take);
            ndone += take;
            ncur = zfs_u16(ac + 22U, le);
        }
        if (!nok) continue;
        name[name_len - 1U] = '\0';
        name[256] = '\0';

        uint8_t vbuf[1024];
        memset(vbuf, 0, sizeof(vbuf));
        size_t vdone = 0;
        uint16_t vcur = val_chunk;
        size_t vguard = 0;
        int vok = 1;
        while (vdone < val_bytes) {
            if (vcur >= num_chunks || ++vguard > num_chunks) { vok = 0; break; }
            const uint8_t *ac = chunks + (size_t)vcur * 24U;
            if (ac[0] != 251U) { vok = 0; break; }
            size_t take = (val_bytes - vdone < 21U) ? (val_bytes - vdone) : 21U;
            memcpy(vbuf + vdone, ac + 1U, take);
            vdone += take;
            vcur = zfs_u16(ac + 22U, le);
        }
        if (!vok) continue;

        /* FatZAP array integers are always big-endian */
        uint64_t first_u64 = 0;
        if (int_len == 8U && val_num >= 1U) first_u64 = lfs_be64(vbuf);
        else if (int_len == 4U && val_num >= 1U) first_u64 = lfs_be32(vbuf);
        else if (int_len == 2U && val_num >= 1U) first_u64 = lfs_be16(vbuf);
        else if (int_len == 1U && val_num >= 1U) first_u64 = vbuf[0];

        if (cb(ctx, name, int_len, val_num, vbuf, first_u64) != 0) {
            *stopped = 1;
            return 0;
        }
    }
    return 0;
}

static int zfs_zap_iterate(
    const legacyfs_t *fs,
    const uint8_t dnp[ZFS_DNODE_SIZE],
    int le,
    zfs_zap_cb cb,
    void *ctx
) {
    zfs_priv_t *priv = (zfs_priv_t *)fs->priv;
    zfs_blk_ref_t blk0;
    int rc = zfs_read_dnode_blk(fs, dnp, le, 0ULL, &blk0);
    if (rc != 0) return rc;
    if (blk0.len < 64U) {
        zfs_blk_ref_put(priv, &blk0);
        return -EIO;
    }

    uint64_t btype = zfs_u64(blk0.data, le);
    if (btype == ZFS_ZBT_MICRO) {
        for (size_t off = 64U; off + 64U <= blk0.len; off += 64U) {
            const uint8_t *ent = blk0.data + off;
            if (ent[14] == '\0') continue;
            char name[51];
            memcpy(name, ent + 14U, 50U);
            name[50] = '\0';
            uint64_t val = zfs_u64(ent + 0U, le);
            uint8_t raw8[8];
            for (int b = 0; b < 8; b++) raw8[7 - b] = (uint8_t)((val >> (b * 8)) & 0xFFULL);
            if (cb(ctx, name, 8U, 1U, raw8, val) != 0) {
                break;
            }
        }
        zfs_blk_ref_put(priv, &blk0);
        return 0;
    }

    if (btype != ZFS_ZBT_HEADER) {
        zfs_blk_ref_put(priv, &blk0);
        return -EIO;
    }
    zfs_blk_ref_put(priv, &blk0);

    uint64_t maxblkid = zfs_u64(dnp + 16U, le);
    if (maxblkid > 8192ULL) maxblkid = 8192ULL;
    int stopped = 0;
    for (uint64_t bid = 1ULL; bid <= maxblkid && !stopped; bid++) {
        zfs_blk_ref_t lblk;
        rc = zfs_read_dnode_blk(fs, dnp, le, bid, &lblk);
        if (rc != 0) return rc;
        rc = zfs_fatzap_parse_leaf(lblk.data, lblk.len, le, cb, ctx, &stopped);
        zfs_blk_ref_put(priv, &lblk);
        if (rc != 0) return rc;
    }
    return 0;
}

typedef struct {
    const char *target;
    uint64_t val;
    int found;
} zfs_zap_u64_ctx_t;

static int zfs_zap_u64_cb(void *ctx, const char *name, uint8_t ilen, uint16_t nints, const uint8_t *raw, uint64_t v) {
    (void)ilen; (void)nints; (void)raw;
    zfs_zap_u64_ctx_t *c = (zfs_zap_u64_ctx_t *)ctx;
    if (strcmp(name, c->target) == 0) {
        c->val = v;
        c->found = 1;
        return 1;
    }
    return 0;
}

static int zfs_zap_lookup_u64(
    const legacyfs_t *fs,
    const uint8_t dnp[ZFS_DNODE_SIZE],
    int le,
    const char *key,
    uint64_t *out_val
) {
    zfs_zap_u64_ctx_t c = { key, 0, 0 };
    int rc = zfs_zap_iterate(fs, dnp, le, zfs_zap_u64_cb, &c);
    if (rc != 0) return rc;
    if (!c.found) return -ENOENT;
    *out_val = c.val;
    return 0;
}

static int zfs_sa_reg_cb(void *ctx, const char *name, uint8_t ilen, uint16_t nints, const uint8_t *raw, uint64_t v) {
    (void)ilen; (void)nints; (void)raw;
    zfs_priv_t *p = (zfs_priv_t *)ctx;
    uint16_t attr_id = (uint16_t)(v & 0xFFFFULL);
    uint16_t reg_len = (uint16_t)((v >> 24) & 0xFFFFULL);
    if (attr_id >= 64U) return 0;

    zfs_sa_role_t role = ZPL_ATTR_UNKNOWN;
    if (strcmp(name, "ZPL_MODE") == 0) role = ZPL_ATTR_MODE;
    else if (strcmp(name, "ZPL_SIZE") == 0) role = ZPL_ATTR_SIZE;
    else if (strcmp(name, "ZPL_UID") == 0) role = ZPL_ATTR_UID;
    else if (strcmp(name, "ZPL_GID") == 0) role = ZPL_ATTR_GID;
    else if (strcmp(name, "ZPL_LINKS") == 0) role = ZPL_ATTR_LINKS;
    else if (strcmp(name, "ZPL_PARENT") == 0) role = ZPL_ATTR_PARENT;
    else if (strcmp(name, "ZPL_ATIME") == 0) role = ZPL_ATTR_ATIME;
    else if (strcmp(name, "ZPL_MTIME") == 0) role = ZPL_ATTR_MTIME;
    else if (strcmp(name, "ZPL_CTIME") == 0) role = ZPL_ATTR_CTIME;
    else if (strcmp(name, "ZPL_SYMLINK") == 0) role = ZPL_ATTR_SYMLINK;

    p->sa_defs[attr_id].reg_len = reg_len;
    p->sa_defs[attr_id].role = role;
    p->sa_defs[attr_id].present = 1;
    return 0;
}

static int zfs_sa_layout_cb(void *ctx, const char *name, uint8_t ilen, uint16_t nints, const uint8_t *raw, uint64_t v) {
    (void)v;
    zfs_priv_t *p = (zfs_priv_t *)ctx;
    if (p->sa_layout_count >= 32U || ilen != 2U || nints == 0 || nints > 32U) return 0;
    unsigned long lnum = strtoul(name, NULL, 10);
    if (lnum == 0 || lnum > 1023UL) return 0;

    zfs_sa_layout_t *lay = &p->sa_layouts[p->sa_layout_count++];
    lay->layout_num = (uint16_t)lnum;
    lay->count = nints;
    for (uint16_t i = 0; i < nints; i++) {
        lay->attrs[i] = lfs_be16(raw + (size_t)i * 2U);
    }
    return 0;
}

static const uint8_t *zfs_dnode_bonus(const uint8_t dnp[ZFS_DNODE_SIZE], int le, uint16_t *out_len) {
    uint8_t nbp = dnp[3];
    uint16_t blen = zfs_u16(dnp + 10U, le);
    if (nbp == 0 || nbp > 3U) return NULL;
    size_t off = 64U + (size_t)nbp * 128U;
    size_t max_off = (dnp[7] & ZFS_DNODE_SPILL_FLAG) ? 384U : ZFS_DNODE_SIZE;
    if (off >= max_off) return NULL;
    if (off + blen > max_off) blen = (uint16_t)(max_off - off);
    *out_len = blen;
    return dnp + off;
}

static void zfs_discover_vdevs(const legacyfs_t *fs, zfs_priv_t *p) {
    size_t ndevs = lfs_device_count(fs);
    if (ndevs == 0) return;

    uint64_t *dev_guids = (uint64_t *)calloc(ndevs, sizeof(uint64_t));
    uint8_t *nvl_buf = (uint8_t *)malloc(ZFS_NVLIST_SIZE);
    int any_vdev = 0;

    if (dev_guids && nvl_buf) {
        for (size_t di = 0; di < ndevs; di++) {
            uint64_t dsize = lfs_device_size(fs, di);
            uint64_t label_offs[4] = { 0ULL, ZFS_LABEL_SIZE, 0ULL, 0ULL };
            int num_labels = 2;
            if (dsize >= 2ULL * ZFS_LABEL_SIZE + ZFS_VDEV_HEADER_SIZE) {
                label_offs[2] = (dsize & ~(ZFS_LABEL_SIZE - 1ULL)) - 2ULL * ZFS_LABEL_SIZE;
                label_offs[3] = (dsize & ~(ZFS_LABEL_SIZE - 1ULL)) - ZFS_LABEL_SIZE;
                num_labels = 4;
            }

            zfs_label_info_t linfo;
            memset(&linfo, 0, sizeof(linfo));
            for (int li = 0; li < num_labels; li++) {
                if (lfs_read_dev_bytes(fs, di, label_offs[li] + ZFS_NVLIST_OFF, ZFS_NVLIST_SIZE, nvl_buf) != 0) {
                    continue;
                }
                zfs_parse_label_nvlist(nvl_buf, ZFS_NVLIST_SIZE, &linfo);
                if (linfo.valid) break;
            }

            if (!linfo.valid) continue;
            dev_guids[di] = linfo.dev_guid;

            if (linfo.has_vdev_tree && linfo.vdev_tree.id < ZFS_MAX_TOP_VDEVS) {
                uint32_t tid = linfo.vdev_tree.id;
                if (!p->top_vdevs[tid].present) {
                    p->top_vdevs[tid] = linfo.vdev_tree;
                    if (p->top_vdevs[tid].type == ZFS_VDEV_DISK) {
                        p->top_vdevs[tid].child_count = 1U;
                        p->top_vdevs[tid].child_guid[0] = linfo.vdev_tree.guid ? linfo.vdev_tree.guid : linfo.dev_guid;
                        p->top_vdevs[tid].child_dev[0] = (int)di;
                    }
                    any_vdev = 1;
                } else if (p->top_vdevs[tid].type == ZFS_VDEV_DISK && p->top_vdevs[tid].child_dev[0] < 0) {
                    p->top_vdevs[tid].child_dev[0] = (int)di;
                }
            }
        }

        /* Map member device indices onto mirror / RAID-Z children by GUID */
        for (size_t t = 0; t < ZFS_MAX_TOP_VDEVS; t++) {
            zfs_top_vdev_t *tv = &p->top_vdevs[t];
            if (!tv->present || tv->type == ZFS_VDEV_DISK) continue;
            for (size_t c = 0; c < tv->child_count && c < ZFS_MAX_CHILDREN; c++) {
                uint64_t cg = tv->child_guid[c];
                if (cg == 0) continue;
                for (size_t di = 0; di < ndevs; di++) {
                    if (dev_guids[di] == cg) {
                        tv->child_dev[c] = (int)di;
                        break;
                    }
                }
            }
        }
    }

    free(nvl_buf);
    free(dev_guids);

    /* Fallback for single-vdev images without a vdev_tree nvlist */
    if (!any_vdev) {
        p->top_vdevs[0].present = 1;
        p->top_vdevs[0].id = 0;
        p->top_vdevs[0].type = ZFS_VDEV_DISK;
        p->top_vdevs[0].ashift = 9U;
        p->top_vdevs[0].child_count = 1U;
        for (size_t c = 0; c < ZFS_MAX_CHILDREN; c++) p->top_vdevs[0].child_dev[c] = -1;
        p->top_vdevs[0].child_dev[0] = 0;
    }
}

static int zfs_mount(legacyfs_t *fs) {
    zfs_priv_t *p = (zfs_priv_t *)calloc(1, sizeof(zfs_priv_t));
    if (!p) return -ENOMEM;
    fs->priv = p;

    zfs_discover_vdevs(fs, p);

    uint8_t *ub_ring = (uint8_t *)malloc(ZFS_UB_RING_SIZE);
    if (!ub_ring) {
        free(p);
        fs->priv = NULL;
        return -ENOMEM;
    }

    /* Collect uberblock candidates across all devices/labels and probe in descending ub_txg order
     * so degraded/RAID-Z2 pools decode the newest MOS first instead of grinding through stale txg rings. */
    typedef struct {
        uint64_t txg;
        int le;
        uint8_t rootbp[128];
    } zfs_ub_cand_t;
    size_t cand_cap = 256U, cand_cnt = 0U;
    zfs_ub_cand_t *cands = (zfs_ub_cand_t *)malloc(cand_cap * sizeof(zfs_ub_cand_t));
    if (!cands) {
        free(ub_ring);
        zfs_free_priv(p);
        fs->priv = NULL;
        return -ENOMEM;
    }

    int found_mos = 0;
    size_t ndevs = lfs_device_count(fs);

    for (size_t di = 0; di < ndevs; di++) {
        uint64_t dsize = lfs_device_size(fs, di);
        uint64_t label_offs[4] = { 0ULL, ZFS_LABEL_SIZE, 0ULL, 0ULL };
        int num_labels = 2;
        if (dsize >= 2ULL * ZFS_LABEL_SIZE + ZFS_VDEV_HEADER_SIZE) {
            label_offs[2] = (dsize & ~(ZFS_LABEL_SIZE - 1ULL)) - 2ULL * ZFS_LABEL_SIZE;
            label_offs[3] = (dsize & ~(ZFS_LABEL_SIZE - 1ULL)) - ZFS_LABEL_SIZE;
            num_labels = 4;
        }

        for (int li = 0; li < num_labels; li++) {
            if (lfs_read_dev_bytes(fs, di, label_offs[li] + ZFS_UB_RING_OFF, ZFS_UB_RING_SIZE, ub_ring) != 0) {
                continue;
            }
            for (size_t off = 0; off + 256U <= ZFS_UB_RING_SIZE; off += 1024U) {
                const uint8_t *ub = ub_ring + off;
                int le = -1;
                if (lfs_le64(ub) == ZFS_UB_MAGIC) le = 1;
                else if (lfs_be64(ub) == ZFS_UB_MAGIC) le = 0;
                if (le < 0) continue;

                uint64_t txg = zfs_u64(ub + 16U, le);
                if (txg == 0 || zfs_bp_is_hole(ub + 40U, le)) continue;

                /* Deduplicate identical (txg, rootbp) pairs across redundant labels */
                int dup = 0;
                for (size_t ci = 0; ci < cand_cnt; ci++) {
                    if (cands[ci].txg == txg && cands[ci].le == le &&
                        memcmp(cands[ci].rootbp, ub + 40U, 128U) == 0) {
                        dup = 1;
                        break;
                    }
                }
                if (dup) continue;

                if (cand_cnt == cand_cap) {
                    if (cand_cap >= 4096U) continue;
                    size_t ncap = cand_cap * 2U;
                    zfs_ub_cand_t *nc = (zfs_ub_cand_t *)realloc(cands, ncap * sizeof(zfs_ub_cand_t));
                    if (!nc) continue;
                    cands = nc;
                    cand_cap = ncap;
                }
                cands[cand_cnt].txg = txg;
                cands[cand_cnt].le = le;
                memcpy(cands[cand_cnt].rootbp, ub + 40U, 128U);
                cand_cnt++;
            }
        }
    }
    free(ub_ring);

    /* Insertion sort descending by txg (small N, typically <= 128 unique entries) */
    for (size_t i = 1; i < cand_cnt; i++) {
        zfs_ub_cand_t key = cands[i];
        size_t j = i;
        while (j > 0 && cands[j - 1U].txg < key.txg) {
            cands[j] = cands[j - 1U];
            j--;
        }
        cands[j] = key;
    }

    for (size_t ci = 0; ci < cand_cnt; ci++) {
        zfs_blk_ref_t mos_ref;
        if (zfs_read_bp(fs, cands[ci].rootbp, cands[ci].le, &mos_ref) == 0 && mos_ref.len >= ZFS_DNODE_SIZE) {
            memset(p->mos_os, 0, sizeof(p->mos_os));
            memcpy(p->mos_os, mos_ref.data, mos_ref.len < sizeof(p->mos_os) ? mos_ref.len : sizeof(p->mos_os));
            zfs_blk_ref_put(p, &mos_ref);
            p->pool_is_le = cands[ci].le;
            p->ub_txg = cands[ci].txg;
            found_mos = 1;
            break;
        }
        zfs_blk_ref_put(p, &mos_ref);
    }
    free(cands);

    if (!found_mos) {
        zfs_free_priv(p);
        fs->priv = NULL;
        return -EINVAL;
    }

    /* Walk MOS: obj 1 ("root_dataset") -> dsl_dir (dd_head_dataset_obj) -> dsl_dataset (ds_bp) */
    uint8_t mos_dir_dnp[ZFS_DNODE_SIZE];
    int rc = zfs_load_obj_dnode(fs, p->mos_os, 0, 1ULL, mos_dir_dnp);
    if (rc != 0) goto fail;

    uint64_t root_dsl_dir = 0;
    rc = zfs_zap_lookup_u64(fs, mos_dir_dnp, p->pool_is_le, "root_dataset", &root_dsl_dir);
    if (rc != 0 || root_dsl_dir == 0) goto fail;

    uint8_t dsl_dir_dnp[ZFS_DNODE_SIZE];
    rc = zfs_load_obj_dnode(fs, p->mos_os, 0, root_dsl_dir, dsl_dir_dnp);
    if (rc != 0) goto fail;
    uint16_t dd_blen = 0;
    const uint8_t *dd_bonus = zfs_dnode_bonus(dsl_dir_dnp, p->pool_is_le, &dd_blen);
    if (!dd_bonus || dd_blen < 48U) { rc = -EIO; goto fail; }
    uint64_t head_ds_obj = zfs_u64(dd_bonus + 8U, p->pool_is_le);
    p->used_bytes = zfs_u64(dd_bonus + 40U, p->pool_is_le);
    if (head_ds_obj == 0) { rc = -ENOENT; goto fail; }

    uint8_t ds_dnp[ZFS_DNODE_SIZE];
    rc = zfs_load_obj_dnode(fs, p->mos_os, 0, head_ds_obj, ds_dnp);
    if (rc != 0) goto fail;
    uint16_t ds_blen = 0;
    const uint8_t *ds_bonus = zfs_dnode_bonus(ds_dnp, p->pool_is_le, &ds_blen);
    if (!ds_bonus || ds_blen < 256U) { rc = -EIO; goto fail; }

    zfs_blk_ref_t zpl_ref;
    rc = zfs_read_bp(fs, ds_bonus + 128U, p->pool_is_le, &zpl_ref);
    if (rc != 0 || zpl_ref.len < ZFS_DNODE_SIZE) {
        zfs_blk_ref_put(p, &zpl_ref);
        if (rc == 0) rc = -EIO;
        goto fail;
    }
    memcpy(p->zpl_os, zpl_ref.data, zpl_ref.len < sizeof(p->zpl_os) ? zpl_ref.len : sizeof(p->zpl_os));
    zfs_blk_ref_put(p, &zpl_ref);

    /* Read ZPL object 1 (MASTER_NODE): "ROOT" and optional "SA_ATTRS" */
    uint8_t mn_dnp[ZFS_DNODE_SIZE];
    rc = zfs_load_obj_dnode(fs, p->zpl_os, 1, 1ULL, mn_dnp);
    if (rc != 0) goto fail;

    rc = zfs_zap_lookup_u64(fs, mn_dnp, p->pool_is_le, "ROOT", &p->root_ino);
    if (rc != 0 || p->root_ino == 0) goto fail;

    uint64_t sa_master_obj = 0;
    if (zfs_zap_lookup_u64(fs, mn_dnp, p->pool_is_le, "SA_ATTRS", &sa_master_obj) == 0 && sa_master_obj != 0) {
        uint8_t sa_dnp[ZFS_DNODE_SIZE];
        if (zfs_load_obj_dnode(fs, p->zpl_os, 1, sa_master_obj, sa_dnp) == 0) {
            uint64_t reg_obj = 0, lay_obj = 0;
            if (zfs_zap_lookup_u64(fs, sa_dnp, p->pool_is_le, "REGISTRY", &reg_obj) == 0 && reg_obj != 0) {
                uint8_t reg_dnp[ZFS_DNODE_SIZE];
                if (zfs_load_obj_dnode(fs, p->zpl_os, 1, reg_obj, reg_dnp) == 0) {
                    (void)zfs_zap_iterate(fs, reg_dnp, p->pool_is_le, zfs_sa_reg_cb, p);
                }
            }
            if (zfs_zap_lookup_u64(fs, sa_dnp, p->pool_is_le, "LAYOUTS", &lay_obj) == 0 && lay_obj != 0) {
                uint8_t lay_dnp[ZFS_DNODE_SIZE];
                if (zfs_load_obj_dnode(fs, p->zpl_os, 1, lay_obj, lay_dnp) == 0) {
                    (void)zfs_zap_iterate(fs, lay_dnp, p->pool_is_le, zfs_sa_layout_cb, p);
                }
            }
        }
    }

    uint64_t sum_bytes = 0;
    for (size_t di = 0; di < ndevs; di++) {
        uint64_t dsize = lfs_device_size(fs, di);
        if (dsize > ZFS_VDEV_HEADER_SIZE) {
            sum_bytes += (dsize - ZFS_VDEV_HEADER_SIZE);
        }
    }
    p->total_bytes = sum_bytes;
    return 0;

fail:
    zfs_free_priv(p);
    fs->priv = NULL;
    return rc ? rc : -EINVAL;
}

static void zfs_unmount(legacyfs_t *fs) {
    zfs_priv_t *p = (zfs_priv_t *)fs->priv;
    if (p) {
        zfs_free_priv(p);
        fs->priv = NULL;
    }
}

static uint64_t zfs_root_ino(const legacyfs_t *fs) {
    const zfs_priv_t *p = (const zfs_priv_t *)fs->priv;
    return p ? p->root_ino : 0;
}

static int zfs_statfs(legacyfs_t *fs, legacyfs_statfs_t *out) {
    const zfs_priv_t *p = (const zfs_priv_t *)fs->priv;
    memset(out, 0, sizeof(*out));
    out->block_size = 131072U;
    if (p->total_bytes) {
        out->total_blocks = p->total_bytes / out->block_size;
        out->free_blocks = (p->total_bytes > p->used_bytes) ? ((p->total_bytes - p->used_bytes) / out->block_size) : 0;
    }
    out->namemax = 255;
    return 0;
}

typedef struct {
    legacyfs_attr_t attr;
    uint64_t parent_ino;
    char inline_symlink[512];
    size_t inline_symlink_len;
    int has_inline_symlink;
} zfs_znode_info_t;

static int zfs_decode_sa_region(
    const zfs_priv_t *p,
    const uint8_t *buf,
    size_t len,
    zfs_znode_info_t *zi
) {
    if (len < 8U) return -EIO;
    int le = p->pool_is_le;
    uint32_t magic = zfs_u32(buf + 0U, le);
    if (magic != ZFS_SA_MAGIC) {
        if (zfs_u32(buf + 0U, !le) == ZFS_SA_MAGIC) le = !le;
        else return -EIO;
    }

    uint16_t linfo = zfs_u16(buf + 4U, le);
    uint16_t lnum = linfo & 0x3FFU;
    size_t hdr_sz = (size_t)((linfo >> 10) & 0x3FU) * 8U;
    if (hdr_sz < 6U || hdr_sz > len) return -EIO;

    const zfs_sa_layout_t *lay = NULL;
    for (size_t i = 0; i < p->sa_layout_count; i++) {
        if (p->sa_layouts[i].layout_num == lnum) {
            lay = &p->sa_layouts[i];
            break;
        }
    }
    if (!lay) return -EIO;

    size_t cur = hdr_sz;
    size_t var_idx = 0;
    for (uint16_t i = 0; i < lay->count; i++) {
        uint16_t aid = lay->attrs[i];
        if (aid >= 64U || !p->sa_defs[aid].present) break;
        size_t alen = p->sa_defs[aid].reg_len;
        if (alen == 0U) {
            size_t loff = 6U + var_idx * 2U;
            var_idx++;
            if (loff + 2U > hdr_sz) break;
            alen = zfs_u16(buf + loff, le);
        }
        if (cur + alen > len) break;

        const uint8_t *ap = buf + cur;
        switch (p->sa_defs[aid].role) {
        case ZPL_ATTR_MODE:
            if (alen >= 8U) zi->attr.mode = (uint32_t)zfs_u64(ap, le);
            break;
        case ZPL_ATTR_SIZE:
            if (alen >= 8U) zi->attr.size = zfs_u64(ap, le);
            break;
        case ZPL_ATTR_UID:
            if (alen >= 8U) zi->attr.uid = (uint32_t)zfs_u64(ap, le);
            break;
        case ZPL_ATTR_GID:
            if (alen >= 8U) zi->attr.gid = (uint32_t)zfs_u64(ap, le);
            break;
        case ZPL_ATTR_LINKS:
            if (alen >= 8U) zi->attr.nlink = (uint32_t)zfs_u64(ap, le);
            break;
        case ZPL_ATTR_PARENT:
            if (alen >= 8U) zi->parent_ino = zfs_u64(ap, le);
            break;
        case ZPL_ATTR_ATIME:
            if (alen >= 8U) zi->attr.atime_sec = (int64_t)zfs_u64(ap, le);
            break;
        case ZPL_ATTR_MTIME:
            if (alen >= 8U) zi->attr.mtime_sec = (int64_t)zfs_u64(ap, le);
            break;
        case ZPL_ATTR_CTIME:
            if (alen >= 8U) zi->attr.ctime_sec = (int64_t)zfs_u64(ap, le);
            break;
        case ZPL_ATTR_SYMLINK: {
            size_t cpy = alen < sizeof(zi->inline_symlink) - 1U ? alen : sizeof(zi->inline_symlink) - 1U;
            memcpy(zi->inline_symlink, ap, cpy);
            zi->inline_symlink[cpy] = '\0';
            zi->inline_symlink_len = cpy;
            zi->has_inline_symlink = 1;
            break;
        }
        default:
            break;
        }
        cur += alen;
    }
    return 0;
}

static int zfs_load_znode(legacyfs_t *fs, uint64_t ino, uint8_t out_dnp[ZFS_DNODE_SIZE], zfs_znode_info_t *zi) {
    zfs_priv_t *p = (zfs_priv_t *)fs->priv;
    int rc = zfs_load_obj_dnode(fs, p->zpl_os, 1, ino, out_dnp);
    if (rc != 0) return rc;

    memset(zi, 0, sizeof(*zi));
    zi->attr.ino = ino;
    zi->attr.nlink = 1;

    int le = p->pool_is_le;
    uint8_t btype = out_dnp[4];
    uint16_t blen = 0;
    const uint8_t *bonus = zfs_dnode_bonus(out_dnp, le, &blen);
    if (!bonus || blen < 8U) return -EIO;

    if (btype == ZFS_DMU_OT_ZNODE && blen >= 152U) {
        zi->attr.atime_sec = (int64_t)zfs_u64(bonus + 0U, le);
        zi->attr.mtime_sec = (int64_t)zfs_u64(bonus + 16U, le);
        zi->attr.ctime_sec = (int64_t)zfs_u64(bonus + 32U, le);
        zi->attr.mode = (uint32_t)zfs_u64(bonus + 72U, le);
        zi->attr.size = zfs_u64(bonus + 80U, le);
        zi->parent_ino = zfs_u64(bonus + 88U, le);
        zi->attr.nlink = (uint32_t)zfs_u64(bonus + 96U, le);
        zi->attr.uid = (uint32_t)zfs_u64(bonus + 128U, le);
        zi->attr.gid = (uint32_t)zfs_u64(bonus + 136U, le);
        if (lfs_mode_to_ftype(zi->attr.mode) == LEGACYFS_FT_SYMLINK &&
            blen > 176U && zi->attr.size <= (uint64_t)(blen - 176U)) {
            size_t cpy = (size_t)zi->attr.size;
            if (cpy >= sizeof(zi->inline_symlink)) cpy = sizeof(zi->inline_symlink) - 1U;
            memcpy(zi->inline_symlink, bonus + 176U, cpy);
            zi->inline_symlink[cpy] = '\0';
            zi->inline_symlink_len = cpy;
            zi->has_inline_symlink = 1;
        }
    } else {
        rc = zfs_decode_sa_region(p, bonus, blen, zi);
        if (rc != 0) return rc;
        if (out_dnp[7] & ZFS_DNODE_SPILL_FLAG) {
            zfs_blk_ref_t spill;
            if (zfs_read_bp(fs, out_dnp + 384U, le, &spill) == 0) {
                (void)zfs_decode_sa_region(p, spill.data, spill.len, zi);
                zfs_blk_ref_put(p, &spill);
            }
        }
    }

    zi->attr.ftype = lfs_mode_to_ftype(zi->attr.mode);
    zi->attr.blocks_512 = (zfs_u64(out_dnp + 24U, le) + 511ULL) / 512ULL;
    return 0;
}

static int zfs_getattr(legacyfs_t *fs, uint64_t ino, legacyfs_attr_t *out_attr) {
    uint8_t dnp[ZFS_DNODE_SIZE];
    zfs_znode_info_t zi;
    int rc = zfs_load_znode(fs, ino, dnp, &zi);
    if (rc != 0) return rc;
    *out_attr = zi.attr;
    return 0;
}

typedef struct {
    legacyfs_t *fs;
    legacyfs_readdir_cb cb;
    void *user_ctx;
} zfs_dir_ctx_t;

static legacyfs_ftype_t zfs_dt_to_ftype(uint8_t dt) {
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

static int zfs_dir_zap_cb(void *ctx, const char *name, uint8_t ilen, uint16_t nints, const uint8_t *raw, uint64_t val) {
    (void)ilen; (void)nints; (void)raw;
    zfs_dir_ctx_t *d = (zfs_dir_ctx_t *)ctx;
    if (!name[0] || strcmp(name, ".") == 0 || strcmp(name, "..") == 0) return 0;

    uint64_t child_ino = val & ((1ULL << 48) - 1ULL);
    uint8_t dt = (uint8_t)((val >> 60) & 0xFULL);
    if (child_ino == 0) return 0;

    legacyfs_ftype_t ft = zfs_dt_to_ftype(dt);
    if (ft == LEGACYFS_FT_UNKNOWN) {
        legacyfs_attr_t ca;
        if (zfs_getattr(d->fs, child_ino, &ca) == 0) ft = ca.ftype;
    }
    return d->cb(d->user_ctx, name, child_ino, ft);
}

static int zfs_readdir(legacyfs_t *fs, uint64_t dir_ino, legacyfs_readdir_cb cb, void *user_ctx) {
    zfs_priv_t *p = (zfs_priv_t *)fs->priv;
    uint8_t dnp[ZFS_DNODE_SIZE];
    zfs_znode_info_t zi;
    int rc = zfs_load_znode(fs, dir_ino, dnp, &zi);
    if (rc != 0) return rc;
    if (zi.attr.ftype != LEGACYFS_FT_DIR) return -ENOTDIR;

    if (cb(user_ctx, ".", dir_ino, LEGACYFS_FT_DIR) != 0) return 0;
    uint64_t pino = zi.parent_ino ? zi.parent_ino : p->root_ino;
    if (cb(user_ctx, "..", pino, LEGACYFS_FT_DIR) != 0) return 0;

    zfs_dir_ctx_t dctx = { fs, cb, user_ctx };
    return zfs_zap_iterate(fs, dnp, p->pool_is_le, zfs_dir_zap_cb, &dctx);
}

static int zfs_read_dnode_bytes(
    const legacyfs_t *fs,
    const uint8_t dnp[ZFS_DNODE_SIZE],
    int le,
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
    uint8_t *dst = (uint8_t *)buffer;

    size_t blksz = (size_t)zfs_u16(dnp + 8U, le) * 512U;
    if (blksz == 0) blksz = 512U;

    zfs_priv_t *priv = (zfs_priv_t *)fs->priv;
    size_t done = 0;
    while (done < to_read) {
        uint64_t cur = offset + done;
        uint64_t blkid = cur / blksz;
        size_t boff = (size_t)(cur % blksz);
        size_t step = blksz - boff;
        if (step > to_read - done) step = to_read - done;

        zfs_blk_ref_t blk;
        int rc = zfs_read_dnode_blk(fs, dnp, le, blkid, &blk);
        if (rc != 0) return rc;

        if (boff >= blk.len) {
            memset(dst + done, 0, step);
        } else {
            size_t avail = blk.len - boff;
            size_t cpy = step < avail ? step : avail;
            memcpy(dst + done, blk.data + boff, cpy);
            if (cpy < step) memset(dst + done + cpy, 0, step - cpy);
        }
        zfs_blk_ref_put(priv, &blk);
        done += step;
    }

    if (out_read) *out_read = done;
    return 0;
}

static int zfs_read(legacyfs_t *fs, uint64_t ino, uint64_t offset, size_t length, void *buffer, size_t *out_read) {
    zfs_priv_t *p = (zfs_priv_t *)fs->priv;
    uint8_t dnp[ZFS_DNODE_SIZE];
    zfs_znode_info_t zi;
    int rc = zfs_load_znode(fs, ino, dnp, &zi);
    if (rc != 0) return rc;
    if (zi.attr.ftype == LEGACYFS_FT_DIR) return -EISDIR;
    if (zi.attr.ftype != LEGACYFS_FT_REG) return -EINVAL;
    return zfs_read_dnode_bytes(fs, dnp, p->pool_is_le, zi.attr.size, offset, length, buffer, out_read);
}

static int zfs_readlink(legacyfs_t *fs, uint64_t ino, char *buffer, size_t buffer_size, size_t *out_len) {
    if (buffer_size == 0) return -EINVAL;
    zfs_priv_t *p = (zfs_priv_t *)fs->priv;
    uint8_t dnp[ZFS_DNODE_SIZE];
    zfs_znode_info_t zi;
    int rc = zfs_load_znode(fs, ino, dnp, &zi);
    if (rc != 0) return rc;
    if (zi.attr.ftype != LEGACYFS_FT_SYMLINK) return -EINVAL;

    if (zi.has_inline_symlink) {
        size_t cpy = zi.inline_symlink_len < buffer_size - 1U ? zi.inline_symlink_len : buffer_size - 1U;
        memcpy(buffer, zi.inline_symlink, cpy);
        buffer[cpy] = '\0';
        if (out_len) *out_len = cpy;
        return 0;
    }

    size_t got = 0;
    rc = zfs_read_dnode_bytes(fs, dnp, p->pool_is_le, zi.attr.size, 0, buffer_size - 1U, buffer, &got);
    if (rc != 0) return rc;
    buffer[got] = '\0';
    if (out_len) *out_len = got;
    return 0;
}

const legacyfs_ops_t lfs_zfs_ops = {
    .mount = zfs_mount,
    .unmount = zfs_unmount,
    .root_ino = zfs_root_ino,
    .statfs = zfs_statfs,
    .getattr = zfs_getattr,
    .readdir = zfs_readdir,
    .lookup = NULL,
    .read = zfs_read,
    .readlink = zfs_readlink,
};
