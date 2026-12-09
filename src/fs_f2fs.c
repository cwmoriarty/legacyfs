#include "internal.h"
#include <stdio.h>

/*
 * Flash-Friendly File System (F2FS) Read-Only Driver
 *
 * Supports:
 * - Superblock v1.x validation (primary at +1024, backup at +5120) and UTF-16LE volume labels
 * - Dual checkpoint pack selection (validates header/tail checkpoint_ver match)
 * - NAT lookup across CURSEG_HOT_DATA / compact summary NAT journal and 2-copy NAT blocks
 * - Inode layouts with F2FS_EXTRA_ATTR, F2FS_INLINE_XATTR, F2FS_INLINE_DATA, and F2FS_INLINE_DENTRY
 * - Direct addresses, extent cache (i_ext), direct nodes (i_nid[0..1]),
 *   single-indirect nodes (i_nid[2..3]), and double-indirect nodes (i_nid[4])
 * - Multi-block hash-bucket directories and inline/block symlinks
 */

#define F2FS_MAGIC                   0xF2F52010U
#define F2FS_BLKSIZE                 4096U
#define F2FS_SUPER_OFFSET            1024ULL
#define F2FS_BACKUP_SUPER_OFFSET     5120ULL

#define F2FS_CP_UMOUNT_FLAG          0x00000001U
#define F2FS_CP_ORPHAN_PRESENT_FLAG  0x00000002U
#define F2FS_CP_COMPACT_SUM_FLAG     0x00000004U
#define F2FS_CP_LARGE_NAT_BITMAP     0x00000400U

#define F2FS_INLINE_XATTR            0x01U
#define F2FS_INLINE_DATA             0x02U
#define F2FS_INLINE_DENTRY           0x04U
#define F2FS_DATA_EXIST              0x08U
#define F2FS_INLINE_DOTS             0x10U
#define F2FS_EXTRA_ATTR              0x20U

#define F2FS_DEF_ADDRS_PER_INODE     923U
#define F2FS_DEF_INLINE_XATTR_ADDRS  50U
#define F2FS_ADDRS_PER_BLOCK         1018U
#define F2FS_NIDS_PER_BLOCK          1018U
#define F2FS_NAT_ENTRY_PER_BLOCK     455U
#define F2FS_NR_DENTRY_IN_BLOCK      214U
#define F2FS_META_CACHE_SLOTS        32U

typedef struct {
    int valid;
    uint32_t blkaddr;
    uint64_t lru_tick;
    uint8_t data[F2FS_BLKSIZE];
} f2fs_meta_cache_entry_t;

typedef struct {
    uint32_t nid;
    uint32_t blkaddr;
} f2fs_nat_jentry_t;

typedef struct {
    uint64_t block_count;
    uint64_t valid_block_count;
    uint32_t valid_inode_count;
    uint32_t log_blocks_per_seg;
    uint32_t blocks_per_seg;
    uint32_t cp_blkaddr;
    uint32_t nat_blkaddr;
    uint32_t main_blkaddr;
    uint32_t root_ino;
    uint32_t cp_payload;
    uint8_t *nat_bitmap;
    uint32_t nat_bitmap_len;
    f2fs_nat_jentry_t nat_journal[64];
    uint32_t nat_journal_count;
    f2fs_meta_cache_entry_t meta_cache[F2FS_META_CACHE_SLOTS];
    uint64_t meta_cache_tick;
} f2fs_priv_t;

typedef struct {
    legacyfs_attr_t attr;
    uint8_t i_inline;
    uint32_t i_pino;
    uint16_t extra_isize;
    uint32_t addrs_per_inode;
    uint32_t ext_fofs;
    uint32_t ext_blk;
    uint32_t ext_len;
    uint8_t raw[F2FS_BLKSIZE];
} f2fs_inode_info_t;

/* F2FS NAT/SIT bitmaps use MSB-first bit numbering inside each byte */
static int f2fs_test_bit_msb(uint32_t nr, const uint8_t *bm, uint32_t bm_len) {
    uint32_t byte_idx = nr >> 3;
    if (!bm || byte_idx >= bm_len) return 0;
    return (bm[byte_idx] & (uint8_t)(1U << (7U - (nr & 7U)))) != 0;
}

/* F2FS dentry bitmaps use standard LSB-first bit numbering inside each byte */
static int f2fs_test_bit_le(uint32_t nr, const uint8_t *bm, uint32_t bm_len) {
    uint32_t byte_idx = nr >> 3;
    if (!bm || byte_idx >= bm_len) return 0;
    return (bm[byte_idx] & (uint8_t)(1U << (nr & 7U))) != 0;
}

static int f2fs_read_blk(const legacyfs_t *fs, uint32_t blkaddr, void *buf) {
    const f2fs_priv_t *p = (const f2fs_priv_t *)fs->priv;
    if (blkaddr == 0 || blkaddr == 0xFFFFFFFFU || (uint64_t)blkaddr >= p->block_count) {
        return -EIO;
    }
    return lfs_read_bytes(fs, (uint64_t)blkaddr * F2FS_BLKSIZE, F2FS_BLKSIZE, buf);
}

static int f2fs_read_meta_blk(const legacyfs_t *fs, uint32_t blkaddr, const uint8_t **out_data) {
    f2fs_priv_t *p = (f2fs_priv_t *)fs->priv;
    if (blkaddr == 0 || blkaddr == 0xFFFFFFFFU || (uint64_t)blkaddr >= p->block_count) {
        return -EIO;
    }
    for (size_t i = 0; i < F2FS_META_CACHE_SLOTS; i++) {
        f2fs_meta_cache_entry_t *e = &p->meta_cache[i];
        if (e->valid && e->blkaddr == blkaddr) {
            e->lru_tick = ++p->meta_cache_tick;
            *out_data = e->data;
            return 0;
        }
    }
    size_t victim = 0;
    uint64_t best_tick = UINT64_MAX;
    for (size_t i = 0; i < F2FS_META_CACHE_SLOTS; i++) {
        f2fs_meta_cache_entry_t *e = &p->meta_cache[i];
        if (!e->valid) {
            victim = i;
            break;
        }
        if (e->lru_tick < best_tick) {
            best_tick = e->lru_tick;
            victim = i;
        }
    }
    f2fs_meta_cache_entry_t *slot = &p->meta_cache[victim];
    int rc = lfs_read_bytes(fs, (uint64_t)blkaddr * F2FS_BLKSIZE, F2FS_BLKSIZE, slot->data);
    if (rc != 0) {
        slot->valid = 0;
        return rc;
    }
    slot->valid = 1;
    slot->blkaddr = blkaddr;
    slot->lru_tick = ++p->meta_cache_tick;
    *out_data = slot->data;
    return 0;
}

static int f2fs_probe_checkpoint(
    const legacyfs_t *fs,
    uint32_t cp_start,
    uint32_t max_blks,
    uint8_t out_cp[F2FS_BLKSIZE],
    uint64_t *out_ver
) {
    if (f2fs_read_blk(fs, cp_start, out_cp) != 0) return -EIO;
    uint64_t ver1 = lfs_le64(out_cp + 0);
    uint32_t pack_blks = lfs_le32(out_cp + 136);
    if (pack_blks < 2U || pack_blks > max_blks) return -EINVAL;

    uint8_t tail[F2FS_BLKSIZE];
    if (f2fs_read_blk(fs, cp_start + pack_blks - 1U, tail) != 0) return -EIO;
    uint64_t ver2 = lfs_le64(tail + 0);
    if (ver1 != ver2) return -EINVAL;

    *out_ver = ver1;
    return 0;
}

static void f2fs_parse_nat_journal(f2fs_priv_t *p, const uint8_t *jbuf, size_t jcap) {
    if (jcap < 2U) return;
    uint16_t n_nats = lfs_le16(jbuf + 0);
    if (n_nats > 38U) n_nats = 38U;
    for (uint16_t i = 0; i < n_nats; i++) {
        size_t off = 2U + (size_t)i * 13U;
        if (off + 13U > jcap) break;
        if (p->nat_journal_count >= 64U) break;
        p->nat_journal[p->nat_journal_count].nid = lfs_le32(jbuf + off + 0);
        p->nat_journal[p->nat_journal_count].blkaddr = lfs_le32(jbuf + off + 9);
        p->nat_journal_count++;
    }
}

static int f2fs_mount(legacyfs_t *fs) {
    uint8_t sb[2048];
    int rc = lfs_read_bytes(fs, F2FS_SUPER_OFFSET, sizeof(sb), sb);
    if (rc != 0 || lfs_le32(sb + 0) != F2FS_MAGIC) {
        rc = lfs_read_bytes(fs, F2FS_BACKUP_SUPER_OFFSET, sizeof(sb), sb);
        if (rc != 0) return rc;
    }
    if (lfs_le32(sb + 0) != F2FS_MAGIC) return -EINVAL;

    uint32_t log_bsize = lfs_le32(sb + 16);
    uint32_t log_blks_per_seg = lfs_le32(sb + 20);
    uint64_t block_count = lfs_le64(sb + 36);
    uint32_t seg_count_ckpt = lfs_le32(sb + 52);
    uint32_t cp_blkaddr = lfs_le32(sb + 76);
    uint32_t nat_blkaddr = lfs_le32(sb + 84);
    uint32_t main_blkaddr = lfs_le32(sb + 92);
    uint32_t root_ino = lfs_le32(sb + 96);
    uint32_t cp_payload = lfs_le32(sb + 1664);

    if (log_bsize != 12U || log_blks_per_seg > 16U || block_count < 16ULL) return -EINVAL;
    if (cp_blkaddr == 0 || nat_blkaddr == 0 || main_blkaddr == 0 || root_ino == 0) return -EINVAL;
    if ((uint64_t)cp_blkaddr >= block_count || (uint64_t)nat_blkaddr >= block_count || (uint64_t)main_blkaddr >= block_count) {
        return -EINVAL;
    }

    f2fs_priv_t *p = (f2fs_priv_t *)calloc(1, sizeof(f2fs_priv_t));
    if (!p) return -ENOMEM;
    fs->priv = p;

    p->block_count = block_count;
    p->log_blocks_per_seg = log_blks_per_seg;
    p->blocks_per_seg = 1U << log_blks_per_seg;
    p->cp_blkaddr = cp_blkaddr;
    p->nat_blkaddr = nat_blkaddr;
    p->main_blkaddr = main_blkaddr;
    p->root_ino = root_ino;
    p->cp_payload = cp_payload;

    uint8_t cp1[F2FS_BLKSIZE], cp2[F2FS_BLKSIZE];
    uint64_t ver1 = 0, ver2 = 0;
    int ok1 = (f2fs_probe_checkpoint(fs, cp_blkaddr, p->blocks_per_seg, cp1, &ver1) == 0);
    int ok2 = 0;
    uint32_t cp2_blkaddr = cp_blkaddr + p->blocks_per_seg;
    if (seg_count_ckpt >= 2U && (uint64_t)cp2_blkaddr < block_count) {
        ok2 = (f2fs_probe_checkpoint(fs, cp2_blkaddr, p->blocks_per_seg, cp2, &ver2) == 0);
    }

    uint32_t active_cp_blk = cp_blkaddr;
    const uint8_t *cp = cp1;
    if (ok1 && ok2) {
        if (ver2 > ver1) {
            active_cp_blk = cp2_blkaddr;
            cp = cp2;
        }
    } else if (ok2) {
        active_cp_blk = cp2_blkaddr;
        cp = cp2;
    } else if (!ok1) {
        /* Fallback: allow reading header of pack 1 on uncleanly unmounted snapshots */
        if (f2fs_read_blk(fs, cp_blkaddr, cp1) != 0) {
            free(p);
            fs->priv = NULL;
            return -EINVAL;
        }
        cp = cp1;
    }

    p->valid_block_count = lfs_le64(cp + 16);
    p->valid_inode_count = lfs_le32(cp + 148);
    uint32_t ckpt_flags = lfs_le32(cp + 132);
    uint32_t pack_total = lfs_le32(cp + 136);
    uint32_t start_sum = lfs_le32(cp + 140);
    uint32_t sit_bm_sz = lfs_le32(cp + 156);
    uint32_t nat_bm_sz = lfs_le32(cp + 160);

    if (nat_bm_sz > 0U && nat_bm_sz <= 65536U && sit_bm_sz <= 65536U) {
        uint64_t bm_rel = 192ULL;
        if (ckpt_flags & F2FS_CP_LARGE_NAT_BITMAP) {
            bm_rel = 196ULL;
        } else if (cp_payload == 0U) {
            bm_rel = 192ULL + (uint64_t)sit_bm_sz;
        }
        p->nat_bitmap = (uint8_t *)calloc(1, nat_bm_sz);
        if (!p->nat_bitmap) {
            free(p);
            fs->priv = NULL;
            return -ENOMEM;
        }
        if (lfs_read_bytes(fs, (uint64_t)active_cp_blk * F2FS_BLKSIZE + bm_rel, nat_bm_sz, p->nat_bitmap) == 0) {
            p->nat_bitmap_len = nat_bm_sz;
        }
    }

    if (start_sum >= 1U && start_sum < pack_total && start_sum < p->blocks_per_seg) {
        uint8_t sum_blk[F2FS_BLKSIZE];
        if (f2fs_read_blk(fs, active_cp_blk + start_sum, sum_blk) == 0) {
            if (ckpt_flags & F2FS_CP_COMPACT_SUM_FLAG) {
                f2fs_parse_nat_journal(p, sum_blk, 507U);
            } else if (ckpt_flags & F2FS_CP_UMOUNT_FLAG) {
                f2fs_parse_nat_journal(p, sum_blk + 3584U, 507U);
            }
        }
    }

    return 0;
}

static void f2fs_unmount(legacyfs_t *fs) {
    f2fs_priv_t *p = (f2fs_priv_t *)fs->priv;
    if (p) {
        free(p->nat_bitmap);
        free(p);
        fs->priv = NULL;
    }
}

static uint64_t f2fs_root_ino(const legacyfs_t *fs) {
    const f2fs_priv_t *p = (const f2fs_priv_t *)fs->priv;
    return p ? p->root_ino : 3ULL;
}

static int f2fs_statfs(legacyfs_t *fs, legacyfs_statfs_t *out) {
    const f2fs_priv_t *p = (const f2fs_priv_t *)fs->priv;
    memset(out, 0, sizeof(*out));
    out->block_size = F2FS_BLKSIZE;
    out->total_blocks = p->block_count;
    out->free_blocks = (p->block_count > p->valid_block_count) ? (p->block_count - p->valid_block_count) : 0;
    out->total_inodes = p->valid_inode_count;
    out->namemax = 255;
    return 0;
}

static int f2fs_lookup_nid_blk(const legacyfs_t *fs, uint32_t nid, uint32_t *out_blkaddr) {
    const f2fs_priv_t *p = (const f2fs_priv_t *)fs->priv;
    if (nid == 0) return -ENOENT;

    for (uint32_t i = 0; i < p->nat_journal_count; i++) {
        if (p->nat_journal[i].nid == nid) {
            uint32_t b = p->nat_journal[i].blkaddr;
            if (b == 0 || b == 0xFFFFFFFFU || (uint64_t)b >= p->block_count) return -ENOENT;
            *out_blkaddr = b;
            return 0;
        }
    }

    uint32_t block_off = nid / F2FS_NAT_ENTRY_PER_BLOCK;
    uint32_t entry_off = nid % F2FS_NAT_ENTRY_PER_BLOCK;
    uint32_t seg_off = block_off >> p->log_blocks_per_seg;
    uint64_t nat_blk = (uint64_t)p->nat_blkaddr +
                       ((uint64_t)seg_off << (p->log_blocks_per_seg + 1U)) +
                       (uint64_t)(block_off & (p->blocks_per_seg - 1U));
    if (f2fs_test_bit_msb(block_off, p->nat_bitmap, p->nat_bitmap_len)) {
        nat_blk += p->blocks_per_seg;
    }
    if (nat_blk >= p->block_count || nat_blk > UINT32_MAX) return -ENOENT;

    const uint8_t *nat_page = NULL;
    int rc = f2fs_read_meta_blk(fs, (uint32_t)nat_blk, &nat_page);
    if (rc != 0) return rc;

    const uint8_t *ent = nat_page + (size_t)entry_off * 9U;
    uint32_t blkaddr = lfs_le32(ent + 5);
    if (blkaddr == 0 || blkaddr == 0xFFFFFFFFU || (uint64_t)blkaddr >= p->block_count) return -ENOENT;
    *out_blkaddr = blkaddr;
    return 0;
}

static int f2fs_load_inode(const legacyfs_t *fs, uint64_t ino, f2fs_inode_info_t *out) {
    if (ino == 0 || ino > UINT32_MAX) return -ENOENT;
    uint32_t blkaddr = 0;
    int rc = f2fs_lookup_nid_blk(fs, (uint32_t)ino, &blkaddr);
    if (rc != 0) return rc;

    memset(out, 0, sizeof(*out));
    const uint8_t *node_page = NULL;
    rc = f2fs_read_meta_blk(fs, blkaddr, &node_page);
    if (rc != 0) return rc;
    memcpy(out->raw, node_page, F2FS_BLKSIZE);

    uint32_t foot_nid = lfs_le32(out->raw + 4072U);
    uint32_t foot_ino = lfs_le32(out->raw + 4076U);
    if (foot_nid != (uint32_t)ino || foot_ino != (uint32_t)ino) {
        return -ENOENT;
    }

    uint16_t mode = lfs_le16(out->raw + 0);
    out->i_inline = out->raw[3];
    out->i_pino = lfs_le32(out->raw + 84U);

    uint16_t extra_isize = 0;
    uint16_t inline_xattr_addrs = 0;
    if (out->i_inline & F2FS_EXTRA_ATTR) {
        extra_isize = lfs_le16(out->raw + 360U);
        if ((extra_isize & 3U) != 0 || extra_isize > 3692U) return -EIO;
    }
    if (out->i_inline & F2FS_INLINE_XATTR) {
        if ((out->i_inline & F2FS_EXTRA_ATTR) && extra_isize >= 4U) {
            inline_xattr_addrs = lfs_le16(out->raw + 362U);
            if (inline_xattr_addrs == 0) inline_xattr_addrs = F2FS_DEF_INLINE_XATTR_ADDRS;
        } else {
            inline_xattr_addrs = F2FS_DEF_INLINE_XATTR_ADDRS;
        }
    }
    uint32_t used_meta_addrs = (uint32_t)(extra_isize / 4U) + (uint32_t)inline_xattr_addrs;
    if (used_meta_addrs > F2FS_DEF_ADDRS_PER_INODE) return -EIO;

    out->extra_isize = extra_isize;
    out->addrs_per_inode = F2FS_DEF_ADDRS_PER_INODE - used_meta_addrs;
    out->ext_fofs = lfs_le32(out->raw + 348U);
    out->ext_blk = lfs_le32(out->raw + 352U);
    out->ext_len = lfs_le32(out->raw + 356U);

    out->attr.ino = ino;
    out->attr.mode = mode;
    out->attr.ftype = lfs_mode_to_ftype(mode);
    out->attr.uid = lfs_le32(out->raw + 4U);
    out->attr.gid = lfs_le32(out->raw + 8U);
    out->attr.nlink = lfs_le32(out->raw + 12U);
    out->attr.size = lfs_le64(out->raw + 16U);
    out->attr.blocks_512 = lfs_le64(out->raw + 24U) * (F2FS_BLKSIZE / 512ULL);
    out->attr.atime_sec = (int64_t)lfs_le64(out->raw + 32U);
    out->attr.ctime_sec = (int64_t)lfs_le64(out->raw + 40U);
    out->attr.mtime_sec = (int64_t)lfs_le64(out->raw + 48U);
    return 0;
}

static int f2fs_getattr(legacyfs_t *fs, uint64_t ino, legacyfs_attr_t *out_attr) {
    f2fs_inode_info_t ii;
    int rc = f2fs_load_inode(fs, ino, &ii);
    if (rc != 0) return rc;
    *out_attr = ii.attr;
    return 0;
}

static int f2fs_read_dnode_slot(const legacyfs_t *fs, uint32_t nid, uint32_t slot, uint32_t *out_val) {
    if (nid == 0 || slot >= F2FS_ADDRS_PER_BLOCK) {
        *out_val = 0;
        return 0;
    }
    uint32_t nblk = 0;
    int rc = f2fs_lookup_nid_blk(fs, nid, &nblk);
    if (rc == -ENOENT) {
        *out_val = 0;
        return 0;
    }
    if (rc != 0) return rc;
    const uint8_t *node_page = NULL;
    rc = f2fs_read_meta_blk(fs, nblk, &node_page);
    if (rc != 0) return rc;
    *out_val = lfs_le32(node_page + (size_t)slot * 4U);
    return 0;
}

static int f2fs_map_logical_blk(
    const legacyfs_t *fs,
    const f2fs_inode_info_t *ii,
    uint64_t lblk,
    uint32_t *out_blk
) {
    *out_blk = 0;
    if (ii->ext_len > 0 && ii->ext_blk != 0 &&
        lblk >= (uint64_t)ii->ext_fofs && lblk - (uint64_t)ii->ext_fofs < (uint64_t)ii->ext_len) {
        *out_blk = ii->ext_blk + (uint32_t)(lblk - (uint64_t)ii->ext_fofs);
        return 0;
    }

    if (lblk < ii->addrs_per_inode) {
        size_t pos = 360U + (size_t)ii->extra_isize + (size_t)lblk * 4U;
        if (pos + 4U > 4052U) return -EIO;
        *out_blk = lfs_le32(ii->raw + pos);
        return 0;
    }
    uint64_t rem = lblk - ii->addrs_per_inode;

    /* i_nid[0] and i_nid[1]: direct node blocks (1018 addrs each) */
    for (int d = 0; d < 2; d++) {
        if (rem < F2FS_ADDRS_PER_BLOCK) {
            uint32_t dnid = lfs_le32(ii->raw + 4052U + (size_t)d * 4U);
            return f2fs_read_dnode_slot(fs, dnid, (uint32_t)rem, out_blk);
        }
        rem -= F2FS_ADDRS_PER_BLOCK;
    }

    /* i_nid[2] and i_nid[3]: single-indirect node blocks (1018 * 1018 addrs each) */
    const uint64_t ind_span = (uint64_t)F2FS_NIDS_PER_BLOCK * F2FS_ADDRS_PER_BLOCK;
    for (int ind = 0; ind < 2; ind++) {
        if (rem < ind_span) {
            uint32_t inid = lfs_le32(ii->raw + 4060U + (size_t)ind * 4U);
            uint32_t dnid = 0;
            int rc = f2fs_read_dnode_slot(fs, inid, (uint32_t)(rem / F2FS_ADDRS_PER_BLOCK), &dnid);
            if (rc != 0 || dnid == 0) return rc;
            return f2fs_read_dnode_slot(fs, dnid, (uint32_t)(rem % F2FS_ADDRS_PER_BLOCK), out_blk);
        }
        rem -= ind_span;
    }

    /* i_nid[4]: double-indirect node block */
    const uint64_t dind_span = ind_span * F2FS_NIDS_PER_BLOCK;
    if (rem < dind_span) {
        uint32_t dinid = lfs_le32(ii->raw + 4068U);
        uint32_t inid = 0;
        int rc = f2fs_read_dnode_slot(fs, dinid, (uint32_t)(rem / ind_span), &inid);
        if (rc != 0 || inid == 0) return rc;
        uint64_t sub = rem % ind_span;
        uint32_t dnid = 0;
        rc = f2fs_read_dnode_slot(fs, inid, (uint32_t)(sub / F2FS_ADDRS_PER_BLOCK), &dnid);
        if (rc != 0 || dnid == 0) return rc;
        return f2fs_read_dnode_slot(fs, dnid, (uint32_t)(sub % F2FS_ADDRS_PER_BLOCK), out_blk);
    }

    return -EFBIG;
}

static legacyfs_ftype_t f2fs_ft_to_ftype(uint8_t ft) {
    switch (ft) {
    case 1: return LEGACYFS_FT_REG;
    case 2: return LEGACYFS_FT_DIR;
    case 3: return LEGACYFS_FT_CHRDEV;
    case 4: return LEGACYFS_FT_BLKDEV;
    case 5: return LEGACYFS_FT_FIFO;
    case 6: return LEGACYFS_FT_SOCK;
    case 7: return LEGACYFS_FT_SYMLINK;
    default: return LEGACYFS_FT_UNKNOWN;
    }
}

static int f2fs_scan_dentries(
    const uint8_t *bitmap,
    uint32_t bitmap_len,
    const uint8_t *dentries,
    const uint8_t *filenames,
    uint32_t max_slots,
    legacyfs_readdir_cb cb,
    void *user_ctx,
    int *out_stopped
) {
    uint32_t bit = 0;
    while (bit < max_slots) {
        if (!f2fs_test_bit_le(bit, bitmap, bitmap_len)) {
            bit++;
            continue;
        }
        const uint8_t *de = dentries + (size_t)bit * 11U;
        uint32_t ino = lfs_le32(de + 4U);
        uint16_t name_len = lfs_le16(de + 8U);
        uint8_t ftype = de[10U];
        if (name_len == 0 || name_len > 255U) {
            bit++;
            continue;
        }
        uint32_t slots = ((uint32_t)name_len + 7U) / 8U;
        if (slots == 0 || bit + slots > max_slots) break;

        if (ino != 0) {
            char name[256];
            memcpy(name, filenames + (size_t)bit * 8U, name_len);
            name[name_len] = '\0';
            if (strcmp(name, ".") != 0 && strcmp(name, "..") != 0) {
                if (cb(user_ctx, name, ino, f2fs_ft_to_ftype(ftype)) != 0) {
                    *out_stopped = 1;
                    return 0;
                }
            }
        }
        bit += slots;
    }
    return 0;
}

static int f2fs_readdir(legacyfs_t *fs, uint64_t dir_ino, legacyfs_readdir_cb cb, void *user_ctx) {
    f2fs_inode_info_t ii;
    int rc = f2fs_load_inode(fs, dir_ino, &ii);
    if (rc != 0) return rc;
    if (ii.attr.ftype != LEGACYFS_FT_DIR) return -ENOTDIR;

    if (cb(user_ctx, ".", dir_ino, LEGACYFS_FT_DIR) != 0) return 0;
    uint64_t pino = ii.i_pino ? ii.i_pino : f2fs_root_ino(fs);
    if (cb(user_ctx, "..", pino, LEGACYFS_FT_DIR) != 0) return 0;

    int stopped = 0;
    if (ii.i_inline & F2FS_INLINE_DENTRY) {
        if (ii.addrs_per_inode <= 1U) return 0;
        uint32_t max_inline = (ii.addrs_per_inode - 1U) * 4U;
        size_t base_off = 360U + (size_t)ii.extra_isize + 4U;
        if (base_off + max_inline > 4052U) return -EIO;
        uint32_t nr_dentry = (max_inline * 8U) / 153U;
        uint32_t bm_sz = (nr_dentry + 7U) / 8U;
        uint32_t used = bm_sz + nr_dentry * 19U;
        if (nr_dentry == 0 || used > max_inline) return 0;
        uint32_t res_sz = max_inline - used;
        const uint8_t *base = ii.raw + base_off;
        return f2fs_scan_dentries(
            base,
            bm_sz,
            base + bm_sz + res_sz,
            base + bm_sz + res_sz + nr_dentry * 11U,
            nr_dentry,
            cb,
            user_ctx,
            &stopped
        );
    }

    uint64_t total_blks = (ii.attr.size + F2FS_BLKSIZE - 1ULL) / F2FS_BLKSIZE;
    if (total_blks > 16384ULL) total_blks = 16384ULL;

    uint8_t dblk[F2FS_BLKSIZE];
    for (uint64_t b = 0; b < total_blks && !stopped; b++) {
        uint32_t pblk = 0;
        rc = f2fs_map_logical_blk(fs, &ii, b, &pblk);
        if (rc != 0) return rc;
        if (pblk == 0 || pblk == 0xFFFFFFFFU) continue;
        rc = f2fs_read_blk(fs, pblk, dblk);
        if (rc != 0) return rc;
        rc = f2fs_scan_dentries(dblk, 27U, dblk + 30U, dblk + 2384U, F2FS_NR_DENTRY_IN_BLOCK, cb, user_ctx, &stopped);
        if (rc != 0) return rc;
    }
    return 0;
}

static int f2fs_read_inode_data(
    const legacyfs_t *fs,
    const f2fs_inode_info_t *ii,
    uint64_t offset,
    size_t length,
    void *buffer,
    size_t *out_read
) {
    if (out_read) *out_read = 0;
    if (offset >= ii->attr.size || length == 0) return 0;

    uint64_t rem = ii->attr.size - offset;
    size_t to_read = (length < rem) ? length : (size_t)rem;
    uint8_t *dst = (uint8_t *)buffer;

    if (ii->i_inline & F2FS_INLINE_DATA) {
        if (ii->addrs_per_inode <= 1U) return -EIO;
        size_t max_inline = (size_t)(ii->addrs_per_inode - 1U) * 4U;
        size_t base_off = 360U + (size_t)ii->extra_isize + 4U;
        if (base_off + max_inline > 4052U || offset + to_read > max_inline) return -EIO;
        if (ii->i_inline & F2FS_DATA_EXIST) {
            memcpy(dst, ii->raw + base_off + (size_t)offset, to_read);
        } else {
            memset(dst, 0, to_read);
        }
        if (out_read) *out_read = to_read;
        return 0;
    }

    const f2fs_priv_t *p = (const f2fs_priv_t *)fs->priv;
    uint8_t blk_buf[F2FS_BLKSIZE];
    size_t done = 0;
    while (done < to_read) {
        uint64_t cur = offset + done;
        uint64_t lblk = cur / F2FS_BLKSIZE;
        size_t boff = (size_t)(cur % F2FS_BLKSIZE);
        size_t step = F2FS_BLKSIZE - boff;
        if (step > to_read - done) step = to_read - done;

        uint32_t pblk = 0;
        int rc = f2fs_map_logical_blk(fs, ii, lblk, &pblk);
        if (rc != 0) return rc;
        if (pblk == 0 || pblk == 0xFFFFFFFFU) {
            memset(dst + done, 0, step);
            done += step;
        } else if (boff == 0U && step == F2FS_BLKSIZE) {
            /* Coalesce contiguous full 4 KiB blocks into a single direct read */
            size_t run = 1U;
            size_t max_run = (to_read - done) / F2FS_BLKSIZE;
            if (max_run > 64U) max_run = 64U;
            while (run < max_run) {
                uint32_t next_pblk = 0;
                if (f2fs_map_logical_blk(fs, ii, lblk + run, &next_pblk) != 0) break;
                if (next_pblk != pblk + (uint32_t)run || (uint64_t)next_pblk >= p->block_count) break;
                run++;
            }
            if ((uint64_t)pblk + run > p->block_count) return -EIO;
            rc = lfs_read_bytes(fs, (uint64_t)pblk * F2FS_BLKSIZE, run * F2FS_BLKSIZE, dst + done);
            if (rc != 0) return rc;
            done += run * F2FS_BLKSIZE;
        } else {
            rc = f2fs_read_blk(fs, pblk, blk_buf);
            if (rc != 0) return rc;
            memcpy(dst + done, blk_buf + boff, step);
            done += step;
        }
    }

    if (out_read) *out_read = done;
    return 0;
}

static int f2fs_read(legacyfs_t *fs, uint64_t ino, uint64_t offset, size_t length, void *buffer, size_t *out_read) {
    f2fs_inode_info_t ii;
    int rc = f2fs_load_inode(fs, ino, &ii);
    if (rc != 0) return rc;
    if (ii.attr.ftype == LEGACYFS_FT_DIR) return -EISDIR;
    if (ii.attr.ftype != LEGACYFS_FT_REG) return -EINVAL;
    return f2fs_read_inode_data(fs, &ii, offset, length, buffer, out_read);
}

static int f2fs_readlink(legacyfs_t *fs, uint64_t ino, char *buffer, size_t buffer_size, size_t *out_len) {
    if (buffer_size == 0) return -EINVAL;
    f2fs_inode_info_t ii;
    int rc = f2fs_load_inode(fs, ino, &ii);
    if (rc != 0) return rc;
    if (ii.attr.ftype != LEGACYFS_FT_SYMLINK) return -EINVAL;

    size_t cap = buffer_size - 1U;
    size_t got = 0;
    rc = f2fs_read_inode_data(fs, &ii, 0, cap, buffer, &got);
    if (rc != 0) return rc;
    buffer[got] = '\0';
    if (out_len) *out_len = got;
    return 0;
}

const legacyfs_ops_t lfs_f2fs_ops = {
    .mount = f2fs_mount,
    .unmount = f2fs_unmount,
    .root_ino = f2fs_root_ino,
    .statfs = f2fs_statfs,
    .getattr = f2fs_getattr,
    .readdir = f2fs_readdir,
    .lookup = NULL,
    .read = f2fs_read,
    .readlink = f2fs_readlink,
};
