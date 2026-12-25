#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "legacyfs.h"
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <zlib.h>

extern int lfs_zstd_decompress(
    const uint8_t *src,
    size_t src_len,
    uint8_t *dst,
    size_t dst_cap,
    size_t *out_len
);

typedef struct {
    uint8_t *data;
    size_t size;
} mem_img_t;

static int mem_read_cb(void *ctx, uint64_t offset, size_t length, void *buffer) {
    const mem_img_t *m = (const mem_img_t *)ctx;
    if (offset > m->size || m->size - (size_t)offset < length) {
        return EIO;
    }
    memcpy(buffer, m->data + offset, length);
    return 0;
}

static void put_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)(v >> 8);
}
static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}
static void put_le64(uint8_t *p, uint64_t v) {
    put_le32(p, (uint32_t)(v & 0xFFFFFFFFULL));
    put_le32(p + 4, (uint32_t)(v >> 32));
}
static void put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)(v & 0xFFU);
}
static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFU);
    p[1] = (uint8_t)((v >> 16) & 0xFFU);
    p[2] = (uint8_t)((v >> 8) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}
static void put_be64(uint8_t *p, uint64_t v) {
    put_be32(p, (uint32_t)(v >> 32));
    put_be32(p + 4, (uint32_t)(v & 0xFFFFFFFFULL));
}

static void verify_file_and_link(
    const mem_img_t *img,
    legacyfs_kind_t expected_kind,
    const char *file_path,
    const char *expected_text,
    const char *link_path,
    const char *expected_target
) {
    legacyfs_probe_info_t pinfo;
    int prc = legacyfs_probe_io(mem_read_cb, (void *)img, img->size, &pinfo);
    assert(prc == 0);
    assert(pinfo.kind == expected_kind);
    assert(pinfo.can_mount_ro == 1);

    legacyfs_t *fs = NULL;
    int orc = legacyfs_open_io(mem_read_cb, (void *)img, img->size, LEGACYFS_KIND_UNKNOWN, &fs);
    assert(orc == 0 && fs != NULL);

    uint64_t fino = 0;
    assert(legacyfs_lookup_path(fs, file_path, &fino) == 0);

    legacyfs_attr_t fattr;
    assert(legacyfs_getattr(fs, fino, &fattr) == 0);
    assert(fattr.ftype == LEGACYFS_FT_REG);
    assert(fattr.size == strlen(expected_text));

    char buf[16384];
    size_t got = 0;
    assert(legacyfs_read(fs, fino, 0, sizeof(buf) - 1, buf, &got) == 0);
    assert(got == strlen(expected_text));
    buf[got] = '\0';
    assert(memcmp(buf, expected_text, got) == 0);

    /* Verify non-zero offset read */
    if (got > 5) {
        char sub[16384];
        size_t sgot = 0;
        assert(legacyfs_read(fs, fino, 3, got - 3, sub, &sgot) == 0);
        assert(sgot == got - 3);
        assert(memcmp(sub, expected_text + 3, sgot) == 0);
    }

    if (link_path && expected_target) {
        uint64_t lino = 0;
        assert(legacyfs_lookup_path(fs, link_path, &lino) == 0);
        char lbuf[256];
        size_t lgot = 0;
        assert(legacyfs_readlink(fs, lino, lbuf, sizeof(lbuf), &lgot) == 0);
        assert(strcmp(lbuf, expected_target) == 0);
    }

    legacyfs_close(fs);
}

/* 1. Synthetic ReiserFS 3.6 test (2-level S+tree: internal root -> 2 leaves, tail-packed + indirect file + symlink) */
static void rfs_put_v2_key(uint8_t *k, uint32_t dir_id, uint32_t obj_id, uint64_t off, uint64_t type) {
    put_le32(k + 0, dir_id);
    put_le32(k + 4, obj_id);
    put_le64(k + 8, (off & 0x0FFFFFFFFFFFFFFFULL) | (type << 60));
}

static void rfs_put_sd_v2(uint8_t *b, uint16_t mode, uint64_t size) {
    memset(b, 0, 44);
    put_le16(b + 0, mode);
    put_le32(b + 4, 1);
    put_le64(b + 8, size);
    put_le32(b + 16, 1000);
    put_le32(b + 20, 1000);
    put_le32(b + 28, 1700000000U);
}

static void test_reiserfs_v36(void) {
    const size_t bsize = 4096;
    const uint32_t nblocks = 64;
    mem_img_t img = { (uint8_t *)calloc(nblocks, bsize), nblocks * bsize };

    /* Superblock at block 16 (65536) */
    uint8_t *sb = img.data + 65536;
    put_le32(sb + 0, nblocks);
    put_le32(sb + 4, 40);
    put_le32(sb + 8, 20);      /* root internal node at block 20 */
    put_le16(sb + 40, 3);
    put_le16(sb + 44, bsize);
    put_le16(sb + 50, 1);
    memcpy(sb + 52, "ReIsEr2Fs", 9);
    memcpy(sb + 100, "RFS_ARCHIVE", 11);

    /* Internal node at block 20: 1 delimiter key (2, 10, 0, 0), 2 children: leaf 21 and leaf 22 */
    uint8_t *inode = img.data + 20 * bsize;
    put_le16(inode + 0, 2); /* level 2 = internal */
    put_le16(inode + 2, 1); /* 1 key -> 2 disk_children */
    rfs_put_v2_key(inode + 24, 2, 10, 0, 0);
    put_le32(inode + 24 + 16 + 0, 21); /* child 0 = block 21 */
    put_le32(inode + 24 + 16 + 8, 22); /* child 1 = block 22 */

    /* Leaf 21: root dir (1, 2) stat_data + direntry ("readme.txt"->(2,10), "big.bin"->(2,11), "rel.lnk"->(2,12)) */
    uint8_t *l1 = img.data + 21 * bsize;
    put_le16(l1 + 0, 1);
    put_le16(l1 + 2, 2);

    uint16_t loc0 = 3800;
    rfs_put_sd_v2(l1 + loc0, S_IFDIR | 0755, 96);
    uint8_t *ih0 = l1 + 24;
    rfs_put_v2_key(ih0, 1, 2, 0, 0);
    put_le16(ih0 + 18, 44);
    put_le16(ih0 + 20, loc0);
    put_le16(ih0 + 22, 1);

    /* Build direntry item: 3 entries (3 * 16 = 48B headers + names packed from end) */
    uint16_t dlen = 112;
    uint16_t loc1 = 3600;
    uint8_t *dbody = l1 + loc1;
    /* Entry 0 name at [96..112): "readme.txt\0" */
    /* Entry 1 name at [80..96):  "big.bin\0" */
    /* Entry 2 name at [64..80):  "rel.lnk\0" */
    strcpy((char *)dbody + 96, "readme.txt");
    strcpy((char *)dbody + 80, "big.bin");
    strcpy((char *)dbody + 64, "rel.lnk");

    put_le32(dbody + 0 + 4, 2); put_le32(dbody + 0 + 8, 10); put_le16(dbody + 0 + 12, 96); put_le16(dbody + 0 + 14, 4);
    put_le32(dbody + 16 + 4, 2); put_le32(dbody + 16 + 8, 11); put_le16(dbody + 16 + 12, 80); put_le16(dbody + 16 + 14, 4);
    put_le32(dbody + 32 + 4, 2); put_le32(dbody + 32 + 8, 12); put_le16(dbody + 32 + 12, 64); put_le16(dbody + 32 + 14, 4);

    uint8_t *ih1 = l1 + 48;
    rfs_put_v2_key(ih1, 1, 2, 1, 3);
    put_le16(ih1 + 16, 3);
    put_le16(ih1 + 18, dlen);
    put_le16(ih1 + 20, loc1);
    put_le16(ih1 + 22, 1);

    /* Leaf 22: (2,10) tail-packed file, (2,11) 2-block indirect file, (2,12) symlink */
    const char *txt = "ReiserFS v3.6 tail-packed direct item payload";
    size_t txt_len = strlen(txt);
    uint8_t *l2 = img.data + 22 * bsize;
    put_le16(l2 + 0, 1);
    put_le16(l2 + 2, 6);

    /* Item 0: (2,10) stat_data */
    rfs_put_sd_v2(l2 + 3900, S_IFREG | 0644, txt_len);
    rfs_put_v2_key(l2 + 24 + 0 * 24, 2, 10, 0, 0);
    put_le16(l2 + 24 + 0 * 24 + 18, 44); put_le16(l2 + 24 + 0 * 24 + 20, 3900); put_le16(l2 + 24 + 0 * 24 + 22, 1);

    /* Item 1: (2,10) direct item at offset 1 */
    memcpy(l2 + 3800, txt, txt_len);
    rfs_put_v2_key(l2 + 24 + 1 * 24, 2, 10, 1, 2);
    put_le16(l2 + 24 + 1 * 24 + 18, (uint16_t)txt_len); put_le16(l2 + 24 + 1 * 24 + 20, 3800); put_le16(l2 + 24 + 1 * 24 + 22, 1);

    /* Item 2 & 3: (2,11) indirect file spanning blocks 30 & 31 (5000 bytes) */
    char big_expected[5001];
    for (int i = 0; i < 5000; i++) big_expected[i] = (char)('A' + (i % 26));
    big_expected[5000] = '\0';
    memcpy(img.data + 30 * bsize, big_expected, 4096);
    memcpy(img.data + 31 * bsize, big_expected + 4096, 5000 - 4096);

    rfs_put_sd_v2(l2 + 3700, S_IFREG | 0644, 5000);
    rfs_put_v2_key(l2 + 24 + 2 * 24, 2, 11, 0, 0);
    put_le16(l2 + 24 + 2 * 24 + 18, 44); put_le16(l2 + 24 + 2 * 24 + 20, 3700); put_le16(l2 + 24 + 2 * 24 + 22, 1);

    put_le32(l2 + 3680, 30);
    put_le32(l2 + 3684, 31);
    rfs_put_v2_key(l2 + 24 + 3 * 24, 2, 11, 1, 1);
    put_le16(l2 + 24 + 3 * 24 + 18, 8); put_le16(l2 + 24 + 3 * 24 + 20, 3680); put_le16(l2 + 24 + 3 * 24 + 22, 1);

    /* Item 4 & 5: (2,12) symlink -> "readme.txt" */
    const char *lnk = "readme.txt";
    rfs_put_sd_v2(l2 + 3600, S_IFLNK | 0777, strlen(lnk));
    rfs_put_v2_key(l2 + 24 + 4 * 24, 2, 12, 0, 0);
    put_le16(l2 + 24 + 4 * 24 + 18, 44); put_le16(l2 + 24 + 4 * 24 + 20, 3600); put_le16(l2 + 24 + 4 * 24 + 22, 1);

    memcpy(l2 + 3560, lnk, strlen(lnk));
    rfs_put_v2_key(l2 + 24 + 5 * 24, 2, 12, 1, 2);
    put_le16(l2 + 24 + 5 * 24 + 18, (uint16_t)strlen(lnk)); put_le16(l2 + 24 + 5 * 24 + 20, 3560); put_le16(l2 + 24 + 5 * 24 + 22, 1);

    verify_file_and_link(&img, LEGACYFS_KIND_REISERFS, "/readme.txt", txt, "/rel.lnk", lnk);
    verify_file_and_link(&img, LEGACYFS_KIND_REISERFS, "/big.bin", big_expected, NULL, NULL);
    free(img.data);
}

/* 2. Synthetic Minix v3 test */
static void test_minix_v3(void) {
    const size_t bsize = 1024;
    mem_img_t img = { (uint8_t *)calloc(32, bsize), 32 * bsize };
    uint8_t *sb = img.data + 1024;
    put_le32(sb + 0, 16);     /* ninodes */
    put_le16(sb + 6, 1);      /* imap = 1 blk */
    put_le16(sb + 8, 1);      /* zmap = 1 blk */
    put_le16(sb + 12, 0);     /* log_zone_size = 0 */
    put_le32(sb + 20, 32);    /* zones */
    put_le16(sb + 24, 0x4D5AU);
    put_le16(sb + 28, bsize);

    /* Inode table starts at block (2 + 1 + 1) = 4 */
    uint8_t *itab = img.data + 4 * bsize;
    /* Inode 1: root dir (size = 4 * 64 = 256, zone[0] = 8) */
    put_le16(itab + 0 * 64 + 0, S_IFDIR | 0755);
    put_le16(itab + 0 * 64 + 2, 2);
    put_le32(itab + 0 * 64 + 8, 4 * 64);
    put_le32(itab + 0 * 64 + 24, 8);

    const char *msg = "Hello from Minix v3 filesystem!";
    /* Inode 2: regular file at zone 9 */
    put_le16(itab + 1 * 64 + 0, S_IFREG | 0644);
    put_le16(itab + 1 * 64 + 2, 1);
    put_le32(itab + 1 * 64 + 8, (uint32_t)strlen(msg));
    put_le32(itab + 1 * 64 + 24, 9);
    memcpy(img.data + 9 * bsize, msg, strlen(msg));

    /* Inode 3: symlink at zone 10 */
    const char *lnk = "note.txt";
    put_le16(itab + 2 * 64 + 0, S_IFLNK | 0777);
    put_le16(itab + 2 * 64 + 2, 1);
    put_le32(itab + 2 * 64 + 8, (uint32_t)strlen(lnk));
    put_le32(itab + 2 * 64 + 24, 10);
    memcpy(img.data + 10 * bsize, lnk, strlen(lnk));

    uint8_t *dir = img.data + 8 * bsize;
    put_le32(dir + 0 * 64, 1); strcpy((char *)dir + 0 * 64 + 4, ".");
    put_le32(dir + 1 * 64, 1); strcpy((char *)dir + 1 * 64 + 4, "..");
    put_le32(dir + 2 * 64, 2); strcpy((char *)dir + 2 * 64 + 4, "note.txt");
    put_le32(dir + 3 * 64, 3); strcpy((char *)dir + 3 * 64 + 4, "ptr.lnk");

    verify_file_and_link(&img, LEGACYFS_KIND_MINIX, "/note.txt", msg, "/ptr.lnk", lnk);
    free(img.data);
}

/* 3. Synthetic SysV test */
static void test_sysv(void) {
    const size_t bsize = 1024;
    mem_img_t img = { (uint8_t *)calloc(16, bsize), 16 * bsize };
    uint8_t *sb = img.data + 512;
    put_le16(sb + 0, 4); /* isize = 4 -> inodes in blocks 2..3 */
    put_le32(sb + 4, 16);
    memcpy(sb + 492, "SYSV1", 5);
    put_le32(sb + 504, 0xFD187E20U);
    put_le32(sb + 508, 2); /* 1024B blocks */

    uint8_t *itab = img.data + 2 * bsize;
    /* Root is inode 2 (index 1) -> block 5 */
    uint8_t *ri = itab + 1 * 64;
    put_le16(ri + 0, S_IFDIR | 0755);
    put_le16(ri + 2, 2);
    put_le32(ri + 8, 64);
    ri[12] = 5;

    const char *msg = "System V UNIX file payload";
    /* File inode 3 (index 2) -> block 6 */
    uint8_t *fi = itab + 2 * 64;
    put_le16(fi + 0, S_IFREG | 0644);
    put_le16(fi + 2, 1);
    put_le32(fi + 8, (uint32_t)strlen(msg));
    fi[12] = 6;
    memcpy(img.data + 6 * bsize, msg, strlen(msg));

    /* Symlink inode 4 (index 3) -> block 7 */
    const char *lnk = "unix.txt";
    uint8_t *li = itab + 3 * 64;
    put_le16(li + 0, S_IFLNK | 0777);
    put_le16(li + 2, 1);
    put_le32(li + 8, (uint32_t)strlen(lnk));
    li[12] = 7;
    memcpy(img.data + 7 * bsize, lnk, strlen(lnk));

    uint8_t *dir = img.data + 5 * bsize;
    put_le16(dir + 0, 2); strcpy((char *)dir + 2, ".");
    put_le16(dir + 16, 2); strcpy((char *)dir + 18, "..");
    put_le16(dir + 32, 3); strcpy((char *)dir + 34, "unix.txt");
    put_le16(dir + 48, 4); strcpy((char *)dir + 50, "sym");

    verify_file_and_link(&img, LEGACYFS_KIND_SYSV, "/unix.txt", msg, "/sym", lnk);
    free(img.data);
}

/* 4. Synthetic CramFS test (with real zlib compression) */
static void cramfs_encode_inode(uint8_t out[12], uint16_t mode, uint32_t size, uint32_t namelen_bytes, uint32_t data_off_bytes) {
    put_le32(out + 0, (uint32_t)mode | (1000U << 16));
    put_le32(out + 4, (size & 0x00FFFFFFU) | (100U << 24));
    put_le32(out + 8, ((namelen_bytes >> 2) & 0x3FU) | ((data_off_bytes >> 2) << 6));
}

static void test_cramfs(void) {
    mem_img_t img = { (uint8_t *)calloc(1, 8192), 8192 };
    const char *msg = "Compressed ROMFS payload decompressed via zlib!";
    const char *lnk = "fw.txt";

    uLongf comp_file_len = 512;
    uint8_t comp_file[512];
    assert(compress2(comp_file, &comp_file_len, (const Bytef *)msg, (uLong)strlen(msg), Z_BEST_COMPRESSION) == Z_OK);

    uLongf comp_lnk_len = 512;
    uint8_t comp_lnk[512];
    assert(compress2(comp_lnk, &comp_lnk_len, (const Bytef *)lnk, (uLong)strlen(lnk), Z_BEST_COMPRESSION) == Z_OK);

    /* File data at 512: 4B end-ptr + comp_file */
    uint32_t file_off = 512;
    put_le32(img.data + file_off, file_off + 4U + (uint32_t)comp_file_len);
    memcpy(img.data + file_off + 4U, comp_file, comp_file_len);

    /* Symlink data at 1024: 4B end-ptr + comp_lnk */
    uint32_t lnk_off = 1024;
    put_le32(img.data + lnk_off, lnk_off + 4U + (uint32_t)comp_lnk_len);
    memcpy(img.data + lnk_off + 4U, comp_lnk, comp_lnk_len);

    /* Directory entries at 256: child 0 ("fw.txt", namelen_bytes=8 -> 12+8=20), child 1 ("s.lnk", namelen_bytes=8 -> 20) */
    uint32_t dir_off = 256;
    cramfs_encode_inode(img.data + dir_off, S_IFREG | 0644, (uint32_t)strlen(msg), 8, file_off);
    strcpy((char *)img.data + dir_off + 12, "fw.txt");

    cramfs_encode_inode(img.data + dir_off + 20, S_IFLNK | 0777, (uint32_t)strlen(lnk), 8, lnk_off);
    strcpy((char *)img.data + dir_off + 20 + 12, "s.lnk");

    /* Superblock at 0 */
    put_le32(img.data + 0, 0x28cd3d45U);
    put_le32(img.data + 4, 4096);
    memcpy(img.data + 16, "Compressed ROMFS", 16);
    strcpy((char *)img.data + 48, "CRAM_TEST");
    cramfs_encode_inode(img.data + 64, S_IFDIR | 0755, 40, 0, dir_off);

    verify_file_and_link(&img, LEGACYFS_KIND_CRAMFS, "/fw.txt", msg, "/s.lnk", lnk);
    free(img.data);
}

/* 5. Synthetic ROMFS test (including hardlink resolution) */
static void test_romfs(void) {
    mem_img_t img = { (uint8_t *)calloc(1, 4096), 4096 };
    memcpy(img.data, "-rom1fs-", 8);
    put_be32(img.data + 8, 2048);
    strcpy((char *)img.data + 16, "ROMVOL"); /* 6 chars -> padded to 16 -> root hdr at 32 */

    /* 32: root dir (type 1, spec_info = first child at 64) */
    put_be32(img.data + 32, 0U | 1U);
    put_be32(img.data + 36, 64U);
    strcpy((char *)img.data + 48, ".");

    const char *msg = "ROMFS big-endian embedded payload";
    /* 64: regular file "boot.cfg" (name 8B -> padded 16B -> data at 96..143), next hdr at 160 */
    put_be32(img.data + 64, 160U | 2U);
    put_be32(img.data + 72, (uint32_t)strlen(msg));
    strcpy((char *)img.data + 80, "boot.cfg");
    memcpy(img.data + 96, msg, strlen(msg));

    /* 160: hardlink "alias.cfg" (type 0, spec_info = 64), next hdr at 192 */
    put_be32(img.data + 160, 192U | 0U);
    put_be32(img.data + 164, 64U);
    strcpy((char *)img.data + 176, "alias.cfg");

    /* 192: symlink "cur.lnk" -> "boot.cfg" (name 7B -> padded 16B -> data at 224) */
    const char *lnk = "boot.cfg";
    put_be32(img.data + 192, 0U | 3U);
    put_be32(img.data + 200, (uint32_t)strlen(lnk));
    strcpy((char *)img.data + 208, "cur.lnk");
    memcpy(img.data + 224, lnk, strlen(lnk));

    verify_file_and_link(&img, LEGACYFS_KIND_ROMFS, "/boot.cfg", msg, "/cur.lnk", lnk);
    verify_file_and_link(&img, LEGACYFS_KIND_ROMFS, "/alias.cfg", msg, NULL, NULL);
    free(img.data);
}

/* 6. Synthetic SquashFS 4.0 test (zlib metadata + zlib data block + symlink) */
static size_t sqfs_write_meta_zlib(uint8_t *dst, const uint8_t *raw, size_t raw_len) {
    uLongf clen = 8192;
    uint8_t cbuf[8192];
    assert(compress2(cbuf, &clen, raw, (uLong)raw_len, Z_BEST_COMPRESSION) == Z_OK);
    put_le16(dst, (uint16_t)clen); /* bit 15 = 0 -> zlib compressed */
    memcpy(dst + 2, cbuf, clen);
    return 2U + (size_t)clen;
}

static void test_squashfs_v4(void) {
    mem_img_t img = { (uint8_t *)calloc(1, 16384), 16384 };
    const char *msg = "SquashFS 4.0 zlib-compressed block content!";
    const char *lnk = "app.conf";

    /* Compress file data block placed at offset 256 */
    uLongf cdata_len = 1024;
    uint8_t cdata[1024];
    assert(compress2(cdata, &cdata_len, (const Bytef *)msg, (uLong)strlen(msg), Z_BEST_COMPRESSION) == Z_OK);
    memcpy(img.data + 256, cdata, cdata_len);

    /* Build uncompressed inode table buffer:
     * inner 0:  BASIC_DIR root (32B)
     * inner 32: BASIC_FILE "app.conf" (32B + 4B block_list = 36B)
     * inner 68: BASIC_SYMLINK "run.lnk" (24B + 8B target = 32B) */
    uint8_t itab_raw[256];
    memset(itab_raw, 0, sizeof(itab_raw));

    /* Directory table raw: 12B dir_header + entry0 (8 + 8 = 16) + entry1 (8 + 7 = 15) = 43B -> file_size = 43 + 3 = 46 */
    uint8_t dtab_raw[128];
    memset(dtab_raw, 0, sizeof(dtab_raw));
    put_le32(dtab_raw + 0, 1); /* count - 1 = 1 -> 2 entries */
    put_le32(dtab_raw + 4, 0); /* start_block = 0 */
    put_le32(dtab_raw + 8, 1);
    /* Entry 0: offset 32, type 2 (file), size = 8 - 1 = 7, "app.conf" */
    put_le16(dtab_raw + 12 + 0, 32);
    put_le16(dtab_raw + 12 + 4, 2);
    put_le16(dtab_raw + 12 + 6, 7);
    memcpy(dtab_raw + 12 + 8, "app.conf", 8);
    /* Entry 1: offset 68, type 3 (symlink), size = 7 - 1 = 6, "run.lnk" */
    put_le16(dtab_raw + 28 + 0, 68);
    put_le16(dtab_raw + 28 + 4, 3);
    put_le16(dtab_raw + 28 + 6, 6);
    memcpy(dtab_raw + 28 + 8, "run.lnk", 7);

    /* Root BASIC_DIR at inner 0 */
    put_le16(itab_raw + 0, 1);
    put_le16(itab_raw + 2, 0755);
    put_le32(itab_raw + 16, 0);
    put_le32(itab_raw + 20, 2);
    put_le16(itab_raw + 24, 43 + 3);
    put_le16(itab_raw + 26, 0);

    /* BASIC_FILE at inner 32 */
    put_le16(itab_raw + 32 + 0, 2);
    put_le16(itab_raw + 32 + 2, 0644);
    put_le32(itab_raw + 32 + 16, 256); /* blocks_start */
    put_le32(itab_raw + 32 + 20, 0xFFFFFFFFU); /* no fragment */
    put_le32(itab_raw + 32 + 28, (uint32_t)strlen(msg));
    put_le32(itab_raw + 32 + 32, (uint32_t)cdata_len); /* compressed block size */

    /* BASIC_SYMLINK at inner 68 */
    put_le16(itab_raw + 68 + 0, 3);
    put_le16(itab_raw + 68 + 2, 0777);
    put_le32(itab_raw + 68 + 16, 1);
    put_le32(itab_raw + 68 + 20, (uint32_t)strlen(lnk));
    memcpy(itab_raw + 68 + 24, lnk, strlen(lnk));

    uint64_t itab_pos = 2048;
    sqfs_write_meta_zlib(img.data + itab_pos, itab_raw, 100);
    uint64_t dtab_pos = 4096;
    sqfs_write_meta_zlib(img.data + dtab_pos, dtab_raw, 43);

    /* Superblock */
    put_le32(img.data + 0, 0x73717368U);
    put_le32(img.data + 4, 3);
    put_le32(img.data + 12, 4096);
    put_le16(img.data + 20, 1); /* ZLIB */
    put_le16(img.data + 28, 4);
    put_le16(img.data + 30, 0);
    put_le64(img.data + 32, 0); /* root_ref = (0 << 16) | 0 */
    put_le64(img.data + 40, 8192);
    put_le64(img.data + 48, UINT64_MAX);
    put_le64(img.data + 64, itab_pos);
    put_le64(img.data + 72, dtab_pos);
    put_le64(img.data + 80, UINT64_MAX);

    verify_file_and_link(&img, LEGACYFS_KIND_SQUASHFS, "/app.conf", msg, "/run.lnk", lnk);
    free(img.data);
}

/* 7. Synthetic EROFS test (flat-inline tail-packed file + symlink) */
static void test_erofs(void) {
    const size_t bsize = 4096;
    mem_img_t img = { (uint8_t *)calloc(8, bsize), 8 * bsize };
    uint8_t *sb = img.data + 1024;
    put_le32(sb + 0, 0xE0F5E1E2U);
    sb[12] = 12;               /* 2^12 = 4096 */
    put_le16(sb + 14, 0);      /* root_nid = 0 */
    put_le32(sb + 36, 8);
    put_le32(sb + 40, 1);      /* meta_blkaddr = 1 (byte 4096) */
    strcpy((char *)sb + 64, "EROFS_IMG");

    /* nid 0 at 4096 + 0: root compact dir (FLAT_PLAIN, blk 2) */
    uint8_t *n0 = img.data + 4096 + 0 * 32;
    put_le16(n0 + 0, 0);       /* compact, FLAT_PLAIN */
    put_le16(n0 + 4, S_IFDIR | 0755);
    put_le16(n0 + 6, 2);
    put_le32(n0 + 8, 96);
    put_le32(n0 + 16, 2);      /* dir data at block 2 */

    /* Dir block at 2 * 4096: 4 entries (".", "..", "hello.txt"->nid 2, "l.lnk"->nid 6) */
    uint8_t *db = img.data + 2 * bsize;
    /* 4 * 12 = 48 -> first nameoff = 48 */
    put_le64(db + 0 * 12, 0); put_le16(db + 0 * 12 + 8, 48); db[0 * 12 + 10] = 2;
    put_le64(db + 1 * 12, 0); put_le16(db + 1 * 12 + 8, 50); db[1 * 12 + 10] = 2;
    put_le64(db + 2 * 12, 2); put_le16(db + 2 * 12 + 8, 53); db[2 * 12 + 10] = 1;
    put_le64(db + 3 * 12, 6); put_le16(db + 3 * 12 + 8, 63); db[3 * 12 + 10] = 7;
    memcpy(db + 48, ".\0..\0hello.txt\0l.lnk\0", 21);

    /* nid 2 at 4096 + 2 * 32: compact FLAT_INLINE (datalayout=2 -> ifmt = 2 << 1 = 4) */
    const char *msg = "EROFS inline tail-packed data!";
    uint8_t *n2 = img.data + 4096 + 2 * 32;
    put_le16(n2 + 0, 2U << 1);
    put_le16(n2 + 4, S_IFREG | 0644);
    put_le16(n2 + 6, 1);
    put_le32(n2 + 8, (uint32_t)strlen(msg));
    memcpy(n2 + 32, msg, strlen(msg));

    /* nid 6 at 4096 + 6 * 32: symlink FLAT_INLINE */
    const char *lnk = "hello.txt";
    uint8_t *n6 = img.data + 4096 + 6 * 32;
    put_le16(n6 + 0, 2U << 1);
    put_le16(n6 + 4, S_IFLNK | 0777);
    put_le16(n6 + 6, 1);
    put_le32(n6 + 8, (uint32_t)strlen(lnk));
    memcpy(n6 + 32, lnk, strlen(lnk));

    verify_file_and_link(&img, LEGACYFS_KIND_EROFS, "/hello.txt", msg, "/l.lnk", lnk);
    free(img.data);
}

/* 8. Synthetic ISO9660 + Rock Ridge test */
static size_t iso_write_rec(uint8_t *dst, uint32_t lba, uint32_t len, uint8_t flags, const char *iso_id, size_t id_len, const char *rr_nm, uint32_t rr_mode, const char *rr_sl) {
    size_t su_off = 33U + id_len + ((id_len & 1U) == 0 ? 1U : 0U);
    memset(dst, 0, 256);
    put_le32(dst + 2, lba);
    put_be32(dst + 6, lba);
    put_le32(dst + 10, len);
    put_be32(dst + 14, len);
    dst[25] = flags;
    dst[32] = (uint8_t)id_len;
    memcpy(dst + 33, iso_id, id_len);

    size_t su = su_off;
    if (rr_mode != 0) {
        dst[su + 0] = 'P'; dst[su + 1] = 'X'; dst[su + 2] = 36; dst[su + 3] = 1;
        put_le32(dst + su + 4, rr_mode);
        put_le32(dst + su + 12, 1);
        su += 36;
    }
    if (rr_nm) {
        size_t nl = strlen(rr_nm);
        dst[su + 0] = 'N'; dst[su + 1] = 'M'; dst[su + 2] = (uint8_t)(5 + nl); dst[su + 3] = 1;
        dst[su + 4] = 0;
        memcpy(dst + su + 5, rr_nm, nl);
        su += 5 + nl;
    }
    if (rr_sl) {
        size_t sl = strlen(rr_sl);
        dst[su + 0] = 'S'; dst[su + 1] = 'L'; dst[su + 2] = (uint8_t)(7 + sl); dst[su + 3] = 1;
        dst[su + 4] = 0;
        dst[su + 5] = 0;
        dst[su + 6] = (uint8_t)sl;
        memcpy(dst + su + 7, rr_sl, sl);
        su += 7 + sl;
    }
    if (su & 1U) su++;
    dst[0] = (uint8_t)su;
    return su;
}

static void test_iso9660_rock_ridge(void) {
    const size_t lb = 2048;
    mem_img_t img = { (uint8_t *)calloc(24, lb), 24 * lb };
    uint8_t *pvd = img.data + 16 * lb;
    pvd[0] = 1;
    memcpy(pvd + 1, "CD001", 5);
    pvd[6] = 1;
    memcpy(pvd + 40, "ARCHIVAL_DISC   ", 16);
    put_le32(pvd + 80, 24);
    put_le16(pvd + 128, lb);

    /* Root dir at LBA 18 */
    iso_write_rec(pvd + 156, 18, lb, 0x02, "\0", 1, NULL, 0, NULL);

    const char *msg = "ISO9660 with Rock Ridge long filename content!";
    memcpy(img.data + 19 * lb, msg, strlen(msg));

    uint8_t *dir = img.data + 18 * lb;
    size_t pos = 0;
    pos += iso_write_rec(dir + pos, 18, lb, 0x02, "\0", 1, NULL, 0, NULL);
    pos += iso_write_rec(dir + pos, 18, lb, 0x02, "\1", 1, NULL, 0, NULL);
    pos += iso_write_rec(dir + pos, 19, (uint32_t)strlen(msg), 0x00, "LONGFILE.TXT;1", 14, "LongRockRidgeName.txt", S_IFREG | 0644, NULL);
    pos += iso_write_rec(dir + pos, 0, 0, 0x00, "LINK.;1", 7, "shortcut.lnk", S_IFLNK | 0777, "LongRockRidgeName.txt");

    verify_file_and_link(&img, LEGACYFS_KIND_ISO9660, "/LongRockRidgeName.txt", msg, "/shortcut.lnk", "LongRockRidgeName.txt");
    free(img.data);
}

/* 9. Synthetic UFS2 test */
static void test_ufs2(void) {
    const size_t fsize = 1024;
    const size_t bsize = 4096;
    mem_img_t img = { (uint8_t *)calloc(128, fsize), 128 * fsize };

    /* Superblock at 64 KiB (frag 64) */
    uint8_t *sb = img.data + 65536;
    put_le32(sb + 16, 80);    /* fs_iblkno = frag 80 */
    put_le32(sb + 32, 1);     /* fs_ncg = 1 */
    put_le32(sb + 48, bsize);
    put_le32(sb + 52, fsize);
    put_le32(sb + 184, 32);   /* fs_ipg = 32 */
    put_le32(sb + 188, 128);  /* fs_fpg = 128 */
    strcpy((char *)sb + 680, "BSD_UFS2");
    put_le64(sb + 1088, 128);
    put_le32(sb + 1372, 0x19540119U);

    uint8_t *itab = img.data + 80 * fsize;
    /* Inode 2 (root dir) -> frag 96 */
    uint8_t *ri = itab + 2 * 256;
    put_le16(ri + 0, S_IFDIR | 0755);
    put_le16(ri + 2, 2);
    put_le64(ri + 16, 64);
    put_le64(ri + 24, 2);
    put_le64(ri + 112, 96);

    const char *msg = "BSD UFS2 Fast File System verified!";
    /* Inode 3 (file) -> frag 100 */
    uint8_t *fi = itab + 3 * 256;
    put_le16(fi + 0, S_IFREG | 0644);
    put_le16(fi + 2, 1);
    put_le64(fi + 16, strlen(msg));
    put_le64(fi + 24, 2);
    put_le64(fi + 112, 100);
    memcpy(img.data + 100 * fsize, msg, strlen(msg));

    /* Inode 4 (fast inline symlink: blocks_512 == 0) */
    const char *lnk = "bsd.txt";
    uint8_t *li = itab + 4 * 256;
    put_le16(li + 0, S_IFLNK | 0777);
    put_le16(li + 2, 1);
    put_le64(li + 16, strlen(lnk));
    put_le64(li + 24, 0);
    memcpy(li + 112, lnk, strlen(lnk));

    /* BSD directory entries at frag 96 (each 16B) */
    uint8_t *dir = img.data + 96 * fsize;
    put_le32(dir + 0, 2);  put_le16(dir + 4, 16); dir[6] = 4;  dir[7] = 1; strcpy((char *)dir + 8, ".");
    put_le32(dir + 16, 2); put_le16(dir + 20, 16); dir[22] = 4; dir[23] = 2; strcpy((char *)dir + 24, "..");
    put_le32(dir + 32, 3); put_le16(dir + 36, 16); dir[38] = 8; dir[39] = 7; strcpy((char *)dir + 40, "bsd.txt");
    put_le32(dir + 48, 4); put_le16(dir + 52, 16); dir[54] = 10; dir[55] = 5; strcpy((char *)dir + 56, "u.lnk");

    verify_file_and_link(&img, LEGACYFS_KIND_UFS, "/bsd.txt", msg, "/u.lnk", lnk);
    free(img.data);
}

/* 10. Synthetic IBM JFS test */
static void jfs_put_pxd(uint8_t raw[8], uint32_t len, uint64_t addr) {
    raw[0] = (uint8_t)(len & 0xFFU);
    raw[1] = (uint8_t)((len >> 8) & 0xFFU);
    raw[2] = (uint8_t)((len >> 16) & 0xFFU);
    raw[3] = (uint8_t)((addr >> 32) & 0xFFU);
    put_le32(raw + 4, (uint32_t)(addr & 0xFFFFFFFFULL));
}

static void jfs_put_xad(uint8_t raw[16], uint64_t lblk_off, uint32_t len, uint64_t disk_blk) {
    memset(raw, 0, 16);
    raw[3] = (uint8_t)((lblk_off >> 32) & 0xFFU);
    put_le32(raw + 4, (uint32_t)(lblk_off & 0xFFFFFFFFULL));
    raw[8] = (uint8_t)(len & 0xFFU);
    raw[9] = (uint8_t)((len >> 8) & 0xFFU);
    raw[10] = (uint8_t)((len >> 16) & 0xFFU);
    raw[11] = (uint8_t)((disk_blk >> 32) & 0xFFU);
    put_le32(raw + 12, (uint32_t)(disk_blk & 0xFFFFFFFFULL));
}

static void test_jfs(void) {
    const size_t bsize = 4096;
    mem_img_t img = { (uint8_t *)calloc(32, bsize), 32 * bsize };

    /* Superblock at 32768 (block 8) */
    uint8_t *sb = img.data + 32768;
    memcpy(sb, "JFS1", 4);
    put_le32(sb + 4, 2);
    put_le64(sb + 8, 32 * 8);
    put_le32(sb + 16, bsize);
    put_le32(sb + 24, 512);
    strcpy((char *)sb + 144, "JFS_VOL");

    /* Aggregate Inode 16 at 65536 + 16 * 512: points to 2 blocks (20..21) for fileset imap */
    uint8_t *ait16 = img.data + 65536 + 16 * 512;
    put_le32(ait16 + 8, 16);
    put_le64(ait16 + 24, 8192);
    put_le32(ait16 + 40, 1);
    put_le32(ait16 + 52, S_IFREG | 0600);
    ait16[160 + 16] = 0x02; /* BT_LEAF */
    put_le16(ait16 + 160 + 18, 3); /* nextindex = 3 -> entry 2 valid */
    jfs_put_xad(ait16 + 160 + 2 * 16, 0, 2, 20);

    /* IAG 0 sits at block 21 (byte offset 4096 of ait16); inoext[0] points to block 22 */
    uint8_t *iag0 = img.data + 21 * bsize;
    jfs_put_pxd(iag0 + 3072, 4, 22);

    /* Fileset inodes 0..31 sit starting at block 22 */
    uint8_t *f_inodes = img.data + 22 * bsize;

    /* Inode 2: root directory with inline dtroot_t (2 entries: "aix.txt" -> 3, "j.lnk" -> 4) */
    uint8_t *di2 = f_inodes + 2 * 512;
    put_le32(di2 + 8, 2);
    put_le64(di2 + 24, 256);
    put_le32(di2 + 40, 2);
    put_le32(di2 + 52, S_IFDIR | 0755);
    uint8_t *dtroot = di2 + 128;
    dtroot[16] = 0x02; /* BT_LEAF */
    dtroot[17] = 2;    /* 2 entries */
    dtroot[24 + 0] = 1; /* stbl[0] = slot 1 */
    dtroot[24 + 1] = 2; /* stbl[1] = slot 2 */

    /* Slot 1: inum=3, next=-1, namlen=7, UTF-16LE "aix.txt" */
    uint8_t *s1 = dtroot + 1 * 32;
    put_le32(s1 + 0, 3); s1[4] = 0xFF; s1[5] = 7;
    const char *n1 = "aix.txt";
    for (int i = 0; i < 7; i++) put_le16(s1 + 6 + i * 2, (uint8_t)n1[i]);

    /* Slot 2: inum=4, next=-1, namlen=5, UTF-16LE "j.lnk" */
    uint8_t *s2 = dtroot + 2 * 32;
    put_le32(s2 + 0, 4); s2[4] = 0xFF; s2[5] = 5;
    const char *n2 = "j.lnk";
    for (int i = 0; i < 5; i++) put_le16(s2 + 6 + i * 2, (uint8_t)n2[i]);

    /* Inode 3: regular file at block 26 */
    const char *msg = "IBM JFS extent-based file content verified!";
    uint8_t *di3 = f_inodes + 3 * 512;
    put_le32(di3 + 8, 3);
    put_le64(di3 + 24, strlen(msg));
    put_le64(di3 + 32, 1);
    put_le32(di3 + 40, 1);
    put_le32(di3 + 52, S_IFREG | 0644);
    di3[160 + 16] = 0x02;
    put_le16(di3 + 160 + 18, 3);
    jfs_put_xad(di3 + 160 + 2 * 16, 0, 1, 26);
    memcpy(img.data + 26 * bsize, msg, strlen(msg));

    /* Inode 4: fast inline symlink at di4 + 256 (di_nblocks == 0) */
    const char *lnk = "aix.txt";
    uint8_t *di4 = f_inodes + 4 * 512;
    put_le32(di4 + 8, 4);
    put_le64(di4 + 24, strlen(lnk));
    put_le64(di4 + 32, 0);
    put_le32(di4 + 40, 1);
    put_le32(di4 + 52, S_IFLNK | 0777);
    memcpy(di4 + 256, lnk, strlen(lnk));

    verify_file_and_link(&img, LEGACYFS_KIND_JFS, "/aix.txt", msg, "/j.lnk", lnk);
    free(img.data);
}

/* 11. Synthetic XFS v5 test (shortform root dir + bmbt extent file + inline symlink) */
static void xfs_pack_bmbt(uint8_t out[16], uint64_t startoff, uint64_t startblock, uint64_t blockcount) {
    uint64_t hi = ((startoff & ((1ULL << 54) - 1ULL)) << 9) | ((startblock >> 43) & 0x1FFULL);
    uint64_t lo = ((startblock & ((1ULL << 43) - 1ULL)) << 21) | (blockcount & 0x1FFFFFULL);
    put_be64(out, hi);
    put_be64(out + 8, lo);
}

static void test_xfs(void) {
    const uint32_t bsize = 4096;
    const uint32_t nblocks = 64;
    mem_img_t img = { (uint8_t *)calloc(nblocks, bsize), nblocks * bsize };

    /* Superblock at 0: 4K blocks, 512B v3 dinodes (inopblog=3, agblklog=6), rootino=64 (block 8, slot 0) */
    uint8_t *sb = img.data;
    put_be32(sb + 0, 0x58465342U); /* XFSB */
    put_be32(sb + 4, bsize);
    put_be64(sb + 8, nblocks);
    put_be64(sb + 56, 64ULL);      /* sb_rootino = 64 */
    put_be32(sb + 84, nblocks);    /* sb_agblocks = 64 */
    put_be32(sb + 88, 1);          /* sb_agcount = 1 */
    put_be16(sb + 100, 0x0005U);   /* XFS v5 */
    put_be16(sb + 104, 512U);      /* sb_inodesize = 512 */
    memcpy(sb + 108, "XFS_ARCHIVE", 11);
    sb[120] = 12; /* blocklog */
    sb[123] = 3;  /* inopblog = 8 inodes/block */
    sb[124] = 6;  /* agblklog = 64 blocks/AG */
    put_be32(sb + 208, 0x01U);     /* INCOMPAT_FTYPE */

    /* Inode 64 at block 8 + 0*512: root shortform directory */
    uint8_t *di_root = img.data + 8 * bsize;
    put_be16(di_root + 0, 0x494EU);
    put_be16(di_root + 2, S_IFDIR | 0755);
    di_root[4] = 3; /* v3 dinode -> fork at +176 */
    di_root[5] = 1; /* LOCAL */
    put_be32(di_root + 16, 2); /* nlink */

    uint8_t *sf = di_root + 176;
    sf[0] = 2; /* 2 entries */
    sf[1] = 0; /* 4-byte inodes */
    put_be32(sf + 2, 64); /* parent = 64 */
    /* Entry 0: "srv.log" -> ino 65, ftype=1 (REG) */
    size_t p = 6;
    sf[p + 0] = 7; put_be16(sf + p + 1, 0x60); memcpy(sf + p + 3, "srv.log", 7); sf[p + 10] = 1; put_be32(sf + p + 11, 65);
    p += 15;
    /* Entry 1: "cur.lnk" -> ino 66, ftype=7 (SYMLINK) */
    sf[p + 0] = 7; put_be16(sf + p + 1, 0x70); memcpy(sf + p + 3, "cur.lnk", 7); sf[p + 10] = 7; put_be32(sf + p + 11, 66);
    p += 15;
    put_be64(di_root + 56, p);

    /* Inode 65 at block 8 + 1*512: regular file with 1 extent at block 20 */
    const char *msg = "XFS v5 B+tree extent payload read cleanly!";
    uint8_t *di_file = img.data + 8 * bsize + 512;
    put_be16(di_file + 0, 0x494EU);
    put_be16(di_file + 2, S_IFREG | 0644);
    di_file[4] = 3;
    di_file[5] = 2; /* EXTENTS */
    put_be32(di_file + 16, 1);
    put_be64(di_file + 56, strlen(msg));
    put_be64(di_file + 64, 1);
    put_be32(di_file + 76, 1); /* nextents = 1 */
    xfs_pack_bmbt(di_file + 176, 0, 20, 1);
    memcpy(img.data + 20 * bsize, msg, strlen(msg));

    /* Inode 66 at block 8 + 2*512: inline symlink */
    const char *lnk = "srv.log";
    uint8_t *di_lnk = img.data + 8 * bsize + 1024;
    put_be16(di_lnk + 0, 0x494EU);
    put_be16(di_lnk + 2, S_IFLNK | 0777);
    di_lnk[4] = 3;
    di_lnk[5] = 1; /* LOCAL */
    put_be32(di_lnk + 16, 1);
    put_be64(di_lnk + 56, strlen(lnk));
    memcpy(di_lnk + 176, lnk, strlen(lnk));

    verify_file_and_link(&img, LEGACYFS_KIND_XFS, "/srv.log", msg, "/cur.lnk", lnk);
    free(img.data);
}

/* 12. Synthetic Btrfs test (sys_chunk_array + ROOT_TREE -> FS_TREE + zlib extent + inline symlink) */
static void btrfs_put_key(uint8_t p[17], uint64_t oid, uint8_t type, uint64_t off) {
    put_le64(p + 0, oid);
    p[8] = type;
    put_le64(p + 9, off);
}

static void btrfs_put_inode(uint8_t d[160], uint32_t mode, uint64_t size) {
    memset(d, 0, 160);
    put_le64(d + 0, 1);
    put_le64(d + 16, size);
    put_le64(d + 24, 4096);
    put_le32(d + 40, 1);
    put_le32(d + 44, 1000);
    put_le32(d + 48, 1000);
    put_le32(d + 52, mode);
    put_le64(d + 136, 1700000000ULL);
}

static void test_btrfs(void) {
    const size_t sz = 256 * 1024;
    mem_img_t img = { (uint8_t *)calloc(1, sz), sz };
    const uint32_t nodesz = 4096;

    /* Superblock at 65536: map logical 0x100000..+128K -> physical 131072 (128K) via sys_chunk_array */
    uint8_t *sb = img.data + 65536;
    memcpy(sb + 64, "_BHRfS_M", 8);
    put_le64(sb + 80, 0x100000ULL);          /* tree_root logical */
    put_le64(sb + 112, sz);                  /* total_bytes */
    put_le64(sb + 120, 65536);               /* bytes_used */
    put_le64(sb + 128, 256ULL);              /* root_dir_objectid = 256 */
    put_le32(sb + 144, 4096);                /* sectorsize */
    put_le32(sb + 148, nodesz);              /* nodesize */
    strcpy((char *)sb + 299, "BTRFS_ARCHIVE");

    /* sys_chunk_array at +811: 17B key + 80B single-stripe chunk = 97 bytes */
    put_le32(sb + 160, 97U);
    btrfs_put_key(sb + 811, 256ULL, 228U, 0x100000ULL);
    uint8_t *ch = sb + 811 + 17;
    put_le64(ch + 0, 131072ULL);  /* chunk length 128 KiB */
    put_le16(ch + 44, 1U);        /* num_stripes = 1 */
    put_le64(ch + 48 + 0, 1ULL);  /* devid = 1 */
    put_le64(ch + 48 + 8, 131072ULL); /* physical offset = 131072 */

    /* ROOT_TREE leaf at logical 0x100000 -> physical 131072: ROOT_ITEM for FS_TREE (5) -> logical 0x101000 */
    uint8_t *rt = img.data + 131072;
    put_le32(rt + 96, 1U); /* nritems = 1 */
    rt[100] = 0;           /* leaf */
    uint32_t ritem_sz = 200U;
    uint32_t ritem_off = nodesz - 101U - ritem_sz;
    btrfs_put_key(rt + 101, 5ULL, 132U, 0ULL);
    put_le32(rt + 101 + 17, ritem_off);
    put_le32(rt + 101 + 21, ritem_sz);
    put_le64(rt + 101 + ritem_off + 176, 0x101000ULL); /* fs_tree bytenr */

    /* Compress regular file payload into physical 139264 (logical 0x102000) */
    const char *msg = "Btrfs copy-on-write zlib extent payload!";
    uLongf clen = 512;
    uint8_t cbuf[512];
    assert(compress2(cbuf, &clen, (const Bytef *)msg, (uLong)strlen(msg), Z_BEST_COMPRESSION) == Z_OK);
    memcpy(img.data + 139264, cbuf, clen);

    /* FS_TREE leaf at logical 0x101000 -> physical 135168 */
    const char *lnk = "snap.txt";
    uint8_t *ft = img.data + 135168;
    put_le32(ft + 96, 7U); /* 7 sorted items */
    ft[100] = 0;
    uint32_t cur = nodesz - 101U;

    #define BTRFS_ADD_ITEM(idx, oid, ktype, koff, body_ptr, body_len) do { \
        cur -= (uint32_t)(body_len); \
        memcpy(ft + 101U + cur, (body_ptr), (body_len)); \
        uint8_t *itp = ft + 101U + (size_t)(idx) * 25U; \
        btrfs_put_key(itp, (oid), (ktype), (koff)); \
        put_le32(itp + 17, cur); \
        put_le32(itp + 21, (uint32_t)(body_len)); \
    } while (0)

    uint8_t ino_buf[160];
    /* 0: (256, INODE_ITEM, 0) root dir */
    btrfs_put_inode(ino_buf, S_IFDIR | 0755, 64);
    BTRFS_ADD_ITEM(0, 256ULL, 1U, 0ULL, ino_buf, 160U);

    /* 1: (256, DIR_INDEX, 2) -> "snap.txt" (257) */
    uint8_t de1[38]; memset(de1, 0, sizeof(de1));
    btrfs_put_key(de1, 257ULL, 1U, 0ULL);
    put_le16(de1 + 27, 8); de1[29] = 1; memcpy(de1 + 30, "snap.txt", 8);
    BTRFS_ADD_ITEM(1, 256ULL, 96U, 2ULL, de1, sizeof(de1));

    /* 2: (256, DIR_INDEX, 3) -> "b.lnk" (258) */
    uint8_t de2[35]; memset(de2, 0, sizeof(de2));
    btrfs_put_key(de2, 258ULL, 1U, 0ULL);
    put_le16(de2 + 27, 5); de2[29] = 7; memcpy(de2 + 30, "b.lnk", 5);
    BTRFS_ADD_ITEM(2, 256ULL, 96U, 3ULL, de2, sizeof(de2));

    /* 3: (257, INODE_ITEM, 0) regular file */
    btrfs_put_inode(ino_buf, S_IFREG | 0644, strlen(msg));
    BTRFS_ADD_ITEM(3, 257ULL, 1U, 0ULL, ino_buf, 160U);

    /* 4: (257, EXTENT_DATA, 0) ZLIB regular extent at logical 0x102000 */
    uint8_t ext1[53]; memset(ext1, 0, sizeof(ext1));
    put_le64(ext1 + 8, strlen(msg)); /* ram_bytes */
    ext1[16] = 1; /* ZLIB */
    ext1[20] = 1; /* REG */
    put_le64(ext1 + 21, 0x102000ULL);
    put_le64(ext1 + 29, clen);
    put_le64(ext1 + 37, 0);
    put_le64(ext1 + 45, strlen(msg));
    BTRFS_ADD_ITEM(4, 257ULL, 108U, 0ULL, ext1, sizeof(ext1));
    uint32_t ext1_off = cur;

    /* 5: (258, INODE_ITEM, 0) symlink */
    btrfs_put_inode(ino_buf, S_IFLNK | 0777, strlen(lnk));
    BTRFS_ADD_ITEM(5, 258ULL, 1U, 0ULL, ino_buf, 160U);

    /* 6: (258, EXTENT_DATA, 0) INLINE symlink */
    uint8_t ext2[21 + 8]; memset(ext2, 0, sizeof(ext2));
    put_le64(ext2 + 8, strlen(lnk));
    ext2[16] = 0; ext2[20] = 0; /* INLINE */
    memcpy(ext2 + 21, lnk, strlen(lnk));
    BTRFS_ADD_ITEM(6, 258ULL, 108U, 0ULL, ext2, 21U + strlen(lnk));

    #undef BTRFS_ADD_ITEM

    verify_file_and_link(&img, LEGACYFS_KIND_BTRFS, "/snap.txt", msg, "/b.lnk", lnk);

    /* Regression: Btrfs ZLIB extent inner_off 64-bit integer overflow must fail with -EIO */
    {
        uint8_t *ext_on_disk = ft + 101U + ext1_off;
        put_le64(ext_on_disk + 37, UINT64_MAX - 8ULL);
        legacyfs_t *fs = NULL;
        assert(legacyfs_open_io(mem_read_cb, &img, img.size, LEGACYFS_KIND_BTRFS, &fs) == 0);
        uint64_t fino = 0;
        assert(legacyfs_lookup_path(fs, "/snap.txt", &fino) == 0);
        char rbuf[128];
        size_t got = 0;
        assert(legacyfs_read(fs, fino, 0, strlen(msg), rbuf, &got) == -EIO);
        legacyfs_close(fs);

        /* Regression: Btrfs ZLIB extent ram_bytes == 0 must fail with -EIO before malloc */
        put_le64(ext_on_disk + 37, 0ULL);
        put_le64(ext_on_disk + 8, 0ULL);
        assert(legacyfs_open_io(mem_read_cb, &img, img.size, LEGACYFS_KIND_BTRFS, &fs) == 0);
        assert(legacyfs_lookup_path(fs, "/snap.txt", &fino) == 0);
        assert(legacyfs_read(fs, fino, 0, strlen(msg), rbuf, &got) == -EIO);
        legacyfs_close(fs);
    }

    free(img.data);
}

static void test_btrfs_backup_root_recovery(void) {
    const size_t sz = 256 * 1024;
    mem_img_t img = { (uint8_t *)calloc(1, sz), sz };
    const uint32_t nodesz = 4096;
    const uint8_t fsid[16] = {
        0xB7, 0xF5, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
        0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E
    };

    /* Superblock at 65536: map logical 0x100000..+128K -> physical 131072 */
    uint8_t *sb = img.data + 65536;
    memcpy(sb + 32, fsid, 16);
    memcpy(sb + 64, "_BHRfS_M", 8);
    put_le64(sb + 80, 0x100000ULL);
    put_le64(sb + 112, sz);
    put_le64(sb + 120, 65536);
    put_le64(sb + 128, 256ULL);
    put_le32(sb + 144, 4096);
    put_le32(sb + 148, nodesz);
    strcpy((char *)sb + 299, "BTRFS_RECOVER");

    put_le32(sb + 160, 97U);
    btrfs_put_key(sb + 811, 256ULL, 228U, 0x100000ULL);
    uint8_t *ch = sb + 811 + 17;
    put_le64(ch + 0, 131072ULL);
    put_le16(ch + 44, 1U);
    put_le64(ch + 48 + 0, 1ULL);
    put_le64(ch + 48 + 8, 131072ULL);

    /* Primary ROOT_TREE at 131072 is intentionally ZEROED (damaged) */

    /* Candidate A (gen 10, older valid FS_TREE at logical 0x103000 -> phys 143360) with /old.txt */
    {
        uint8_t *ft = img.data + 143360;
        memcpy(ft + 32, fsid, 16);
        put_le64(ft + 48, 0x103000ULL);
        put_le64(ft + 80, 10ULL);  /* generation 10 */
        put_le64(ft + 88, 5ULL);   /* owner = BTRFS_FS_TREE_OBJECTID */
        put_le32(ft + 96, 4U);
        ft[100] = 0;
        uint32_t cur = nodesz - 101U;
        uint8_t ino_buf[160];
        const char *old_msg = "old-generation";

        #define BTRFS_REC_ITEM(idx, oid, ktype, koff, ptr, len) do { \
            cur -= (uint32_t)(len); \
            memcpy(ft + 101U + cur, (ptr), (len)); \
            uint8_t *itp = ft + 101U + (size_t)(idx) * 25U; \
            btrfs_put_key(itp, (oid), (ktype), (koff)); \
            put_le32(itp + 17, cur); \
            put_le32(itp + 21, (uint32_t)(len)); \
        } while (0)

        btrfs_put_inode(ino_buf, S_IFDIR | 0755, 64);
        BTRFS_REC_ITEM(0, 256ULL, 1U, 0ULL, ino_buf, 160U);

        uint8_t de[37]; memset(de, 0, sizeof(de));
        btrfs_put_key(de, 257ULL, 1U, 0ULL);
        put_le16(de + 27, 7); de[29] = 1; memcpy(de + 30, "old.txt", 7);
        BTRFS_REC_ITEM(1, 256ULL, 96U, 2ULL, de, sizeof(de));

        btrfs_put_inode(ino_buf, S_IFREG | 0644, strlen(old_msg));
        BTRFS_REC_ITEM(2, 257ULL, 1U, 0ULL, ino_buf, 160U);

        uint8_t ext[21 + 14]; memset(ext, 0, sizeof(ext));
        put_le64(ext + 8, strlen(old_msg));
        memcpy(ext + 21, old_msg, strlen(old_msg));
        BTRFS_REC_ITEM(3, 257ULL, 108U, 0ULL, ext, sizeof(ext));
        #undef BTRFS_REC_ITEM
    }

    /* Candidate B (gen 42, newer intact FS_TREE at logical 0x101000 -> phys 135168) with /recovered.txt */
    const char *rec_msg = "Btrfs generation-42 backup root recovered!";
    {
        uint8_t *ft = img.data + 135168;
        memcpy(ft + 32, fsid, 16);
        put_le64(ft + 48, 0x101000ULL);
        put_le64(ft + 80, 42ULL);  /* generation 42 */
        put_le64(ft + 88, 5ULL);   /* owner = BTRFS_FS_TREE_OBJECTID */
        put_le32(ft + 96, 4U);
        ft[100] = 0;
        uint32_t cur = nodesz - 101U;
        uint8_t ino_buf[160];

        #define BTRFS_REC_ITEM(idx, oid, ktype, koff, ptr, len) do { \
            cur -= (uint32_t)(len); \
            memcpy(ft + 101U + cur, (ptr), (len)); \
            uint8_t *itp = ft + 101U + (size_t)(idx) * 25U; \
            btrfs_put_key(itp, (oid), (ktype), (koff)); \
            put_le32(itp + 17, cur); \
            put_le32(itp + 21, (uint32_t)(len)); \
        } while (0)

        btrfs_put_inode(ino_buf, S_IFDIR | 0755, 64);
        BTRFS_REC_ITEM(0, 256ULL, 1U, 0ULL, ino_buf, 160U);

        uint8_t de[43]; memset(de, 0, sizeof(de));
        btrfs_put_key(de, 257ULL, 1U, 0ULL);
        put_le16(de + 27, 13); de[29] = 1; memcpy(de + 30, "recovered.txt", 13);
        BTRFS_REC_ITEM(1, 256ULL, 96U, 2ULL, de, sizeof(de));

        btrfs_put_inode(ino_buf, S_IFREG | 0644, strlen(rec_msg));
        BTRFS_REC_ITEM(2, 257ULL, 1U, 0ULL, ino_buf, 160U);

        uint8_t ext[21 + 64]; memset(ext, 0, sizeof(ext));
        put_le64(ext + 8, strlen(rec_msg));
        memcpy(ext + 21, rec_msg, strlen(rec_msg));
        BTRFS_REC_ITEM(3, 257ULL, 108U, 0ULL, ext, 21U + strlen(rec_msg));
        #undef BTRFS_REC_ITEM
    }

    /* Candidate C (gen 99, CORRUPT nritems at logical 0x104000 -> phys 147456): must be skipped */
    {
        uint8_t *ft = img.data + 147456;
        memcpy(ft + 32, fsid, 16);
        put_le64(ft + 48, 0x104000ULL);
        put_le64(ft + 80, 99ULL);  /* higher generation, but corrupt */
        put_le64(ft + 88, 5ULL);
        put_le32(ft + 96, 5000U);  /* exceeds max items per 4K node */
        ft[100] = 0;
    }

    legacyfs_t *fs = NULL;
    assert(legacyfs_open_io(mem_read_cb, &img, img.size, LEGACYFS_KIND_BTRFS, &fs) == 0);
    uint64_t ino = 0;
    assert(legacyfs_lookup_path(fs, "/recovered.txt", &ino) == 0);
    assert(legacyfs_lookup_path(fs, "/old.txt", &ino) == -ENOENT);

    assert(legacyfs_lookup_path(fs, "/recovered.txt", &ino) == 0);
    char rbuf[128];
    size_t got = 0;
    assert(legacyfs_read(fs, ino, 0, sizeof(rbuf), rbuf, &got) == 0);
    assert(got == strlen(rec_msg) && memcmp(rbuf, rec_msg, got) == 0);

    legacyfs_close(fs);
    free(img.data);
}
static void test_udf(void) {
    const uint32_t bsize = 2048U;
    const size_t sz = 300U * bsize;
    mem_img_t img = { (uint8_t *)calloc(1, sz), sz };

    /* VRS at 32768 (sector 16): NSR03 */
    memcpy(img.data + 32769, "NSR03", 5);

    /* AVDP (tag 2) at sector 256 -> MVDS at sector 32, length 4 blocks */
    uint8_t *avdp = img.data + 256U * bsize;
    put_le16(avdp + 0, 2U);
    put_le32(avdp + 12, 256U);
    put_le32(avdp + 16, 4U * bsize);
    put_le32(avdp + 20, 32U);

    /* PD (tag 5) at sector 32: partition starts at sector 64, length 200 blocks */
    uint8_t *pd = img.data + 32U * bsize;
    put_le16(pd + 0, 5U);
    put_le32(pd + 188, 64U);
    put_le32(pd + 192, 200U);

    /* LVD (tag 6) at sector 33: logicalBlockSize = 2048, FSD at lbn 0, label "UDF_DISC" */
    uint8_t *lvd = img.data + 33U * bsize;
    put_le16(lvd + 0, 6U);
    lvd[84] = 8; memcpy(lvd + 85, "UDF_DISC", 8); lvd[84 + 127] = 9;
    put_le32(lvd + 212, bsize);
    put_le32(lvd + 248 + 0, bsize);
    put_le32(lvd + 248 + 4, 0U); /* FSD lbn = 0 */

    /* TD (tag 8) at sector 34 */
    put_le16(img.data + 34U * bsize, 8U);

    /* Partition starts at sector 64:
     * lbn 0 (sec 64): FSD -> root ICB at lbn 1
     * lbn 1 (sec 65): Root Directory FE (inline FIDs for "video.txt" at lbn 2 and "u.lnk" at lbn 3)
     * lbn 2 (sec 66): File FE (short_ad pointing to lbn 4)
     * lbn 3 (sec 67): Symlink FE (inline PathComponent -> "video.txt")
     * lbn 4 (sec 68): File data
     */
    uint8_t *fsd = img.data + 64U * bsize;
    put_le16(fsd + 0, 256U);
    put_le32(fsd + 400 + 0, bsize);
    put_le32(fsd + 400 + 4, 1U); /* root ICB lbn = 1 */

    /* Build FIDs:
     * FID 0: CS0 16-bit UTF-16BE "video.txt" (1 + 18 = 19 bytes -> 38+19=57 -> padded to 60) -> lbn 2
     * FID 1: CS0 8-bit "u.lnk" (1 + 5 = 6 bytes -> 38+6=44) -> lbn 3
     */
    uint8_t fids[104];
    memset(fids, 0, sizeof(fids));
    put_le16(fids + 0, 257U);
    fids[18] = 0; /* regular file */
    fids[19] = 19;
    put_le32(fids + 20 + 0, bsize);
    put_le32(fids + 20 + 4, 2U); /* child lbn = 2 */
    fids[38] = 16; /* UTF-16BE */
    const char *vname = "video.txt";
    for (size_t i = 0; i < 9; i++) {
        fids[39 + i * 2] = 0;
        fids[39 + i * 2 + 1] = (uint8_t)vname[i];
    }

    uint8_t *fid2 = fids + 60;
    put_le16(fid2 + 0, 257U);
    fid2[18] = 0;
    fid2[19] = 6;
    put_le32(fid2 + 20 + 0, bsize);
    put_le32(fid2 + 20 + 4, 3U); /* child lbn = 3 */
    fid2[38] = 8;
    memcpy(fid2 + 39, "u.lnk", 5);

    uint8_t *rfe = img.data + 65U * bsize;
    put_le16(rfe + 0, 261U); /* FE */
    rfe[16 + 11] = 4;        /* dir */
    put_le16(rfe + 16 + 18, 3U); /* inline AD_IN_ICB */
    put_le64(rfe + 56, sizeof(fids));
    put_le32(rfe + 172, sizeof(fids));
    memcpy(rfe + 176, fids, sizeof(fids));

    const char *msg = "UDF optical/archival media payload with UTF-16BE CS0!";
    uint8_t *ffe = img.data + 66U * bsize;
    put_le16(ffe + 0, 261U);
    ffe[16 + 11] = 5;        /* reg */
    put_le16(ffe + 16 + 18, 0U); /* short_ad */
    put_le64(ffe + 56, strlen(msg));
    put_le32(ffe + 172, 8U);
    put_le32(ffe + 176 + 0, (uint32_t)strlen(msg));
    put_le32(ffe + 176 + 4, 4U); /* lbn 4 */
    memcpy(img.data + 68U * bsize, msg, strlen(msg));

    /* Symlink PathComponent: type 5, len 10 (CS0 8-bit "video.txt") */
    uint8_t pc[14];
    memset(pc, 0, sizeof(pc));
    pc[0] = 5U;
    pc[1] = 10U;
    pc[4] = 8U;
    memcpy(pc + 5, "video.txt", 9);

    uint8_t *lfe = img.data + 67U * bsize;
    put_le16(lfe + 0, 261U);
    lfe[16 + 11] = 12; /* symlink */
    put_le16(lfe + 16 + 18, 3U); /* inline */
    put_le64(lfe + 56, sizeof(pc));
    put_le32(lfe + 172, sizeof(pc));
    memcpy(lfe + 176, pc, sizeof(pc));

    verify_file_and_link(&img, LEGACYFS_KIND_UDF, "/video.txt", msg, "/u.lnk", "video.txt");
    free(img.data);
}

/* 11. Test all 27 Tier-2 Superblock & Container Probes + Malformed Input Rejection */
static void assert_probe_kind(uint8_t *buf, size_t sz, legacyfs_kind_t expected) {
    mem_img_t m = { buf, sz };
    legacyfs_probe_info_t info;
    assert(legacyfs_probe_io(mem_read_cb, &m, sz, &info) == 0);
    assert(info.kind == expected);
}

static void test_tier2_probes_and_fuzz_bounds(void) {
    size_t sz = 2 * 1024 * 1024;
    uint8_t *buf = (uint8_t *)calloc(1, sz);

    /* Blank image must return -ENOENT */
    mem_img_t empty = { buf, sz };
    legacyfs_probe_info_t info;
    assert(legacyfs_probe_io(mem_read_cb, &empty, sz, &info) == -ENOENT);

    memset(buf, 0, sz); memcpy(buf + 65536, "ReIsEr4", 7); assert_probe_kind(buf, sz, LEGACYFS_KIND_REISER4);
    memset(buf, 0, sz); memcpy(buf + 65536 + 64, "_BHRfS_M", 8); assert_probe_kind(buf, sz, LEGACYFS_KIND_BTRFS);
    memset(buf, 0, sz); memcpy(buf, "XFSB", 4); put_be32(buf + 4, 4096); assert_probe_kind(buf, sz, LEGACYFS_KIND_XFS);
    memset(buf, 0, sz); put_le32(buf + 1024, 0xF2F52010U); assert_probe_kind(buf, sz, LEGACYFS_KIND_F2FS);
    memset(buf, 0, sz); put_le32(buf + 1024, 2); put_le16(buf + 1024 + 6, 0x3434U); assert_probe_kind(buf, sz, LEGACYFS_KIND_NILFS2);
    memset(buf, 0, sz); put_le64(buf + 131072, 0x00bab10cULL); assert_probe_kind(buf, sz, LEGACYFS_KIND_ZFS);
    memset(buf, 0, sz); put_be32(buf + 65536, 0x01161970U); put_be32(buf + 65536 + 4, 1); assert_probe_kind(buf, sz, LEGACYFS_KIND_GFS2);
    memset(buf, 0, sz); memcpy(buf + 4096, "OCFSV2", 6); assert_probe_kind(buf, sz, LEGACYFS_KIND_OCFS2);
    static const uint8_t bcache_magic[16] = {0xc6,0x85,0x73,0xf6,0x66,0xce,0x90,0xa9,0xd9,0x6a,0x60,0xcf,0x80,0x3d,0xf7,0xef};
    memset(buf, 0, sz); memcpy(buf + 4096 + 24, bcache_magic, 16); assert_probe_kind(buf, sz, LEGACYFS_KIND_BCACHEFS);
    memset(buf, 0, sz); put_le32(buf + 512 + 32, 0x42465331U); assert_probe_kind(buf, sz, LEGACYFS_KIND_BEFS);
    memset(buf, 0, sz); put_le32(buf + 8192, 0xF995E849U); put_le32(buf + 8192 + 4, 0xFA53E9C5U); assert_probe_kind(buf, sz, LEGACYFS_KIND_HPFS);
    memset(buf, 0, sz); memcpy(buf, "DOS\1", 4); put_be32(buf + 8, 880); assert_probe_kind(buf, sz, LEGACYFS_KIND_AFFS);
    memset(buf, 0, sz); put_be16(buf + 1024, 0x4244U); put_be32(buf + 1024 + 20, 512); assert_probe_kind(buf, sz, LEGACYFS_KIND_HFS);
    memset(buf, 0, sz); memcpy(buf + 32769, "NSR03", 5); assert_probe_kind(buf, sz, LEGACYFS_KIND_UDF);
    memset(buf, 0, sz); put_le32(buf + 1048576, 0x2fabf15eU); assert_probe_kind(buf, sz, LEGACYFS_KIND_VMFS);
    memset(buf, 0, sz); memcpy(buf + 3, "ReFS\0\0\0\0", 8); assert_probe_kind(buf, sz, LEGACYFS_KIND_REFS);
    memset(buf, 0, sz); memcpy(buf, "WBFS", 4); assert_probe_kind(buf, sz, LEGACYFS_KIND_WBFS);
    memset(buf, 0, sz); memcpy(buf, "FATX", 4); assert_probe_kind(buf, sz, LEGACYFS_KIND_FATX);
    memset(buf, 0, sz); put_le16(buf + 512, 0x002FU); memcpy(buf + 512 + 4, "QNX4", 4); assert_probe_kind(buf, sz, LEGACYFS_KIND_QNX4);
    memset(buf, 0, sz); put_le32(buf + 4096, 0x68191122U); assert_probe_kind(buf, sz, LEGACYFS_KIND_QNX6);
    memset(buf, 0, sz); put_le16(buf, 0x1985U); put_le16(buf + 2, 0xE001U); assert_probe_kind(buf, sz, LEGACYFS_KIND_JFFS2);
    memset(buf, 0, sz); put_le32(buf, 0x06101831U); buf[16] = 6; assert_probe_kind(buf, sz, LEGACYFS_KIND_UBIFS);
    memset(buf, 0, sz); memcpy(buf, "LUKS\xba\xbe", 6); put_be16(buf + 6, 1); assert_probe_kind(buf, sz, LEGACYFS_KIND_LUKS1);
    memset(buf, 0, sz); memcpy(buf, "LUKS\xba\xbe", 6); put_be16(buf + 6, 2); assert_probe_kind(buf, sz, LEGACYFS_KIND_LUKS2);
    memset(buf, 0, sz); memcpy(buf + 512, "LABELONE", 8); memcpy(buf + 512 + 24, "LVM2 001", 8); assert_probe_kind(buf, sz, LEGACYFS_KIND_LVM2);
    memset(buf, 0, sz); put_le32(buf + 4096, 0xa92b4efcU); assert_probe_kind(buf, sz, LEGACYFS_KIND_LINUX_RAID);
    memset(buf, 0, sz); memcpy(buf + 4086, "SWAPSPACE2", 10); assert_probe_kind(buf, sz, LEGACYFS_KIND_LINUX_SWAP);

    assert(legacyfs_kind_from_name("/usr/sbin/mount.reiserfs") == LEGACYFS_KIND_REISERFS);
    assert(legacyfs_kind_from_name("/sbin/mount.sysv") == LEGACYFS_KIND_SYSV);
    assert(legacyfs_kind_from_name("mount.ufs") == LEGACYFS_KIND_UFS);
    assert(legacyfs_kind_from_name("mount.f2fs") == LEGACYFS_KIND_F2FS);
    assert(legacyfs_kind_from_name("mount.zfs") == LEGACYFS_KIND_ZFS);
    assert(legacyfs_kind_from_name("/usr/sbin/mount.legacyfs") == LEGACYFS_KIND_UNKNOWN);

    free(buf);
}

/* 14. Security regression test: legacyfs extract must reject symlink/directory traversal escapes */
static void romfs_write_hdr(uint8_t *base, uint32_t off, uint32_t next_off, uint8_t type, uint32_t spec, uint32_t size, const char *name, const void *payload) {
    uint8_t *h = base + off;
    put_be32(h + 0, (next_off & ~15U) | (type & 7U));
    put_be32(h + 4, spec);
    put_be32(h + 8, size);
    put_be32(h + 12, 0U);
    size_t nlen = strlen(name);
    memcpy(h + 16, name, nlen + 1);
    size_t padded_name = ((nlen + 16U) & ~15U);
    if (payload && size > 0) {
        memcpy(h + 16U + padded_name, payload, size);
    }
}

static void test_extract_symlink_escape_rejected(void) {
    /* Build a malicious ROMFS image with:
     *   root dir (0x20):
     *     0x40: symlink "escape" -> "../outside"
     *     0x80: dir     "escape" -> child 0xC0 ("pwned.txt" -> "ESCAPED")
     *     0x100: symlink "abs.lnk" -> "/etc/passwd"
     *     0x140: reg     "safe.txt" -> "SAFE_PAYLOAD"
     *     0x190: symlink "ok.lnk" -> "safe.txt"
     */
    const uint32_t sz = 4096U;
    uint8_t *img = (uint8_t *)calloc(1, sz);
    assert(img != NULL);
    memcpy(img, "-rom1fs-", 8);
    put_be32(img + 8, sz);
    strcpy((char *)img + 16, "SEC_TEST"); /* padded_name = 16 -> root at 0x20 */

    romfs_write_hdr(img, 0x20U, 0U,     1U, 0x40U, 0U, ".", NULL);
    romfs_write_hdr(img, 0x40U, 0x80U,  3U, 0U, 10U, "escape", "../outside");
    romfs_write_hdr(img, 0x80U, 0x100U, 1U, 0xC0U, 0U, "escape", NULL);
    romfs_write_hdr(img, 0xC0U, 0U,     2U, 0U, 7U, "pwned.txt", "ESCAPED");
    romfs_write_hdr(img, 0x100U, 0x140U, 3U, 0U, 11U, "abs.lnk", "/etc/passwd");
    romfs_write_hdr(img, 0x140U, 0x190U, 2U, 0U, 12U, "safe.txt", "SAFE_PAYLOAD");
    romfs_write_hdr(img, 0x190U, 0U,     3U, 0U, 8U, "ok.lnk", "safe.txt");

    char cmd_rm[512];
    const char *tbase = "/tmp/legacyfs_sec_extract_test";
    snprintf(cmd_rm, sizeof(cmd_rm), "rm -rf %s && mkdir -p %s/outside %s/dest", tbase, tbase, tbase);
    assert(system(cmd_rm) == 0);

    char img_path[256];
    snprintf(img_path, sizeof(img_path), "%s/evil.romfs", tbase);
    FILE *fp = fopen(img_path, "wb");
    assert(fp != NULL);
    assert(fwrite(img, 1, sz, fp) == sz);
    fclose(fp);
    free(img);

    char cmd_ext[512];
    snprintf(cmd_ext, sizeof(cmd_ext), "./build/legacyfs extract %s %s/dest >/dev/null 2>&1", img_path, tbase);
    (void)system(cmd_ext);

    /* Ensure nothing escaped into ../outside/pwned.txt and absolute symlink was not created */
    char pwned_path[256];
    snprintf(pwned_path, sizeof(pwned_path), "%s/outside/pwned.txt", tbase);
    struct stat st;
    assert(stat(pwned_path, &st) != 0);

    char abs_lnk_path[256];
    snprintf(abs_lnk_path, sizeof(abs_lnk_path), "%s/dest/abs.lnk", tbase);
    assert(lstat(abs_lnk_path, &st) != 0);

    snprintf(cmd_rm, sizeof(cmd_rm), "rm -rf %s", tbase);
    (void)system(cmd_rm);
}

/* 15. Synthetic F2FS test (dual checkpoint pack, NAT bitmap + NAT journal, extra_attr, inline_data, indirect node, symlink) */
static void test_f2fs(void) {
    const uint32_t bsize = 4096U;
    const uint32_t total_blks = 256U;
    const size_t sz = (size_t)total_blks * bsize;
    mem_img_t img = { (uint8_t *)calloc(1, sz), sz };
    assert(img.data != NULL);

    /* Layout (log_blocks_per_seg = 4 -> 16 blocks/seg for compact in-memory test):
     *   blk 0: superblock at +1024
     *   seg 1 (blk 16..31): cp_pack 1 (ver 1)
     *   seg 2 (blk 32..47): cp_pack 2 (ver 5, newer!)
     *   seg 3..4 (blk 48..79): 2-copy NAT segment pair (copy 0 at blk 48, copy 1 at blk 64)
     *   seg 5+ (blk 80+): main area (node + data blocks)
     */
    uint8_t *sb = img.data + 1024U;
    put_le32(sb + 0, 0xF2F52010U); /* magic */
    put_le16(sb + 4, 1U);          /* major_ver */
    put_le16(sb + 6, 16U);         /* minor_ver */
    put_le32(sb + 8, 9U);          /* log_sectorsize = 512 */
    put_le32(sb + 12, 3U);         /* log_sectors_per_block = 8 */
    put_le32(sb + 16, 12U);        /* log_blocksize = 4096 */
    put_le32(sb + 20, 4U);         /* log_blocks_per_seg = 4 (16 blks/seg) */
    put_le32(sb + 24, 1U);
    put_le32(sb + 28, 1U);
    put_le64(sb + 36, total_blks); /* block_count */
    put_le32(sb + 48, 15U);        /* segment_count */
    put_le32(sb + 52, 2U);         /* segment_count_ckpt = 2 */
    put_le32(sb + 60, 2U);         /* segment_count_nat = 2 (1 logical NAT seg) */
    put_le32(sb + 72, 16U);        /* segment0_blkaddr */
    put_le32(sb + 76, 16U);        /* cp_blkaddr = 16 */
    put_le32(sb + 84, 48U);        /* nat_blkaddr = 48 */
    put_le32(sb + 92, 80U);        /* main_blkaddr = 80 */
    put_le32(sb + 96, 3U);         /* root_ino = 3 */

    const char *vname = "F2FS_FLASH";
    for (size_t i = 0; vname[i]; i++) {
        put_le16(sb + 124U + i * 2U, (uint16_t)vname[i]);
    }

    /* Checkpoint pack 1 at blk 16: older version 1 */
    uint8_t *cp1 = img.data + 16U * bsize;
    put_le64(cp1 + 0, 1ULL);
    put_le32(cp1 + 132, 0x01U); /* CP_UMOUNT_FLAG */
    put_le32(cp1 + 136, 4U);
    put_le32(cp1 + 140, 1U);
    memcpy(img.data + 19U * bsize, cp1, 192U);

    /* Checkpoint pack 2 at blk 32: newer version 5, CP_UMOUNT_FLAG | CP_COMPACT_SUM_FLAG (0x05) */
    uint8_t *cp2 = img.data + 32U * bsize;
    put_le64(cp2 + 0, 5ULL);
    put_le64(cp2 + 8, 200ULL);
    put_le64(cp2 + 16, 12ULL);
    put_le32(cp2 + 132, 0x05U); /* CP_UMOUNT_FLAG | CP_COMPACT_SUM_FLAG */
    put_le32(cp2 + 136, 3U);    /* total 3 blocks: header(32), compact_sum(33), tail(34) */
    put_le32(cp2 + 140, 1U);    /* cp_pack_start_sum = 1 -> blk 33 */
    put_le32(cp2 + 156, 4U);    /* sit_ver_bitmap_bytesize = 4 */
    put_le32(cp2 + 160, 4U);    /* nat_ver_bitmap_bytesize = 4 */
    /* Set bit 0 of NAT bitmap (f2fs_test_bit(0) = 0x80) so NAT block 0 reads from 2nd copy at blk 48 + 16 = 64 */
    cp2[192 + 4] = 0x80U;
    memcpy(img.data + 34U * bsize, cp2, 200U);

    /* Compact summary at blk 33: put nid=6 (symlink) and nid=7 (direct_node) into NAT journal! */
    uint8_t *sum = img.data + 33U * bsize;
    put_le16(sum + 0, 2U); /* n_nats = 2 */
    /* entry 0 at +2: nid=6 -> blk 90 */
    put_le32(sum + 2, 6U); sum[6] = 1U; put_le32(sum + 7, 6U); put_le32(sum + 11, 90U);
    /* entry 1 at +15: nid=7 -> blk 91 */
    put_le32(sum + 15, 7U); sum[19] = 1U; put_le32(sum + 20, 4U); put_le32(sum + 24, 91U);

    /* NAT block 0 (2nd copy at blk 64 because nat_bitmap bit 0 == 1):
     *   nid 3 (root dir) -> blk 80
     *   nid 4 (flash.txt) -> blk 82
     *   nid 5 (inline.cfg) -> blk 84
     */
    uint8_t *nat0 = img.data + 64U * bsize;
    /* each f2fs_nat_entry is 9 bytes: version(1), ino(4), block_addr(4) */
    nat0[3 * 9 + 0] = 1U; put_le32(nat0 + 3 * 9 + 1, 3U); put_le32(nat0 + 3 * 9 + 5, 80U);
    nat0[4 * 9 + 0] = 1U; put_le32(nat0 + 4 * 9 + 1, 4U); put_le32(nat0 + 4 * 9 + 5, 82U);
    nat0[5 * 9 + 0] = 1U; put_le32(nat0 + 5 * 9 + 1, 5U); put_le32(nat0 + 5 * 9 + 5, 84U);

    /* Root dir inode (nid=3) at blk 80 with F2FS_EXTRA_ATTR (i_extra_isize = 36 -> 9 slots), dentry block at blk 81 */
    uint8_t *rn = img.data + 80U * bsize;
    put_le16(rn + 0, S_IFDIR | 0755U);
    rn[3] = 0x20U | 0x10U; /* F2FS_EXTRA_ATTR | F2FS_INLINE_DOTS */
    put_le32(rn + 12, 2U);
    put_le64(rn + 16, bsize);
    put_le64(rn + 24, 2U);
    put_le32(rn + 84, 3U); /* i_pino = 3 */
    put_le16(rn + 360, 36U); /* i_extra_isize = 36 */
    put_le32(rn + 360 + 36, 81U); /* first i_addr -> dentry block 81 */
    put_le32(rn + 4072, 3U); put_le32(rn + 4076, 3U);

    /* Dentry block at blk 81:
     *   slot 0..1 ("flash.txt", 9 chars = 2 slots) -> ino 4, FT_REG(1)
     *   slot 2..3 ("inline.cfg", 10 chars = 2 slots) -> ino 5, FT_REG(1)
     *   slot 4    ("f2fs.lnk", 8 chars = 1 slot) -> ino 6, FT_SYMLINK(7)
     */
    uint8_t *db = img.data + 81U * bsize;
    db[0] = (1U << 0) | (1U << 2) | (1U << 4); /* little-endian slot bits 0, 2, 4 */
    uint8_t *de = db + 30U;
    uint8_t *fn = db + 2384U;

    put_le32(de + 0 * 11 + 4, 4U); put_le16(de + 0 * 11 + 8, 9U);  de[0 * 11 + 10] = 1U;
    memcpy(fn + 0 * 8, "flash.txt", 9U);

    put_le32(de + 2 * 11 + 4, 5U); put_le16(de + 2 * 11 + 8, 10U); de[2 * 11 + 10] = 1U;
    memcpy(fn + 2 * 8, "inline.cfg", 10U);

    put_le32(de + 4 * 11 + 4, 6U); put_le16(de + 4 * 11 + 8, 8U);  de[4 * 11 + 10] = 7U;
    memcpy(fn + 4 * 8, "f2fs.lnk", 8U);

    /* Regular file inode (nid=4) at blk 82:
     * Make extra_isize=3688 so addrs_per_inode = 1 (slot 0 -> blk 83), and block 1 comes from i_nid[0] = 7 (blk 91 -> data blk 92)!
     */
    const char *part0_prefix = "F2FS_HEAD_";
    const char *tail_msg = "TAIL_ACROSS_DIRECT_NODE!";
    size_t file_sz = bsize + strlen(tail_msg);
    uint8_t *fn4 = img.data + 82U * bsize;
    put_le16(fn4 + 0, S_IFREG | 0644U);
    fn4[3] = 0x20U; /* F2FS_EXTRA_ATTR */
    put_le32(fn4 + 12, 1U);
    put_le64(fn4 + 16, file_sz);
    put_le64(fn4 + 24, 3U);
    put_le16(fn4 + 360, 3688U); /* leaves (3692 - 3688)/4 = 1 direct addr in inode! */
    put_le32(fn4 + 360 + 3688U, 83U); /* logical blk 0 -> phys blk 83 */
    put_le32(fn4 + 4052, 7U);         /* i_nid[0] -> direct node nid 7 (at blk 91) */
    put_le32(fn4 + 4072, 4U); put_le32(fn4 + 4076, 4U);

    memset(img.data + 83U * bsize, 'A', bsize);
    memcpy(img.data + 83U * bsize, part0_prefix, strlen(part0_prefix));
    /* Direct node nid=7 at blk 91: addr[0] -> blk 92 */
    uint8_t *dn7 = img.data + 91U * bsize;
    put_le32(dn7 + 0, 92U);
    put_le32(dn7 + 4072, 7U); put_le32(dn7 + 4076, 4U);
    memcpy(img.data + 92U * bsize, tail_msg, strlen(tail_msg));

    /* Inline regular file (nid=5) at blk 84: F2FS_EXTRA_ATTR | F2FS_INLINE_DATA | F2FS_DATA_EXIST */
    const char *inline_txt = "mode=flash_friendly\n";
    uint8_t *fn5 = img.data + 84U * bsize;
    put_le16(fn5 + 0, S_IFREG | 0644U);
    fn5[3] = 0x20U | 0x02U | 0x08U;
    put_le32(fn5 + 12, 1U);
    put_le64(fn5 + 16, strlen(inline_txt));
    put_le16(fn5 + 360, 36U);
    /* inline_data starts at 360 + extra_isize(36) + 4 = 400 */
    memcpy(fn5 + 400U, inline_txt, strlen(inline_txt));
    put_le32(fn5 + 4072, 5U); put_le32(fn5 + 4076, 5U);

    /* Symlink inode (nid=6) at blk 90: F2FS_INLINE_DATA | F2FS_DATA_EXIST -> "flash.txt" */
    const char *lnk = "flash.txt";
    uint8_t *fn6 = img.data + 90U * bsize;
    put_le16(fn6 + 0, S_IFLNK | 0777U);
    fn6[3] = 0x02U | 0x08U;
    put_le32(fn6 + 12, 1U);
    put_le64(fn6 + 16, strlen(lnk));
    /* extra_isize=0 -> inline_data at 360 + 4 = 364 */
    memcpy(fn6 + 364U, lnk, strlen(lnk));
    put_le32(fn6 + 4072, 6U); put_le32(fn6 + 4076, 6U);

    legacyfs_probe_info_t pinfo;
    assert(legacyfs_probe_io(mem_read_cb, &img, img.size, &pinfo) == 0);
    assert(pinfo.kind == LEGACYFS_KIND_F2FS);
    assert(pinfo.can_mount_ro == 1);
    assert(strcmp(pinfo.label, "F2FS_FLASH") == 0);

    legacyfs_t *fs = NULL;
    assert(legacyfs_open_io(mem_read_cb, &img, img.size, LEGACYFS_KIND_UNKNOWN, &fs) == 0);

    /* Verify multi-block file spanning inode direct addr + i_nid[0] direct node */
    uint64_t ino4 = 0;
    assert(legacyfs_lookup_path(fs, "/flash.txt", &ino4) == 0);
    char rbuf[8192];
    size_t got = 0;
    assert(legacyfs_read(fs, ino4, 0, sizeof(rbuf), rbuf, &got) == 0);
    assert(got == file_sz);
    assert(memcmp(rbuf, part0_prefix, strlen(part0_prefix)) == 0);
    assert(memcmp(rbuf + bsize, tail_msg, strlen(tail_msg)) == 0);

    /* Verify inline_data file */
    uint64_t ino5 = 0;
    assert(legacyfs_lookup_path(fs, "/inline.cfg", &ino5) == 0);
    assert(legacyfs_read(fs, ino5, 0, sizeof(rbuf), rbuf, &got) == 0);
    assert(got == strlen(inline_txt) && memcmp(rbuf, inline_txt, got) == 0);

    /* Verify symlink */
    uint64_t ino6 = 0;
    assert(legacyfs_lookup_path(fs, "/f2fs.lnk", &ino6) == 0);
    size_t llen = 0;
    assert(legacyfs_readlink(fs, ino6, rbuf, sizeof(rbuf), &llen) == 0);
    assert(llen == strlen(lnk) && strcmp(rbuf, lnk) == 0);

    legacyfs_close(fs);
    free(img.data);
}

/* 16. Synthetic OpenZFS test (vdev XDR nvlist, uberblock ring, Fletcher-4, LZ4 block, MOS->DSL->ZPL, SA + microzap) */
static void zfs_fletcher4_fill(const uint8_t *blk, size_t psize, uint8_t *bp) {
    uint64_t a = 0, b = 0, c = 0, d = 0;
    for (size_t i = 0; i < psize; i += 4U) {
        uint32_t w = (uint32_t)blk[i] | ((uint32_t)blk[i + 1] << 8) |
                     ((uint32_t)blk[i + 2] << 16) | ((uint32_t)blk[i + 3] << 24);
        a += w; b += a; c += b; d += c;
    }
    put_le64(bp + 96, a);
    put_le64(bp + 104, b);
    put_le64(bp + 112, c);
    put_le64(bp + 120, d);
}

static void zfs_make_bp(
    uint8_t *bp,
    const uint8_t *phys_blk,
    uint64_t dva_byte_off,
    uint32_t lsize,
    uint32_t psize,
    uint8_t compress,
    uint8_t obj_type,
    uint8_t level,
    uint64_t txg
) {
    memset(bp, 0, 128U);
    put_le64(bp + 0, psize >> 9);
    put_le64(bp + 8, dva_byte_off >> 9);
    uint64_t prop = ((uint64_t)((lsize >> 9) - 1U)) |
                    ((uint64_t)((psize >> 9) - 1U) << 16) |
                    ((uint64_t)compress << 32) |
                    ((uint64_t)7U << 40) | /* ZIO_CHECKSUM_FLETCHER_4 */
                    ((uint64_t)obj_type << 48) |
                    ((uint64_t)level << 56) |
                    (1ULL << 63);          /* little-endian */
    put_le64(bp + 48, prop);
    put_le64(bp + 72, 0ULL);  /* blk_phys_birth (0 when equal to logical birth) */
    put_le64(bp + 80, txg);   /* blk_birth_word[1] (logical birth) */
    put_le64(bp + 88, 1ULL);  /* blk_fill */
    zfs_fletcher4_fill(phys_blk, psize, bp);
}

static void zfs_mzap_add(uint8_t *blk, size_t idx, const char *name, uint64_t val) {
    put_le64(blk + 0, (1ULL << 63) | 3ULL); /* ZBT_MICRO */
    uint8_t *ent = blk + 64U + idx * 64U;
    put_le64(ent + 0, val);
    strncpy((char *)ent + 14U, name, 49U);
}

static void test_zfs(void) {
    /* Vdev physical data starts at 4 MiB (0x400000); allocate 4.5 MiB */
    const size_t data_base = 0x400000U;
    const size_t sz = data_base + 512U * 1024U;
    mem_img_t img = { (uint8_t *)calloc(1, sz), sz };
    assert(img.data != NULL);

    /* 1. XDR nvlist at +16384 in vdev label L0: pool name = "tank", pool_guid = 0x1122334455667788 */
    uint8_t *nvl = img.data + 16384U;
    nvl[0] = 1U; /* NV_ENCODE_XDR */
    nvl[1] = 1U;
    put_be32(nvl + 4, 0U); /* version 0 */
    put_be32(nvl + 8, 1U); /* NV_UNIQUE_NAME */
    /* nvpair 0 at +12: string "name" = "tank"
     * encoded_sz(4) + decoded_sz(4) + name_len(4) + "name"(4) + type=9(4) + n_elem=1(4) + str_len(4) + "tank"(4) = 32B!
     * Wait: in Solaris/ZFS XDR nvlist, every nvpair has:
     *   encoded_sz (4), decoded_sz (4), string name (4 + aligned_len), data_type (4), n_elements (4), value...
     */
    uint8_t *p = nvl + 12U;
    put_be32(p + 0, 32U);
    put_be32(p + 4, 32U);
    put_be32(p + 8, 4U); memcpy(p + 12, "name", 4U);
    put_be32(p + 16, 9U); /* DATA_TYPE_STRING */
    put_be32(p + 20, 1U); /* nelem = 1 */
    put_be32(p + 24, 4U); memcpy(p + 28, "tank", 4U);
    p += 32U;
    /* nvpair 1: uint64 "pool_guid" = 0xCAFEBABE12345678ULL -> 4+4 + (4+12) + 4 + 4 + 8 = 40B */
    put_be32(p + 0, 40U);
    put_be32(p + 4, 40U);
    put_be32(p + 8, 9U); memcpy(p + 12, "pool_guid", 9U);
    put_be32(p + 24, 8U); /* DATA_TYPE_UINT64 */
    put_be32(p + 28, 1U);
    put_be64(p + 32, 0xCAFEBABE12345678ULL);

    /* Allocate 4 KiB blocks inside the vdev data area (relative to data_base = 0x400000):
     *   dva 0x0000: MOS objset_phys_t (4096B)
     *   dva 0x1000: MOS meta dnode array block 0 (objects 0..7, 4096B)
     *   dva 0x2000: MOS obj 1 ZAP ("root_dataset" -> 2)
     *   dva 0x3000: ZPL objset_phys_t (4096B)
     *   dva 0x4000: ZPL meta dnode array block 0 (objects 0..7, 4096B)
     *   dva 0x5000: ZPL obj 1 MASTER_NODE ZAP ("ROOT" -> 4, "SA_ATTRS" -> 2)
     *   dva 0x6000: ZPL obj 2 SA_ATTRS ZAP ("REGISTRY" -> 3, "LAYOUTS" -> 5)
     *   dva 0x7000: ZPL obj 3 REGISTRY ZAP
     *   dva 0x8000: ZPL obj 5 LAYOUTS FatZAP (leaf at block 1 = dva 0x9000)
     *   dva 0xA000: ZPL obj 4 ROOT dir ZAP ("pool.txt" -> 6, "z.lnk" -> 7)
     *   dva 0xB000: ZPL obj 6 regular file LZ4-compressed data block (psize=512, lsize=4096)
     */
    uint8_t *mos_os    = img.data + data_base + 0x0000U;
    uint8_t *mos_dnarr = img.data + data_base + 0x1000U;
    uint8_t *mos_zap1  = img.data + data_base + 0x2000U;
    uint8_t *zpl_os    = img.data + data_base + 0x3000U;
    uint8_t *zpl_dnarr = img.data + data_base + 0x4000U;
    uint8_t *zpl_mn    = img.data + data_base + 0x5000U;
    uint8_t *zpl_sa    = img.data + data_base + 0x6000U;
    uint8_t *zpl_reg   = img.data + data_base + 0x7000U;
    uint8_t *zpl_lay0  = img.data + data_base + 0x8000U;
    uint8_t *zpl_lay1  = img.data + data_base + 0x9000U;
    uint8_t *zpl_rdir  = img.data + data_base + 0xA000U;
    uint8_t *zpl_fblk  = img.data + data_base + 0xB000U;

    /* Build file LZ4 block at zpl_fblk: ZFS LZ4 starts with 4-byte BE compressed length + LZ4 raw block */
    const char *msg = "OpenZFS copy-on-write ZPL dataset with Fletcher-4 and LZ4 block!";
    size_t mlen = strlen(msg);
    /* Single literal-only LZ4 sequence: token = (15 << 4), ext_len = mlen - 15, then mlen literal bytes */
    assert(mlen >= 15 && mlen < 270);
    uint32_t lz4_clen = 2U + (uint32_t)mlen;
    put_be32(zpl_fblk + 0, lz4_clen);
    zpl_fblk[4] = 0xF0U;
    zpl_fblk[5] = (uint8_t)(mlen - 15U);
    memcpy(zpl_fblk + 6U, msg, mlen);

    /* ZPL ROOT dir microzap */
    zfs_mzap_add(zpl_rdir, 0, "pool.txt", (8ULL << 60) | 6ULL);
    zfs_mzap_add(zpl_rdir, 1, "z.lnk",    (10ULL << 60) | 7ULL);

    /* ZPL MASTER_NODE & SA_ATTRS & REGISTRY microzaps */
    zfs_mzap_add(zpl_mn, 0, "ROOT", 4ULL);
    zfs_mzap_add(zpl_mn, 1, "SA_ATTRS", 2ULL);

    zfs_mzap_add(zpl_sa, 0, "REGISTRY", 3ULL);
    zfs_mzap_add(zpl_sa, 1, "LAYOUTS", 5ULL);

    /* SA REGISTRY: SA_ATTR_ENCODE(len, attr_id): (len << 24) | attr_id */
    zfs_mzap_add(zpl_reg, 0, "ZPL_MODE",    (8ULL << 24) | 0ULL);
    zfs_mzap_add(zpl_reg, 1, "ZPL_SIZE",    (8ULL << 24) | 1ULL);
    zfs_mzap_add(zpl_reg, 2, "ZPL_UID",     (8ULL << 24) | 2ULL);
    zfs_mzap_add(zpl_reg, 3, "ZPL_GID",     (8ULL << 24) | 3ULL);
    zfs_mzap_add(zpl_reg, 4, "ZPL_LINKS",   (8ULL << 24) | 4ULL);
    zfs_mzap_add(zpl_reg, 5, "ZPL_MTIME",   (16ULL << 24) | 5ULL);
    zfs_mzap_add(zpl_reg, 6, "ZPL_SYMLINK", (0ULL << 24) | 6ULL); /* variable-length! */

    /* SA LAYOUTS FatZAP:
     *   block 0 (zpl_lay0): ZBT_HEADER
     *   block 1 (zpl_lay1): ZBT_LEAF with:
     *     layout "2": [0(MODE), 1(SIZE), 2(UID), 3(GID), 4(LINKS), 5(MTIME)] (6 x uint16_t BE)
     *     layout "3": [0(MODE), 1(SIZE), 4(LINKS), 6(SYMLINK)] (4 x uint16_t BE)
     */
    put_le64(zpl_lay0 + 0, (1ULL << 63) | 1ULL); /* ZBT_HEADER */
    put_le64(zpl_lay0 + 8, 0x2F52AB2ABULL);
    put_le64(zpl_lay1 + 0, (1ULL << 63) | 0ULL); /* ZBT_LEAF */
    put_le32(zpl_lay1 + 24, 0x2AB1EAFU);
    put_le16(zpl_lay1 + 30, 2U); /* 2 entries */
    /* For 4096B leaf: chunks start at 48 + 4096/16 = 304, each chunk is 24 bytes */
    uint8_t *chBase = zpl_lay1 + 304U;
    /* Chunk 0: entry "2" -> name chunk 1 (2 bytes "2\0"), value chunk 2 (6 x 2B BE) */
    chBase[0 * 24 + 0] = 252U; chBase[0 * 24 + 1] = 2U; put_le16(chBase + 0 * 24 + 2, 0xFFFFU);
    put_le16(chBase + 0 * 24 + 4, 1U); put_le16(chBase + 0 * 24 + 6, 2U);
    put_le16(chBase + 0 * 24 + 8, 2U); put_le16(chBase + 0 * 24 + 10, 6U);
    chBase[1 * 24 + 0] = 251U; chBase[1 * 24 + 1] = '2'; chBase[1 * 24 + 2] = '\0'; put_le16(chBase + 1 * 24 + 22, 0xFFFFU);
    chBase[2 * 24 + 0] = 251U;
    for (uint16_t k = 0; k < 6U; k++) put_be16(chBase + 2 * 24 + 1U + k * 2U, k);
    put_le16(chBase + 2 * 24 + 22, 0xFFFFU);

    /* Chunk 3: entry "3" -> name chunk 4 ("3\0"), value chunk 5 ([0, 1, 4, 6]) */
    chBase[3 * 24 + 0] = 252U; chBase[3 * 24 + 1] = 2U; put_le16(chBase + 3 * 24 + 2, 0xFFFFU);
    put_le16(chBase + 3 * 24 + 4, 4U); put_le16(chBase + 3 * 24 + 6, 2U);
    put_le16(chBase + 3 * 24 + 8, 5U); put_le16(chBase + 3 * 24 + 10, 4U);
    chBase[4 * 24 + 0] = 251U; chBase[4 * 24 + 1] = '3'; chBase[4 * 24 + 2] = '\0'; put_le16(chBase + 4 * 24 + 22, 0xFFFFU);
    chBase[5 * 24 + 0] = 251U;
    put_be16(chBase + 5 * 24 + 1U, 0U);
    put_be16(chBase + 5 * 24 + 3U, 1U);
    put_be16(chBase + 5 * 24 + 5U, 4U);
    put_be16(chBase + 5 * 24 + 7U, 6U);
    put_le16(chBase + 5 * 24 + 22, 0xFFFFU);

    /* Populate ZPL dnodes in zpl_dnarr (512B per object):
     *   obj 1: MASTER_NODE -> zpl_mn (0x5000)
     *   obj 2: SA_ATTRS -> zpl_sa (0x6000)
     *   obj 3: REGISTRY -> zpl_reg (0x7000)
     *   obj 4: ROOT dir -> zpl_rdir (0xA000), SA layout 2 bonus
     *   obj 5: LAYOUTS FatZAP -> 2 blocks (0x8000, 0x9000 -> dn_nblkptr = 2)
     *   obj 6: regular file -> zpl_fblk (0xB000, LZ4 compress=15, psize=512, lsize=4096), SA layout 2 bonus
     *   obj 7: symlink -> SA layout 3 bonus with variable-length ZPL_SYMLINK = "pool.txt"
     */
    #define ZFS_INIT_DNODE(arr, oid, ot, nbp, btype, blen, blksz, maxblk) do { \
        uint8_t *dn = (arr) + (size_t)(oid) * 512U; \
        dn[0] = (ot); dn[1] = 17U; dn[2] = 1U; dn[3] = (nbp); dn[4] = (btype); \
        put_le16(dn + 8, (uint16_t)((blksz) / 512U)); \
        put_le16(dn + 10, (blen)); \
        put_le64(dn + 16, (maxblk)); \
    } while (0)

    ZFS_INIT_DNODE(zpl_dnarr, 1, 21U, 1U, 0U, 0U, 4096U, 0ULL);
    zfs_make_bp(zpl_dnarr + 1 * 512U + 64U, zpl_mn, 0x5000ULL, 4096U, 4096U, 2U, 21U, 0U, 9ULL);

    ZFS_INIT_DNODE(zpl_dnarr, 2, 43U, 1U, 0U, 0U, 4096U, 0ULL);
    zfs_make_bp(zpl_dnarr + 2 * 512U + 64U, zpl_sa, 0x6000ULL, 4096U, 4096U, 2U, 43U, 0U, 9ULL);

    ZFS_INIT_DNODE(zpl_dnarr, 3, 45U, 1U, 0U, 0U, 4096U, 0ULL);
    zfs_make_bp(zpl_dnarr + 3 * 512U + 64U, zpl_reg, 0x7000ULL, 4096U, 4096U, 2U, 45U, 0U, 9ULL);

    ZFS_INIT_DNODE(zpl_dnarr, 5, 46U, 2U, 0U, 0U, 4096U, 1ULL);
    zfs_make_bp(zpl_dnarr + 5 * 512U + 64U,  zpl_lay0, 0x8000ULL, 4096U, 4096U, 2U, 46U, 0U, 9ULL);
    zfs_make_bp(zpl_dnarr + 5 * 512U + 192U, zpl_lay1, 0x9000ULL, 4096U, 4096U, 2U, 46U, 0U, 9ULL);

    /* Helper for SA layout 2 bonus (hdr_sz=8, layout=2: MODE(8), SIZE(8), UID(8), GID(8), LINKS(8), MTIME(16) = 56B -> total 64B) */
    ZFS_INIT_DNODE(zpl_dnarr, 4, 20U, 1U, 44U, 64U, 4096U, 0ULL);
    zfs_make_bp(zpl_dnarr + 4 * 512U + 64U, zpl_rdir, 0xA000ULL, 4096U, 4096U, 2U, 20U, 0U, 9ULL);
    uint8_t *b4 = zpl_dnarr + 4 * 512U + 192U;
    put_le32(b4 + 0, 0x2F505AU);
    put_le16(b4 + 4, (1U << 10) | 2U); /* hdr_sz=8B, layout=2 */
    put_le64(b4 + 8, S_IFDIR | 0755ULL);
    put_le64(b4 + 16, 4ULL);
    put_le64(b4 + 24, 1000ULL);
    put_le64(b4 + 32, 1000ULL);
    put_le64(b4 + 40, 2ULL);
    put_le64(b4 + 48, 1700000000ULL);

    /* Obj 6: regular file with LZ4 data block */
    ZFS_INIT_DNODE(zpl_dnarr, 6, 19U, 1U, 44U, 64U, 4096U, 0ULL);
    zfs_make_bp(zpl_dnarr + 6 * 512U + 64U, zpl_fblk, 0xB000ULL, 4096U, 512U, 15U /* LZ4 */, 19U, 0U, 9ULL);
    uint8_t *b6 = zpl_dnarr + 6 * 512U + 192U;
    put_le32(b6 + 0, 0x2F505AU);
    put_le16(b6 + 4, (1U << 10) | 2U);
    put_le64(b6 + 8, S_IFREG | 0644ULL);
    put_le64(b6 + 16, mlen);
    put_le64(b6 + 24, 1000ULL);
    put_le64(b6 + 32, 1000ULL);
    put_le64(b6 + 40, 1ULL);
    put_le64(b6 + 48, 1700000000ULL);

    /* Obj 7: SA symlink using layout 3 ([MODE, SIZE, LINKS, SYMLINK(var-len=8)], hdr_sz=8 with sa_lengths[0]=8 at +6) */
    const char *zlnk = "pool.txt";
    ZFS_INIT_DNODE(zpl_dnarr, 7, 19U, 1U, 44U, 40U, 512U, 0ULL);
    uint8_t *b7 = zpl_dnarr + 7 * 512U + 192U;
    put_le32(b7 + 0, 0x2F505AU);
    put_le16(b7 + 4, (1U << 10) | 3U); /* hdr_sz=8B, layout=3 */
    put_le16(b7 + 6, (uint16_t)strlen(zlnk)); /* var-len attr 0 length = 8 */
    put_le64(b7 + 8, S_IFLNK | 0777ULL);
    put_le64(b7 + 16, strlen(zlnk));
    put_le64(b7 + 24, 1ULL);
    memcpy(b7 + 32U, zlnk, strlen(zlnk));

    /* ZPL objset_phys_t at zpl_os: os_meta_dnode points to zpl_dnarr (0x4000) */
    ZFS_INIT_DNODE(zpl_os, 0, 10U, 1U, 0U, 0U, 4096U, 0ULL);
    zfs_make_bp(zpl_os + 64U, zpl_dnarr, 0x4000ULL, 4096U, 4096U, 2U, 10U, 0U, 9ULL);

    /* MOS objects in mos_dnarr:
     *   obj 1: pool directory microzap -> "root_dataset" = 2
     *   obj 2: dsl_dir_phys_t -> dd_head_dataset_obj = 3 (at bonus +8)
     *   obj 3: dsl_dataset_phys_t -> ds_bp at bonus +128 pointing to zpl_os (0x3000)
     */
    zfs_mzap_add(mos_zap1, 0, "root_dataset", 2ULL);
    ZFS_INIT_DNODE(mos_dnarr, 1, 1U, 1U, 0U, 0U, 4096U, 0ULL);
    zfs_make_bp(mos_dnarr + 1 * 512U + 64U, mos_zap1, 0x2000ULL, 4096U, 4096U, 2U, 1U, 0U, 9ULL);

    ZFS_INIT_DNODE(mos_dnarr, 2, 12U, 1U, 12U, 256U, 512U, 0ULL);
    put_le64(mos_dnarr + 2 * 512U + 192U + 8U, 3ULL); /* dd_head_dataset_obj = 3 */

    ZFS_INIT_DNODE(mos_dnarr, 3, 16U, 1U, 16U, 320U, 512U, 0ULL);
    zfs_make_bp(mos_dnarr + 3 * 512U + 192U + 128U, zpl_os, 0x3000ULL, 4096U, 4096U, 2U, 11U, 0U, 9ULL);

    /* MOS objset_phys_t at mos_os: os_meta_dnode points to mos_dnarr (0x1000) */
    ZFS_INIT_DNODE(mos_os, 0, 10U, 1U, 0U, 0U, 4096U, 0ULL);
    zfs_make_bp(mos_os + 64U, mos_dnarr, 0x1000ULL, 4096U, 4096U, 2U, 10U, 0U, 9ULL);

    #undef ZFS_INIT_DNODE

    /* Uberblock ring at +131072: slot 0 has stale txg=5 (invalid rootbp), slot 4 (+4096) has live txg=9 */
    uint8_t *ub0 = img.data + 131072U;
    put_le64(ub0 + 0, 0x00bab10cULL);
    put_le64(ub0 + 8, 5000ULL);
    put_le64(ub0 + 16, 5ULL);

    uint8_t *ub4 = img.data + 131072U + 4096U;
    put_le64(ub4 + 0, 0x00bab10cULL);
    put_le64(ub4 + 8, 5000ULL);
    put_le64(ub4 + 16, 9ULL);
    zfs_make_bp(ub4 + 40U, mos_os, 0x0000ULL, 4096U, 4096U, 2U, 11U, 0U, 9ULL);

    legacyfs_probe_info_t pinfo;
    assert(legacyfs_probe_io(mem_read_cb, &img, img.size, &pinfo) == 0);
    assert(pinfo.kind == LEGACYFS_KIND_ZFS);
    assert(pinfo.can_mount_ro == 1);
    assert(strcmp(pinfo.label, "tank") == 0);

    verify_file_and_link(&img, LEGACYFS_KIND_ZFS, "/pool.txt", msg, "/z.lnk", zlnk);
    free(img.data);
}

/* 17. Synthetic Bcachefs test (bch_sb, clean roots, multi-level btree_ptr_v2, inode_v2/v3, dirent, inline_data, LZ4 extent) */
static size_t bch_varint_encode(uint8_t *dst, uint64_t val) {
    if (val < (1ULL << 7)) {
        dst[0] = (uint8_t)((val << 1) | 1ULL);
        return 1U;
    }
    if (val < (1ULL << 14)) {
        uint16_t v = (uint16_t)((val << 2) | 2ULL);
        put_le16(dst, v);
        return 2U;
    }
    if (val < (1ULL << 28)) {
        uint32_t v = (uint32_t)((val << 4) | 8ULL);
        put_le32(dst, v);
        return 4U;
    }
    dst[0] = 0U;
    put_le64(dst + 1U, val);
    return 9U;
}

static size_t bch_write_bkey_i(
    uint8_t *dst,
    uint8_t type,
    uint64_t inode,
    uint64_t offset,
    uint32_t size_sec,
    const void *val,
    size_t val_len
) {
    size_t val_pad = (val_len + 7U) & ~7U;
    size_t total = 40U + val_pad;
    memset(dst, 0, total);
    dst[0] = (uint8_t)(total / 8U);
    dst[1] = 1U; /* KEY_FORMAT_CURRENT (unpacked) */
    dst[2] = type;
    put_le32(dst + 16U, size_sec);
    put_le32(dst + 20U, 0U);      /* snapshot */
    put_le64(dst + 24U, offset);  /* bpos.offset */
    put_le64(dst + 32U, inode);   /* bpos.inode */
    if (val && val_len > 0) memcpy(dst + 40U, val, val_len);
    return total;
}

static uint64_t bch_make_ptr(uint64_t byte_off, uint8_t dev) {
    return 1ULL | (((byte_off >> 9) & ((1ULL << 44) - 1ULL)) << 4) | ((uint64_t)dev << 48);
}

/* Linux fs/bcachefs/extents_format.h CRC entry encoders */
static uint64_t bch_make_crc32(uint32_t comp_sec, uint32_t uncomp_sec, uint32_t slice_off_sec, uint8_t csum_type, uint8_t comp_type) {
    return (1ULL << 1) |
           (((uint64_t)(comp_sec - 1U) & 0x7FULL) << 2) |
           (((uint64_t)(uncomp_sec - 1U) & 0x7FULL) << 9) |
           (((uint64_t)slice_off_sec & 0x7FULL) << 16) |
           (((uint64_t)csum_type & 0xFULL) << 24) |
           (((uint64_t)comp_type & 0xFULL) << 28);
}

static uint64_t bch_make_crc64_w0(uint32_t comp_sec, uint32_t uncomp_sec, uint32_t slice_off_sec, uint16_t nonce, uint8_t csum_type, uint8_t comp_type) {
    return (1ULL << 2) |
           (((uint64_t)(comp_sec - 1U) & 0x1FFULL) << 3) |
           (((uint64_t)(uncomp_sec - 1U) & 0x1FFULL) << 12) |
           (((uint64_t)slice_off_sec & 0x1FFULL) << 21) |
           (((uint64_t)nonce & 0x3FFULL) << 30) |
           (((uint64_t)csum_type & 0xFULL) << 40) |
           (((uint64_t)comp_type & 0xFULL) << 44);
}

static uint64_t bch_make_crc128_w0(uint32_t comp_sec, uint32_t uncomp_sec, uint32_t slice_off_sec, uint16_t nonce, uint8_t csum_type, uint8_t comp_type) {
    return (1ULL << 3) |
           (((uint64_t)(comp_sec - 1U) & 0x1FFFULL) << 4) |
           (((uint64_t)(uncomp_sec - 1U) & 0x1FFFULL) << 17) |
           (((uint64_t)slice_off_sec & 0x1FFFULL) << 30) |
           (((uint64_t)nonce & 0x1FFFULL) << 43) |
           (((uint64_t)csum_type & 0xFULL) << 56) |
           (((uint64_t)comp_type & 0xFULL) << 60);
}

static void test_bcachefs(void) {
    const size_t sz = 64U * 1024U;
    mem_img_t img = { (uint8_t *)calloc(1, sz), sz };
    assert(img.data != NULL);

    /* Layout (block_size = 4096, btree_node_size = 4096):
     *   0x1000 (4096):  Superblock (bch_sb) + BCH_SB_FIELD_members_v1 + BCH_SB_FIELD_clean
     *   0x3000 (12288): Inodes btree internal root (level 1, KEY_TYPE_btree_ptr_v2 -> 0x4000)
     *   0x4000 (16384): Inodes btree leaf (level 0): ino 4096 (root), 4097 (sub), 4098 (inline.txt), 4099 (bch.lnk), 4100 (data.bin)
     *   0x5000 (20480): Dirents btree leaf (level 0): root -> sub, inline.txt, bch.lnk; sub -> data.bin
     *   0x6000 (24576): Extents btree leaf (level 0): inline.txt (inline_data), bch.lnk (inline_data), data.bin (LZ4 extent -> 0x7000)
     *   0x7000 (28672): LZ4-compressed data block for /sub/data.bin
     */
    static const uint8_t bch_magic[16] = {
        0xc6, 0x85, 0x73, 0xf6, 0x66, 0xce, 0x90, 0xa9,
        0xd9, 0x6a, 0x60, 0xcf, 0x80, 0x3d, 0xf7, 0xef
    };
    uint8_t *sb = img.data + 4096U;
    put_le16(sb + 16U, 0x0100U);
    memcpy(sb + 24U, bch_magic, 16U);
    for (int i = 0; i < 16; i++) sb[40U + (size_t)i] = (uint8_t)(0xA0U + i);
    memcpy(sb + 72U, "bcache-test", 11U);
    put_le64(sb + 104U, 8ULL);
    put_le16(sb + 120U, 8U); /* block_size = 8 * 512 = 4096 */
    sb[122] = 0U; /* dev_idx */
    sb[123] = 1U; /* nr_devices */
    put_le64(sb + 144U, (8ULL << 12)); /* btree_node_size = 8 * 512 = 4096 */

    /* Build variable fields starting at sb + 752 */
    uint8_t *vf = sb + 752U;
    size_t vpos = 0;

    /* Field 1: BCH_SB_FIELD_members_v1 (8B hdr + 56B member = 64B = 8 u64s) */
    put_le32(vf + vpos + 0U, 8U);
    put_le32(vf + vpos + 4U, 1U); /* members_v1 */
    put_le64(vf + vpos + 8U + 16U, 16ULL); /* nbuckets = 16 */
    put_le16(vf + vpos + 8U + 26U, 8U);    /* bucket_size = 8 sectors (4096B) */
    vpos += 64U;

    /* Field 2: BCH_SB_FIELD_clean (type 11) with 3 BCH_JSET_ENTRY_btree_root entries */
    size_t clean_start = vpos;
    put_le32(vf + clean_start + 4U, 11U);
    put_le64(vf + clean_start + 16U, 1ULL); /* journal_seq */
    size_t cpos = clean_start + 24U;

    /* Root 0: extents (btree_id=0, level=0, ptr -> 0x6000) */
    uint8_t ptr_v2_ext[40];
    memset(ptr_v2_ext, 0, sizeof(ptr_v2_ext));
    put_le64(ptr_v2_ext + 32U, bch_make_ptr(0x6000ULL, 0U));
    size_t rk_ext = bch_write_bkey_i(vf + cpos + 8U, 18U, UINT64_MAX, UINT64_MAX, 0U, ptr_v2_ext, sizeof(ptr_v2_ext));
    put_le16(vf + cpos + 0U, (uint16_t)(rk_ext / 8U));
    vf[cpos + 2U] = 0U; /* BTREE_ID_extents */
    vf[cpos + 3U] = 0U; /* level 0 */
    vf[cpos + 4U] = 1U; /* BCH_JSET_ENTRY_btree_root */
    cpos += 8U + rk_ext;

    /* Root 1: inodes (btree_id=1, level=1 internal root -> 0x3000) */
    uint8_t ptr_v2_ino[40];
    memset(ptr_v2_ino, 0, sizeof(ptr_v2_ino));
    put_le64(ptr_v2_ino + 32U, bch_make_ptr(0x3000ULL, 0U));
    size_t rk_ino = bch_write_bkey_i(vf + cpos + 8U, 18U, 0ULL, UINT64_MAX, 0U, ptr_v2_ino, sizeof(ptr_v2_ino));
    put_le16(vf + cpos + 0U, (uint16_t)(rk_ino / 8U));
    vf[cpos + 2U] = 1U; /* BTREE_ID_inodes */
    vf[cpos + 3U] = 1U; /* level 1 */
    vf[cpos + 4U] = 1U; /* BCH_JSET_ENTRY_btree_root */
    cpos += 8U + rk_ino;

    /* Root 2: dirents (btree_id=2, level=0 -> 0x5000) */
    uint8_t ptr_dir[8];
    put_le64(ptr_dir, bch_make_ptr(0x5000ULL, 0U));
    size_t rk_dir = bch_write_bkey_i(vf + cpos + 8U, 5U /* btree_ptr */, UINT64_MAX, UINT64_MAX, 0U, ptr_dir, sizeof(ptr_dir));
    put_le16(vf + cpos + 0U, (uint16_t)(rk_dir / 8U));
    vf[cpos + 2U] = 2U; /* BTREE_ID_dirents */
    vf[cpos + 3U] = 0U; /* level 0 */
    vf[cpos + 4U] = 1U; /* BCH_JSET_ENTRY_btree_root */
    cpos += 8U + rk_dir;

    put_le32(vf + clean_start + 0U, (uint32_t)((cpos - clean_start) / 8U));
    vpos = cpos;
    put_le32(sb + 124U, (uint32_t)(vpos / 8U));

    /* Inodes internal node (level 1) at 0x3000 pointing to leaf at 0x4000 */
    uint8_t *ino_root = img.data + 0x3000U;
    put_le64(ino_root + 136U, 11ULL); /* bset.seq */
    uint8_t leaf_ptr_v2[40];
    memset(leaf_ptr_v2, 0, sizeof(leaf_ptr_v2));
    put_le64(leaf_ptr_v2 + 16U, 4096ULL); /* min_key.offset = 4096 */
    put_le64(leaf_ptr_v2 + 32U, bch_make_ptr(0x4000ULL, 0U));
    size_t ir_len = bch_write_bkey_i(ino_root + 160U, 18U, 0ULL, 5000ULL, 0U, leaf_ptr_v2, sizeof(leaf_ptr_v2));
    put_le16(ino_root + 136U + 22U, (uint16_t)(ir_len / 8U));

    /* Payloads */
    const char *inline_msg = "Bcachefs inline_data file content!";
    const char *ext_msg    = "Bcachefs LZ4-compressed extent payload inside /sub/data.bin!";
    const char *lnk_target = "sub/data.bin";

    /* Write LZ4 block at 0x7000 (4-byte LE compressed length + literal-only LZ4 block) */
    uint8_t *lz4_blk = img.data + 0x7000U;
    size_t emlen = strlen(ext_msg);
    put_le32(lz4_blk + 0U, (uint32_t)(2U + emlen));
    lz4_blk[4] = 0xF0U;
    lz4_blk[5] = (uint8_t)(emlen - 15U);
    memcpy(lz4_blk + 6U, ext_msg, emlen);

    /* Inodes leaf node (level 0) at 0x4000 */
    uint8_t *ino_leaf = img.data + 0x4000U;
    put_le64(ino_leaf + 136U, 12ULL);
    size_t ipos = 0;

    /* Helper lambda-like macro for inode_v3 (type 29) and inode_v2 (type 23) */
    {
        uint8_t v3[96];
        memset(v3, 0, sizeof(v3));
        put_le64(v3 + 32U, 0ULL);
        put_le16(v3 + 48U, (uint16_t)(S_IFDIR | 0755U));
        size_t vp = 50U;
        vp += bch_varint_encode(v3 + vp, 1700000000ULL); /* atime */
        vp += bch_varint_encode(v3 + vp, 1700000000ULL); /* ctime */
        vp += bch_varint_encode(v3 + vp, 1700000000ULL); /* mtime */
        vp += bch_varint_encode(v3 + vp, 1700000000ULL); /* otime */
        vp += bch_varint_encode(v3 + vp, 1000ULL);       /* uid */
        vp += bch_varint_encode(v3 + vp, 1000ULL);       /* gid */
        vp += bch_varint_encode(v3 + vp, 1ULL);          /* nlink (+2 for dir = 3) */
        ipos += bch_write_bkey_i(ino_leaf + 160U + ipos, 29U, 0ULL, 4096ULL, 0U, v3, vp);

        /* sub dir (ino 4097) */
        ipos += bch_write_bkey_i(ino_leaf + 160U + ipos, 29U, 0ULL, 4097ULL, 0U, v3, vp);

        /* data.bin (ino 4100, inode_v3) */
        put_le64(v3 + 24U, 1ULL);
        put_le64(v3 + 32U, emlen);
        put_le16(v3 + 48U, (uint16_t)(S_IFREG | 0644U));
        ipos += bch_write_bkey_i(ino_leaf + 160U + ipos, 29U, 0ULL, 4100ULL, 0U, v3, vp);
    }
    {
        /* inline.txt (ino 4098, inode_v2) */
        uint8_t v2[96];
        memset(v2, 0, sizeof(v2));
        put_le16(v2 + 20U, (uint16_t)(S_IFREG | 0644U));
        size_t vp = 22U;
        vp += bch_varint_encode(v2 + vp, 1700000000ULL);
        vp += bch_varint_encode(v2 + vp, 1700000000ULL);
        vp += bch_varint_encode(v2 + vp, 1700000000ULL);
        vp += bch_varint_encode(v2 + vp, 1700000000ULL);
        vp += bch_varint_encode(v2 + vp, strlen(inline_msg)); /* bi_size */
        vp += bch_varint_encode(v2 + vp, 1ULL);               /* bi_sectors */
        vp += bch_varint_encode(v2 + vp, 1000ULL);            /* uid */
        vp += bch_varint_encode(v2 + vp, 1000ULL);            /* gid */
        vp += bch_varint_encode(v2 + vp, 0ULL);               /* nlink */
        ipos += bch_write_bkey_i(ino_leaf + 160U + ipos, 23U, 0ULL, 4098ULL, 0U, v2, vp);

        /* bch.lnk (ino 4099, inode_v2) */
        memset(v2, 0, sizeof(v2));
        put_le16(v2 + 20U, (uint16_t)(S_IFLNK | 0777U));
        vp = 22U;
        vp += bch_varint_encode(v2 + vp, 1700000000ULL);
        vp += bch_varint_encode(v2 + vp, 1700000000ULL);
        vp += bch_varint_encode(v2 + vp, 1700000000ULL);
        vp += bch_varint_encode(v2 + vp, 1700000000ULL);
        vp += bch_varint_encode(v2 + vp, strlen(lnk_target));
        vp += bch_varint_encode(v2 + vp, 1ULL);
        vp += bch_varint_encode(v2 + vp, 1000ULL);
        vp += bch_varint_encode(v2 + vp, 1000ULL);
        vp += bch_varint_encode(v2 + vp, 0ULL);
        ipos += bch_write_bkey_i(ino_leaf + 160U + ipos, 23U, 0ULL, 4099ULL, 0U, v2, vp);
    }
    put_le16(ino_leaf + 136U + 22U, (uint16_t)(ipos / 8U));

    /* Dirents leaf node at 0x5000 */
    uint8_t *dir_leaf = img.data + 0x5000U;
    put_le64(dir_leaf + 136U, 13ULL);
    size_t dpos = 0;
    {
        uint8_t de[64];
        memset(de, 0, sizeof(de));
        put_le64(de, 4097ULL); de[8] = 4U; memcpy(de + 9U, "sub", 3U);
        dpos += bch_write_bkey_i(dir_leaf + 160U + dpos, 10U, 4096ULL, 1ULL, 0U, de, 12U);

        memset(de, 0, sizeof(de));
        put_le64(de, 4098ULL); de[8] = 8U; memcpy(de + 9U, "inline.txt", 10U);
        dpos += bch_write_bkey_i(dir_leaf + 160U + dpos, 10U, 4096ULL, 2ULL, 0U, de, 19U);

        memset(de, 0, sizeof(de));
        put_le64(de, 4099ULL); de[8] = 10U; memcpy(de + 9U, "bch.lnk", 7U);
        dpos += bch_write_bkey_i(dir_leaf + 160U + dpos, 10U, 4096ULL, 3ULL, 0U, de, 16U);

        memset(de, 0, sizeof(de));
        put_le64(de, 4100ULL); de[8] = 8U; memcpy(de + 9U, "data.bin", 8U);
        dpos += bch_write_bkey_i(dir_leaf + 160U + dpos, 10U, 4097ULL, 1ULL, 0U, de, 17U);
    }
    put_le16(dir_leaf + 136U + 22U, (uint16_t)(dpos / 8U));

    /* Extents leaf node at 0x6000 */
    uint8_t *ext_leaf = img.data + 0x6000U;
    put_le64(ext_leaf + 136U, 14ULL);
    size_t epos = 0;
    epos += bch_write_bkey_i(ext_leaf + 160U + epos, 17U /* inline_data */, 4098ULL, 1ULL, 1U, inline_msg, strlen(inline_msg));
    epos += bch_write_bkey_i(ext_leaf + 160U + epos, 17U /* inline_data */, 4099ULL, 1ULL, 1U, lnk_target, strlen(lnk_target));

    /* Extent for 4100 (/sub/data.bin): Linux extents_format.h crc32 entry (LZ4=3, comp=1 sec, uncomp=8 sec) + ptr to 0x7000 */
    uint8_t ext_val[16];
    uint64_t crc32_entry = bch_make_crc32(1U, 8U, 0U, 1U /* crc32c */, 3U /* LZ4 */);
    put_le64(ext_val + 0U, crc32_entry);
    put_le64(ext_val + 8U, bch_make_ptr(0x7000ULL, 0U));
    epos += bch_write_bkey_i(ext_leaf + 160U + epos, 6U /* extent */, 4100ULL, 8ULL, 8U, ext_val, sizeof(ext_val));
    put_le16(ext_leaf + 136U + 22U, (uint16_t)(epos / 8U));

    /* Probe verification */
    legacyfs_probe_info_t pinfo;
    assert(legacyfs_probe_io(mem_read_cb, &img, img.size, &pinfo) == 0);
    assert(pinfo.kind == LEGACYFS_KIND_BCACHEFS);
    assert(pinfo.can_mount_ro == 1);
    assert(strcmp(pinfo.label, "bcache-test") == 0);
    assert(pinfo.block_size == 4096U);

    /* Mount & read verification */
    legacyfs_t *fs = NULL;
    assert(legacyfs_open_io(mem_read_cb, &img, img.size, LEGACYFS_KIND_BCACHEFS, &fs) == 0);
    assert(legacyfs_root_ino(fs) == 4096ULL);

    legacyfs_statfs_t sfs;
    assert(legacyfs_statfs(fs, &sfs) == 0);
    assert(sfs.block_size == 4096U);
    assert(sfs.total_blocks == 16ULL);

    char rbuf[256];
    size_t got = 0;
    uint64_t ino = 0;

    assert(legacyfs_lookup_path(fs, "/inline.txt", &ino) == 0);
    assert(legacyfs_read(fs, ino, 0, sizeof(rbuf), rbuf, &got) == 0);
    assert(got == strlen(inline_msg) && memcmp(rbuf, inline_msg, got) == 0);

    assert(legacyfs_lookup_path(fs, "/sub/data.bin", &ino) == 0);
    assert(legacyfs_read(fs, ino, 0, sizeof(rbuf), rbuf, &got) == 0);
    assert(got == strlen(ext_msg) && memcmp(rbuf, ext_msg, got) == 0);

    assert(legacyfs_lookup_path(fs, "/bch.lnk", &ino) == 0);
    size_t llen = 0;
    assert(legacyfs_readlink(fs, ino, rbuf, sizeof(rbuf), &llen) == 0);
    assert(llen == strlen(lnk_target) && strcmp(rbuf, lnk_target) == 0);

    assert(legacyfs_lookup_path(fs, "/does-not-exist", &ino) == -ENOENT);

    legacyfs_close(fs);
    free(img.data);
}

/* Helper to write a packed bkey (format=0) with MSB-downward field packing (matching Linux Bcachefs) */
static size_t bch_write_packed_bkey(
    uint8_t *dst,
    uint8_t key_u64s,
    const uint8_t bits_per_field[6],
    const uint64_t field_offset[6],
    uint8_t type,
    const uint64_t field_vals[6],
    const void *val,
    size_t val_len
) {
    size_t hdr_bytes = (size_t)key_u64s * 8U;
    size_t val_padded = (val_len + 7U) & ~7U;
    size_t total = hdr_bytes + val_padded;
    memset(dst, 0, total);
    dst[0] = (uint8_t)(total / 8U);
    dst[1] = 0U; /* BCH_KEY_FORMAT_LOCAL_BTREE */
    dst[2] = type;

    size_t sum_bits = 0;
    for (int f = 0; f < 6; f++) sum_bits += bits_per_field[f];
    size_t bit_pos = hdr_bytes * 8U - sum_bits;
    for (int f = 5; f >= 0; f--) {
        uint8_t bits = bits_per_field[f];
        if (bits > 0U) {
            uint64_t delta = field_vals[f] - field_offset[f];
            for (uint8_t b = 0; b < bits; b++) {
                if ((delta >> b) & 1ULL) {
                    size_t bp = bit_pos + b;
                    dst[bp >> 3] |= (uint8_t)(1U << (bp & 7U));
                }
            }
            bit_pos += bits;
        }
    }
    if (val && val_len > 0) memcpy(dst + hdr_bytes, val, val_len);
    return total;
}

static void test_bcachefs_spec_fixes(void) {
    /* Tests:
     * 1. MSB-downward packed bkey decoding (key_u64s = 2, padding above bit 24)
     * 2. Multi-bset whiteout shadowing (bset 1 whiteout hides bset 0 dirent)
     * 3. crc64 (9-bit fields + slice_off) and crc128 (13-bit fields + slice_off)
     * 4. End-keyed internal btree pruning for extents (cmin.offset > max_pos.offset)
     * 5. Missing device pointer refusal (dev >= ndevs fails with -EIO instead of reading dev 0)
     */
    const size_t sz = 128U * 1024U;
    mem_img_t img = { (uint8_t *)calloc(1, sz), sz };
    assert(img.data != NULL);

    static const uint8_t bch_magic[16] = {
        0xc6, 0x85, 0x73, 0xf6, 0x66, 0xce, 0x90, 0xa9,
        0xd9, 0x6a, 0x60, 0xcf, 0x80, 0x3d, 0xf7, 0xef
    };
    /* block_size = 4096 (8 sec), btree_node_size = 8192 (16 sec) so nodes hold 2 bsets */
    uint8_t *sb = img.data + 4096U;
    put_le16(sb + 16U, 0x0100U);
    memcpy(sb + 24U, bch_magic, 16U);
    put_le16(sb + 120U, 8U);             /* block_size = 4096 */
    sb[122] = 0U;
    sb[123] = 1U;
    put_le64(sb + 144U, (16ULL << 12));  /* btree_node_size = 8192 */

    uint8_t *vf = sb + 752U;
    size_t clean_start = 0;
    put_le32(vf + clean_start + 4U, 11U);
    put_le64(vf + clean_start + 16U, 1ULL);
    size_t cpos = clean_start + 24U;

    /* Root 0: extents (level 1 internal node at 0x8000 -> leaf at 0xA000) */
    uint8_t ptr_v2[40];
    memset(ptr_v2, 0, sizeof(ptr_v2));
    put_le64(ptr_v2 + 32U, bch_make_ptr(0x8000ULL, 0U));
    size_t rk = bch_write_bkey_i(vf + cpos + 8U, 18U, UINT64_MAX, UINT64_MAX, 0U, ptr_v2, sizeof(ptr_v2));
    put_le16(vf + cpos + 0U, (uint16_t)(rk / 8U));
    vf[cpos + 2U] = 0U; vf[cpos + 3U] = 1U; vf[cpos + 4U] = 1U;
    cpos += 8U + rk;

    /* Root 1: inodes (level 0 leaf at 0x4000) */
    memset(ptr_v2, 0, sizeof(ptr_v2));
    put_le64(ptr_v2 + 32U, bch_make_ptr(0x4000ULL, 0U));
    rk = bch_write_bkey_i(vf + cpos + 8U, 18U, 0ULL, UINT64_MAX, 0U, ptr_v2, sizeof(ptr_v2));
    put_le16(vf + cpos + 0U, (uint16_t)(rk / 8U));
    vf[cpos + 2U] = 1U; vf[cpos + 3U] = 0U; vf[cpos + 4U] = 1U;
    cpos += 8U + rk;

    /* Root 2: dirents (level 0 leaf at 0x6000) */
    memset(ptr_v2, 0, sizeof(ptr_v2));
    put_le64(ptr_v2 + 32U, bch_make_ptr(0x6000ULL, 0U));
    rk = bch_write_bkey_i(vf + cpos + 8U, 18U, UINT64_MAX, UINT64_MAX, 0U, ptr_v2, sizeof(ptr_v2));
    put_le16(vf + cpos + 0U, (uint16_t)(rk / 8U));
    vf[cpos + 2U] = 2U; vf[cpos + 3U] = 0U; vf[cpos + 4U] = 1U;
    cpos += 8U + rk;

    put_le32(vf + clean_start + 0U, (uint32_t)((cpos - clean_start) / 8U));
    put_le32(sb + 124U, (uint32_t)(cpos / 8U));

    /* Payloads at 0x10000 (crc64), 0x12000 (crc128) with 512B leading slice padding */
    const char *crc64_msg  = "CRC64 sliced payload!";
    const char *crc128_msg = "CRC128 sliced payload!";
    memcpy(img.data + 0x10000U + 512U, crc64_msg, strlen(crc64_msg));
    memcpy(img.data + 0x12000U + 512U, crc128_msg, strlen(crc128_msg));

    /* Inodes leaf at 0x4000: 4096 (dir), 4101 (crc64.txt), 4102 (crc128.txt), 4103 (missingdev.txt), 4104 (ghost.txt) */
    uint8_t *ino_leaf = img.data + 0x4000U;
    put_le64(ino_leaf + 136U, 21ULL);
    size_t ipos = 0;
    {
        uint8_t v3[96];
        memset(v3, 0, sizeof(v3));
        put_le16(v3 + 48U, (uint16_t)(S_IFDIR | 0755U));
        size_t vp = 50U;
        for (int t = 0; t < 4; t++) vp += bch_varint_encode(v3 + vp, 1700000000ULL);
        vp += bch_varint_encode(v3 + vp, 1000ULL);
        vp += bch_varint_encode(v3 + vp, 1000ULL);
        vp += bch_varint_encode(v3 + vp, 0ULL);
        ipos += bch_write_bkey_i(ino_leaf + 160U + ipos, 29U, 0ULL, 4096ULL, 0U, v3, vp);

        put_le16(v3 + 48U, (uint16_t)(S_IFREG | 0644U));
        put_le64(v3 + 32U, strlen(crc64_msg));
        ipos += bch_write_bkey_i(ino_leaf + 160U + ipos, 29U, 0ULL, 4101ULL, 0U, v3, vp);

        put_le64(v3 + 32U, strlen(crc128_msg));
        ipos += bch_write_bkey_i(ino_leaf + 160U + ipos, 29U, 0ULL, 4102ULL, 0U, v3, vp);

        put_le64(v3 + 32U, 64ULL);
        ipos += bch_write_bkey_i(ino_leaf + 160U + ipos, 29U, 0ULL, 4103ULL, 0U, v3, vp);
        ipos += bch_write_bkey_i(ino_leaf + 160U + ipos, 29U, 0ULL, 4104ULL, 0U, v3, vp);
    }
    put_le16(ino_leaf + 136U + 22U, (uint16_t)(ipos / 8U));

    /* Dirents leaf at 0x6000: configure bkey_format (key_u64s=2, 16b inode + 16b offset packed at MSB) */
    uint8_t *dir_leaf = img.data + 0x6000U;
    const uint8_t dfmt_bits[6] = { 16U, 16U, 0U, 0U, 0U, 0U };
    const uint64_t dfmt_off[6] = { 4096ULL, 0ULL, 0ULL, 0ULL, 0ULL, 0ULL };
    dir_leaf[80] = 2U; /* key_u64s = 2 (16 bytes = 128 bits; 32 bits packed at bits 96..127) */
    dir_leaf[81] = 6U;
    for (int i = 0; i < 6; i++) {
        dir_leaf[82 + i] = dfmt_bits[i];
        put_le64(dir_leaf + 88U + (size_t)i * 8U, dfmt_off[i]);
    }
    put_le64(dir_leaf + 136U, 22ULL); /* bset 0 seq */
    size_t dpos = 0;
    {
        uint8_t de[64];
        /* Packed bkey for crc64.txt at (4096, 1, 0) */
        memset(de, 0, sizeof(de));
        put_le64(de, 4101ULL); de[8] = 8U; memcpy(de + 9U, "crc64.txt", 9U);
        uint64_t fvals[6] = { 4096ULL, 1ULL, 0ULL, 0ULL, 0ULL, 0ULL };
        dpos += bch_write_packed_bkey(dir_leaf + 160U + dpos, 2U, dfmt_bits, dfmt_off, 10U, fvals, de, 18U);

        /* Unpacked bkey for crc128.txt at (4096, 2, 0) */
        memset(de, 0, sizeof(de));
        put_le64(de, 4102ULL); de[8] = 8U; memcpy(de + 9U, "crc128.txt", 10U);
        dpos += bch_write_bkey_i(dir_leaf + 160U + dpos, 10U, 4096ULL, 2ULL, 0U, de, 19U);

        /* Unpacked bkey for missingdev.txt at (4096, 3, 0) */
        memset(de, 0, sizeof(de));
        put_le64(de, 4103ULL); de[8] = 8U; memcpy(de + 9U, "missingdev.txt", 14U);
        dpos += bch_write_bkey_i(dir_leaf + 160U + dpos, 10U, 4096ULL, 3ULL, 0U, de, 23U);

        /* Unpacked bkey for ghost.txt at (4096, 4, 0) — will be shadowed by bset 1 whiteout! */
        memset(de, 0, sizeof(de));
        put_le64(de, 4104ULL); de[8] = 8U; memcpy(de + 9U, "ghost.txt", 9U);
        dpos += bch_write_bkey_i(dir_leaf + 160U + dpos, 10U, 4096ULL, 4ULL, 0U, de, 18U);
    }
    put_le16(dir_leaf + 136U + 22U, (uint16_t)(dpos / 8U));

    /* Bset 1 at next block_size boundary (offset 4096 + 16B csum = 4112) with same seq=22 */
    uint8_t *bset1 = dir_leaf + 4096U + 16U;
    put_le64(bset1 + 0U, 22ULL); /* matching node_seq */
    size_t dpos1 = bch_write_bkey_i(bset1 + 24U, 1U /* BCH_KEY_TYPE_whiteout */, 4096ULL, 4ULL, 0U, NULL, 0U);
    put_le16(bset1 + 22U, (uint16_t)(dpos1 / 8U));

    /* Extents internal root (level 1) at 0x8000 -> leaf at 0xA000
     * Set cmin = (inode=4101, offset=16) so reading [0, 1) has max_pos.offset (1) < cmin.offset (16)! */
    uint8_t *ext_root = img.data + 0x8000U;
    put_le64(ext_root + 136U, 23ULL);
    uint8_t ext_cptr[40];
    memset(ext_cptr, 0, sizeof(ext_cptr));
    put_le64(ext_cptr + 16U, 16ULL);   /* min_key.offset = 16 sectors */
    put_le64(ext_cptr + 24U, 4101ULL); /* min_key.inode = 4101 */
    put_le64(ext_cptr + 32U, bch_make_ptr(0xA000ULL, 0U));
    size_t er_len = bch_write_bkey_i(ext_root + 160U, 18U, 4105ULL, 64ULL, 0U, ext_cptr, sizeof(ext_cptr));
    put_le16(ext_root + 136U + 22U, (uint16_t)(er_len / 8U));

    /* Extents leaf at 0xA000 */
    uint8_t *ext_leaf = img.data + 0xA000U;
    put_le64(ext_leaf + 136U, 24ULL);
    size_t epos = 0;

    /* 4101 (crc64.txt): extent covering [0, 16) sectors with Linux extents_format.h crc64
     * (comp=0, comp_sz=2 sec, uncomp_sz=2 sec, offset=1 sec, nonce=0x155, csum_type=2) */
    {
        uint8_t ev[24];
        memset(ev, 0, sizeof(ev));
        uint64_t crc64_w0 = bch_make_crc64_w0(2U, 2U, 1U, 0x155U, 2U, 0U);
        put_le64(ev + 0U, crc64_w0);
        put_le64(ev + 8U, 0ULL);
        put_le64(ev + 16U, bch_make_ptr(0x10000ULL, 0U));
        epos += bch_write_bkey_i(ext_leaf + 160U + epos, 6U, 4101ULL, 16ULL, 16U, ev, sizeof(ev));
    }

    /* 4102 (crc128.txt): extent covering [0, 8) sectors with Linux extents_format.h crc128 (24 bytes = 3 u64s!)
     * (comp=0, comp_sz=2 sec, uncomp_sz=2 sec, offset=1 sec, nonce=0xAAA, csum_type=3) */
    {
        uint8_t ev[32];
        memset(ev, 0, sizeof(ev));
        uint64_t crc128_w0 = bch_make_crc128_w0(2U, 2U, 1U, 0xAAAU, 3U, 0U);
        put_le64(ev + 0U, crc128_w0);
        put_le64(ev + 8U, 0ULL);  /* csum.lo */
        put_le64(ev + 16U, 0ULL); /* csum.hi */
        put_le64(ev + 24U, bch_make_ptr(0x12000ULL, 0U));
        epos += bch_write_bkey_i(ext_leaf + 160U + epos, 6U, 4102ULL, 8ULL, 8U, ev, sizeof(ev));
    }

    /* 4103 (missingdev.txt): pointer to dev=3 (missing on 1-device image) */
    {
        uint8_t ev[8];
        put_le64(ev + 0U, bch_make_ptr(0x10000ULL, 3U));
        epos += bch_write_bkey_i(ext_leaf + 160U + epos, 6U, 4103ULL, 1ULL, 1U, ev, sizeof(ev));
    }
    put_le16(ext_leaf + 136U + 22U, (uint16_t)(epos / 8U));

    legacyfs_t *fs = NULL;
    assert(legacyfs_open_io(mem_read_cb, &img, img.size, LEGACYFS_KIND_BCACHEFS, &fs) == 0);

    uint64_t ino = 0;
    char rbuf[128];
    size_t got = 0;

    /* 1 & 3 & 4: packed bkey lookup + end-keyed extent pruning + crc64 slice_off */
    assert(legacyfs_lookup_path(fs, "/crc64.txt", &ino) == 0 && ino == 4101ULL);
    assert(legacyfs_read(fs, ino, 0, sizeof(rbuf), rbuf, &got) == 0);
    assert(got == strlen(crc64_msg) && memcmp(rbuf, crc64_msg, got) == 0);

    /* 3: crc128 slice_off */
    assert(legacyfs_lookup_path(fs, "/crc128.txt", &ino) == 0 && ino == 4102ULL);
    assert(legacyfs_read(fs, ino, 0, sizeof(rbuf), rbuf, &got) == 0);
    assert(got == strlen(crc128_msg) && memcmp(rbuf, crc128_msg, got) == 0);

    /* 2: whiteout in bset 1 must shadow ghost.txt in bset 0 */
    assert(legacyfs_lookup_path(fs, "/ghost.txt", &ino) == -ENOENT);

    /* 5: missing device pointer (dev=3 >= ndevs=1) must fail with -EIO */
    assert(legacyfs_lookup_path(fs, "/missingdev.txt", &ino) == 0 && ino == 4103ULL);
    assert(legacyfs_read(fs, ino, 0, 16, rbuf, &got) == -EIO);

    legacyfs_close(fs);
    free(img.data);
}
static size_t zfs_xdr_put_u64(uint8_t *p, const char *name, uint64_t val) {
    size_t nlen = strlen(name);
    size_t npad = (nlen + 3U) & ~3U;
    size_t enc = 8U + 4U + npad + 8U + 8U;
    put_be32(p + 0U, (uint32_t)enc);
    put_be32(p + 4U, (uint32_t)enc);
    put_be32(p + 8U, (uint32_t)nlen);
    memcpy(p + 12U, name, nlen);
    put_be32(p + 12U + npad, 8U); /* DATA_TYPE_UINT64 */
    put_be32(p + 16U + npad, 1U);
    put_be64(p + 20U + npad, val);
    return enc;
}

static size_t zfs_xdr_put_str(uint8_t *p, const char *name, const char *val) {
    size_t nlen = strlen(name);
    size_t npad = (nlen + 3U) & ~3U;
    size_t vlen = strlen(val);
    size_t vpad = (vlen + 3U) & ~3U;
    size_t enc = 8U + 4U + npad + 8U + 4U + vpad;
    put_be32(p + 0U, (uint32_t)enc);
    put_be32(p + 4U, (uint32_t)enc);
    put_be32(p + 8U, (uint32_t)nlen);
    memcpy(p + 12U, name, nlen);
    put_be32(p + 12U + npad, 9U); /* DATA_TYPE_STRING */
    put_be32(p + 16U + npad, 1U);
    put_be32(p + 20U + npad, (uint32_t)vlen);
    memcpy(p + 24U + npad, val, vlen);
    return enc;
}

static size_t zfs_xdr_build_vdev_tree(
    uint8_t *dst,
    const char *type,
    uint64_t id,
    uint64_t guid,
    uint64_t ashift,
    uint64_t nparity,
    const uint64_t *child_guids,
    size_t child_count
) {
    size_t pos = 0;
    put_be32(dst + pos + 0U, 0U); /* nvl_version */
    put_be32(dst + pos + 4U, 1U); /* nvl_nvflag */
    pos += 8U;
    pos += zfs_xdr_put_str(dst + pos, "type", type);
    pos += zfs_xdr_put_u64(dst + pos, "id", id);
    pos += zfs_xdr_put_u64(dst + pos, "guid", guid);
    pos += zfs_xdr_put_u64(dst + pos, "ashift", ashift);
    if (nparity > 0) {
        pos += zfs_xdr_put_u64(dst + pos, "nparity", nparity);
    }
    if (child_count > 0 && child_guids) {
        uint8_t *arr = dst + pos;
        size_t nlen = 8U; /* "children" */
        put_be32(arr + 8U, (uint32_t)nlen);
        memcpy(arr + 12U, "children", nlen);
        put_be32(arr + 20U, 20U); /* DATA_TYPE_NVLIST_ARRAY */
        put_be32(arr + 24U, (uint32_t)child_count);
        size_t cpos = 28U;
        for (size_t i = 0; i < child_count; i++) {
            put_be32(arr + cpos + 0U, 0U);
            put_be32(arr + cpos + 4U, 1U);
            cpos += 8U;
            cpos += zfs_xdr_put_str(arr + cpos, "type", "disk");
            cpos += zfs_xdr_put_u64(arr + cpos, "id", i);
            cpos += zfs_xdr_put_u64(arr + cpos, "guid", child_guids[i]);
            put_be32(arr + cpos + 0U, 0U);
            put_be32(arr + cpos + 4U, 0U);
            cpos += 8U;
        }
        put_be32(arr + 0U, (uint32_t)cpos);
        put_be32(arr + 4U, (uint32_t)cpos);
        pos += cpos;
    }
    put_be32(dst + pos + 0U, 0U);
    put_be32(dst + pos + 4U, 0U);
    pos += 8U;
    return pos;
}

static void zfs_write_label_nvlist(
    uint8_t *disk,
    const char *pool_name,
    uint64_t pool_guid,
    uint64_t dev_guid,
    uint64_t top_guid,
    const char *vdev_type,
    uint64_t vdev_id,
    uint64_t ashift,
    uint64_t nparity,
    const uint64_t *child_guids,
    size_t child_count
) {
    uint8_t *nvl = disk + 16384U;
    nvl[0] = 1U; /* NV_ENCODE_XDR */
    nvl[1] = 1U;
    put_be32(nvl + 4U, 0U);
    put_be32(nvl + 8U, 1U);
    size_t pos = 12U;
    pos += zfs_xdr_put_str(nvl + pos, "name", pool_name);
    pos += zfs_xdr_put_u64(nvl + pos, "pool_guid", pool_guid);
    pos += zfs_xdr_put_u64(nvl + pos, "guid", dev_guid);
    pos += zfs_xdr_put_u64(nvl + pos, "top_guid", top_guid);

    /* Embedded vdev_tree nvlist */
    uint8_t tree_buf[2048];
    memset(tree_buf, 0, sizeof(tree_buf));
    size_t tlen = zfs_xdr_build_vdev_tree(tree_buf, vdev_type, vdev_id, top_guid, ashift, nparity, child_guids, child_count);
    uint8_t *vp = nvl + pos;
    size_t nlen = 9U; /* "vdev_tree" */
    size_t npad = 12U;
    size_t enc = 8U + 4U + npad + 8U + tlen;
    put_be32(vp + 0U, (uint32_t)enc);
    put_be32(vp + 4U, (uint32_t)enc);
    put_be32(vp + 8U, (uint32_t)nlen);
    memcpy(vp + 12U, "vdev_tree", nlen);
    put_be32(vp + 12U + npad, 19U); /* DATA_TYPE_NVLIST */
    put_be32(vp + 16U + npad, 1U);
    memcpy(vp + 20U + npad, tree_buf, tlen);
    pos += enc;
    put_be32(nvl + pos + 0U, 0U);
    put_be32(nvl + pos + 4U, 0U);
}

static void zfs_make_bp_vdev(
    uint8_t *bp,
    const uint8_t *phys_blk,
    uint32_t vdev_id,
    uint64_t dva_byte_off,
    uint32_t lsize,
    uint32_t psize,
    uint8_t compress,
    uint8_t obj_type,
    uint64_t txg
) {
    zfs_make_bp(bp, phys_blk, dva_byte_off, lsize, psize, compress, obj_type, 0U, txg);
    put_le64(bp + 0U, ((uint64_t)vdev_id << 32) | (psize >> 9));
}

/* Write a logical block into RAID-Z1/Z2 disks using OpenZFS column geometry + P XOR parity */
static void zfs_raidz_write_block(
    uint8_t **disks,
    size_t dcols,
    size_t nparity,
    uint8_t ashift,
    uint64_t dva_off,
    const uint8_t *data,
    size_t psize
) {
    const uint64_t data_base = 0x400000ULL;
    uint64_t sector = 1ULL << ashift;
    uint64_t b = dva_off >> ashift;
    uint64_t s = ((uint64_t)psize + sector - 1ULL) >> ashift;
    uint64_t f = b % dcols;
    uint64_t o = (b / dcols) << ashift;
    uint64_t q = s / (dcols - nparity);
    uint64_t r = s - q * (dcols - nparity);
    uint64_t bc = (r == 0) ? 0ULL : (r + nparity);
    size_t acols = (size_t)((q == 0) ? bc : dcols);

    uint32_t devidx[8];
    uint64_t coff[8];
    size_t csz[8];
    for (size_t c = 0; c < acols; c++) {
        uint64_t ci = f + c;
        devidx[c] = (uint32_t)(ci % dcols);
        coff[c] = o + ((ci >= dcols) ? sector : 0ULL);
        csz[c] = (size_t)((q + (c < bc ? 1ULL : 0ULL)) << ashift);
    }
    if (nparity == 1U && (dva_off & (1ULL << 20)) != 0ULL && acols >= 2U) {
        uint32_t td = devidx[0]; uint64_t to = coff[0];
        devidx[0] = devidx[1]; coff[0] = coff[1];
        devidx[1] = td; coff[1] = to;
    }

    /* Write data columns and accumulate P XOR parity (col 0) and GF(2^8) Q parity (col 1) */
    uint8_t *p_buf = (uint8_t *)calloc(1, csz[0]);
    uint8_t *q_buf = (nparity >= 2U) ? (uint8_t *)calloc(1, csz[1]) : NULL;
    assert(p_buf != NULL && (nparity < 2U || q_buf != NULL));
    size_t pos = 0;
    for (size_t c = nparity; c < acols; c++) {
        uint8_t *dst = disks[devidx[c]] + data_base + coff[c];
        memset(dst, 0, csz[c]);
        size_t take = (pos < psize) ? (psize - pos) : 0U;
        if (take > csz[c]) take = csz[c];
        if (take > 0) memcpy(dst, data + pos, take);
        pos += take;
        for (size_t i = 0; i < csz[0]; i++) {
            uint8_t d = (i < csz[c]) ? dst[i] : 0U;
            p_buf[i] ^= d;
            if (q_buf && i < csz[1]) {
                uint8_t qv = q_buf[i];
                q_buf[i] = (uint8_t)(((qv << 1) ^ ((qv & 0x80U) ? 0x1dU : 0U)) ^ d);
            }
        }
    }
    memcpy(disks[devidx[0]] + data_base + coff[0], p_buf, csz[0]);
    if (q_buf) {
        memcpy(disks[devidx[1]] + data_base + coff[1], q_buf, csz[1]);
        free(q_buf);
    }
    free(p_buf);
}

/* Build minimal ZPL pool blocks in a caller-provided logical pool buffer (12 x 4096B),
 * returning a pointer to the MOS rootbp. */
static void zfs_build_simple_pool_blocks(
    uint8_t *blks,          /* 8 * 4096B: 0=mos_os, 1=mos_dnarr, 2=mos_zap1, 3=zpl_os, 4=zpl_dnarr, 5=zpl_mn, 6=zpl_rdir, 7=file_blk */
    uint32_t file_vdev_id,
    uint64_t file_dva_off,
    const char *filename,
    const char *content,
    uint8_t out_rootbp[128]
) {
    uint8_t *mos_os    = blks + 0U * 4096U;
    uint8_t *mos_dnarr = blks + 1U * 4096U;
    uint8_t *mos_zap1  = blks + 2U * 4096U;
    uint8_t *zpl_os    = blks + 3U * 4096U;
    uint8_t *zpl_dnarr = blks + 4U * 4096U;
    uint8_t *zpl_mn    = blks + 5U * 4096U;
    uint8_t *zpl_rdir  = blks + 6U * 4096U;
    uint8_t *zpl_fblk  = blks + 7U * 4096U;

    size_t clen = strlen(content);
    memcpy(zpl_fblk, content, clen);

    zfs_mzap_add(zpl_rdir, 0, filename, (8ULL << 60) | 3ULL);
    zfs_mzap_add(zpl_mn, 0, "ROOT", 2ULL);

    #define INIT_DN(arr, oid, ot, nbp, btype, blen, blksz, maxblk) do { \
        uint8_t *dn = (arr) + (size_t)(oid) * 512U; \
        dn[0] = (ot); dn[1] = 17U; dn[2] = 1U; dn[3] = (nbp); dn[4] = (btype); \
        put_le16(dn + 8, (uint16_t)((blksz) / 512U)); \
        put_le16(dn + 10, (blen)); \
        put_le64(dn + 16, (maxblk)); \
    } while (0)

    INIT_DN(zpl_dnarr, 1, 21U, 1U, 0U, 0U, 4096U, 0ULL);
    zfs_make_bp_vdev(zpl_dnarr + 1 * 512U + 64U, zpl_mn, 0U, 0x5000ULL, 4096U, 4096U, 2U, 21U, 10ULL);

    /* Legacy znode_phys_t (DMU_OT_ZNODE = 17) for root dir (obj 2) and file (obj 3) */
    INIT_DN(zpl_dnarr, 2, 20U, 1U, 17U, 176U, 4096U, 0ULL);
    zfs_make_bp_vdev(zpl_dnarr + 2 * 512U + 64U, zpl_rdir, 0U, 0x6000ULL, 4096U, 4096U, 2U, 20U, 10ULL);
    put_le64(zpl_dnarr + 2 * 512U + 192U + 72U, S_IFDIR | 0755ULL);
    put_le64(zpl_dnarr + 2 * 512U + 192U + 96U, 2ULL);

    INIT_DN(zpl_dnarr, 3, 19U, 1U, 17U, 176U, 4096U, 0ULL);
    zfs_make_bp_vdev(zpl_dnarr + 3 * 512U + 64U, zpl_fblk, file_vdev_id, file_dva_off, 4096U, 4096U, 2U, 19U, 10ULL);
    put_le64(zpl_dnarr + 3 * 512U + 192U + 72U, S_IFREG | 0644ULL);
    put_le64(zpl_dnarr + 3 * 512U + 192U + 80U, clen);
    put_le64(zpl_dnarr + 3 * 512U + 192U + 96U, 1ULL);

    INIT_DN(zpl_os, 0, 10U, 1U, 0U, 0U, 4096U, 0ULL);
    zfs_make_bp_vdev(zpl_os + 64U, zpl_dnarr, 0U, 0x4000ULL, 4096U, 4096U, 2U, 10U, 10ULL);

    zfs_mzap_add(mos_zap1, 0, "root_dataset", 2ULL);
    INIT_DN(mos_dnarr, 1, 1U, 1U, 0U, 0U, 4096U, 0ULL);
    zfs_make_bp_vdev(mos_dnarr + 1 * 512U + 64U, mos_zap1, 0U, 0x2000ULL, 4096U, 4096U, 2U, 1U, 10ULL);

    INIT_DN(mos_dnarr, 2, 12U, 1U, 12U, 256U, 512U, 0ULL);
    put_le64(mos_dnarr + 2 * 512U + 192U + 8U, 3ULL);

    INIT_DN(mos_dnarr, 3, 16U, 1U, 16U, 320U, 512U, 0ULL);
    zfs_make_bp_vdev(mos_dnarr + 3 * 512U + 192U + 128U, zpl_os, 0U, 0x3000ULL, 4096U, 4096U, 2U, 11U, 10ULL);

    INIT_DN(mos_os, 0, 10U, 1U, 0U, 0U, 4096U, 0ULL);
    zfs_make_bp_vdev(mos_os + 64U, mos_dnarr, 0U, 0x1000ULL, 4096U, 4096U, 2U, 10U, 10ULL);

    #undef INIT_DN
    zfs_make_bp_vdev(out_rootbp, mos_os, 0U, 0x0000ULL, 4096U, 4096U, 2U, 11U, 10ULL);
}

static void test_zfs_multivdev(void) {
    const size_t data_base = 0x400000U;
    const size_t dsz = data_base + 256U * 1024U;

    /* --- 18a: 2-disk striped pool (vdev 0 + vdev 1) --- */
    {
        mem_img_t d0 = { (uint8_t *)calloc(1, dsz), dsz };
        mem_img_t d1 = { (uint8_t *)calloc(1, dsz), dsz };
        assert(d0.data && d1.data);

        zfs_write_label_nvlist(d0.data, "stripepool", 0xAAAA1111ULL, 0xD000ULL, 0xD000ULL, "disk", 0ULL, 9ULL, 0ULL, NULL, 0U);
        zfs_write_label_nvlist(d1.data, "stripepool", 0xAAAA1111ULL, 0xD001ULL, 0xD001ULL, "disk", 1ULL, 9ULL, 0ULL, NULL, 0U);

        uint8_t *blks = (uint8_t *)calloc(8U, 4096U);
        assert(blks != NULL);
        const char *msg = "Striped across top-level vdev 1 in a 2-disk OpenZFS pool!";
        uint8_t rootbp[128];
        zfs_build_simple_pool_blocks(blks, 1U /* vdev 1 */, 0x2000ULL, "striped.txt", msg, rootbp);

        /* Copy metadata blocks (0..6) to disk 0 and file block (7) to disk 1 at dva 0x2000 */
        memcpy(d0.data + data_base + 0x0000U, blks, 7U * 4096U);
        memcpy(d1.data + data_base + 0x2000U, blks + 7U * 4096U, 4096U);
        free(blks);

        uint8_t *ub = d0.data + 131072U;
        put_le64(ub + 0U, 0x00bab10cULL);
        put_le64(ub + 8U, 5000ULL);
        put_le64(ub + 16U, 10ULL);
        memcpy(ub + 40U, rootbp, 128U);

        legacyfs_device_io_t devs[2] = {
            { mem_read_cb, &d0, d0.size },
            { mem_read_cb, &d1, d1.size }
        };
        legacyfs_t *fs = NULL;
        assert(legacyfs_open_multi_io(devs, 2U, LEGACYFS_KIND_ZFS, &fs) == 0);
        uint64_t ino = 0;
        assert(legacyfs_lookup_path(fs, "/striped.txt", &ino) == 0);
        char buf[128];
        size_t got = 0;
        assert(legacyfs_read(fs, ino, 0, sizeof(buf), buf, &got) == 0);
        assert(got == strlen(msg) && memcmp(buf, msg, got) == 0);
        legacyfs_close(fs);
        free(d0.data);
        free(d1.data);
    }

    /* --- 18b: 3-disk RAID-Z1 (nparity = 1) — healthy, missing-disk degraded, and silent corruption --- */
    {
        mem_img_t disks[3];
        uint8_t *dptrs[3];
        uint64_t cguids[3] = { 0xA100ULL, 0xA101ULL, 0xA102ULL };
        for (int i = 0; i < 3; i++) {
            disks[i].data = (uint8_t *)calloc(1, dsz);
            disks[i].size = dsz;
            assert(disks[i].data != NULL);
            dptrs[i] = disks[i].data;
            zfs_write_label_nvlist(disks[i].data, "rz1pool", 0xBBBB2222ULL, cguids[i], 0xF100ULL,
                                   "raidz", 0ULL, 9ULL, 1ULL, cguids, 3U);
        }

        uint8_t *blks = (uint8_t *)calloc(8U, 4096U);
        assert(blks != NULL);
        const char *msg = "RAID-Z1 3-disk stripe with XOR parity reconstruction!";
        uint8_t rootbp[128];
        /* Place each 4096B block at spaced DVAs (0x0000, 0x1000, ..., 0x7000) — note RAID-Z1 4KB takes 6KB (12 sectors),
         * so use 0x0000..0x7000 spaced by 0x4000? Wait: our helper puts MOS/ZPL at 0x0000..0x6000 (4KB apart).
         * Wait: 4096B = 8 data sectors + 4 parity sectors = 12 sectors = 6144B! So 0x1000 spacing would overlap in RAID-Z!
         * Let's keep metadata at 0x0000..0x6000 only when non-overlapping! Let's write all 8 blocks with 0x2000 (8KB) spacing! */
        uint8_t *mos_os    = blks + 0U * 4096U;
        uint8_t *mos_dnarr = blks + 1U * 4096U;
        uint8_t *mos_zap1  = blks + 2U * 4096U;
        uint8_t *zpl_os    = blks + 3U * 4096U;
        uint8_t *zpl_dnarr = blks + 4U * 4096U;
        uint8_t *zpl_mn    = blks + 5U * 4096U;
        uint8_t *zpl_rdir  = blks + 6U * 4096U;
        uint8_t *zpl_fblk  = blks + 7U * 4096U;
        memcpy(zpl_fblk, msg, strlen(msg));
        zfs_mzap_add(zpl_rdir, 0, "raidz1.txt", (8ULL << 60) | 3ULL);
        zfs_mzap_add(zpl_mn, 0, "ROOT", 2ULL);

        /* Space DVAs by 0x4000 (16 KiB) so 4 KiB blocks + parity never overlap on RAID-Z1 or RAID-Z2 */
        #define RZ_DN(arr, oid, ot, nbp, btype, blen, blksz, maxblk) do { \
            uint8_t *dn = (arr) + (size_t)(oid) * 512U; \
            dn[0] = (ot); dn[1] = 17U; dn[2] = 1U; dn[3] = (nbp); dn[4] = (btype); \
            put_le16(dn + 8, (uint16_t)((blksz) / 512U)); \
            put_le16(dn + 10, (blen)); \
            put_le64(dn + 16, (maxblk)); \
        } while (0)
        RZ_DN(zpl_dnarr, 1, 21U, 1U, 0U, 0U, 4096U, 0ULL);
        zfs_make_bp_vdev(zpl_dnarr + 1 * 512U + 64U, zpl_mn, 0U, 5ULL * 0x4000ULL, 4096U, 4096U, 2U, 21U, 11ULL);
        RZ_DN(zpl_dnarr, 2, 20U, 1U, 17U, 176U, 4096U, 0ULL);
        zfs_make_bp_vdev(zpl_dnarr + 2 * 512U + 64U, zpl_rdir, 0U, 6ULL * 0x4000ULL, 4096U, 4096U, 2U, 20U, 11ULL);
        put_le64(zpl_dnarr + 2 * 512U + 192U + 72U, S_IFDIR | 0755ULL);
        put_le64(zpl_dnarr + 2 * 512U + 192U + 96U, 2ULL);
        RZ_DN(zpl_dnarr, 3, 19U, 1U, 17U, 176U, 4096U, 0ULL);
        zfs_make_bp_vdev(zpl_dnarr + 3 * 512U + 64U, zpl_fblk, 0U, 7ULL * 0x4000ULL, 4096U, 4096U, 2U, 19U, 11ULL);
        put_le64(zpl_dnarr + 3 * 512U + 192U + 72U, S_IFREG | 0644ULL);
        put_le64(zpl_dnarr + 3 * 512U + 192U + 80U, strlen(msg));
        put_le64(zpl_dnarr + 3 * 512U + 192U + 96U, 1ULL);
        RZ_DN(zpl_os, 0, 10U, 1U, 0U, 0U, 4096U, 0ULL);
        zfs_make_bp_vdev(zpl_os + 64U, zpl_dnarr, 0U, 4ULL * 0x4000ULL, 4096U, 4096U, 2U, 10U, 11ULL);
        zfs_mzap_add(mos_zap1, 0, "root_dataset", 2ULL);
        RZ_DN(mos_dnarr, 1, 1U, 1U, 0U, 0U, 4096U, 0ULL);
        zfs_make_bp_vdev(mos_dnarr + 1 * 512U + 64U, mos_zap1, 0U, 2ULL * 0x4000ULL, 4096U, 4096U, 2U, 1U, 11ULL);
        RZ_DN(mos_dnarr, 2, 12U, 1U, 12U, 256U, 512U, 0ULL);
        put_le64(mos_dnarr + 2 * 512U + 192U + 8U, 3ULL);
        RZ_DN(mos_dnarr, 3, 16U, 1U, 16U, 320U, 512U, 0ULL);
        zfs_make_bp_vdev(mos_dnarr + 3 * 512U + 192U + 128U, zpl_os, 0U, 3ULL * 0x4000ULL, 4096U, 4096U, 2U, 11U, 11ULL);
        RZ_DN(mos_os, 0, 10U, 1U, 0U, 0U, 4096U, 0ULL);
        zfs_make_bp_vdev(mos_os + 64U, mos_dnarr, 0U, 1ULL * 0x4000ULL, 4096U, 4096U, 2U, 10U, 11ULL);
        zfs_make_bp_vdev(rootbp, mos_os, 0U, 0ULL * 0x4000ULL, 4096U, 4096U, 2U, 11U, 11ULL);

        for (size_t bi = 0; bi < 8U; bi++) {
            zfs_raidz_write_block(dptrs, 3U, 1U, 9U, bi * 0x4000ULL, blks + bi * 4096U, 4096U);
        }
        for (int i = 0; i < 3; i++) {
            uint8_t *ub = disks[i].data + 131072U;
            put_le64(ub + 0U, 0x00bab10cULL);
            put_le64(ub + 8U, 5000ULL);
            put_le64(ub + 16U, 11ULL);
            memcpy(ub + 40U, rootbp, 128U);
        }

        /* Healthy 3-disk RAID-Z1 */
        legacyfs_device_io_t devs3[3] = {
            { mem_read_cb, &disks[0], disks[0].size },
            { mem_read_cb, &disks[1], disks[1].size },
            { mem_read_cb, &disks[2], disks[2].size }
        };
        legacyfs_t *fs = NULL;
        assert(legacyfs_open_multi_io(devs3, 3U, LEGACYFS_KIND_ZFS, &fs) == 0);
        uint64_t ino = 0;
        char buf[128];
        size_t got = 0;
        assert(legacyfs_lookup_path(fs, "/raidz1.txt", &ino) == 0);
        assert(legacyfs_read(fs, ino, 0, sizeof(buf), buf, &got) == 0);
        assert(got == strlen(msg) && memcmp(buf, msg, got) == 0);
        legacyfs_close(fs);

        /* Degraded RAID-Z1: disk 1 is missing (only disks 0 and 2 provided!) */
        legacyfs_device_io_t devs_deg[2] = {
            { mem_read_cb, &disks[0], disks[0].size },
            { mem_read_cb, &disks[2], disks[2].size }
        };
        fs = NULL;
        assert(legacyfs_open_multi_io(devs_deg, 2U, LEGACYFS_KIND_ZFS, &fs) == 0);
        assert(legacyfs_lookup_path(fs, "/raidz1.txt", &ino) == 0);
        assert(legacyfs_read(fs, ino, 0, sizeof(buf), buf, &got) == 0);
        assert(got == strlen(msg) && memcmp(buf, msg, got) == 0);
        legacyfs_close(fs);

        /* Silent corruption on disk 2 data region: Fletcher-4 fails and triggers P-parity reconstruction! */
        memset(disks[2].data + data_base, 0xEE, 64U * 1024U);
        fs = NULL;
        assert(legacyfs_open_multi_io(devs3, 3U, LEGACYFS_KIND_ZFS, &fs) == 0);
        assert(legacyfs_lookup_path(fs, "/raidz1.txt", &ino) == 0);
        assert(legacyfs_read(fs, ino, 0, sizeof(buf), buf, &got) == 0);
        assert(got == strlen(msg) && memcmp(buf, msg, got) == 0);
        legacyfs_close(fs);

        /* --- 18c: 4-disk RAID-Z2 (nparity = 2) — healthy and degraded --- */
        mem_img_t z2disks[4];
        uint8_t *z2ptrs[4];
        uint64_t z2guids[4] = { 0xC200ULL, 0xC201ULL, 0xC202ULL, 0xC203ULL };
        for (int i = 0; i < 4; i++) {
            z2disks[i].data = (uint8_t *)calloc(1, dsz);
            z2disks[i].size = dsz;
            assert(z2disks[i].data != NULL);
            z2ptrs[i] = z2disks[i].data;
            zfs_write_label_nvlist(z2disks[i].data, "rz2pool", 0xCCCC3333ULL, z2guids[i], 0xF200ULL,
                                   "raidz", 0ULL, 9ULL, 2ULL, z2guids, 4U);
        }
        for (size_t bi = 0; bi < 8U; bi++) {
            zfs_raidz_write_block(z2ptrs, 4U, 2U, 9U, bi * 0x4000ULL, blks + bi * 4096U, 4096U);
        }
        for (int i = 0; i < 4; i++) {
            uint8_t *ub = z2disks[i].data + 131072U;
            put_le64(ub + 0U, 0x00bab10cULL);
            put_le64(ub + 8U, 5000ULL);
            put_le64(ub + 16U, 11ULL);
            memcpy(ub + 40U, rootbp, 128U);
        }

        legacyfs_device_io_t z2all[4] = {
            { mem_read_cb, &z2disks[0], z2disks[0].size },
            { mem_read_cb, &z2disks[1], z2disks[1].size },
            { mem_read_cb, &z2disks[2], z2disks[2].size },
            { mem_read_cb, &z2disks[3], z2disks[3].size }
        };
        fs = NULL;
        assert(legacyfs_open_multi_io(z2all, 4U, LEGACYFS_KIND_ZFS, &fs) == 0);
        assert(legacyfs_lookup_path(fs, "/raidz1.txt", &ino) == 0);
        assert(legacyfs_read(fs, ino, 0, sizeof(buf), buf, &got) == 0);
        assert(got == strlen(msg) && memcmp(buf, msg, got) == 0);
        legacyfs_close(fs);

        /* Degraded RAID-Z2: omit disk 2 (1 data col missing -> P recovery) */
        legacyfs_device_io_t z2deg[3] = {
            { mem_read_cb, &z2disks[0], z2disks[0].size },
            { mem_read_cb, &z2disks[1], z2disks[1].size },
            { mem_read_cb, &z2disks[3], z2disks[3].size }
        };
        fs = NULL;
        assert(legacyfs_open_multi_io(z2deg, 3U, LEGACYFS_KIND_ZFS, &fs) == 0);
        assert(legacyfs_lookup_path(fs, "/raidz1.txt", &ino) == 0);
        assert(legacyfs_read(fs, ino, 0, sizeof(buf), buf, &got) == 0);
        assert(got == strlen(msg) && memcmp(buf, msg, got) == 0);
        legacyfs_close(fs);

        /* Degraded RAID-Z2: omit disk 0 (P) AND disk 2 (D0) -> Q-only GF(2^8) recovery! */
        legacyfs_device_io_t z2_qonly[2] = {
            { mem_read_cb, &z2disks[1], z2disks[1].size },
            { mem_read_cb, &z2disks[3], z2disks[3].size }
        };
        fs = NULL;
        assert(legacyfs_open_multi_io(z2_qonly, 2U, LEGACYFS_KIND_ZFS, &fs) == 0);
        assert(legacyfs_lookup_path(fs, "/raidz1.txt", &ino) == 0);
        assert(legacyfs_read(fs, ino, 0, sizeof(buf), buf, &got) == 0);
        assert(got == strlen(msg) && memcmp(buf, msg, got) == 0);
        legacyfs_close(fs);

        /* Degraded RAID-Z2: omit BOTH data disks (disk 2 and disk 3) simultaneously -> full P+Q GF(2^8) recovery! */
        legacyfs_device_io_t z2_2missing[2] = {
            { mem_read_cb, &z2disks[0], z2disks[0].size },
            { mem_read_cb, &z2disks[1], z2disks[1].size }
        };
        fs = NULL;
        assert(legacyfs_open_multi_io(z2_2missing, 2U, LEGACYFS_KIND_ZFS, &fs) == 0);
        assert(legacyfs_lookup_path(fs, "/raidz1.txt", &ino) == 0);
        assert(legacyfs_read(fs, ino, 0, sizeof(buf), buf, &got) == 0);
        assert(got == strlen(msg) && memcmp(buf, msg, got) == 0);
        legacyfs_close(fs);

        /* Silent corruption on 2 disks simultaneously (disks 2 & 3 corrupted): Fletcher-4 fails and triggers P+Q recovery! */
        memset(z2disks[2].data + data_base, 0xCC, 64U * 1024U);
        memset(z2disks[3].data + data_base, 0xDD, 64U * 1024U);
        fs = NULL;
        assert(legacyfs_open_multi_io(z2all, 4U, LEGACYFS_KIND_ZFS, &fs) == 0);
        assert(legacyfs_lookup_path(fs, "/raidz1.txt", &ino) == 0);
        assert(legacyfs_read(fs, ino, 0, sizeof(buf), buf, &got) == 0);
        assert(got == strlen(msg) && memcmp(buf, msg, got) == 0);
        legacyfs_close(fs);

        #undef RZ_DN
        free(blks);
        for (int i = 0; i < 3; i++) free(disks[i].data);
        for (int i = 0; i < 4; i++) free(z2disks[i].data);
    }
}

/* Shared real `zstd -3 --check` test payload (520 bytes -> 300 bytes) */
static const char k_shared_zstd_msg[] =
    "OpenZFS ZSTD (comp=16) and Bcachefs BCH_COMP_ZSTD (comp=4) end-to-end test payload!\n"
    "Repeating patterns trigger LZ77 sequences, repeat offsets, FSE tables, and Huffman literals.\n"
    "OpenZFS ZSTD (comp=16) and Bcachefs BCH_COMP_ZSTD (comp=4) end-to-end test payload!\n"
    "0123456789 ABCDEFGHIJKLMNOPQRSTUVWXYZ abcdefghijklmnopqrstuvwxyz --- 0123456789\n"
    "Repeating patterns trigger LZ77 sequences, repeat offsets, FSE tables, and Huffman literals.\n"
    "Final verification line for RFC 8878 Zstandard decompression with xxHash-64 checksum.\n";

static const uint8_t k_shared_zstd_vec[300] = {
    0x28U, 0xb5U, 0x2fU, 0xfdU, 0x04U, 0x58U, 0xfdU, 0x08U, 0x00U, 0x76U, 0xd3U, 0x41U, 0x27U, 0xe0U, 0xecU, 0x3aU,
    0x07U, 0x9fU, 0x98U, 0x65U, 0xf5U, 0xdbU, 0xcfU, 0x63U, 0x51U, 0x0bU, 0x3bU, 0xc9U, 0xd9U, 0x0dU, 0x76U, 0xe3U,
    0xc1U, 0x03U, 0x3bU, 0xe6U, 0x0dU, 0x45U, 0xd0U, 0x81U, 0xc6U, 0xaaU, 0x7cU, 0x05U, 0x00U, 0xe4U, 0x44U, 0x8cU,
    0xd1U, 0x30U, 0xc1U, 0x21U, 0x36U, 0x00U, 0x33U, 0x00U, 0x3eU, 0x00U, 0xdcU, 0x5fU, 0x67U, 0x16U, 0x00U, 0x91U,
    0x69U, 0x37U, 0xe2U, 0xefU, 0xd7U, 0xf6U, 0x7dU, 0x9cU, 0x2dU, 0xd1U, 0x2bU, 0xc5U, 0xd9U, 0x67U, 0x40U, 0x36U,
    0x18U, 0xcbU, 0xa5U, 0xdaU, 0x5cU, 0x95U, 0xe4U, 0x56U, 0x6bU, 0x0eU, 0x32U, 0x94U, 0x3cU, 0x4eU, 0x3eU, 0x23U,
    0xf2U, 0x38U, 0xf8U, 0x3cU, 0x0aU, 0x03U, 0x3eU, 0xd1U, 0x60U, 0xd9U, 0x31U, 0x2bU, 0x9bU, 0xfdU, 0x5dU, 0x02U,
    0x0bU, 0x87U, 0xedU, 0xb8U, 0xf6U, 0x95U, 0xddU, 0x27U, 0x7bU, 0x9aU, 0xf6U, 0xb9U, 0x1aU, 0xb6U, 0x3bU, 0x0eU,
    0xdfU, 0x53U, 0x30U, 0xebU, 0x0dU, 0x7bU, 0xdbU, 0x6aU, 0x1aU, 0x7dU, 0x7dU, 0xc3U, 0x36U, 0x9cU, 0xfdU, 0xf1U,
    0xb4U, 0xfdU, 0x34U, 0x65U, 0x95U, 0xd7U, 0xdeU, 0x36U, 0x59U, 0xefU, 0xedU, 0xacU, 0x7dU, 0x2fU, 0x7fU, 0xdfU,
    0xa6U, 0xbcU, 0x01U, 0xb5U, 0x41U, 0xefU, 0x78U, 0x4aU, 0xebU, 0x92U, 0x24U, 0xbdU, 0x62U, 0x24U, 0x0aU, 0x81U,
    0x3eU, 0xd7U, 0x56U, 0xcfU, 0x47U, 0xa7U, 0xd7U, 0x75U, 0x28U, 0x24U, 0xb7U, 0x69U, 0x1dU, 0x21U, 0x87U, 0x9fU,
    0x4dU, 0x48U, 0x44U, 0x40U, 0x3cU, 0x68U, 0xb0U, 0x8cU, 0x03U, 0xe6U, 0xd2U, 0x60U, 0xa9U, 0x30U, 0x2cU, 0x28U,
    0x5cU, 0x09U, 0x16U, 0x65U, 0x52U, 0x49U, 0x10U, 0x6eU, 0x40U, 0x4dU, 0x91U, 0x02U, 0x08U, 0xc1U, 0xc0U, 0x43U,
    0x20U, 0x0bU, 0x87U, 0xf7U, 0xb1U, 0x1dU, 0xd8U, 0x1cU, 0x3cU, 0x24U, 0x22U, 0x71U, 0x96U, 0x2fU, 0x91U, 0xe8U,
    0xdcU, 0x95U, 0xa1U, 0x4fU, 0x2aU, 0xadU, 0xedU, 0xfaU, 0x79U, 0x14U, 0x76U, 0x7cU, 0xacU, 0x1cU, 0x27U, 0x5fU,
    0x9bU, 0x9dU, 0x9aU, 0x28U, 0xeaU, 0x95U, 0x95U, 0x79U, 0xa5U, 0xdaU, 0x7bU, 0xcaU, 0xeeU, 0x93U, 0xcaU, 0xcbU,
    0x50U, 0x6aU, 0x32U, 0x06U, 0x00U, 0x4bU, 0xb0U, 0x13U, 0x0aU, 0x24U, 0x36U, 0x23U, 0x68U, 0x36U, 0xf6U, 0xc1U,
    0xb4U, 0x8bU, 0x38U, 0x25U, 0x62U, 0x91U, 0xa1U, 0xcaU, 0x84U, 0x70U, 0x18U, 0x7eU
};

/* 19. Self-contained RFC 8878 Zstd decompression (direct + OpenZFS comp=16 + Bcachefs BCH_COMP_ZSTD) */
static void test_zstd_decompression(void) {
    const char *k_zstd_msg = k_shared_zstd_msg;
    const uint8_t *k_zstd_vec_comp = k_shared_zstd_vec;
    const size_t k_zstd_vec_comp_sz = sizeof(k_shared_zstd_vec);
    /* Real `zstd -3 --check` output for 256 x 'Z' (RLE block) */
    static const uint8_t k_zstd_vec_rle[22] = {
        0x28U, 0xb5U, 0x2fU, 0xfdU, 0x04U, 0x58U, 0x4dU, 0x00U, 0x00U, 0x10U, 0x5aU, 0x5aU, 0x01U, 0x00U, 0x7bU, 0x0aU,
        0x60U, 0x01U, 0x1fU, 0xd8U, 0x86U, 0xd2U
    };
    /* Real `zstd -3 --check` output for 24 incompressible bytes (Raw block) */
    static const uint8_t k_zstd_vec_raw[37] = {
        0x28U, 0xb5U, 0x2fU, 0xfdU, 0x04U, 0x58U, 0xc1U, 0x00U, 0x00U, 0x10U, 0x27U, 0x91U, 0x44U, 0xf3U, 0x08U, 0x6bU,
        0xc2U, 0x55U, 0xaeU, 0x01U, 0x7dU, 0x88U, 0x3cU, 0xe4U, 0x19U, 0x72U, 0xbdU, 0x06U, 0xfaU, 0x41U, 0x9eU, 0x23U,
        0xd5U, 0x08U, 0xaeU, 0x62U, 0x6aU
    };
    static const uint8_t k_raw_expected[24] = {
        0x10U, 0x27U, 0x91U, 0x44U, 0xf3U, 0x08U, 0x6bU, 0xc2U, 0x55U, 0xaeU, 0x01U, 0x7dU,
        0x88U, 0x3cU, 0xe4U, 0x19U, 0x72U, 0xbdU, 0x06U, 0xfaU, 0x41U, 0x9eU, 0x23U, 0xd5U
    };

    /* 19a: Direct unit tests for Raw, RLE, Huffman+FSE, skippable frame, and corrupt checksum */
    {
        uint8_t out[1024];
        size_t got = 0;

        assert(lfs_zstd_decompress(k_zstd_vec_comp, k_zstd_vec_comp_sz, out, sizeof(out), &got) == 0);
        assert(got == strlen(k_zstd_msg) && memcmp(out, k_zstd_msg, got) == 0);

        assert(lfs_zstd_decompress(k_zstd_vec_rle, sizeof(k_zstd_vec_rle), out, sizeof(out), &got) == 0);
        assert(got == 256U);
        for (size_t i = 0; i < 256U; i++) assert(out[i] == 'Z');

        assert(lfs_zstd_decompress(k_zstd_vec_raw, sizeof(k_zstd_vec_raw), out, sizeof(out), &got) == 0);
        assert(got == sizeof(k_raw_expected) && memcmp(out, k_raw_expected, got) == 0);

        /* Skippable frame + compressed frame */
        uint8_t with_skip[12 + sizeof(k_zstd_vec_raw)];
        put_le32(with_skip + 0U, 0x184D2A55U);
        put_le32(with_skip + 4U, 4U);
        memcpy(with_skip + 8U, "SKIP", 4U);
        memcpy(with_skip + 12U, k_zstd_vec_raw, sizeof(k_zstd_vec_raw));
        assert(lfs_zstd_decompress(with_skip, sizeof(with_skip), out, sizeof(out), &got) == 0);
        assert(got == sizeof(k_raw_expected) && memcmp(out, k_raw_expected, got) == 0);

        /* Corrupt checksum must be rejected */
        uint8_t bad_ck[sizeof(k_shared_zstd_vec)];
        memcpy(bad_ck, k_zstd_vec_comp, sizeof(bad_ck));
        bad_ck[sizeof(bad_ck) - 1U] ^= 0xFFU;
        assert(lfs_zstd_decompress(bad_ck, sizeof(bad_ck), out, sizeof(out), &got) != 0);

        /* Trailing zero padding after valid frame is accepted; trailing non-zero garbage is rejected */
        uint8_t padded[sizeof(k_shared_zstd_vec) + 16U];
        memset(padded, 0, sizeof(padded));
        memcpy(padded, k_zstd_vec_comp, k_zstd_vec_comp_sz);
        assert(lfs_zstd_decompress(padded, sizeof(padded), out, sizeof(out), &got) == 0);
        assert(got == strlen(k_zstd_msg));
        padded[k_zstd_vec_comp_sz + 3U] = 0xABU;
        assert(lfs_zstd_decompress(padded, sizeof(padded), out, sizeof(out), &got) != 0);

        /* Empty 0-byte single-segment frame with checksum + dst==NULL must pass with zero UB */
        /* xxHash64("", 0, seed=0) = 0xEF46DB3751D8E999 -> low 32 bits = 0x51D8E999 (LE: 99 E9 D8 51) */
        static const uint8_t k_empty_ck[13] = {
            0x28U, 0xb5U, 0x2fU, 0xfdU,
            0x24U, /* single_seg=1, has_cksum=1, fcs_flag=0 (1-byte fcs) */
            0x00U, /* fcs = 0 */
            0x01U, 0x00U, 0x00U, /* last_block=1, btype=0 (raw), bsize=0 */
            0x99U, 0xe9U, 0xd8U, 0x51U
        };
        assert(lfs_zstd_decompress(k_empty_ck, sizeof(k_empty_ck), NULL, 0U, &got) == 0);
        assert(got == 0U);

        /* Block size exceeding window_size (single-segment fcs=4, RLE block size=16) must be rejected */
        static const uint8_t k_oversize_blk[10] = {
            0x28U, 0xb5U, 0x2fU, 0xfdU,
            0x20U, /* single_seg=1, fcs_flag=0 */
            0x04U, /* fcs = 4 -> window_size = 4 */
            0x83U, 0x00U, 0x00U, /* last=1, btype=1 (RLE), bsize=16 > 4 */
            'A'
        };
        assert(lfs_zstd_decompress(k_oversize_blk, sizeof(k_oversize_blk), out, sizeof(out), &got) != 0);
    }

    /* 19b: End-to-end OpenZFS ZFS_COMP_ZSTD (comp=16) with 8-byte zfs_zstd_header_t */
    {
        const size_t data_base = 0x400000U;
        const size_t dsz = data_base + 128U * 1024U;
        mem_img_t img = { (uint8_t *)calloc(1, dsz), dsz };
        assert(img.data != NULL);

        zfs_write_label_nvlist(img.data, "zstdpool", 0x57575757ULL, 0xD570ULL, 0xD570ULL, "disk", 0ULL, 9ULL, 0ULL, NULL, 0U);

        uint8_t *blks = (uint8_t *)calloc(8U, 4096U);
        assert(blks != NULL);
        uint8_t rootbp[128];
        zfs_build_simple_pool_blocks(blks, 0U, 0x7000ULL, "zstd.txt", k_zstd_msg, rootbp);

        /* Replace file block (blk 7) with OpenZFS 8-byte zfs_zstd_header_t + k_zstd_vec_comp, psize=512, lsize=4096, comp=16 */
        uint8_t *zblk = blks + 7U * 4096U;
        memset(zblk, 0, 4096U);
        put_be32(zblk + 0U, (uint32_t)k_zstd_vec_comp_sz); /* c_len (BE) */
        put_be32(zblk + 4U, (3U << 24) | 10405U);          /* version_level (BE) */
        memcpy(zblk + 8U, k_zstd_vec_comp, k_zstd_vec_comp_sz);

        /* Update file dnode (obj 3) BP to comp=16, psize=512, lsize=4096 */
        uint8_t *zpl_dnarr = blks + 4U * 4096U;
        zfs_make_bp_vdev(zpl_dnarr + 3 * 512U + 64U, zblk, 0U, 0x7000ULL, 4096U, 512U, 16U, 19U, 10ULL);
        /* Recompute parent BPs (zpl_os -> zpl_dnarr, mos_dnarr[3] -> zpl_os, mos_os -> mos_dnarr, rootbp -> mos_os) */
        uint8_t *zpl_os = blks + 3U * 4096U;
        uint8_t *mos_dnarr = blks + 1U * 4096U;
        uint8_t *mos_os = blks + 0U * 4096U;
        zfs_make_bp_vdev(zpl_os + 64U, zpl_dnarr, 0U, 0x4000ULL, 4096U, 4096U, 2U, 10U, 10ULL);
        zfs_make_bp_vdev(mos_dnarr + 3 * 512U + 192U + 128U, zpl_os, 0U, 0x3000ULL, 4096U, 4096U, 2U, 11U, 10ULL);
        zfs_make_bp_vdev(mos_os + 64U, mos_dnarr, 0U, 0x1000ULL, 4096U, 4096U, 2U, 10U, 10ULL);
        zfs_make_bp_vdev(rootbp, mos_os, 0U, 0x0000ULL, 4096U, 4096U, 2U, 11U, 10ULL);

        memcpy(img.data + data_base, blks, 8U * 4096U);
        free(blks);

        uint8_t *ub = img.data + 131072U;
        put_le64(ub + 0U, 0x00bab10cULL);
        put_le64(ub + 8U, 5000ULL);
        put_le64(ub + 16U, 10ULL);
        memcpy(ub + 40U, rootbp, 128U);

        legacyfs_t *fs = NULL;
        assert(legacyfs_open_io(mem_read_cb, &img, img.size, LEGACYFS_KIND_ZFS, &fs) == 0);
        uint64_t ino = 0;
        assert(legacyfs_lookup_path(fs, "/zstd.txt", &ino) == 0);
        char buf[1024];
        size_t got = 0;
        assert(legacyfs_read(fs, ino, 0, sizeof(buf), buf, &got) == 0);
        assert(got == strlen(k_zstd_msg) && memcmp(buf, k_zstd_msg, got) == 0);
        legacyfs_close(fs);
        free(img.data);
    }

    /* 19c: End-to-end Bcachefs BCH_COMP_ZSTD (comp=4) extent */
    {
        const size_t sz = 64U * 1024U;
        mem_img_t img = { (uint8_t *)calloc(1, sz), sz };
        assert(img.data != NULL);

        static const uint8_t bch_magic[16] = {
            0xc6, 0x85, 0x73, 0xf6, 0x66, 0xce, 0x90, 0xa9,
            0xd9, 0x6a, 0x60, 0xcf, 0x80, 0x3d, 0xf7, 0xef
        };
        uint8_t *sb = img.data + 4096U;
        put_le16(sb + 16U, 0x0100U);
        memcpy(sb + 24U, bch_magic, 16U);
        put_le16(sb + 120U, 8U);
        sb[122] = 0U; sb[123] = 1U;
        put_le64(sb + 144U, (8ULL << 12));

        uint8_t *vf = sb + 752U;
        size_t clean_start = 0U;
        put_le32(vf + 4U, 11U);
        size_t cpos = 24U;

        uint8_t p8[8];
        put_le64(p8, bch_make_ptr(0x6000ULL, 0U));
        size_t r0 = bch_write_bkey_i(vf + cpos + 8U, 5U, UINT64_MAX, UINT64_MAX, 0U, p8, 8U);
        put_le16(vf + cpos, (uint16_t)(r0 / 8U)); vf[cpos + 2] = 0U; vf[cpos + 3] = 0U; vf[cpos + 4] = 1U;
        cpos += 8U + r0;

        put_le64(p8, bch_make_ptr(0x4000ULL, 0U));
        size_t r1 = bch_write_bkey_i(vf + cpos + 8U, 5U, 0ULL, UINT64_MAX, 0U, p8, 8U);
        put_le16(vf + cpos, (uint16_t)(r1 / 8U)); vf[cpos + 2] = 1U; vf[cpos + 3] = 0U; vf[cpos + 4] = 1U;
        cpos += 8U + r1;

        put_le64(p8, bch_make_ptr(0x5000ULL, 0U));
        size_t r2 = bch_write_bkey_i(vf + cpos + 8U, 5U, UINT64_MAX, UINT64_MAX, 0U, p8, 8U);
        put_le16(vf + cpos, (uint16_t)(r2 / 8U)); vf[cpos + 2] = 2U; vf[cpos + 3] = 0U; vf[cpos + 4] = 1U;
        cpos += 8U + r2;

        put_le32(vf + clean_start, (uint32_t)(cpos / 8U));
        put_le32(sb + 124U, (uint32_t)(cpos / 8U));

        /* Inodes leaf at 0x4000: root (4096) and zstd.txt (4097) */
        uint8_t *ino_leaf = img.data + 0x4000U;
        put_le64(ino_leaf + 136U, 1ULL);
        size_t ipos = 0U;
        uint8_t v3[96];
        memset(v3, 0, sizeof(v3));
        put_le16(v3 + 48U, (uint16_t)(S_IFDIR | 0755U));
        ipos += bch_write_bkey_i(ino_leaf + 160U + ipos, 29U, 0ULL, 4096ULL, 0U, v3, 56U);
        put_le64(v3 + 32U, strlen(k_zstd_msg));
        put_le16(v3 + 48U, (uint16_t)(S_IFREG | 0644U));
        ipos += bch_write_bkey_i(ino_leaf + 160U + ipos, 29U, 0ULL, 4097ULL, 0U, v3, 56U);
        put_le16(ino_leaf + 136U + 22U, (uint16_t)(ipos / 8U));

        /* Dirents leaf at 0x5000: root -> zstd.txt */
        uint8_t *dir_leaf = img.data + 0x5000U;
        put_le64(dir_leaf + 136U, 2ULL);
        uint8_t de[32];
        memset(de, 0, sizeof(de));
        put_le64(de, 4097ULL); de[8] = 8U; memcpy(de + 9U, "zstd.txt", 8U);
        size_t dpos = bch_write_bkey_i(dir_leaf + 160U, 10U, 4096ULL, 1ULL, 0U, de, 17U);
        put_le16(dir_leaf + 136U + 22U, (uint16_t)(dpos / 8U));

        /* Extents leaf at 0x6000: zstd.txt -> 0x7000 with Linux extents_format.h crc32 entry comp_type=4 (BCH_COMP_ZSTD), comp=1 sector (512B), uncomp=2 sectors (1024B) */
        uint8_t *ext_leaf = img.data + 0x6000U;
        put_le64(ext_leaf + 136U, 3ULL);
        uint8_t ext_val[16];
        uint64_t crc32_w = bch_make_crc32(1U, 2U, 0U, 1U, 4U /* BCH_COMP_ZSTD */);
        put_le64(ext_val + 0U, crc32_w);
        put_le64(ext_val + 8U, bch_make_ptr(0x7000ULL, 0U));
        size_t epos = bch_write_bkey_i(ext_leaf + 160U, 6U, 4097ULL, 2ULL, 2U, ext_val, sizeof(ext_val));
        put_le16(ext_leaf + 136U + 22U, (uint16_t)(epos / 8U));

        /* Write Zstd frame at 0x7000 (zero-padded to 512B sector boundary) */
        memcpy(img.data + 0x7000U, k_zstd_vec_comp, k_zstd_vec_comp_sz);

        legacyfs_t *fs = NULL;
        assert(legacyfs_open_io(mem_read_cb, &img, img.size, LEGACYFS_KIND_BCACHEFS, &fs) == 0);
        uint64_t ino = 0;
        assert(legacyfs_lookup_path(fs, "/zstd.txt", &ino) == 0);
        char buf[1024];
        size_t got = 0;
        assert(legacyfs_read(fs, ino, 0, sizeof(buf), buf, &got) == 0);
        assert(got == strlen(k_zstd_msg) && memcmp(buf, k_zstd_msg, got) == 0);
        legacyfs_close(fs);
        free(img.data);
    }
}

/* 20. Bcachefs multi-bset extent merge (prefix, middle, suffix overwrites + whiteout/deleted hole punches) + compressed crc64/crc128 */
static void test_bcachefs_multibset_merge(void) {
    const size_t sz = 128U * 1024U;
    mem_img_t img = { (uint8_t *)calloc(1, sz), sz };
    assert(img.data != NULL);

    static const uint8_t bch_magic[16] = {
        0xc6, 0x85, 0x73, 0xf6, 0x66, 0xce, 0x90, 0xa9,
        0xd9, 0x6a, 0x60, 0xcf, 0x80, 0x3d, 0xf7, 0xef
    };
    uint8_t *sb = img.data + 4096U;
    put_le16(sb + 16U, 0x0100U);
    memcpy(sb + 24U, bch_magic, 16U);
    put_le16(sb + 120U, 8U);             /* block_size = 4096 */
    sb[122] = 0U; sb[123] = 1U;
    put_le64(sb + 144U, (16ULL << 12));  /* btree_node_size = 8192 (holds 2 bsets) */

    uint8_t *vf = sb + 752U;
    put_le32(vf + 4U, 11U);
    size_t cpos = 24U;
    uint8_t p8[8];

    put_le64(p8, bch_make_ptr(0x8000ULL, 0U));
    size_t r0 = bch_write_bkey_i(vf + cpos + 8U, 5U, UINT64_MAX, UINT64_MAX, 0U, p8, 8U);
    put_le16(vf + cpos, (uint16_t)(r0 / 8U)); vf[cpos + 2] = 0U; vf[cpos + 3] = 0U; vf[cpos + 4] = 1U;
    cpos += 8U + r0;

    put_le64(p8, bch_make_ptr(0x4000ULL, 0U));
    size_t r1 = bch_write_bkey_i(vf + cpos + 8U, 5U, 0ULL, UINT64_MAX, 0U, p8, 8U);
    put_le16(vf + cpos, (uint16_t)(r1 / 8U)); vf[cpos + 2] = 1U; vf[cpos + 3] = 0U; vf[cpos + 4] = 1U;
    cpos += 8U + r1;

    put_le64(p8, bch_make_ptr(0x6000ULL, 0U));
    size_t r2 = bch_write_bkey_i(vf + cpos + 8U, 5U, UINT64_MAX, UINT64_MAX, 0U, p8, 8U);
    put_le16(vf + cpos, (uint16_t)(r2 / 8U)); vf[cpos + 2] = 2U; vf[cpos + 3] = 0U; vf[cpos + 4] = 1U;
    cpos += 8U + r2;

    put_le32(vf + 0U, (uint32_t)(cpos / 8U));
    put_le32(sb + 124U, (uint32_t)(cpos / 8U));

    /* Data blocks:
     * 0x10000: 4096 x 'A' (base for merged.bin)
     * 0x11000: 1024 x 'P' (prefix), 1024 x 'M' (middle), 1024 x 'S' (suffix)
     * 0x12000: 4096 x 'X' (base for punched.bin)
     * 0x13000: Zstd compressed frame (for crc64 Zstd test)
     * 0x14000: Zstd compressed frame (for crc128 Zstd test)
     */
    memset(img.data + 0x10000U, 'A', 4096U);
    memset(img.data + 0x11000U, 'P', 1024U);
    memset(img.data + 0x11400U, 'M', 1024U);
    memset(img.data + 0x11800U, 'S', 1024U);
    memset(img.data + 0x12000U, 'X', 4096U);
    memcpy(img.data + 0x13000U, k_shared_zstd_vec, sizeof(k_shared_zstd_vec));
    memcpy(img.data + 0x14000U, k_shared_zstd_vec, sizeof(k_shared_zstd_vec));

    /* Inodes leaf at 0x4000 */
    uint8_t *ino_leaf = img.data + 0x4000U;
    put_le64(ino_leaf + 136U, 50ULL);
    size_t ipos = 0U;
    uint8_t v3[96];
    memset(v3, 0, sizeof(v3));
    put_le16(v3 + 48U, (uint16_t)(S_IFDIR | 0755U));
    ipos += bch_write_bkey_i(ino_leaf + 160U + ipos, 29U, 0ULL, 4096ULL, 0U, v3, 56U);
    put_le16(v3 + 48U, (uint16_t)(S_IFREG | 0644U));
    put_le64(v3 + 32U, 4096ULL);
    ipos += bch_write_bkey_i(ino_leaf + 160U + ipos, 29U, 0ULL, 4201ULL, 0U, v3, 56U);
    ipos += bch_write_bkey_i(ino_leaf + 160U + ipos, 29U, 0ULL, 4202ULL, 0U, v3, 56U);
    put_le64(v3 + 32U, strlen(k_shared_zstd_msg));
    ipos += bch_write_bkey_i(ino_leaf + 160U + ipos, 29U, 0ULL, 4203ULL, 0U, v3, 56U);
    ipos += bch_write_bkey_i(ino_leaf + 160U + ipos, 29U, 0ULL, 4204ULL, 0U, v3, 56U);
    put_le16(ino_leaf + 136U + 22U, (uint16_t)(ipos / 8U));

    /* Dirents leaf at 0x6000 */
    uint8_t *dir_leaf = img.data + 0x6000U;
    put_le64(dir_leaf + 136U, 51ULL);
    size_t dpos = 0U;
    const struct { uint64_t ino; const char *name; } ents[4] = {
        { 4201ULL, "merged.bin" },
        { 4202ULL, "punched.bin" },
        { 4203ULL, "crc64_zstd.txt" },
        { 4204ULL, "crc128_zstd.txt" }
    };
    for (size_t i = 0; i < 4U; i++) {
        uint8_t de[64];
        memset(de, 0, sizeof(de));
        put_le64(de, ents[i].ino);
        de[8] = 8U;
        size_t nl = strlen(ents[i].name);
        memcpy(de + 9U, ents[i].name, nl);
        dpos += bch_write_bkey_i(dir_leaf + 160U + dpos, 10U, 4096ULL, i + 1ULL, 0U, de, 9U + nl);
    }
    put_le16(dir_leaf + 136U + 22U, (uint16_t)(dpos / 8U));

    /* Extents leaf at 0x8000 (2 bsets, seq=52):
     * bset 0: base extents for 4201 ([0,8) 'A'), 4202 ([0,8) 'X'), 4203 (crc64 Zstd), 4204 (crc128 Zstd)
     * bset 1 (at +4096 + 16):
     *   4201: prefix [0,2) 'P', middle [3,5) 'M', suffix [6,8) 'S' (same bpos=8 as base!)
     *   4202: whiteout [1,3), deleted [6,8) (same bpos=8 as base!)
     */
    uint8_t *ext_leaf = img.data + 0x8000U;
    put_le64(ext_leaf + 136U, 52ULL);
    size_t epos = 0U;
    {
        uint8_t ev8[8];
        put_le64(ev8, bch_make_ptr(0x10000ULL, 0U));
        epos += bch_write_bkey_i(ext_leaf + 160U + epos, 6U, 4201ULL, 8ULL, 8U, ev8, sizeof(ev8));
        put_le64(ev8, bch_make_ptr(0x12000ULL, 0U));
        epos += bch_write_bkey_i(ext_leaf + 160U + epos, 6U, 4202ULL, 8ULL, 8U, ev8, sizeof(ev8));

        /* 4203: crc64 (16B) + ptr (8B) = 24B with Zstd comp=4, comp=1 sec, uncomp=2 sec */
        uint8_t ev24[24];
        memset(ev24, 0, sizeof(ev24));
        put_le64(ev24 + 0U, bch_make_crc64_w0(1U, 2U, 0U, 0x2ABU, 2U, 4U /* BCH_COMP_ZSTD */));
        put_le64(ev24 + 16U, bch_make_ptr(0x13000ULL, 0U));
        epos += bch_write_bkey_i(ext_leaf + 160U + epos, 6U, 4203ULL, 2ULL, 2U, ev24, sizeof(ev24));

        /* 4204: crc128 (24B) + ptr (8B) = 32B with Zstd comp=4, comp=1 sec, uncomp=2 sec */
        uint8_t ev32[32];
        memset(ev32, 0, sizeof(ev32));
        put_le64(ev32 + 0U, bch_make_crc128_w0(1U, 2U, 0U, 0x1234U, 3U, 4U /* BCH_COMP_ZSTD */));
        put_le64(ev32 + 24U, bch_make_ptr(0x14000ULL, 0U));
        epos += bch_write_bkey_i(ext_leaf + 160U + epos, 6U, 4204ULL, 2ULL, 2U, ev32, sizeof(ev32));
    }
    put_le16(ext_leaf + 136U + 22U, (uint16_t)(epos / 8U));

    /* Bset 1 at offset 4096 + 16B csum */
    uint8_t *bset1 = ext_leaf + 4096U + 16U;
    put_le64(bset1 + 0U, 52ULL);
    size_t epos1 = 0U;
    {
        uint8_t ev8[8];
        put_le64(ev8, bch_make_ptr(0x11000ULL, 0U));
        epos1 += bch_write_bkey_i(bset1 + 24U + epos1, 6U, 4201ULL, 2ULL, 2U, ev8, sizeof(ev8));
        put_le64(ev8, bch_make_ptr(0x11400ULL, 0U));
        epos1 += bch_write_bkey_i(bset1 + 24U + epos1, 6U, 4201ULL, 5ULL, 2U, ev8, sizeof(ev8));
        put_le64(ev8, bch_make_ptr(0x11800ULL, 0U));
        epos1 += bch_write_bkey_i(bset1 + 24U + epos1, 6U, 4201ULL, 8ULL, 2U, ev8, sizeof(ev8));

        /* Hole punches on 4202: whiteout [1,3) and deleted [6,8) */
        epos1 += bch_write_bkey_i(bset1 + 24U + epos1, 1U /* whiteout */, 4202ULL, 3ULL, 2U, NULL, 0U);
        epos1 += bch_write_bkey_i(bset1 + 24U + epos1, 0U /* deleted  */, 4202ULL, 8ULL, 2U, NULL, 0U);
    }
    put_le16(bset1 + 22U, (uint16_t)(epos1 / 8U));

    legacyfs_t *fs = NULL;
    assert(legacyfs_open_io(mem_read_cb, &img, img.size, LEGACYFS_KIND_BCACHEFS, &fs) == 0);

    uint64_t ino = 0;
    uint8_t buf[4096];
    size_t got = 0;

    /* Verify prefix + middle + suffix overwrites preserve untouched base slices */
    assert(legacyfs_lookup_path(fs, "/merged.bin", &ino) == 0);
    assert(legacyfs_read(fs, ino, 0, sizeof(buf), buf, &got) == 0 && got == 4096U);
    for (size_t i = 0; i < 4096U; i++) {
        uint8_t exp = 'A';
        if (i < 1024U) exp = 'P';
        else if (i >= 1536U && i < 2560U) exp = 'M';
        else if (i >= 3072U) exp = 'S';
        assert(buf[i] == exp);
    }

    /* Verify partial unaligned read spanning multiple overwritten segments */
    uint8_t sub[1536];
    assert(legacyfs_read(fs, ino, 512U, sizeof(sub), sub, &got) == 0 && got == sizeof(sub));
    assert(memcmp(sub, buf + 512U, sizeof(sub)) == 0);

    /* Verify whiteout + deleted hole punches zero punched ranges without losing untouched prefix/middle */
    assert(legacyfs_lookup_path(fs, "/punched.bin", &ino) == 0);
    assert(legacyfs_read(fs, ino, 0, sizeof(buf), buf, &got) == 0 && got == 4096U);
    for (size_t i = 0; i < 4096U; i++) {
        uint8_t exp = 'X';
        if ((i >= 512U && i < 1536U) || i >= 3072U) exp = 0U;
        assert(buf[i] == exp);
    }

    /* Verify Linux extents_format.h crc64 + crc128 (24B) Zstd decompression */
    assert(legacyfs_lookup_path(fs, "/crc64_zstd.txt", &ino) == 0);
    assert(legacyfs_read(fs, ino, 0, sizeof(buf), buf, &got) == 0);
    assert(got == strlen(k_shared_zstd_msg) && memcmp(buf, k_shared_zstd_msg, got) == 0);

    assert(legacyfs_lookup_path(fs, "/crc128_zstd.txt", &ino) == 0);
    assert(legacyfs_read(fs, ino, 0, sizeof(buf), buf, &got) == 0);
    assert(got == strlen(k_shared_zstd_msg) && memcmp(buf, k_shared_zstd_msg, got) == 0);

    legacyfs_close(fs);
    free(img.data);
}

/* 21. OpenZFS v0.6.1 fixes: 112B embedded BP, blk_birth at +80, gang DVA1/DVA2 + cksum, indirect sparse holes at slot >= 4 */
static void test_zfs_v061_fixes(void) {
    const size_t data_base = 0x400000U;
    const size_t dsz = data_base + 256U * 1024U;
    mem_img_t img = { (uint8_t *)calloc(1, dsz), dsz };
    assert(img.data != NULL);

    zfs_write_label_nvlist(img.data, "v061pool", 0x99887766ULL, 0xD061ULL, 0xD061ULL, "disk", 0ULL, 9ULL, 0ULL, NULL, 0U);

    uint8_t *mos_os    = img.data + data_base + 0x0000U;
    uint8_t *mos_dnarr = img.data + data_base + 0x1000U;
    uint8_t *mos_zap1  = img.data + data_base + 0x2000U;
    uint8_t *zpl_os    = img.data + data_base + 0x3000U;
    uint8_t *zpl_dnarr = img.data + data_base + 0x4000U;
    uint8_t *zpl_mn    = img.data + data_base + 0x5000U;
    uint8_t *zpl_rdir  = img.data + data_base + 0x6000U;

    /* Extra blocks for our 4 test files:
     * obj 3 (/emb112.bin): 112-byte embedded BP (words 0..5, 7..9, 11..15; blk_prop at w6, blk_birth at w10)
     * obj 4 (/gang.bin): gang header at 0x9000 -> sub-BP0 on DVA1 (0xA000, 2048B) + sub-BP1 on DVA2 (0xB000, 2048B)
     * obj 5 (/sparse_ind.bin): nlevels=2 with hole indirect BP -> reading slot 6 (>= 4) returns 4096 zeros
     * obj 6 (/sparse_leaf.bin): nlevels=2 with indirect block at 0xC000 (slot 0 -> 0xD000, slot 5 = hole, slot 6 -> 0xE000)
     */
    uint8_t emb_expected[112];
    for (size_t i = 0; i < 112U; i++) emb_expected[i] = (uint8_t)(0x10U + i);

    uint8_t *gang_hdr   = img.data + data_base + 0x9000U;
    uint8_t *gang_p0    = img.data + data_base + 0xA000U;
    uint8_t *gang_p1    = img.data + data_base + 0xB000U;
    uint8_t *ind_blk    = img.data + data_base + 0xC000U;
    uint8_t *leaf_blk0  = img.data + data_base + 0xD000U;
    uint8_t *leaf_blk6  = img.data + data_base + 0xE000U;

    memset(gang_p0, 0xAA, 2048U);
    memset(gang_p1, 0xBB, 2048U);
    uint8_t gang_full[4096];
    memcpy(gang_full, gang_p0, 2048U);
    memcpy(gang_full + 2048U, gang_p1, 2048U);

    /* Gang sub-BP 0 uses DVA1 ONLY (DVA0 zeroed); sub-BP 1 uses DVA2 ONLY (DVA0 & DVA1 zeroed) */
    {
        uint8_t *s0 = gang_hdr + 0U;
        uint64_t sub_prop = ((uint64_t)((2048U >> 9) - 1U)) |
                            ((uint64_t)((2048U >> 9) - 1U) << 16) |
                            ((uint64_t)2U << 32) | /* comp=OFF */
                            ((uint64_t)2U << 40) | /* cksum=OFF (parent gang cksum verifies payload) */
                            ((uint64_t)19U << 48) |
                            (1ULL << 63);
        put_le64(s0 + 16U, 2048U >> 9);       /* DVA1 asize */
        put_le64(s0 + 24U, 0xA000ULL >> 9);   /* DVA1 offset */
        put_le64(s0 + 48U, sub_prop);
        put_le64(s0 + 80U, 15ULL);            /* blk_birth at +80 */

        uint8_t *s1 = gang_hdr + 128U;
        put_le64(s1 + 32U, 2048U >> 9);       /* DVA2 asize */
        put_le64(s1 + 40U, 0xB000ULL >> 9);   /* DVA2 offset */
        put_le64(s1 + 48U, sub_prop);
        put_le64(s1 + 80U, 15ULL);
    }

    memset(leaf_blk0, 'H', 4096U);
    memset(leaf_blk6, 'T', 4096U);
    zfs_make_bp_vdev(ind_blk + 0U * 128U, leaf_blk0, 0U, 0xD000ULL, 4096U, 4096U, 2U, 19U, 15ULL);
    /* slot 5 is left all-zero (hole at slot >= 4) */
    zfs_make_bp_vdev(ind_blk + 6U * 128U, leaf_blk6, 0U, 0xE000ULL, 4096U, 4096U, 2U, 19U, 15ULL);

    zfs_mzap_add(zpl_rdir, 0, "emb112.bin",      (8ULL << 60) | 3ULL);
    zfs_mzap_add(zpl_rdir, 1, "gang.bin",        (8ULL << 60) | 4ULL);
    zfs_mzap_add(zpl_rdir, 2, "sparse_ind.bin",  (8ULL << 60) | 5ULL);
    zfs_mzap_add(zpl_rdir, 3, "sparse_leaf.bin", (8ULL << 60) | 6ULL);
    zfs_mzap_add(zpl_mn, 0, "ROOT", 2ULL);

    #define INIT_DN(arr, oid, ot, indsh, nlvl, nbp, btype, blen, blksz, maxblk) do { \
        uint8_t *dn = (arr) + (size_t)(oid) * 512U; \
        dn[0] = (ot); dn[1] = (indsh); dn[2] = (nlvl); dn[3] = (nbp); dn[4] = (btype); \
        put_le16(dn + 8, (uint16_t)((blksz) / 512U)); \
        put_le16(dn + 10, (blen)); \
        put_le64(dn + 16, (maxblk)); \
    } while (0)

    INIT_DN(zpl_dnarr, 1, 21U, 12U, 1U, 1U, 0U, 0U, 4096U, 0ULL);
    zfs_make_bp_vdev(zpl_dnarr + 1 * 512U + 64U, zpl_mn, 0U, 0x5000ULL, 4096U, 4096U, 2U, 21U, 15ULL);

    INIT_DN(zpl_dnarr, 2, 20U, 12U, 1U, 1U, 17U, 176U, 4096U, 0ULL);
    zfs_make_bp_vdev(zpl_dnarr + 2 * 512U + 64U, zpl_rdir, 0U, 0x6000ULL, 4096U, 4096U, 2U, 20U, 15ULL);
    put_le64(zpl_dnarr + 2 * 512U + 192U + 72U, S_IFDIR | 0755ULL);
    put_le64(zpl_dnarr + 2 * 512U + 192U + 96U, 2ULL);

    /* Obj 3: 112-byte embedded BP */
    INIT_DN(zpl_dnarr, 3, 19U, 12U, 1U, 1U, 17U, 176U, 512U, 0ULL);
    {
        uint8_t *ebp = zpl_dnarr + 3 * 512U + 64U;
        size_t rp = 0U;
        for (int w = 0; w < 16; w++) {
            if (w == 6 || w == 10) continue;
            uint64_t val = 0ULL;
            for (int b = 0; b < 8; b++) val |= ((uint64_t)emb_expected[rp++]) << (b * 8);
            put_le64(ebp + (size_t)w * 8U, val);
        }
        uint64_t eprop = ((uint64_t)(112U - 1U)) |
                         ((uint64_t)(112U - 1U) << 25) |
                         ((uint64_t)2U << 32) | /* comp=OFF */
                         (1ULL << 39) |         /* BP_EMBEDDED */
                         ((uint64_t)0U << 40) | /* BP_EMBEDDED_TYPE_DATA */
                         ((uint64_t)19U << 48) |
                         (1ULL << 63);
        put_le64(ebp + 48U, eprop);
        put_le64(ebp + 80U, 77ULL); /* blk_birth at word 10 (+80) */
    }
    put_le64(zpl_dnarr + 3 * 512U + 192U + 72U, S_IFREG | 0644ULL);
    put_le64(zpl_dnarr + 3 * 512U + 192U + 80U, 112ULL);
    put_le64(zpl_dnarr + 3 * 512U + 192U + 96U, 1ULL);

    /* Obj 4: gang BP (DVA0 gang bit set -> 0x9000, Fletcher-4 over gang_full) */
    INIT_DN(zpl_dnarr, 4, 19U, 12U, 1U, 1U, 17U, 176U, 4096U, 0ULL);
    {
        uint8_t *gbp = zpl_dnarr + 4 * 512U + 64U;
        zfs_make_bp_vdev(gbp, gang_full, 0U, 0x9000ULL, 4096U, 4096U, 2U, 19U, 15ULL);
        put_le64(gbp + 8U, (0x9000ULL >> 9) | (1ULL << 63)); /* set DVA0 gang bit */
    }
    put_le64(zpl_dnarr + 4 * 512U + 192U + 72U, S_IFREG | 0644ULL);
    put_le64(zpl_dnarr + 4 * 512U + 192U + 80U, 4096ULL);
    put_le64(zpl_dnarr + 4 * 512U + 192U + 96U, 1ULL);

    /* Obj 5: nlevels=2 indirect hole (top BP all zero) */
    INIT_DN(zpl_dnarr, 5, 19U, 12U, 2U, 1U, 17U, 176U, 4096U, 15ULL);
    put_le64(zpl_dnarr + 5 * 512U + 192U + 72U, S_IFREG | 0644ULL);
    put_le64(zpl_dnarr + 5 * 512U + 192U + 80U, 16ULL * 4096ULL);
    put_le64(zpl_dnarr + 5 * 512U + 192U + 96U, 1ULL);

    /* Obj 6: nlevels=2 with indirect block at 0xC000 (slot 0 = 'H', slot 5 = hole, slot 6 = 'T') */
    INIT_DN(zpl_dnarr, 6, 19U, 12U, 2U, 1U, 17U, 176U, 4096U, 15ULL);
    zfs_make_bp_vdev(zpl_dnarr + 6 * 512U + 64U, ind_blk, 0U, 0xC000ULL, 4096U, 4096U, 2U, 19U, 15ULL);
    put_le64(zpl_dnarr + 6 * 512U + 192U + 72U, S_IFREG | 0644ULL);
    put_le64(zpl_dnarr + 6 * 512U + 192U + 80U, 8ULL * 4096ULL);
    put_le64(zpl_dnarr + 6 * 512U + 192U + 96U, 1ULL);

    INIT_DN(zpl_os, 0, 10U, 12U, 1U, 1U, 0U, 0U, 4096U, 0ULL);
    zfs_make_bp_vdev(zpl_os + 64U, zpl_dnarr, 0U, 0x4000ULL, 4096U, 4096U, 2U, 10U, 15ULL);

    zfs_mzap_add(mos_zap1, 0, "root_dataset", 2ULL);
    INIT_DN(mos_dnarr, 1, 1U, 12U, 1U, 1U, 0U, 0U, 4096U, 0ULL);
    zfs_make_bp_vdev(mos_dnarr + 1 * 512U + 64U, mos_zap1, 0U, 0x2000ULL, 4096U, 4096U, 2U, 1U, 15ULL);
    INIT_DN(mos_dnarr, 2, 12U, 12U, 1U, 1U, 12U, 256U, 512U, 0ULL);
    put_le64(mos_dnarr + 2 * 512U + 192U + 8U, 3ULL);
    INIT_DN(mos_dnarr, 3, 16U, 12U, 1U, 1U, 16U, 320U, 512U, 0ULL);
    zfs_make_bp_vdev(mos_dnarr + 3 * 512U + 192U + 128U, zpl_os, 0U, 0x3000ULL, 4096U, 4096U, 2U, 11U, 15ULL);

    INIT_DN(mos_os, 0, 10U, 12U, 1U, 1U, 0U, 0U, 4096U, 0ULL);
    zfs_make_bp_vdev(mos_os + 64U, mos_dnarr, 0U, 0x1000ULL, 4096U, 4096U, 2U, 10U, 15ULL);
    #undef INIT_DN

    uint8_t *ub = img.data + 131072U;
    put_le64(ub + 0U, 0x00bab10cULL);
    put_le64(ub + 8U, 5000ULL);
    put_le64(ub + 16U, 15ULL);
    zfs_make_bp_vdev(ub + 40U, mos_os, 0U, 0x0000ULL, 4096U, 4096U, 2U, 11U, 15ULL);

    legacyfs_t *fs = NULL;
    assert(legacyfs_open_io(mem_read_cb, &img, img.size, LEGACYFS_KIND_ZFS, &fs) == 0);

    uint64_t ino = 0;
    uint8_t buf[4096];
    size_t got = 0;

    /* 1. 112-byte embedded BP */
    assert(legacyfs_lookup_path(fs, "/emb112.bin", &ino) == 0);
    assert(legacyfs_read(fs, ino, 0, 112U, buf, &got) == 0 && got == 112U);
    assert(memcmp(buf, emb_expected, 112U) == 0);

    /* 2. Gang block with DVA1 and DVA2 sub-BPs */
    assert(legacyfs_lookup_path(fs, "/gang.bin", &ino) == 0);
    assert(legacyfs_read(fs, ino, 0, 4096U, buf, &got) == 0 && got == 4096U);
    assert(memcmp(buf, gang_full, 4096U) == 0);

    /* 3. Indirect sparse hole at slot 6 (>= 4) */
    assert(legacyfs_lookup_path(fs, "/sparse_ind.bin", &ino) == 0);
    memset(buf, 0xCC, sizeof(buf));
    assert(legacyfs_read(fs, ino, 6ULL * 4096ULL, 4096U, buf, &got) == 0 && got == 4096U);
    for (size_t i = 0; i < 4096U; i++) assert(buf[i] == 0U);

    /* 4. Leaf sparse hole inside indirect block at slot 5 (>= 4) + live blocks at slots 0 & 6 */
    assert(legacyfs_lookup_path(fs, "/sparse_leaf.bin", &ino) == 0);
    assert(legacyfs_read(fs, ino, 0ULL, 4096U, buf, &got) == 0 && got == 4096U && buf[0] == 'H' && buf[4095] == 'H');
    memset(buf, 0xCC, sizeof(buf));
    assert(legacyfs_read(fs, ino, 5ULL * 4096ULL, 4096U, buf, &got) == 0 && got == 4096U);
    for (size_t i = 0; i < 4096U; i++) assert(buf[i] == 0U);
    assert(legacyfs_read(fs, ino, 6ULL * 4096ULL, 4096U, buf, &got) == 0 && got == 4096U && buf[0] == 'T' && buf[4095] == 'T');

    legacyfs_close(fs);

    /* 5. Corrupt 1 byte in gang sub-BP 1 -> parent gang Fletcher-4 checksum must reject with -EIO */
    gang_p1[42] ^= 0xFFU;
    fs = NULL;
    assert(legacyfs_open_io(mem_read_cb, &img, img.size, LEGACYFS_KIND_ZFS, &fs) == 0);
    assert(legacyfs_lookup_path(fs, "/gang.bin", &ino) == 0);
    assert(legacyfs_read(fs, ino, 0, 4096U, buf, &got) == -EIO);
    legacyfs_close(fs);

    free(img.data);
}

/* 22. Btrfs v0.6.1 fixes: Zstd (comp=3 regular + inline), predecessor extent seek, RAID0 -ENOTSUP, walk error propagation */
static void test_btrfs_v061_fixes(void) {
    const size_t sz = 256U * 1024U;
    mem_img_t img = { (uint8_t *)calloc(1, sz), sz };
    assert(img.data != NULL);
    const uint32_t nodesz = 4096U;

    uint8_t *sb = img.data + 65536U;
    memcpy(sb + 64, "_BHRfS_M", 8);
    put_le64(sb + 80, 0x100000ULL);
    put_le64(sb + 112, sz);
    put_le64(sb + 120, 65536ULL);
    put_le64(sb + 128, 256ULL);
    put_le32(sb + 144, 4096U);
    put_le32(sb + 148, nodesz);
    put_le64(sb + 201, 1ULL); /* dev_item.devid = 1 at superblock +0xC9 */

    /* sys_chunk_array:
     * Chunk 0 (97B): SINGLE logical 0x100000..+64K -> phys 131072
     * Chunk 1 (129B): RAID0 (type=1<<3, num_stripes=2) logical 0x200000..+128K -> dev 1 present, dev 2 missing
     */
    put_le32(sb + 160, 97U + 129U);
    btrfs_put_key(sb + 811, 256ULL, 228U, 0x100000ULL);
    uint8_t *ch0 = sb + 811 + 17;
    put_le64(ch0 + 0, 65536ULL);
    put_le64(ch0 + 24, 1ULL); /* DATA | SINGLE */
    put_le16(ch0 + 44, 1U);
    put_le64(ch0 + 48 + 0, 1ULL);
    put_le64(ch0 + 48 + 8, 131072ULL);

    btrfs_put_key(sb + 811 + 97, 256ULL, 228U, 0x200000ULL);
    uint8_t *ch1 = sb + 811 + 97 + 17;
    put_le64(ch1 + 0, 131072ULL);
    put_le64(ch1 + 16, 65536ULL);
    put_le64(ch1 + 24, 1ULL | (1ULL << 3)); /* DATA | RAID0 */
    put_le16(ch1 + 44, 2U);                 /* 2 stripes */
    put_le64(ch1 + 48 + 0, 1ULL); put_le64(ch1 + 48 + 8, 196608ULL);
    put_le64(ch1 + 48 + 32, 2ULL); put_le64(ch1 + 48 + 40, 196608ULL);

    /* ROOT_TREE at logical 0x100000 -> phys 131072: FS_TREE at logical 0x101000 */
    uint8_t *rt = img.data + 131072U;
    put_le32(rt + 96, 1U);
    rt[100] = 0;
    uint32_t ritem_sz = 200U;
    uint32_t ritem_off = nodesz - 101U - ritem_sz;
    btrfs_put_key(rt + 101, 5ULL, 132U, 0ULL);
    put_le32(rt + 101 + 17, ritem_off);
    put_le32(rt + 101 + 21, ritem_sz);
    put_le64(rt + 101 + ritem_off + 176, 0x101000ULL);

    /* Data extents inside chunk 0:
     * 0x102000 (phys 139264): Zstd compressed frame (300B)
     * 0x103000 (phys 143360): 4096 x '1'
     * 0x104000 (phys 147456): 4096 x '2'
     * 0x105000 (phys 151552): 4096 x '3'
     */
    memcpy(img.data + 139264U, k_shared_zstd_vec, sizeof(k_shared_zstd_vec));
    memset(img.data + 143360U, '1', 4096U);
    memset(img.data + 147456U, '2', 4096U);
    memset(img.data + 151552U, '3', 4096U);

    /* FS_TREE leaf at logical 0x101000 -> phys 135168:
     * 256: root dir + 4 DIR_INDEX entries: zstd_reg.txt(257), zstd_inl.txt(258), multi.bin(259), raid0.bin(260)
     * 257: Zstd regular extent (comp=3)
     * 258: Zstd inline extent (comp=3)
     * 259: 3 contiguous extents at 0, 4096, 8192 (total 12288B)
     * 260: regular extent on RAID0 chunk 0x200000
     */
    uint8_t *ft = img.data + 135168U;
    put_le32(ft + 96, 15U);
    ft[100] = 0;
    uint32_t cur = nodesz - 101U;

    #define BTRFS_ADD2(idx, oid, ktype, koff, body_ptr, body_len) do { \
        cur -= (uint32_t)(body_len); \
        memcpy(ft + 101U + cur, (body_ptr), (body_len)); \
        uint8_t *itp = ft + 101U + (size_t)(idx) * 25U; \
        btrfs_put_key(itp, (oid), (ktype), (koff)); \
        put_le32(itp + 17, cur); \
        put_le32(itp + 21, (uint32_t)(body_len)); \
    } while (0)

    uint8_t ino_buf[160];
    btrfs_put_inode(ino_buf, S_IFDIR | 0755, 128);
    BTRFS_ADD2(0, 256ULL, 1U, 0ULL, ino_buf, 160U);

    const struct { uint64_t oid; uint64_t didx; const char *name; } dents[4] = {
        { 257ULL, 2ULL, "zstd_reg.txt" },
        { 258ULL, 3ULL, "zstd_inl.txt" },
        { 259ULL, 4ULL, "multi.bin" },
        { 260ULL, 5ULL, "raid0.bin" }
    };
    for (size_t i = 0; i < 4U; i++) {
        uint8_t de[64];
        memset(de, 0, sizeof(de));
        size_t nl = strlen(dents[i].name);
        btrfs_put_key(de, dents[i].oid, 1U, 0ULL);
        put_le16(de + 27, (uint16_t)nl);
        de[29] = 1U;
        memcpy(de + 30, dents[i].name, nl);
        BTRFS_ADD2(1U + i, 256ULL, 96U, dents[i].didx, de, 30U + nl);
    }

    size_t zmsg_len = strlen(k_shared_zstd_msg);
    btrfs_put_inode(ino_buf, S_IFREG | 0644, zmsg_len);
    BTRFS_ADD2(5, 257ULL, 1U, 0ULL, ino_buf, 160U);
    uint8_t ext_zreg[53]; memset(ext_zreg, 0, sizeof(ext_zreg));
    put_le64(ext_zreg + 8, zmsg_len);
    ext_zreg[16] = 3U; /* BTRFS_COMPRESS_ZSTD */
    ext_zreg[20] = 1U; /* REG */
    put_le64(ext_zreg + 21, 0x102000ULL);
    put_le64(ext_zreg + 29, sizeof(k_shared_zstd_vec));
    put_le64(ext_zreg + 37, 0ULL);
    put_le64(ext_zreg + 45, zmsg_len);
    BTRFS_ADD2(6, 257ULL, 108U, 0ULL, ext_zreg, sizeof(ext_zreg));

    btrfs_put_inode(ino_buf, S_IFREG | 0644, zmsg_len);
    BTRFS_ADD2(7, 258ULL, 1U, 0ULL, ino_buf, 160U);
    uint8_t ext_zinl[21 + sizeof(k_shared_zstd_vec)];
    memset(ext_zinl, 0, sizeof(ext_zinl));
    put_le64(ext_zinl + 8, zmsg_len);
    ext_zinl[16] = 3U; /* BTRFS_COMPRESS_ZSTD */
    ext_zinl[20] = 0U; /* INLINE */
    memcpy(ext_zinl + 21, k_shared_zstd_vec, sizeof(k_shared_zstd_vec));
    BTRFS_ADD2(8, 258ULL, 108U, 0ULL, ext_zinl, sizeof(ext_zinl));

    btrfs_put_inode(ino_buf, S_IFREG | 0644, 12288ULL);
    BTRFS_ADD2(9, 259ULL, 1U, 0ULL, ino_buf, 160U);
    for (uint64_t ei = 0; ei < 3ULL; ei++) {
        uint8_t em[53]; memset(em, 0, sizeof(em));
        put_le64(em + 8, 4096ULL);
        em[16] = 0U; em[20] = 1U;
        put_le64(em + 21, 0x103000ULL + ei * 0x1000ULL);
        put_le64(em + 29, 4096ULL);
        put_le64(em + 37, 0ULL);
        put_le64(em + 45, 4096ULL);
        BTRFS_ADD2(10U + ei, 259ULL, 108U, ei * 4096ULL, em, sizeof(em));
    }

    btrfs_put_inode(ino_buf, S_IFREG | 0644, 4096ULL);
    BTRFS_ADD2(13, 260ULL, 1U, 0ULL, ino_buf, 160U);
    uint8_t er0[53]; memset(er0, 0, sizeof(er0));
    put_le64(er0 + 8, 4096ULL);
    er0[16] = 0U; er0[20] = 1U;
    put_le64(er0 + 21, 0x210000ULL); /* stripe 1 on missing devid=2 */
    put_le64(er0 + 29, 4096ULL);
    put_le64(er0 + 37, 0ULL);
    put_le64(er0 + 45, 4096ULL);
    BTRFS_ADD2(14, 260ULL, 108U, 0ULL, er0, sizeof(er0));
    #undef BTRFS_ADD2

    legacyfs_t *fs = NULL;
    assert(legacyfs_open_io(mem_read_cb, &img, img.size, LEGACYFS_KIND_BTRFS, &fs) == 0);

    uint64_t ino = 0;
    char buf[1024];
    size_t got = 0;

    /* 1. Btrfs Zstd regular extent (comp == 3) */
    assert(legacyfs_lookup_path(fs, "/zstd_reg.txt", &ino) == 0);
    assert(legacyfs_read(fs, ino, 0, sizeof(buf), buf, &got) == 0);
    assert(got == zmsg_len && memcmp(buf, k_shared_zstd_msg, got) == 0);

    /* 2. Btrfs Zstd inline extent (comp == 3) */
    assert(legacyfs_lookup_path(fs, "/zstd_inl.txt", &ino) == 0);
    assert(legacyfs_read(fs, ino, 0, sizeof(buf), buf, &got) == 0);
    assert(got == zmsg_len && memcmp(buf, k_shared_zstd_msg, got) == 0);

    /* 3. Predecessor extent seek across multi-extent file */
    assert(legacyfs_lookup_path(fs, "/multi.bin", &ino) == 0);
    assert(legacyfs_read(fs, ino, 5000ULL, 16U, buf, &got) == 0 && got == 16U);
    for (size_t i = 0; i < 16U; i++) assert(buf[i] == '2');
    assert(legacyfs_read(fs, ino, 8190ULL, 4U, buf, &got) == 0 && got == 4U);
    assert(buf[0] == '2' && buf[1] == '2' && buf[2] == '3' && buf[3] == '3');

    /* 4. Multi-device RAID0 chunk with missing stripe devid=2 returns -EIO */
    assert(legacyfs_lookup_path(fs, "/raid0.bin", &ino) == 0);
    assert(legacyfs_read(fs, ino, 0, 64U, buf, &got) == -EIO);

    /* 5. btrfs_walk_range error propagation: corrupt FS_TREE node level > 7 and reopen */
    legacyfs_close(fs);
    /* Make FS_TREE an internal level-1 node with a child pointing to an unmapped logical address */
    uint8_t *bad_ft = img.data + 135168U;
    put_le32(bad_ft + 96, 2U);
    bad_ft[100] = 1U; /* level 1 */
    btrfs_put_key(bad_ft + 101U + 0U, 256ULL, 1U, 0ULL);
    put_le64(bad_ft + 101U + 17U, 0x106000ULL); /* valid leaf with root inode only */
    btrfs_put_key(bad_ft + 101U + 33U, 256ULL, 96U, 0ULL);
    put_le64(bad_ft + 101U + 33U + 17U, 0x999000ULL); /* unmapped logical -> -EIO */

    uint8_t *leaf0 = img.data + 155648U; /* logical 0x106000 */
    put_le32(leaf0 + 96, 1U);
    leaf0[100] = 0U;
    uint32_t ioff = nodesz - 101U - 160U;
    btrfs_put_key(leaf0 + 101, 256ULL, 1U, 0ULL);
    put_le32(leaf0 + 101 + 17, ioff);
    put_le32(leaf0 + 101 + 21, 160U);
    btrfs_put_inode(leaf0 + 101 + ioff, S_IFDIR | 0755, 64);

    fs = NULL;
    assert(legacyfs_open_io(mem_read_cb, &img, img.size, LEGACYFS_KIND_BTRFS, &fs) == 0);
    /* lookup_path triggers readdir -> walk_range hits unmapped child 0x999000 -> MUST propagate -EIO! */
    assert(legacyfs_lookup_path(fs, "/anything", &ino) == -EIO);
    legacyfs_close(fs);

    free(img.data);
}

/* Helper: Castagnoli CRC32C (poly 0x82F63B78, matches Linux Btrfs csum_type == 0) */
static uint32_t test_btrfs_crc32c(const uint8_t *data, size_t len) {
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (int b = 0; b < 8; b++) {
            crc = (crc & 1U) ? ((crc >> 1) ^ 0x82F63B78U) : (crc >> 1);
        }
    }
    return crc ^ 0xFFFFFFFFU;
}

static uint8_t test_gf_mul2(uint8_t x) {
    return (uint8_t)((x << 1) ^ ((x & 0x80U) ? 0x1dU : 0U));
}

/* Populate a multi-device Btrfs pool with CRC32C superblocks and B-tree nodes:
 * - METADATA chunk at logical 0x100000 with `meta_profile`
 * - DATA chunk at logical 0x200000 with `data_profile` (stripe_len = 4096)
 * - File `/payload.bin` of length `payload_len` at logical 0x200000
 */
static void btrfs_build_pool(
    mem_img_t disks[4],
    size_t ndisks,
    uint64_t meta_profile,
    uint16_t meta_nstripes,
    uint64_t data_profile,
    uint16_t data_nstripes,
    uint16_t data_sub_stripes,
    const uint8_t *payload,
    size_t payload_len
) {
    const uint32_t nodesz = 4096U;
    const uint64_t stripe_len = 4096ULL;
    const uint64_t meta_phys = 0x20000ULL;
    const uint64_t data_phys = 0x40000ULL;
    const size_t disk_sz = 512U * 1024U;
    const uint8_t fsid[16] = {
        0x42, 0x54, 0x52, 0x46, 0x53, 0x07, 0x00, 0xAA,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88
    };

    for (size_t d = 0; d < ndisks; d++) {
        disks[d].data = (uint8_t *)calloc(1, disk_sz);
        disks[d].size = disk_sz;
        assert(disks[d].data != NULL);
    }

    uint8_t rt[4096];
    uint8_t ft[4096];
    memset(rt, 0, sizeof(rt));
    memset(ft, 0, sizeof(ft));

    memcpy(rt + 32, fsid, 16);
    put_le64(rt + 48, 0x100000ULL);
    put_le64(rt + 80, 10ULL);
    put_le64(rt + 88, 1ULL);
    put_le32(rt + 96, 1U);
    rt[100] = 0;
    {
        uint32_t rsz = 200U;
        uint32_t roff = nodesz - 101U - rsz;
        btrfs_put_key(rt + 101, 5ULL, 132U, 0ULL);
        put_le32(rt + 101 + 17, roff);
        put_le32(rt + 101 + 21, rsz);
        put_le64(rt + 101 + roff + 168, 256ULL);
        put_le64(rt + 101 + roff + 176, 0x101000ULL);
    }
    put_le32(rt + 0, test_btrfs_crc32c(rt + 32, nodesz - 32U));

    memcpy(ft + 32, fsid, 16);
    put_le64(ft + 48, 0x101000ULL);
    put_le64(ft + 80, 10ULL);
    put_le64(ft + 88, 5ULL);
    put_le32(ft + 96, 4U);
    ft[100] = 0;
    {
        uint32_t cur = nodesz - 101U;
        uint8_t ino_buf[160];
        #define BTRFS_PADD(idx, oid, kt, ko, ptr, len) do { \
            cur -= (uint32_t)(len); \
            memcpy(ft + 101U + cur, (ptr), (len)); \
            uint8_t *itp = ft + 101U + (size_t)(idx) * 25U; \
            btrfs_put_key(itp, (oid), (kt), (ko)); \
            put_le32(itp + 17, cur); \
            put_le32(itp + 21, (uint32_t)(len)); \
        } while (0)

        btrfs_put_inode(ino_buf, S_IFDIR | 0755, 64);
        BTRFS_PADD(0, 256ULL, 1U, 0ULL, ino_buf, 160U);

        uint8_t de[41]; memset(de, 0, sizeof(de));
        btrfs_put_key(de, 257ULL, 1U, 0ULL);
        put_le16(de + 27, 11); de[29] = 1; memcpy(de + 30, "payload.bin", 11);
        BTRFS_PADD(1, 256ULL, 96U, 2ULL, de, sizeof(de));

        btrfs_put_inode(ino_buf, S_IFREG | 0644, payload_len);
        BTRFS_PADD(2, 257ULL, 1U, 0ULL, ino_buf, 160U);

        uint8_t ext[53]; memset(ext, 0, sizeof(ext));
        put_le64(ext + 8, payload_len);
        ext[16] = 0U; ext[20] = 1U;
        put_le64(ext + 21, 0x200000ULL);
        put_le64(ext + 29, payload_len);
        put_le64(ext + 37, 0ULL);
        put_le64(ext + 45, payload_len);
        BTRFS_PADD(3, 257ULL, 108U, 0ULL, ext, sizeof(ext));
        #undef BTRFS_PADD
    }
    put_le32(ft + 0, test_btrfs_crc32c(ft + 32, nodesz - 32U));

    if (meta_profile == (1ULL << 5)) {
        memcpy(disks[0].data + meta_phys, rt, nodesz);
        memcpy(disks[0].data + meta_phys + nodesz, ft, nodesz);
        memcpy(disks[0].data + meta_phys + 0x10000U, rt, nodesz);
        memcpy(disks[0].data + meta_phys + 0x10000U + nodesz, ft, nodesz);
    } else {
        for (uint16_t s = 0; s < meta_nstripes; s++) {
            memcpy(disks[s].data + meta_phys, rt, nodesz);
            memcpy(disks[s].data + meta_phys + nodesz, ft, nodesz);
        }
    }

    if (data_profile == 0ULL || data_profile == (1ULL << 4) ||
        data_profile == (1ULL << 9) || data_profile == (1ULL << 10)) {
        for (uint16_t s = 0; s < data_nstripes; s++) {
            memcpy(disks[s].data + data_phys, payload, payload_len);
        }
    } else if (data_profile == (1ULL << 5)) {
        memcpy(disks[0].data + data_phys, payload, payload_len);
        memcpy(disks[0].data + data_phys + 0x20000U, payload, payload_len);
    } else if (data_profile == (1ULL << 3)) {
        size_t nstripes_total = (payload_len + stripe_len - 1U) / stripe_len;
        for (size_t sn = 0; sn < nstripes_total; sn++) {
            size_t sidx = sn % data_nstripes;
            size_t srow = sn / data_nstripes;
            size_t off = sn * stripe_len;
            size_t clen = (payload_len - off < stripe_len) ? (payload_len - off) : stripe_len;
            memcpy(disks[sidx].data + data_phys + srow * stripe_len, payload + off, clen);
        }
    } else if (data_profile == (1ULL << 6)) {
        size_t sub = data_sub_stripes ? data_sub_stripes : 2U;
        size_t factor = data_nstripes / sub;
        size_t nstripes_total = (payload_len + stripe_len - 1U) / stripe_len;
        for (size_t sn = 0; sn < nstripes_total; sn++) {
            size_t base = (sn % factor) * sub;
            size_t srow = sn / factor;
            size_t off = sn * stripe_len;
            size_t clen = (payload_len - off < stripe_len) ? (payload_len - off) : stripe_len;
            for (size_t m = 0; m < sub; m++) {
                memcpy(disks[base + m].data + data_phys + srow * stripe_len, payload + off, clen);
            }
        }
    } else if (data_profile == (1ULL << 7) || data_profile == (1ULL << 8)) {
        size_t nparity = (data_profile == (1ULL << 8)) ? 2U : 1U;
        size_t nr_data = data_nstripes - nparity;
        size_t full_bytes = nr_data * stripe_len;
        size_t nrows = (payload_len + full_bytes - 1U) / full_bytes;
        for (size_t row = 0; row < nrows; row++) {
            size_t rot = row % data_nstripes;
            uint8_t pblk[4096];
            uint8_t qblk[4096];
            memset(pblk, 0, sizeof(pblk));
            memset(qblk, 0, sizeof(qblk));

            for (size_t si = 0; si < nr_data; si++) {
                size_t d = nr_data - 1U - si;
                uint8_t dblk[4096];
                memset(dblk, 0, sizeof(dblk));
                size_t loff = row * full_bytes + d * stripe_len;
                if (loff < payload_len) {
                    size_t clen = (payload_len - loff < stripe_len) ? (payload_len - loff) : stripe_len;
                    memcpy(dblk, payload + loff, clen);
                }
                size_t sidx = (rot + d) % data_nstripes;
                memcpy(disks[sidx].data + data_phys + row * stripe_len, dblk, stripe_len);
                for (size_t k = 0; k < stripe_len; k++) {
                    pblk[k] ^= dblk[k];
                    qblk[k] = test_gf_mul2(qblk[k]) ^ dblk[k];
                }
            }
            size_t p_sidx = (rot + nr_data) % data_nstripes;
            memcpy(disks[p_sidx].data + data_phys + row * stripe_len, pblk, stripe_len);
            if (nparity == 2U) {
                size_t q_sidx = (rot + nr_data + 1U) % data_nstripes;
                memcpy(disks[q_sidx].data + data_phys + row * stripe_len, qblk, stripe_len);
            }
        }
    }

    for (size_t d = 0; d < ndisks; d++) {
        uint8_t *sb = disks[d].data + 65536U;
        memcpy(sb + 32, fsid, 16);
        put_le64(sb + 48, 65536ULL);
        memcpy(sb + 64, "_BHRfS_M", 8);
        put_le64(sb + 72, 10ULL);
        put_le64(sb + 80, 0x100000ULL);
        put_le64(sb + 112, disk_sz * ndisks);
        put_le64(sb + 120, 65536ULL);
        put_le64(sb + 128, 6ULL);
        put_le64(sb + 136, ndisks);
        put_le32(sb + 144, 4096U);
        put_le32(sb + 148, nodesz);
        put_le16(sb + 196, 0U);
        put_le64(sb + 201, (uint64_t)(d + 1U));
        strcpy((char *)sb + 299, "BTRFS_RAID");

        size_t pos = 0;
        size_t m_item_len = 48U + (size_t)meta_nstripes * 32U;
        btrfs_put_key(sb + 811U + pos, 256ULL, 228U, 0x100000ULL);
        uint8_t *mch = sb + 811U + pos + 17U;
        put_le64(mch + 0, 65536ULL);
        put_le64(mch + 16, stripe_len);
        put_le64(mch + 24, 4ULL | meta_profile);
        put_le16(mch + 44, meta_nstripes);
        put_le16(mch + 46, 1U);
        for (uint16_t s = 0; s < meta_nstripes; s++) {
            uint64_t devid = (meta_profile == (1ULL << 5)) ? 1ULL : (uint64_t)(s + 1U);
            uint64_t off = (meta_profile == (1ULL << 5) && s == 1U) ? (meta_phys + 0x10000ULL) : meta_phys;
            put_le64(mch + 48U + (size_t)s * 32U + 0U, devid);
            put_le64(mch + 48U + (size_t)s * 32U + 8U, off);
        }
        pos += 17U + m_item_len;

        size_t d_item_len = 48U + (size_t)data_nstripes * 32U;
        btrfs_put_key(sb + 811U + pos, 256ULL, 228U, 0x200000ULL);
        uint8_t *dch = sb + 811U + pos + 17U;
        put_le64(dch + 0, 262144ULL);
        put_le64(dch + 16, stripe_len);
        put_le64(dch + 24, 1ULL | data_profile);
        put_le16(dch + 44, data_nstripes);
        put_le16(dch + 46, data_sub_stripes ? data_sub_stripes : 1U);
        for (uint16_t s = 0; s < data_nstripes; s++) {
            uint64_t devid = (data_profile == (1ULL << 5)) ? 1ULL : (uint64_t)(s + 1U);
            uint64_t off = (data_profile == (1ULL << 5) && s == 1U) ? (data_phys + 0x20000ULL) : data_phys;
            put_le64(dch + 48U + (size_t)s * 32U + 0U, devid);
            put_le64(dch + 48U + (size_t)s * 32U + 8U, off);
        }
        pos += 17U + d_item_len;
        put_le32(sb + 160, (uint32_t)pos);

        put_le32(sb + 0, test_btrfs_crc32c(sb + 32, 4096U - 32U));
    }
}

static void btrfs_verify_pool_payload(
    const legacyfs_device_io_t *devs,
    size_t ndevs,
    const uint8_t *expected,
    size_t expected_len
) {
    legacyfs_t *fs = NULL;
    assert(legacyfs_open_multi_io(devs, ndevs, LEGACYFS_KIND_UNKNOWN, &fs) == 0);
    assert(legacyfs_get_kind(fs) == LEGACYFS_KIND_BTRFS);
    uint64_t ino = 0;
    assert(legacyfs_lookup_path(fs, "/payload.bin", &ino) == 0);
    uint8_t *rbuf = (uint8_t *)malloc(expected_len);
    assert(rbuf != NULL);
    size_t got = 0;
    assert(legacyfs_read(fs, ino, 0, expected_len, rbuf, &got) == 0);
    assert(got == expected_len);
    assert(memcmp(rbuf, expected, expected_len) == 0);
    free(rbuf);
    legacyfs_close(fs);
}

/* 23. Multi-device Btrfs pools: DUP failover, RAID0, RAID1, RAID1C3, RAID1C4, RAID10, RAID5, RAID6 (healthy + degraded) */
static void test_btrfs_multidevice_raid(void) {
    assert(test_btrfs_crc32c((const uint8_t *)"123456789", 9U) == 0xE3069283U);

    const size_t plen = 48U * 1024U;
    uint8_t *payload = (uint8_t *)malloc(plen);
    assert(payload != NULL);
    for (size_t i = 0; i < plen; i++) {
        payload[i] = (uint8_t)((i * 131U + (i >> 8) * 17U + 0x5AU) & 0xFFU);
    }

    /* 1. DUP metadata checksum failover */
    {
        mem_img_t disks[4];
        btrfs_build_pool(disks, 1U, (1ULL << 5), 2U, (1ULL << 5), 2U, 1U, payload, plen);
        disks[0].data[0x20000U + 120U] ^= 0xFFU;
        disks[0].data[0x21000U + 120U] ^= 0xFFU;
        legacyfs_device_io_t d0 = { mem_read_cb, &disks[0], disks[0].size };
        btrfs_verify_pool_payload(&d0, 1U, payload, plen);
        free(disks[0].data);
    }

    /* 2. RAID0 (4 disks, healthy + missing disk fails cleanly with -EIO) */
    {
        mem_img_t disks[4];
        btrfs_build_pool(disks, 4U, (1ULL << 10), 4U, (1ULL << 3), 4U, 1U, payload, plen);
        legacyfs_device_io_t all4[4] = {
            { mem_read_cb, &disks[0], disks[0].size },
            { mem_read_cb, &disks[1], disks[1].size },
            { mem_read_cb, &disks[2], disks[2].size },
            { mem_read_cb, &disks[3], disks[3].size }
        };
        btrfs_verify_pool_payload(all4, 4U, payload, plen);

        legacyfs_device_io_t miss[3] = { all4[0], all4[1], all4[3] };
        legacyfs_t *fs = NULL;
        assert(legacyfs_open_multi_io(miss, 3U, LEGACYFS_KIND_BTRFS, &fs) == 0);
        uint64_t ino = 0;
        assert(legacyfs_lookup_path(fs, "/payload.bin", &ino) == 0);
        uint8_t *tmp = (uint8_t *)malloc(plen);
        size_t got = 0;
        assert(legacyfs_read(fs, ino, 0, plen, tmp, &got) == -EIO);
        free(tmp);
        legacyfs_close(fs);
        for (size_t i = 0; i < 4U; i++) free(disks[i].data);
    }

    /* 3. RAID1 (2 disks: healthy, degraded disk 0 or 1 missing, zeroed disk 0, corrupt metadata failover, generation select) */
    {
        mem_img_t disks[4];
        btrfs_build_pool(disks, 2U, (1ULL << 4), 2U, (1ULL << 4), 2U, 1U, payload, plen);
        legacyfs_device_io_t d2[2] = {
            { mem_read_cb, &disks[0], disks[0].size },
            { mem_read_cb, &disks[1], disks[1].size }
        };
        btrfs_verify_pool_payload(d2, 2U, payload, plen);
        btrfs_verify_pool_payload(&d2[0], 1U, payload, plen);
        btrfs_verify_pool_payload(&d2[1], 1U, payload, plen);

        /* Corrupt metadata CRC32C on disk 0 -> fails over to disk 1 */
        disks[0].data[0x20000U + 128U] ^= 0xAAU;
        btrfs_verify_pool_payload(d2, 2U, payload, plen);

        /* Bump generation + label on disk 1 -> must select disk 1 as primary superblock */
        uint8_t *sb1 = disks[1].data + 65536U;
        put_le64(sb1 + 72, 25ULL);
        strcpy((char *)sb1 + 299, "GEN25_WIN");
        put_le32(sb1 + 0, test_btrfs_crc32c(sb1 + 32, 4096U - 32U));
        {
            legacyfs_t *fs = NULL;
            assert(legacyfs_open_multi_io(d2, 2U, LEGACYFS_KIND_UNKNOWN, &fs) == 0);
            assert(strcmp(legacyfs_get_info(fs)->label, "GEN25_WIN") == 0);
            legacyfs_close(fs);
        }

        /* Zeroed disk 0 passed in slot 0 -> auto-probes disk 1 and mounts cleanly */
        mem_img_t zero = { (uint8_t *)calloc(1, disks[0].size), disks[0].size };
        legacyfs_device_io_t with_zero[2] = {
            { mem_read_cb, &zero, zero.size },
            { mem_read_cb, &disks[1], disks[1].size }
        };
        btrfs_verify_pool_payload(with_zero, 2U, payload, plen);
        free(zero.data);

        for (size_t i = 0; i < 2U; i++) free(disks[i].data);
    }

    /* 4. RAID1C3 (3 disks, degraded 2 missing) and RAID1C4 (4 disks, degraded 3 missing) */
    {
        mem_img_t disks[4];
        btrfs_build_pool(disks, 3U, (1ULL << 9), 3U, (1ULL << 9), 3U, 1U, payload, plen);
        legacyfs_device_io_t only2 = { mem_read_cb, &disks[2], disks[2].size };
        btrfs_verify_pool_payload(&only2, 1U, payload, plen);
        for (size_t i = 0; i < 3U; i++) free(disks[i].data);

        btrfs_build_pool(disks, 4U, (1ULL << 10), 4U, (1ULL << 10), 4U, 1U, payload, plen);
        legacyfs_device_io_t only3 = { mem_read_cb, &disks[3], disks[3].size };
        btrfs_verify_pool_payload(&only3, 1U, payload, plen);
        for (size_t i = 0; i < 4U; i++) free(disks[i].data);
    }

    /* 5. RAID10 (4 disks, sub_stripes=2: healthy + degraded missing 1 from each mirror pair) */
    {
        mem_img_t disks[4];
        btrfs_build_pool(disks, 4U, (1ULL << 10), 4U, (1ULL << 6), 4U, 2U, payload, plen);
        legacyfs_device_io_t all4[4] = {
            { mem_read_cb, &disks[0], disks[0].size },
            { mem_read_cb, &disks[1], disks[1].size },
            { mem_read_cb, &disks[2], disks[2].size },
            { mem_read_cb, &disks[3], disks[3].size }
        };
        btrfs_verify_pool_payload(all4, 4U, payload, plen);
        legacyfs_device_io_t deg10[2] = { all4[1], all4[2] };
        btrfs_verify_pool_payload(deg10, 2U, payload, plen);
        for (size_t i = 0; i < 4U; i++) free(disks[i].data);
    }

    /* 6. RAID5 (4 disks = 3 data + rotating P across 4 rows: healthy + every 1-disk failure + 2-disk failure = -EIO) */
    {
        mem_img_t disks[4];
        btrfs_build_pool(disks, 4U, (1ULL << 10), 4U, (1ULL << 7), 4U, 1U, payload, plen);
        legacyfs_device_io_t all4[4] = {
            { mem_read_cb, &disks[0], disks[0].size },
            { mem_read_cb, &disks[1], disks[1].size },
            { mem_read_cb, &disks[2], disks[2].size },
            { mem_read_cb, &disks[3], disks[3].size }
        };
        btrfs_verify_pool_payload(all4, 4U, payload, plen);
        for (size_t drop = 0; drop < 4U; drop++) {
            legacyfs_device_io_t deg[3];
            size_t n = 0;
            for (size_t i = 0; i < 4U; i++) {
                if (i != drop) deg[n++] = all4[i];
            }
            btrfs_verify_pool_payload(deg, 3U, payload, plen);
        }
        legacyfs_device_io_t fail2[2] = { all4[0], all4[1] };
        legacyfs_t *fs = NULL;
        assert(legacyfs_open_multi_io(fail2, 2U, LEGACYFS_KIND_BTRFS, &fs) == 0);
        uint64_t ino = 0;
        assert(legacyfs_lookup_path(fs, "/payload.bin", &ino) == 0);
        uint8_t *tmp = (uint8_t *)malloc(plen);
        size_t got = 0;
        assert(legacyfs_read(fs, ino, 0, plen, tmp, &got) == -EIO);
        free(tmp);
        legacyfs_close(fs);
        for (size_t i = 0; i < 4U; i++) free(disks[i].data);
    }

    /* 7. RAID6 (4 disks = 2 data + rotating P + Q across 6 full-stripe rows:
     *    healthy + all 4 single-disk failures + ALL 6 two-disk failures (P-only, Q-only, P+Q 2-data GF(2^8)) + 3-missing -EIO) */
    {
        mem_img_t disks[4];
        btrfs_build_pool(disks, 4U, (1ULL << 10), 4U, (1ULL << 8), 4U, 1U, payload, plen);
        legacyfs_device_io_t all4[4] = {
            { mem_read_cb, &disks[0], disks[0].size },
            { mem_read_cb, &disks[1], disks[1].size },
            { mem_read_cb, &disks[2], disks[2].size },
            { mem_read_cb, &disks[3], disks[3].size }
        };
        btrfs_verify_pool_payload(all4, 4U, payload, plen);

        for (size_t drop = 0; drop < 4U; drop++) {
            legacyfs_device_io_t deg[3];
            size_t n = 0;
            for (size_t i = 0; i < 4U; i++) {
                if (i != drop) deg[n++] = all4[i];
            }
            btrfs_verify_pool_payload(deg, 3U, payload, plen);
        }

        for (size_t d1 = 0; d1 < 4U; d1++) {
            for (size_t d2 = d1 + 1U; d2 < 4U; d2++) {
                legacyfs_device_io_t deg[2];
                size_t n = 0;
                for (size_t i = 0; i < 4U; i++) {
                    if (i != d1 && i != d2) deg[n++] = all4[i];
                }
                btrfs_verify_pool_payload(deg, 2U, payload, plen);
            }
        }

        legacyfs_t *fs = NULL;
        assert(legacyfs_open_multi_io(&all4[0], 1U, LEGACYFS_KIND_BTRFS, &fs) == 0);
        uint64_t ino = 0;
        assert(legacyfs_lookup_path(fs, "/payload.bin", &ino) == 0);
        uint8_t *tmp = (uint8_t *)malloc(plen);
        size_t got = 0;
        assert(legacyfs_read(fs, ino, 0, plen, tmp, &got) == -EIO);
        free(tmp);
        legacyfs_close(fs);
        for (size_t i = 0; i < 4U; i++) free(disks[i].data);
    }

    free(payload);
}

typedef struct {
    const uint8_t *low_data;
    size_t low_size;
    uint8_t backup_sb[4096];
    uint64_t total_size;
    uint64_t target_off;
    size_t target_reads;
} btrfs_backup_io_t;

static int btrfs_backup_read_cb(void *ctx, uint64_t offset, size_t length, void *buffer) {
    btrfs_backup_io_t *io = (btrfs_backup_io_t *)ctx;
    if (offset > io->total_size || io->total_size - offset < (uint64_t)length) return EIO;
    if (io->target_off != 0 && offset == io->target_off) {
        io->target_reads++;
    }
    memset(buffer, 0, length);
    if (offset < io->low_size) {
        size_t avail = io->low_size - (size_t)offset;
        if (avail > length) avail = length;
        memcpy(buffer, io->low_data + offset, avail);
    }
    const uint64_t bsb_off = 67108864ULL;
    if (offset + length > bsb_off && offset < bsb_off + sizeof(io->backup_sb)) {
        uint64_t ov0 = (offset > bsb_off) ? offset : bsb_off;
        uint64_t ov1 = (offset + length < bsb_off + sizeof(io->backup_sb))
                     ? (offset + length) : (bsb_off + sizeof(io->backup_sb));
        memcpy((uint8_t *)buffer + (ov0 - offset), io->backup_sb + (ov0 - bsb_off), (size_t)(ov1 - ov0));
    }
    return 0;
}

typedef struct {
    const uint8_t *data;
    size_t size;
    uint64_t frag_off;
    size_t frag_reads;
    uint64_t meta_off;
    size_t meta_reads;
} sqfs_counted_io_t;

static int sqfs_counted_read_cb(void *ctx, uint64_t offset, size_t length, void *buffer) {
    sqfs_counted_io_t *io = (sqfs_counted_io_t *)ctx;
    if (offset > io->size || io->size - (size_t)offset < length) return EIO;
    if (offset == io->frag_off) io->frag_reads++;
    if (offset == io->meta_off) io->meta_reads++;
    memcpy(buffer, io->data + offset, length);
    return 0;
}

/* 24. v0.7.1 fixes: Btrfs 64 MiB backup superblock probe/mount, compressed extent cache, SquashFS Zstd meta+fragment cache */
static void test_v071_fixes(void) {
    assert(strcmp(LEGACYFS_VERSION, "0.7.1") == 0);

    /* A. Btrfs 64 MiB backup superblock probe + mount (primary 64 KiB wiped) + compressed extent cache */
    {
        const size_t low_sz = 256U * 1024U;
        uint8_t *low = (uint8_t *)calloc(1, low_sz);
        assert(low != NULL);
        const uint32_t nodesz = 4096U;

        btrfs_backup_io_t bio;
        memset(&bio, 0, sizeof(bio));
        bio.low_data = low;
        bio.low_size = low_sz;
        bio.total_size = 72ULL * 1024ULL * 1024ULL;
        bio.target_off = 139264ULL; /* physical offset of Zstd extent */

        uint8_t *sb = bio.backup_sb;
        memcpy(sb + 64, "_BHRfS_M", 8);
        put_le64(sb + 72, 99ULL); /* generation */
        put_le64(sb + 80, 0x100000ULL);
        put_le64(sb + 112, bio.total_size);
        put_le64(sb + 120, 65536ULL);
        put_le64(sb + 128, 256ULL);
        put_le32(sb + 144, 4096U);
        put_le32(sb + 148, nodesz);
        put_le64(sb + 201, 1ULL);
        strcpy((char *)sb + 299, "BTRFS_BACKUP64M");

        put_le32(sb + 160, 97U);
        btrfs_put_key(sb + 811, 256ULL, 228U, 0x100000ULL);
        uint8_t *ch0 = sb + 811 + 17;
        put_le64(ch0 + 0, 65536ULL);
        put_le64(ch0 + 24, 1ULL);
        put_le16(ch0 + 44, 1U);
        put_le64(ch0 + 48 + 0, 1ULL);
        put_le64(ch0 + 48 + 8, 131072ULL);
        put_le32(sb + 0, test_btrfs_crc32c(sb + 32, 4096U - 32U));

        /* ROOT_TREE at 0x100000 -> phys 131072 */
        uint8_t *rt = low + 131072U;
        put_le64(rt + 48, 0x100000ULL);
        put_le32(rt + 96, 1U);
        uint32_t ritem_sz = 200U;
        uint32_t ritem_off = nodesz - 101U - ritem_sz;
        btrfs_put_key(rt + 101, 5ULL, 132U, 0ULL);
        put_le32(rt + 101 + 17, ritem_off);
        put_le32(rt + 101 + 21, ritem_sz);
        put_le64(rt + 101 + ritem_off + 176, 0x101000ULL);
        put_le32(rt + 0, test_btrfs_crc32c(rt + 32, nodesz - 32U));

        /* Zstd data extent at 0x102000 -> phys 139264 */
        memcpy(low + 139264U, k_shared_zstd_vec, sizeof(k_shared_zstd_vec));

        /* FS_TREE at 0x101000 -> phys 135168 (includes DIR_ITEM with real Linux btrfs_name_hash and subdir INODE_REF) */
        uint8_t *ft = low + 135168U;
        put_le64(ft + 48, 0x101000ULL);
        put_le32(ft + 96, 9U);
        uint32_t cur = nodesz - 101U;
        uint8_t ino_buf[160];
        btrfs_put_inode(ino_buf, S_IFDIR | 0755, 64);
        cur -= 160U; memcpy(ft + 101U + cur, ino_buf, 160U);
        btrfs_put_key(ft + 101U + 0U * 25U, 256ULL, 1U, 0ULL);
        put_le32(ft + 101U + 0U * 25U + 17U, cur); put_le32(ft + 101U + 0U * 25U + 21U, 160U);

        /* Linux btrfs_name_hash("zstd.txt") = crc32c_le(~1, "zstd.txt", 8) without final XOR */
        uint32_t z_hash = 0xFFFFFFFEU;
        for (size_t hi = 0; hi < 8U; hi++) {
            z_hash ^= (uint8_t)"zstd.txt"[hi];
            for (int hb = 0; hb < 8; hb++) z_hash = (z_hash >> 1) ^ ((z_hash & 1U) ? 0x82F63B78U : 0U);
        }
        uint8_t de[64]; memset(de, 0, sizeof(de));
        btrfs_put_key(de, 257ULL, 1U, 0ULL);
        put_le16(de + 27, 8U); de[29] = 1U; memcpy(de + 30, "zstd.txt", 8U);
        cur -= 38U; memcpy(ft + 101U + cur, de, 38U);
        btrfs_put_key(ft + 101U + 1U * 25U, 256ULL, 84U, (uint64_t)z_hash);
        put_le32(ft + 101U + 1U * 25U + 17U, cur); put_le32(ft + 101U + 1U * 25U + 21U, 38U);

        cur -= 38U; memcpy(ft + 101U + cur, de, 38U);
        btrfs_put_key(ft + 101U + 2U * 25U, 256ULL, 96U, 2ULL);
        put_le32(ft + 101U + 2U * 25U + 17U, cur); put_le32(ft + 101U + 2U * 25U + 21U, 38U);

        uint8_t de_sub[64]; memset(de_sub, 0, sizeof(de_sub));
        btrfs_put_key(de_sub, 258ULL, 1U, 0ULL);
        put_le16(de_sub + 27, 3U); de_sub[29] = 2U; memcpy(de_sub + 30, "sub", 3U);
        cur -= 33U; memcpy(ft + 101U + cur, de_sub, 33U);
        btrfs_put_key(ft + 101U + 3U * 25U, 256ULL, 96U, 3ULL);
        put_le32(ft + 101U + 3U * 25U + 17U, cur); put_le32(ft + 101U + 3U * 25U + 21U, 33U);

        size_t zlen = strlen(k_shared_zstd_msg);
        btrfs_put_inode(ino_buf, S_IFREG | 0644, zlen);
        cur -= 160U; memcpy(ft + 101U + cur, ino_buf, 160U);
        btrfs_put_key(ft + 101U + 4U * 25U, 257ULL, 1U, 0ULL);
        put_le32(ft + 101U + 4U * 25U + 17U, cur); put_le32(ft + 101U + 4U * 25U + 21U, 160U);

        uint8_t ext[53]; memset(ext, 0, sizeof(ext));
        put_le64(ext + 8, zlen); ext[16] = 3U; ext[20] = 1U;
        put_le64(ext + 21, 0x102000ULL);
        put_le64(ext + 29, sizeof(k_shared_zstd_vec));
        put_le64(ext + 45, zlen);
        cur -= 53U; memcpy(ft + 101U + cur, ext, 53U);
        btrfs_put_key(ft + 101U + 5U * 25U, 257ULL, 108U, 0ULL);
        put_le32(ft + 101U + 5U * 25U + 17U, cur); put_le32(ft + 101U + 5U * 25U + 21U, 53U);

        /* Subdir 258 -> nested dir 259 whose INODE_REF points back to 258 */
        btrfs_put_inode(ino_buf, S_IFDIR | 0755, 64);
        cur -= 160U; memcpy(ft + 101U + cur, ino_buf, 160U);
        btrfs_put_key(ft + 101U + 6U * 25U, 258ULL, 1U, 0ULL);
        put_le32(ft + 101U + 6U * 25U + 17U, cur); put_le32(ft + 101U + 6U * 25U + 21U, 160U);

        btrfs_put_inode(ino_buf, S_IFDIR | 0755, 64);
        cur -= 160U; memcpy(ft + 101U + cur, ino_buf, 160U);
        btrfs_put_key(ft + 101U + 7U * 25U, 259ULL, 1U, 0ULL);
        put_le32(ft + 101U + 7U * 25U + 17U, cur); put_le32(ft + 101U + 7U * 25U + 21U, 160U);

        uint8_t iref[16]; memset(iref, 0, sizeof(iref));
        put_le64(iref + 0, 2ULL); put_le16(iref + 8, 4U); memcpy(iref + 10, "nest", 4U);
        cur -= 14U; memcpy(ft + 101U + cur, iref, 14U);
        btrfs_put_key(ft + 101U + 8U * 25U, 259ULL, 12U, 258ULL);
        put_le32(ft + 101U + 8U * 25U + 17U, cur); put_le32(ft + 101U + 8U * 25U + 21U, 14U);
        put_le32(ft + 0, test_btrfs_crc32c(ft + 32, nodesz - 32U));

        legacyfs_probe_info_t pinfo;
        assert(legacyfs_probe_io(btrfs_backup_read_cb, &bio, bio.total_size, &pinfo) == 0);
        assert(pinfo.kind == LEGACYFS_KIND_BTRFS);
        assert(strcmp(pinfo.label, "BTRFS_BACKUP64M") == 0);

        legacyfs_t *fs = NULL;
        assert(legacyfs_open_io(btrfs_backup_read_cb, &bio, bio.total_size, LEGACYFS_KIND_UNKNOWN, &fs) == 0);
        uint64_t ino = 0, parent_of_259 = 0;
        assert(legacyfs_lookup_path(fs, "/zstd.txt", &ino) == 0);
        assert(legacyfs_lookup(fs, 256ULL, "missing.txt", &ino) == -ENOENT);
        assert(legacyfs_lookup(fs, 259ULL, "..", &parent_of_259) == 0 && parent_of_259 == 258ULL);

        /* Reset counter after ZFS uberblock ring probe scans (128..256 KiB); verify compressed extent fetched ONCE */
        bio.target_reads = 0U;
        char reassembled[4096];
        assert(zlen < sizeof(reassembled));
        size_t pos = 0;
        while (pos < zlen) {
            size_t got = 0;
            size_t want = (zlen - pos < 8U) ? (zlen - pos) : 8U;
            assert(legacyfs_read(fs, ino, pos, want, reassembled + pos, &got) == 0 && got > 0U);
            pos += got;
        }
        assert(pos == zlen && memcmp(reassembled, k_shared_zstd_msg, zlen) == 0);
        assert(bio.target_reads == 1U);
        assert(legacyfs_readlink(fs, ino, NULL, 16U, NULL) == -EINVAL);
        char lbuf[8];
        assert(legacyfs_readlink(fs, ino, lbuf, 0U, NULL) == -EINVAL);

        legacyfs_close(fs);
        free(low);
    }

    /* B. SquashFS 4.0 Zstd (comp=6) + 4-slot metadata cache + 1-slot fragment cache + readlink 0-size guard */
    {
        uint8_t *raw_img = (uint8_t *)calloc(1, 16384);
        assert(raw_img != NULL);

        /* Place Zstd-compressed fragment block at offset 256 containing k_shared_zstd_msg */
        const uint64_t frag_blk_pos = 256ULL;
        memcpy(raw_img + frag_blk_pos, k_shared_zstd_vec, sizeof(k_shared_zstd_vec));
        size_t zlen = strlen(k_shared_zstd_msg);
        assert(zlen >= 30U);

        /* Uncompressed metadata blocks (bit 15 = 0x8000 set) to isolate Zstd fragment + meta caching */
        uint8_t itab_raw[256]; memset(itab_raw, 0, sizeof(itab_raw));
        /* Root BASIC_DIR at inner 0: 3 children ("a.txt", "b.txt", "s.lnk") */
        /* dir_header(12) + (8+5) + (8+5) + (8+5) = 12 + 39 = 51 -> raw_size = 54 */
        put_le16(itab_raw + 0, 1U); put_le16(itab_raw + 2, 0755U);
        put_le32(itab_raw + 16, 0U); put_le32(itab_raw + 20, 2U);
        put_le16(itab_raw + 24, 54U); put_le16(itab_raw + 26, 0U);

        /* BASIC_FILE "a.txt" at inner 32: frag_idx=0, frag_off=0, size=10 */
        put_le16(itab_raw + 32, 2U); put_le16(itab_raw + 34, 0644U);
        put_le32(itab_raw + 32 + 20, 0U); put_le32(itab_raw + 32 + 24, 0U); put_le32(itab_raw + 32 + 28, 10U);

        /* BASIC_FILE "b.txt" at inner 64: frag_idx=0, frag_off=10, size=15 */
        put_le16(itab_raw + 64, 2U); put_le16(itab_raw + 66, 0644U);
        put_le32(itab_raw + 64 + 20, 0U); put_le32(itab_raw + 64 + 24, 10U); put_le32(itab_raw + 64 + 28, 15U);

        /* BASIC_SYMLINK "s.lnk" at inner 96 -> "a.txt" */
        put_le16(itab_raw + 96, 3U); put_le16(itab_raw + 98, 0777U);
        put_le32(itab_raw + 96 + 16, 1U); put_le32(itab_raw + 96 + 20, 5U);
        memcpy(itab_raw + 96 + 24, "a.txt", 5U);

        uint8_t dtab_raw[64]; memset(dtab_raw, 0, sizeof(dtab_raw));
        put_le32(dtab_raw + 0, 2U); /* 3 entries */
        put_le16(dtab_raw + 12 + 0, 32U); put_le16(dtab_raw + 12 + 4, 2U); put_le16(dtab_raw + 12 + 6, 4U);
        memcpy(dtab_raw + 12 + 8, "a.txt", 5U);
        put_le16(dtab_raw + 25 + 0, 64U); put_le16(dtab_raw + 25 + 4, 2U); put_le16(dtab_raw + 25 + 6, 4U);
        memcpy(dtab_raw + 25 + 8, "b.txt", 5U);
        put_le16(dtab_raw + 38 + 0, 96U); put_le16(dtab_raw + 38 + 4, 3U); put_le16(dtab_raw + 38 + 6, 4U);
        memcpy(dtab_raw + 38 + 8, "s.lnk", 5U);

        const uint64_t itab_pos = 2048ULL;
        put_le16(raw_img + itab_pos, 0x8000U | 136U);
        memcpy(raw_img + itab_pos + 2U, itab_raw, 136U);

        const uint64_t dtab_pos = 4096ULL;
        put_le16(raw_img + dtab_pos, 0x8000U | 51U);
        memcpy(raw_img + dtab_pos + 2U, dtab_raw, 51U);

        const uint64_t fmeta_pos = 6144ULL;
        uint8_t fentry[16]; memset(fentry, 0, sizeof(fentry));
        put_le64(fentry + 0, frag_blk_pos);
        put_le32(fentry + 8, (uint32_t)sizeof(k_shared_zstd_vec)); /* bit 24 = 0 -> Zstd compressed! */
        put_le16(raw_img + fmeta_pos, 0x8000U | 16U);
        memcpy(raw_img + fmeta_pos + 2U, fentry, 16U);

        const uint64_t ftab_pos = 8192ULL;
        put_le64(raw_img + ftab_pos, fmeta_pos);

        put_le32(raw_img + 0, 0x73717368U);
        put_le32(raw_img + 4, 4U);
        put_le32(raw_img + 12, 4096U);
        put_le32(raw_img + 16, 1U); /* frag_count = 1 */
        put_le16(raw_img + 20, 6U); /* SQFS_COMP_ZSTD */
        put_le16(raw_img + 28, 4U);
        put_le64(raw_img + 32, 0ULL);
        put_le64(raw_img + 40, 9000ULL);
        put_le64(raw_img + 48, UINT64_MAX);
        put_le64(raw_img + 64, itab_pos);
        put_le64(raw_img + 72, dtab_pos);
        put_le64(raw_img + 80, ftab_pos);

        sqfs_counted_io_t sio = { raw_img, 16384U, frag_blk_pos, 0U, itab_pos, 0U };
        legacyfs_t *fs = NULL;
        assert(legacyfs_open_io(sqfs_counted_read_cb, &sio, sio.size, LEGACYFS_KIND_SQUASHFS, &fs) == 0);

        uint64_t ino_a = 0, ino_b = 0, ino_s = 0;
        assert(legacyfs_lookup_path(fs, "/a.txt", &ino_a) == 0);
        assert(legacyfs_lookup_path(fs, "/b.txt", &ino_b) == 0);
        assert(legacyfs_lookup_path(fs, "/s.lnk", &ino_s) == 0);

        char out_a[32], out_b[32];
        size_t got = 0;
        assert(legacyfs_read(fs, ino_a, 0, sizeof(out_a), out_a, &got) == 0 && got == 10U);
        assert(memcmp(out_a, k_shared_zstd_msg, 10U) == 0);
        assert(legacyfs_read(fs, ino_b, 0, sizeof(out_b), out_b, &got) == 0 && got == 15U);
        assert(memcmp(out_b, k_shared_zstd_msg + 10U, 15U) == 0);

        /* Both files share fragment 0 and the same inode metadata block -> each fetched ONCE */
        assert(sio.frag_reads == 1U);
        assert(sio.meta_reads == 1U);

        assert(legacyfs_readlink(fs, ino_s, NULL, 16U, NULL) == -EINVAL);
        assert(legacyfs_readlink(fs, ino_s, out_a, 0U, NULL) == -EINVAL);
        assert(legacyfs_readlink(fs, ino_s, out_a, sizeof(out_a), &got) == 0 && got == 5U && strcmp(out_a, "a.txt") == 0);

        legacyfs_close(fs);
        free(raw_img);
    }
}

int main(void) {
    printf("[legacyfs] Testing ReiserFS v3.6 (S+tree, tail-packed + indirect + symlink)...\n");
    test_reiserfs_v36();
    printf("[legacyfs] Testing Minix v3...\n");
    test_minix_v3();
    printf("[legacyfs] Testing System V...\n");
    test_sysv();
    printf("[legacyfs] Testing CramFS (zlib)...\n");
    test_cramfs();
    printf("[legacyfs] Testing ROMFS (with hardlinks)...\n");
    test_romfs();
    printf("[legacyfs] Testing SquashFS 4.0 (zlib)...\n");
    test_squashfs_v4();
    printf("[legacyfs] Testing EROFS (inline tail-packing)...\n");
    test_erofs();
    printf("[legacyfs] Testing ISO9660 + Rock Ridge...\n");
    test_iso9660_rock_ridge();
    printf("[legacyfs] Testing BSD UFS2...\n");
    test_ufs2();
    printf("[legacyfs] Testing IBM JFS...\n");
    test_jfs();
    printf("[legacyfs] Testing XFS v5...\n");
    test_xfs();
    printf("[legacyfs] Testing Btrfs (zlib + chunk map)...\n");
    test_btrfs();
    printf("[legacyfs] Testing Btrfs backup root generation recovery...\n");
    test_btrfs_backup_root_recovery();
    printf("[legacyfs] Testing UDF (CS0 UTF-16BE + PathComponent)...\n");
    test_udf();
    printf("[legacyfs] Testing extraction symlink/directory traversal hardening...\n");
    test_extract_symlink_escape_rejected();
    printf("[legacyfs] Testing F2FS (checkpoint + NAT journal + extra_attr + inline + indirect)...\n");
    test_f2fs();
    printf("[legacyfs] Testing OpenZFS (vdev XDR + uberblock + Fletcher-4 + LZ4 + MOS/ZPL/SA)...\n");
    test_zfs();
    printf("[legacyfs] Testing Bcachefs (clean roots, multi-level btree, inode_v2/v3, inline + LZ4 extent)...\n");
    test_bcachefs();
    printf("[legacyfs] Testing Bcachefs spec fixes (packed bkeys, whiteouts, crc64/128, end-keyed pruning, missing dev)...\n");
    test_bcachefs_spec_fixes();
    printf("[legacyfs] Testing multi-vdev OpenZFS (2-disk stripe, 3-disk RAID-Z1 degraded/corrupt, 4-disk RAID-Z2 2-disk P+Q)...\n");
    test_zfs_multivdev();
    printf("[legacyfs] Testing Zstandard (RFC 8878 direct + OpenZFS comp=16 + Bcachefs BCH_COMP_ZSTD)...\n");
    test_zstd_decompression();
    printf("[legacyfs] Testing Bcachefs multi-bset extent merge & Linux crc64/crc128 layouts...\n");
    test_bcachefs_multibset_merge();
    printf("[legacyfs] Testing OpenZFS v0.6.1 fixes (112B embedded BP, blk_birth, gang DVA1/2 + cksum, indirect holes)...\n");
    test_zfs_v061_fixes();
    printf("[legacyfs] Testing Btrfs v0.6.1 fixes (Zstd comp=3, extent seek, RAID0 missing stripe, error propagation)...\n");
    test_btrfs_v061_fixes();
    printf("[legacyfs] Testing Btrfs multi-device pools (DUP, RAID0, RAID1/1C3/1C4, RAID10, RAID5, RAID6 degraded P+Q)...\n");
    test_btrfs_multidevice_raid();
    printf("[legacyfs] Testing v0.7.1 fixes (Btrfs 64 MiB backup superblock, compressed extent cache, SquashFS Zstd meta+frag cache)...\n");
    test_v071_fixes();
    printf("[legacyfs] Testing all remaining filesystem and container probes...\n");
    test_tier2_probes_and_fuzz_bounds();
    printf("[legacyfs] All 41 filesystem and container tests passed.\n");
    return 0;
}
