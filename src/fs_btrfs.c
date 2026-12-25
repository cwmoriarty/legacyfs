#include "internal.h"
#include <stdio.h>
#include <zlib.h>

/*
 * Read-only Btrfs driver for legacyfs.
 * Supports single-device and multi-device pools, all chunk profiles
 * (SINGLE, DUP, RAID0, RAID1, RAID1C3, RAID1C4, RAID10, RAID5, RAID6)
 * with degraded RAID5/RAID6 reconstruction (P XOR + Q GF(2^8) Reed-Solomon),
 * CRC32C / xxHash64 metadata verification and mirror failover,
 * sys_chunk_array + CHUNK_TREE logical-to-physical mappings,
 * ROOT_TREE -> FS_TREE lookup, backup root recovery, multi-level B-trees,
 * INODE_ITEM, DIR_INDEX / DIR_ITEM, inline + regular extents, symlinks,
 * and transparent zlib / Zstd decompression.
 */

#define BTRFS_SUPER_OFFSET          65536ULL
#define BTRFS_SUPER_BACKUP1_OFFSET  67108864ULL
#define BTRFS_HEADER_SIZE           101U
#define BTRFS_DEFAULT_STRIPE_LEN    65536ULL

#define BTRFS_INODE_ITEM_KEY        1U
#define BTRFS_INODE_REF_KEY         12U
#define BTRFS_DIR_ITEM_KEY          84U
#define BTRFS_DIR_INDEX_KEY         96U
#define BTRFS_EXTENT_DATA_KEY       108U
#define BTRFS_ROOT_ITEM_KEY         132U
#define BTRFS_CHUNK_ITEM_KEY        228U

#define BTRFS_FS_TREE_OBJECTID      5ULL
#define BTRFS_FIRST_FREE_OBJECTID   256ULL
#define BTRFS_BACKUP_SCAN_MAX_BYTES (64ULL * 1024ULL * 1024ULL)
#define BTRFS_BACKUP_MAX_CANDIDATES 256U
#define BTRFS_NODE_CACHE_SLOTS      64U
#define BTRFS_MAX_DEVICES           256U
#define BTRFS_MAX_STRIPES           256U

#define BTRFS_CSUM_TYPE_CRC32C      0U
#define BTRFS_CSUM_TYPE_XXHASH64    1U

#define BTRFS_INCOMPAT_METADATA_UUID (1ULL << 10)

#define BTRFS_COMPRESS_NONE         0U
#define BTRFS_COMPRESS_ZLIB         1U
#define BTRFS_COMPRESS_LZO          2U
#define BTRFS_COMPRESS_ZSTD         3U

#define BTRFS_BG_RAID0              (1ULL << 3)
#define BTRFS_BG_RAID1              (1ULL << 4)
#define BTRFS_BG_DUP                (1ULL << 5)
#define BTRFS_BG_RAID10             (1ULL << 6)
#define BTRFS_BG_RAID5              (1ULL << 7)
#define BTRFS_BG_RAID6              (1ULL << 8)
#define BTRFS_BG_RAID1C3            (1ULL << 9)
#define BTRFS_BG_RAID1C4            (1ULL << 10)
#define BTRFS_BG_PROFILE_MASK       0x7F8ULL

/* Castagnoli CRC32C table (poly 0x82F63B78 reflected, iSCSI / Btrfs default) */
static const uint32_t k_btrfs_crc32c_tbl[256] = {
    0x00000000U, 0xf26b8303U, 0xe13b70f7U, 0x1350f3f4U, 0xc79a971fU, 0x35f1141cU, 0x26a1e7e8U, 0xd4ca64ebU,
    0x8ad958cfU, 0x78b2dbccU, 0x6be22838U, 0x9989ab3bU, 0x4d43cfd0U, 0xbf284cd3U, 0xac78bf27U, 0x5e133c24U,
    0x105ec76fU, 0xe235446cU, 0xf165b798U, 0x030e349bU, 0xd7c45070U, 0x25afd373U, 0x36ff2087U, 0xc494a384U,
    0x9a879fa0U, 0x68ec1ca3U, 0x7bbcef57U, 0x89d76c54U, 0x5d1d08bfU, 0xaf768bbcU, 0xbc267848U, 0x4e4dfb4bU,
    0x20bd8edeU, 0xd2d60dddU, 0xc186fe29U, 0x33ed7d2aU, 0xe72719c1U, 0x154c9ac2U, 0x061c6936U, 0xf477ea35U,
    0xaa64d611U, 0x580f5512U, 0x4b5fa6e6U, 0xb93425e5U, 0x6dfe410eU, 0x9f95c20dU, 0x8cc531f9U, 0x7eaeb2faU,
    0x30e349b1U, 0xc288cab2U, 0xd1d83946U, 0x23b3ba45U, 0xf779deaeU, 0x05125dadU, 0x1642ae59U, 0xe4292d5aU,
    0xba3a117eU, 0x4851927dU, 0x5b016189U, 0xa96ae28aU, 0x7da08661U, 0x8fcb0562U, 0x9c9bf696U, 0x6ef07595U,
    0x417b1dbcU, 0xb3109ebfU, 0xa0406d4bU, 0x522bee48U, 0x86e18aa3U, 0x748a09a0U, 0x67dafa54U, 0x95b17957U,
    0xcba24573U, 0x39c9c670U, 0x2a993584U, 0xd8f2b687U, 0x0c38d26cU, 0xfe53516fU, 0xed03a29bU, 0x1f682198U,
    0x5125dad3U, 0xa34e59d0U, 0xb01eaa24U, 0x42752927U, 0x96bf4dccU, 0x64d4cecfU, 0x77843d3bU, 0x85efbe38U,
    0xdbfc821cU, 0x2997011fU, 0x3ac7f2ebU, 0xc8ac71e8U, 0x1c661503U, 0xee0d9600U, 0xfd5d65f4U, 0x0f36e6f7U,
    0x61c69362U, 0x93ad1061U, 0x80fde395U, 0x72966096U, 0xa65c047dU, 0x5437877eU, 0x4767748aU, 0xb50cf789U,
    0xeb1fcbadU, 0x197448aeU, 0x0a24bb5aU, 0xf84f3859U, 0x2c855cb2U, 0xdeeedfb1U, 0xcdbe2c45U, 0x3fd5af46U,
    0x7198540dU, 0x83f3d70eU, 0x90a324faU, 0x62c8a7f9U, 0xb602c312U, 0x44694011U, 0x5739b3e5U, 0xa55230e6U,
    0xfb410cc2U, 0x092a8fc1U, 0x1a7a7c35U, 0xe811ff36U, 0x3cdb9bddU, 0xceb018deU, 0xdde0eb2aU, 0x2f8b6829U,
    0x82f63b78U, 0x709db87bU, 0x63cd4b8fU, 0x91a6c88cU, 0x456cac67U, 0xb7072f64U, 0xa457dc90U, 0x563c5f93U,
    0x082f63b7U, 0xfa44e0b4U, 0xe9141340U, 0x1b7f9043U, 0xcfb5f4a8U, 0x3dde77abU, 0x2e8e845fU, 0xdce5075cU,
    0x92a8fc17U, 0x60c37f14U, 0x73938ce0U, 0x81f80fe3U, 0x55326b08U, 0xa759e80bU, 0xb4091bffU, 0x466298fcU,
    0x1871a4d8U, 0xea1a27dbU, 0xf94ad42fU, 0x0b21572cU, 0xdfeb33c7U, 0x2d80b0c4U, 0x3ed04330U, 0xccbbc033U,
    0xa24bb5a6U, 0x502036a5U, 0x4370c551U, 0xb11b4652U, 0x65d122b9U, 0x97baa1baU, 0x84ea524eU, 0x7681d14dU,
    0x2892ed69U, 0xdaf96e6aU, 0xc9a99d9eU, 0x3bc21e9dU, 0xef087a76U, 0x1d63f975U, 0x0e330a81U, 0xfc588982U,
    0xb21572c9U, 0x407ef1caU, 0x532e023eU, 0xa145813dU, 0x758fe5d6U, 0x87e466d5U, 0x94b49521U, 0x66df1622U,
    0x38cc2a06U, 0xcaa7a905U, 0xd9f75af1U, 0x2b9cd9f2U, 0xff56bd19U, 0x0d3d3e1aU, 0x1e6dcdeeU, 0xec064eedU,
    0xc38d26c4U, 0x31e6a5c7U, 0x22b65633U, 0xd0ddd530U, 0x0417b1dbU, 0xf67c32d8U, 0xe52cc12cU, 0x1747422fU,
    0x49547e0bU, 0xbb3ffd08U, 0xa86f0efcU, 0x5a048dffU, 0x8ecee914U, 0x7ca56a17U, 0x6ff599e3U, 0x9d9e1ae0U,
    0xd3d3e1abU, 0x21b862a8U, 0x32e8915cU, 0xc083125fU, 0x144976b4U, 0xe622f5b7U, 0xf5720643U, 0x07198540U,
    0x590ab964U, 0xab613a67U, 0xb831c993U, 0x4a5a4a90U, 0x9e902e7bU, 0x6cfbad78U, 0x7fab5e8cU, 0x8dc0dd8fU,
    0xe330a81aU, 0x115b2b19U, 0x020bd8edU, 0xf0605beeU, 0x24aa3f05U, 0xd6c1bc06U, 0xc5914ff2U, 0x37faccf1U,
    0x69e9f0d5U, 0x9b8273d6U, 0x88d28022U, 0x7ab90321U, 0xae7367caU, 0x5c18e4c9U, 0x4f48173dU, 0xbd23943eU,
    0xf36e6f75U, 0x0105ec76U, 0x12551f82U, 0xe03e9c81U, 0x34f4f86aU, 0xc69f7b69U, 0xd5cf889dU, 0x27a40b9eU,
    0x79b737baU, 0x8bdcb4b9U, 0x988c474dU, 0x6ae7c44eU, 0xbe2da0a5U, 0x4c4623a6U, 0x5f16d052U, 0xad7d5351U
};

static uint32_t btrfs_crc32c_seeded(uint32_t crc, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        crc = k_btrfs_crc32c_tbl[(crc ^ data[i]) & 0xFFU] ^ (crc >> 8);
    }
    return crc;
}

static uint32_t btrfs_crc32c(const uint8_t *data, size_t len) {
    return btrfs_crc32c_seeded(0xFFFFFFFFU, data, len) ^ 0xFFFFFFFFU;
}

static uint64_t btrfs_name_hash(const char *name, size_t len) {
    /* Linux fs/btrfs/misc.h: btrfs_name_hash(name, len) = crc32c_le((u32)~1, name, len) (no final XOR) */
    return (uint64_t)btrfs_crc32c_seeded(0xFFFFFFFEU, (const uint8_t *)name, len);
}

static inline uint64_t btrfs_rotl64(uint64_t x, unsigned r) {
    return (x << r) | (x >> (64U - r));
}

static uint64_t btrfs_xxhash64(const uint8_t *data, size_t len) {
    const uint64_t P1 = 0x9E3779B185EBCA87ULL;
    const uint64_t P2 = 0xC2B2AE3D27D4EB4FULL;
    const uint64_t P3 = 0x165667B19E3779F9ULL;
    const uint64_t P4 = 0x85EBCA77C2B2AE63ULL;
    const uint64_t P5 = 0x27D4EB2F165667C5ULL;

    size_t pos = 0;
    uint64_t h;
    if (len >= 32U) {
        uint64_t v1 = P1 + P2;
        uint64_t v2 = P2;
        uint64_t v3 = 0ULL;
        uint64_t v4 = 0ULL - P1;
        while (pos + 32U <= len) {
            v1 = btrfs_rotl64(v1 + lfs_le64(data + pos + 0U) * P2, 31U) * P1;
            v2 = btrfs_rotl64(v2 + lfs_le64(data + pos + 8U) * P2, 31U) * P1;
            v3 = btrfs_rotl64(v3 + lfs_le64(data + pos + 16U) * P2, 31U) * P1;
            v4 = btrfs_rotl64(v4 + lfs_le64(data + pos + 24U) * P2, 31U) * P1;
            pos += 32U;
        }
        h = btrfs_rotl64(v1, 1U) + btrfs_rotl64(v2, 7U) + btrfs_rotl64(v3, 12U) + btrfs_rotl64(v4, 18U);
        v1 = btrfs_rotl64(v1 * P2, 31U) * P1; h = (h ^ v1) * P1 + P4;
        v2 = btrfs_rotl64(v2 * P2, 31U) * P1; h = (h ^ v2) * P1 + P4;
        v3 = btrfs_rotl64(v3 * P2, 31U) * P1; h = (h ^ v3) * P1 + P4;
        v4 = btrfs_rotl64(v4 * P2, 31U) * P1; h = (h ^ v4) * P1 + P4;
    } else {
        h = P5;
    }

    h += (uint64_t)len;
    while (pos + 8U <= len) {
        uint64_t k1 = btrfs_rotl64(lfs_le64(data + pos) * P2, 31U) * P1;
        h = btrfs_rotl64(h ^ k1, 27U) * P1 + P4;
        pos += 8U;
    }
    if (pos + 4U <= len) {
        h = btrfs_rotl64(h ^ ((uint64_t)lfs_le32(data + pos) * P1), 23U) * P2 + P3;
        pos += 4U;
    }
    while (pos < len) {
        h = btrfs_rotl64(h ^ ((uint64_t)data[pos] * P5), 11U) * P1;
        pos++;
    }
    h ^= h >> 33;
    h *= P2;
    h ^= h >> 29;
    h *= P3;
    h ^= h >> 32;
    return h;
}

/* GF(2^8) tables for Linux RAID6 (poly x^8 + x^4 + x^3 + x^2 + 1 = 0x11d, generator 0x02) */
static const uint8_t k_btrfs_gf_exp[510] = {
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

static const uint8_t k_btrfs_gf_log[256] = {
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

static inline uint8_t btrfs_gf_mul2(uint8_t x) {
    return (uint8_t)((x << 1) ^ ((x & 0x80U) ? 0x1dU : 0U));
}

static inline uint8_t btrfs_gf_mul(uint8_t a, uint8_t b) {
    if (a == 0U || b == 0U) return 0U;
    return k_btrfs_gf_exp[(unsigned)k_btrfs_gf_log[a] + (unsigned)k_btrfs_gf_log[b]];
}

static inline uint8_t btrfs_gf_inv(uint8_t a) {
    if (a == 0U) return 0U;
    return k_btrfs_gf_exp[255U - (unsigned)k_btrfs_gf_log[a]];
}

static inline uint8_t btrfs_gf_pow2(int exp) {
    int m = exp % 255;
    if (m < 0) m += 255;
    return k_btrfs_gf_exp[m];
}

typedef struct {
    uint64_t devid;
    uint64_t offset;
} btrfs_stripe_t;

typedef struct {
    uint64_t logical;
    uint64_t length;
    uint64_t stripe_len;
    uint64_t type;
    uint16_t num_stripes;
    uint16_t sub_stripes;
    btrfs_stripe_t *stripes;
} btrfs_chunk_map_t;

typedef struct {
    uint64_t devid;
    size_t dev_idx;
    uint64_t generation;
} btrfs_dev_entry_t;

typedef struct {
    int valid;
    int pin;
    uint64_t logical;
    uint64_t lru_tick;
    uint8_t *data;
} btrfs_node_cache_entry_t;

typedef struct {
    uint32_t sectorsize;
    uint32_t nodesize;
    uint16_t csum_type;
    int verify_csum;
    uint8_t fsid[16];
    uint8_t metadata_uuid[16];
    uint64_t total_bytes;
    uint64_t bytes_used;
    uint64_t tree_root_logical;
    uint64_t fs_root_logical;
    uint64_t root_dir_oid;
    size_t primary_dev_idx;
    int single_dev_fallback;
    btrfs_dev_entry_t devs[BTRFS_MAX_DEVICES];
    size_t dev_count;
    btrfs_chunk_map_t *chunks;
    size_t chunk_count;
    size_t chunk_cap;
    btrfs_node_cache_entry_t node_cache[BTRFS_NODE_CACHE_SLOTS];
    uint64_t cache_tick;
    uint8_t *comp_raw_buf;
    size_t   comp_raw_cap;
    uint8_t *comp_cache_buf;
    size_t   comp_cache_cap;
    size_t   comp_cache_len;
    uint64_t comp_cache_bytenr;
    uint64_t comp_cache_disk_bytes;
    uint8_t  comp_cache_type;
    int      comp_cache_valid;
} btrfs_priv_t;

typedef struct {
    uint64_t objectid;
    uint8_t  type;
    uint64_t offset;
} btrfs_key_t;

static int btrfs_key_cmp(const btrfs_key_t *a, const btrfs_key_t *b) {
    if (a->objectid != b->objectid) return (a->objectid < b->objectid) ? -1 : 1;
    if (a->type != b->type) return (a->type < b->type) ? -1 : 1;
    if (a->offset != b->offset) return (a->offset < b->offset) ? -1 : 1;
    return 0;
}

static void btrfs_parse_key(const uint8_t p[17], btrfs_key_t *out) {
    out->objectid = lfs_le64(p + 0);
    out->type = p[8];
    out->offset = lfs_le64(p + 9);
}

static int btrfs_find_dev_idx(const btrfs_priv_t *p, uint64_t devid) {
    for (size_t i = 0; i < p->dev_count; i++) {
        if (p->devs[i].devid == devid) {
            return (int)p->devs[i].dev_idx;
        }
    }
    if (p->single_dev_fallback) {
        return (int)p->primary_dev_idx;
    }
    return -1;
}

static void btrfs_chunks_free_from(btrfs_priv_t *p, size_t start_idx) {
    for (size_t i = start_idx; i < p->chunk_count; i++) {
        free(p->chunks[i].stripes);
        p->chunks[i].stripes = NULL;
    }
    p->chunk_count = start_idx;
}

static int btrfs_add_chunk(
    btrfs_priv_t *p,
    uint64_t logical,
    uint64_t length,
    uint64_t stripe_len,
    uint64_t type,
    uint16_t num_stripes,
    uint16_t sub_stripes,
    const btrfs_stripe_t *stripes
) {
    if (length == 0 || num_stripes == 0 || num_stripes > BTRFS_MAX_STRIPES || !stripes) return 0;
    if (p->chunk_count >= 16384U) return 0;

    /* Binary-search insertion position to keep p->chunks sorted by logical offset */
    size_t lo = 0, hi = p->chunk_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2U;
        if (p->chunks[mid].logical == logical) return 0;
        if (p->chunks[mid].logical < logical) lo = mid + 1U;
        else hi = mid;
    }

    if (p->chunk_count == p->chunk_cap) {
        size_t ncap = p->chunk_cap ? p->chunk_cap * 2U : 16U;
        btrfs_chunk_map_t *nc = (btrfs_chunk_map_t *)realloc(p->chunks, ncap * sizeof(btrfs_chunk_map_t));
        if (!nc) return -ENOMEM;
        p->chunks = nc;
        p->chunk_cap = ncap;
    }
    btrfs_stripe_t *scopy = (btrfs_stripe_t *)malloc((size_t)num_stripes * sizeof(btrfs_stripe_t));
    if (!scopy) return -ENOMEM;
    memcpy(scopy, stripes, (size_t)num_stripes * sizeof(btrfs_stripe_t));

    if (lo < p->chunk_count) {
        memmove(&p->chunks[lo + 1U], &p->chunks[lo], (p->chunk_count - lo) * sizeof(btrfs_chunk_map_t));
    }
    p->chunk_count++;

    if (stripe_len == 0) stripe_len = BTRFS_DEFAULT_STRIPE_LEN;
    btrfs_chunk_map_t *c = &p->chunks[lo];
    c->logical = logical;
    c->length = length;
    c->stripe_len = stripe_len;
    c->type = type;
    c->num_stripes = num_stripes;
    c->sub_stripes = sub_stripes;
    c->stripes = scopy;
    return 0;
}

static int btrfs_parse_and_add_chunk(btrfs_priv_t *p, uint64_t logical, const uint8_t *ch, size_t ch_len) {
    if (ch_len < 48U) return 0;
    uint64_t length = lfs_le64(ch + 0U);
    uint64_t stripe_len = lfs_le64(ch + 16U);
    uint64_t type = lfs_le64(ch + 24U);
    uint16_t num_stripes = lfs_le16(ch + 44U);
    uint16_t sub_stripes = lfs_le16(ch + 46U);
    if (length == 0 || num_stripes == 0 || num_stripes > BTRFS_MAX_STRIPES) return 0;
    if (48U + (size_t)num_stripes * 32U > ch_len) return 0;
    if (stripe_len == 0) stripe_len = BTRFS_DEFAULT_STRIPE_LEN;
    if (stripe_len < 512ULL || stripe_len > (16ULL << 20)) return 0;

    btrfs_stripe_t stripes[BTRFS_MAX_STRIPES];
    for (uint16_t s = 0; s < num_stripes; s++) {
        const uint8_t *st = ch + 48U + (size_t)s * 32U;
        stripes[s].devid = lfs_le64(st + 0U);
        stripes[s].offset = lfs_le64(st + 8U);
    }
    return btrfs_add_chunk(p, logical, length, stripe_len, type, num_stripes, sub_stripes, stripes);
}

static const btrfs_chunk_map_t *btrfs_find_chunk(const btrfs_priv_t *p, uint64_t logical) {
    size_t lo = 0, hi = p->chunk_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2U;
        if (p->chunks[mid].logical <= logical) lo = mid + 1U;
        else hi = mid;
    }
    if (lo > 0) {
        const btrfs_chunk_map_t *cand = &p->chunks[lo - 1U];
        if (cand->length > 0 && logical >= cand->logical && logical - cand->logical < cand->length) {
            return cand;
        }
    }
    return NULL;
}

static int btrfs_check_block_csum(uint16_t csum_type, const uint8_t *blk, size_t blk_len, int require_match) {
    if (blk_len <= 32U) return 0;
    if (csum_type == BTRFS_CSUM_TYPE_CRC32C) {
        uint32_t stored = lfs_le32(blk);
        if (stored == 0U && !require_match) return 1;
        return btrfs_crc32c(blk + 32U, blk_len - 32U) == stored;
    }
    if (csum_type == BTRFS_CSUM_TYPE_XXHASH64) {
        uint64_t stored = lfs_le64(blk);
        if (stored == 0ULL && !require_match) return 1;
        return btrfs_xxhash64(blk + 32U, blk_len - 32U) == stored;
    }
    return 1;
}

/* Validate B-tree node header, checksum (when enabled or non-zero), and item bounds. */
static int btrfs_verify_node(const btrfs_priv_t *p, const uint8_t *node, uint64_t expected_logical) {
    if (!node || p->nodesize < BTRFS_HEADER_SIZE) return 0;
    if (!btrfs_check_block_csum(p->csum_type, node, p->nodesize, p->verify_csum)) {
        return 0;
    }
    uint64_t hdr_bytenr = lfs_le64(node + 48U);
    if (p->verify_csum) {
        if (hdr_bytenr != expected_logical) return 0;
        if (memcmp(node + 32U, p->metadata_uuid, 16U) != 0) return 0;
    } else {
        if (hdr_bytenr != 0ULL && hdr_bytenr != expected_logical) return 0;
    }

    uint32_t nritems = lfs_le32(node + 96U);
    uint8_t level = node[100];
    if (level > 7U) return 0;

    size_t data_limit = (size_t)p->nodesize - BTRFS_HEADER_SIZE;
    if (level == 0U) {
        size_t max_items = data_limit / 25U;
        if (nritems > max_items) return 0;
        for (uint32_t i = 0; i < nritems; i++) {
            const uint8_t *it = node + BTRFS_HEADER_SIZE + (size_t)i * 25U;
            uint32_t data_off = lfs_le32(it + 17U);
            uint32_t data_sz = lfs_le32(it + 21U);
            if (data_off > data_limit || data_limit - data_off < data_sz) {
                return 0;
            }
        }
        return 1;
    }

    size_t max_ptrs = data_limit / 33U;
    return (nritems <= max_ptrs) ? 1 : 0;
}

static int btrfs_read_stripe_slice(
    const legacyfs_t *fs,
    const btrfs_priv_t *p,
    const btrfs_stripe_t *st,
    uint64_t row_nr,
    uint64_t stripe_len,
    uint64_t in_stripe_off,
    size_t len,
    void *buf
) {
    int dev_idx = btrfs_find_dev_idx(p, st->devid);
    if (dev_idx < 0) return -EIO;
    if (row_nr > UINT64_MAX / stripe_len) return -EOVERFLOW;
    uint64_t row_off = row_nr * stripe_len;
    if (row_off > UINT64_MAX - st->offset) return -EOVERFLOW;
    uint64_t base = st->offset + row_off;
    if (in_stripe_off > UINT64_MAX - base) return -EOVERFLOW;
    return lfs_read_dev_bytes(fs, (size_t)dev_idx, base + in_stripe_off, len, buf);
}

/* Reconstruct `target_d` for a single RAID5 or RAID6 stripe slice [stripe_off .. stripe_off + len).
 * Uses O(1) working memory (4 buffers of size `len`) regardless of stripe width.
 * When `verify_meta_logical != 0`, validates reconstructed metadata node and retries Q if P was corrupt. */
static int btrfs_raid56_reconstruct_slice(
    const legacyfs_t *fs,
    const btrfs_priv_t *p,
    const btrfs_chunk_map_t *ch,
    uint64_t full_stripe_nr,
    size_t rot,
    size_t nr_data,
    size_t nparity,
    size_t target_d,
    uint64_t stripe_off,
    size_t len,
    uint8_t *out,
    int verify_meta,
    uint64_t meta_logical
) {
    uint8_t *p_acc = (uint8_t *)calloc(1, len);
    uint8_t *tmp = (uint8_t *)malloc(len);
    uint8_t *q_acc = (nparity == 2U) ? (uint8_t *)calloc(1, len) : NULL;
    uint8_t *p_raw = (nparity == 2U) ? (uint8_t *)malloc(len) : NULL;
    if (!p_acc || !tmp || (nparity == 2U && (!q_acc || !p_raw))) {
        free(p_acc);
        free(tmp);
        free(q_acc);
        free(p_raw);
        return -ENOMEM;
    }

    size_t missing_cnt = 1U; /* target_d is treated as missing/bad */
    size_t other_missing = SIZE_MAX;
    int rc = 0;

    /* Accumulate P = XOR_{d known} D_d and Q = XOR_{d known} g^d * D_d in Horner order */
    for (size_t step_i = 0; step_i < nr_data; step_i++) {
        size_t d = nr_data - 1U - step_i;
        int col_ok = 0;
        if (d != target_d) {
            size_t sidx = (rot + d) % ch->num_stripes;
            if (btrfs_read_stripe_slice(fs, p, &ch->stripes[sidx], full_stripe_nr, ch->stripe_len,
                                        stripe_off, len, tmp) == 0) {
                col_ok = 1;
            } else {
                missing_cnt++;
                other_missing = d;
                if (missing_cnt > nparity) {
                    rc = -EIO;
                    break;
                }
            }
        }

        if (col_ok) {
            for (size_t k = 0; k < len; k++) {
                p_acc[k] ^= tmp[k];
            }
            if (nparity == 2U) {
                for (size_t k = 0; k < len; k++) {
                    q_acc[k] = btrfs_gf_mul2(q_acc[k]) ^ tmp[k];
                }
            }
        } else if (nparity == 2U) {
            for (size_t k = 0; k < len; k++) {
                q_acc[k] = btrfs_gf_mul2(q_acc[k]);
            }
        }
    }

    if (rc != 0) {
        free(p_acc);
        free(tmp);
        free(q_acc);
        free(p_raw);
        return rc;
    }

    size_t p_sidx = (rot + nr_data) % ch->num_stripes;
    int p_ok = (btrfs_read_stripe_slice(fs, p, &ch->stripes[p_sidx], full_stripe_nr, ch->stripe_len,
                                        stripe_off, len, (nparity == 2U) ? p_raw : tmp) == 0);

    if (missing_cnt == 1U) {
        const uint8_t *p_buf = (nparity == 2U) ? p_raw : tmp;
        if (p_ok) {
            for (size_t k = 0; k < len; k++) {
                out[k] = p_buf[k] ^ p_acc[k];
            }
            if (!verify_meta || btrfs_verify_node(p, out, meta_logical)) {
                free(p_acc);
                free(tmp);
                free(q_acc);
                free(p_raw);
                return 0;
            }
            /* Metadata verification failed with P — if RAID6, fall through to try Q */
            if (nparity < 2U) {
                free(p_acc);
                free(tmp);
                free(q_acc);
                free(p_raw);
                return -EIO;
            }
        }

        if (nparity == 2U) {
            size_t q_sidx = (rot + nr_data + 1U) % ch->num_stripes;
            if (btrfs_read_stripe_slice(fs, p, &ch->stripes[q_sidx], full_stripe_nr, ch->stripe_len,
                                        stripe_off, len, tmp) == 0) {
                uint8_t inv_gx = btrfs_gf_pow2(255 - (int)(target_d % 255U));
                for (size_t k = 0; k < len; k++) {
                    out[k] = btrfs_gf_mul(inv_gx, tmp[k] ^ q_acc[k]);
                }
                rc = (!verify_meta || btrfs_verify_node(p, out, meta_logical)) ? 0 : -EIO;
                free(p_acc);
                free(tmp);
                free(q_acc);
                free(p_raw);
                return rc;
            }
        }

        free(p_acc);
        free(tmp);
        free(q_acc);
        free(p_raw);
        return -EIO;
    }

    /* missing_cnt == 2U && nparity == 2U: solve 2x2 GF(2^8) linear system using P and Q */
    size_t q_sidx = (rot + nr_data + 1U) % ch->num_stripes;
    int q_ok = (btrfs_read_stripe_slice(fs, p, &ch->stripes[q_sidx], full_stripe_nr, ch->stripe_len,
                                        stripe_off, len, tmp) == 0);
    if (!p_ok || !q_ok || other_missing == SIZE_MAX) {
        free(p_acc);
        free(tmp);
        free(q_acc);
        free(p_raw);
        return -EIO;
    }

    size_t x = (target_d < other_missing) ? target_d : other_missing;
    size_t y = (target_d < other_missing) ? other_missing : target_d;
    if (((y - x) % 255U) == 0U) {
        free(p_acc);
        free(tmp);
        free(q_acc);
        free(p_raw);
        return -EIO;
    }

    uint8_t gx = btrfs_gf_pow2((int)(x % 255U));
    uint8_t gy = btrfs_gf_pow2((int)(y % 255U));
    uint8_t denom = gx ^ gy;
    if (denom == 0U) {
        free(p_acc);
        free(tmp);
        free(q_acc);
        free(p_raw);
        return -EIO;
    }
    uint8_t inv_denom = btrfs_gf_inv(denom);

    for (size_t k = 0; k < len; k++) {
        uint8_t p_delta = p_raw[k] ^ p_acc[k];
        uint8_t q_delta = tmp[k] ^ q_acc[k];
        uint8_t dy = btrfs_gf_mul(inv_denom, q_delta ^ btrfs_gf_mul(gx, p_delta));
        uint8_t dx = p_delta ^ dy;
        out[k] = (target_d == x) ? dx : dy;
    }

    rc = (!verify_meta || btrfs_verify_node(p, out, meta_logical)) ? 0 : -EIO;
    free(p_acc);
    free(tmp);
    free(q_acc);
    free(p_raw);
    return rc;
}

static int btrfs_read_logical_ex(const legacyfs_t *fs, uint64_t logical, size_t len, void *buf, int is_metadata) {
    const btrfs_priv_t *p = (const btrfs_priv_t *)fs->priv;
    if (len == 0) return 0;
    if (logical > UINT64_MAX - (uint64_t)len) return -EOVERFLOW;

    /* Single-device fallback when no chunks were parsed */
    if (p->chunk_count == 0) {
        if (lfs_device_count(fs) != 1U) return -EIO;
        int rc = lfs_read_dev_bytes(fs, p->primary_dev_idx, logical, len, buf);
        if (rc == 0 && is_metadata && !btrfs_verify_node(p, (const uint8_t *)buf, logical)) {
            return -EIO;
        }
        return rc;
    }

    uint8_t *dst = (uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        uint64_t cur_log = logical + (uint64_t)done;
        const btrfs_chunk_map_t *ch = btrfs_find_chunk(p, cur_log);
        if (!ch) return -EIO;

        uint64_t delta = cur_log - ch->logical;
        uint64_t chunk_avail = ch->length - delta;
        size_t rem = len - done;
        uint64_t profile = ch->type & BTRFS_BG_PROFILE_MASK;

        if (profile == 0ULL ||
            profile == BTRFS_BG_DUP ||
            profile == BTRFS_BG_RAID1 ||
            profile == BTRFS_BG_RAID1C3 ||
            profile == BTRFS_BG_RAID1C4) {
            size_t step = (chunk_avail < (uint64_t)rem) ? (size_t)chunk_avail : rem;
            if (step == 0) return -EIO;
            int verify_now = (is_metadata && done == 0 && step == len);
            int ok = 0;
            for (uint16_t s = 0; s < ch->num_stripes; s++) {
                int rc = btrfs_read_stripe_slice(fs, p, &ch->stripes[s], 0ULL, ch->stripe_len,
                                                 delta, step, dst + done);
                if (rc != 0) continue;
                if (verify_now && !btrfs_verify_node(p, dst, logical)) continue;
                ok = 1;
                break;
            }
            if (!ok) return -EIO;
            done += step;
            continue;
        }

        if (profile == BTRFS_BG_RAID0) {
            uint64_t stripe_nr = delta / ch->stripe_len;
            uint64_t stripe_off = delta % ch->stripe_len;
            uint64_t stripe_avail = ch->stripe_len - stripe_off;
            uint64_t avail = (chunk_avail < stripe_avail) ? chunk_avail : stripe_avail;
            size_t step = (avail < (uint64_t)rem) ? (size_t)avail : rem;
            if (step == 0) return -EIO;

            uint16_t sidx = (uint16_t)(stripe_nr % ch->num_stripes);
            uint64_t srow = stripe_nr / ch->num_stripes;
            int rc = btrfs_read_stripe_slice(fs, p, &ch->stripes[sidx], srow, ch->stripe_len,
                                             stripe_off, step, dst + done);
            if (rc != 0) return rc;
            done += step;
            continue;
        }

        if (profile == BTRFS_BG_RAID10) {
            uint16_t sub = (ch->sub_stripes >= 1U) ? ch->sub_stripes : 2U;
            if (ch->num_stripes < sub || (ch->num_stripes % sub) != 0U) return -EIO;
            uint16_t factor = (uint16_t)(ch->num_stripes / sub);

            uint64_t stripe_nr = delta / ch->stripe_len;
            uint64_t stripe_off = delta % ch->stripe_len;
            uint64_t stripe_avail = ch->stripe_len - stripe_off;
            uint64_t avail = (chunk_avail < stripe_avail) ? chunk_avail : stripe_avail;
            size_t step = (avail < (uint64_t)rem) ? (size_t)avail : rem;
            if (step == 0) return -EIO;

            uint16_t base = (uint16_t)((stripe_nr % factor) * sub);
            uint64_t srow = stripe_nr / factor;
            int verify_now = (is_metadata && done == 0 && step == len);
            int ok = 0;
            for (uint16_t m = 0; m < sub; m++) {
                int rc = btrfs_read_stripe_slice(fs, p, &ch->stripes[base + m], srow, ch->stripe_len,
                                                 stripe_off, step, dst + done);
                if (rc != 0) continue;
                if (verify_now && !btrfs_verify_node(p, dst, logical)) continue;
                ok = 1;
                break;
            }
            if (!ok) return -EIO;
            done += step;
            continue;
        }

        if (profile == BTRFS_BG_RAID5 || profile == BTRFS_BG_RAID6) {
            size_t nparity = (profile == BTRFS_BG_RAID6) ? 2U : 1U;
            if (ch->num_stripes <= nparity) return -EIO;
            size_t nr_data = (size_t)ch->num_stripes - nparity;
            uint64_t full_stripe_bytes = (uint64_t)nr_data * ch->stripe_len;

            uint64_t full_stripe_nr = delta / full_stripe_bytes;
            uint64_t in_full = delta % full_stripe_bytes;
            size_t target_d = (size_t)(in_full / ch->stripe_len);
            uint64_t stripe_off = in_full % ch->stripe_len;
            uint64_t stripe_avail = ch->stripe_len - stripe_off;
            uint64_t avail = (chunk_avail < stripe_avail) ? chunk_avail : stripe_avail;
            size_t step = (avail < (uint64_t)rem) ? (size_t)avail : rem;
            if (!is_metadata && step > 65536U) step = 65536U;
            if (step == 0) return -EIO;

            size_t rot = (size_t)(full_stripe_nr % ch->num_stripes);
            size_t target_sidx = (rot + target_d) % ch->num_stripes;
            int verify_now = (is_metadata && done == 0 && step == len);

            int rc = btrfs_read_stripe_slice(fs, p, &ch->stripes[target_sidx], full_stripe_nr,
                                             ch->stripe_len, stripe_off, step, dst + done);
            if (rc == 0 && (!verify_now || btrfs_verify_node(p, dst, logical))) {
                done += step;
                continue;
            }

            rc = btrfs_raid56_reconstruct_slice(fs, p, ch, full_stripe_nr, rot, nr_data, nparity,
                                                target_d, stripe_off, step, dst + done,
                                                verify_now, logical);
            if (rc != 0) return rc;
            done += step;
            continue;
        }

        return -ENOTSUP;
    }

    if (is_metadata && !btrfs_verify_node(p, dst, logical)) {
        return -EIO;
    }
    return 0;
}

static int btrfs_read_logical(const legacyfs_t *fs, uint64_t logical, size_t len, void *buf) {
    return btrfs_read_logical_ex(fs, logical, len, buf, 0);
}

static void btrfs_node_cache_free(btrfs_priv_t *p) {
    for (size_t i = 0; i < BTRFS_NODE_CACHE_SLOTS; i++) {
        free(p->node_cache[i].data);
        p->node_cache[i].data = NULL;
        p->node_cache[i].valid = 0;
        p->node_cache[i].pin = 0;
    }
}

static void btrfs_node_cache_invalidate(btrfs_priv_t *p, uint64_t logical) {
    for (size_t i = 0; i < BTRFS_NODE_CACHE_SLOTS; i++) {
        if (p->node_cache[i].valid && p->node_cache[i].logical == logical && p->node_cache[i].pin == 0) {
            p->node_cache[i].valid = 0;
        }
    }
}

static int btrfs_node_get(const legacyfs_t *fs, uint64_t logical, const uint8_t **out_data, int *out_slot) {
    btrfs_priv_t *p = (btrfs_priv_t *)fs->priv;
    for (size_t i = 0; i < BTRFS_NODE_CACHE_SLOTS; i++) {
        btrfs_node_cache_entry_t *e = &p->node_cache[i];
        if (e->valid && e->logical == logical) {
            e->lru_tick = ++p->cache_tick;
            e->pin++;
            *out_data = e->data;
            *out_slot = (int)i;
            return 0;
        }
    }

    int victim = -1;
    uint64_t best_tick = UINT64_MAX;
    for (size_t i = 0; i < BTRFS_NODE_CACHE_SLOTS; i++) {
        btrfs_node_cache_entry_t *e = &p->node_cache[i];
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

    if (victim >= 0) {
        btrfs_node_cache_entry_t *e = &p->node_cache[victim];
        if (!e->data) {
            e->data = (uint8_t *)malloc(p->nodesize);
            if (!e->data) return -ENOMEM;
        }
        int rc = btrfs_read_logical_ex(fs, logical, p->nodesize, e->data, 1);
        if (rc != 0) {
            e->valid = 0;
            return rc;
        }
        e->valid = 1;
        e->logical = logical;
        e->lru_tick = ++p->cache_tick;
        e->pin = 1;
        *out_data = e->data;
        *out_slot = victim;
        return 0;
    }

    uint8_t *tmp = (uint8_t *)malloc(p->nodesize);
    if (!tmp) return -ENOMEM;
    int rc = btrfs_read_logical_ex(fs, logical, p->nodesize, tmp, 1);
    if (rc != 0) {
        free(tmp);
        return rc;
    }
    *out_data = tmp;
    *out_slot = -1;
    return 0;
}

static void btrfs_node_put(btrfs_priv_t *p, const uint8_t *data, int slot) {
    if (slot >= 0 && (size_t)slot < BTRFS_NODE_CACHE_SLOTS) {
        if (p->node_cache[slot].pin > 0) {
            p->node_cache[slot].pin--;
        }
    } else {
        free((void *)data);
    }
}

typedef int (*btrfs_item_cb)(
    legacyfs_t *fs,
    const btrfs_key_t *key,
    const uint8_t *data,
    uint32_t data_len,
    void *ctx
);

static int btrfs_walk_range(
    legacyfs_t *fs,
    uint64_t node_logical,
    int depth,
    const btrfs_key_t *min_key,
    const btrfs_key_t *max_key,
    btrfs_item_cb cb,
    void *ctx
) {
    if (depth > 8 || node_logical == 0) return -EIO;
    btrfs_priv_t *p = (btrfs_priv_t *)fs->priv;
    const uint8_t *node = NULL;
    int slot = -1;

    int rc = btrfs_node_get(fs, node_logical, &node, &slot);
    if (rc != 0) return rc;

    uint32_t nritems = lfs_le32(node + 96);
    uint8_t level = node[100];
    if (level > 7) {
        btrfs_node_put(p, node, slot);
        return -EIO;
    }

    if (level == 0) {
        size_t max_items = (p->nodesize - BTRFS_HEADER_SIZE) / 25U;
        if (nritems > max_items) {
            btrfs_node_put(p, node, slot);
            return -EIO;
        }
        size_t data_limit = p->nodesize - BTRFS_HEADER_SIZE;

        /* Binary search first item with key >= min_key */
        uint32_t lo = 0, hi = nritems;
        while (lo < hi) {
            uint32_t mid = lo + (hi - lo) / 2U;
            btrfs_key_t mk;
            btrfs_parse_key(node + BTRFS_HEADER_SIZE + (size_t)mid * 25U, &mk);
            if (btrfs_key_cmp(&mk, min_key) < 0) lo = mid + 1U;
            else hi = mid;
        }

        for (uint32_t i = lo; i < nritems; i++) {
            const uint8_t *it = node + BTRFS_HEADER_SIZE + (size_t)i * 25U;
            btrfs_key_t k;
            btrfs_parse_key(it, &k);
            if (btrfs_key_cmp(&k, max_key) > 0) break;

            uint32_t data_off = lfs_le32(it + 17);
            uint32_t data_sz = lfs_le32(it + 21);
            if (data_off > data_limit || data_limit - data_off < data_sz) {
                btrfs_node_put(p, node, slot);
                return -EIO;
            }
            int stop = cb(fs, &k, node + BTRFS_HEADER_SIZE + data_off, data_sz, ctx);
            if (stop != 0) {
                btrfs_node_put(p, node, slot);
                return stop;
            }
        }
        btrfs_node_put(p, node, slot);
        return 0;
    }

    size_t max_ptrs = (p->nodesize - BTRFS_HEADER_SIZE) / 33U;
    if (nritems > max_ptrs) {
        btrfs_node_put(p, node, slot);
        return -EIO;
    }
    if (nritems == 0) {
        btrfs_node_put(p, node, slot);
        return 0;
    }

    /* Binary search last child pointer whose key <= min_key (clamped to 0) */
    uint32_t lo = 0, hi = nritems;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2U;
        btrfs_key_t mk;
        btrfs_parse_key(node + BTRFS_HEADER_SIZE + (size_t)mid * 33U, &mk);
        if (btrfs_key_cmp(&mk, min_key) <= 0) lo = mid + 1U;
        else hi = mid;
    }
    uint32_t start_i = (lo > 0U) ? (lo - 1U) : 0U;

    for (uint32_t i = start_i; i < nritems; i++) {
        const uint8_t *kp = node + BTRFS_HEADER_SIZE + (size_t)i * 33U;
        btrfs_key_t k;
        btrfs_parse_key(kp, &k);
        if (btrfs_key_cmp(&k, max_key) > 0) break;

        uint64_t child_logical = lfs_le64(kp + 17);
        rc = btrfs_walk_range(fs, child_logical, depth + 1, min_key, max_key, cb, ctx);
        if (rc != 0) {
            btrfs_node_put(p, node, slot);
            return rc;
        }
    }

    btrfs_node_put(p, node, slot);
    return 0;
}

/* Seek the largest EXTENT_DATA key offset <= `target_off` for `ino` in O(log N) time.
 * If none exists (e.g., `target_off` precedes the file's first extent), returns `target_off`. */
static int btrfs_find_extent_seek_offset(
    legacyfs_t *fs,
    uint64_t ino,
    uint64_t target_off,
    uint64_t *out_start_off
) {
    btrfs_priv_t *p = (btrfs_priv_t *)fs->priv;
    *out_start_off = target_off;
    if (target_off == 0 || p->fs_root_logical == 0) {
        *out_start_off = 0;
        return 0;
    }

    btrfs_key_t target = { ino, BTRFS_EXTENT_DATA_KEY, target_off };
    uint64_t cur_logical = p->fs_root_logical;
    for (int depth = 0; depth <= 8; depth++) {
        const uint8_t *node = NULL;
        int slot = -1;
        int rc = btrfs_node_get(fs, cur_logical, &node, &slot);
        if (rc != 0) return rc;

        uint32_t nritems = lfs_le32(node + 96);
        uint8_t level = node[100];
        if (level > 7U || nritems == 0U) {
            btrfs_node_put(p, node, slot);
            return (level > 7U) ? -EIO : 0;
        }

        if (level == 0U) {
            size_t max_items = (p->nodesize - BTRFS_HEADER_SIZE) / 25U;
            if (nritems > max_items) {
                btrfs_node_put(p, node, slot);
                return -EIO;
            }
            uint32_t lo = 0, hi = nritems;
            while (lo < hi) {
                uint32_t mid = lo + (hi - lo) / 2U;
                btrfs_key_t mk;
                btrfs_parse_key(node + BTRFS_HEADER_SIZE + (size_t)mid * 25U, &mk);
                if (btrfs_key_cmp(&mk, &target) <= 0) lo = mid + 1U;
                else hi = mid;
            }
            if (lo > 0U) {
                btrfs_key_t pk;
                btrfs_parse_key(node + BTRFS_HEADER_SIZE + (size_t)(lo - 1U) * 25U, &pk);
                if (pk.objectid == ino && pk.type == BTRFS_EXTENT_DATA_KEY) {
                    *out_start_off = pk.offset;
                }
            }
            btrfs_node_put(p, node, slot);
            return 0;
        }

        size_t max_ptrs = (p->nodesize - BTRFS_HEADER_SIZE) / 33U;
        if (nritems > max_ptrs) {
            btrfs_node_put(p, node, slot);
            return -EIO;
        }
        uint32_t lo = 0, hi = nritems;
        while (lo < hi) {
            uint32_t mid = lo + (hi - lo) / 2U;
            btrfs_key_t mk;
            btrfs_parse_key(node + BTRFS_HEADER_SIZE + (size_t)mid * 33U, &mk);
            if (btrfs_key_cmp(&mk, &target) <= 0) lo = mid + 1U;
            else hi = mid;
        }
        if (lo == 0U) {
            btrfs_node_put(p, node, slot);
            return 0;
        }
        cur_logical = lfs_le64(node + BTRFS_HEADER_SIZE + (size_t)(lo - 1U) * 33U + 17U);
        btrfs_node_put(p, node, slot);
        if (cur_logical == 0) return -EIO;
    }
    return -EIO;
}

static int btrfs_chunk_item_cb(
    legacyfs_t *fs,
    const btrfs_key_t *key,
    const uint8_t *data,
    uint32_t data_len,
    void *ctx
) {
    (void)ctx;
    btrfs_priv_t *p = (btrfs_priv_t *)fs->priv;
    if (key->type != BTRFS_CHUNK_ITEM_KEY || data_len < 80U) return 0;
    return btrfs_parse_and_add_chunk(p, key->offset, data, data_len);
}

static int btrfs_root_item_cb(
    legacyfs_t *fs,
    const btrfs_key_t *key,
    const uint8_t *data,
    uint32_t data_len,
    void *ctx
) {
    btrfs_priv_t *p = (btrfs_priv_t *)fs->priv;
    uint64_t *out_bytenr = (uint64_t *)ctx;
    if (key->type == BTRFS_ROOT_ITEM_KEY && data_len >= 184U) {
        /* In struct btrfs_root_item: inode(160B) + generation(8B) + root_dirid(8B) -> bytenr at +176 */
        uint64_t rdir = lfs_le64(data + 168U);
        if (rdir >= BTRFS_FIRST_FREE_OBJECTID) {
            p->root_dir_oid = rdir;
        }
        *out_bytenr = lfs_le64(data + 176U);
        return 1;
    }
    return 0;
}

static int btrfs_getattr(legacyfs_t *fs, uint64_t ino, legacyfs_attr_t *out);

static int btrfs_validate_node(const uint8_t *node, uint32_t nodesize) {
    if (!node || nodesize < BTRFS_HEADER_SIZE) return 0;
    uint32_t nritems = lfs_le32(node + 96);
    uint8_t level = node[100];
    if (level > 7U || nritems == 0U) return 0;

    size_t data_limit = (size_t)nodesize - BTRFS_HEADER_SIZE;
    if (level == 0U) {
        size_t max_items = data_limit / 25U;
        if (nritems > max_items) return 0;
        for (uint32_t i = 0; i < nritems; i++) {
            const uint8_t *it = node + BTRFS_HEADER_SIZE + (size_t)i * 25U;
            uint32_t data_off = lfs_le32(it + 17);
            uint32_t data_sz = lfs_le32(it + 21);
            if (data_off > data_limit || data_limit - data_off < data_sz) {
                return 0;
            }
        }
        return 1;
    }

    size_t max_ptrs = data_limit / 33U;
    return (nritems <= max_ptrs) ? 1 : 0;
}

static int btrfs_root_node_ok(const legacyfs_t *fs, uint64_t logical) {
    const btrfs_priv_t *p = (const btrfs_priv_t *)fs->priv;
    if (logical == 0) return 0;
    uint8_t *buf = (uint8_t *)malloc(p->nodesize);
    if (!buf) return 0;
    int ok = (btrfs_read_logical_ex(fs, logical, p->nodesize, buf, 1) == 0) &&
             btrfs_validate_node(buf, p->nodesize);
    free(buf);
    return ok;
}

typedef struct {
    uint64_t logical;
    uint64_t phys;
    uint64_t generation;
    uint8_t level;
} btrfs_root_cand_t;

static int btrfs_root_cand_cmp(const void *pa, const void *pb) {
    const btrfs_root_cand_t *a = (const btrfs_root_cand_t *)pa;
    const btrfs_root_cand_t *b = (const btrfs_root_cand_t *)pb;
    if (a->generation != b->generation) return (a->generation > b->generation) ? -1 : 1;
    if (a->level != b->level) return (a->level > b->level) ? -1 : 1;
    return 0;
}

static uint64_t btrfs_find_backup_fs_root(legacyfs_t *fs, const uint8_t meta_uuid[16]) {
    btrfs_priv_t *p = (btrfs_priv_t *)fs->priv;
    uint64_t scan_limit = lfs_device_size(fs, p->primary_dev_idx);
    if (scan_limit > BTRFS_BACKUP_SCAN_MAX_BYTES) {
        scan_limit = BTRFS_BACKUP_SCAN_MAX_BYTES;
    }
    if (scan_limit < p->nodesize) return 0;

    const size_t chunk_sz = 262144U;
    uint8_t *scan_buf = (uint8_t *)malloc(chunk_sz);
    uint8_t *node_buf = (uint8_t *)malloc(p->nodesize);
    if (!scan_buf || !node_buf) {
        free(scan_buf);
        free(node_buf);
        return 0;
    }

    btrfs_root_cand_t cands[BTRFS_BACKUP_MAX_CANDIDATES];
    size_t cand_count = 0;
    uint32_t step = p->sectorsize;

    for (uint64_t chunk_off = 0; chunk_off < scan_limit; chunk_off += chunk_sz) {
        size_t clen = (scan_limit - chunk_off < (uint64_t)chunk_sz)
            ? (size_t)(scan_limit - chunk_off)
            : chunk_sz;
        if (lfs_read_dev_bytes(fs, p->primary_dev_idx, chunk_off, clen, scan_buf) != 0) continue;

        for (size_t rel = 0; rel + BTRFS_HEADER_SIZE <= clen; rel += step) {
            uint64_t phys = chunk_off + (uint64_t)rel;
            if (phys + (uint64_t)p->nodesize > scan_limit) break;

            const uint8_t *hdr = scan_buf + rel;
            if (memcmp(hdr + 32U, meta_uuid, 16U) != 0) continue;
            if (lfs_le64(hdr + 88U) != BTRFS_FS_TREE_OBJECTID) continue;

            uint64_t gen = lfs_le64(hdr + 80U);
            uint64_t bytenr = lfs_le64(hdr + 48U);
            uint32_t nritems = lfs_le32(hdr + 96U);
            uint8_t level = hdr[100];
            if (gen == 0 || bytenr == 0 || nritems == 0 || level > 7U) continue;

            const uint8_t *nb = NULL;
            if (rel + p->nodesize <= clen) {
                nb = scan_buf + rel;
            } else {
                if (lfs_read_dev_bytes(fs, p->primary_dev_idx, phys, p->nodesize, node_buf) != 0) continue;
                nb = node_buf;
            }
            if (!btrfs_validate_node(nb, p->nodesize)) continue;
            if (!btrfs_check_block_csum(p->csum_type, nb, p->nodesize, p->verify_csum)) continue;

            btrfs_root_cand_t c;
            c.logical = bytenr;
            c.phys = phys;
            c.generation = gen;
            c.level = level;

            if (cand_count < BTRFS_BACKUP_MAX_CANDIDATES) {
                cands[cand_count++] = c;
            } else {
                size_t min_idx = 0;
                for (size_t i = 1; i < cand_count; i++) {
                    if (cands[i].generation < cands[min_idx].generation) {
                        min_idx = i;
                    }
                }
                if (c.generation > cands[min_idx].generation) {
                    cands[min_idx] = c;
                }
            }
        }
    }

    free(scan_buf);
    free(node_buf);

    if (cand_count == 0) return 0;
    if (cand_count > 1U) {
        qsort(cands, cand_count, sizeof(btrfs_root_cand_t), btrfs_root_cand_cmp);
    }

    uint64_t primary_devid = (p->dev_count > 0) ? p->devs[0].devid : 1ULL;
    for (size_t di = 0; di < p->dev_count; di++) {
        if (p->devs[di].dev_idx == p->primary_dev_idx) {
            primary_devid = p->devs[di].devid;
            break;
        }
    }

    uint64_t best_readable = 0;
    uint64_t best_readable_phys = 0;
    int best_readable_needs_map = 0;
    for (size_t i = 0; i < cand_count; i++) {
        size_t saved_chunks = p->chunk_count;
        int added_temp = 0;
        if (!btrfs_find_chunk(p, cands[i].logical)) {
            btrfs_stripe_t st = { primary_devid, cands[i].phys };
            if (btrfs_add_chunk(p, cands[i].logical, p->nodesize, BTRFS_DEFAULT_STRIPE_LEN,
                                0ULL, 1U, 1U, &st) == 0 &&
                p->chunk_count > saved_chunks) {
                added_temp = 1;
            }
        }
        p->fs_root_logical = cands[i].logical;
        if (best_readable == 0 && btrfs_root_node_ok(fs, cands[i].logical)) {
            best_readable = cands[i].logical;
            best_readable_phys = cands[i].phys;
            best_readable_needs_map = added_temp;
        }
        legacyfs_attr_t root_attr;
        if (btrfs_getattr(fs, p->root_dir_oid, &root_attr) == 0) {
            return cands[i].logical;
        }
        /* Roll back temporary chunk entry and cached node for rejected candidates */
        if (added_temp) {
            btrfs_chunks_free_from(p, saved_chunks);
            btrfs_node_cache_invalidate(p, cands[i].logical);
        }
    }

    if (best_readable != 0 && best_readable_needs_map) {
        btrfs_stripe_t st = { primary_devid, best_readable_phys };
        (void)btrfs_add_chunk(p, best_readable, p->nodesize, BTRFS_DEFAULT_STRIPE_LEN,
                              0ULL, 1U, 1U, &st);
    }
    return best_readable;
}

static int btrfs_read_device_sb(const legacyfs_t *fs, size_t dev_idx, uint8_t out_sb[4096], int *out_csum_valid) {
    static const uint64_t sb_offsets[2] = { BTRFS_SUPER_OFFSET, BTRFS_SUPER_BACKUP1_OFFSET };
    uint64_t dsz = lfs_device_size(fs, dev_idx);
    uint8_t best_sb[4096];
    int have_best = 0;
    int best_csum = 0;
    uint64_t best_gen = 0;

    for (size_t oi = 0; oi < 2U; oi++) {
        uint64_t off = sb_offsets[oi];
        if (oi > 0 && dsz > 0 && off + 4096ULL > dsz) continue;
        uint8_t sb[4096];
        if (lfs_read_dev_bytes(fs, dev_idx, off, sizeof(sb), sb) != 0) continue;
        if (memcmp(sb + 64U, "_BHRfS_M", 8U) != 0) continue;

        uint32_t sectorsize = lfs_le32(sb + 144U);
        uint32_t nodesize = lfs_le32(sb + 148U);
        if (sectorsize < 512U || sectorsize > 65536U || !lfs_is_pow2_u32(sectorsize)) continue;
        if (nodesize < 4096U || nodesize > 65536U || !lfs_is_pow2_u32(nodesize)) continue;

        uint16_t csum_type = lfs_le16(sb + 196U);
        int csum_ok = 0;
        if (csum_type == BTRFS_CSUM_TYPE_CRC32C) {
            uint32_t stored = lfs_le32(sb);
            if (stored != 0U) {
                if (btrfs_crc32c(sb + 32U, 4096U - 32U) != stored) continue;
                csum_ok = 1;
            }
        } else if (csum_type == BTRFS_CSUM_TYPE_XXHASH64) {
            uint64_t stored = lfs_le64(sb);
            if (stored != 0ULL) {
                if (btrfs_xxhash64(sb + 32U, 4096U - 32U) != stored) continue;
                csum_ok = 1;
            }
        }

        uint64_t gen = lfs_le64(sb + 72U);
        if (!have_best ||
            (csum_ok > best_csum) ||
            (csum_ok == best_csum && gen > best_gen)) {
            memcpy(best_sb, sb, sizeof(best_sb));
            have_best = 1;
            best_csum = csum_ok;
            best_gen = gen;
        }
        /* Primary superblock with valid checksum is sufficient */
        if (oi == 0 && csum_ok) break;
    }

    if (!have_best) return -EINVAL;
    memcpy(out_sb, best_sb, 4096U);
    if (out_csum_valid) *out_csum_valid = best_csum;
    return 0;
}

static int btrfs_mount(legacyfs_t *fs) {
    size_t ndevs = lfs_device_count(fs);
    if (ndevs == 0) return -EIO;
    if (ndevs > BTRFS_MAX_DEVICES) ndevs = BTRFS_MAX_DEVICES;

    typedef struct {
        int valid;
        int csum_ok;
        uint64_t generation;
        uint64_t devid;
        uint8_t fsid[16];
    } sb_scan_t;

    sb_scan_t *scans = (sb_scan_t *)calloc(ndevs, sizeof(sb_scan_t));
    if (!scans) return -ENOMEM;

    uint8_t primary_sb[4096];
    int have_primary = 0;
    size_t primary_idx = 0;
    int primary_csum_ok = 0;
    uint64_t primary_gen = 0;

    for (size_t i = 0; i < ndevs; i++) {
        uint8_t sb[4096];
        int csum_ok = 0;
        if (btrfs_read_device_sb(fs, i, sb, &csum_ok) != 0) continue;

        scans[i].valid = 1;
        scans[i].csum_ok = csum_ok;
        scans[i].generation = lfs_le64(sb + 72U);
        scans[i].devid = lfs_le64(sb + 201U); /* dev_item.devid at superblock +0xC9 */
        memcpy(scans[i].fsid, sb + 32U, 16U);

        if (!have_primary ||
            (csum_ok > primary_csum_ok) ||
            (csum_ok == primary_csum_ok && scans[i].generation > primary_gen)) {
            memcpy(primary_sb, sb, sizeof(primary_sb));
            have_primary = 1;
            primary_idx = i;
            primary_csum_ok = csum_ok;
            primary_gen = scans[i].generation;
        }
    }

    if (!have_primary) {
        free(scans);
        return -EINVAL;
    }

    btrfs_priv_t *p = (btrfs_priv_t *)calloc(1, sizeof(btrfs_priv_t));
    if (!p) {
        free(scans);
        return -ENOMEM;
    }
    fs->priv = p;

    p->sectorsize = lfs_le32(primary_sb + 144U);
    p->nodesize = lfs_le32(primary_sb + 148U);
    p->csum_type = lfs_le16(primary_sb + 196U);
    p->verify_csum = primary_csum_ok;
    memcpy(p->fsid, primary_sb + 32U, 16U);
    uint64_t incompat_flags = lfs_le64(primary_sb + 188U);
    if (incompat_flags & BTRFS_INCOMPAT_METADATA_UUID) {
        memcpy(p->metadata_uuid, primary_sb + 571U, 16U);
    } else {
        memcpy(p->metadata_uuid, primary_sb + 32U, 16U);
    }
    p->total_bytes = lfs_le64(primary_sb + 112U);
    p->bytes_used = lfs_le64(primary_sb + 120U);
    p->tree_root_logical = lfs_le64(primary_sb + 80U);
    uint64_t chunk_root_logical = lfs_le64(primary_sb + 88U);
    uint64_t root_dir_oid = lfs_le64(primary_sb + 128U);
    p->root_dir_oid = (root_dir_oid >= BTRFS_FIRST_FREE_OBJECTID) ? root_dir_oid : BTRFS_FIRST_FREE_OBJECTID;
    p->primary_dev_idx = primary_idx;

    /* Map every pool member whose FSID matches the primary superblock */
    for (size_t i = 0; i < ndevs; i++) {
        if (!scans[i].valid) continue;
        if (memcmp(scans[i].fsid, p->fsid, 16U) != 0) continue;
        if (scans[i].devid == 0ULL) continue;

        int updated = 0;
        for (size_t j = 0; j < p->dev_count; j++) {
            if (p->devs[j].devid == scans[i].devid) {
                if (scans[i].generation >= p->devs[j].generation) {
                    p->devs[j].dev_idx = i;
                    p->devs[j].generation = scans[i].generation;
                }
                updated = 1;
                break;
            }
        }
        if (!updated && p->dev_count < BTRFS_MAX_DEVICES) {
            p->devs[p->dev_count].devid = scans[i].devid;
            p->devs[p->dev_count].dev_idx = i;
            p->devs[p->dev_count].generation = scans[i].generation;
            p->dev_count++;
        }
    }
    /* Single-device synthetic images that leave dev_item.devid == 0 map all stripes to device 0 */
    if (ndevs == 1U && p->dev_count == 0U && scans[primary_idx].devid == 0ULL) {
        p->single_dev_fallback = 1;
    }
    free(scans);

    /* Refresh probe metadata from the winning highest-generation superblock */
    fs->info.block_size = p->sectorsize;
    fs->info.total_bytes = p->total_bytes;
    lfs_format_uuid(p->fsid, fs->info.uuid);
    lfs_copy_trimmed_label(primary_sb + 299U, 256U, fs->info.label, sizeof(fs->info.label));

    /* 1. Bootstrap sys_chunk_array at offset +811 (0x32B) */
    uint32_t sys_arr_sz = lfs_le32(primary_sb + 160U);
    if (sys_arr_sz > 2048U) sys_arr_sz = 2048U;
    size_t pos = 0;
    const uint8_t *sys_arr = primary_sb + 811U;
    while (pos + 17U + 80U <= sys_arr_sz) {
        btrfs_key_t ck;
        btrfs_parse_key(sys_arr + pos, &ck);
        const uint8_t *ch = sys_arr + pos + 17U;
        uint16_t nstripes = lfs_le16(ch + 44U);
        if (nstripes == 0 || nstripes > BTRFS_MAX_STRIPES) break;
        size_t item_len = 48U + (size_t)nstripes * 32U;
        if (pos + 17U + item_len > sys_arr_sz) break;
        if (ck.type == BTRFS_CHUNK_ITEM_KEY) {
            (void)btrfs_parse_and_add_chunk(p, ck.offset, ch, item_len);
        }
        pos += 17U + item_len;
    }

    /* 2. Walk CHUNK_TREE to discover all data and metadata chunks */
    if (chunk_root_logical != 0) {
        btrfs_key_t cmin = { 0, BTRFS_CHUNK_ITEM_KEY, 0 };
        btrfs_key_t cmax = { UINT64_MAX, BTRFS_CHUNK_ITEM_KEY, UINT64_MAX };
        (void)btrfs_walk_range(fs, chunk_root_logical, 0, &cmin, &cmax, btrfs_chunk_item_cb, NULL);
    }

    /* 3. Resolve FS_TREE (objectid = 5) from ROOT_TREE, with generation-sorted backup root fallback */
    uint64_t fs_root = 0;
    if (p->tree_root_logical != 0) {
        btrfs_key_t rmin = { BTRFS_FS_TREE_OBJECTID, BTRFS_ROOT_ITEM_KEY, 0 };
        btrfs_key_t rmax = { BTRFS_FS_TREE_OBJECTID, BTRFS_ROOT_ITEM_KEY, UINT64_MAX };
        (void)btrfs_walk_range(fs, p->tree_root_logical, 0, &rmin, &rmax, btrfs_root_item_cb, &fs_root);
    }
    if (fs_root != 0 && btrfs_root_node_ok(fs, fs_root)) {
        p->fs_root_logical = fs_root;
    } else {
        uint64_t backup_root = btrfs_find_backup_fs_root(fs, p->metadata_uuid);
        if (backup_root != 0) {
            p->fs_root_logical = backup_root;
        } else {
            p->fs_root_logical = (fs_root != 0) ? fs_root : p->tree_root_logical;
        }
    }
    if (p->fs_root_logical == 0) {
        btrfs_node_cache_free(p);
        btrfs_chunks_free_from(p, 0);
        free(p->chunks);
        free(p);
        fs->priv = NULL;
        return -EINVAL;
    }

    return 0;
}

static void btrfs_unmount(legacyfs_t *fs) {
    btrfs_priv_t *p = (btrfs_priv_t *)fs->priv;
    if (p) {
        btrfs_node_cache_free(p);
        btrfs_chunks_free_from(p, 0);
        free(p->chunks);
        free(p->comp_raw_buf);
        free(p->comp_cache_buf);
        free(p);
        fs->priv = NULL;
    }
}

static uint64_t btrfs_root_ino(const legacyfs_t *fs) {
    const btrfs_priv_t *p = (const btrfs_priv_t *)fs->priv;
    return p ? p->root_dir_oid : BTRFS_FIRST_FREE_OBJECTID;
}

static int btrfs_statfs(legacyfs_t *fs, legacyfs_statfs_t *out) {
    const btrfs_priv_t *p = (const btrfs_priv_t *)fs->priv;
    memset(out, 0, sizeof(*out));
    out->block_size = p->sectorsize;
    out->total_blocks = p->total_bytes / p->sectorsize;
    out->free_blocks = (p->total_bytes > p->bytes_used) ? ((p->total_bytes - p->bytes_used) / p->sectorsize) : 0;
    out->namemax = 255;
    return 0;
}

typedef struct {
    legacyfs_attr_t *out;
    int found;
} btrfs_getattr_ctx_t;

static int btrfs_inode_cb(
    legacyfs_t *fs,
    const btrfs_key_t *key,
    const uint8_t *data,
    uint32_t data_len,
    void *ctx
) {
    (void)fs;
    btrfs_getattr_ctx_t *g = (btrfs_getattr_ctx_t *)ctx;
    if (key->type != BTRFS_INODE_ITEM_KEY || data_len < 160U) return 0;

    legacyfs_attr_t *out = g->out;
    memset(out, 0, sizeof(*out));
    out->ino = key->objectid;
    out->size = lfs_le64(data + 16U);
    out->blocks_512 = lfs_le64(data + 24U) / 512ULL;
    out->nlink = lfs_le32(data + 40U);
    out->uid = lfs_le32(data + 44U);
    out->gid = lfs_le32(data + 48U);
    out->mode = lfs_le32(data + 52U);
    out->ftype = lfs_mode_to_ftype(out->mode);
    out->atime_sec = (int64_t)lfs_le64(data + 112U);
    out->ctime_sec = (int64_t)lfs_le64(data + 124U);
    out->mtime_sec = (int64_t)lfs_le64(data + 136U);
    g->found = 1;
    return 1;
}

static int btrfs_getattr(legacyfs_t *fs, uint64_t ino, legacyfs_attr_t *out) {
    const btrfs_priv_t *p = (const btrfs_priv_t *)fs->priv;
    btrfs_key_t kmin = { ino, BTRFS_INODE_ITEM_KEY, 0 };
    btrfs_key_t kmax = { ino, BTRFS_INODE_ITEM_KEY, UINT64_MAX };
    btrfs_getattr_ctx_t g = { out, 0 };
    int rc = btrfs_walk_range(fs, p->fs_root_logical, 0, &kmin, &kmax, btrfs_inode_cb, &g);
    if (rc < 0) return rc;
    return g.found ? 0 : -ENOENT;
}

static legacyfs_ftype_t btrfs_dir_type_to_ftype(uint8_t dt) {
    switch (dt) {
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

typedef struct {
    legacyfs_readdir_cb cb;
    void *user_ctx;
    int emitted_any;
} btrfs_dir_ctx_t;

static int btrfs_dir_index_cb(
    legacyfs_t *fs,
    const btrfs_key_t *key,
    const uint8_t *data,
    uint32_t data_len,
    void *ctx
) {
    (void)fs;
    btrfs_dir_ctx_t *d = (btrfs_dir_ctx_t *)ctx;
    if ((key->type != BTRFS_DIR_INDEX_KEY && key->type != BTRFS_DIR_ITEM_KEY) || data_len < 30U) return 0;

    uint32_t pos = 0;
    while (pos + 30U <= data_len) {
        btrfs_key_t loc;
        btrfs_parse_key(data + pos, &loc);
        uint16_t xdata_len = lfs_le16(data + pos + 25U);
        uint16_t name_len = lfs_le16(data + pos + 27U);
        uint8_t dtype = data[pos + 29U];
        uint32_t rec_sz = 30U + (uint32_t)name_len + (uint32_t)xdata_len;
        if (name_len == 0 || name_len > 255U || pos + rec_sz > data_len) break;

        char name[256];
        memcpy(name, data + pos + 30U, name_len);
        name[name_len] = '\0';

        /* Only visit actual INODE_ITEM children inside this FS_TREE */
        if (loc.type == BTRFS_INODE_ITEM_KEY) {
            d->emitted_any = 1;
            if (d->cb(d->user_ctx, name, loc.objectid, btrfs_dir_type_to_ftype(dtype)) != 0) {
                return 1;
            }
        }
        pos += rec_sz;
    }
    return 0;
}

static int btrfs_parent_ref_cb(
    legacyfs_t *fs,
    const btrfs_key_t *key,
    const uint8_t *data,
    uint32_t data_len,
    void *ctx
) {
    (void)fs; (void)data; (void)data_len;
    if (key->type != BTRFS_INODE_REF_KEY) return 0;
    *(uint64_t *)ctx = key->offset;
    return 1;
}

static uint64_t btrfs_resolve_parent_ino(legacyfs_t *fs, uint64_t ino) {
    const btrfs_priv_t *p = (const btrfs_priv_t *)fs->priv;
    if (ino == p->root_dir_oid) return p->root_dir_oid;
    uint64_t parent_ino = p->root_dir_oid;
    btrfs_key_t rmin = { ino, BTRFS_INODE_REF_KEY, 0 };
    btrfs_key_t rmax = { ino, BTRFS_INODE_REF_KEY, UINT64_MAX };
    (void)btrfs_walk_range(fs, p->fs_root_logical, 0, &rmin, &rmax, btrfs_parent_ref_cb, &parent_ino);
    return (parent_ino >= BTRFS_FIRST_FREE_OBJECTID) ? parent_ino : p->root_dir_oid;
}

static int btrfs_readdir(legacyfs_t *fs, uint64_t dir_ino, legacyfs_readdir_cb cb, void *user_ctx) {
    const btrfs_priv_t *p = (const btrfs_priv_t *)fs->priv;
    legacyfs_attr_t attr;
    int rc = btrfs_getattr(fs, dir_ino, &attr);
    if (rc != 0) return rc;
    if (attr.ftype != LEGACYFS_FT_DIR) return -ENOTDIR;

    if (cb(user_ctx, ".", dir_ino, LEGACYFS_FT_DIR) != 0) return 0;
    if (cb(user_ctx, "..", btrfs_resolve_parent_ino(fs, dir_ino), LEGACYFS_FT_DIR) != 0) return 0;

    btrfs_dir_ctx_t dctx = { cb, user_ctx, 0 };
    btrfs_key_t imin = { dir_ino, BTRFS_DIR_INDEX_KEY, 0 };
    btrfs_key_t imax = { dir_ino, BTRFS_DIR_INDEX_KEY, UINT64_MAX };
    rc = btrfs_walk_range(fs, p->fs_root_logical, 0, &imin, &imax, btrfs_dir_index_cb, &dctx);
    if (rc < 0) return rc;

    if (!dctx.emitted_any && rc == 0) {
        btrfs_key_t dmin = { dir_ino, BTRFS_DIR_ITEM_KEY, 0 };
        btrfs_key_t dmax = { dir_ino, BTRFS_DIR_ITEM_KEY, UINT64_MAX };
        rc = btrfs_walk_range(fs, p->fs_root_logical, 0, &dmin, &dmax, btrfs_dir_index_cb, &dctx);
        if (rc < 0) return rc;
    }
    return 0;
}

typedef struct {
    const char *target;
    uint64_t found_ino;
    int found;
} btrfs_lookup_ctx_t;

static int btrfs_lookup_cb(void *user_ctx, const char *name, uint64_t ino, legacyfs_ftype_t ftype) {
    (void)ftype;
    btrfs_lookup_ctx_t *ctx = (btrfs_lookup_ctx_t *)user_ctx;
    if (strcmp(name, ctx->target) == 0) {
        ctx->found_ino = ino;
        ctx->found = 1;
        return 1;
    }
    return 0;
}

static int btrfs_any_item_cb(
    legacyfs_t *fs,
    const btrfs_key_t *key,
    const uint8_t *data,
    uint32_t data_len,
    void *ctx
) {
    (void)fs; (void)key; (void)data; (void)data_len;
    *(int *)ctx = 1;
    return 1;
}

static int btrfs_lookup(legacyfs_t *fs, uint64_t dir_ino, const char *name, uint64_t *out_ino) {
    const btrfs_priv_t *p = (const btrfs_priv_t *)fs->priv;
    legacyfs_attr_t attr;
    int rc = btrfs_getattr(fs, dir_ino, &attr);
    if (rc != 0) return rc;
    if (attr.ftype != LEGACYFS_FT_DIR) return -ENOTDIR;

    if (strcmp(name, ".") == 0) {
        *out_ino = dir_ino;
        return 0;
    }
    if (strcmp(name, "..") == 0) {
        *out_ino = btrfs_resolve_parent_ino(fs, dir_ino);
        return 0;
    }

    /* O(log N) hashed BTRFS_DIR_ITEM_KEY lookup */
    uint64_t nhash = btrfs_name_hash(name, strlen(name));
    btrfs_lookup_ctx_t lctx = { name, 0, 0 };
    btrfs_dir_ctx_t dctx = { btrfs_lookup_cb, &lctx, 0 };
    btrfs_key_t hkey = { dir_ino, BTRFS_DIR_ITEM_KEY, nhash };
    rc = btrfs_walk_range(fs, p->fs_root_logical, 0, &hkey, &hkey, btrfs_dir_index_cb, &dctx);
    if (rc < 0) return rc;
    if (lctx.found) {
        *out_ino = lctx.found_ino;
        return 0;
    }

    /* If directory stores standard DIR_ITEM entries, miss at nhash proves -ENOENT.
     * Fall back to DIR_INDEX scan only on synthetic images omitting DIR_ITEM keys. */
    int has_dir_items = 0;
    btrfs_key_t dmin = { dir_ino, BTRFS_DIR_ITEM_KEY, 0 };
    btrfs_key_t dmax = { dir_ino, BTRFS_DIR_ITEM_KEY, UINT64_MAX };
    rc = btrfs_walk_range(fs, p->fs_root_logical, 0, &dmin, &dmax, btrfs_any_item_cb, &has_dir_items);
    if (rc < 0) return rc;
    if (has_dir_items) return -ENOENT;

    btrfs_key_t imin = { dir_ino, BTRFS_DIR_INDEX_KEY, 0 };
    btrfs_key_t imax = { dir_ino, BTRFS_DIR_INDEX_KEY, UINT64_MAX };
    rc = btrfs_walk_range(fs, p->fs_root_logical, 0, &imin, &imax, btrfs_dir_index_cb, &dctx);
    if (rc < 0) return rc;
    if (!lctx.found) return -ENOENT;
    *out_ino = lctx.found_ino;
    return 0;
}

typedef struct {
    uint64_t req_off;
    size_t req_len;
    uint8_t *dst;
    int err;
} btrfs_read_ctx_t;

static int btrfs_extent_cb(
    legacyfs_t *fs,
    const btrfs_key_t *key,
    const uint8_t *data,
    uint32_t data_len,
    void *ctx
) {
    btrfs_read_ctx_t *r = (btrfs_read_ctx_t *)ctx;
    if (key->type != BTRFS_EXTENT_DATA_KEY || data_len < 21U) return 0;

    uint64_t ext_file_off = key->offset;
    uint64_t ram_bytes = lfs_le64(data + 8U);
    uint8_t comp = data[16U];
    uint8_t etype = data[20U];
    uint64_t req_end = r->req_off + r->req_len;

    if (etype == 0) { /* INLINE */
        const btrfs_priv_t *p = (const btrfs_priv_t *)fs->priv;
        uint32_t inline_sz = data_len - 21U;
        uint64_t ext_len = (comp == 0) ? inline_sz : ram_bytes;
        if (ext_len > (1ULL << 20) || ext_len > UINT64_MAX - ext_file_off) return 0;
        if (ext_file_off >= req_end || ext_file_off + ext_len <= r->req_off) return 0;

        uint8_t *plain = NULL;
        const uint8_t *src = data + 21U;
        if (comp == BTRFS_COMPRESS_ZLIB || comp == BTRFS_COMPRESS_ZSTD) {
            if (ext_len == 0) { r->err = -EIO; return 1; }
            /* Linux Btrfs may compress a full sector/page into an inline extent while
             * storing the true logical length in ram_bytes; size the decode buffer up to sectorsize. */
            uint64_t ssz = p->sectorsize ? (uint64_t)p->sectorsize : 4096ULL;
            uint64_t dec_cap = ((ext_len + ssz - 1ULL) / ssz) * ssz;
            if (dec_cap > (1ULL << 20)) dec_cap = (1ULL << 20);
            plain = (uint8_t *)malloc((size_t)dec_cap);
            if (!plain) { r->err = -ENOMEM; return 1; }
            size_t dlen = 0U;
            if (comp == BTRFS_COMPRESS_ZLIB) {
                uLongf zlen = (uLongf)dec_cap;
                if (uncompress(plain, &zlen, src, inline_sz) != Z_OK) {
                    free(plain);
                    r->err = -EIO;
                    return 1;
                }
                dlen = (size_t)zlen;
            } else {
                int zrc = lfs_zstd_decompress(src, inline_sz, plain, (size_t)dec_cap, &dlen);
                if (zrc != 0) {
                    free(plain);
                    r->err = (zrc == -ENOMEM) ? -ENOMEM : -EIO;
                    return 1;
                }
            }
            src = plain;
            if ((uint64_t)dlen < ext_len) ext_len = (uint64_t)dlen;
        } else if (comp != BTRFS_COMPRESS_NONE) {
            r->err = -ENOTSUP;
            return 1;
        }

        uint64_t ov_start = (r->req_off > ext_file_off) ? r->req_off : ext_file_off;
        uint64_t ov_end = (req_end < ext_file_off + ext_len) ? req_end : (ext_file_off + ext_len);
        if (ov_end > ov_start) {
            memcpy(r->dst + (ov_start - r->req_off), src + (ov_start - ext_file_off), (size_t)(ov_end - ov_start));
        }
        free(plain);
        return 0;
    }

    if ((etype != 1 && etype != 2) || data_len < 53U) return 0;
    uint64_t disk_bytenr = lfs_le64(data + 21U);
    uint64_t disk_num_bytes = lfs_le64(data + 29U);
    uint64_t inner_off = lfs_le64(data + 37U);
    uint64_t num_bytes = lfs_le64(data + 45U);

    if (num_bytes == 0 || num_bytes > UINT64_MAX - ext_file_off) return 0;
    if (ext_file_off >= req_end || ext_file_off + num_bytes <= r->req_off) return 0;
    if (disk_bytenr == 0 || etype == 2) {
        /* Sparse hole or unwritten prealloc extent */
        return 0;
    }

    uint64_t ov_start = (r->req_off > ext_file_off) ? r->req_off : ext_file_off;
    uint64_t ov_end = (req_end < ext_file_off + num_bytes) ? req_end : (ext_file_off + num_bytes);
    size_t copy_len = (size_t)(ov_end - ov_start);

    if (comp == 0) {
        uint64_t rel = ov_start - ext_file_off;
        if (inner_off > UINT64_MAX - disk_bytenr ||
            rel > UINT64_MAX - (disk_bytenr + inner_off)) {
            r->err = -EIO;
            return 1;
        }
        uint64_t logical_pos = disk_bytenr + inner_off + rel;
        int rc = btrfs_read_logical(fs, logical_pos, copy_len, r->dst + (ov_start - r->req_off));
        if (rc != 0) {
            r->err = rc;
            return 1;
        }
        return 0;
    }

    if (comp == BTRFS_COMPRESS_ZLIB || comp == BTRFS_COMPRESS_ZSTD) {
        btrfs_priv_t *p = (btrfs_priv_t *)fs->priv;
        if (disk_num_bytes == 0 || disk_num_bytes > (4ULL << 20) ||
            ram_bytes == 0 || ram_bytes > (16ULL << 20)) {
            r->err = -EIO;
            return 1;
        }
        uint64_t ssz = p->sectorsize ? (uint64_t)p->sectorsize : 4096ULL;
        uint64_t dec_cap = ((ram_bytes + ssz - 1ULL) / ssz) * ssz;
        if (dec_cap > (16ULL << 20)) dec_cap = (16ULL << 20);
        size_t need_raw = (size_t)disk_num_bytes;
        size_t need_dec = (size_t)dec_cap;

        if (!(p->comp_cache_valid &&
              p->comp_cache_bytenr == disk_bytenr &&
              p->comp_cache_disk_bytes == disk_num_bytes &&
              p->comp_cache_type == comp &&
              p->comp_cache_cap >= need_dec)) {
            if (need_raw > p->comp_raw_cap) {
                uint8_t *nb = (uint8_t *)realloc(p->comp_raw_buf, need_raw);
                if (!nb) {
                    r->err = -ENOMEM;
                    return 1;
                }
                p->comp_raw_buf = nb;
                p->comp_raw_cap = need_raw;
            }
            if (need_dec > p->comp_cache_cap) {
                uint8_t *nb = (uint8_t *)realloc(p->comp_cache_buf, need_dec);
                if (!nb) {
                    r->err = -ENOMEM;
                    return 1;
                }
                p->comp_cache_buf = nb;
                p->comp_cache_cap = need_dec;
            }
            p->comp_cache_valid = 0;
            int rc = btrfs_read_logical(fs, disk_bytenr, need_raw, p->comp_raw_buf);
            if (rc != 0) {
                r->err = rc;
                return 1;
            }
            size_t dlen = 0U;
            int dec_ok = 0;
            if (comp == BTRFS_COMPRESS_ZLIB) {
                uLongf zlen = (uLongf)p->comp_cache_cap;
                if (uncompress(p->comp_cache_buf, &zlen, p->comp_raw_buf, (uLong)need_raw) == Z_OK) {
                    dlen = (size_t)zlen;
                    dec_ok = 1;
                }
            } else {
                if (lfs_zstd_decompress(p->comp_raw_buf, need_raw, p->comp_cache_buf, p->comp_cache_cap, &dlen) == 0) {
                    dec_ok = 1;
                }
            }
            if (!dec_ok) {
                r->err = -EIO;
                return 1;
            }
            p->comp_cache_bytenr = disk_bytenr;
            p->comp_cache_disk_bytes = disk_num_bytes;
            p->comp_cache_len = dlen;
            p->comp_cache_type = comp;
            p->comp_cache_valid = 1;
        }

        uint64_t rel = ov_start - ext_file_off;
        size_t dlen = p->comp_cache_len;
        if (inner_off <= (uint64_t)dlen &&
            rel <= (uint64_t)dlen - inner_off &&
            (uint64_t)copy_len <= (uint64_t)dlen - inner_off - rel) {
            memcpy(r->dst + (ov_start - r->req_off),
                   p->comp_cache_buf + inner_off + rel,
                   copy_len);
        } else {
            r->err = -EIO;
        }
        return (r->err != 0) ? 1 : 0;
    }

    r->err = -ENOTSUP;
    return 1;
}

static int btrfs_read_extents(
    legacyfs_t *fs,
    uint64_t ino,
    legacyfs_ftype_t expected_ft,
    uint64_t offset,
    size_t length,
    void *buffer,
    size_t *out_read
) {
    const btrfs_priv_t *p = (const btrfs_priv_t *)fs->priv;
    legacyfs_attr_t attr;
    int rc = btrfs_getattr(fs, ino, &attr);
    if (rc != 0) return rc;
    if (attr.ftype != expected_ft) {
        return (expected_ft == LEGACYFS_FT_SYMLINK) ? -EINVAL : -EISDIR;
    }
    if (offset >= attr.size || length == 0) {
        *out_read = 0;
        return 0;
    }

    size_t to_read = (attr.size - offset < (uint64_t)length) ? (size_t)(attr.size - offset) : length;
    memset(buffer, 0, to_read);

    uint64_t seek_off = 0;
    rc = btrfs_find_extent_seek_offset(fs, ino, offset, &seek_off);
    if (rc != 0) return rc;

    btrfs_read_ctx_t rctx = { offset, to_read, (uint8_t *)buffer, 0 };
    btrfs_key_t emin = { ino, BTRFS_EXTENT_DATA_KEY, seek_off };
    btrfs_key_t emax = { ino, BTRFS_EXTENT_DATA_KEY, offset + (uint64_t)to_read - 1ULL };
    rc = btrfs_walk_range(fs, p->fs_root_logical, 0, &emin, &emax, btrfs_extent_cb, &rctx);
    if (rctx.err != 0) return rctx.err;
    if (rc < 0) return rc;

    *out_read = to_read;
    return 0;
}

static int btrfs_read(legacyfs_t *fs, uint64_t ino, uint64_t offset, size_t length, void *buffer, size_t *out_read) {
    return btrfs_read_extents(fs, ino, LEGACYFS_FT_REG, offset, length, buffer, out_read);
}

static int btrfs_readlink(legacyfs_t *fs, uint64_t ino, char *buffer, size_t buffer_size, size_t *out_len) {
    if (!buffer || buffer_size == 0) return -EINVAL;
    size_t got = 0;
    int rc = btrfs_read_extents(fs, ino, LEGACYFS_FT_SYMLINK, 0, buffer_size - 1U, buffer, &got);
    if (rc != 0) return rc;
    buffer[got] = '\0';
    if (out_len) *out_len = got;
    return 0;
}

const legacyfs_ops_t lfs_btrfs_ops = {
    .mount    = btrfs_mount,
    .unmount  = btrfs_unmount,
    .root_ino = btrfs_root_ino,
    .statfs   = btrfs_statfs,
    .getattr  = btrfs_getattr,
    .readdir  = btrfs_readdir,
    .lookup   = btrfs_lookup,
    .read     = btrfs_read,
    .readlink = btrfs_readlink,
};
