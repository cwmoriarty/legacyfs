# legacyfs

`legacyfs` is a portable, bounds-checked C11 library (`liblegacyfs.a`), command-line inspector (`legacyfs`), and read-only FUSE3 / FUSE-T driver (`legacyfs-mount`) for mounting and reading archival, embedded, and legacy filesystems in user space on macOS and Linux.

## Capabilities

### Read-Only Mount and Extraction (16 Filesystem Families)
Full superblock validation, directory listing, path lookup, symlink resolution, and file reading:
- **Bcachefs** (superblock `bch_sb_field` clean/members parsing, multi-level `btree_node` / `bset` traversal with packed & unpacked `bkey` records, `inode` / `inode_v2` / `inode_v3` varints, `dirent`, `inline_data`, and `extent` with `LZ4` / `gzip` decompression)
- **OpenZFS** (multi-vdev striped pools, mirrored vdevs with failover, and `RAID-Z1` / `RAID-Z2` with XOR parity reconstruction; vdev XDR `nvlist` metadata, uberblock ring selection, Fletcher-2 / Fletcher-4 / SHA-256 verification, `LZ4` / `LZJB` / `zlib` / `ZLE` decompression, MicroZAP and FatZAP directories, MOS -> DSL -> ZPL dataset traversal, and `SA` / `znode` attributes)
- **F2FS** (dual checkpoint validation, `CURSEG_HOT_DATA` and compact summary NAT journals, 2-copy NAT blocks, `extra_attr` and inline data/dentries, multi-block hash-bucket directories, and direct/indirect node trees)
- **Btrfs** (`sys_chunk_array` and `CHUNK_TREE` logical-to-physical mapping, multi-level `FS_TREE` traversal, inline and regular extents, and transparent `zlib` decompression)
- **XFS** (`v4` and `v5` allocation groups, shortform and block/leaf directories, `bmbt` extents, and `BMAP`/`BMA3` B+tree forks)
- **UDF** (`1.02` through `2.60`, File Entry and Extended File Entry, OSTA CS0 8-bit and UTF-16BE filenames, inline/short/long descriptors, and `PathComponent` symlinks)
- **ReiserFS** (`3.5` and `3.6`, balanced S+tree traversal, tail-packed direct items, and indirect blocks — removed from mainline Linux in 6.13)
- **UFS / FFS** (`UFS1` and `UFS2` BSD Fast File System, direct and indirect blocks, fast inline symlinks)
- **JFS** (`JFS1` IBM Journaled File System, fileset inode allocation maps, inline and B+tree directories, `xtree` file extents)
- **SquashFS** (`4.0`, uncompressed and `zlib`-compressed metadata, data blocks, and tail fragments)
- **EROFS** (`1.0`, compact 32B and extended 64B inodes, flat-plain and flat-inline tail-packed layouts)
- **ISO9660** (ECMA-119 with POSIX Rock Ridge `PX`, `NM`, and `SL` extensions)
- **CramFS** (little-endian Compressed ROMFS with `zlib` page decompression)
- **ROMFS** (`-rom1fs-` big-endian header chain including hardlink resolution)
- **Minix** (`v1`, `v2`, and `v3` with 14/30/60-character directory entries and indirect zones)
- **SysV** (System V filesystem with 24-bit packed block pointers and indirect blocks)

### Superblock and Container Identification (`legacyfs_probe`, 37 Formats Total)
In addition to the 16 mountable families above, `legacyfs_probe` identifies and extracts metadata (version, label, UUID, block size, and capacity) for:
`Reiser4`, `NILFS2`, `GFS2`, `OCFS2`, `BeFS`, `HPFS`, `Amiga AFFS`, `Classic Mac HFS`, `VMware VMFS`, `Microsoft ReFS`, `Wii WBFS`, `Xbox FATX`, `QNX4`, `QNX6`, `JFFS2`, `UBIFS`, `LUKS1`, `LUKS2`, `LVM2`, `Linux MD RAID`, and `Linux Swap`.

## Install and Build

### Homebrew (macOS and Linux)

```bash
brew install cwmoriarty/tap/legacyfs
```

### Prebuilt Linux Packages (`.deb` and Portable `.tar.gz`)

Install the prebuilt `amd64` or `arm64` Debian/Ubuntu package or portable Linux archive from [Releases](https://github.com/cwmoriarty/legacyfs/releases):

```bash
sudo apt install ./legacyfs_0.5.0_amd64.deb

# Standard Linux mount(8) and /etc/fstab helpers are installed into /usr/sbin
# (restoring user-space read-only support for ReiserFS removed in Linux 6.13, SysV removed in Linux 6.15, Bcachefs, and out-of-tree OpenZFS pools):
sudo mount -t reiserfs /dev/sdb1 /mnt/archive -o ro,uid=1000
sudo mount -t bcachefs /dev/sdc1 /mnt/bcache -o ro,uid=1000
sudo mount -t zfs /dev/sdd1,/dev/sde1,/dev/sdf1 /mnt/tank -o ro,uid=1000
```

### Build from Source

Build the static library, CLI, and FUSE3 driver (auto-detects Linux `libfuse3` and macOS `FUSE-T`):

```bash
make
```

Run the synthetic filesystem image test suite and sanitizer checks:

```bash
make check
make check-asan
make check-fuzz
```

Install headers, `liblegacyfs.a`, `legacyfs`, `legacyfs-mount`, and per-format aliases (`fuse-bcachefs`, `fuse-zfs`, `fuse-f2fs`, `fuse-btrfs`, `fuse-xfs`, `fuse-udf`, `fuse-reiserfs`, `fuse-ufs`, `fuse-jfs`, `fuse-squashfs`, `fuse-erofs`, `fuse-iso9660`, `fuse-cramfs`, `fuse-romfs`, `fuse-minix`, `fuse-sysv`):

```bash
sudo make install PREFIX=/usr/local
```

## Usage

Inspect an image or block device:

```bash
legacyfs probe disk.img
legacyfs probe --json disk.img
```

Browse or extract files without mounting (supports multi-device pools via comma-separated paths or `--extra-dev`):

```bash
legacyfs ls disk.img /
legacyfs cat disk.img /etc/hostname
legacyfs extract disk.img ./recovered_files

# Multi-vdev OpenZFS pool (stripe, mirror, RAID-Z1/Z2):
legacyfs ls disk0.img,disk1.img,disk2.img /
legacyfs cat disk0.img --extra-dev disk1.img --extra-dev disk2.img /pool.txt
```

Mount read-only via FUSE3 (Linux) or FUSE-T (macOS):

```bash
fuse-reiserfs disk.img /mnt/reiser
fuse-bcachefs bcache.img /mnt/bcache
fuse-zfs disk0.img,disk1.img,disk2.img /mnt/tank
```

## Downstream Integrations

- **[Montserrat](https://github.com/cwmoriarty/montserrat):** Uses `CLegacyFS` and `legacyfs-mount` for superblock identification across 37 formats and read-only macOS FUSE-T / FSKit mounting.
- **[TestDisk-NG](https://github.com/cwmoriarty/TestDisk-NG):** Links `liblegacyfs.a` so `[P] List Files` and `[C] Copy` can browse and recover files directly from Bcachefs, OpenZFS, F2FS, Btrfs, XFS, UDF, ReiserFS, UFS/UFS2, JFS, SquashFS, EROFS, ISO9660, CramFS, ROMFS, Minix, and SysV partitions.

## License

MIT License.
