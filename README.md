# legacyfs

Safely inspect, mount, and copy files from 16 Linux, BSD, Unix, and archival filesystems in user space on **Linux** and **macOS** — no kernel drivers required.

## Quick Start

### Homebrew (macOS and Linux)
```bash
brew install cwmoriarty/tap/legacyfs
```

> [!NOTE]
> If Homebrew says `Refusing to load formula ... from untrusted tap`, trust the tap once, then install again:
> ```bash
> brew trust cwmoriarty/tap
> ```

### Debian / Ubuntu (`.deb`)
Download `legacyfs_0.7.1_amd64.deb` or `legacyfs_0.7.1_arm64.deb` from [Releases](https://github.com/cwmoriarty/legacyfs/releases/latest):
```bash
sudo apt install ./legacyfs_0.7.1_amd64.deb
```
Standard Linux `mount` helpers are installed in `/usr/sbin` (restoring user-space mounting for `ReiserFS` removed in Linux 6.13, `SysV` removed in Linux 6.15, `Bcachefs`, `F2FS`, and `OpenZFS`):
```bash
sudo mount -t reiserfs /dev/sdb1 /mnt/archive -o ro,uid=1000
sudo mount -t bcachefs /dev/sdc1 /mnt/bcache -o ro,uid=1000
sudo mount -t zfs /dev/sdd1 /mnt/tank -o ro,uid=1000
```

## Common Commands

```bash
# Identify any disk image or partition (37 formats)
legacyfs probe disk.img
legacyfs probe --json disk.img

# Browse or extract files without mounting
legacyfs ls disk.img /
legacyfs cat disk.img /etc/hostname
legacyfs extract disk.img ./recovered_files

# Open a multi-disk OpenZFS or Btrfs pool (stripe, mirror, RAID0/1/10/5/6, RAID-Z1/Z2)
legacyfs ls disk1.img,disk2.img,disk3.img /

# Mount read-only via FUSE3 (Linux) or FUSE-T (macOS)
fuse-reiserfs disk.img /mnt/reiser
fuse-bcachefs disk.img /mnt/bcache
fuse-btrfs disk1.img,disk2.img,disk3.img /mnt/btrfs
fuse-zfs disk1.img,disk2.img,disk3.img /mnt/tank
```

## Supported Formats

### Read-Only Mount & Extract (16 Formats)
- **Modern Linux & Pools:** `Bcachefs` (LZ4, GZIP, and Zstd extents), `F2FS`, `OpenZFS` (single-disk, multi-vdev stripe, mirror failover, RAID-Z1/Z2 with GF(2^8) P+Q parity recovery for up to 2 missing or corrupted disks, LZ4/LZJB/GZIP/ZLE/Zstd decompression), `Btrfs` (single and multi-device pools across SINGLE/DUP/RAID0/RAID1/RAID1C3/RAID1C4/RAID10/RAID5/RAID6 with degraded P+Q recovery, CRC32C/xxHash64 mirror failover, Zlib/Zstd extents), `XFS`
- **Archival & Unix:** `ReiserFS` (3.5/3.6), `UFS/UFS2`, `JFS`, `Minix` (v1–v3), `SysV`
- **Optical & Embedded:** `UDF` (1.02–2.60), `ISO9660` (Rock Ridge), `SquashFS` (4.0, Zlib/Zstd), `EROFS`, `CramFS`, `ROMFS`

### Superblock & Container Identification (37 Formats Total)
In addition to the 16 mountable formats above, `legacyfs probe` identifies:
`Reiser4`, `NILFS2`, `GFS2`, `OCFS2`, `BeFS`, `HPFS`, `Amiga AFFS`, `Classic Mac HFS`, `VMware VMFS`, `Microsoft ReFS`, `Wii WBFS`, `Xbox FATX`, `QNX4`, `QNX6`, `JFFS2`, `UBIFS`, `LUKS1`, `LUKS2`, `LVM2`, `Linux MD RAID`, and `Linux Swap`.

## Build and Test from Source

```bash
make
make check
make check-asan
make check-fuzz
sudo make install PREFIX=/usr/local
```

## Used By

- **[Montserrat](https://github.com/cwmoriarty/montserrat):** Powers superblock identification (37 formats) and read-only mounting on macOS.
- **[TestDisk-NG](https://github.com/cwmoriarty/TestDisk-NG):** Powers `[P] List Files` and `[C] Copy` recovery across all 16 formats.

## License

MIT License.
