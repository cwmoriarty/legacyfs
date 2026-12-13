#!/usr/bin/env bash
set -euo pipefail

BIN="${1:-./build/legacyfs}"
if [ ! -x "$BIN" ]; then
    echo "Error: legacyfs binary not found or not executable at: $BIN" >&2
    exit 1
fi
BIN="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"

WORK="$(mktemp -d -t legacyfs-real-linux-XXXXXX)"
MNT="$WORK/mnt"
SRC="$WORK/src"
mkdir -p "$MNT" "$SRC/subdir"

LOOPS=()
ACTIVE_MNT=""
ACTIVE_ZPOOL=""
VERIFIED=()
SKIPPED=()

cleanup() {
    set +e
    if [ -n "$ACTIVE_ZPOOL" ]; then
        sudo zpool destroy -f "$ACTIVE_ZPOOL" >/dev/null 2>&1 || true
        ACTIVE_ZPOOL=""
    fi
    if [ -n "$ACTIVE_MNT" ]; then
        sudo umount "$ACTIVE_MNT" >/dev/null 2>&1 || true
        ACTIVE_MNT=""
    fi
    for lo in "${LOOPS[@]}"; do
        if [ -n "$lo" ]; then
            sudo losetup -d "$lo" >/dev/null 2>&1 || true
        fi
    done
    LOOPS=()
    rm -rf "$WORK"
}
trap cleanup EXIT

detach_loops() {
    for lo in "${LOOPS[@]}"; do
        if [ -n "$lo" ]; then
            sudo losetup -d "$lo"
        fi
    done
    LOOPS=()
}

umount_clean() {
    sync
    sudo umount "$MNT"
    ACTIVE_MNT=""
}

has_kernel_fs() {
    local fstype="$1"
    if grep -qw "$fstype" /proc/filesystems 2>/dev/null; then
        return 0
    fi
    sudo modprobe "$fstype" >/dev/null 2>&1 || true
    grep -qw "$fstype" /proc/filesystems 2>/dev/null
}

# Build deterministic test fixture payload:
# - small.txt: 60B (inline / tail-packed)
# - compressible.txt: ~262 KiB repeating text (>128 KiB, multi-extent Zstd/Zlib)
# - striped.bin: 640 KiB high-entropy stream (incompressible -> 10 x 64 KiB stripes across all 4 RAID disks/rotations)
# - subdir/nested.txt: nested file
# - link.txt -> small.txt: relative symlink
printf 'legacyfs real Linux image verification payload - small file\n' > "$SRC/small.txt"
printf 'nested directory verification payload inside subdir\n' > "$SRC/subdir/nested.txt"
ln -s small.txt "$SRC/link.txt"

python3 - "$SRC/compressible.txt" "$SRC/striped.bin" <<'PY'
import hashlib, sys

comp_path, stripe_path = sys.argv[1], sys.argv[2]
with open(comp_path, "wb") as f:
    for i in range(4096):
        f.write(f"legacyfs-compressible-line-{i:05d}-abcdefghijklmnopqrstuvwxyz0123456789\n".encode("ascii"))

with open(stripe_path, "wb") as f:
    total = 640 * 1024
    written = 0
    ctr = 0
    while written < total:
        blk = hashlib.sha256(f"legacyfs-stripe-{ctr}".encode("ascii")).digest()
        take = min(len(blk), total - written)
        f.write(blk[:take])
        written += take
        ctr += 1
PY

SHA_SMALL="$(sha256sum "$SRC/small.txt" | awk '{print $1}')"
SHA_COMP="$(sha256sum "$SRC/compressible.txt" | awk '{print $1}')"
SHA_STRIPE="$(sha256sum "$SRC/striped.bin" | awk '{print $1}')"
SHA_NESTED="$(sha256sum "$SRC/subdir/nested.txt" | awk '{print $1}')"

verify_target() {
    local label="$1"
    local target="$2"
    local check_symlink="${3:-1}"
    local ext_dir="$WORK/extract"

    echo "=== Verifying: $label ==="
    "$BIN" ls "$target" / >/dev/null
    "$BIN" ls "$target" /subdir >/dev/null

    local got_small got_comp got_stripe got_nested
    got_small="$("$BIN" cat "$target" /small.txt | sha256sum | awk '{print $1}')"
    got_comp="$("$BIN" cat "$target" /compressible.txt | sha256sum | awk '{print $1}')"
    got_stripe="$("$BIN" cat "$target" /striped.bin | sha256sum | awk '{print $1}')"
    got_nested="$("$BIN" cat "$target" /subdir/nested.txt | sha256sum | awk '{print $1}')"

    [ "$got_small" = "$SHA_SMALL" ]   || { echo "FAIL [$label]: small.txt sha256 mismatch ($got_small != $SHA_SMALL)" >&2; exit 1; }
    [ "$got_comp" = "$SHA_COMP" ]     || { echo "FAIL [$label]: compressible.txt sha256 mismatch ($got_comp != $SHA_COMP)" >&2; exit 1; }
    [ "$got_stripe" = "$SHA_STRIPE" ] || { echo "FAIL [$label]: striped.bin sha256 mismatch ($got_stripe != $SHA_STRIPE)" >&2; exit 1; }
    [ "$got_nested" = "$SHA_NESTED" ] || { echo "FAIL [$label]: subdir/nested.txt sha256 mismatch ($got_nested != $SHA_NESTED)" >&2; exit 1; }

    rm -rf "$ext_dir"
    "$BIN" extract "$target" "$ext_dir"
    [ "$(sha256sum "$ext_dir/small.txt" | awk '{print $1}')" = "$SHA_SMALL" ] || { echo "FAIL [$label]: extract small.txt mismatch" >&2; exit 1; }
    [ "$(sha256sum "$ext_dir/compressible.txt" | awk '{print $1}')" = "$SHA_COMP" ] || { echo "FAIL [$label]: extract compressible.txt mismatch" >&2; exit 1; }
    [ "$(sha256sum "$ext_dir/striped.bin" | awk '{print $1}')" = "$SHA_STRIPE" ] || { echo "FAIL [$label]: extract striped.bin mismatch" >&2; exit 1; }
    [ "$(sha256sum "$ext_dir/subdir/nested.txt" | awk '{print $1}')" = "$SHA_NESTED" ] || { echo "FAIL [$label]: extract subdir/nested.txt mismatch" >&2; exit 1; }

    if [ "$check_symlink" = "1" ]; then
        local lnk
        lnk="$(readlink "$ext_dir/link.txt")"
        [ "$lnk" = "small.txt" ] || { echo "FAIL [$label]: symlink mismatch ('$lnk' != 'small.txt')" >&2; exit 1; }
    fi

    rm -rf "$ext_dir"
    echo "PASS: $label"
    VERIFIED+=("$label")
}

populate_mount() {
    sudo cp -a "$SRC/." "$MNT/"
    sync
}

# Reusable zeroed disk image for degraded-slot tests
ZERO_IMG="$WORK/zero.img"
truncate -s 256M "$ZERO_IMG"

# 1. Btrfs single + Zstd (compress-force=zstd)
echo "--- Creating Btrfs single (compress-force=zstd) ---"
IMG="$WORK/btrfs_zstd.img"
truncate -s 256M "$IMG"
mkfs.btrfs -q -f -L BTRFS_ZSTD "$IMG"
LO0="$(sudo losetup --show -f "$IMG")"; LOOPS=("$LO0")
sudo mount -t btrfs -o compress-force=zstd "$LO0" "$MNT"; ACTIVE_MNT="$MNT"
populate_mount
umount_clean
detach_loops
verify_target "Btrfs single (compress-force=zstd)" "$IMG"
rm -f "$IMG"

# Helper to build a multi-device Btrfs pool on N loop images
make_btrfs_pool() {
    local prefix="$1"
    local ndisks="$2"
    local data_prof="$3"
    local meta_prof="$4"
    local imgs=()
    LOOPS=()
    for i in $(seq 1 "$ndisks"); do
        local f="$WORK/${prefix}_${i}.img"
        truncate -s 256M "$f"
        imgs+=("$f")
        local lo
        lo="$(sudo losetup --show -f "$f")"
        LOOPS+=("$lo")
    done
    sudo mkfs.btrfs -q -f -d "$data_prof" -m "$meta_prof" "${LOOPS[@]}"
    sudo btrfs device scan "${LOOPS[@]}" >/dev/null 2>&1 || true
    sudo mount -t btrfs -o compress=zstd "${LOOPS[0]}" "$MNT"; ACTIVE_MNT="$MNT"
    populate_mount
    umount_clean
    detach_loops
}

# 2. Btrfs 4-disk RAID0
echo "--- Creating Btrfs 4-disk RAID0 ---"
make_btrfs_pool btrfs_r0 4 raid0 raid1
verify_target "Btrfs 4-disk RAID0 (healthy)" \
    "$WORK/btrfs_r0_1.img,$WORK/btrfs_r0_2.img,$WORK/btrfs_r0_3.img,$WORK/btrfs_r0_4.img"
rm -f "$WORK"/btrfs_r0_*.img

# 3. Btrfs 4-disk RAID1 (healthy + degraded 1 missing + zeroed slot 0)
echo "--- Creating Btrfs 4-disk RAID1 ---"
make_btrfs_pool btrfs_r1 4 raid1 raid1
verify_target "Btrfs 4-disk RAID1 (healthy)" \
    "$WORK/btrfs_r1_1.img,$WORK/btrfs_r1_2.img,$WORK/btrfs_r1_3.img,$WORK/btrfs_r1_4.img"
verify_target "Btrfs 4-disk RAID1 (degraded: missing disk 1)" \
    "$WORK/btrfs_r1_2.img,$WORK/btrfs_r1_3.img,$WORK/btrfs_r1_4.img"
verify_target "Btrfs 4-disk RAID1 (degraded: zeroed disk 1)" \
    "$ZERO_IMG,$WORK/btrfs_r1_2.img,$WORK/btrfs_r1_3.img,$WORK/btrfs_r1_4.img"
rm -f "$WORK"/btrfs_r1_*.img

# 4. Btrfs 3-disk RAID1C3 (healthy + degraded 2 missing)
echo "--- Creating Btrfs 3-disk RAID1C3 ---"
make_btrfs_pool btrfs_r1c3 3 raid1c3 raid1c3
verify_target "Btrfs 3-disk RAID1C3 (healthy)" \
    "$WORK/btrfs_r1c3_1.img,$WORK/btrfs_r1c3_2.img,$WORK/btrfs_r1c3_3.img"
verify_target "Btrfs 3-disk RAID1C3 (degraded: 2 missing)" \
    "$WORK/btrfs_r1c3_3.img"
rm -f "$WORK"/btrfs_r1c3_*.img

# 5. Btrfs 4-disk RAID10 (healthy + degraded 1 missing)
echo "--- Creating Btrfs 4-disk RAID10 ---"
make_btrfs_pool btrfs_r10 4 raid10 raid1
verify_target "Btrfs 4-disk RAID10 (healthy)" \
    "$WORK/btrfs_r10_1.img,$WORK/btrfs_r10_2.img,$WORK/btrfs_r10_3.img,$WORK/btrfs_r10_4.img"
verify_target "Btrfs 4-disk RAID10 (degraded: missing disk 1)" \
    "$WORK/btrfs_r10_2.img,$WORK/btrfs_r10_3.img,$WORK/btrfs_r10_4.img"
rm -f "$WORK"/btrfs_r10_*.img

# 6. Btrfs 4-disk RAID5 (healthy + every single-disk failure + zeroed slot 0)
echo "--- Creating Btrfs 4-disk RAID5 ---"
make_btrfs_pool btrfs_r5 4 raid5 raid1
verify_target "Btrfs 4-disk RAID5 (healthy)" \
    "$WORK/btrfs_r5_1.img,$WORK/btrfs_r5_2.img,$WORK/btrfs_r5_3.img,$WORK/btrfs_r5_4.img"
verify_target "Btrfs 4-disk RAID5 (degraded: missing disk 1)" \
    "$WORK/btrfs_r5_2.img,$WORK/btrfs_r5_3.img,$WORK/btrfs_r5_4.img"
verify_target "Btrfs 4-disk RAID5 (degraded: missing disk 2)" \
    "$WORK/btrfs_r5_1.img,$WORK/btrfs_r5_3.img,$WORK/btrfs_r5_4.img"
verify_target "Btrfs 4-disk RAID5 (degraded: missing disk 3)" \
    "$WORK/btrfs_r5_1.img,$WORK/btrfs_r5_2.img,$WORK/btrfs_r5_4.img"
verify_target "Btrfs 4-disk RAID5 (degraded: missing disk 4)" \
    "$WORK/btrfs_r5_1.img,$WORK/btrfs_r5_2.img,$WORK/btrfs_r5_3.img"
verify_target "Btrfs 4-disk RAID5 (degraded: zeroed disk 1)" \
    "$ZERO_IMG,$WORK/btrfs_r5_2.img,$WORK/btrfs_r5_3.img,$WORK/btrfs_r5_4.img"
rm -f "$WORK"/btrfs_r5_*.img

# 7. Btrfs 4-disk RAID6 (data=raid6, meta=raid6: healthy + 1 missing + ALL 6 pairs of 2 missing!)
echo "--- Creating Btrfs 4-disk RAID6 (data+meta RAID6) ---"
make_btrfs_pool btrfs_r6 4 raid6 raid6
verify_target "Btrfs 4-disk RAID6 (healthy)" \
    "$WORK/btrfs_r6_1.img,$WORK/btrfs_r6_2.img,$WORK/btrfs_r6_3.img,$WORK/btrfs_r6_4.img"
verify_target "Btrfs 4-disk RAID6 (degraded: 1 missing)" \
    "$WORK/btrfs_r6_2.img,$WORK/btrfs_r6_3.img,$WORK/btrfs_r6_4.img"
verify_target "Btrfs 4-disk RAID6 (degraded: 2 missing - keep 1,2)" \
    "$WORK/btrfs_r6_1.img,$WORK/btrfs_r6_2.img"
verify_target "Btrfs 4-disk RAID6 (degraded: 2 missing - keep 1,3)" \
    "$WORK/btrfs_r6_1.img,$WORK/btrfs_r6_3.img"
verify_target "Btrfs 4-disk RAID6 (degraded: 2 missing - keep 1,4)" \
    "$WORK/btrfs_r6_1.img,$WORK/btrfs_r6_4.img"
verify_target "Btrfs 4-disk RAID6 (degraded: 2 missing - keep 2,3)" \
    "$WORK/btrfs_r6_2.img,$WORK/btrfs_r6_3.img"
verify_target "Btrfs 4-disk RAID6 (degraded: 2 missing - keep 2,4)" \
    "$WORK/btrfs_r6_2.img,$WORK/btrfs_r6_4.img"
verify_target "Btrfs 4-disk RAID6 (degraded: 2 missing - keep 3,4)" \
    "$WORK/btrfs_r6_3.img,$WORK/btrfs_r6_4.img"
verify_target "Btrfs 4-disk RAID6 (degraded: 2 zeroed disks)" \
    "$ZERO_IMG,$WORK/btrfs_r6_2.img,$ZERO_IMG,$WORK/btrfs_r6_4.img"
rm -f "$WORK"/btrfs_r6_*.img

# 8. XFS
echo "--- Creating XFS ---"
IMG="$WORK/xfs.img"
truncate -s 320M "$IMG"
mkfs.xfs -q -f -L XFS_TEST "$IMG"
LO0="$(sudo losetup --show -f "$IMG")"; LOOPS=("$LO0")
sudo mount -t xfs "$LO0" "$MNT"; ACTIVE_MNT="$MNT"
populate_mount
umount_clean
detach_loops
verify_target "XFS" "$IMG"
rm -f "$IMG"

# 9. F2FS
if command -v mkfs.f2fs >/dev/null 2>&1 && has_kernel_fs f2fs; then
    echo "--- Creating F2FS ---"
    IMG="$WORK/f2fs.img"
    truncate -s 128M "$IMG"
    mkfs.f2fs -q -f -l F2FS_TEST "$IMG"
    LO0="$(sudo losetup --show -f "$IMG")"; LOOPS=("$LO0")
    sudo mount -t f2fs "$LO0" "$MNT"; ACTIVE_MNT="$MNT"
    populate_mount
    umount_clean
    detach_loops
    verify_target "F2FS" "$IMG"
    rm -f "$IMG"
else
    echo "SKIP: F2FS (mkfs.f2fs or kernel f2fs module unavailable)"
    SKIPPED+=("F2FS")
fi

# 10. SquashFS 4.0 (zlib)
echo "--- Creating SquashFS (zlib) ---"
IMG="$WORK/sqfs_zlib.img"
mksquashfs "$SRC" "$IMG" -comp gzip -noappend -quiet
verify_target "SquashFS 4.0 (zlib)" "$IMG"
rm -f "$IMG"

# 11. SquashFS 4.0 (zstd)
echo "--- Creating SquashFS (zstd) ---"
IMG="$WORK/sqfs_zstd.img"
mksquashfs "$SRC" "$IMG" -comp zstd -noappend -quiet
verify_target "SquashFS 4.0 (zstd)" "$IMG"
rm -f "$IMG"

# 12. EROFS
echo "--- Creating EROFS ---"
IMG="$WORK/erofs.img"
mkfs.erofs -L EROFS_TEST "$IMG" "$SRC" >/dev/null
verify_target "EROFS" "$IMG"
rm -f "$IMG"

# 13. UDF
if command -v mkudffs >/dev/null 2>&1 && has_kernel_fs udf; then
    echo "--- Creating UDF ---"
    IMG="$WORK/udf.img"
    truncate -s 16M "$IMG"
    mkudffs --media-type=hd --blocksize=2048 --lvid=UDF_TEST --vid=UDF_TEST "$IMG" >/dev/null
    LO0="$(sudo losetup --show -f "$IMG")"; LOOPS=("$LO0")
    sudo mount -t udf "$LO0" "$MNT"; ACTIVE_MNT="$MNT"
    populate_mount
    umount_clean
    detach_loops
    verify_target "UDF" "$IMG"
    rm -f "$IMG"
else
    echo "SKIP: UDF (mkudffs or kernel udf module unavailable)"
    SKIPPED+=("UDF")
fi

# 14. ISO9660 + Rock Ridge
echo "--- Creating ISO9660 + Rock Ridge ---"
IMG="$WORK/iso9660.img"
genisoimage -quiet -R -J -V ISO_TEST -o "$IMG" "$SRC"
verify_target "ISO9660 + Rock Ridge" "$IMG"
rm -f "$IMG"

# 15. ROMFS
echo "--- Creating ROMFS ---"
IMG="$WORK/romfs.img"
genromfs -f "$IMG" -d "$SRC" -V ROMFS_TEST
verify_target "ROMFS" "$IMG"
rm -f "$IMG"

# 16. Minix v3
if command -v mkfs.minix >/dev/null 2>&1 && has_kernel_fs minix; then
    echo "--- Creating Minix v3 ---"
    IMG="$WORK/minix3.img"
    truncate -s 8M "$IMG"
    mkfs.minix -3 "$IMG" >/dev/null
    LO0="$(sudo losetup --show -f "$IMG")"; LOOPS=("$LO0")
    sudo mount -t minix "$LO0" "$MNT"; ACTIVE_MNT="$MNT"
    populate_mount
    umount_clean
    detach_loops
    verify_target "Minix v3" "$IMG"
    rm -f "$IMG"
else
    echo "SKIP: Minix v3 (mkfs.minix or kernel minix module unavailable)"
    SKIPPED+=("Minix v3")
fi

# 17. OpenZFS (optional: runs when zfs kernel module + zpool CLI are available)
if command -v zpool >/dev/null 2>&1 && has_kernel_fs zfs; then
    echo "--- Creating OpenZFS single + 4-disk RAID-Z2 ---"
    Z1="$WORK/zfs_single.img"
    truncate -s 128M "$Z1"
    ZNAME="lfstest_$$"
    sudo zpool create -f -m "$MNT" -o ashift=12 "$ZNAME" "$Z1"
    ACTIVE_ZPOOL="$ZNAME"
    populate_mount
    sudo zpool export "$ZNAME"
    ACTIVE_ZPOOL=""
    verify_target "OpenZFS single" "$Z1"
    rm -f "$Z1"

    Z4_1="$WORK/zfs_rz2_1.img"
    Z4_2="$WORK/zfs_rz2_2.img"
    Z4_3="$WORK/zfs_rz2_3.img"
    Z4_4="$WORK/zfs_rz2_4.img"
    truncate -s 128M "$Z4_1" "$Z4_2" "$Z4_3" "$Z4_4"
    sudo zpool create -f -m "$MNT" -o ashift=12 "$ZNAME" raidz2 "$Z4_1" "$Z4_2" "$Z4_3" "$Z4_4"
    ACTIVE_ZPOOL="$ZNAME"
    populate_mount
    sudo zpool export "$ZNAME"
    ACTIVE_ZPOOL=""
    verify_target "OpenZFS 4-disk RAID-Z2 (healthy)" "$Z4_1,$Z4_2,$Z4_3,$Z4_4"
    verify_target "OpenZFS 4-disk RAID-Z2 (degraded: 2 missing)" "$Z4_1,$Z4_4"
    rm -f "$Z4_1" "$Z4_2" "$Z4_3" "$Z4_4"
else
    echo "SKIP: OpenZFS (zfs kernel module or zpool CLI unavailable on runner)"
    SKIPPED+=("OpenZFS")
fi

echo ""
echo "========================================================"
echo "Real Linux Disk Image Verification Summary"
echo "  Verified (${#VERIFIED[@]}):"
for v in "${VERIFIED[@]}"; do
    echo "    [PASS] $v"
done
if [ "${#SKIPPED[@]}" -gt 0 ]; then
    echo "  Skipped (${#SKIPPED[@]}):"
    for s in "${SKIPPED[@]}"; do
        echo "    [SKIP] $s"
    done
fi
echo "========================================================"
