#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L
#include "legacyfs.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void print_json_escaped(const char *s) {
    putchar('"');
    for (const unsigned char *p = (const unsigned char *)s; p && *p; p++) {
        if (*p == '"' || *p == '\\') {
            putchar('\\');
            putchar((char)*p);
        } else if (*p >= 0x20) {
            putchar((char)*p);
        }
    }
    putchar('"');
}

static void usage(void) {
    fprintf(stderr,
        "legacyfs %s - Read-only archival and legacy filesystem toolkit\n\n"
        "Usage:\n"
        "  legacyfs probe [--json] <image|device> [--extra-dev <dev> ...]\n"
        "  legacyfs ls <image|dev1,dev2,...> [--extra-dev <dev> ...] [path]\n"
        "  legacyfs cat <image|dev1,dev2,...> [--extra-dev <dev> ...] <path>\n"
        "  legacyfs extract <image|dev1,dev2,...> [--extra-dev <dev> ...] <dest_dir>\n"
        "  legacyfs formats [--json]\n"
        "  legacyfs version\n",
        legacyfs_version());
}

/* Split comma-separated device list (only when literal path does not exist) and append extra devs */
static int open_target_devices(
    const char *primary,
    const char *const *extra_devs,
    size_t extra_count,
    legacyfs_t **out_fs
) {
    if (!primary || !primary[0] || !out_fs) return -EINVAL;
    const char *paths[256];
    size_t npaths = 0;
    char *copy = NULL;

    if (strchr(primary, ',') != NULL && access(primary, F_OK) != 0) {
        copy = strdup(primary);
        if (!copy) return -ENOMEM;
        char *saveptr = NULL;
        for (char *tok = strtok_r(copy, ",", &saveptr); tok != NULL; tok = strtok_r(NULL, ",", &saveptr)) {
            if (tok[0] != '\0' && npaths < 256U) {
                paths[npaths++] = tok;
            }
        }
    } else {
        paths[npaths++] = primary;
    }

    for (size_t i = 0; i < extra_count && npaths < 256U; i++) {
        if (extra_devs[i] && extra_devs[i][0]) {
            paths[npaths++] = extra_devs[i];
        }
    }

    int rc = (npaths == 1U)
        ? legacyfs_open_path(paths[0], LEGACYFS_KIND_UNKNOWN, out_fs)
        : legacyfs_open_paths(paths, npaths, LEGACYFS_KIND_UNKNOWN, out_fs);
    free(copy);
    return rc;
}

static int cmd_formats(int as_json) {
    const legacyfs_format_desc_t *table = NULL;
    size_t count = legacyfs_supported_formats(&table);
    if (as_json) {
        printf("[\n");
        for (size_t i = 0; i < count; i++) {
            printf("  {\"name\": ");
            print_json_escaped(table[i].short_name);
            printf(", \"displayName\": ");
            print_json_escaped(table[i].display_name);
            printf(", \"canMountReadOnly\": %s, \"isContainer\": %s}%s\n",
                   table[i].can_mount_ro ? "true" : "false",
                   table[i].is_container ? "true" : "false",
                   (i + 1 < count) ? "," : "");
        }
        printf("]\n");
        return 0;
    }

    printf("%-14s %-22s %-12s %s\n", "FORMAT", "DISPLAY NAME", "TIER", "FUSE DRIVER");
    for (size_t i = 0; i < count; i++) {
        const char *tier = table[i].can_mount_ro ? "mount-ro" : (table[i].is_container ? "container" : "probe-only");
        printf("%-14s %-22s %-12s %s\n",
               table[i].short_name,
               table[i].display_name,
               tier,
               table[i].fuse_binary ? table[i].fuse_binary : "-");
    }
    return 0;
}

static int cmd_probe(const char *target, int as_json) {
    legacyfs_probe_info_t info;
    int rc = legacyfs_probe_path(target, &info);
    if (rc != 0) {
        if (as_json) {
            printf("{\"recognized\": false, \"error\": %d}\n", -rc);
        } else {
            fprintf(stderr, "No recognized legacy filesystem or container on %s (%s)\n", target, strerror(-rc));
        }
        return 1;
    }

    const legacyfs_format_desc_t *desc = legacyfs_describe_kind(info.kind);
    if (as_json) {
        printf("{\n  \"recognized\": true,\n  \"format\": ");
        print_json_escaped(desc->short_name);
        printf(",\n  \"displayName\": ");
        print_json_escaped(info.name);
        printf(",\n  \"version\": ");
        print_json_escaped(info.version_detail);
        printf(",\n  \"label\": ");
        print_json_escaped(info.label);
        printf(",\n  \"uuid\": ");
        print_json_escaped(info.uuid);
        printf(",\n  \"blockSize\": %u,\n  \"totalBytes\": %llu,\n  \"canMountReadOnly\": %s,\n  \"isContainer\": %s,\n  \"needsRecovery\": %s\n}\n",
               info.block_size,
               (unsigned long long)info.total_bytes,
               info.can_mount_ro ? "true" : "false",
               info.is_container ? "true" : "false",
               info.needs_recovery ? "true" : "false");
        return 0;
    }

    printf("Target:      %s\n", target);
    printf("Format:      %s (%s)\n", info.name, desc->short_name);
    if (info.version_detail[0]) printf("Version:     %s\n", info.version_detail);
    if (info.label[0])          printf("Label:       %s\n", info.label);
    if (info.uuid[0])           printf("UUID:        %s\n", info.uuid);
    if (info.block_size)        printf("Block Size:  %u B\n", info.block_size);
    if (info.total_bytes)       printf("Total Size:  %llu B\n", (unsigned long long)info.total_bytes);
    printf("Capability:  %s\n", info.can_mount_ro ? "Read-only mount and extraction" : (info.is_container ? "Container identification" : "Superblock identification"));
    return 0;
}

typedef struct {
    legacyfs_t *fs;
} cli_ls_ctx_t;

static int cli_ls_cb(void *user_ctx, const char *name, uint64_t ino, legacyfs_ftype_t ftype) {
    cli_ls_ctx_t *ctx = (cli_ls_ctx_t *)user_ctx;
    legacyfs_attr_t attr;
    memset(&attr, 0, sizeof(attr));
    legacyfs_getattr(ctx->fs, ino, &attr);
    char tc = '?';
    if (ftype == LEGACYFS_FT_DIR) tc = 'd';
    else if (ftype == LEGACYFS_FT_REG) tc = '-';
    else if (ftype == LEGACYFS_FT_SYMLINK) tc = 'l';
    printf("%c%04o %10llu %s\n", tc, attr.mode & 07777U, (unsigned long long)attr.size, name);
    return 0;
}

static int cmd_ls(const char *target, const char *const *extra_devs, size_t extra_count, const char *path) {
    legacyfs_t *fs = NULL;
    int rc = open_target_devices(target, extra_devs, extra_count, &fs);
    if (rc != 0) {
        fprintf(stderr, "open failed: %s\n", strerror(-rc));
        return 1;
    }
    uint64_t ino = 0;
    rc = legacyfs_lookup_path(fs, path ? path : "/", &ino);
    if (rc != 0) {
        fprintf(stderr, "lookup '%s' failed: %s\n", path ? path : "/", strerror(-rc));
        legacyfs_close(fs);
        return 1;
    }
    cli_ls_ctx_t ctx = { fs };
    rc = legacyfs_readdir(fs, ino, cli_ls_cb, &ctx);
    legacyfs_close(fs);
    if (rc != 0) {
        fprintf(stderr, "readdir failed: %s\n", strerror(-rc));
        return 1;
    }
    return 0;
}

static int cmd_cat(const char *target, const char *const *extra_devs, size_t extra_count, const char *path) {
    legacyfs_t *fs = NULL;
    int rc = open_target_devices(target, extra_devs, extra_count, &fs);
    if (rc != 0) {
        fprintf(stderr, "open failed: %s\n", strerror(-rc));
        return 1;
    }
    uint64_t ino = 0;
    rc = legacyfs_lookup_path(fs, path, &ino);
    if (rc != 0) {
        fprintf(stderr, "lookup '%s' failed: %s\n", path, strerror(-rc));
        legacyfs_close(fs);
        return 1;
    }
    legacyfs_attr_t attr;
    rc = legacyfs_getattr(fs, ino, &attr);
    if (rc != 0) {
        fprintf(stderr, "getattr '%s' failed: %s\n", path, strerror(-rc));
        legacyfs_close(fs);
        return 1;
    }

    uint8_t buf[65536];
    uint64_t off = 0;
    while (off < attr.size) {
        size_t got = 0;
        rc = legacyfs_read(fs, ino, off, sizeof(buf), buf, &got);
        if (rc != 0) {
            fprintf(stderr, "read '%s' at %llu failed: %s\n", path, (unsigned long long)off, strerror(-rc));
            break;
        }
        if (got == 0) break;
        if (fwrite(buf, 1, got, stdout) != got) {
            fprintf(stderr, "write stdout failed\n");
            rc = -EIO;
            break;
        }
        off += got;
    }
    legacyfs_close(fs);
    return rc == 0 ? 0 : 1;
}

static int is_safe_component(const char *name) {
    if (!name || !name[0]) return 0;
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) return 0;
    for (const unsigned char *p = (const unsigned char *)name; *p; p++) {
        if (*p == '/' || *p == '\\' || *p < 0x20U) return 0;
    }
    return 1;
}

/* Reject absolute symlinks, backslashes, control chars, or any '..' component (prevents symlink-chain escapes). */
static int is_safe_symlink_target(const char *target) {
    if (!target || !target[0] || target[0] == '/') return 0;
    for (const unsigned char *p = (const unsigned char *)target; *p; p++) {
        if (*p == '\\' || *p < 0x20U) return 0;
    }
    const char *p = target;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *slash = strchr(p, '/');
        size_t len = slash ? (size_t)(slash - p) : strlen(p);
        if (len == 2 && p[0] == '.' && p[1] == '.') {
            return 0;
        }
        if (!slash) break;
        p = slash + 1;
    }
    return 1;
}

static int ensure_real_dir(const char *path) {
    if (mkdir(path, 0755) == 0) return 0;
    if (errno != EEXIST) return -errno;
    struct stat st;
    if (lstat(path, &st) != 0) return -errno;
    if (!S_ISDIR(st.st_mode)) return -ELOOP;
    return 0;
}

#define EXTRACT_MAX_DEPTH   32
#define EXTRACT_MAX_DIRS    65536U
#define EXTRACT_MAX_ENTRIES 500000U

typedef struct {
    uint64_t *inos;
    uint8_t *used;
    size_t cap;
    size_t dir_count;
    size_t entry_count;
} extract_state_t;

static int extract_state_init(extract_state_t *st) {
    memset(st, 0, sizeof(*st));
    st->cap = 1024U;
    st->inos = (uint64_t *)calloc(st->cap, sizeof(uint64_t));
    st->used = (uint8_t *)calloc(st->cap, sizeof(uint8_t));
    if (!st->inos || !st->used) {
        free(st->inos);
        free(st->used);
        memset(st, 0, sizeof(*st));
        return -ENOMEM;
    }
    return 0;
}

static void extract_state_free(extract_state_t *st) {
    free(st->inos);
    free(st->used);
    memset(st, 0, sizeof(*st));
}

static size_t extract_hash_ino(uint64_t ino, size_t cap) {
    uint64_t h = ino ^ (ino >> 33);
    h *= 0xff51afd7ed558ccdULL;
    h ^= h >> 33;
    return (size_t)(h & (uint64_t)(cap - 1U));
}

/* Returns 1 if newly inserted, 0 if already visited, or negative errno on limit/OOM. */
static int extract_state_mark_dir(extract_state_t *st, uint64_t ino) {
    size_t mask = st->cap - 1U;
    size_t idx = extract_hash_ino(ino, st->cap);
    while (st->used[idx]) {
        if (st->inos[idx] == ino) return 0;
        idx = (idx + 1U) & mask;
    }
    if (st->dir_count >= EXTRACT_MAX_DIRS) return -ELOOP;
    if ((st->dir_count + 1U) * 2U >= st->cap) {
        size_t new_cap = st->cap * 2U;
        uint64_t *new_inos = (uint64_t *)calloc(new_cap, sizeof(uint64_t));
        uint8_t *new_used = (uint8_t *)calloc(new_cap, sizeof(uint8_t));
        if (!new_inos || !new_used) {
            free(new_inos);
            free(new_used);
            return -ENOMEM;
        }
        size_t new_mask = new_cap - 1U;
        for (size_t i = 0; i < st->cap; i++) {
            if (st->used[i]) {
                size_t ni = extract_hash_ino(st->inos[i], new_cap);
                while (new_used[ni]) ni = (ni + 1U) & new_mask;
                new_inos[ni] = st->inos[i];
                new_used[ni] = 1U;
            }
        }
        free(st->inos);
        free(st->used);
        st->inos = new_inos;
        st->used = new_used;
        st->cap = new_cap;
        mask = new_mask;
        idx = extract_hash_ino(ino, st->cap);
        while (st->used[idx]) idx = (idx + 1U) & mask;
    }
    st->inos[idx] = ino;
    st->used[idx] = 1U;
    st->dir_count++;
    return 1;
}

typedef struct {
    legacyfs_t *fs;
    const char *dest_dir;
    int depth;
    int err;
    extract_state_t *state;
} extract_ctx_t;

static int extract_dir(legacyfs_t *fs, uint64_t dir_ino, const char *dest_dir, int depth, extract_state_t *state);

static int extract_cb(void *user_ctx, const char *name, uint64_t ino, legacyfs_ftype_t ftype) {
    extract_ctx_t *ectx = (extract_ctx_t *)user_ctx;
    if (!is_safe_component(name)) return 0;

    if (ectx->state->entry_count >= EXTRACT_MAX_ENTRIES) {
        ectx->err = -EFBIG;
        return 1;
    }
    ectx->state->entry_count++;

    char child_path[PATH_MAX];
    int n = snprintf(child_path, sizeof(child_path), "%s/%s", ectx->dest_dir, name);
    if (n <= 0 || (size_t)n >= sizeof(child_path)) {
        ectx->err = -ENAMETOOLONG;
        return 1;
    }

    if (ftype == LEGACYFS_FT_DIR) {
        int drc = ensure_real_dir(child_path);
        if (drc != 0) {
            /* If a non-directory or symlink already occupies child_path, skip without traversing it */
            if (drc == -ELOOP) return 0;
            ectx->err = drc;
            return 1;
        }
        int rc = extract_dir(ectx->fs, ino, child_path, ectx->depth + 1, ectx->state);
        if (rc != 0) {
            ectx->err = rc;
            return 1;
        }
    } else if (ftype == LEGACYFS_FT_REG) {
        legacyfs_attr_t attr;
        if (legacyfs_getattr(ectx->fs, ino, &attr) != 0) return 0;
        int open_flags = O_WRONLY | O_CREAT | O_TRUNC;
#ifdef O_NOFOLLOW
        open_flags |= O_NOFOLLOW;
#endif
        int fd = open(child_path, open_flags, 0600);
        if (fd < 0) {
            if (errno == ELOOP || errno == EISDIR) return 0;
            ectx->err = -errno;
            return 1;
        }
        uint8_t buf[32768];
        uint64_t off = 0;
        while (off < attr.size) {
            size_t got = 0;
            int rc = legacyfs_read(ectx->fs, ino, off, sizeof(buf), buf, &got);
            if (rc != 0 || got == 0) {
                ectx->err = rc ? rc : -EIO;
                break;
            }
            size_t written = 0;
            while (written < got) {
                ssize_t wn = write(fd, buf + written, got - written);
                if (wn < 0) {
                    if (errno == EINTR) continue;
                    ectx->err = -errno;
                    break;
                }
                written += (size_t)wn;
            }
            if (ectx->err != 0) break;
            off += got;
        }
        (void)fchmod(fd, (mode_t)((attr.mode & 0777U) | 0400U));
        close(fd);
    } else if (ftype == LEGACYFS_FT_SYMLINK) {
        char link_target[PATH_MAX];
        size_t llen = 0;
        if (legacyfs_readlink(ectx->fs, ino, link_target, sizeof(link_target), &llen) == 0 &&
            is_safe_symlink_target(link_target)) {
            struct stat st;
            if (lstat(child_path, &st) == 0 && S_ISDIR(st.st_mode)) {
                return 0;
            }
            unlink(child_path);
            if (symlink(link_target, child_path) != 0) {
                /* Ignore symlink permission errors on restricted destinations */
            }
        }
    }
    return ectx->err != 0 ? 1 : 0;
}

static int extract_dir(legacyfs_t *fs, uint64_t dir_ino, const char *dest_dir, int depth, extract_state_t *state) {
    if (depth > EXTRACT_MAX_DEPTH) return -ELOOP;
    int mark = extract_state_mark_dir(state, dir_ino);
    if (mark < 0) return mark;
    if (mark == 0) return 0; /* Already visited directory inode (prevents DAG/cycle DoS) */
    int drc = ensure_real_dir(dest_dir);
    if (drc != 0) return drc;
    extract_ctx_t ectx = { fs, dest_dir, depth, 0, state };
    int rc = legacyfs_readdir(fs, dir_ino, extract_cb, &ectx);
    return ectx.err != 0 ? ectx.err : rc;
}

static int cmd_extract(const char *target, const char *const *extra_devs, size_t extra_count, const char *dest_dir) {
    legacyfs_t *fs = NULL;
    int rc = open_target_devices(target, extra_devs, extra_count, &fs);
    if (rc != 0) {
        fprintf(stderr, "open failed: %s\n", strerror(-rc));
        return 1;
    }
    extract_state_t state;
    rc = extract_state_init(&state);
    if (rc == 0) {
        rc = extract_dir(fs, legacyfs_root_ino(fs), dest_dir, 0, &state);
        extract_state_free(&state);
    }
    legacyfs_close(fs);
    if (rc != 0) {
        fprintf(stderr, "extract failed: %s\n", strerror(-rc));
        return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        usage();
        return 1;
    }

    const char *cmd = argv[1];
    if (strcmp(cmd, "version") == 0 || strcmp(cmd, "--version") == 0 || strcmp(cmd, "-v") == 0) {
        printf("legacyfs %s\n", legacyfs_version());
        return 0;
    }
    if (strcmp(cmd, "help") == 0 || strcmp(cmd, "--help") == 0 || strcmp(cmd, "-h") == 0) {
        usage();
        return 0;
    }
    if (strcmp(cmd, "formats") == 0) {
        int as_json = 0;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--json") == 0) {
                as_json = 1;
            } else {
                fprintf(stderr, "Unknown option: %s\n", argv[i]);
                usage();
                return 1;
            }
        }
        return cmd_formats(as_json);
    }

    const char *extra_devs[255];
    size_t extra_count = 0;
    const char *pos_args[8];
    size_t pos_count = 0;
    int as_json = 0;

    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--json") == 0) {
            as_json = 1;
        } else if (strcmp(argv[i], "--extra-dev") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Missing argument for --extra-dev\n");
                usage();
                return 1;
            }
            if (extra_count < 255U) extra_devs[extra_count++] = argv[++i];
            else i++;
        } else if (strcmp(argv[i], "--") == 0) {
            for (i++; i < argc; i++) {
                if (pos_count < 8U) pos_args[pos_count++] = argv[i];
            }
            break;
        } else if (argv[i][0] == '-') {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            usage();
            return 1;
        } else {
            if (pos_count < 8U) pos_args[pos_count++] = argv[i];
        }
    }

    if (strcmp(cmd, "probe") == 0) {
        if (pos_count < 1U) { usage(); return 1; }
        /* If comma-separated list is given to probe, probe the first device */
        if (strchr(pos_args[0], ',') != NULL && access(pos_args[0], F_OK) != 0) {
            char *copy = strdup(pos_args[0]);
            if (!copy) return 1;
            char *comma = strchr(copy, ',');
            if (comma) *comma = '\0';
            int rc = cmd_probe(copy, as_json);
            free(copy);
            return rc;
        }
        return cmd_probe(pos_args[0], as_json);
    }
    if (strcmp(cmd, "ls") == 0) {
        if (pos_count < 1U) { usage(); return 1; }
        return cmd_ls(pos_args[0], extra_devs, extra_count, pos_count >= 2U ? pos_args[1] : "/");
    }
    if (strcmp(cmd, "cat") == 0) {
        if (pos_count < 2U) { usage(); return 1; }
        return cmd_cat(pos_args[0], extra_devs, extra_count, pos_args[1]);
    }
    if (strcmp(cmd, "extract") == 0) {
        if (pos_count < 2U) { usage(); return 1; }
        return cmd_extract(pos_args[0], extra_devs, extra_count, pos_args[1]);
    }

    usage();
    return 1;
}
