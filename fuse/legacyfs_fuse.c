#define FUSE_USE_VERSION 31
#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include "legacyfs.h"
#include <errno.h>
#include <fuse.h>
#include <limits.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define LFS_FUSE_META_CACHE_SLOTS 256U

typedef struct {
    int valid;
    char *path;
    uint64_t ino;
    legacyfs_attr_t attr;
} lfs_fuse_meta_entry_t;

typedef struct {
    legacyfs_t *fs;
    pthread_mutex_t lock;
    pthread_rwlock_t meta_lock;
    lfs_fuse_meta_entry_t meta_cache[LFS_FUSE_META_CACHE_SLOTS];
    size_t meta_next_evict;
    legacyfs_statfs_t cached_statfs;
    int has_cached_statfs;
    int override_uid;
    uid_t uid;
    int override_gid;
    gid_t gid;
} lfs_fuse_state_t;

static lfs_fuse_state_t g_state;

static uint32_t lfs_fuse_hash_path(const char *path) {
    uint32_t h = 2166136261U;
    for (const unsigned char *p = (const unsigned char *)path; *p; p++) {
        h ^= *p;
        h *= 16777619U;
    }
    return h;
}

static int lfs_fuse_meta_lookup(const char *path, uint64_t *out_ino, legacyfs_attr_t *out_attr) {
    uint32_t h = lfs_fuse_hash_path(path);
    size_t start = h & (LFS_FUSE_META_CACHE_SLOTS - 1U);
    int found = 0;

    pthread_rwlock_rdlock(&g_state.meta_lock);
    for (size_t probe = 0; probe < 8U; probe++) {
        const lfs_fuse_meta_entry_t *e = &g_state.meta_cache[(start + probe) & (LFS_FUSE_META_CACHE_SLOTS - 1U)];
        if (e->valid && e->path && strcmp(e->path, path) == 0) {
            if (out_ino) *out_ino = e->ino;
            if (out_attr) *out_attr = e->attr;
            found = 1;
            break;
        }
    }
    pthread_rwlock_unlock(&g_state.meta_lock);
    return found;
}

static void lfs_fuse_meta_insert(const char *path, uint64_t ino, const legacyfs_attr_t *attr) {
    uint32_t h = lfs_fuse_hash_path(path);
    size_t start = h & (LFS_FUSE_META_CACHE_SLOTS - 1U);
    char *copy = strdup(path);
    if (!copy) return;

    pthread_rwlock_wrlock(&g_state.meta_lock);
    size_t target = start;
    for (size_t probe = 0; probe < 8U; probe++) {
        size_t idx = (start + probe) & (LFS_FUSE_META_CACHE_SLOTS - 1U);
        lfs_fuse_meta_entry_t *e = &g_state.meta_cache[idx];
        if (!e->valid || (e->path && strcmp(e->path, path) == 0)) {
            target = idx;
            break;
        }
        if (probe == 7U) {
            target = (start + (g_state.meta_next_evict++ & 7U)) & (LFS_FUSE_META_CACHE_SLOTS - 1U);
        }
    }
    free(g_state.meta_cache[target].path);
    g_state.meta_cache[target].path = copy;
    g_state.meta_cache[target].ino = ino;
    g_state.meta_cache[target].attr = *attr;
    g_state.meta_cache[target].valid = 1;
    pthread_rwlock_unlock(&g_state.meta_lock);
}

static void attr_to_stat(const legacyfs_attr_t *a, struct stat *st) {
    memset(st, 0, sizeof(*st));
    st->st_ino = (ino_t)a->ino;
    st->st_mode = (mode_t)(a->mode & ~(mode_t)0222); /* strictly read-only permissions */
    st->st_nlink = (nlink_t)(a->nlink ? a->nlink : 1);
    st->st_uid = g_state.override_uid ? g_state.uid : (uid_t)a->uid;
    st->st_gid = g_state.override_gid ? g_state.gid : (gid_t)a->gid;
    st->st_size = (off_t)a->size;
    st->st_blocks = (blkcnt_t)a->blocks_512;
    st->st_atime = (time_t)a->atime_sec;
    st->st_mtime = (time_t)a->mtime_sec;
    st->st_ctime = (time_t)a->ctime_sec;
}

static int lfs_fuse_getattr(const char *path, struct stat *stbuf, struct fuse_file_info *fi) {
    (void)fi;
    legacyfs_attr_t attr;
    if (lfs_fuse_meta_lookup(path, NULL, &attr)) {
        attr_to_stat(&attr, stbuf);
        return 0;
    }

    uint64_t ino = 0;
    pthread_mutex_lock(&g_state.lock);
    int rc = legacyfs_lookup_path(g_state.fs, path, &ino);
    if (rc == 0) {
        rc = legacyfs_getattr(g_state.fs, ino, &attr);
    }
    pthread_mutex_unlock(&g_state.lock);

    if (rc == 0) {
        lfs_fuse_meta_insert(path, ino, &attr);
        attr_to_stat(&attr, stbuf);
    }
    return rc;
}

typedef struct {
    char *name;
    uint64_t ino;
    legacyfs_ftype_t ftype;
} fuse_dir_entry_t;

typedef struct {
    fuse_dir_entry_t *items;
    size_t count;
    size_t cap;
    int seen_dot;
    int seen_dotdot;
    int oom;
} fuse_dir_pack_t;

static int fuse_readdir_cb(void *user_ctx, const char *name, uint64_t ino, legacyfs_ftype_t ftype) {
    fuse_dir_pack_t *pk = (fuse_dir_pack_t *)user_ctx;
    if (strcmp(name, ".") == 0) {
        if (pk->seen_dot) return 0;
        pk->seen_dot = 1;
    } else if (strcmp(name, "..") == 0) {
        if (pk->seen_dotdot) return 0;
        pk->seen_dotdot = 1;
    }
    if (pk->count == pk->cap) {
        size_t ncap = pk->cap ? pk->cap * 2U : 64U;
        fuse_dir_entry_t *ni = (fuse_dir_entry_t *)realloc(pk->items, ncap * sizeof(fuse_dir_entry_t));
        if (!ni) {
            pk->oom = 1;
            return 1;
        }
        pk->items = ni;
        pk->cap = ncap;
    }
    char *ncopy = strdup(name);
    if (!ncopy) {
        pk->oom = 1;
        return 1;
    }
    pk->items[pk->count].name = ncopy;
    pk->items[pk->count].ino = ino;
    pk->items[pk->count].ftype = ftype;
    pk->count++;
    return 0;
}

static int lfs_fuse_readdir(
    const char *path,
    void *buf,
    fuse_fill_dir_t filler,
    off_t offset,
    struct fuse_file_info *fi,
    enum fuse_readdir_flags flags
) {
    (void)offset;
    (void)fi;
    (void)flags;

    uint64_t ino = 0;
    int have_ino = lfs_fuse_meta_lookup(path, &ino, NULL);
    fuse_dir_pack_t pk;
    memset(&pk, 0, sizeof(pk));

    pthread_mutex_lock(&g_state.lock);
    int rc = 0;
    if (!have_ino) {
        rc = legacyfs_lookup_path(g_state.fs, path, &ino);
    }
    if (rc == 0) {
        rc = legacyfs_readdir(g_state.fs, ino, fuse_readdir_cb, &pk);
    }
    pthread_mutex_unlock(&g_state.lock);

    if (pk.oom) {
        rc = -ENOMEM;
    } else if (rc == 0) {
        for (size_t i = 0; i < pk.count; i++) {
            struct stat st;
            memset(&st, 0, sizeof(st));
            st.st_ino = (ino_t)pk.items[i].ino;
            if (pk.items[i].ftype == LEGACYFS_FT_DIR) st.st_mode = S_IFDIR | 0555;
            else if (pk.items[i].ftype == LEGACYFS_FT_SYMLINK) st.st_mode = S_IFLNK | 0777;
            else st.st_mode = S_IFREG | 0444;
            if (filler(buf, pk.items[i].name, &st, 0, (enum fuse_fill_dir_flags)0) != 0) {
                break;
            }
        }
        if (!pk.seen_dot) filler(buf, ".", NULL, 0, (enum fuse_fill_dir_flags)0);
        if (!pk.seen_dotdot) filler(buf, "..", NULL, 0, (enum fuse_fill_dir_flags)0);
    }

    for (size_t i = 0; i < pk.count; i++) {
        free(pk.items[i].name);
    }
    free(pk.items);
    return rc;
}

static int lfs_fuse_open(const char *path, struct fuse_file_info *fi) {
    if ((fi->flags & O_ACCMODE) != O_RDONLY) {
        return -EROFS;
    }
    uint64_t ino = 0;
    if (lfs_fuse_meta_lookup(path, &ino, NULL)) {
        fi->fh = ino;
        return 0;
    }

    legacyfs_attr_t attr;
    int got_attr = 0;
    pthread_mutex_lock(&g_state.lock);
    int rc = legacyfs_lookup_path(g_state.fs, path, &ino);
    if (rc == 0) {
        fi->fh = ino;
        if (legacyfs_getattr(g_state.fs, ino, &attr) == 0) {
            got_attr = 1;
        }
    }
    pthread_mutex_unlock(&g_state.lock);

    if (rc == 0 && got_attr) {
        lfs_fuse_meta_insert(path, ino, &attr);
    }
    return rc;
}

static int lfs_fuse_read(const char *path, char *buf, size_t size, off_t offset, struct fuse_file_info *fi) {
    if (offset < 0) return -EINVAL;
    if (size > (size_t)INT_MAX) size = (size_t)INT_MAX;

    uint64_t ino = (fi && fi->fh != 0) ? fi->fh : 0;
    if (ino == 0) {
        (void)lfs_fuse_meta_lookup(path, &ino, NULL);
    }

    size_t got = 0;
    pthread_mutex_lock(&g_state.lock);
    int rc = 0;
    if (ino == 0) {
        rc = legacyfs_lookup_path(g_state.fs, path, &ino);
    }
    if (rc == 0) {
        rc = legacyfs_read(g_state.fs, ino, (uint64_t)offset, size, buf, &got);
    }
    pthread_mutex_unlock(&g_state.lock);
    return rc < 0 ? rc : (int)got;
}

static int lfs_fuse_readlink(const char *path, char *buf, size_t size) {
    uint64_t ino = 0;
    int have_ino = lfs_fuse_meta_lookup(path, &ino, NULL);

    pthread_mutex_lock(&g_state.lock);
    int rc = 0;
    if (!have_ino) {
        rc = legacyfs_lookup_path(g_state.fs, path, &ino);
    }
    if (rc == 0) {
        size_t got = 0;
        rc = legacyfs_readlink(g_state.fs, ino, buf, size, &got);
    }
    pthread_mutex_unlock(&g_state.lock);
    return rc;
}

static int lfs_fuse_statfs(const char *path, struct statvfs *stbuf) {
    (void)path;
    memset(stbuf, 0, sizeof(*stbuf));
    legacyfs_statfs_t s;
    int rc = 0;
    if (g_state.has_cached_statfs) {
        s = g_state.cached_statfs;
    } else {
        pthread_mutex_lock(&g_state.lock);
        rc = legacyfs_statfs(g_state.fs, &s);
        pthread_mutex_unlock(&g_state.lock);
    }
    if (rc == 0) {
        stbuf->f_bsize = s.block_size;
        stbuf->f_frsize = s.block_size;
        stbuf->f_blocks = (fsblkcnt_t)s.total_blocks;
        stbuf->f_bfree = 0;
        stbuf->f_bavail = 0;
        stbuf->f_namemax = s.namemax;
    }
    return rc;
}

static void lfs_fuse_destroy(void *priv) {
    (void)priv;
    if (g_state.fs) {
        legacyfs_close(g_state.fs);
        g_state.fs = NULL;
    }
    for (size_t i = 0; i < LFS_FUSE_META_CACHE_SLOTS; i++) {
        free(g_state.meta_cache[i].path);
        g_state.meta_cache[i].path = NULL;
    }
    pthread_rwlock_destroy(&g_state.meta_lock);
    pthread_mutex_destroy(&g_state.lock);
}

static const struct fuse_operations k_fuse_ops = {
    .getattr  = lfs_fuse_getattr,
    .readlink = lfs_fuse_readlink,
    .open     = lfs_fuse_open,
    .read     = lfs_fuse_read,
    .statfs   = lfs_fuse_statfs,
    .readdir  = lfs_fuse_readdir,
    .destroy  = lfs_fuse_destroy,
};

static int parse_u32_id(const char *s, unsigned long *out) {
    if (!s || !s[0] || s[0] == '-' || s[0] == '+') return -1;
    errno = 0;
    char *end = NULL;
    unsigned long val = strtoul(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || val > (unsigned long)UINT32_MAX) {
        return -1;
    }
    *out = val;
    return 0;
}

/* Parse -o options list, extracting uid=/gid=/type= and filtering options unknown to FUSE3/FUSE-T */
static int filter_mount_options(
    const char *raw_opts,
    legacyfs_kind_t *forced_kind,
    char *out_opts,
    size_t out_cap
) {
    if (!raw_opts || !raw_opts[0]) return 0;

    char *copy = strdup(raw_opts);
    if (!copy) return -1;

    char *saveptr = NULL;
    for (char *tok = strtok_r(copy, ",", &saveptr); tok != NULL; tok = strtok_r(NULL, ",", &saveptr)) {
        if (strncmp(tok, "uid=", 4) == 0) {
            unsigned long v = 0;
            if (parse_u32_id(tok + 4, &v) != 0) {
                fprintf(stderr, "legacyfs-mount: invalid uid option '%s'\n", tok);
                free(copy);
                return -1;
            }
            g_state.override_uid = 1;
            g_state.uid = (uid_t)v;
        } else if (strncmp(tok, "gid=", 4) == 0) {
            unsigned long v = 0;
            if (parse_u32_id(tok + 4, &v) != 0) {
                fprintf(stderr, "legacyfs-mount: invalid gid option '%s'\n", tok);
                free(copy);
                return -1;
            }
            g_state.override_gid = 1;
            g_state.gid = (gid_t)v;
        } else if (strncmp(tok, "type=", 5) == 0 || strncmp(tok, "fstype=", 7) == 0) {
            const char *val = strchr(tok, '=') + 1;
            legacyfs_kind_t parsed = legacyfs_kind_from_name(val);
            if (parsed != LEGACYFS_KIND_UNKNOWN) *forced_kind = parsed;
        } else if (strcmp(tok, "allow_other") == 0 ||
                   strcmp(tok, "default_permissions") == 0 ||
                   strncmp(tok, "fsname=", 7) == 0 ||
                   strncmp(tok, "subtype=", 8) == 0 ||
                   strncmp(tok, "volname=", 8) == 0) {
#ifndef __APPLE__
            if (strncmp(tok, "volname=", 8) == 0) continue;
#endif
            size_t cur = strlen(out_opts);
            if (cur + strlen(tok) + 2U < out_cap) {
                snprintf(out_opts + cur, out_cap - cur, ",%s", tok);
            }
        }
    }
    free(copy);
    return 0;
}

int main(int argc, char **argv) {
    memset(&g_state, 0, sizeof(g_state));
    pthread_mutex_init(&g_state.lock, NULL);
    pthread_rwlock_init(&g_state.meta_lock, NULL);

    const char *prog_base = strrchr(argv[0], '/');
    prog_base = prog_base ? (prog_base + 1) : argv[0];
    int is_mount_helper = (strncmp(prog_base, "mount.", 6) == 0);
    const char *helper_subtype = is_mount_helper ? (prog_base + 6) : "legacyfs";

    legacyfs_kind_t forced_kind = legacyfs_kind_from_name(argv[0]);
    const char *device_path = NULL;
    const char *extra_devs[255];
    size_t extra_count = 0;
    const char *mountpoint = NULL;
    int foreground = 0;
    int fake_mount = 0;
    int debug = 0;
    char filtered_opts[512];
    snprintf(filtered_opts, sizeof(filtered_opts), "ro");

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--foreground") == 0) {
            foreground = 1;
        } else if (strcmp(a, "--extra-dev") == 0 && i + 1 < argc) {
            if (extra_count < 255U) extra_devs[extra_count++] = argv[++i];
            else i++;
        } else if (strcmp(a, "-f") == 0) {
            if (is_mount_helper) fake_mount = 1; /* Linux mount(8) --fake */
            else foreground = 1;
        } else if (strcmp(a, "-d") == 0) {
            debug = 1;
            foreground = 1;
        } else if (strcmp(a, "-s") == 0 || strcmp(a, "-r") == 0 ||
                   strcmp(a, "-w") == 0 || strcmp(a, "-n") == 0 || strcmp(a, "-v") == 0) {
            /* Standard Linux mount(8) flags (-n no-mtab, -v verbose, -s sloppy, -r/-w) */
        } else if (strcmp(a, "-N") == 0 && i + 1 < argc) {
            i++; /* Linux mount(8) namespace argument */
        } else if (strcmp(a, "-t") == 0 && i + 1 < argc) {
            legacyfs_kind_t k = legacyfs_kind_from_name(argv[++i]);
            if (k != LEGACYFS_KIND_UNKNOWN) forced_kind = k;
        } else if (strcmp(a, "-o") == 0 && i + 1 < argc) {
            if (filter_mount_options(argv[++i], &forced_kind, filtered_opts, sizeof(filtered_opts)) != 0) {
                return 1;
            }
        } else if (strncmp(a, "-o", 2) == 0 && a[2] != '\0') {
            if (filter_mount_options(a + 2, &forced_kind, filtered_opts, sizeof(filtered_opts)) != 0) {
                return 1;
            }
        } else if (strcmp(a, "--version") == 0 || strcmp(a, "-V") == 0) {
            printf("legacyfs-mount %s\n", legacyfs_version());
            return 0;
        } else if (strcmp(a, "--help") == 0 || strcmp(a, "-h") == 0) {
            printf("Usage: %s [-f|--foreground] [-t <format>] [-o options] [--extra-dev <dev>] <device|dev1,dev2> <mountpoint>\n", argv[0]);
            return 0;
        } else if (a[0] != '-') {
            if (!device_path) device_path = a;
            else if (!mountpoint) mountpoint = a;
        }
    }

    if (!device_path || !mountpoint) {
        fprintf(stderr, "Usage: %s [-f|--foreground] [-t <format>] [-o options] [--extra-dev <dev>] <device|dev1,dev2> <mountpoint>\n", argv[0]);
        return 1;
    }

    const char *paths[256];
    size_t npaths = 0;
    char *dev_copy = NULL;
    if (strchr(device_path, ',') != NULL && access(device_path, F_OK) != 0) {
        dev_copy = strdup(device_path);
        if (!dev_copy) return 1;
        char *saveptr = NULL;
        for (char *tok = strtok_r(dev_copy, ",", &saveptr); tok != NULL; tok = strtok_r(NULL, ",", &saveptr)) {
            if (tok[0] != '\0' && npaths < 256U) paths[npaths++] = tok;
        }
    } else {
        paths[npaths++] = device_path;
    }
    for (size_t i = 0; i < extra_count && npaths < 256U; i++) {
        paths[npaths++] = extra_devs[i];
    }

    int rc = (npaths == 1U)
        ? legacyfs_open_path(paths[0], forced_kind, &g_state.fs)
        : legacyfs_open_paths(paths, npaths, forced_kind, &g_state.fs);
    free(dev_copy);
    if (rc != 0) {
        fprintf(stderr, "%s: failed to open %s: %s\n", argv[0], device_path, strerror(-rc));
        pthread_rwlock_destroy(&g_state.meta_lock);
        pthread_mutex_destroy(&g_state.lock);
        return 1;
    }

    if (legacyfs_statfs(g_state.fs, &g_state.cached_statfs) == 0) {
        g_state.has_cached_statfs = 1;
    }

    if (fake_mount) {
        legacyfs_close(g_state.fs);
        g_state.fs = NULL;
        pthread_rwlock_destroy(&g_state.meta_lock);
        pthread_mutex_destroy(&g_state.lock);
        return 0;
    }

#ifdef __linux__
    if (strstr(filtered_opts, "subtype=") == NULL) {
        size_t cur = strlen(filtered_opts);
        snprintf(filtered_opts + cur, sizeof(filtered_opts) - cur, ",subtype=%s", helper_subtype);
    }
#else
    (void)helper_subtype;
#endif

    char *fuse_argv[8];
    int fuse_argc = 0;
    fuse_argv[fuse_argc++] = argv[0];
    if (foreground) fuse_argv[fuse_argc++] = "-f";
    if (debug)      fuse_argv[fuse_argc++] = "-d";
    fuse_argv[fuse_argc++] = "-o";
    fuse_argv[fuse_argc++] = filtered_opts;
    fuse_argv[fuse_argc++] = (char *)mountpoint;
    fuse_argv[fuse_argc] = NULL;

    return fuse_main(fuse_argc, fuse_argv, &k_fuse_ops, NULL);
}
