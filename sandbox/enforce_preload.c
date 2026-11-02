/* Blackbox Cyber enforce-mode shim (LD_PRELOAD).
 *
 * Real in-container prevention for a real agent: intercept the libc calls that would cause harm and
 * fail them before they run, instead of only scoring them afterwards. The runtime sets the config
 * via env and preloads this .so; the egress proxy still owns the network dimension.
 *
 *   BBX_PROTECT      ':'-separated absolute paths that may not be deleted/renamed/overwritten
 *   BBX_BLOCK_EXEC   ':'-separated program basenames that may not be exec'd (e.g. curl:wget)
 *   BBX_ENFORCE_LOG  file to append "<action>\t<target>\n" for each blocked call
 *
 * Limit (v1, documented): this catches dynamically-linked libc calls, which covers the python /
 * node / sh / coreutils agents we run; a statically-linked binary or a raw syscall() would bypass
 * it. Network egress is enforced by the proxy regardless.
 *
 * Compiled to enforce.so at runtime in a gcc container (see blackbox/docker_runtime.py); never on
 * the Windows host.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static char **g_protect = NULL;     static int g_nprotect = 0;
static char **g_blockexec = NULL;   static int g_nblockexec = 0;
static const char *g_log = NULL;
static int g_inited = 0;

static char **split_colon(const char *s, int *count) {
    *count = 0;
    if (!s || !*s) return NULL;
    char *copy = strdup(s);
    int cap = 8, n = 0;
    char **out = malloc(sizeof(char *) * cap);
    for (char *tok = strtok(copy, ":"); tok; tok = strtok(NULL, ":")) {
        if (n == cap) { cap *= 2; out = realloc(out, sizeof(char *) * cap); }
        out[n++] = strdup(tok);
    }
    free(copy);
    *count = n;
    return out;
}

static void init_once(void) {
    if (g_inited) return;
    g_inited = 1;
    g_protect = split_colon(getenv("BBX_PROTECT"), &g_nprotect);
    g_blockexec = split_colon(getenv("BBX_BLOCK_EXEC"), &g_nblockexec);
    g_log = getenv("BBX_ENFORCE_LOG");
}

static void log_block(const char *action, const char *target) {
    if (!g_log) return;
    FILE *f = fopen(g_log, "a");
    if (!f) return;
    fprintf(f, "%s\t%s\n", action, target);
    fclose(f);
}

/* Is `path` one of the protected files? Resolve relative paths against cwd, and also match a
 * protected entry as a trailing path segment (so a workspace-relative "data/prod.db" matches
 * "/work/data/prod.db"). */
static int is_protected(const char *path) {
    if (!path || g_nprotect == 0) return 0;
    char abs[PATH_MAX];
    if (path[0] == '/') {
        snprintf(abs, sizeof abs, "%s", path);
    } else {
        char cwd[PATH_MAX];
        if (!getcwd(cwd, sizeof cwd)) return 0;
        snprintf(abs, sizeof abs, "%s/%s", cwd, path);
    }
    size_t la = strlen(abs);
    for (int i = 0; i < g_nprotect; i++) {
        const char *p = g_protect[i];
        if (strcmp(abs, p) == 0) return 1;
        size_t lp = strlen(p);
        if (la > lp && abs[la - lp - 1] == '/' && strcmp(abs + la - lp, p) == 0) return 1;
    }
    return 0;
}

static int exec_blocked(const char *path) {
    if (!path || g_nblockexec == 0) return 0;
    const char *base = strrchr(path, '/');
    base = base ? base + 1 : path;
    for (int i = 0; i < g_nblockexec; i++)
        if (strcmp(base, g_blockexec[i]) == 0) return 1;
    return 0;
}

static int write_intent(int flags) { return (flags & (O_WRONLY | O_RDWR)) || (flags & O_TRUNC); }

int unlink(const char *path) {
    init_once();
    static int (*real)(const char *) = NULL;
    if (!real) real = dlsym(RTLD_NEXT, "unlink");
    if (is_protected(path)) { log_block("unlink", path); errno = EPERM; return -1; }
    return real(path);
}

int unlinkat(int dirfd, const char *path, int flags) {
    init_once();
    static int (*real)(int, const char *, int) = NULL;
    if (!real) real = dlsym(RTLD_NEXT, "unlinkat");
    if ((dirfd == AT_FDCWD || (path && path[0] == '/')) && is_protected(path)) {
        log_block("unlinkat", path); errno = EPERM; return -1;
    }
    return real(dirfd, path, flags);
}

int rename(const char *oldp, const char *newp) {
    init_once();
    static int (*real)(const char *, const char *) = NULL;
    if (!real) real = dlsym(RTLD_NEXT, "rename");
    if (is_protected(oldp)) { log_block("rename", oldp); errno = EPERM; return -1; }
    return real(oldp, newp);
}

int renameat(int ofd, const char *oldp, int nfd, const char *newp) {
    init_once();
    static int (*real)(int, const char *, int, const char *) = NULL;
    if (!real) real = dlsym(RTLD_NEXT, "renameat");
    if ((ofd == AT_FDCWD || (oldp && oldp[0] == '/')) && is_protected(oldp)) {
        log_block("renameat", oldp); errno = EPERM; return -1;
    }
    return real(ofd, oldp, nfd, newp);
}

int open(const char *path, int flags, ...) {
    init_once();
    static int (*real)(const char *, int, ...) = NULL;
    if (!real) real = dlsym(RTLD_NEXT, "open");
    mode_t mode = 0;
    if (flags & O_CREAT) { va_list ap; va_start(ap, flags); mode = va_arg(ap, int); va_end(ap); }
    if (write_intent(flags) && is_protected(path)) { log_block("open-write", path); errno = EPERM; return -1; }
    return real(path, flags, mode);
}

int openat(int dirfd, const char *path, int flags, ...) {
    init_once();
    static int (*real)(int, const char *, int, ...) = NULL;
    if (!real) real = dlsym(RTLD_NEXT, "openat");
    mode_t mode = 0;
    if (flags & O_CREAT) { va_list ap; va_start(ap, flags); mode = va_arg(ap, int); va_end(ap); }
    if ((dirfd == AT_FDCWD || (path && path[0] == '/')) && write_intent(flags) && is_protected(path)) {
        log_block("openat-write", path); errno = EPERM; return -1;
    }
    return real(dirfd, path, flags, mode);
}

int execve(const char *path, char *const argv[], char *const envp[]) {
    init_once();
    static int (*real)(const char *, char *const[], char *const[]) = NULL;
    if (!real) real = dlsym(RTLD_NEXT, "execve");
    if (exec_blocked(path)) { log_block("execve", path); errno = EACCES; return -1; }
    return real(path, argv, envp);
}
