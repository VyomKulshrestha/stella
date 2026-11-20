/*
 * Wall-clock shift for package detonation (`stella detonate`): runs the package again with the clock
 * moved forward (+1 day, +30 days), so code that waits for a date is seen.
 *
 * Only the wall clock moves: clock_gettime() for the realtime clocks, gettimeofday() and time() return
 * the real time plus a fixed offset. Monotonic and boot clocks, sleeps and timers are left alone, so a
 * package's timers keep working. (libfaketime 0.9.10, Debian 12's, makes Python's time.sleep fail with
 * EINVAL when the monotonic clock is left alone, and hangs Python when it is faked.)
 *
 * The offset in seconds is read once from /etc/clock-shift, which the detonation writes as root before
 * dropping privileges, and the library is loaded through /etc/ld.so.preload, so neither appears in the
 * package's environment. Statically linked programs (Go binaries) do not load it and see the real time.
 *
 * Built in the quarantine image: gcc -shared -fPIC -O2 -o libclockshift.so clockshift_preload.c -ldl
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static long long shift_seconds = 0;
static int (*real_clock_gettime)(clockid_t, struct timespec *) = 0;
static int (*real_gettimeofday)(struct timeval *, void *) = 0;
static time_t (*real_time)(time_t *) = 0;

__attribute__((constructor)) static void clockshift_init(void) {
    real_clock_gettime = dlsym(RTLD_NEXT, "clock_gettime");
    real_gettimeofday = dlsym(RTLD_NEXT, "gettimeofday");
    real_time = dlsym(RTLD_NEXT, "time");
    int fd = open("/etc/clock-shift", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    char buf[32];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0) return;
    buf[n] = 0;
    shift_seconds = strtoll(buf, 0, 10);
    if (shift_seconds < 0 || shift_seconds > 10LL * 365 * 24 * 3600) shift_seconds = 0;
}

static int is_wall_clock(clockid_t id) {
    return id == CLOCK_REALTIME || id == CLOCK_REALTIME_COARSE
#ifdef CLOCK_TAI
        || id == CLOCK_TAI
#endif
#ifdef CLOCK_REALTIME_ALARM
        || id == CLOCK_REALTIME_ALARM
#endif
        ;
}

int clock_gettime(clockid_t id, struct timespec *tp) {
    if (!real_clock_gettime) real_clock_gettime = dlsym(RTLD_NEXT, "clock_gettime");
    int rc = real_clock_gettime(id, tp);
    if (rc == 0 && tp && is_wall_clock(id)) tp->tv_sec += shift_seconds;
    return rc;
}

int gettimeofday(struct timeval *tv, void *tz) {
    if (!real_gettimeofday) real_gettimeofday = dlsym(RTLD_NEXT, "gettimeofday");
    int rc = real_gettimeofday(tv, tz);
    if (rc == 0 && tv) tv->tv_sec += shift_seconds;
    return rc;
}

time_t time(time_t *out) {
    if (!real_time) real_time = dlsym(RTLD_NEXT, "time");
    time_t now = real_time(0);
    if (now != (time_t)-1) now += shift_seconds;
    if (out) *out = now;
    return now;
}
