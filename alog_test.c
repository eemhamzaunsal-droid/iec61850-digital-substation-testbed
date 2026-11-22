#include "async_log.h"
#include <stdio.h>
#include <sys/time.h>
#include <time.h>

static void sleep_ms(long ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

static double now_us(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return tv.tv_sec * 1e6 + tv.tv_usec;
}

int main(void) {
    struct timeval tv;
    alog_init();

    gettimeofday(&tv, NULL);
    alog_write_latency(&tv, "TEST latency line");
    alog_write_e2e(&tv, "TEST e2e line");
    sleep_ms(300);

    int n = 1000;
    double t0 = now_us();
    for (int i = 0; i < n; i++) {
        gettimeofday(&tv, NULL);
        alog_write_latency(&tv, "BENCH");
    }
    double t1 = now_us();
    sleep_ms(500);

    printf("enqueue cost: %.3f us/call (n=%d)\n", (t1 - t0) / n, n);
    printf("dropped: %lu\n", alog_dropped());
    return 0;
}
