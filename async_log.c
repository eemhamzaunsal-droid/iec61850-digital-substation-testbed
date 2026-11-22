#define _POSIX_C_SOURCE 200809L

#include "async_log.h"

#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#define ALOG_CAP 4096
#define ALOG_LINELEN 256
#define ALOG_BUFSZ (256 * 1024)

typedef struct {
    char line[ALOG_LINELEN];
    int e2e;
} ALogEntry;

static pthread_mutex_t alog_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t alog_cv;
static pthread_t alog_thread;
static pthread_once_t alog_once = PTHREAD_ONCE_INIT;

static ALogEntry alog_q[ALOG_CAP];
static int alog_head = 0;
static int alog_tail = 0;
static int alog_count = 0;
static int alog_started = 0;
static unsigned long alog_lost = 0;

static FILE *alog_f_lat = NULL;
static FILE *alog_f_e2e = NULL;

/* ---------------------------------------------------------------------- */

static void *alog_worker(void *arg) {
    (void)arg;

    for (;;) {
        pthread_mutex_lock(&alog_mtx);
        while (alog_count == 0) {
            pthread_cond_wait(&alog_cv, &alog_mtx);
        }
        while (alog_count > 0) {
            ALogEntry *e = &alog_q[alog_head];
            FILE *fp = e->e2e ? alog_f_e2e : alog_f_lat;
            if (fp) {
                fputs(e->line, fp);
            }
            alog_head = (alog_head + 1) % ALOG_CAP;
            alog_count--;
        }
        pthread_mutex_unlock(&alog_mtx);

        /* Flush outside the lock: this is the only thread doing file I/O. */
        if (alog_f_lat) fflush(alog_f_lat);
        if (alog_f_e2e) fflush(alog_f_e2e);
    }

    return NULL;
}

static void alog_open_file(FILE **fp, const char *path) {
    if (*fp) {
        return;
    }
    *fp = fopen(path, "a");
    if (*fp) {
        setvbuf(*fp, NULL, _IOFBF, ALOG_BUFSZ);
    }
}

static void alog_start(void) {
    pthread_cond_init(&alog_cv, NULL);

    alog_open_file(&alog_f_lat, "logs/ied_latency.log");
    alog_open_file(&alog_f_e2e, "logs/end_to_end_analysis.log");

    if (pthread_create(&alog_thread, NULL, alog_worker, NULL) == 0) {
        pthread_detach(alog_thread);
        alog_started = 1;
    }
}

static void alog_enqueue(int e2e, const struct timeval *tv, const char *msg) {
    ALogEntry e;
    struct tm tmv;
    time_t sec = (time_t)tv->tv_sec;

    pthread_once(&alog_once, alog_start);

    localtime_r(&sec, &tmv);
    e.e2e = e2e;
    snprintf(e.line, ALOG_LINELEN,
             "[%04d-%02d-%02d %02d:%02d:%02d.%06ld] %s\n",
             tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday,
             tmv.tm_hour, tmv.tm_min, tmv.tm_sec,
             (long)tv->tv_usec, msg);

    pthread_mutex_lock(&alog_mtx);
    if (alog_count < ALOG_CAP) {
        alog_q[alog_tail] = e;
        alog_tail = (alog_tail + 1) % ALOG_CAP;
        alog_count++;
        pthread_cond_signal(&alog_cv);
    } else {
        alog_lost++; /* never block the measurement path */
    }
    pthread_mutex_unlock(&alog_mtx);
}

/* ---------------------------------------------------------------------- */

void alog_init(void) {
    pthread_once(&alog_once, alog_start);
}

void alog_write_latency(const struct timeval *tv, const char *msg) {
    alog_enqueue(0, tv, msg);
}

void alog_write_e2e(const struct timeval *tv, const char *msg) {
    alog_enqueue(1, tv, msg);
}

void alog_flush_now(void) {
    if (!alog_started) {
        return;
    }
    if (alog_f_lat) fflush(alog_f_lat);
    if (alog_f_e2e) fflush(alog_f_e2e);
}

unsigned long alog_dropped(void) {
    return alog_lost;
}
