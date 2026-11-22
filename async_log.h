#ifndef ASYNC_LOG_H
#define ASYNC_LOG_H

#include <sys/time.h>

/*
 * Non-blocking logger for the IED measurement path.
 *
 * The calling thread only formats one line and puts it on a ring buffer.
 * A dedicated writer thread performs all file I/O, so no fopen/fclose/fflush
 * happens on the GOOSE publish/receive path any more.  This removes the
 * ~4.5-5.7 ms shared-folder write that was previously measured between the
 * IED log lines.
 *
 * Files (relative to the working directory of the container, i.e. /app):
 *   logs/ied_latency.log
 *   logs/end_to_end_analysis.log
 */

/* Starts the writer thread and opens both files. Call once at start-up so
 * that the first GOOSE event does not pay the open/thread-creation cost. */
void alog_init(void);

void alog_write_latency(const struct timeval *tv, const char *msg);
void alog_write_e2e(const struct timeval *tv, const char *msg);
void alog_flush_now(void);
unsigned long alog_dropped(void);

#endif /* ASYNC_LOG_H */
