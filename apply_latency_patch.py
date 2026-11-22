"""Apply the sub-10 ms latency plan to the IED sources.

Changes
  1. protection_ied.c : GOOSE trip is published BEFORE any log write; the send
                        timestamp is captured immediately before publish.
  2. protection_ied.c : log_*_micro() now hand the line to the async writer
                        (no fopen/fprintf/fclose on the measurement path).
  3. protection_ied.c : the broken "linux_files/logs/goose_trip_latency.log"
                        writer (always ENOENT inside the container) is removed.
  4. breaker_ied.c    : one timestamp at callback entry feeds both log lines;
                        breaker action runs first, logging is queued.
  5. breaker_ied.c    : position GOOSE is published before the POS log lines.
  6. Makefile         : async_log.c linked into protection_ied and breaker_ied.

Run:  python apply_latency_patch.py
"""
import io
import os
import re
import sys

BASE = os.path.join(os.path.dirname(os.path.abspath(__file__)))

PROT = "protection_ied.c"
BRK = "breaker_ied.c"
MK = "Makefile"


def read(p):
    with io.open(os.path.join(BASE, p), encoding="utf-8", errors="surrogateescape") as fh:
        return fh.read()


def write(p, s):
    with io.open(os.path.join(BASE, p), "w", encoding="utf-8", errors="surrogateescape", newline="") as fh:
        fh.write(s)


def sub_once(text, pattern, repl, label):
    new, n = re.subn(pattern, lambda m: repl, text, count=1, flags=re.S)
    if n != 1:
        print("!! FAILED:", label)
        sys.exit(1)
    print("ok:", label)
    return new


# ---------------------------------------------------------------- protection
p = read(PROT)

p = sub_once(
    p,
    r'static void log_latency_micro\(const char \*event_msg\) \{.*?\n\}\n',
    """static void log_latency_micro_at(const struct timeval *tv, const char *event_msg) {
  alog_write_latency(tv, event_msg);
}

static void log_latency_micro(const char *event_msg) {
  struct timeval tv;
  gettimeofday(&tv, NULL);
  alog_write_latency(&tv, event_msg);
}
""",
    "protection: log_latency_micro -> async",
)

p = sub_once(
    p,
    r'static void log_e2e_micro\(const char \*event_msg\) \{.*?\n\}\n',
    """static void log_e2e_micro_at(const struct timeval *tv, const char *event_msg) {
  alog_write_e2e(tv, event_msg);
}

static void log_e2e_micro(const char *event_msg) {
  struct timeval tv;
  gettimeofday(&tv, NULL);
  alog_write_e2e(&tv, event_msg);
}
""",
    "protection: log_e2e_micro -> async",
)

p = sub_once(
    p,
    r'#include "goose_publisher\.h"',
    '#include "async_log.h"\n#include "goose_publisher.h"',
    "protection: include async_log.h",
)

p = sub_once(
    p,
    r'[ \t]*char log_msg\[128\];.*?write_comtrade\(i_f1, v_hv, "OVERCURRENT_F1", t0, 0\);\n',
    """      char log_msg[128];
      snprintf(log_msg, sizeof(log_msg), "PROT_IED: OVERCURRENT DETECTED IN SV (%.2fA) -> GOOSE TRIP SENT", i_f1);

      /* PUBLISH FIRST: the GOOSE frame must not wait behind file I/O.
       * The send timestamp is taken immediately before the publish call and
       * is used for the log line that is queued asynchronously afterwards. */
      struct timeval t_pub;
      gettimeofday(&t_pub, NULL);

      publish_trip(1, 0);      /* Process Bus trip */
      publish_status_sb(1, 0); /* Station Bus durum */

      log_latency_micro_at(&t_pub, log_msg);
      log_e2e_micro_at(&t_pub, "3. PROT_IED: GOOSE TRIP SENT");

      update_mms(1, 0);        /* MMS model -> SCADA raporu */
      write_comtrade(i_f1, v_hv, "OVERCURRENT_F1", t0, 0);
""",
    "protection: publish-first trip block",
)

write(PROT, p)

# ------------------------------------------------------------------- breaker
b = read(BRK)

b = sub_once(
    b,
    r'static void log_latency_micro\(const char \*event_msg\) \{.*?\n\}\n',
    """static void log_latency_micro_at(const struct timeval *tv, const char *event_msg) {
    alog_write_latency(tv, event_msg);
}

static void log_latency_micro(const char *event_msg) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    alog_write_latency(&tv, event_msg);
}
""",
    "breaker: log_latency_micro -> async",
)

b = sub_once(
    b,
    r'static void log_e2e_micro\(const char \*event_msg\) \{.*?\n\}\n',
    """static void log_e2e_micro_at(const struct timeval *tv, const char *event_msg) {
    alog_write_e2e(tv, event_msg);
}

static void log_e2e_micro(const char *event_msg) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    alog_write_e2e(&tv, event_msg);
}
""",
    "breaker: log_e2e_micro -> async",
)

b = sub_once(
    b,
    r'#include "goose_receiver\.h"',
    '#include "async_log.h"\n#include "goose_receiver.h"',
    "breaker: include async_log.h",
)

b = sub_once(
    b,
    r'    if \(MmsValue_getBoolean\(trip_f1\)\) \{.*?update_breaker\(0, "GOOSE_PROT_TRIP"\);\n',
    """    if (MmsValue_getBoolean(trip_f1)) {
        struct timeval t_rx;
        gettimeofday(&t_rx, NULL);

        /* Timestamp at callback entry. The log lines are queued, not written
         * here, so logging cannot delay the breaker opening. */
        log_latency_micro_at(&t_rx, "BREAKER_IED: GOOSE TRIP RECEIVED (OPENING CB)");
        log_e2e_micro_at(&t_rx, "4. BREAKER_IED: GOOSE TRIP RECEIVED (PROCESSING...)");

        update_breaker(0, "GOOSE_PROT_TRIP");
""",
    "breaker: stamp-at-entry callback",
)

b = sub_once(
    b,
    r'    log_latency_micro\("BREAKER_IED: GOOSE POS SENT.*?publish_pos_goose\(\);\n',
    """    /* Publish the position GOOSE first, then log asynchronously. */
    struct timeval t_pos;
    gettimeofday(&t_pos, NULL);
    publish_pos_goose();

    log_latency_micro_at(&t_pos, "BREAKER_IED: GOOSE POS SENT (CB STATUS CHANGED)");
    if (strcmp(source, "GOOSE_PROT_TRIP") == 0) {
        log_e2e_micro_at(&t_pos, "5. BREAKER_IED: CB OPENED & GOOSE POS SENT");
    }
""",
    "breaker: publish position GOOSE before logging",
)

write(BRK, b)

# ------------------------------------------------------------------ makefile
m = read(MK)
m = sub_once(
    m,
    r'protection_ied: protection_ied\.c\n\t\$\(CC\) \$\(CFLAGS\) protection_ied\.c -o protection_ied \$\(LDFLAGS\)\n',
    "protection_ied: protection_ied.c async_log.c async_log.h\n"
    "\t$(CC) $(CFLAGS) protection_ied.c async_log.c -o protection_ied $(LDFLAGS)\n",
    "Makefile: protection_ied links async_log.c",
)
m = sub_once(
    m,
    r'breaker_ied: breaker_ied\.c\n\t\$\(CC\) \$\(CFLAGS\) breaker_ied\.c -o breaker_ied \$\(LDFLAGS\)\n',
    "breaker_ied: breaker_ied.c async_log.c async_log.h\n"
    "\t$(CC) $(CFLAGS) breaker_ied.c async_log.c -o breaker_ied $(LDFLAGS)\n",
    "Makefile: breaker_ied links async_log.c",
)
write(MK, m)

print("\npatch applied")
