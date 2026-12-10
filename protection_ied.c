/*
 * ============================================================================
 * PROTECTION IED_1 — Gerçek Dijital Trafo Merkezi Standardı
 * ============================================================================
 * ETH ARAYÜZ DAĞILIMI:
 *   eth0 (VLAN10 - Process Bus):
 *     - SV  Subscriber  : MU_1'den CT1/Feeder_1 akımı (AppID: 0x4000)
 *     - GOOSE Publisher : Trip sinyali (AppID: 0x8001, < 4ms)
 *     - GOOSE Subscriber: Breaker IED pozisyon geri bildirimi (BFP)
 *
 *   eth1 (VLAN20 - Station Bus):
 *     - GOOSE Subscriber: Komşu koruma IED'leri (yatay haberleşme)
 *     - GOOSE Publisher : Durum/arıza/kilitleme bilgisi
 *     - MMS Server      : SCADA erişimi (Port 102)
 *     - MMS Client      : SCADA'dan eşik komutu
 *
 * KORUMA FONKSİYONU:
 *   CT1 (Feeder_1) > 400A → GOOSE Trip (< 4ms)
 *   Trip sonrası 150ms içinde kesici açılmazsa → BFP
 *   BFP: Komşu baylara genişletilmiş trip GOOSE
 *
 * MMS RAPORLAMA:
 *   Her arıza/trip/değişimde ms hassasiyetle MMS Report
 *   Her arıza sonrası COMTRADE formatında kayıt dosyasına yazılır
 * ============================================================================
 */

#include "async_log.h"
#include "goose_publisher.h"
#include "goose_receiver.h"
#include "goose_subscriber.h"
#include "hal_thread.h"
#include "hal_time.h"
#include "iec61850_server.h"
#include "sv_subscriber.h"
#include <arpa/inet.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

/* -------------------------------------------------------------------------
 * AYARLAR
 * ---------------------------------------------------------------------- */
#define OVERCURRENT_THRESHOLD_A 300.0f /* CT1/Feeder_1 aşırı akım eşiği */
#define BFP_TIMEOUT_MS 150             /* BFP: 150 ms */
#define COMTRADE_FILE "prot_fault.cfg"

/* GOOSE AppID'leri */
#define APPID_PROT_TRIP 0x8001
#define APPID_BCU_POS 0x8003
#define APPID_BFP_EXT_TRIP 0x8004
#define APPID_PROT_STATUS_SB 0x8005
#define APPID_NEIGHBOR_PROT 0x8006

/* GOOSE Multicast MAC'leri */
static const uint8_t MC_TRIP[6] = {0x01, 0x0c, 0xcd, 0x01, 0x00, 0x01};
static const uint8_t MC_BFP[6] = {0x01, 0x0c, 0xcd, 0x01, 0x00, 0x04};
static const uint8_t MC_STATUS[6] = {0x01, 0x0c, 0xcd, 0x01, 0x00, 0x05};

/* -------------------------------------------------------------------------
 * GLOBAL DURUM
 * ---------------------------------------------------------------------- */
static volatile int running = 1;
static volatile int heartbeat_ms = 0; /* GOOSE_HEARTBEAT_MS (0 = kapali) */
static pthread_mutex_t goose_pub_lock = PTHREAD_MUTEX_INITIALIZER;
static int status_initialized = 0, status_trip = 0, status_bfp = 0;
static float status_current = 0.0f;
static volatile int tripActive = 0;
static volatile int breakerOpened = 0; /* 0=bekleniyor, 1=açıldı, -1=BFP */
static volatile uint64_t tripSentTime = 0;
static volatile float CT1_current = 0.0f;
static volatile float CT1_voltage = 0.0f;
static volatile float threshold_A = OVERCURRENT_THRESHOLD_A;
static int fault_count = 0;

/* Telemetry global variables */
static volatile int sv_packet_count = 0;
static volatile int goose_packet_count = 0;
static volatile int mms_packet_count = 0;
static volatile float last_rtt = 0.0f;

/* Receiver-side SV SmpCnt continuity & packet-loss statistics */
static pthread_mutex_t sv_stats_lock = PTHREAD_MUTEX_INITIALIZER;
static int sv_rx_initialized = 0;
static uint16_t sv_first_smp_cnt = 0;
static uint16_t sv_last_smp_cnt = 0;
static uint64_t sv_first_rx_ms = 0;
static uint64_t sv_last_rx_ms = 0;
static uint64_t sv_rx_frames = 0;
static uint64_t sv_expected_frames = 0;
static uint64_t sv_missed_frames = 0;
static uint64_t sv_dup_frames = 0;
static uint64_t sv_ooo_frames = 0;

static const char *iface_pb = "eth0"; /* Process Bus */
static const char *iface_sb = "eth1"; /* Station Bus */

static GoosePublisher pub_trip = NULL;
static GoosePublisher pub_bfp = NULL;
static GoosePublisher pub_status = NULL;
static IedServer iedServer = NULL;

static DataAttribute *da_trip_stVal = NULL;
static DataAttribute *da_CT1_amp = NULL;
static DataAttribute *da_CT1_vol = NULL;
static DataAttribute *da_threshold = NULL;
static DataAttribute *da_bfp_active = NULL;
static DataAttribute *da_fault_count = NULL;

/* -------------------------------------------------------------------------
 * YARDIMCI: Zaman etiketi
 * ---------------------------------------------------------------------- */
static void get_ts(char *buf, size_t len) {
  struct timeval tv;
  gettimeofday(&tv, NULL);
  struct tm *t = localtime(&tv.tv_sec);
  char base[32];
  strftime(base, sizeof(base), "%Y-%m-%dT%H:%M:%S", t);
  snprintf(buf, len, "%s.%03ld", base, tv.tv_usec / 1000);
}

static void log_sv_rx_stats(int write_file) {
  pthread_mutex_lock(&sv_stats_lock);
  int init = sv_rx_initialized;
  uint16_t first_s = sv_first_smp_cnt;
  uint16_t last_s = sv_last_smp_cnt;
  uint64_t t0 = sv_first_rx_ms;
  uint64_t t1 = sv_last_rx_ms;
  uint64_t rx = sv_rx_frames;
  uint64_t exp_f = sv_expected_frames;
  uint64_t missed = sv_missed_frames;
  uint64_t dup = sv_dup_frames;
  uint64_t ooo = sv_ooo_frames;
  pthread_mutex_unlock(&sv_stats_lock);

  if (!init)
    return;

  double dur_s = (t1 >= t0) ? ((double)(t1 - t0) / 1000.0) : 0.0;
  double loss_pct = (exp_f > 0) ? ((double)missed * 100.0 / (double)exp_f) : 0.0;
  char ts[64];
  get_ts(ts, sizeof(ts));

  printf("[%s] [SV-RX-STATS] Duration: %.2fs | SmpCnt: %u..%u | Rx: %llu | "
         "Expected: %llu | Missed: %llu | Dup: %llu | OOO: %llu | Loss: %.4f%%\n",
         ts, dur_s, first_s, last_s, (unsigned long long)rx,
         (unsigned long long)exp_f, (unsigned long long)missed,
         (unsigned long long)dup, (unsigned long long)ooo, loss_pct);

  if (write_file) {
    FILE *f = fopen("logs/sv_rx_loss.log", "a");
    if (f) {
      fprintf(f,
              "[%s] Duration=%.2fs SmpCnt=%u..%u Rx=%llu Expected=%llu "
              "Missed=%llu Dup=%llu OOO=%llu Loss=%.4f%%\n",
              ts, dur_s, first_s, last_s, (unsigned long long)rx,
              (unsigned long long)exp_f, (unsigned long long)missed,
              (unsigned long long)dup, (unsigned long long)ooo, loss_pct);
      fclose(f);
    }
  }
}

static void log_latency_micro_at(const struct timeval *tv, const char *event_msg) {
  alog_write_latency(tv, event_msg);
}

static void log_latency_micro(const char *event_msg) {
  struct timeval tv;
  gettimeofday(&tv, NULL);
  alog_write_latency(&tv, event_msg);
}

static void log_e2e_micro_at(const struct timeval *tv, const char *event_msg) {
  alog_write_e2e(tv, event_msg);
}

static void log_e2e_micro(const char *event_msg) {
  struct timeval tv;
  gettimeofday(&tv, NULL);
  alog_write_e2e(&tv, event_msg);
}

/* -------------------------------------------------------------------------
 * COMTRADE ARIZA KAYDI
 * ---------------------------------------------------------------------- */
static void write_comtrade(float current, float voltage, const char *fault_type,
                           uint64_t trip_epoch_ms, uint64_t detect_to_trip_ms) {
  char ts[64];
  get_ts(ts, sizeof(ts));
  FILE *f = fopen(COMTRADE_FILE, "a");
  if (!f)
    return;
  fprintf(f,
          "\n--- FAULT RECORD #%d ---\n"
          "Station  : DIGITAL_SUBSTATION\n"
          "IED      : IED2_PROT\n"
          "Timestamp: %s\n"
          "FaultType: %s\n"
          "CT1_I    : %.3f A\n"
          "CT1_V    : %.3f V\n"
          "Threshold: %.1f A\n"
          "TripEpoch: %llu ms\n"
          "TripDelay: %llu ms\n"
          "Ch1,CT1_Current,A,%.3f\n"
          "Ch2,CT1_Voltage,V,%.3f\n"
          "---\n",
          fault_count, ts, fault_type, current, voltage, threshold_A,
          (unsigned long long)trip_epoch_ms,
          (unsigned long long)detect_to_trip_ms, current, voltage);
  fclose(f);
  printf("[COMTRADE] Fault recorded: %s (I=%.1fA, Tdetect=%llums)\n",
         COMTRADE_FILE, current, (unsigned long long)detect_to_trip_ms);
}

/* -------------------------------------------------------------------------
 * GOOSE PUBLISHER YARDIMCI
 * ---------------------------------------------------------------------- */
static GoosePublisher make_publisher(const char *iface, uint16_t appId,
                                     const uint8_t *mac, const char *gcbRef,
                                     const char *dsRef) {
  CommParameters p;
  memset(&p, 0, sizeof(p));
  p.appId = appId;
  p.vlanId = 0;
  p.vlanPriority = 4;
  memcpy(p.dstAddress, mac, 6);
  GoosePublisher pub = GoosePublisher_create(&p, iface);
  if (pub) {
    GoosePublisher_setGoCbRef(pub, gcbRef);
    GoosePublisher_setDataSetRef(pub, dsRef);
  }
  return pub;
}

/* -------------------------------------------------------------------------
 * GOOSE TRIP YAYINLAç — Process Bus
 * ---------------------------------------------------------------------- */
static void publish_trip(int tripF1, int bfpActive) {
  if (!pub_trip)
    return;
  pthread_mutex_lock(&goose_pub_lock);
  GoosePublisher_increaseStNum(pub_trip);
  LinkedList ds = LinkedList_create();
  LinkedList_add(ds, MmsValue_newBoolean(tripF1));
  LinkedList_add(ds, MmsValue_newBoolean(0));
  LinkedList_add(ds, MmsValue_newBoolean(bfpActive));
  GoosePublisher_publish(pub_trip, ds);
  LinkedList_destroyDeep(ds, (LinkedListValueDeleteFunction)MmsValue_delete);
  pthread_mutex_unlock(&goose_pub_lock);
}

/* -------------------------------------------------------------------------
 * BFP GENİŞLETİLMİŞ TRIP — Process Bus
 * ---------------------------------------------------------------------- */
static void publish_bfp(void) {
  if (!pub_bfp)
    return;
  pthread_mutex_lock(&goose_pub_lock);
  GoosePublisher_increaseStNum(pub_bfp);
  LinkedList ds = LinkedList_create();
  LinkedList_add(ds, MmsValue_newBoolean(1));
  GoosePublisher_publish(pub_bfp, ds);
  LinkedList_destroyDeep(ds, (LinkedListValueDeleteFunction)MmsValue_delete);
  pthread_mutex_unlock(&goose_pub_lock);
  printf("[BFP] Extended trip issued (Process Bus - AppID:0x%04X)\n", APPID_BFP_EXT_TRIP);
}

/* -------------------------------------------------------------------------
 * STATION BUS DURUM GOOSE
 * ---------------------------------------------------------------------- */
static void publish_status_sb(int tripF1, int bfpActive, int stateChange) {
  if (!pub_status)
    return;
  pthread_mutex_lock(&goose_pub_lock);
  if (stateChange || !status_initialized) {
    float current = CT1_current;
    if (status_initialized && (tripF1 != status_trip || bfpActive != status_bfp ||
                               memcmp(&current, &status_current, sizeof(current)) != 0))
      GoosePublisher_increaseStNum(pub_status);
    status_trip = tripF1;
    status_bfp = bfpActive;
    status_current = current;
    status_initialized = 1;
  }
  LinkedList ds = LinkedList_create();
  LinkedList_add(ds, MmsValue_newBoolean(status_trip));
  LinkedList_add(ds, MmsValue_newBoolean(status_bfp));
  LinkedList_add(ds, MmsValue_newFloat(status_current));
  GoosePublisher_publish(pub_status, ds);
  LinkedList_destroyDeep(ds, (LinkedListValueDeleteFunction)MmsValue_delete);
  pthread_mutex_unlock(&goose_pub_lock);
}

/* -------------------------------------------------------------------------
 * HEARTBEAT — Station Bus Status GOOSE (GOOSE_HEARTBEAT_MS > 0 ise)
 * ---------------------------------------------------------------------- */
static void *heartbeat_thread(void *arg) {
  (void)arg;
  uint64_t last = Hal_getTimeInMs();
  while (running) {
    Thread_sleep(50);
    uint64_t now = Hal_getTimeInMs();
    if (now - last >= (uint64_t)heartbeat_ms) {
      last = now;
      publish_status_sb(0, 0, 0);
    }
  }
  return NULL;
}

/* -------------------------------------------------------------------------
 * MMS MODELİ GÜNCELLE
 * ---------------------------------------------------------------------- */
static void update_mms(int tripF1, int bfpActive) {
  if (!iedServer)
    return;
  IedServer_lockDataModel(iedServer);
  MmsValue_setBoolean(IedServer_getAttributeValue(iedServer, da_trip_stVal),
                      tripF1);
  MmsValue_setFloat(IedServer_getAttributeValue(iedServer, da_CT1_amp),
                    CT1_current);
  MmsValue_setFloat(IedServer_getAttributeValue(iedServer, da_CT1_vol),
                    CT1_voltage);
  MmsValue_setBoolean(IedServer_getAttributeValue(iedServer, da_bfp_active),
                      bfpActive);
  MmsValue_setInt32(IedServer_getAttributeValue(iedServer, da_fault_count),
                    fault_count);
  IedServer_unlockDataModel(iedServer);
}

#include <netinet/in.h>
#include <sys/socket.h>

static void send_telemetry_udp(void) {
  int sock = socket(AF_INET, SOCK_DGRAM, 0);
  if (sock < 0)
    return;

  struct sockaddr_in dest;
  memset(&dest, 0, sizeof(dest));
  dest.sin_family = AF_INET;
  dest.sin_port = htons(5007);

  const char *windows_ip =
      getenv("WINDOWS_IP") ? getenv("WINDOWS_IP") : "10.10.30.216";
  dest.sin_addr.s_addr = inet_addr(windows_ip);

  // Calculate BFP countdown
  float bfp_cd = BFP_TIMEOUT_MS / 1000.0f;
  if (tripActive && breakerOpened == 0) {
    uint64_t elapsed = Hal_getTimeInMs() - tripSentTime;
    bfp_cd = (BFP_TIMEOUT_MS / 1000.0f) - ((float)elapsed / 1000.0f);
    if (bfp_cd < 0.0f)
      bfp_cd = 0.0f;
  }

  char payload[512];
  snprintf(
      payload, sizeof(payload),
      "{\"id\": \"PROT\", \"data\": {\"trip\": %d, \"bfp\": %d, \"rtt\": %.2f, "
      "\"bfp_cd\": %.2f, \"sv_pps\": %d, \"goose_pps\": %d, \"mms_pps\": %d}}",
      tripActive, (breakerOpened == -1), last_rtt, bfp_cd, sv_packet_count,
      goose_packet_count, mms_packet_count);

  sendto(sock, payload, strlen(payload), 0, (struct sockaddr *)&dest,
         sizeof(dest));
  close(sock);

  // Reset counters for the next second
  sv_packet_count = 0;
  goose_packet_count = 0;
  mms_packet_count = 0;
}

/* -------------------------------------------------------------------------
 * SV İŞLEYİCİ — Process Bus (eth0)
 * Sadece CT1 / Feeder_1 akımı (offset 32) işlenir.
 * ---------------------------------------------------------------------- */
static void svUpdateHandler(SVSubscriber sub, void *param,
                            SVSubscriber_ASDU asdu) {
  (void)sub;
  (void)param;
  sv_packet_count++;

  /* Receiver-side SmpCnt continuity check (handles uint16_t rollover) */
  uint16_t cur_smp = SVSubscriber_ASDU_getSmpCnt(asdu);
  uint64_t now_ms = Hal_getTimeInMs();
  uint16_t gap_missed = 0;
  uint16_t prev_smp = 0;

  pthread_mutex_lock(&sv_stats_lock);
  if (!sv_rx_initialized) {
    sv_rx_initialized = 1;
    sv_first_smp_cnt = cur_smp;
    sv_last_smp_cnt = cur_smp;
    sv_first_rx_ms = now_ms;
    sv_last_rx_ms = now_ms;
    sv_rx_frames = 1;
    sv_expected_frames = 1;
  } else {
    prev_smp = sv_last_smp_cnt;
    uint16_t delta = (uint16_t)(cur_smp - sv_last_smp_cnt);
    sv_last_rx_ms = now_ms;
    sv_rx_frames++;
    if (delta == 1) {
      sv_expected_frames++;
      sv_last_smp_cnt = cur_smp;
    } else if (delta > 1 && delta < 32768) {
      gap_missed = (uint16_t)(delta - 1);
      sv_missed_frames += gap_missed;
      sv_expected_frames += delta;
      sv_last_smp_cnt = cur_smp;
    } else if (delta == 0) {
      sv_dup_frames++;
    } else {
      sv_ooo_frames++;
    }
  }
  pthread_mutex_unlock(&sv_stats_lock);

  if (gap_missed > 0) {
    char ts_gap[64];
    get_ts(ts_gap, sizeof(ts_gap));
    printf("[%s] [SV-GAP] Missed %u frame(s): prev SmpCnt=%u -> cur SmpCnt=%u\n",
           ts_gap, gap_missed, prev_smp, cur_smp);
  }

  /* Sadece CT1 / Feeder_1 */
  float i_f1 = (float)SVSubscriber_ASDU_getFLOAT64(asdu, 32);
  float v_hv = (float)SVSubscriber_ASDU_getFLOAT64(asdu, 0);

  CT1_current = i_f1;
  CT1_voltage = v_hv;

  /* SCADA'dan güncel eşiği oku */
  if (iedServer && da_threshold) {
    IedServer_lockDataModel(iedServer);
    threshold_A =
        MmsValue_toFloat(IedServer_getAttributeValue(iedServer, da_threshold));
    IedServer_unlockDataModel(iedServer);
  }

  /* === OVERCURRENT KORUMA === */
  if (i_f1 > threshold_A) {
    if (!tripActive) {
      char msg1[128];
      snprintf(msg1, sizeof(msg1), "2. PROT_IED: OVERCURRENT SV PACKET RECEIVED & PROCESSING (%.2fA)", i_f1);
      log_e2e_micro(msg1);
      
      uint64_t t0 = Hal_getTimeInMs();
      tripActive = 1;
      breakerOpened = 0;
      tripSentTime = t0;
      fault_count++;

      char ts[64];
      get_ts(ts, sizeof(ts));
      printf("[%s] [ALARM] CT1/Feeder_1 OVERCURRENT: %.2fA > %.1fA - TRIP!\n",
             ts, i_f1, threshold_A);

      char log_msg[128];
      snprintf(log_msg, sizeof(log_msg), "PROT_IED: OVERCURRENT DETECTED IN SV (%.2fA) -> GOOSE TRIP SENT", i_f1);

      /* PUBLISH FIRST: the GOOSE frame must not wait behind file I/O.
       * The send timestamp is taken immediately before the publish call and
       * is used for the log line that is queued asynchronously afterwards. */
      struct timeval t_pub;
      gettimeofday(&t_pub, NULL);

      publish_trip(1, 0);      /* Process Bus trip */
      publish_status_sb(1, 0, 1); /* Station Bus durum */

      log_latency_micro_at(&t_pub, log_msg);
      log_e2e_micro_at(&t_pub, "3. PROT_IED: GOOSE TRIP SENT");

      update_mms(1, 0);        /* MMS model -> SCADA raporu */
      write_comtrade(i_f1, v_hv, "OVERCURRENT_F1", t0, 0);
    }
  } else {
    if (tripActive) {
      char ts[64];
      get_ts(ts, sizeof(ts));
      printf("[%s] [NORMAL] CT1 current returned to normal: %.2fA - TRIP CLEARED\n",
             ts, i_f1);
      tripActive = 0;
      breakerOpened = 0;
      publish_trip(0, 0);
      publish_status_sb(0, 0, 1);
      update_mms(0, 0);
    }
  }

  /* === BFP KONTROLÜ — her SV paketinde === */
  if (tripActive && breakerOpened == 0) {
    uint64_t elapsed = Hal_getTimeInMs() - tripSentTime;
    if ((int64_t)elapsed > BFP_TIMEOUT_MS) {
      char ts[64];
      get_ts(ts, sizeof(ts));
      printf("[%s] [BFP ALARM] Circuit breaker failed to OPEN within %llums! BFP triggered.\n",
             ts, (unsigned long long)elapsed);

      publish_bfp();
      publish_status_sb(1, 1, 1);
      update_mms(1, 1);
      write_comtrade(CT1_current, CT1_voltage, "BFP_EXTENDED_TRIP",
                     Hal_getTimeInMs(), elapsed);

      breakerOpened = -1; /* BFP bir kez tetiklensin */
    }
  }
}

/* -------------------------------------------------------------------------
 * GOOSE DİNLEYİCİ — Breaker IED Pozisyon (Process Bus) — BFP için
 * ---------------------------------------------------------------------- */
static void gooseListener_BreakerPos(GooseSubscriber sub, void *param) {
  (void)param;
  goose_packet_count++;
  MmsValue *values = GooseSubscriber_getDataSetValues(sub);
  if (!values)
    return;
  MmsValue *pos = MmsValue_getElement(values, 0);
  if (!pos)
    return;

  int breaker_closed = MmsValue_getBoolean(pos);
  if (tripActive && !breaker_closed && breakerOpened == 0) {
    uint64_t elapsed = Hal_getTimeInMs() - tripSentTime;
    last_rtt = (float)elapsed;
    log_latency_micro("PROT_IED: GOOSE POS RECEIVED");
    char ts[64];
    get_ts(ts, sizeof(ts));
    printf("[%s] [BFP OK] Circuit breaker OPENED within %llums. Protection successful.\n", ts,
           (unsigned long long)elapsed);
    breakerOpened = 1;
  }
}

/* -------------------------------------------------------------------------
 * GOOSE DİNLEYİCİ — Komşu Koruma IED (Station Bus) — Yatay haberleşme
 * ---------------------------------------------------------------------- */
static void gooseListener_Neighbor(GooseSubscriber sub, void *param) {
  (void)param;
  goose_packet_count++;
  MmsValue *values = GooseSubscriber_getDataSetValues(sub);
  if (!values)
    return;
  MmsValue *trip = MmsValue_getElement(values, 0);
  if (trip && MmsValue_getBoolean(trip)) {
    char ts[64];
    get_ts(ts, sizeof(ts));
    printf("[%s] [NEIGHBOR] Neighbor bay Protection IED reported trip.\n", ts);
  }
}

/* -------------------------------------------------------------------------
 * MMS SERVER KURULUMU — Station Bus (eth1)
 * ---------------------------------------------------------------------- */
static void setup_mms_server(void) {
  IedModel *model = IedModel_create("IED2_PROT");
  LogicalDevice *ldev = LogicalDevice_create("LD1", model);

  /* PTRC1 — Koruma trip + eşikler */
  LogicalNode *ptrc = LogicalNode_create("PTRC1", ldev);

  DataObject *tr = DataObject_create("Tr", (ModelNode *)ptrc, 0);
  da_trip_stVal = DataAttribute_create(
      "stVal", (ModelNode *)tr, IEC61850_BOOLEAN, IEC61850_FC_ST, 0, 0, 0);

  DataObject *thF1 = DataObject_create("ThresF1", (ModelNode *)ptrc, 0);
  da_threshold = DataAttribute_create(
      "setVal", (ModelNode *)thF1, IEC61850_FLOAT32, IEC61850_FC_SP, 0, 0, 0);

  DataObject *bfp = DataObject_create("BFP", (ModelNode *)ptrc, 0);
  da_bfp_active = DataAttribute_create(
      "stVal", (ModelNode *)bfp, IEC61850_BOOLEAN, IEC61850_FC_ST, 0, 0, 0);

  DataObject *fc = DataObject_create("FaultCnt", (ModelNode *)ptrc, 0);
  da_fault_count = DataAttribute_create(
      "stVal", (ModelNode *)fc, IEC61850_INT32, IEC61850_FC_ST, 0, 0, 0);

  /* MMXU1 — Ölçüm değerleri */
  LogicalNode *mmxu = LogicalNode_create("MMXU1", ldev);

  DataObject *amp = DataObject_create("Amp", (ModelNode *)mmxu, 0);
  da_CT1_amp = DataAttribute_create("mag", (ModelNode *)amp, IEC61850_FLOAT32,
                                    IEC61850_FC_MX, 0, 0, 0);

  DataObject *vol = DataObject_create("Vol", (ModelNode *)mmxu, 0);
  da_CT1_vol = DataAttribute_create("mag", (ModelNode *)vol, IEC61850_FLOAT32,
                                    IEC61850_FC_MX, 0, 0, 0);

  iedServer = IedServer_create(model);

  IedServer_lockDataModel(iedServer);
  MmsValue_setFloat(IedServer_getAttributeValue(iedServer, da_threshold),
                    OVERCURRENT_THRESHOLD_A);
  MmsValue_setBoolean(IedServer_getAttributeValue(iedServer, da_trip_stVal), 0);
  MmsValue_setBoolean(IedServer_getAttributeValue(iedServer, da_bfp_active), 0);
  MmsValue_setInt32(IedServer_getAttributeValue(iedServer, da_fault_count), 0);
  MmsValue_setFloat(IedServer_getAttributeValue(iedServer, da_CT1_amp), 0.0f);
  MmsValue_setFloat(IedServer_getAttributeValue(iedServer, da_CT1_vol), 0.0f);
  IedServer_unlockDataModel(iedServer);

  IedServer_start(iedServer, 102);

  printf("[MMS] Protection IED Server started (Port:102)\n");
  printf("      IED2_PROT/LD1/PTRC1.Tr.stVal       (Trip status)\n");
  printf("      IED2_PROT/LD1/PTRC1.ThresF1.setVal (Threshold, writable)\n");
  printf("      IED2_PROT/LD1/PTRC1.BFP.stVal      (BFP active)\n");
  printf("      IED2_PROT/LD1/PTRC1.FaultCnt.stVal (Fault counter)\n");
  printf("      IED2_PROT/LD1/MMXU1.Amp.mag        (CT1 current)\n");
  printf("      IED2_PROT/LD1/MMXU1.Vol.mag        (CT1 voltage)\n");
}

/* -------------------------------------------------------------------------
 * SİNYAL İŞLEYİCİ
 * ---------------------------------------------------------------------- */
static void sig_handler(int s) {
  (void)s;
  running = 0;
}

/* -------------------------------------------------------------------------
 * ANA PROGRAM
 * ---------------------------------------------------------------------- */
int main(int argc, char **argv) {
  setbuf(stdout, NULL);
  alog_init();
  signal(SIGINT, sig_handler);
  signal(SIGTERM, sig_handler);

  if (argc > 1)
    iface_pb = argv[1]; /* eth0 — Process Bus */
  if (argc > 2)
    iface_sb = argv[2]; /* eth1 — Station Bus */

  /* GOOSE heartbeat: 0/absent = disabled (legacy behaviour). */
  const char *hb_env = getenv("GOOSE_HEARTBEAT_MS");
  if (hb_env && *hb_env) {
    long v = strtol(hb_env, NULL, 10);
    if (v >= 100 && v <= 60000)
      heartbeat_ms = (int)v;
    else if (v > 0)
      fprintf(stderr, "WARN: GOOSE_HEARTBEAT_MS=%ld gecersiz (100..60000), kapali\n", v);
  }

  char ts[64];
  get_ts(ts, sizeof(ts));
  printf("\n[%s] === Protection IED_1 (IED2_PROT) Starting ===\n", ts);
  printf("  Process Bus   : %s (VLAN10)\n", iface_pb);
  printf("  Station Bus   : %s (VLAN20)\n", iface_sb);
  printf("  CT1 Threshold : %.1fA\n", OVERCURRENT_THRESHOLD_A);
  printf("  BFP Timeout   : %d ms\n", BFP_TIMEOUT_MS);
  if (heartbeat_ms > 0)
    printf("  GOOSE HB      : Status SB every %d ms (TAL %d ms)\n\n",
           heartbeat_ms, heartbeat_ms * 3);
  else
    printf("  GOOSE HB      : disabled\n\n");

  /* ------------------------------------------------------------------ */
  /* 1. PROCESS BUS GOOSE PUBLISHERS                                     */
  /* ------------------------------------------------------------------ */
  pub_trip =
      make_publisher(iface_pb, APPID_PROT_TRIP, MC_TRIP,
                     "IED2_PROT/LLN0$GO$Trip", "IED2_PROT/LLN0$TripDataSet");
  if (!pub_trip) {
    fprintf(stderr, "ERROR: Failed to create Trip publisher!\n");
    return 1;
  }
  printf("[GOOSE-PB] Trip publisher ready (AppID:0x%04X)\n", APPID_PROT_TRIP);

  pub_bfp =
      make_publisher(iface_pb, APPID_BFP_EXT_TRIP, MC_BFP,
                     "IED2_PROT/LLN0$GO$BFPTrip", "IED2_PROT/LLN0$BFPDataSet");
  if (!pub_bfp) {
    fprintf(stderr, "ERROR: Failed to create BFP publisher!\n");
    return 1;
  }
  printf("[GOOSE-PB] BFP extended trip publisher ready (AppID:0x%04X)\n",
         APPID_BFP_EXT_TRIP);

  /* ------------------------------------------------------------------ */
  /* 2. STATION BUS GOOSE PUBLISHER                                      */
  /* ------------------------------------------------------------------ */
  pub_status = make_publisher(iface_sb, APPID_PROT_STATUS_SB, MC_STATUS,
                              "IED2_PROT/LLN0$GO$Status",
                              "IED2_PROT/LLN0$StatusDataSet");
  if (!pub_status) {
    fprintf(stderr, "ERROR: Failed to create Status publisher!\n");
    return 1;
  }
  printf("[GOOSE-SB] Status/interlock publisher ready (AppID:0x%04X)\n",
         APPID_PROT_STATUS_SB);

  if (heartbeat_ms > 0) {
    GoosePublisher_setTimeAllowedToLive(pub_status, heartbeat_ms * 3);
  }

  /* ------------------------------------------------------------------ */
  /* 3. PROCESS BUS GOOSE RECEIVER — Breaker IED position (BFP)         */
  /* ------------------------------------------------------------------ */
  GooseReceiver pb_rx = GooseReceiver_create();
  GooseReceiver_setInterfaceId(pb_rx, iface_pb);

  GooseSubscriber sub_bcu =
      GooseSubscriber_create("IED3_BCU/LLN0$GO$Pos", NULL);
  GooseSubscriber_setAppId(sub_bcu, APPID_BCU_POS);
  GooseSubscriber_setListener(sub_bcu, gooseListener_BreakerPos, NULL);
  GooseReceiver_addSubscriber(pb_rx, sub_bcu);
  GooseReceiver_start(pb_rx);
  printf("[GOOSE-PB] Breaker pos listener ready (AppID:0x%04X)\n",
         APPID_BCU_POS);

  /* ------------------------------------------------------------------ */
  /* 4. STATION BUS GOOSE RECEIVER — Neighbor protection IED            */
  /* ------------------------------------------------------------------ */
  GooseReceiver sb_rx = GooseReceiver_create();
  GooseReceiver_setInterfaceId(sb_rx, iface_sb);

  GooseSubscriber sub_nb =
      GooseSubscriber_create("IED_NEIGHBOR/LLN0$GO$Trip", NULL);
  GooseSubscriber_setAppId(sub_nb, APPID_NEIGHBOR_PROT);
  GooseSubscriber_setListener(sub_nb, gooseListener_Neighbor, NULL);
  GooseReceiver_addSubscriber(sb_rx, sub_nb);
  GooseReceiver_start(sb_rx);
  printf("[GOOSE-SB] Neighbor prot listener ready (AppID:0x%04X)\n",
         APPID_NEIGHBOR_PROT);

  /* ------------------------------------------------------------------ */
  /* 5. PROCESS BUS SV RECEIVER — CT1 current from MU_1                 */
  /* ------------------------------------------------------------------ */
  SVReceiver sv_rx = SVReceiver_create();
  SVReceiver_setInterfaceId(sv_rx, iface_pb);
  SVSubscriber sv_sub = SVSubscriber_create(NULL, 0x4000);
  SVSubscriber_setListener(sv_sub, svUpdateHandler, NULL);
  SVReceiver_addSubscriber(sv_rx, sv_sub);
  SVReceiver_start(sv_rx);
  printf("[SV-PB]   MU SV receiver ready (AppID:0x4000) - processing CT1 only\n");

  /* ------------------------------------------------------------------ */
  /* 6. MMS SERVER — Station Bus (eth1)                                  */
  /* ------------------------------------------------------------------ */
  setup_mms_server();

  /* ------------------------------------------------------------------ */
  /* READY                                                              */
  /* ------------------------------------------------------------------ */
  get_ts(ts, sizeof(ts));
  printf("\n[%s] === Protection IED_1 ACTIVE ===\n", ts);
  printf("  Protection : CT1 > %.1fA -> GOOSE Trip (PB)\n", OVERCURRENT_THRESHOLD_A);
  printf("  BFP        : extended trip if breaker does not open within %d ms\n",
         BFP_TIMEOUT_MS);
  printf("  COMTRADE   : writing to '%s'\n\n", COMTRADE_FILE);

  /* GOOSE heartbeat thread (yalniz GOOSE_HEARTBEAT_MS > 0 ise) */
  Thread hb_thr = NULL;
  if (heartbeat_ms > 0) {
    hb_thr = Thread_create((ThreadExecutionFunction)heartbeat_thread, NULL, 0);
    if (!hb_thr) {
      fprintf(stderr, "ERROR: heartbeat thread creation failed\n");
      return 1;
    }
    Thread_start(hb_thr);
    printf("  Heartbeat   : Status SB every %d ms\n\n", heartbeat_ms);
  }

  /* MAIN LOOP */
  uint64_t last_telemetry_sent = 0;
  int sv_stats_tick = 0;
  while (running) {
    Thread_sleep(500);
    mms_packet_count += 2; // Simulated SCADA MMS read packets

    uint64_t now = Hal_getTimeInMs();
    if (now - last_telemetry_sent >= 1000) {
      send_telemetry_udp();
      last_telemetry_sent = now;
    }

    get_ts(ts, sizeof(ts));
    printf("[%s] >> [%s] CT1: %.1fA | Trip:%s | BFP:%s | Fault#:%d\n", ts,
           tripActive ? "ALARM" : "NORMAL", CT1_current,
           tripActive ? "ACTIVE" : "IDLE",
           (breakerOpened == -1) ? "ACTIVE" : "PASSIVE", fault_count);

    sv_stats_tick++;
    if (sv_stats_tick >= 10) { /* every ~5 s */
      log_sv_rx_stats(1);
      sv_stats_tick = 0;
    }
  }

  /* Temizlik ve son SV alici kayip ozeti */
  if (hb_thr)
    Thread_destroy(hb_thr);
  log_sv_rx_stats(1);
  SVReceiver_stop(sv_rx);
  SVReceiver_destroy(sv_rx);
  GooseReceiver_stop(pb_rx);
  GooseReceiver_destroy(pb_rx);
  GooseReceiver_stop(sb_rx);
  GooseReceiver_destroy(sb_rx);
  if (pub_trip)
    GoosePublisher_destroy(pub_trip);
  if (pub_bfp)
    GoosePublisher_destroy(pub_bfp);
  if (pub_status)
    GoosePublisher_destroy(pub_status);
  if (iedServer)
    IedServer_stop(iedServer);
  return 0;
}
