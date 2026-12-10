# --- LIBIEC61850 PATH ---
# Kütüphane genellikle ana klasörünüzde bulunur. PATH'i buna göre güncelliyoruz.
LIB_DIR ?= $(HOME)/libiec61850

# --- COMPILER ---
CC = gcc

# Automatically discover ALL directories containing .h files in the library
IEC_INCLUDES = $(shell find $(LIB_DIR) -name "*.h" -not -path "*/examples/*" -not -path "*/tests/*" -exec dirname {} \; 2>/dev/null | sort -u | sed 's/^/-I/')

CFLAGS = $(IEC_INCLUDES) -Wall -std=c99
LDFLAGS = -L$(LIB_DIR)/build -liec61850 -lpthread -lrt

all: mu_publisher protection_ied breaker_ied control_ied scada_monitor

# Saldiri araclari varsayilan derlemeye DAHIL DEGIL (isletim profilini bozmamak icin).
# Derlemek icin: make attacker
attacker: goose_attacker sv_attacker mms_attacker goose_replay dos_flood

mu_publisher: mu_publisher.c
	$(CC) $(CFLAGS) mu_publisher.c -o mu_publisher $(LDFLAGS)

protection_ied: protection_ied.c async_log.c async_log.h
	$(CC) $(CFLAGS) protection_ied.c async_log.c -o protection_ied $(LDFLAGS)

breaker_ied: breaker_ied.c async_log.c async_log.h
	$(CC) $(CFLAGS) breaker_ied.c async_log.c -o breaker_ied $(LDFLAGS)

control_ied: control_ied.c
	$(CC) $(CFLAGS) control_ied.c -o control_ied $(LDFLAGS)

scada_monitor: scada_monitor.c
	$(CC) $(CFLAGS) scada_monitor.c -o scada_monitor $(LDFLAGS)

# --- SALDIRI ARACLARI (yalnizca izole testbed) ---
goose_attacker: goose_attacker.c
	$(CC) $(CFLAGS) goose_attacker.c -o goose_attacker $(LDFLAGS)

clean:
	rm -f mu_publisher protection_ied breaker_ied control_ied scada_monitor goose_attacker sv_attacker mms_attacker goose_replay dos_flood

# --- STAGE 2/5 SALDIRI ARACLARI (range/attackers) ---
ATTACKER_SRC = range/attackers

sv_attacker: $(ATTACKER_SRC)/sv_attacker.c
	$(CC) $(CFLAGS) $< -o sv_attacker $(LDFLAGS)

mms_attacker: $(ATTACKER_SRC)/mms_attacker.c
	$(CC) $(CFLAGS) $< -o mms_attacker $(LDFLAGS)

goose_replay: $(ATTACKER_SRC)/goose_replay.c
	$(CC) $(CFLAGS) $< -o goose_replay -lpthread

dos_flood: $(ATTACKER_SRC)/dos_flood.c
	$(CC) $(CFLAGS) $< -o dos_flood -lpthread