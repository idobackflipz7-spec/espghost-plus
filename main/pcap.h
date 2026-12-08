#pragma once
#include <stdio.h>
#include "app_common.h"

typedef enum { PCAP_SINK_NONE=0, PCAP_SINK_FILE=1, PCAP_SINK_SERIAL=2 } pcap_sink_t;

esp_err_t pcap_open_file(const char *path);
esp_err_t pcap_open_serial(void);
esp_err_t pcap_write_packet(const uint8_t *buf, uint32_t len, int8_t rssi);
void pcap_close(void);
bool pcap_is_open(void);
pcap_sink_t pcap_sink(void);

/* legacy */
esp_err_t pcap_open(const char *path);
