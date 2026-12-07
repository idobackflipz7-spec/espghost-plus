#pragma once
#include <stdio.h>
#include "app_common.h"
esp_err_t pcap_open(const char *path);
esp_err_t pcap_write_packet(const uint8_t *buf, uint32_t len, int8_t rssi);
void pcap_close(void);
bool pcap_is_open(void);
