#pragma once
#include "app_common.h"
typedef enum { SNIFF_MGMT = 1, SNIFF_DATA = 2, SNIFF_EAPOL = 4, SNIFF_ALL = 7 } sniff_filter_t;
esp_err_t sniffer_start(uint8_t channel, sniff_filter_t filter, bool write_pcap);
esp_err_t sniffer_start_socket(int fd, uint8_t channel, sniff_filter_t filter);
esp_err_t sniffer_stop(void);
