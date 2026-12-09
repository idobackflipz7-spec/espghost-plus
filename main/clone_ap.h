#pragma once
#include "app_common.h"

typedef struct {
    bool running;
    char ssid[33];
    uint8_t channel;
    char last_pass[65];
    char last_ip[20];
    uint32_t submits;
} clone_ap_status_t;

esp_err_t clone_ap_start(const char *ssid, uint8_t channel);
esp_err_t clone_ap_stop(void);
void clone_ap_get_status(clone_ap_status_t *out);
void clone_ap_record_submit(const char *ip, const char *pass);
bool clone_ap_is_running(void);
const char *clone_ap_ssid(void);
