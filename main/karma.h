#pragma once
#include "app_common.h"
esp_err_t karma_start(uint8_t channel, int duration_sec);
esp_err_t karma_stop(void);
size_t karma_get_ssids(char out[][33], size_t max);
uint32_t karma_sent(void);
