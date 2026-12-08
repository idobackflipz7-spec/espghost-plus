#pragma once
#include "app_common.h"
esp_err_t storage_init(void);
esp_err_t storage_info(size_t *total, size_t *used);
esp_err_t storage_clear_pcaps(void);
