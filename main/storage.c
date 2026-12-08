#include "storage.h"
#include "esp_spiffs.h"
#include <dirent.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include "app_log.h"

static const char *TAG = "storage";

esp_err_t storage_init(void)
{
    esp_vfs_spiffs_conf_t conf = {
        .base_path = "/spiffs",
        .partition_label = "storage",
        .max_files = 8,
        .format_if_mount_failed = true
    };
    esp_err_t err = esp_vfs_spiffs_register(&conf);
    if (err != ESP_OK) { ESP_LOGE(TAG, "spiffs mount failed: %s", esp_err_to_name(err)); return err; }
    size_t total=0, used=0;
    esp_spiffs_info("storage", &total, &used);
    ESP_LOGI(TAG, "spiffs total=%u used=%u", (unsigned)total, (unsigned)used);
    app_log("storage: total=%u used=%u free=%u", (unsigned)total,(unsigned)used,(unsigned)(total-used));
    return ESP_OK;
}

esp_err_t storage_info(size_t *total, size_t *used)
{
    if (total) *total = 0;
    if (used) *used = 0;
    return esp_spiffs_info("storage", total, used);
}

esp_err_t storage_clear_pcaps(void)
{
    DIR *d = opendir("/spiffs");
    if (!d) return ESP_FAIL;
    struct dirent *e; int removed=0;
    while ((e = readdir(d)) != NULL) {
        if (e->d_name[0]=='.') continue;
        const char *n = e->d_name;
        size_t ln = strlen(n);
        bool is_pcap = (ln>5 && strcmp(n+ln-5, ".pcap")==0);
        if (!is_pcap) continue;
        char path[280]; snprintf(path,sizeof(path),"/spiffs/%.64s",n);
        if (unlink(path)==0) removed++;
    }
    closedir(d);
    size_t total=0, used=0; storage_info(&total,&used);
    app_log("storage: cleared %d pcaps (used=%u/%u)", removed, (unsigned)used, (unsigned)total);
    return ESP_OK;
}
