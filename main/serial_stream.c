#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include "serial_stream.h"
#include "capture.h"
#include "pcap.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

esp_err_t serial_stream_capture(const uint8_t bssid[6], uint8_t channel, int max_packets, int max_seconds)
{
    /* Caller should have printed any human text before this. */
    const char *start = "\n---PCAP_STREAM_START---\n";
    const char *end = "\n---PCAP_STREAM_END---\n";

    /* Write start marker to stdout (still normal mode). */
    write(STDOUT_FILENO, start, strlen(start));

    esp_err_t err = capture_start_serial(bssid, channel);
    if (err != ESP_OK) {
        /* capture_start_serial may have silenced logs only on success path? it does before header write */
        /* ensure logs restored */
        write(STDOUT_FILENO, end, strlen(end));
        printf("ERR %s\n", esp_err_to_name(err));
        return err;
    }

    uint32_t start_pkts = app_state_get()->pcap_packets;
    int elapsed = 0;
    while (app_state_get()->capturing) {
        vTaskDelay(pdMS_TO_TICKS(200));
        elapsed += 200;
        uint32_t pkts = app_state_get()->pcap_packets - start_pkts;
        if (max_packets > 0 && (int)pkts >= max_packets) break;
        if (max_seconds > 0 && elapsed >= max_seconds * 1000) break;
    }
    capture_stop(); /* restores logs */
    write(STDOUT_FILENO, end, strlen(end));
    printf("PCAP_DONE packets=%u eapol=%u pmkid=%u\n", (unsigned)app_state_get()->pcap_packets, (unsigned)app_state_get()->eapol_count, (unsigned)app_state_get()->pmkid_count);
    return ESP_OK;
}
