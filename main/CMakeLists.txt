idf_component_register(
    SRCS
        "main.c"
        "wifi_mgr.c"
        "recon.c"
        "sniffer.c"
        "capture.c"
        "active.c"
        "pcap.c"
        "pcap_stream.c"
        "karma.c"
        "ble_mgr.c"
        "clone_ap.c"
        "web_ui.c"
        "serial_cli.c"
        "storage.c"
        "app_log.c"
        "serial_stream.c"
    INCLUDE_DIRS "."
    REQUIRES esp_wifi esp_event esp_http_server nvs_flash spiffs esp_netif esp_timer json console lwip bt
)
