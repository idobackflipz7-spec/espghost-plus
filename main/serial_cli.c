#include <string.h>
#include <stdio.h>
#include "serial_cli.h"
#include "wifi_mgr.h"
#include "recon.h"
#include "sniffer.h"
#include "capture.h"
#include "active.h"
#include "esp_console.h"
#include "esp_system.h"

static const char *TAG = "cli";

static int cmd_status(int argc, char **argv)
{
    (void)argc; (void)argv;
    app_state_t *s = app_state_get();
    char b[18] = "-";
    if (s->has_target) bssid_to_str(s->target_bssid, b, sizeof(b));
    printf("mode=%d ch=%u scanning=%d sniffing=%d capturing=%d active=%d target=%s pcap=%s pkts=%u eapol=%u pmkid=%u\n",
           s->mode, s->channel, s->scanning, s->sniffing, s->capturing, s->active, b, s->pcap_file, (unsigned)s->pcap_packets, (unsigned)s->eapol_count, (unsigned)s->pmkid_count);
    return 0;
}

static int cmd_scan(int argc, char **argv)
{
    uint8_t ch = 0;
    if (argc > 1) ch = atoi(argv[1]);
    esp_err_t err = recon_start(ch);
    printf(err == ESP_OK ? "scan started (ch=%u, 0=hop)\n" : "scan err %s\n", ch);
    if (err != ESP_OK) printf("err %s\n", esp_err_to_name(err));
    return 0;
}

static int cmd_scan_stop(int argc, char **argv){ (void)argc;(void)argv; recon_stop(); printf("scan stopping\n"); return 0; }

static int cmd_scan_results(int argc, char **argv)
{
    (void)argc; (void)argv;
    ap_info_t list[MAX_AP_RESULTS]; size_t n = recon_get_results(list, MAX_AP_RESULTS);
    printf("count=%u\n", (unsigned)n);
    for (size_t i=0;i<n;i++){
        char b[18]; bssid_to_str(list[i].bssid,b,sizeof(b));
        printf("%2u  ch=%2u rssi=%4d auth=%u seen=%u  %s  %s\n", (unsigned)i, list[i].channel, list[i].rssi, list[i].auth, list[i].seen, b, list[i].ssid);
    }
    return 0;
}

static int cmd_sniff(int argc, char **argv)
{
    if (argc < 2) { printf("usage: sniff <channel> [mgmt|data|eapol|all] [pcap]\n"); return 1; }
    uint8_t ch = atoi(argv[1]);
    sniff_filter_t f = SNIFF_ALL;
    bool pcap = false;
    for (int i=2;i<argc;i++){
        if (!strcmp(argv[i],"mgmt")) f = SNIFF_MGMT;
        else if (!strcmp(argv[i],"data")) f = SNIFF_DATA;
        else if (!strcmp(argv[i],"eapol")) f = SNIFF_EAPOL;
        else if (!strcmp(argv[i],"all")) f = SNIFF_ALL;
        else if (!strcmp(argv[i],"pcap")) pcap = true;
    }
    esp_err_t err = sniffer_start(ch, f, pcap);
    printf(err==ESP_OK?"sniffer started\n":"sniffer err %s\n", esp_err_to_name(err));
    return 0;
}

static int cmd_sniff_stop(int argc, char **argv){ (void)argc;(void)argv; sniffer_stop(); printf("sniffer stopped\n"); return 0; }

static int cmd_capture(int argc, char **argv)
{
    if (argc < 3) { printf("usage: capture <bssid> <channel> [pcap]\n"); return 1; }
    uint8_t bssid[6]; if (!str_to_bssid(argv[1], bssid)) { printf("bad bssid\n"); return 1; }
    uint8_t ch = atoi(argv[2]);
    bool pcap = (argc > 3 && !strcmp(argv[3], "pcap")) || argc <= 3; // default on
    esp_err_t err = capture_start(bssid, ch, pcap);
    printf(err==ESP_OK?"capture started\n":"capture err %s\n", esp_err_to_name(err));
    return 0;
}

static int cmd_capture_stop(int argc, char **argv){ (void)argc;(void)argv; capture_stop(); printf("capture stopped\n"); return 0; }

static int cmd_active(int argc, char **argv)
{
    // usage: active <deauth|disassoc|beacon|probe> <channel> [bssid] [duration_sec]
    if (argc < 3) { printf("usage: active <deauth|disassoc|beacon|probe> <channel> [bssid] [duration_sec]\n"); return 1; }
    active_mode_t mode;
    if (!strcmp(argv[1],"deauth")) mode=ACT_DEAUTH;
    else if (!strcmp(argv[1],"disassoc")) mode=ACT_DISASSOC;
    else if (!strcmp(argv[1],"beacon")) mode=ACT_BEACON_SPAM;
    else if (!strcmp(argv[1],"probe")) mode=ACT_PROBE_SPAM;
    else { printf("bad mode\n"); return 1; }
    uint8_t ch = atoi(argv[2]);
    uint8_t bssid[6]; uint8_t *bp = NULL; int dur = 10;
    if (argc >= 4 && str_to_bssid(argv[3], bssid)) { bp = bssid; if (argc>=5) dur = atoi(argv[4]); }
    else if (argc >= 4) dur = atoi(argv[3]);
    esp_err_t err = active_start(mode, bp, ch, dur);
    printf(err==ESP_OK?"active started (authorized use only)\n":"active err %s\n", err==ESP_ERR_INVALID_STATE?"busy":esp_err_to_name(err));
    return 0;
}

static int cmd_active_stop(int argc, char **argv){ (void)argc;(void)argv; active_stop(); printf("active stopping\n"); return 0; }

static void register_cmd(const char *name, const char *help, int (*fn)(int,char**))
{
    esp_console_cmd_t cmd = { .command = name, .help = help, .func = fn };
    esp_console_cmd_register(&cmd);
}

esp_err_t serial_cli_start(void)
{
    esp_console_repl_t *repl = NULL;
    esp_console_repl_config_t repl_config = ESP_CONSOLE_REPL_CONFIG_DEFAULT();
    repl_config.prompt = "ghost> ";
    esp_console_dev_uart_config_t hw_config = ESP_CONSOLE_DEV_UART_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_console_new_repl_uart(&hw_config, &repl_config, &repl));

    register_cmd("status", "Show status", cmd_status);
    register_cmd("scan", "scan [ch|0=hop]", cmd_scan);
    register_cmd("scan_stop", "Stop scan", cmd_scan_stop);
    register_cmd("scan_results", "List scan results", cmd_scan_results);
    register_cmd("sniff", "sniff <ch> [mgmt|data|eapol|all] [pcap]", cmd_sniff);
    register_cmd("sniff_stop", "Stop sniffer", cmd_sniff_stop);
    register_cmd("capture", "capture <bssid> <ch> [pcap]", cmd_capture);
    register_cmd("capture_stop", "Stop capture", cmd_capture_stop);
    register_cmd("active", "active <deauth|disassoc|beacon|probe> <ch> [bssid] [dur]", cmd_active);
    register_cmd("active_stop", "Stop active", cmd_active_stop);

    ESP_ERROR_CHECK(esp_console_start_repl(repl));
    ESP_LOGI(TAG, "serial cli ready");
    return ESP_OK;
}
