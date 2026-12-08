#include <string.h>
#include <stdio.h>
#include "serial_cli.h"
#include "wifi_mgr.h"
#include "recon.h"
#include "sniffer.h"
#include "capture.h"
#include "active.h"
#include "serial_stream.h"
#include "pcap.h"
#include "esp_console.h"
#include "esp_system.h"

static const char *TAG = "cli";

static const char *auth_name(uint8_t a){
    switch(a){
        case 0: return "OPEN"; case 1: return "WEP"; case 2: return "WPA"; case 3: return "WPA2";
        case 4: return "WPA/WPA2"; case 5: return "WPA2-ENT"; case 6: return "WPA3"; case 7: return "WPA2/WPA3";
        default: return "?";
    }
}

static int cmd_status(int argc, char **argv)
{
    (void)argc; (void)argv;
    app_state_t *s = app_state_get();
    char b[18] = "-";
    if (s->has_target) bssid_to_str(s->target_bssid, b, sizeof(b));
    printf("mode=%d ch=%u scanning=%d sniffing=%d capturing=%d active=%d target=%s pcap=%s pkts=%u drops=%u failed=%d eapol=%u pmkid=%u\n",
           s->mode, s->channel, s->scanning, s->sniffing, s->capturing, s->active, b, s->pcap_file, (unsigned)s->pcap_packets, (unsigned)pcap_dropped(), pcap_sink_failed()?1:0, (unsigned)s->eapol_count, (unsigned)s->pmkid_count);
    return 0;
}

static int cmd_scan(int argc, char **argv)
{
    uint8_t ch = 0;
    if (argc > 1) ch = atoi(argv[1]);
    esp_err_t err = recon_start(ch);
    if (err == ESP_OK) printf("scan started (ch=%u, 0=hop). Run 'targets' to list/select.\n", ch);
    else printf("scan err %s\n", esp_err_to_name(err));
    return 0;
}

static int cmd_scan_stop(int argc, char **argv){ (void)argc;(void)argv; recon_stop(); printf("scan stopping\n"); return 0; }

static void print_targets(void)
{
    ap_info_t list[MAX_AP_RESULTS]; size_t n = recon_get_results(list, MAX_AP_RESULTS);
    app_state_t *s = app_state_get();
    char sel[18] = "-"; if (s->has_target) bssid_to_str(s->target_bssid, sel, sizeof(sel));
    printf("targets=%u selected=%s\n", (unsigned)n, sel);
    printf(" ID  CH  RSSI  AUTH      BSSID              SSID\n");
    for (size_t i=0;i<n;i++){
        char b[18]; bssid_to_str(list[i].bssid,b,sizeof(b));
        printf("%s%2u  %2u  %4d  %-8s  %s  %s\n", (s->has_target && memcmp(s->target_bssid,list[i].bssid,6)==0)?">":" ", (unsigned)i, list[i].channel, list[i].rssi, auth_name(list[i].auth), b, list[i].ssid[0]?list[i].ssid:"(hidden)");
    }
    if (!n) printf("(no results yet - run: scan 0, wait a few seconds, then targets)\n");
}

static int cmd_scan_results(int argc, char **argv){ (void)argc;(void)argv; print_targets(); return 0; }
static int cmd_targets(int argc, char **argv){ (void)argc;(void)argv; print_targets(); return 0; }

static int cmd_select(int argc, char **argv)
{
    if (argc < 2) { printf("usage: select <id|bssid>\n"); return 1; }
    ap_info_t list[MAX_AP_RESULTS]; size_t n = recon_get_results(list, MAX_AP_RESULTS);
    int idx = -1;
    uint8_t bssid[6];
    if (str_to_bssid(argv[1], bssid)) {
        // match by bssid
        for (size_t i=0;i<n;i++) if (memcmp(list[i].bssid,bssid,6)==0) { idx = (int)i; break; }
        if (idx < 0) { // allow manual
            app_state_t *s=app_state_get(); memcpy(s->target_bssid,bssid,6); s->has_target=true;
            printf("selected manual target %s\n", argv[1]); return 0;
        }
    } else {
        idx = atoi(argv[1]);
    }
    if (idx < 0 || (size_t)idx >= n) { printf("invalid target id\n"); return 1; }
    app_state_t *s = app_state_get();
    memcpy(s->target_bssid, list[idx].bssid, 6);
    s->has_target = true;
    s->channel = list[idx].channel;
    char b[18]; bssid_to_str(list[idx].bssid,b,sizeof(b));
    printf("selected [%d] %s ch=%u ssid=%s\n", idx, b, list[idx].channel, list[idx].ssid[0]?list[idx].ssid:"(hidden)");
    return 0;
}

static bool get_target(uint8_t bssid[6], uint8_t *ch)
{
    app_state_t *s = app_state_get();
    if (!s->has_target) return false;
    memcpy(bssid, s->target_bssid, 6);
    *ch = s->channel ? s->channel : 1;
    // prefer latest channel from scan results
    ap_info_t list[MAX_AP_RESULTS]; size_t n = recon_get_results(list, MAX_AP_RESULTS);
    for (size_t i=0;i<n;i++) if (memcmp(list[i].bssid,bssid,6)==0) { *ch = list[i].channel; break; }
    return true;
}

static int cmd_sniff(int argc, char **argv)
{
    // sniff [ch|target] [mgmt|data|eapol|all] [pcap]
    uint8_t ch = 0; sniff_filter_t f = SNIFF_ALL; bool pcap = true; bool use_target=false;
    if (argc >= 2 && strcmp(argv[1],"target")==0) { use_target=true; }
    else if (argc >= 2) ch = atoi(argv[1]);
    for (int i=2;i<argc;i++){
        if (!strcmp(argv[i],"mgmt")) f = SNIFF_MGMT;
        else if (!strcmp(argv[i],"data")) f = SNIFF_DATA;
        else if (!strcmp(argv[i],"eapol")) f = SNIFF_EAPOL;
        else if (!strcmp(argv[i],"all")) f = SNIFF_ALL;
        else if (!strcmp(argv[i],"nopcap")) pcap = false;
        else if (!strcmp(argv[i],"pcap")) pcap = true;
    }
    if (use_target) { uint8_t b[6]; if(!get_target(b,&ch)){ printf("no target selected. run: targets then select <id>\n"); return 1; } }
    if (ch==0) ch = app_state_get()->channel ? app_state_get()->channel : 1;
    esp_err_t err = sniffer_start(ch, f, pcap);
    if (err == ESP_OK) printf("sniffer started ch=%u\n", ch);
    else printf("sniffer err %s\n", esp_err_to_name(err));
    return 0;
}

static int cmd_sniff_stop(int argc, char **argv){ (void)argc;(void)argv; sniffer_stop(); printf("sniffer stopped\n"); return 0; }

static int cmd_capture(int argc, char **argv)
{
    // capture [target|bssid] [channel]
    uint8_t bssid[6]; uint8_t ch=0;
    if (argc >= 2 && strcmp(argv[1],"target")==0) {
        if(!get_target(bssid,&ch)){ printf("no target selected. run: targets then select <id>\n"); return 1; }
        if (argc >= 3) ch = atoi(argv[2]);
    } else {
        if (argc < 3) { printf("usage: capture <target|bssid> [channel]\n"); return 1; }
        if (!str_to_bssid(argv[1], bssid)) { printf("bad bssid\n"); return 1; }
        ch = atoi(argv[2]);
    }
    esp_err_t err = capture_start(bssid, ch, true);
    char b[18]; bssid_to_str(bssid,b,sizeof(b));
    printf(err==ESP_OK?"capture started target=%s ch=%u\n":"capture err %s\n", err==ESP_OK?b:esp_err_to_name(err), ch);
    return 0;
}

static int cmd_capture_serial(int argc, char **argv)
{
    // capture_serial <target|bssid> <channel|-> <max_packets> <max_seconds>
    // Streams raw PCAP to stdout (binary). Stop with reset or by limits.
    if (argc < 5) { printf("usage: capture_serial <target|bssid> <ch|-> <max_packets> <max_seconds>\n"); return 1; }
    uint8_t bssid[6]; uint8_t ch=0;
    if (strcmp(argv[1],"target")==0) {
        if(!get_target(bssid,&ch)){ printf("no target selected\n"); return 1; }
        if (strcmp(argv[2],"-")!=0) ch = atoi(argv[2]);
    } else {
        if (!str_to_bssid(argv[1], bssid)) { printf("bad bssid\n"); return 1; }
        ch = atoi(argv[2]);
    }
    int max_packets = atoi(argv[3]);
    int max_seconds = atoi(argv[4]);
    // No printf before stream: stream writes binary pcap header first.
    esp_err_t err = serial_stream_capture(bssid, ch, max_packets, max_seconds);
    return err==ESP_OK ? 0 : 1;
}

static int cmd_capture_stop(int argc, char **argv){ (void)argc;(void)argv; capture_stop(); printf("capture stopped\n"); return 0; }

static int cmd_active(int argc, char **argv)
{
    // active <deauth|disassoc|beacon|probe> <target|channel> [bssid] [duration_sec]
    if (argc < 3) { printf("usage: active <deauth|disassoc|beacon|probe> <target|ch> [bssid] [dur]\n"); return 1; }
    active_mode_t mode;
    if (!strcmp(argv[1],"deauth")) mode=ACT_DEAUTH;
    else if (!strcmp(argv[1],"disassoc")) mode=ACT_DISASSOC;
    else if (!strcmp(argv[1],"beacon")) mode=ACT_BEACON_SPAM;
    else if (!strcmp(argv[1],"probe")) mode=ACT_PROBE_SPAM;
    else { printf("bad mode\n"); return 1; }

    uint8_t ch = 0; uint8_t bssid[6]; uint8_t *bp = NULL; int dur = 10;
    if (strcmp(argv[2], "target")==0) {
        if (mode==ACT_DEAUTH || mode==ACT_DISASSOC) {
            if(!get_target(bssid,&ch)){ printf("no target selected\n"); return 1; }
            bp = bssid;
        } else {
            app_state_t *s=app_state_get(); ch = s->channel ? s->channel : 1;
            if (s->has_target) { ap_info_t l[MAX_AP_RESULTS]; size_t n=recon_get_results(l,MAX_AP_RESULTS); for(size_t i=0;i<n;i++) if(memcmp(l[i].bssid,s->target_bssid,6)==0){ch=l[i].channel;break;} }
        }
        if (argc >= 4) dur = atoi(argv[3]);
    } else {
        ch = atoi(argv[2]);
        if (argc >= 4 && str_to_bssid(argv[3], bssid)) { bp = bssid; if (argc>=5) dur = atoi(argv[4]); }
        else if (argc >= 4) dur = atoi(argv[3]);
    }
    if ((mode==ACT_DEAUTH || mode==ACT_DISASSOC) && !bp) { printf("deauth/disassoc require target or bssid\n"); return 1; }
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
    register_cmd("targets", "List/selectable targets", cmd_targets);
    register_cmd("select", "select <id|bssid>", cmd_select);
    register_cmd("sniff", "sniff <ch|target> [mgmt|data|eapol|all] [pcap|nopcap]", cmd_sniff);
    register_cmd("sniff_stop", "Stop sniffer", cmd_sniff_stop);
    register_cmd("capture", "capture <target|bssid> [ch]", cmd_capture);
    register_cmd("capture_serial", "capture_serial <target|bssid> <ch|-> <max_pkts> <max_sec> (binary pcap to stdout)", cmd_capture_serial);
    register_cmd("capture_stop", "Stop capture", cmd_capture_stop);
    register_cmd("active", "active <deauth|disassoc|beacon|probe> <target|ch> [bssid] [dur]", cmd_active);
    register_cmd("active_stop", "Stop active", cmd_active_stop);

    ESP_ERROR_CHECK(esp_console_start_repl(repl));
    ESP_LOGI(TAG, "serial cli ready");
    return ESP_OK;
}
