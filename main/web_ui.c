#include <string.h>
#include <stdio.h>
#include <sys/stat.h>
#include <dirent.h>
#include "web_ui.h"
#include "wifi_mgr.h"
#include "recon.h"
#include "sniffer.h"
#include "capture.h"
#include "active.h"
#include "esp_http_server.h"
#include "esp_wifi.h"
#include "esp_netif.h"
#include "cJSON.h"

static const char *TAG = "web";
static httpd_handle_t s_server;

static const char *INDEX_HTML =
"<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
"<title>espghost-plus</title><style>"
"body{font-family:system-ui,Arial;margin:12px;background:#111;color:#eee}button,input,select{margin:3px;padding:6px}"
"pre{background:#1b1b1b;padding:10px;overflow:auto} .row{margin:8px 0;padding:10px;border:1px solid #333;border-radius:6px}"
"table{width:100%;border-collapse:collapse} th,td{padding:6px;border-bottom:1px solid #333;text-align:left;font-size:13px}"
"tr:hover{background:#1f1f1f;cursor:pointer} tr.sel{background:#243b2a} .muted{color:#aaa}"
"</style></head><body>"
"<h2>espghost-plus</h2><p class='muted'>For authorized security testing only.</p>"
"<div class='row'><b>Status</b> <span id='status' class='muted'>loading...</span><br>"
"<button onclick='refresh()'>Refresh</button><button onclick=\"api('/api/scan?ch=0','POST');setTimeout(refresh,1500)\">Scan (hop)</button>"
"<button onclick=\"api('/api/scan_stop','POST');setTimeout(refresh,500)\">Stop scan</button></div>"
"<div class='row'><b>Targets (tap to select)</b><div class='muted'>Selected: <span id='tsel'>none</span></div>"
"<table><thead><tr><th>SSID</th><th>BSSID</th><th>CH</th><th>RSSI</th><th>Seen</th></tr></thead><tbody id='aps'><tr><td colspan=5 class='muted'>No scan results yet</td></tr></tbody></table></div>"
"<div class='row'><b>Actions on selected target</b><br>"
"Filter <select id='f'><option value='all'>all</option><option value='mgmt'>mgmt</option><option value='data'>data</option><option value='eapol'>eapol</option></select>"
"<button onclick='doSniff()'>Sniff target ch</button><button onclick=\"api('/api/sniff_stop','POST');setTimeout(refresh,500)\">Stop sniff</button><br>"
"<button onclick='doCapture()'>Capture EAPOL/PMKID</button><button onclick=\"api('/api/capture_stop','POST');setTimeout(refresh,500)\">Stop capture</button><br>"
"<select id='am'><option>deauth</option><option>disassoc</option><option>beacon</option><option>probe</option></select>"
"Dur(s) <input id='dur' value='10' size=4>"
"<button onclick='doActive()'>Start active</button><button onclick=\"api('/api/active_stop','POST');setTimeout(refresh,500)\">Stop active</button></div>"
"<div class='row'><b>PCAP files</b> <button onclick='loadFiles()'>Refresh files</button><div id='files' class='muted'></div></div>"
"<pre id='out'>ready</pre>"
"<script>"
"let sel=null,aps=[];"
"function v(id){return document.getElementById(id).value}"
"function esc(s){return (s||'').replace(/[&<>]/g,c=>({ '&':'&amp;','<':'&lt;','>':'&gt;' }[c]))}"
"async function api(u,m='GET'){const r=await fetch(u,{method:m});const t=await r.text();document.getElementById('out').textContent=t;return t;}"
"function renderAps(){const tb=document.getElementById('aps'); if(!aps.length){tb.innerHTML='<tr><td colspan=5 class=muted>No scan results yet</td></tr>';return;}"
"tb.innerHTML=aps.map((a,i)=>`<tr class='${sel&&sel.bssid===a.bssid?\"sel\":\"\"}' onclick='pick(${i})'><td>${esc(a.ssid||'(hidden)')}</td><td>${a.bssid}</td><td>${a.ch}</td><td>${a.rssi}</td><td>${a.seen||1}</td></tr>`).join('');"
"document.getElementById('tsel').textContent=sel?`${sel.ssid||'(hidden)'} ${sel.bssid} (ch ${sel.ch})`:'none';}"
"function pick(i){sel=aps[i]; renderAps();}"
"async function refresh(){try{const s=JSON.parse(await (await fetch('/api/status',{cache:'no-store'})).text());"
"document.getElementById('status').textContent=`mode=${s.mode} ch=${s.channel} scan=${s.scanning} sniff=${s.sniffing} cap=${s.capturing} active=${s.active} target=${s.target} eapol=${s.eapol} pmkid=${s.pmkid} pkts=${s.pcap_packets}`;"
"const r=JSON.parse(await (await fetch('/api/scan_results',{cache:'no-store'})).text()); aps=r; if(sel){const m=aps.find(a=>a.bssid===sel.bssid); if(m) sel=m;} renderAps(); }catch(e){document.getElementById('out').textContent='refresh err '+e;}}"
"function needSel(){if(!sel){alert('Select a target AP first'); return false;} return true;}"
"async function doSniff(){if(!needSel())return; await api(`/api/sniff?ch=${sel.ch}&filter=${v('f')}&pcap=1`,'POST'); refresh();}"
"async function doCapture(){if(!needSel())return; await api(`/api/capture?bssid=${encodeURIComponent(sel.bssid)}&ch=${sel.ch}`,'POST'); refresh();}"
"async function doActive(){if(!needSel())return; if(!confirm(`Only use on networks you own/have permission to test.\\nTarget: ${sel.ssid} ${sel.bssid} ch ${sel.ch}`)) return;"
"await api(`/api/active?mode=${v('am')}&ch=${sel.ch}&bssid=${encodeURIComponent(sel.bssid)}&dur=${v('dur')}`,'POST'); refresh();}"
"async function loadFiles(){try{const j=JSON.parse(await (await fetch('/api/files')).text()); document.getElementById('files').innerHTML=j.files.length?j.files.map(f=>`<div><a href='/api/download?name=${encodeURIComponent(f)}'>${f}</a></div>`).join(''):'<div class=muted>none</div>';}catch(e){document.getElementById('files').textContent='err';}}"
"refresh(); loadFiles(); let poll=setInterval(refresh,5000); window.onbeforeunload=()=>clearInterval(poll);"
"</script></body></html>";

static esp_err_t root_get(httpd_req_t *req) {
    httpd_resp_set_type(req, "text/html");
    return httpd_resp_send(req, INDEX_HTML, HTTPD_RESP_USE_STRLEN);
}

static esp_err_t status_get(httpd_req_t *req) {
    app_state_t *s = app_state_get();
    char b[18]="-"; if (s->has_target) bssid_to_str(s->target_bssid,b,sizeof(b));
    cJSON *r=cJSON_CreateObject();
    cJSON_AddNumberToObject(r,"mode",s->mode); cJSON_AddNumberToObject(r,"channel",s->channel);
    cJSON_AddBoolToObject(r,"scanning",s->scanning); cJSON_AddBoolToObject(r,"sniffing",s->sniffing);
    cJSON_AddBoolToObject(r,"capturing",s->capturing); cJSON_AddBoolToObject(r,"active",s->active);
    cJSON_AddStringToObject(r,"target",b); cJSON_AddStringToObject(r,"pcap_file",s->pcap_file);
    cJSON_AddNumberToObject(r,"pcap_packets",s->pcap_packets); cJSON_AddNumberToObject(r,"eapol",s->eapol_count); cJSON_AddNumberToObject(r,"pmkid",s->pmkid_count);
    char *out=cJSON_PrintUnformatted(r); httpd_resp_set_type(req,"application/json"); httpd_resp_sendstr(req,out); free(out); cJSON_Delete(r); return ESP_OK;
}

static int qget(httpd_req_t *req, const char *key, char *val, size_t vlen){ char buf[256]; if (httpd_req_get_url_query_str(req,buf,sizeof(buf))!=ESP_OK) return 0; return httpd_query_key_value(buf,key,val,vlen)==ESP_OK; }

static esp_err_t scan_post(httpd_req_t *req){ char v[8]="0"; qget(req,"ch",v,sizeof(v)); recon_start(atoi(v)); return httpd_resp_sendstr(req,"ok"); }
static esp_err_t scan_stop_post(httpd_req_t *req){ recon_stop(); return httpd_resp_sendstr(req,"ok"); }
static esp_err_t scan_results_get(httpd_req_t *req){
    ap_info_t *list = calloc(MAX_AP_RESULTS, sizeof(ap_info_t));
    if (!list) return httpd_resp_send_err(req,500,"oom");
    size_t n=recon_get_results(list,MAX_AP_RESULTS);
    cJSON *arr=cJSON_CreateArray();
    for(size_t i=0;i<n;i++){ char b[18]; bssid_to_str(list[i].bssid,b,sizeof(b)); cJSON *o=cJSON_CreateObject(); cJSON_AddStringToObject(o,"bssid",b); cJSON_AddStringToObject(o,"ssid",list[i].ssid); cJSON_AddNumberToObject(o,"ch",list[i].channel); cJSON_AddNumberToObject(o,"rssi",list[i].rssi); cJSON_AddNumberToObject(o,"auth",list[i].auth); cJSON_AddNumberToObject(o,"seen",list[i].seen); cJSON_AddItemToArray(arr,o);} 
    free(list);
    char *out=cJSON_PrintUnformatted(arr); httpd_resp_set_type(req,"application/json"); httpd_resp_sendstr(req,out); free(out); cJSON_Delete(arr); return ESP_OK;
}

static esp_err_t select_post(httpd_req_t *req){
    char bssid[24]=""; qget(req,"bssid",bssid,sizeof(bssid));
    uint8_t b[6]; if(!str_to_bssid(bssid,b)) return httpd_resp_send_err(req,400,"bad bssid");
    ap_info_t *list = calloc(MAX_AP_RESULTS, sizeof(ap_info_t));
    if (!list) return httpd_resp_send_err(req,500,"oom");
    size_t n=recon_get_results(list,MAX_AP_RESULTS);
    for(size_t i=0;i<n;i++){
        if(memcmp(list[i].bssid,b,6)==0){
            app_state_t *s=app_state_get(); memcpy(s->target_bssid,b,6); s->has_target=true; s->channel=list[i].channel;
            free(list); return httpd_resp_sendstr(req,"ok");
        }
    }
    free(list);
    app_state_t *s=app_state_get(); memcpy(s->target_bssid,b,6); s->has_target=true; return httpd_resp_sendstr(req,"ok");
}

static esp_err_t sniff_post(httpd_req_t *req){ char ch[8]="1", f[8]="all", pcap[4]="0"; qget(req,"ch",ch,sizeof(ch)); qget(req,"filter",f,sizeof(f)); qget(req,"pcap",pcap,sizeof(pcap));
    sniff_filter_t fl=SNIFF_ALL; if(!strcmp(f,"mgmt"))fl=SNIFF_MGMT; else if(!strcmp(f,"data"))fl=SNIFF_DATA; else if(!strcmp(f,"eapol"))fl=SNIFF_EAPOL;
    esp_err_t err=sniffer_start(atoi(ch),fl,atoi(pcap)!=0); return httpd_resp_sendstr(req, err==ESP_OK?"ok":"err"); }
static esp_err_t sniff_stop_post(httpd_req_t *req){ sniffer_stop(); return httpd_resp_sendstr(req,"ok"); }

static esp_err_t capture_post(httpd_req_t *req){ char bssid[24]="", ch[8]="1"; qget(req,"bssid",bssid,sizeof(bssid)); qget(req,"ch",ch,sizeof(ch)); uint8_t b[6]; if(!str_to_bssid(bssid,b)) return httpd_resp_send_err(req,400,"bad bssid"); esp_err_t err=capture_start(b,atoi(ch),true); return httpd_resp_sendstr(req, err==ESP_OK?"ok":"err"); }
static esp_err_t capture_stop_post(httpd_req_t *req){ capture_stop(); return httpd_resp_sendstr(req,"ok"); }

static esp_err_t active_post(httpd_req_t *req){
    char mode[16]="", ch[8]="1", bssid[24]="", dur[8]="10"; qget(req,"mode",mode,sizeof(mode)); qget(req,"ch",ch,sizeof(ch)); qget(req,"bssid",bssid,sizeof(bssid)); qget(req,"dur",dur,sizeof(dur));
    active_mode_t m; if(!strcmp(mode,"deauth")) m=ACT_DEAUTH; else if(!strcmp(mode,"disassoc")) m=ACT_DISASSOC; else if(!strcmp(mode,"beacon")) m=ACT_BEACON_SPAM; else if(!strcmp(mode,"probe")) m=ACT_PROBE_SPAM; else return httpd_resp_send_err(req,400,"bad mode");
    uint8_t b[6]; uint8_t *bp=NULL; if(str_to_bssid(bssid,b)) bp=b;
    esp_err_t err=active_start(m,bp,atoi(ch),atoi(dur)); return httpd_resp_sendstr(req, err==ESP_OK?"ok":"busy/err");
}
static esp_err_t active_stop_post(httpd_req_t *req){ active_stop(); return httpd_resp_sendstr(req,"ok"); }

static esp_err_t files_get(httpd_req_t *req){
    cJSON *o=cJSON_CreateObject(); cJSON *arr=cJSON_CreateArray();
    DIR *d = opendir(CAPTURE_DIR);
    if (d) {
        struct dirent *e;
        while ((e = readdir(d)) != NULL) {
            if (e->d_name[0] == '.') continue;
            cJSON_AddItemToArray(arr, cJSON_CreateString(e->d_name));
        }
        closedir(d);
    } else {
        app_state_t *s=app_state_get();
        if(strlen(s->pcap_file)) cJSON_AddItemToArray(arr,cJSON_CreateString(s->pcap_file+strlen(CAPTURE_DIR)+1));
    }
    cJSON_AddItemToObject(o,"files",arr);
    char *out=cJSON_PrintUnformatted(o); httpd_resp_set_type(req,"application/json"); httpd_resp_sendstr(req,out); free(out); cJSON_Delete(o); return ESP_OK;
}

static esp_err_t download_get(httpd_req_t *req){
    char name[64]=""; if(!qget(req,"name",name,sizeof(name))) return httpd_resp_send_err(req,400,"name required");
    if(strstr(name,"..")||strchr(name,'/')) return httpd_resp_send_err(req,400,"bad name");
    char path[128]; snprintf(path,sizeof(path), CAPTURE_DIR "/%s", name);
    FILE *f=fopen(path,"rb"); if(!f) return httpd_resp_send_err(req,404,"not found");
    httpd_resp_set_type(req,"application/vnd.tcpdump.pcap");
    char buf[1024]; size_t n; while((n=fread(buf,1,sizeof(buf),f))>0){ if(httpd_resp_send_chunk(req,buf,n)!=ESP_OK){ fclose(f); httpd_resp_sendstr_chunk(req,NULL); return ESP_FAIL; } }
    fclose(f); return httpd_resp_send_chunk(req,NULL,0);
}

static httpd_uri_t routes[] = {
    { .uri="/", .method=HTTP_GET, .handler=root_get },
    { .uri="/api/status", .method=HTTP_GET, .handler=status_get },
    { .uri="/api/scan", .method=HTTP_POST, .handler=scan_post },
    { .uri="/api/scan_stop", .method=HTTP_POST, .handler=scan_stop_post },
    { .uri="/api/scan_results", .method=HTTP_GET, .handler=scan_results_get },
    { .uri="/api/select", .method=HTTP_POST, .handler=select_post },
    { .uri="/api/sniff", .method=HTTP_POST, .handler=sniff_post },
    { .uri="/api/sniff_stop", .method=HTTP_POST, .handler=sniff_stop_post },
    { .uri="/api/capture", .method=HTTP_POST, .handler=capture_post },
    { .uri="/api/capture_stop", .method=HTTP_POST, .handler=capture_stop_post },
    { .uri="/api/active", .method=HTTP_POST, .handler=active_post },
    { .uri="/api/active_stop", .method=HTTP_POST, .handler=active_stop_post },
    { .uri="/api/files", .method=HTTP_GET, .handler=files_get },
    { .uri="/api/download", .method=HTTP_GET, .handler=download_get },
};

esp_err_t web_ui_start(void)
{
    httpd_config_t cfg = HTTPD_DEFAULT_CONFIG();
    cfg.uri_match_fn = httpd_uri_match_wildcard;
    cfg.stack_size = 8192;
    cfg.lru_purge_enable = true;
    ESP_ERROR_CHECK(httpd_start(&s_server, &cfg));
    for (size_t i=0;i<sizeof(routes)/sizeof(routes[0]);i++) httpd_register_uri_handler(s_server, &routes[i]);
    ESP_LOGI(TAG, "web ui on http://192.168.4.1/ (AP: espghost-plus)");
    return ESP_OK;
}
