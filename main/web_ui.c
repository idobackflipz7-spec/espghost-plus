#include <string.h>
#include <stdio.h>
#include <sys/stat.h>
#include <dirent.h>
#include <stdlib.h>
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
#include "app_log.h"
#include "storage.h"
#include "pcap.h"

static const char *TAG = "web";
static httpd_handle_t s_server;



static const char *INDEX_HTML =
"<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
"<title>espghost-plus</title><style>"
"body{font-family:system-ui,Arial;margin:12px;background:#111;color:#eee}button,input,select{margin:3px;padding:6px}"
"pre{background:#1b1b1b;padding:10px;overflow:auto;max-height:260px} .row{margin:8px 0;padding:10px;border:1px solid #333;border-radius:6px}"
"table{width:100%;border-collapse:collapse} th,td{padding:6px;border-bottom:1px solid #333;text-align:left;font-size:13px}"
"tr:hover{background:#1f1f1f;cursor:pointer} tr.sel{background:#243b2a} .muted{color:#aaa}.ok{color:#7fd37f}.err{color:#ff8080}"
"</style></head><body>"
"<h2>espghost-plus <span class='muted' style='font-size:12px'>v0.4.0</span></h2><p class='muted'>For authorized security testing only. Connect to AP <b>espghost-plus</b> and use this page. For large captures use TCP streaming on port 19000 / serial streaming (no flash).</p>"
"<div class='row'><b>Status</b> <span id='status' class='muted'>loading...</span><br>"
"<button onclick='refresh()'>Refresh</button>"
"<button onclick=\"act('/api/scan?ch=0','POST','Scan all channels started')\">Scan all (one-shot)</button>"
"<button onclick=\"act('/api/scan?ch=1','POST','Hop scan started (may disconnect UI)')\">Scan hop (can drop WiFi)</button>"
"<button onclick=\"act('/api/scan_stop','POST','Scan stop requested')\">Stop scan</button></div>"
"<div class='row'><b>Targets (tap to select)</b><div class='muted'>Selected: <span id='tsel'>none</span></div>"
"<table><thead><tr><th>SSID</th><th>BSSID</th><th>CH</th><th>RSSI</th><th>Seen</th></tr></thead><tbody id='aps'><tr><td colspan=5 class='muted'>No scan results yet. Press Scan.</td></tr></tbody></table></div>"
"<div class='row'><b>Actions on selected target</b><br>"
"Filter <select id='f'><option value='all'>all</option><option value='mgmt'>mgmt</option><option value='data'>data</option><option value='eapol'>eapol</option></select>"
"<button onclick='doSniff()'>Sniff target</button>"
"<button onclick=\"act('/api/sniff_stop','POST','Sniff stop requested')\">Stop sniff</button><br>"
"<button onclick='doCapture()'>Capture EAPOL/PMKID</button>"
"<button onclick=\"act('/api/capture_stop','POST','Capture stop requested')\">Stop capture</button><br>"
"<select id='am'><option>deauth</option><option>disassoc</option><option>beacon</option><option>probe</option></select>"
"Dur(s) <input id='dur' value='10' size=4>"
"<button onclick='doActive()'>Start active</button>"
"<button onclick=\"act('/api/active_stop','POST','Active stop requested')\">Stop active</button></div>"
"<div class='row'><b>Output mode (for capture/sniff)</b><br>"
"<label><input type='checkbox' id='outFile' checked onchange='setOut(\"file\")'> Save to device file (SPIFFS, small/limited)</label><br>"
"<label><input type='checkbox' id='outTcp' onchange='setOut(\"tcp\")'> TCP stream (recommended, no storage limit)</label><br>"
"<label><input type='checkbox' id='outSerial' onchange='setOut(\"serial\")'> Serial stream (USB, no storage limit)</label>"
"<div class='muted' style='margin-top:6px'>TCP/Serial stream does NOT save on the device. It streams a live .pcap to your PC while capturing.</div>"
"<div id='streamBox' style='display:none;margin-top:8px'><b>Run this on your PC:</b>"
"<pre id='streamCmd' style='white-space:pre-wrap'></pre>"
"<div class='muted' id='streamNote'></div></div></div>"
"<div class='row'><b>PCAP files / storage</b> <button onclick='loadFiles()'>Refresh files</button> <button onclick=\"act('/api/storage/clear','POST','Clear PCAPs requested')\">Clear PCAPs</button> <span id='storage' class='muted'></span><div id='files' class='muted'></div></div>"
"<div class='row'><b>Activity log</b> <button onclick='loadLog()'>Refresh log</button>"
"<pre id='log' class='muted'>loading...</pre></div>"
"<pre id='out'>ready</pre>"
"<script>"
"let sel=null,aps=[],outMode='file';"
"function v(id){return document.getElementById(id).value}"
"function esc(s){return (s||'').replace(/[&<>]/g,c=>({ '&':'&amp;','<':'&lt;','>':'&gt;' }[c]))}"
"function ui(msg,cls){const o=document.getElementById('out'); o.className=cls||''; o.textContent=msg; }"
"async function api(u,m='GET'){const r=await fetch(u,{method:m,cache:'no-store'});const t=await r.text(); if(!r.ok) throw new Error(r.status+' '+t); return t;}"
"async function act(u,m,msg){try{ui(msg+' ...'); const t=await api(u,m); ui(msg+': '+t,'ok'); await loadLog(); await refresh();}catch(e){ui('ERR '+msg+': '+e,'err'); await loadLog();}}"
"function setOut(mode){outMode=mode; document.getElementById('outFile').checked=(mode==='file'); document.getElementById('outTcp').checked=(mode==='tcp'); document.getElementById('outSerial').checked=(mode==='serial'); document.getElementById('streamBox').style.display=(mode==='file')?'none':'block'; renderStreamCmd();}"
"function renderStreamCmd(){const b=sel?sel.bssid:'AA:BB:CC:DD:EE:FF'; const ch=sel?(sel.ch||1):1; const filt=v('f')||'all';"
" if(outMode==='tcp'){document.getElementById('streamCmd').textContent='# 1) Connect your PC to WiFi: espghost-plus (password ghost1234)\\n# 2) Run on your PC (saves a .pcap you can open in Wireshark):\\npython3 tools/pcap_tcp_capture.py --bssid '+b+' --channel '+ch+' --seconds 60 --out capture.pcap\\n# raw sniff instead:\\npython3 tools/pcap_tcp_capture.py --sniff --channel '+ch+' --filter '+filt+' --seconds 30 --out sniff.pcap';"
"  document.getElementById('streamNote').textContent='No file is stored on the ESP32. The PCAP streams live to your PC. For best reliability capture on the AP channel (ch 1) or use serial mode (single-radio limitation).';}"
" else if(outMode==='serial'){document.getElementById('streamCmd').textContent='# 1) Plug the ESP32-C3 into your PC via USB\\n# 2) Run on your PC (replace PORT with your serial port):\\npython3 tools/pcap_serial_capture.py --port /dev/ttyACM0 --bssid '+b+' --channel '+ch+' --seconds 60 --out capture.pcap';"
"  document.getElementById('streamNote').textContent='No file is stored on the ESP32. Most reliable option (USB cable). Uses the serial capture stream.';}"
" else {document.getElementById('streamCmd').textContent=''; document.getElementById('streamNote').textContent='';}}"
"function renderAps(){const tb=document.getElementById('aps'); if(!aps.length){tb.innerHTML='<tr><td colspan=5 class=muted>No scan results yet. Press Scan.</td></tr>';return;}"
"tb.innerHTML=aps.map((a,i)=>`<tr class='${sel&&sel.bssid===a.bssid?\"sel\":\"\"}' onclick='pick(${i})'><td>${esc(a.ssid||'(hidden)')}</td><td>${a.bssid}</td><td>${a.ch}</td><td>${a.rssi}</td><td>${a.seen||1}</td></tr>`).join('');"
"document.getElementById('tsel').textContent=sel?`${sel.ssid||'(hidden)'} ${sel.bssid} (ch ${sel.ch})`:'none'; renderStreamCmd();}"
"async function pick(i){sel=aps[i]; renderAps(); try{await api(`/api/select?bssid=${encodeURIComponent(sel.bssid)}`,'POST'); ui('Selected target: '+(sel.ssid||'(hidden)')+' '+sel.bssid+' ch '+sel.ch,'ok'); loadLog();}catch(e){ui('Select failed: '+e,'err');}}"
"async function refresh(){try{const s=JSON.parse(await api('/api/status'));"
"document.getElementById('status').textContent=`mode=${s.mode} ch=${s.channel} scan=${s.scanning} sniff=${s.sniffing} cap=${s.capturing} active=${s.active} target=${s.target} eapol=${s.eapol} pmkid=${s.pmkid} pkts=${s.pcap_packets} drops=${s.pcap_dropped}${s.pcap_failed?' REC-STOPPED':''}`;"
"aps=JSON.parse(await api('/api/scan_results')); if(sel){const m=aps.find(a=>a.bssid===sel.bssid); if(m) sel=m;} renderAps(); }catch(e){ui('refresh err '+e+' (if you used hop scan, WiFi may have dropped; reconnect to espghost-plus)','err');}}"
"function needSel(){if(!sel){ui('Select a target AP first','err'); alert('Select a target AP first'); return false;} return true;}"
"function needSel(){if(!sel){ui('Select a target AP first','err'); alert('Select a target AP first'); return false;} return true;}"
"async function doSniff(){if(!needSel())return; if(outMode!=='file'){setOut(outMode); ui('TCP/Serial mode selected: run the command shown above on your PC to start the stream. (Nothing is saved on the device in this mode.)','ok'); return;} await act(`/api/sniff?ch=${sel.ch}&filter=${v('f')}&pcap=1`,'POST',`Sniff start on ${sel.ssid||sel.bssid} ch ${sel.ch}`);}"
"async function doCapture(){if(!needSel())return; if(outMode!=='file'){setOut(outMode); ui('TCP/Serial mode selected: run the command shown above on your PC to start the stream. (Nothing is saved on the device in this mode.)','ok'); return;} const ch=sel.ch||1; await act(`/api/capture?bssid=${encodeURIComponent(sel.bssid)}&ch=${ch}`,'POST',`Capture start on ${sel.ssid||sel.bssid} (${sel.bssid}) ch ${ch}`);}"
"async function doActive(){if(!needSel())return; const mode=v('am'); if(!confirm(`Only use on networks you own/have permission to test.\\n\\nMode: ${mode}\\nTarget: ${sel.ssid||'(hidden)'} ${sel.bssid} ch ${sel.ch}\\nDuration: ${v('dur')}s`)) return;"
"await act(`/api/active?mode=${mode}&ch=${sel.ch}&bssid=${encodeURIComponent(sel.bssid)}&dur=${v('dur')}`,'POST',`Active ${mode} started on ${sel.ssid||sel.bssid}`);}"
"async function loadFiles(){try{const j=JSON.parse(await api('/api/files')); document.getElementById('files').innerHTML=j.files.length?j.files.map(f=>`<div><a href='/api/download?name=${encodeURIComponent(f)}'>${f}</a></div>`).join(''):'<div class=muted>none</div>'; const st=JSON.parse(await api('/api/storage')); document.getElementById('storage').textContent=`storage used ${st.used}/${st.total} free ${st.free}`;}catch(e){document.getElementById('files').textContent='err '+e;}}"
"async function loadLog(){try{document.getElementById('log').textContent=await api('/api/log')||'(no log)';}catch(e){document.getElementById('log').textContent='log err '+e;}}"
"refresh(); loadFiles(); loadLog(); let poll=setInterval(()=>{refresh(); loadLog();},5000); window.onbeforeunload=()=>clearInterval(poll);"
"</script></body></html>";

static esp_err_t root_get(httpd_req_t *req) {
    httpd_resp_set_type(req, "text/html");
    return httpd_resp_send(req, INDEX_HTML, HTTPD_RESP_USE_STRLEN);
}

static const char *method_name(int m){
    switch(m){case HTTP_GET:return "GET";case HTTP_POST:return "POST";case HTTP_PUT:return "PUT";case HTTP_DELETE:return "DELETE";default:return "?";}
}
static esp_err_t not_found_handler(httpd_req_t *req, httpd_err_code_t err)
{
    (void)err;
    app_log("web: 404 %s %s", method_name(req->method), req->uri);
    char msg[128];
    snprintf(msg, sizeof(msg), "No handler for %.8s %.96s", method_name(req->method), req->uri);
    httpd_resp_send_err(req, HTTPD_404_NOT_FOUND, msg);
    return ESP_OK;
}

static esp_err_t status_get(httpd_req_t *req) {
    app_state_t *s = app_state_get();
    char b[18]="-"; if (s->has_target) bssid_to_str(s->target_bssid,b,sizeof(b));
    cJSON *r=cJSON_CreateObject();
    cJSON_AddStringToObject(r,"version",APP_VERSION);
    cJSON_AddNumberToObject(r,"mode",s->mode); cJSON_AddNumberToObject(r,"channel",s->channel);
    cJSON_AddBoolToObject(r,"scanning",s->scanning); cJSON_AddBoolToObject(r,"sniffing",s->sniffing);
    cJSON_AddBoolToObject(r,"capturing",s->capturing); cJSON_AddBoolToObject(r,"active",s->active);
    cJSON_AddStringToObject(r,"target",b); cJSON_AddStringToObject(r,"pcap_file",s->pcap_file);
    cJSON_AddNumberToObject(r,"pcap_packets",s->pcap_packets); cJSON_AddNumberToObject(r,"eapol",s->eapol_count); cJSON_AddNumberToObject(r,"pmkid",s->pmkid_count);
    cJSON_AddNumberToObject(r,"pcap_dropped",pcap_dropped()); cJSON_AddNumberToObject(r,"pcap_sink",(int)pcap_sink()); cJSON_AddBoolToObject(r,"pcap_failed",pcap_sink_failed());
    char *out=cJSON_PrintUnformatted(r); httpd_resp_set_type(req,"application/json"); httpd_resp_sendstr(req,out); free(out); cJSON_Delete(r); return ESP_OK;
}

static void url_decode(char *dst, const char *src, size_t dst_len){
    size_t di=0;
    for(size_t i=0; src[i] && di+1<dst_len; i++){
        if(src[i]=='%' && src[i+1] && src[i+2]){
            char hex[3]={src[i+1],src[i+2],0}; char *end=NULL; long v=strtol(hex,&end,16);
            if(end && *end==0){ dst[di++]=(char)v; i+=2; continue; }
        }
        if(src[i]=='+'){ dst[di++]=' '; continue; }
        dst[di++]=src[i];
    }
    dst[di]=0;
}
static int qget(httpd_req_t *req, const char *key, char *val, size_t vlen){
    char buf[256]; char tmp[128];
    if (httpd_req_get_url_query_str(req,buf,sizeof(buf))!=ESP_OK) return 0;
    if (httpd_query_key_value(buf,key,tmp,sizeof(tmp))!=ESP_OK) return 0;
    url_decode(val, tmp, vlen);
    return 1;
}

static esp_err_t scan_post(httpd_req_t *req){
    char v[8]="all"; qget(req,"ch",v,sizeof(v));
    if (!strcmp(v,"all") || !strcmp(v,"0")) { app_log("web: scan once all channels (safe for web UI)"); recon_scan_once(); }
    else if (!strcmp(v,"hop")) { app_log("web: scan hop start (may disrupt AP/control connection)"); recon_start(0); }
    else { int ch=atoi(v); app_log("web: scan start fixed ch=%d", ch); recon_start((uint8_t)ch); }
    return httpd_resp_sendstr(req,"ok");
}
static esp_err_t scan_stop_post(httpd_req_t *req){ app_log("web: scan stop"); recon_stop(); return httpd_resp_sendstr(req,"ok"); }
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
    uint8_t b[6]; if(!str_to_bssid(bssid,b)) { app_log("web: select bad bssid '%s'", bssid); return httpd_resp_send_err(req,400,"bad bssid"); }
    ap_info_t *list = calloc(MAX_AP_RESULTS, sizeof(ap_info_t));
    if (!list) return httpd_resp_send_err(req,500,"oom");
    size_t n=recon_get_results(list,MAX_AP_RESULTS);
    for(size_t i=0;i<n;i++){
        if(memcmp(list[i].bssid,b,6)==0){
            app_state_t *s=app_state_get(); memcpy(s->target_bssid,b,6); s->has_target=true; s->channel=list[i].channel;
            char bs[18]; bssid_to_str(b,bs,sizeof(bs));
            app_log("web: selected target %s (%s) ch=%u", list[i].ssid[0]?list[i].ssid:"(hidden)", bs, list[i].channel);
            free(list); return httpd_resp_sendstr(req,"ok");
        }
    }
    free(list);
    app_state_t *s=app_state_get(); memcpy(s->target_bssid,b,6); s->has_target=true;
    char bs[18]; bssid_to_str(b,bs,sizeof(bs));
    app_log("web: selected manual target %s", bs);
    return httpd_resp_sendstr(req,"ok");
}

static esp_err_t sniff_post(httpd_req_t *req){ char ch[8]="1", f[8]="all", pcap[4]="0"; qget(req,"ch",ch,sizeof(ch)); qget(req,"filter",f,sizeof(f)); qget(req,"pcap",pcap,sizeof(pcap));
    sniff_filter_t fl=SNIFF_ALL; if(!strcmp(f,"mgmt"))fl=SNIFF_MGMT; else if(!strcmp(f,"data"))fl=SNIFF_DATA; else if(!strcmp(f,"eapol"))fl=SNIFF_EAPOL;
    app_log("web: sniff start ch=%s filter=%s pcap=%s", ch,f,pcap);
    esp_err_t err=sniffer_start(atoi(ch),fl,atoi(pcap)!=0);
    if(err!=ESP_OK) app_log("web: sniff start failed: %s", esp_err_to_name(err));
    return httpd_resp_sendstr(req, err==ESP_OK?"ok":"err"); }
static esp_err_t sniff_stop_post(httpd_req_t *req){ app_log("web: sniff stop"); sniffer_stop(); return httpd_resp_sendstr(req,"ok"); }

static esp_err_t capture_post(httpd_req_t *req){
    char bssid[24]="", ch[8]="0";
    qget(req,"bssid",bssid,sizeof(bssid));
    qget(req,"ch",ch,sizeof(ch));
    uint8_t b[6];
    bool have_bssid = str_to_bssid(bssid,b);
    if (!have_bssid) {
        app_state_t *st = app_state_get();
        if (st->has_target) { memcpy(b, st->target_bssid, 6); have_bssid = true; app_log("web: capture using selected target (param bssid='%s')", bssid); }
    }
    if (!have_bssid) { app_log("web: capture bad bssid '%s'", bssid); return httpd_resp_send_err(req,400,"bad bssid"); }
    int chi = atoi(ch);
    if (chi <= 0) {
        app_state_t *st = app_state_get();
        ap_info_t *list = calloc(MAX_AP_RESULTS, sizeof(ap_info_t));
        if (list) { size_t n=recon_get_results(list,MAX_AP_RESULTS); for(size_t i=0;i<n;i++){ if(memcmp(list[i].bssid,b,6)==0){ chi=list[i].channel; break; } } free(list); }
        if (chi<=0 && st->has_target && memcmp(st->target_bssid,b,6)==0) chi = st->channel;
        if (chi<=0) chi = 1;
    }
    char bs[18]; bssid_to_str(b,bs,sizeof(bs));
    app_log("web: capture start bssid=%s ch=%d", bs, chi);
    esp_err_t err=capture_start(b,(uint8_t)chi,true);
    if(err!=ESP_OK) app_log("web: capture start failed: %s", esp_err_to_name(err));
    return httpd_resp_sendstr(req, err==ESP_OK?"ok":"err");
}
static esp_err_t capture_stop_post(httpd_req_t *req){ app_log("web: capture stop"); capture_stop(); return httpd_resp_sendstr(req,"ok"); }

static esp_err_t active_post(httpd_req_t *req){
    char mode[16]="", ch[8]="1", bssid[24]="", dur[8]="10"; qget(req,"mode",mode,sizeof(mode)); qget(req,"ch",ch,sizeof(ch)); qget(req,"bssid",bssid,sizeof(bssid)); qget(req,"dur",dur,sizeof(dur));
    active_mode_t m; if(!strcmp(mode,"deauth")) m=ACT_DEAUTH; else if(!strcmp(mode,"disassoc")) m=ACT_DISASSOC; else if(!strcmp(mode,"beacon")) m=ACT_BEACON_SPAM; else if(!strcmp(mode,"probe")) m=ACT_PROBE_SPAM; else { app_log("web: active bad mode '%s'", mode); return httpd_resp_send_err(req,400,"bad mode"); }
    uint8_t b[6]; uint8_t *bp=NULL; if(str_to_bssid(bssid,b)) bp=b;
    app_log("web: active start mode=%s ch=%s bssid=%s dur=%s", mode,ch,bssid[0]?bssid:"(none)",dur);
    esp_err_t err=active_start(m,bp,atoi(ch),atoi(dur));
    if(err!=ESP_OK) app_log("web: active start failed: %s", esp_err_to_name(err));
    return httpd_resp_sendstr(req, err==ESP_OK?"ok":"busy/err");
}
static esp_err_t active_stop_post(httpd_req_t *req){ app_log("web: active stop"); active_stop(); return httpd_resp_sendstr(req,"ok"); }

static esp_err_t log_get(httpd_req_t *req){
    char *buf = calloc(1, 4096);
    if (!buf) return httpd_resp_send_err(req,500,"oom");
    app_log_read(buf, 4096);
    httpd_resp_set_type(req, "text/plain");
    httpd_resp_sendstr(req, buf);
    free(buf);
    return ESP_OK;
}

static esp_err_t storage_get(httpd_req_t *req){
    size_t total=0,used=0; storage_info(&total,&used);
    cJSON *o=cJSON_CreateObject();
    cJSON_AddNumberToObject(o,"total",total); cJSON_AddNumberToObject(o,"used",used); cJSON_AddNumberToObject(o,"free", total>used?total-used:0);
    char *out=cJSON_PrintUnformatted(o); httpd_resp_set_type(req,"application/json"); httpd_resp_sendstr(req,out); free(out); cJSON_Delete(o); return ESP_OK;
}

static esp_err_t storage_clear_post(httpd_req_t *req){
    app_log("web: clear pcaps requested");
    // stop active capture/sniff to release file handles
    sniffer_stop();
    capture_stop();
    storage_clear_pcaps();
    return httpd_resp_sendstr(req,"ok");
}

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
    { .uri="/api/scan", .method=HTTP_GET, .handler=scan_post },
    { .uri="/api/scan_stop", .method=HTTP_POST, .handler=scan_stop_post },
    { .uri="/api/scan_stop", .method=HTTP_GET, .handler=scan_stop_post },
    { .uri="/api/scan_results", .method=HTTP_GET, .handler=scan_results_get },
    { .uri="/api/select", .method=HTTP_POST, .handler=select_post },
    { .uri="/api/select", .method=HTTP_GET, .handler=select_post },
    { .uri="/api/sniff", .method=HTTP_POST, .handler=sniff_post },
    { .uri="/api/sniff", .method=HTTP_GET, .handler=sniff_post },
    { .uri="/api/sniff_stop", .method=HTTP_POST, .handler=sniff_stop_post },
    { .uri="/api/capture", .method=HTTP_POST, .handler=capture_post },
    { .uri="/api/capture", .method=HTTP_GET, .handler=capture_post },
    { .uri="/api/capture_stop", .method=HTTP_POST, .handler=capture_stop_post },
    { .uri="/api/capture_stop", .method=HTTP_GET, .handler=capture_stop_post },
    { .uri="/api/active", .method=HTTP_POST, .handler=active_post },
    { .uri="/api/active", .method=HTTP_GET, .handler=active_post },
    { .uri="/api/active_stop", .method=HTTP_POST, .handler=active_stop_post },
    { .uri="/api/active_stop", .method=HTTP_GET, .handler=active_stop_post },
    { .uri="/api/log", .method=HTTP_GET, .handler=log_get },
    { .uri="/api/storage", .method=HTTP_GET, .handler=storage_get },
    { .uri="/api/storage/clear", .method=HTTP_POST, .handler=storage_clear_post },
    { .uri="/api/storage/clear", .method=HTTP_GET, .handler=storage_clear_post },
    { .uri="/api/files", .method=HTTP_GET, .handler=files_get },
    { .uri="/api/download", .method=HTTP_GET, .handler=download_get },
};

static bool uri_match(const char *ref, const char *uri, size_t len) {
    (void)len;
    size_t ref_len = strlen(ref);
    size_t path_len = strcspn(uri, "?");
    if (path_len == ref_len && strncmp(ref, uri, ref_len) == 0) return true;
    if (ref_len > 0 && ref[ref_len - 1] == '*') {
        return (path_len >= ref_len - 1) && (strncmp(ref, uri, ref_len - 1) == 0);
    }
    return false;
}

esp_err_t web_ui_start(void)
{
    httpd_config_t cfg = HTTPD_DEFAULT_CONFIG();
    cfg.uri_match_fn = uri_match;
    cfg.stack_size = 8192;
    cfg.max_uri_handlers = 32;
    cfg.lru_purge_enable = true;
    ESP_ERROR_CHECK(httpd_start(&s_server, &cfg));
    for (size_t i=0;i<sizeof(routes)/sizeof(routes[0]);i++) httpd_register_uri_handler(s_server, &routes[i]);
    httpd_register_err_handler(s_server, HTTPD_404_NOT_FOUND, not_found_handler);
    app_log("web ui ready %s http://192.168.4.1/ (AP ssid=espghost-plus)", APP_VERSION);
    ESP_LOGI(TAG, "web ui on http://192.168.4.1/ (AP: espghost-plus)");
    return ESP_OK;
}
