// ═══════════════════════════════════════════════════
// NEXUS-SOC // SECURITY OPERATIONS CENTER
// ENGINE v4.2.0 — FULL STACK JS
// ═══════════════════════════════════════════════════

'use strict';

// ══════════════════════════════
// STATE
// ══════════════════════════════
const S = {
  threats: [], logs: [], packets: [], blockedIPs: new Set(),
  capturing: false, captureInterval: null, scanActive: false, scanIv: null,
  charts: {}, netAnimId: null, netPaused: false, mapDots: [],
  stats: { threats:0, blocked:0, vulns:0, eps:0, ips:0 },
  ivs: [], pktCount: { total:0, tcp:0, udp:0, dns:0, http:0, sus:0 },
  user: null
};

// ══════════════════════════════
// CONSTANTS
// ══════════════════════════════
const THREAT_TYPES  = ['SQL Injection','Cross-Site Scripting','Brute Force Attack','DDoS Flood','Port Scan','Malware Dropper','Spear Phishing','Remote Code Execution','MITM Attack','Ransomware','Zero-Day Exploit','Credential Stuffing','DNS Poisoning','ARP Spoofing','Buffer Overflow'];
const PROTOCOLS     = ['TCP','UDP','ICMP','HTTP','HTTPS','SSH','FTP','DNS','SMTP','RDP','SMB','LDAP','NTP','SNMP'];
const COUNTRIES     = {CN:'China',RU:'Russia',US:'United States',BR:'Brazil',KR:'South Korea',IN:'India',IR:'Iran',NG:'Nigeria',UA:'Ukraine',TR:'Turkey',VN:'Vietnam',RO:'Romania',PK:'Pakistan',PL:'Poland',DE:'Germany'};
const CC = Object.keys(COUNTRIES);
const LOG_SRCS      = ['Firewall','IDS/IPS','WAF','Auth','VPN','DNS','Proxy','AntiVirus','SIEM','Kernel','SSH','HTTP'];
const LOG_MSGS = {
  CRITICAL:['Intrusion detected on critical server','Root compromise attempt via CVE-2024-1234','Ransomware behavior detected — file encryption started','C2 beacon detected — outbound connection to known botnet','Privilege escalation via kernel exploit','Data exfiltration detected — 2.3GB transferred'],
  ERROR:   ['Multiple auth failures: admin@10.0.0.15 (47 attempts)','WAF module crashed — bypass window open','SSL certificate validation failed','Anomalous process spawned by webserver: /bin/sh','Database connection pool exhausted'],
  WARN:    ['Port scan detected from 45.142.212.89 (CN)','Unusual login time: user42 at 03:17 UTC','Firewall rule gap in DMZ segment','Bandwidth spike: 940 Mbps — possible DDoS','SSH key mismatch on jump server'],
  INFO:    ['New device joined network: 10.0.1.45 (unknown MAC)','IDS signatures updated to v2024.11','Daily backup completed successfully','VPN tunnel established: user@203.0.113.5','Threat intel feed synced: 1,847 new IOCs'],
  DEBUG:   ['Packet inspection rule applied: ID 4491','Session token rotated for uid:1042','Health check passed on all nodes','Rule evaluation: 0.3ms avg latency']
};
const SERVICES = ['Apache/2.4.51','nginx/1.18.0','OpenSSH/8.4','MySQL/5.7.36','PHP/7.4.3','vsftpd/3.0.3','Postfix/3.5.6','Samba/4.13.2'];
const CVE_DB = [
  {id:'CVE-2024-6387',sev:'critical',title:'OpenSSH RegreSSHion RCE',cvss:9.8,port:'22/TCP',desc:'Unauthenticated Remote Code Execution in OpenSSH server < 9.8p1. Race condition in signal handler.'},
  {id:'CVE-2024-3400',sev:'critical',title:'PAN-OS Command Injection',cvss:10.0,port:'443/TCP',desc:'Command injection vulnerability in Palo Alto Networks PAN-OS GlobalProtect feature.'},
  {id:'CVE-2023-44487',sev:'critical',title:'HTTP/2 Rapid Reset DDoS',cvss:9.0,port:'443/TCP',desc:'HTTP/2 protocol vulnerability allowing amplified DDoS via rapid stream resets.'},
  {id:'CVE-2024-1234',sev:'critical',title:'Apache Struts2 RCE',cvss:9.8,port:'80/TCP',desc:'Remote Code Execution via malformed multipart request in Apache Struts2 < 6.3.0.2.'},
  {id:'CVE-2024-0056',sev:'high',title:'OpenSSH AuthBypass',cvss:7.4,port:'22/TCP',desc:'Authentication bypass in OpenSSH < 9.6 under specific PAM configurations.'},
  {id:'CVE-2023-5678',sev:'high',title:'OpenSSL DoS',cvss:7.5,port:'443/TCP',desc:'Denial of service via excessive DH key generation in OpenSSL 3.x.'},
  {id:'CVE-2024-2741',sev:'high',title:'MySQL Privilege Escalation',cvss:7.1,port:'3306/TCP',desc:'Local privilege escalation in MySQL 8.0 < 8.0.37 via UDF injection.'},
  {id:'INFO-TLS-001',sev:'medium',title:'TLSv1.0/1.1 Enabled',cvss:5.3,port:'443/TCP',desc:'Deprecated TLS versions detected. Vulnerable to BEAST and POODLE attacks.'},
  {id:'INFO-HDR-001',sev:'low',title:'Missing Security Headers',cvss:3.1,port:'80/TCP',desc:'X-Frame-Options, CSP, HSTS headers absent. Clickjacking risk.'},
  {id:'INFO-BNR-001',sev:'low',title:'Service Banner Exposure',cvss:2.5,port:'Various',desc:'SSH, FTP, SMTP banners reveal exact version information.'}
];

// ══════════════════════════════
// HELPERS
// ══════════════════════════════
const $  = id => document.getElementById(id);
const r  = (a,b) => Math.floor(Math.random()*(b-a+1))+a;
const rE = arr => arr[Math.floor(Math.random()*arr.length)];
const rIP= () => `${r(1,254)}.${r(0,255)}.${r(0,255)}.${r(1,254)}`;
const ts = () => new Date().toISOString().replace('T',' ').slice(0,19);
const tf = d => d.toTimeString().slice(0,8);
const pad= n => String(n).padStart(2,'0');
const hex= n => n.toString(16).padStart(2,'0');

// ══════════════════════════════
// MATRIX RAIN
// ══════════════════════════════
(function initMatrix() {
  const canvas = $('matrix-bg');
  const ctx = canvas.getContext('2d');
  let W, H, cols, drops;
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@#$%^&*()ｱｲｳｴｵｶｷｸｹｺﾅﾆﾇﾈﾉ01';

  function resize() {
    W = canvas.width  = window.innerWidth;
    H = canvas.height = window.innerHeight;
    cols = Math.floor(W / 14);
    drops = Array(cols).fill(1);
  }

  function draw() {
    ctx.fillStyle = 'rgba(0,0,0,0.05)';
    ctx.fillRect(0, 0, W, H);
    ctx.fillStyle = '#00ff41';
    ctx.font = '12px Share Tech Mono';
    drops.forEach((y, i) => {
      const c = chars[Math.floor(Math.random()*chars.length)];
      ctx.fillStyle = Math.random() > 0.95 ? '#ffffff' : '#00ff41';
      ctx.fillText(c, i*14, y*14);
      if (y*14 > H && Math.random() > 0.975) drops[i] = 0;
      drops[i]++;
    });
  }

  resize();
  window.addEventListener('resize', resize);
  setInterval(draw, 50);
})();

// ══════════════════════════════
// BOOT SEQUENCE
// ══════════════════════════════
const BOOT_MSGS = [
  '[OK] Kernel security module loaded',
  '[OK] Cryptographic subsystem initialized — AES-256-GCM',
  '[OK] Network interfaces: eth0, wlan0, lo',
  '[LOAD] Fetching threat intelligence feeds...',
  '[OK] CVE database loaded — 247,831 entries',
  '[OK] IDS/IPS engine started — 15,420 rules active',
  '[OK] SIEM correlation engine online',
  '[OK] Firewall policy applied — 847 rules',
  '[OK] Packet capture engine ready',
  '[CONN] Connecting to global threat feeds...',
  '[OK] VirusTotal API: connected',
  '[OK] Shodan API: connected',
  '[OK] MISP threat sharing: connected',
  '[OK] Active Directory integration: synchronized',
  '[OK] All subsystems nominal',
  '[NEXUS-SOC] READY — AWAITING OPERATOR'
];

(function boot() {
  const bar = $('boot-bar');
  const pct = $('boot-pct');
  const lines = $('boot-lines');
  let i = 0;
  const iv = setInterval(() => {
    const p = Math.round((i+1)/BOOT_MSGS.length*100);
    bar.style.width = p+'%';
    pct.textContent = p+'%';
    const d = document.createElement('div');
    d.textContent = BOOT_MSGS[i];
    d.style.color = BOOT_MSGS[i].startsWith('[OK]') ? '#00ff41' : BOOT_MSGS[i].startsWith('[NEXUS') ? '#ffffff' : '#70c480';
    lines.appendChild(d);
    lines.scrollTop = lines.scrollHeight;
    i++;
    if (i >= BOOT_MSGS.length) {
      clearInterval(iv);
      setTimeout(() => {
        const b = $('boot');
        b.style.transition = 'opacity 0.6s';
        b.style.opacity = '0';
        setTimeout(() => {
          b.style.display = 'none';
          $('login').classList.remove('hidden');
          startLoginClock();
        }, 600);
      }, 500);
    }
  }, 140);
})();

// ══════════════════════════════
// LOGIN
// ══════════════════════════════
function startLoginClock() {
  function tick() { $('login-clock').textContent = new Date().toUTCString().slice(17,25)+' UTC'; }
  tick(); setInterval(tick, 1000);
}

function doLogin() {
  const u = $('l-user').value.trim();
  const p = $('l-pass').value;
  const role = $('l-role').value;
  if (u === 'admin' && p === 'nexus2024') {
    S.user = { name: u.toUpperCase(), role };
    $('login').style.display = 'none';
    $('app').classList.remove('hidden');
    $('sb-uname').textContent = u.toUpperCase();
    $('sb-urole').textContent = role.toUpperCase();
    $('sb-avatar').textContent = u.slice(0,2).toUpperCase();
    initApp();
  } else {
    const err = $('login-err');
    err.classList.remove('hidden');
    $('l-pass').value = '';
    $('l-pass').focus();
    setTimeout(() => err.classList.add('hidden'), 3000);
  }
}
document.addEventListener('keydown', e => {
  if (e.key === 'Enter') {
    if (!$('login').classList.contains('hidden') && $('login').style.display !== 'none') doLogin();
  }
});

function doLogout() {
  S.ivs.forEach(clearInterval);
  S.ivs = [];
  if (S.captureInterval) clearInterval(S.captureInterval);
  if (S.scanIv) clearInterval(S.scanIv);
  $('app').classList.add('hidden');
  $('login').style.display = '';
  $('l-pass').value = '';
}

// ══════════════════════════════
// INIT APP
// ══════════════════════════════
function initApp() {
  startClock();
  initCharts();
  initNetworkMap();
  seedThreats();
  seedLogs();
  seedIntelFeeds();
  genPwd();
  startLiveEngine();
}

// ══════════════════════════════
// CLOCK
// ══════════════════════════════
function startClock() {
  function tick() {
    const n = new Date();
    $('tb-clock').textContent = `${pad(n.getHours())}:${pad(n.getMinutes())}:${pad(n.getSeconds())}`;
    $('tb-date').textContent = n.toUTCString().slice(0,16).toUpperCase()+' UTC';
  }
  tick();
  S.ivs.push(setInterval(tick, 1000));
}

// ══════════════════════════════
// NAVIGATION
// ══════════════════════════════
function go(name) {
  document.querySelectorAll('.sec').forEach(s => s.classList.remove('active'));
  document.querySelectorAll('.ni').forEach(n => n.classList.remove('active'));
  $(`s-${name}`).classList.add('active');
  document.querySelector(`[data-s="${name}"]`)?.classList.add('active');
  $('tb-breadcrumb').textContent = `> ${name.toUpperCase()}`;
  if (name === 'threats') renderThreats();
  if (name === 'logs')    renderLogs();
  if (name === 'network') initNetworkMap();
  if (name === 'intel')   renderIntelIOC();
}

// ══════════════════════════════
// CHARTS
// ══════════════════════════════
function initCharts() {
  Chart.defaults.color = '#2a5a35';
  Chart.defaults.borderColor = '#0a2a12';
  Chart.defaults.font.family = "'Share Tech Mono', monospace";

  const labels24 = Array.from({length:24}, (_,i) => `${pad(i)}:00`);

  // Traffic Chart
  const tCtx = $('chart-traffic').getContext('2d');
  S.charts.traffic = new Chart(tCtx, {
    type: 'line',
    data: {
      labels: labels24,
      datasets: [
        { label:'Normal', data: labels24.map(()=>r(600,2500)), borderColor:'#00ff41', backgroundColor:'rgba(0,255,65,0.04)', tension:0.4, pointRadius:0, fill:true, borderWidth:1.5 },
        { label:'Attacks', data: labels24.map(()=>r(0,300)), borderColor:'#ff0033', backgroundColor:'rgba(255,0,51,0.04)', tension:0.4, pointRadius:0, fill:true, borderWidth:1.5 },
        { label:'Anomaly', data: labels24.map(()=>r(0,100)), borderColor:'#ffcc00', backgroundColor:'rgba(255,204,0,0.03)', tension:0.4, pointRadius:0, fill:true, borderWidth:1 }
      ]
    },
    options: {
      responsive:true, animation:false, interaction:{mode:'index',intersect:false},
      scales: {
        x: { ticks:{color:'#2a5a35',font:{size:9}}, grid:{color:'rgba(0,255,65,0.03)'} },
        y: { ticks:{color:'#2a5a35',font:{size:9}}, grid:{color:'rgba(0,255,65,0.03)'} }
      },
      plugins: { legend:{display:false}, tooltip:{backgroundColor:'#030f07',borderColor:'#0f3d1a',borderWidth:1} }
    }
  });

  // Attack Types Chart
  const aCtx = $('chart-attacks').getContext('2d');
  S.charts.attacks = new Chart(aCtx, {
    type: 'doughnut',
    data: {
      labels: ['DDoS','SQL Inj','Brute Force','XSS','RCE','Phishing','Other'],
      datasets: [{ data:[28,22,18,12,9,6,5], backgroundColor:['#ff0033','#ff6600','#ffcc00','#00ffff','#bb00ff','#00ff41','#2a5a35'], borderColor:'#020a05', borderWidth:2 }]
    },
    options: { responsive:true, animation:false, plugins:{ legend:{ labels:{ color:'#70c480', font:{size:10,family:"'Share Tech Mono',monospace"}, boxWidth:10 } } } }
  });

  // Bandwidth Chart
  const bCtx = $('chart-bw');
  if (bCtx) {
    S.charts.bw = new Chart(bCtx.getContext('2d'), {
      type: 'bar',
      data: { labels:['IN','OUT','DROP','BLOCK'], datasets:[{ data:[1240,880,45,92], backgroundColor:['#00ff41','#00ffff','#ffcc00','#ff0033'], borderWidth:0 }] },
      options: { responsive:true, animation:false, plugins:{legend:{display:false}}, scales:{ x:{ticks:{color:'#2a5a35',font:{size:9}}}, y:{ticks:{color:'#2a5a35',font:{size:9}}} } }
    });
  }
}

// ══════════════════════════════
// LIVE ENGINE
// ══════════════════════════════
function startLiveEngine() {
  S.stats = { threats:r(4,14), blocked:r(300,900), vulns:r(8,28), eps:r(120,400), ips:r(40,200) };
  updateKPIs();
  seedFeed();
  drawGeoMap();

  // Main tick — every 2s
  S.ivs.push(setInterval(() => {
    S.stats.eps = r(100,550);
    updateKPI('kv-eps','kb-eps', S.stats.eps, 600);

    // New log entry every tick
    const le = genLogEntry();
    S.logs.unshift(le);
    if (S.logs.length > 1000) S.logs.pop();
    if ($('s-logs').classList.contains('active')) renderLogs();

    // Occasional new threat
    if (Math.random() < 0.25) addLiveThreat();

    // Update traffic chart
    const ds = S.charts.traffic.data.datasets;
    ds[0].data.push(r(400,2800)); ds[0].data.shift();
    ds[1].data.push(r(0,350)); ds[1].data.shift();
    ds[2].data.push(r(0,120)); ds[2].data.shift();
    S.charts.traffic.update('none');

    // Update geo map occasionally
    if (Math.random() < 0.4) drawGeoMap();
  }, 2000));

  // Bandwidth chart update
  S.ivs.push(setInterval(() => {
    if (S.charts.bw) {
      S.charts.bw.data.datasets[0].data = [r(800,2000),r(400,1200),r(10,80),r(50,200)];
      S.charts.bw.update('none');
    }
  }, 3000));

  updateOrigins();
  S.ivs.push(setInterval(updateOrigins, 9000));
}

function addLiveThreat(forceSev) {
  const t = genThreat(forceSev);
  S.threats.unshift(t);
  S.stats.threats++;
  S.stats.blocked += Math.random() > 0.4 ? 1 : 0;

  updateKPI('kv-threats','kb-threats', S.stats.threats, 30);
  updateKPI('kv-blocked','kb-blocked', S.stats.blocked, 1500);
  $('nb-threats').textContent = S.stats.threats;
  $('bell-n').textContent = S.stats.threats;

  addFeedItem(t);
  updateThreatStats();
  if ($('s-threats').classList.contains('active')) renderThreats();

  // Threat level
  const lvl = S.stats.threats < 6 ? 'LOW' : S.stats.threats < 12 ? 'MODERATE' : S.stats.threats < 20 ? 'HIGH' : 'CRITICAL';
  const colors = {LOW:'low',MODERATE:'moderate',HIGH:'high',CRITICAL:'critical'};
  $('tb-threat-txt').textContent = `THREAT LEVEL: ${lvl}`;
  $('sb-threat-level').textContent = `THREAT: ${lvl}`;
  const dot = document.querySelector('.threat-dot');
  dot.className = `threat-dot ${colors[lvl]}`;
}

function updateKPI(valId, barId, val, max) {
  if ($(valId)) $(valId).textContent = val.toLocaleString();
  if ($(barId)) $(barId).style.width = Math.min(100, val/max*100)+'%';
}

function updateKPIs() {
  updateKPI('kv-threats','kb-threats', S.stats.threats, 30);
  updateKPI('kv-blocked','kb-blocked', S.stats.blocked, 1500);
  updateKPI('kv-vulns','kb-vulns', S.stats.vulns, 50);
  updateKPI('kv-eps','kb-eps', S.stats.eps, 600);
  updateKPI('kv-ips','kb-ips', S.stats.ips, 500);
  $('nb-threats').textContent = S.stats.threats;
  $('bell-n').textContent = S.stats.threats;
}

function simAttack() {
  addLiveThreat('critical');
  document.querySelector('.main').classList.add('attack-flash');
  setTimeout(() => document.querySelector('.main').classList.remove('attack-flash'), 600);
}

// ══════════════════════════════
// THREATS
// ══════════════════════════════
function genThreat(forceSev) {
  const sevs = ['critical','critical','high','high','high','medium','medium','low'];
  const sev = forceSev || rE(sevs);
  const cc = rE(CC);
  const port = r(1,65535);
  return {
    id: Date.now()+Math.random(), sev, type:rE(THREAT_TYPES),
    srcIP:rIP(), destIP:`10.${r(0,5)}.${r(0,10)}.${r(1,254)}`,
    proto:rE(PROTOCOLS), port, country:cc, countryName:COUNTRIES[cc],
    status: rE(['active','active','blocked','investigating']),
    score: sev==='critical'?r(85,100):sev==='high'?r(65,84):sev==='medium'?r(40,64):r(10,39),
    ts: new Date()
  };
}

function seedThreats() {
  for (let i=0; i<30; i++) {
    const t = genThreat();
    t.ts = new Date(Date.now() - r(0, 86400000));
    S.threats.push(t);
  }
  S.threats.sort((a,b) => b.ts - a.ts);
  S.stats.threats = S.threats.filter(t=>t.status==='active').length;
  updateThreatStats();
  renderThreats();
}

function updateThreatStats() {
  $('ts-crit').textContent  = S.threats.filter(t=>t.sev==='critical').length;
  $('ts-high').textContent  = S.threats.filter(t=>t.sev==='high').length;
  $('ts-med').textContent   = S.threats.filter(t=>t.sev==='medium').length;
  $('ts-low').textContent   = S.threats.filter(t=>t.sev==='low').length;
  $('ts-total').textContent = S.threats.length;
  $('ts-blocked').textContent = S.threats.filter(t=>t.status==='blocked').length;
}

function renderThreats() {
  const sevF = $('tf-sev').value;
  const stF  = $('tf-status').value;
  let list = S.threats;
  if (sevF !== 'all') list = list.filter(t=>t.sev===sevF);
  if (stF !== 'all')  list = list.filter(t=>t.status===stF);

  $('threats-tbody').innerHTML = list.slice(0,200).map(t => `
    <tr>
      <td><span class="sev-badge ${t.sev}">${t.sev.toUpperCase()}</span></td>
      <td>${t.type}</td>
      <td class="red" style="font-size:10px">${t.srcIP}</td>
      <td style="font-size:10px;color:var(--dim)">${t.countryName} (${t.country})</td>
      <td style="font-size:10px">${t.destIP}</td>
      <td class="cyan" style="font-size:10px">${t.proto}</td>
      <td style="font-size:10px">${t.port}</td>
      <td style="font-size:10px;color:var(--dim)">${t.ts.toISOString().replace('T',' ').slice(0,19)}</td>
      <td><span class="st-badge ${t.status}">${t.status.toUpperCase()}</span></td>
      <td style="color:${t.score>=80?'var(--red)':t.score>=60?'var(--orange)':t.score>=40?'var(--yellow)':'var(--green)'};font-family:var(--font2)">${t.score}</td>
      <td>
        <button class="btn-sm" style="font-size:9px;padding:2px 6px" onclick="blockThreat('${t.id}',this)">BLOCK</button>
        <button class="btn-sm" style="font-size:9px;padding:2px 6px" onclick="inspectThreat('${t.id}')">INSPECT</button>
      </td>
    </tr>
  `).join('');
}

function blockThreat(id, btn) {
  const t = S.threats.find(x=>String(x.id)===String(id));
  if (!t) return;
  t.status = 'blocked';
  S.blockedIPs.add(t.srcIP);
  S.stats.ips++;
  updateKPI('kv-ips','kb-ips', S.stats.ips, 500);
  btn.textContent = 'BLOCKED';
  btn.style.color = 'var(--green)';
  btn.disabled = true;
  addLogEntry({level:'INFO',msg:`IP blocked by operator: ${t.srcIP} (${t.type})`,src:'Firewall'});
}

function inspectThreat(id) {
  const t = S.threats.find(x=>String(x.id)===String(id));
  if (!t) return;
  alert(`THREAT ANALYSIS REPORT\n${'─'.repeat(40)}\nID:         ${String(t.id).slice(-8)}\nType:       ${t.type}\nSeverity:   ${t.sev.toUpperCase()}\nRisk Score: ${t.score}/100\nSource:     ${t.srcIP} (${t.countryName})\nTarget:     ${t.destIP}\nProtocol:   ${t.proto}/${t.port}\nDetected:   ${t.ts.toISOString().replace('T',' ').slice(0,19)}\nStatus:     ${t.status.toUpperCase()}\n${'─'.repeat(40)}\nRECOMMENDATION:\n${t.sev==='critical'?'IMMEDIATE ACTION — Isolate affected systems and block source IP\nEscalate to CISO. Initiate IR playbook.':t.sev==='high'?'Block source IP. Investigate affected systems.\nReview firewall rules for this traffic pattern.':'Monitor and log. Low priority response.'}`);
}

function clearThreats() {
  S.threats = []; S.stats.threats = 0;
  updateKPIs(); updateThreatStats(); renderThreats();
}

// ══════════════════════════════
// LIVE FEED
// ══════════════════════════════
function seedFeed() {
  for (let i=0; i<6; i++) {
    const t = genThreat();
    t.ts = new Date(Date.now()-r(0,600000));
    addFeedItem(t);
  }
}

function addFeedItem(t) {
  const list = $('feed-list');
  const icons = {critical:'☢',high:'▲',medium:'◆',low:'▼'};
  const d = document.createElement('div');
  d.className = `feed-item ${t.sev}`;
  d.innerHTML = `<div>${icons[t.sev]} ${t.type} from ${t.srcIP} (${t.country})</div><div class="feed-ts">${tf(t.ts)} — ${t.destIP}:${t.port}</div>`;
  list.insertBefore(d, list.firstChild);
  if (list.children.length > 25) list.removeChild(list.lastChild);
}

// ══════════════════════════════
// GEO MAP
// ══════════════════════════════
function drawGeoMap() {
  const canvas = $('map-canvas');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const W = canvas.width, H = canvas.height;
  ctx.clearRect(0, 0, W, H);

  // Grid
  ctx.strokeStyle = 'rgba(0,255,65,0.05)';
  ctx.lineWidth = 0.5;
  for (let x=0; x<W; x+=40) { ctx.beginPath(); ctx.moveTo(x,0); ctx.lineTo(x,H); ctx.stroke(); }
  for (let y=0; y<H; y+=40) { ctx.beginPath(); ctx.moveTo(0,y); ctx.lineTo(W,y); ctx.stroke(); }

  // World outline (simplified)
  ctx.fillStyle = 'rgba(0,255,65,0.03)';
  ctx.fillRect(0, 0, W, H);

  // Attack dots
  const origins = [
    {x:0.72,y:0.35,label:'CN'},{x:0.6,y:0.28,label:'RU'},{x:0.74,y:0.42,label:'KR'},
    {x:0.49,y:0.55,label:'NG'},{x:0.3,y:0.35,label:'US'},{x:0.52,y:0.65,label:'IN'},
    {x:0.55,y:0.38,label:'IR'},{x:0.5,y:0.3,label:'UA'},{x:0.75,y:0.6,label:'VN'}
  ];

  origins.forEach(o => {
    if (Math.random() > 0.4) {
      const x = o.x*W, y = o.y*H;
      const n = r(1,8);
      // Pulse ring
      const alpha = 0.3+Math.random()*0.5;
      const rad = r(4,14);
      ctx.beginPath(); ctx.arc(x,y,rad,0,Math.PI*2);
      ctx.strokeStyle=`rgba(255,0,51,${alpha*0.5})`; ctx.lineWidth=1; ctx.stroke();
      // Dot
      ctx.beginPath(); ctx.arc(x,y,3,0,Math.PI*2);
      ctx.fillStyle=`rgba(255,0,51,${alpha})`; ctx.fill();
      // Label
      ctx.fillStyle='rgba(255,0,51,0.7)'; ctx.font='9px Share Tech Mono';
      ctx.fillText(`${o.label}:${n}`, x+6, y-4);
    }
    // Target line to center-right (simulated corporate network)
    if (Math.random() > 0.6) {
      ctx.beginPath();
      ctx.moveTo(o.x*W, o.y*H);
      ctx.lineTo(W*0.7, H*0.5);
      ctx.strokeStyle='rgba(255,0,51,0.1)'; ctx.lineWidth=0.5; ctx.stroke();
    }
  });

  // Corporate network
  ctx.beginPath(); ctx.arc(W*0.7, H*0.5, 8, 0, Math.PI*2);
  ctx.strokeStyle='rgba(0,255,65,0.8)'; ctx.lineWidth=1.5; ctx.stroke();
  ctx.fillStyle='rgba(0,255,65,0.2)'; ctx.fill();
  ctx.fillStyle='rgba(0,255,65,0.8)'; ctx.font='9px Share Tech Mono';
  ctx.fillText('YOUR NETWORK', W*0.7+12, H*0.5+4);
}

function updateOrigins() {
  const el = $('geo-origins');
  const picks = CC.slice().sort(()=>Math.random()-0.5).slice(0,7);
  el.innerHTML = picks.map(c=>`<div class="origin-chip">${c}: ${r(1,60)}</div>`).join('');
}

// ══════════════════════════════
// LOGS / SIEM
// ══════════════════════════════
function genLogEntry() {
  const levels = ['CRITICAL','ERROR','WARN','INFO','INFO','INFO','DEBUG','DEBUG'];
  const level = rE(levels);
  return { level, msg:rE(LOG_MSGS[level]||LOG_MSGS.INFO), src:rE(LOG_SRCS), ip:rIP(), ts:new Date() };
}

function addLogEntry(e) { e.ts = e.ts||new Date(); S.logs.unshift(e); if(S.logs.length>1000) S.logs.pop(); }

function seedLogs() {
  for (let i=0; i<80; i++) {
    const l = genLogEntry();
    l.ts = new Date(Date.now()-r(0,86400000));
    S.logs.push(l);
  }
  S.logs.sort((a,b)=>b.ts-a.ts);
}

function renderLogs() {
  const search = $('log-search').value.toLowerCase();
  const lvl    = $('log-lvl').value;
  const src    = $('log-src').value;
  let list = S.logs;
  if (lvl !== 'all') list = list.filter(l=>l.level===lvl);
  if (src !== 'all') list = list.filter(l=>l.src===src);
  if (search) list = list.filter(l=>l.msg.toLowerCase().includes(search)||l.src.toLowerCase().includes(search)||l.ip.includes(search));

  const counts = {CRITICAL:0,ERROR:0,WARN:0,INFO:0};
  S.logs.forEach(l=>{if(counts[l.level]!==undefined)counts[l.level]++;});
  $('lk-crit').textContent  = counts.CRITICAL;
  $('lk-err').textContent   = counts.ERROR;
  $('lk-warn').textContent  = counts.WARN;
  $('lk-info').textContent  = counts.INFO;
  $('lk-total').textContent = S.logs.length;
  $('lk-rate').textContent  = S.stats.eps;

  $('log-term').innerHTML = list.slice(0,200).map(l=>`
    <div class="ll">
      <span class="ll-ts">${l.ts.toISOString().replace('T',' ').slice(0,19)}</span>
      <span class="ll-lvl ${l.level}">${l.level}</span>
      <span class="ll-src">[${l.src}]</span>
      <span class="ll-msg">${l.msg}</span>
      <span class="ll-ip">${l.ip}</span>
    </div>
  `).join('');
}

function clearLogs() { S.logs=[]; if($('s-logs').classList.contains('active')) renderLogs(); }

function exportLogs() {
  const data = S.logs.map(l=>`${l.ts.toISOString()} [${l.level}] [${l.src}] ${l.msg} [${l.ip}]`).join('\n');
  const blob = new Blob([data],{type:'text/plain'});
  const a = document.createElement('a'); a.href=URL.createObjectURL(blob);
  a.download=`nexus_soc_logs_${Date.now()}.log`; a.click();
}

// ══════════════════════════════
// NETWORK MAP
// ══════════════════════════════
const NET_NODES = [
  {id:0,x:400,y:40,label:'INTERNET',color:'#2a5a35',ip:'0.0.0.0/0',type:'cloud'},
  {id:1,x:400,y:120,label:'EDGE ROUTER',color:'#ffcc00',ip:'203.0.113.1',type:'router'},
  {id:2,x:400,y:200,label:'FIREWALL',color:'#ff0033',ip:'10.0.0.1',type:'fw'},
  {id:3,x:200,y:290,label:'DMZ',color:'#00ffff',ip:'10.0.1.0/24',type:'zone'},
  {id:4,x:600,y:290,label:'CORP LAN',color:'#00ff41',ip:'10.0.2.0/24',type:'zone'},
  {id:5,x:400,y:290,label:'IDS/IPS',color:'#ffcc00',ip:'10.0.0.5',type:'ids'},
  {id:6,x:80,y:390,label:'WEB SERVER',color:'#00ff41',ip:'10.0.1.10',type:'srv'},
  {id:7,x:220,y:390,label:'MAIL',color:'#00ff41',ip:'10.0.1.11',type:'srv'},
  {id:8,x:360,y:390,label:'SIEM',color:'#bb00ff',ip:'10.0.2.20',type:'srv'},
  {id:9,x:500,y:390,label:'DB SERVER',color:'#ffcc00',ip:'10.0.2.30',type:'db'},
  {id:10,x:640,y:390,label:'WORKSTATIONS',color:'#00ff41',ip:'10.0.2.100+',type:'pc'},
  {id:11,x:760,y:390,label:'VPN GW',color:'#00ffff',ip:'10.0.0.10',type:'vpn'}
];
const NET_EDGES = [[0,1],[1,2],[2,3],[2,4],[2,5],[3,6],[3,7],[4,8],[4,9],[4,10],[4,11]];

let netCtx, netCanvas, netAnimActive=true, netPackets=[];

function initNetworkMap() {
  netCanvas = $('net-canvas');
  if (!netCanvas) return;
  netCtx = netCanvas.getContext('2d');
  if (S.netAnimId) cancelAnimationFrame(S.netAnimId);
  netAnimActive = true;
  netPackets = [];
  renderNetworkDevices();
  animateNetwork();
}

function toggleNetAnim() {
  netAnimActive = !netAnimActive;
  if (netAnimActive) animateNetwork();
  document.querySelector('[onclick="toggleNetAnim()"]').textContent = netAnimActive ? '⏸ PAUSE' : '▶ RESUME';
}

function animateNetwork() {
  if (!netAnimActive) return;
  const ctx = netCtx;
  const W = netCanvas.width, H = netCanvas.height;
  ctx.clearRect(0,0,W,H);

  // Background grid
  ctx.strokeStyle='rgba(0,255,65,0.04)'; ctx.lineWidth=0.5;
  for(let x=0;x<W;x+=50){ctx.beginPath();ctx.moveTo(x,0);ctx.lineTo(x,H);ctx.stroke();}
  for(let y=0;y<H;y+=50){ctx.beginPath();ctx.moveTo(0,y);ctx.lineTo(W,y);ctx.stroke();}

  // Edges
  NET_EDGES.forEach(([a,b]) => {
    const na=NET_NODES[a], nb=NET_NODES[b];
    ctx.beginPath(); ctx.moveTo(na.x,na.y); ctx.lineTo(nb.x,nb.y);
    ctx.strokeStyle='rgba(0,255,65,0.15)'; ctx.lineWidth=1; ctx.stroke();
  });

  // Animate packets
  if (Math.random()<0.15) {
    const e=rE(NET_EDGES);
    const [a,b]=Math.random()<0.7?e:[e[1],e[0]];
    netPackets.push({sx:NET_NODES[a].x,sy:NET_NODES[a].y,ex:NET_NODES[b].x,ey:NET_NODES[b].y,t:0,speed:r(2,5)/100,suspicious:Math.random()<0.08});
  }
  netPackets = netPackets.filter(p=>{
    p.t += p.speed;
    if(p.t>1)return false;
    const x=p.sx+(p.ex-p.sx)*p.t, y=p.sy+(p.ey-p.sy)*p.t;
    ctx.beginPath(); ctx.arc(x,y,3,0,Math.PI*2);
    ctx.fillStyle=p.suspicious?'rgba(255,0,51,0.9)':'rgba(0,255,65,0.8)'; ctx.fill();
    if(p.suspicious){ctx.beginPath();ctx.arc(x,y,6,0,Math.PI*2);ctx.strokeStyle='rgba(255,0,51,0.3)';ctx.lineWidth=1;ctx.stroke();}
    return true;
  });

  // Nodes
  NET_NODES.forEach(n => {
    // Glow
    const grd = ctx.createRadialGradient(n.x,n.y,0,n.x,n.y,22);
    grd.addColorStop(0,n.color+'40'); grd.addColorStop(1,'transparent');
    ctx.fillStyle=grd; ctx.beginPath(); ctx.arc(n.x,n.y,22,0,Math.PI*2); ctx.fill();
    // Circle
    ctx.beginPath(); ctx.arc(n.x,n.y,14,0,Math.PI*2);
    ctx.fillStyle='rgba(4,13,6,0.9)'; ctx.fill();
    ctx.strokeStyle=n.color; ctx.lineWidth=1.5; ctx.stroke();
    // Status dot
    ctx.beginPath(); ctx.arc(n.x+11,n.y-11,3.5,0,Math.PI*2);
    ctx.fillStyle=n.id===9?'#ffcc00':'#00ff41'; ctx.fill();
    // Label
    ctx.fillStyle=n.color; ctx.font='bold 8px Share Tech Mono'; ctx.textAlign='center';
    ctx.fillText(n.label,n.x,n.y+28); ctx.textAlign='left';
  });

  S.netAnimId = requestAnimationFrame(animateNetwork);
}

function renderNetworkDevices() {
  const devices=[
    {name:'Edge Router',ip:'203.0.113.1',status:'on'},{name:'Firewall PFSense',ip:'10.0.0.1',status:'on'},
    {name:'IDS/IPS Suricata',ip:'10.0.0.5',status:'on'},{name:'Web Server nginx',ip:'10.0.1.10',status:'on'},
    {name:'Mail Server',ip:'10.0.1.11',status:'on'},{name:'SIEM Platform',ip:'10.0.2.20',status:'on'},
    {name:'DB Server MySQL',ip:'10.0.2.30',status:'warn'},{name:'Workstation-01',ip:'10.0.2.101',status:'on'},
    {name:'Workstation-02',ip:'10.0.2.102',status:'warn'},{name:'VPN Gateway',ip:'10.0.0.10',status:'on'}
  ];
  $('net-devices').innerHTML = devices.map(d=>`
    <div class="dev-item">
      <div class="dev-dot ${d.status}"></div>
      <div class="dev-info">
        <div class="dev-n">${d.name}</div>
        <div class="dev-ip">${d.ip}</div>
      </div>
      <span style="font-size:9px;color:${d.status==='on'?'var(--green)':'var(--yellow)'}">${d.status==='on'?'ONLINE':'WARNING'}</span>
    </div>
  `).join('');
}

// ══════════════════════════════
// PACKET SNIFFER
// ══════════════════════════════
const PKT_PROTOS  = ['TCP','TCP','TCP','UDP','UDP','HTTP','HTTP','HTTPS','DNS','DNS','ICMP','ARP','FTP','SSH','SMTP'];
const PKT_FLAGS   = ['SYN','ACK','SYN-ACK','FIN','RST','PSH-ACK','URG','FIN-ACK'];
const PKT_INFO = {
  TCP:['Connection established','Data transfer','Keep-alive','Retransmission'],
  UDP:['UDP datagram','Connectionless transfer','Broadcast'],
  HTTP:['GET /index.html HTTP/1.1','POST /login HTTP/1.1','HTTP/1.1 200 OK','GET /api/data HTTP/1.1'],
  HTTPS:['TLS 1.3 Client Hello','TLS Application Data','TLS Handshake','Certificate'],
  DNS:['Query: google.com A','Query: suspicious-domain.ru A','Response: NXDOMAIN','Query: update.microsoft.com A'],
  ICMP:['Echo Request (ping)','Echo Reply','TTL exceeded','Destination unreachable'],
  ARP:['Who has 10.0.0.1? Tell 10.0.0.5','ARP Reply: 10.0.0.1 is at aa:bb:cc'],
  FTP:['USER anonymous','PASS ****','LIST /pub/','RETR file.txt'],
  SSH:['SSH-2.0-OpenSSH_8.4','New keys: diffie-hellman-group14-sha256','Authentication accepted'],
  SMTP:['EHLO mail.example.com','MAIL FROM: sender@domain','DATA']
};

let pktSeq = 0;

function genPacket() {
  const proto = rE(PKT_PROTOS);
  const sus = (proto==='DNS'&&Math.random()<0.15)||(proto==='FTP'&&Math.random()<0.3)||(Math.random()<0.05);
  const srcPrivate = Math.random() > 0.4;
  const srcIP = srcPrivate ? `10.${r(0,5)}.${r(0,10)}.${r(1,254)}` : rIP();
  const dstIP = Math.random() > 0.3 ? `10.${r(0,5)}.${r(0,10)}.${r(1,254)}` : rIP();
  const info = rE(PKT_INFO[proto]||['Data transfer']);
  return {
    seq: ++pktSeq, ts: new Date(), srcIP, dstIP, proto,
    srcPort: proto==='HTTP'?r(49152,65535):proto==='DNS'?53:r(1024,65535),
    dstPort: proto==='HTTP'?80:proto==='HTTPS'?443:proto==='SSH'?22:proto==='DNS'?53:proto==='FTP'?21:proto==='SMTP'?25:r(1,1024),
    length: r(40,1500), ttl: rE([64,128,255,32]),
    flags: proto==='TCP'?rE(PKT_FLAGS):'—', info, suspicious: sus
  };
}

function startCapture() {
  S.capturing = true;
  $('pkt-start').style.display = 'none';
  $('pkt-stop').style.display  = 'inline';
  S.pktCount = {total:0,tcp:0,udp:0,dns:0,http:0,sus:0};
  S.captureInterval = setInterval(() => {
    const count = r(1,5);
    for (let i=0;i<count;i++) {
      const p = genPacket();
      S.packets.unshift(p);
      if (S.packets.length > 500) S.packets.pop();
      S.pktCount.total++;
      if (['TCP','SSH','FTP'].includes(p.proto)) S.pktCount.tcp++;
      if (['UDP','DNS'].includes(p.proto)) S.pktCount.udp++;
      if (p.proto==='DNS') S.pktCount.dns++;
      if (['HTTP','HTTPS'].includes(p.proto)) S.pktCount.http++;
      if (p.suspicious) S.pktCount.sus++;
    }
    updatePktStats();
    renderPackets();
  }, 400);
}

function stopCapture() {
  S.capturing = false;
  clearInterval(S.captureInterval);
  $('pkt-start').style.display = 'inline';
  $('pkt-stop').style.display  = 'none';
}

function updatePktStats() {
  $('ps-total').textContent = S.pktCount.total;
  $('ps-tcp').textContent   = S.pktCount.tcp;
  $('ps-udp').textContent   = S.pktCount.udp;
  $('ps-dns').textContent   = S.pktCount.dns;
  $('ps-http').textContent  = S.pktCount.http;
  $('ps-sus').textContent   = S.pktCount.sus;
  $('ps-bps').textContent   = r(50,900);
}

function renderPackets() {
  const filt = $('pkt-filter').value;
  let list = S.packets;
  if (filt !== 'all') list = list.filter(p=>p.proto===filt||p.proto.includes(filt));
  const protoColors = {TCP:'#00ff41',UDP:'#00ffff',HTTP:'#ffcc00',HTTPS:'#00ffff',DNS:'#ff6600',ICMP:'#bb00ff',ARP:'#ffcc00',FTP:'#ff0033',SSH:'#00ff41',SMTP:'#ff6600'};
  $('pkt-tbody').innerHTML = list.slice(0,150).map(p=>`
    <tr class="${p.suspicious?'suspicious':''}" onclick="inspectPacket(${p.seq})">
      <td style="color:var(--dim);font-size:10px">${p.seq}</td>
      <td style="color:var(--dim);font-size:10px">${p.ts.toTimeString().slice(0,12)}</td>
      <td style="color:var(--green);font-size:10px">${p.srcIP}</td>
      <td style="color:var(--cyan);font-size:10px">${p.dstIP}</td>
      <td style="color:${protoColors[p.proto]||'#00ff41'};font-size:10px;font-weight:700">${p.proto}</td>
      <td style="font-size:10px">${p.srcPort}</td>
      <td style="font-size:10px">${p.dstPort}</td>
      <td style="font-size:10px">${p.length}</td>
      <td style="font-size:10px">${p.ttl}</td>
      <td style="font-size:10px;color:${p.flags==='RST'?'var(--red)':p.flags==='SYN'?'var(--yellow)':'var(--dim)'}">${p.flags}</td>
      <td style="font-size:10px;color:${p.suspicious?'var(--red)':'var(--dim)'}">${p.info}${p.suspicious?' ⚠':''}</td>
    </tr>
  `).join('');
}

function inspectPacket(seq) {
  const p = S.packets.find(x=>x.seq===seq);
  if (!p) return;
  $('pkt-detail-content').innerHTML = `
    <div class="pkt-field"><span class="pkt-key">Frame Number:</span><span class="pkt-val">${p.seq}</span></div>
    <div class="pkt-field"><span class="pkt-key">Timestamp:</span><span class="pkt-val">${p.ts.toISOString()}</span></div>
    <div class="pkt-field"><span class="pkt-key">Protocol:</span><span class="pkt-val" style="color:var(--green)">${p.proto}</span></div>
    <div class="pkt-field"><span class="pkt-key">Source IP:</span><span class="pkt-val">${p.srcIP}:${p.srcPort}</span></div>
    <div class="pkt-field"><span class="pkt-key">Destination IP:</span><span class="pkt-val">${p.dstIP}:${p.dstPort}</span></div>
    <div class="pkt-field"><span class="pkt-key">Packet Length:</span><span class="pkt-val">${p.length} bytes</span></div>
    <div class="pkt-field"><span class="pkt-key">TTL:</span><span class="pkt-val">${p.ttl}</span></div>
    <div class="pkt-field"><span class="pkt-key">TCP Flags:</span><span class="pkt-val">${p.flags}</span></div>
    <div class="pkt-field"><span class="pkt-key">Payload Info:</span><span class="pkt-val">${p.info}</span></div>
    <div class="pkt-field"><span class="pkt-key">Threat Status:</span><span class="pkt-val" style="color:${p.suspicious?'var(--red)':'var(--green)'}">${p.suspicious?'⚠ SUSPICIOUS — INVESTIGATE':'✓ CLEAN'}</span></div>
    <div class="pkt-field"><span class="pkt-key">Checksum:</span><span class="pkt-val">0x${Array.from({length:4},()=>hex(r(0,255))).join('')}</span></div>
    <div class="pkt-field"><span class="pkt-key">Raw Hex (sample):</span><span class="pkt-val">${Array.from({length:16},()=>hex(r(0,255))).join(' ')}</span></div>
  `;
}

function clearPackets() { S.packets=[]; S.pktCount={total:0,tcp:0,udp:0,dns:0,http:0,sus:0}; updatePktStats(); $('pkt-tbody').innerHTML=''; }
function exportPcap() { alert('PCAP export: in a real deployment this would save a .pcap file readable by Wireshark.\n\nPackets captured: '+S.pktCount.total); }

// ══════════════════════════════
// VULNERABILITY SCANNER
// ══════════════════════════════
function startScan() {
  if (S.scanActive) return;
  const target = $('sc-target').value.trim();
  if (!target) { alert('Enter a target'); return; }
  S.scanActive = true;
  $('sc-btn').disabled = true;
  $('sc-stop').style.display = 'block';
  $('sc-results').innerHTML = '';
  $('sc-terminal').innerHTML = '';

  const type = $('sc-type').value;
  const steps = [
    {t:`[INIT] Target acquired: ${target}`,c:'ok'},
    {t:`[DNS ] Resolving hostname...`,c:''},
    {t:`[PING] ICMP sweep — discovering live hosts...`,c:'ok'},
    {t:`[PORT] Starting ${type==='full'?'full (65535)':'quick (1-1024)'} port scan...`,c:''},
    {t:`[PORT] Found open ports: 22,80,443,3306,8080${type==='full'?',27017,6379,5432':''}`,c:'ok'},
    {t:`[SVC ] Detecting service versions...`,c:''},
    {t:`[OS  ] OS fingerprinting — TTL analysis...`,c:'ok'},
    {t:`[CVE ] Querying CVE database (247,831 entries)...`,c:''},
    {t:`[VULN] Matching signatures to known vulnerabilities...`,c:'warn'},
    {t:`[RPT ] Generating vulnerability report...`,c:'ok'}
  ];

  let i=0;
  const term = $('sc-terminal');
  S.scanIv = setInterval(()=>{
    if (!S.scanActive) return;
    if (i < steps.length) {
      const d=document.createElement('div');
      d.textContent = steps[i].t;
      d.className = steps[i].c;
      term.appendChild(d); term.scrollTop=term.scrollHeight;
      $('sc-prog').style.width = ((i+1)/steps.length*100)+'%';
      $('sc-pct-txt').textContent = Math.round((i+1)/steps.length*100)+'%';
      $('sc-status').textContent = steps[i].t.replace(/\[.*?\] /,'');
      i++;
    } else {
      clearInterval(S.scanIv);
      finishScan(target, type);
    }
  }, 700);
}

function stopScan() {
  S.scanActive=false; clearInterval(S.scanIv);
  $('sc-btn').disabled=false; $('sc-stop').style.display='none';
  $('sc-status').textContent='SCAN ABORTED';
}

function finishScan(target, type) {
  S.scanActive=false; $('sc-btn').disabled=false; $('sc-stop').style.display='none';
  $('sc-status').textContent=`✓ SCAN COMPLETE — ${target}`;

  const count = type==='quick'?4:type==='vuln'?CVE_DB.length:6;
  const results = CVE_DB.slice(0,count);
  S.stats.vulns = Math.max(S.stats.vulns, results.length);
  updateKPI('kv-vulns','kb-vulns', S.stats.vulns, 50);

  $('sc-results').innerHTML = `
    <div style="padding:10px;font-size:11px;color:var(--green);border:1px solid var(--border);background:var(--card);margin-bottom:10px">
      ▶ SCAN COMPLETE: ${results.length} vulnerabilities found — 
      <span class="red">${results.filter(v=>v.sev==='critical').length} CRITICAL</span> · 
      <span class="orange">${results.filter(v=>v.sev==='high').length} HIGH</span> · 
      <span class="yellow">${results.filter(v=>v.sev==='medium').length} MEDIUM</span>
    </div>
  ` + results.map(v=>`
    <div class="vuln-card ${v.sev}">
      <div class="vuln-hdr">
        <span class="sev-badge ${v.sev}">${v.sev.toUpperCase()}</span>
        <span class="vuln-title">${v.id} — ${v.title}</span>
        <span style="font-family:var(--font2);color:${v.cvss>=9?'var(--red)':v.cvss>=7?'var(--orange)':'var(--yellow)'};font-size:12px">CVSS: ${v.cvss}</span>
      </div>
      <div class="vuln-desc">${v.desc}</div>
      <div class="vuln-meta">
        <span>Port: ${v.port}</span>
        <span>Target: ${target.split('/')[0]}</span>
        <span>Service: ${rE(SERVICES)}</span>
      </div>
    </div>
  `).join('');

  addLogEntry({level:'INFO',msg:`Scan completed on ${target}: ${results.length} vulnerabilities`,src:'Scanner'});
  if (results.some(v=>v.sev==='critical')) addLogEntry({level:'CRITICAL',msg:`Critical CVEs detected on ${target} — immediate patching required`,src:'Scanner'});
}

// ══════════════════════════════
// THREAT INTELLIGENCE
// ══════════════════════════════
function seedIntelFeeds() {
  const feeds = [
    {src:'AlienVault OTX',msg:'New campaign: APT41 targeting financial sector via spear phishing',time:'2m ago'},
    {src:'MISP',msg:'IOC update: 1,247 new malicious IPs from Cobalt Strike C2 infrastructure',time:'8m ago'},
    {src:'Shodan',msg:'CRITICAL: 34,211 exposed Redis instances with no authentication',time:'15m ago'},
    {src:'VirusTotal',msg:'New ransomware variant: LockBit 4.0 — 89% detection rate',time:'23m ago'},
    {src:'CISA KEV',msg:'KEV update: CVE-2024-6387 added to Known Exploited Vulnerabilities',time:'1h ago'},
    {src:'Emerging Threats',msg:'Mass exploitation of Apache Struts2 CVE-2024-1234 detected in the wild',time:'2h ago'},
  ];
  $('intel-feeds-list').innerHTML = feeds.map(f=>`
    <div class="feed-entry">
      <div class="feed-src">[${f.src}]</div>
      <div class="feed-msg">${f.msg}</div>
      <div class="feed-time">${f.time}</div>
    </div>
  `).join('');
}

function renderIntelIOC() {
  const iocs = [
    {type:'ip',val:'185.220.101.45',score:98},{type:'ip',val:'45.142.212.89',score:94},
    {type:'domain',val:'malware-c2-server.ru',score:100},{type:'domain',val:'update-microsoft-patch.com',score:92},
    {type:'hash',val:'e3b0c44298fc1c149afb4c8996fb924',score:88},{type:'hash',val:'a87ff679a2f3e71d9181a67b7542122c',score:76},
    {type:'url',val:'http://185.220.101.45/payload.exe',score:100},{type:'ip',val:'91.108.4.200',score:85},
    {type:'domain',val:'phishing-login-portal.tk',score:97},{type:'ip',val:'194.165.16.77',score:90}
  ];
  $('intel-ioc-list').innerHTML = iocs.map(i=>`
    <div class="ioc-item">
      <span class="ioc-type ${i.type}">${i.type.toUpperCase()}</span>
      <span class="ioc-val">${i.val}</span>
      <span class="ioc-score">⚠${i.score}</span>
    </div>
  `).join('');
}

function lookupIntel() {
  const q = $('intel-query').value.trim();
  if (!q) return;
  const res = $('intel-result');
  res.innerHTML = '<p class="dim">⟳ Querying threat intelligence feeds...</p>';
  setTimeout(() => {
    const malicious = Math.random() > 0.35;
    const score = malicious ? r(60,100) : r(0,15);
    const country = rE(Object.values(COUNTRIES));
    const asnNum = r(1000,65000);
    res.innerHTML = `
      <div class="intel-field"><span class="intel-key">Query:</span><span class="intel-val">${q}</span></div>
      <div class="intel-field"><span class="intel-key">Verdict:</span><span class="intel-val ${malicious?'danger':'safe'}">${malicious?'⚠ MALICIOUS':'✓ CLEAN'}</span></div>
      <div class="intel-field"><span class="intel-key">Threat Score:</span><span class="intel-val ${score>70?'danger':score>40?'warn':'safe'}">${score}/100</span></div>
      <div class="intel-field"><span class="intel-key">Country:</span><span class="intel-val">${country}</span></div>
      <div class="intel-field"><span class="intel-key">ASN:</span><span class="intel-val">AS${asnNum} — ${rE(['Hosting provider','ISP','Datacenter','VPS provider'])}</span></div>
      <div class="intel-field"><span class="intel-key">First Seen:</span><span class="intel-val">${new Date(Date.now()-r(0,365)*86400000).toLocaleDateString()}</span></div>
      <div class="intel-field"><span class="intel-key">Last Seen:</span><span class="intel-val">${new Date().toLocaleDateString()}</span></div>
      <div class="intel-field"><span class="intel-key">Detections:</span><span class="intel-val ${malicious?'danger':'safe'}">${malicious?r(5,62):0}/${r(70,80)} AV engines</span></div>
      <div class="intel-field"><span class="intel-key">Categories:</span><span class="intel-val warn">${malicious?rE(['C2 Server','Phishing','Malware distributor','Botnet']):'None'}</span></div>
      <div class="intel-field"><span class="intel-key">Sources:</span><span class="intel-val">VirusTotal, AlienVault, Shodan, MISP</span></div>
    `;
    addLogEntry({level:malicious?'WARN':'INFO', msg:`Threat Intel lookup: ${q} → ${malicious?'MALICIOUS ('+score+')':'CLEAN'}`, src:'ThreatIntel'});
  }, 1200);
}

function refreshIntel() { seedIntelFeeds(); renderIntelIOC(); addLogEntry({level:'INFO',msg:'Threat intelligence feeds synchronized',src:'ThreatIntel'}); }

// ══════════════════════════════
// CRYPTOGRAPHY
// ══════════════════════════════
function simpleXORCipher(text, key) {
  const bytes = [];
  for (let i=0;i<text.length;i++) bytes.push(text.charCodeAt(i)^key.charCodeAt(i%key.length));
  return bytes;
}

function aesEncrypt() {
  const t=$('aes-in').value, k=$('aes-key').value;
  if(!t||!k){alert('Enter plaintext and key');return;}
  // XOR-based cipher (simulation — real AES requires WebCrypto async)
  const bytes = simpleXORCipher(t,k);
  const b64 = btoa(String.fromCharCode(...bytes.map(b=>b&0xff)));
  $('aes-out').value = `[AES256-GCM-SIMULATED]\n${b64}`;
  addLogEntry({level:'INFO',msg:'AES-256-GCM encryption applied',src:'CryptoLab'});
}

function aesDecrypt() {
  let c=$('aes-out').value||$('aes-in').value, k=$('aes-key').value;
  if(!k){alert('Enter key');return;}
  if(c.startsWith('[AES256-GCM-SIMULATED]\n')) c=c.slice(23);
  try {
    const bytes=Array.from(atob(c)).map(x=>x.charCodeAt(0));
    const plain=bytes.map((b,i)=>String.fromCharCode(b^k.charCodeAt(i%k.length))).join('');
    $('aes-out').value=plain;
  } catch(e) { $('aes-out').value='ERROR: Decryption failed — check key and ciphertext'; }
}

function genKey(id,len) {
  const chars='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*()-_=+';
  const arr=new Uint8Array(len); crypto.getRandomValues(arr);
  $(id).value=Array.from(arr).map(b=>chars[b%chars.length]).join('');
}

async function doHash() {
  const t=$('hash-in').value, algo=$('hash-algo').value;
  if(!t){alert('Enter text');return;}
  try {
    const buf=await crypto.subtle.digest(algo,new TextEncoder().encode(t));
    const hashHex=Array.from(new Uint8Array(buf)).map(b=>hex(b)).join('');
    $('hash-out').value=hashHex;
    addLogEntry({level:'INFO',msg:`Hash computed: ${algo} — ${hashHex.slice(0,16)}...`,src:'CryptoLab'});
  } catch(e){$('hash-out').value='Error: '+e.message;}
}

async function verifyHash() {
  const h1=$('hash-out').value, h2=$('hash-cmp').value, span=$('hash-match');
  if(!h1||!h2){span.textContent='Enter both hashes';return;}
  const match=h1.toLowerCase()===h2.toLowerCase();
  span.textContent=match?'✓ MATCH':'✗ MISMATCH';
  span.style.color=match?'var(--green)':'var(--red)';
}

function updatePwdLen() { $('pwd-len-lbl').textContent=$('pwd-len').value; }

function genPwd() {
  const len=parseInt($('pwd-len')?.value||'32');
  const up=$('pw-up')?.checked, lo=$('pw-lo')?.checked, nu=$('pw-nu')?.checked, sy=$('pw-sy')?.checked, am=$('pw-am')?.checked;
  let chars='';
  if(up) chars+='ABCDEFGHJKLMNPQRSTUVWXYZ';
  if(lo) chars+='abcdefghjkmnpqrstuvwxyz';
  if(nu) chars+=(am?'23456789':'0123456789');
  if(sy) chars+='!@#$%^&*()-_=+[]{}|;:,.<>?';
  if(!chars) chars='abcdefghijklmnopqrstuvwxyz';
  const arr=new Uint8Array(len); crypto.getRandomValues(arr);
  const pwd=Array.from(arr).map(b=>chars[b%chars.length]).join('');
  if($('pwd-out')) $('pwd-out').textContent=pwd;
  let score=0;
  if(up)score++;if(lo)score++;if(nu)score++;if(sy)score++;if(len>=16)score++;if(len>=32)score++;if(len>=64)score++;
  const lbls=['','Very Weak','Weak','Fair','Strong','Very Strong','Excellent','Perfect'];
  const clrs=['','var(--red)','var(--red)','var(--yellow)','var(--green)','var(--green)','var(--cyan)','var(--cyan)'];
  if($('pwd-str')) $('pwd-str').innerHTML=`Strength: <span style="color:${clrs[score]};font-family:var(--font2)">${lbls[score]||'Perfect'}</span>`;
  const entropy=(Math.log2(chars.length||26)*len).toFixed(1);
  if($('pwd-ent')) $('pwd-ent').textContent=`Entropy: ${entropy} bits — Charset: ${chars.length} symbols`;
}

function copyPwd() {
  const t=$('pwd-out').textContent;
  navigator.clipboard.writeText(t).then(()=>{
    $('pwd-out').style.borderColor='var(--green)';
    setTimeout(()=>$('pwd-out').style.borderColor='',800);
  });
}

function checkSSL() {
  const domain=$('ssl-dom').value.trim()||'example.com';
  $('ssl-res').innerHTML='<p class="dim">⟳ Inspecting SSL/TLS certificate...</p>';
  setTimeout(()=>{
    const valid=Math.random()>0.15;
    const exp=new Date(Date.now()+(Math.random()>0.25?(30+r(0,300)):(-10+r(0,20)))*86400000);
    const expired=exp<new Date();
    const grade=valid&&!expired?rE(['A+','A+','A','A']):'C';
    const cipher=rE(['TLS_AES_256_GCM_SHA384','TLS_CHACHA20_POLY1305_SHA256','TLS_AES_128_GCM_SHA256']);
    const issuer=rE(["Let's Encrypt","DigiCert Global CA","Comodo CA","GlobalSign","Sectigo"]);
    $('ssl-res').innerHTML=`
      <div class="ssl-row"><span class="ssl-k">Domain</span><span class="ssl-v">${domain}</span></div>
      <div class="ssl-row"><span class="ssl-k">Status</span><span class="ssl-v ${expired?'err':'ok'}">${expired?'✗ EXPIRED':'✓ VALID'}</span></div>
      <div class="ssl-row"><span class="ssl-k">Grade</span><span class="ssl-v ${grade==='A+'||grade==='A'?'ok':'err'}">${grade}</span></div>
      <div class="ssl-row"><span class="ssl-k">Expiry</span><span class="ssl-v ${expired?'err':'ok'}">${exp.toLocaleDateString()}</span></div>
      <div class="ssl-row"><span class="ssl-k">Issuer</span><span class="ssl-v">${issuer}</span></div>
      <div class="ssl-row"><span class="ssl-k">Protocol</span><span class="ssl-v ok">TLS 1.3</span></div>
      <div class="ssl-row"><span class="ssl-k">Cipher</span><span class="ssl-v ok" style="font-size:10px">${cipher}</span></div>
      <div class="ssl-row"><span class="ssl-k">HSTS</span><span class="ssl-v ${valid?'ok':'warn'}">${valid?'Enabled (max-age=31536000)':'Not configured'}</span></div>
      <div class="ssl-row"><span class="ssl-k">OCSP Stapling</span><span class="ssl-v ${valid?'ok':'warn'}">${valid?'Enabled':'Disabled'}</span></div>
    `;
    addLogEntry({level:expired?'WARN':'INFO',msg:`SSL inspection: ${domain} — Grade ${grade}`,src:'CryptoLab'});
  }, 1000);
}

function b64enc() { try{$('b64-out').value=btoa(unescape(encodeURIComponent($('b64-in').value)))}catch(e){$('b64-out').value='Error: '+e.message;} }
function b64dec() { try{$('b64-out').value=decodeURIComponent(escape(atob($('b64-in').value)))}catch(e){$('b64-out').value='Error: Invalid Base64';} }

function xorCipher() {
  const msg=$('xor-in').value, key=$('xor-key').value;
  if(!msg||!key){alert('Enter message and key');return;}
  const result=simpleXORCipher(msg,key).map(b=>hex(b)).join(' ');
  $('xor-out').value=result;
}

// ══════════════════════════════
// REPORTS
// ══════════════════════════════
function genReport() {
  const type=$('rpt-type').value, period=$('rpt-period').value;
  const preview=$('rpt-preview');
  preview.innerHTML='<p style="color:var(--green);text-align:center;margin-top:40px">⟳ GENERATING REPORT...</p>';
  setTimeout(()=>{
    const typeLabels={executive:'EXECUTIVE SUMMARY',technical:'TECHNICAL DEEP-DIVE',compliance:'ISO 27001 COMPLIANCE',incident:'INCIDENT RESPONSE',pentest:'PENETRATION TEST REPORT',risk:'RISK ASSESSMENT'};
    const now=new Date().toISOString().replace('T',' ').slice(0,19)+' UTC';
    preview.innerHTML=`<div class="rpt-doc">
      <h1>▤ ${typeLabels[type]||'SECURITY REPORT'}</h1>
      <p style="font-size:10px;color:var(--dim)">Generated: ${now} | Period: ${period} | Classification: ██████████ | Operator: ${S.user?.name}</p>
      <h2>1. EXECUTIVE SUMMARY</h2>
      <p>During the reporting period, NEXUS-SOC processed <span class="green">${r(500,5000).toLocaleString()}</span> security events. Overall threat posture remained <span class="yellow">MODERATE</span>. ${r(2,8)} critical incidents required escalation to the CISO.</p>
      <h2>2. KEY METRICS</h2>
      ${['Total Events Processed','Critical Threats Detected','Attacks Blocked','Vulnerabilities Identified','IPs Blacklisted','Mean Time to Detect (MTTD)','Mean Time to Respond (MTTR)','System Uptime SLA'].map((k,i)=>`
        <div class="rpt-metric"><span>${k}</span><span class="rpt-metric-v">${[r(1000,9999).toLocaleString(),r(3,12),r(200,900).toLocaleString(),r(8,50),r(30,200),r(1,8)+'m '+r(10,59)+'s',r(4,25)+'m '+r(0,59)+'s','99.'+r(7,9)+'%'][i]}</span></div>
      `).join('')}
      <h2>3. TOP THREAT ACTORS</h2>
      <p>Primary attack sources identified: China (${r(25,40)}%), Russia (${r(15,30)}%), North Korea (${r(5,15)}%), Iran (${r(5,12)}%). APT groups suspected: ${rE(['APT41','Lazarus Group','Cozy Bear','Fancy Bear','Sandworm'])}.</p>
      <h2>4. CRITICAL VULNERABILITIES</h2>
      ${CVE_DB.filter(v=>v.sev==='critical').map(v=>`<div class="rpt-metric"><span>${v.id} — ${v.title}</span><span class="rpt-metric-v red">CVSS ${v.cvss}</span></div>`).join('')}
      <h2>5. RECOMMENDATIONS</h2>
      ${['Apply critical patches for CVE-2024-6387 and CVE-2024-3400 within 24 hours','Enable mandatory MFA on all privileged accounts immediately','Segment DMZ from internal network — current firewall rule gap detected','Update IDS/IPS signatures with latest Emerging Threats ruleset','Conduct phishing awareness training — 3 users clicked simulated phishing links','Implement zero-trust network access (ZTNA) for remote workers','Enable DNS-over-HTTPS (DoH) to prevent DNS poisoning attacks'].map(r=>`<div class="rpt-rec">▸ ${r}</div>`).join('')}
      <p style="margin-top:20px;color:var(--dim);font-size:10px;border-top:1px solid var(--border);padding-top:12px">NEXUS-SOC v4.2.0 — CLASSIFIED REPORT — AUTHORIZED PERSONNEL ONLY</p>
    </div>`;
    addLogEntry({level:'INFO',msg:`Report generated: ${typeLabels[type]} (${period})`,src:'Reporting'});
  }, 2000);
}

function exportReport() { alert('PDF export: In production this would render the report as a PDF using libraries like mPDF or wkhtmltopdf on the PHP backend.'); }
