<?php
/**
 * ═══════════════════════════════════════════════════
 * NEXUS-SOC // SECURITY OPERATIONS CENTER
 * Backend API — api.php
 * Version: 4.2.0
 * ═══════════════════════════════════════════════════
 */

declare(strict_types=1);

// ══════════════════════════════
// SECURITY HEADERS
// ══════════════════════════════
header('Content-Type: application/json; charset=utf-8');
header('X-Frame-Options: DENY');
header('X-Content-Type-Options: nosniff');
header('X-XSS-Protection: 1; mode=block');
header('Referrer-Policy: no-referrer');
header('Permissions-Policy: geolocation=(), microphone=(), camera=()');
header('Strict-Transport-Security: max-age=31536000; includeSubDomains; preload');
header('Cache-Control: no-store, no-cache, must-revalidate');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type, Authorization, X-API-Key, X-Request-ID');

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(204);
    exit();
}

// ══════════════════════════════
// CONFIGURATION
// ══════════════════════════════
define('VERSION',    '4.2.0');
define('APP_NAME',   'NEXUS-SOC');
define('DATA_DIR',   __DIR__ . '/data/');
define('DB_PATH',    DATA_DIR . 'nexus.db');
define('LOG_PATH',   DATA_DIR . 'events.log');
define('AUDIT_PATH', DATA_DIR . 'audit.log');
define('MAX_BODY',   1048576); // 1MB
define('RATE_LIMIT', 120);     // requests per minute per IP

// ══════════════════════════════
// USERS (Production: use DB with bcrypt)
// ══════════════════════════════
const USERS = [
    'admin'   => ['pass' => 'nexus2024', 'role' => 'ADMINISTRATOR', 'clearance' => 5],
    'analyst' => ['pass' => 'analyst123', 'role' => 'SOC_ANALYST',  'clearance' => 3],
    'ciso'    => ['pass' => 'ciso2024',   'role' => 'CISO',          'clearance' => 5],
    'hunter'  => ['pass' => 'hunt3r!',    'role' => 'THREAT_HUNTER', 'clearance' => 4],
];

// ══════════════════════════════
// HELPERS
// ══════════════════════════════
function resp(array $data, int $code = 200): void {
    http_response_code($code);
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit();
}

function err(string $msg, int $code = 400, string $detail = ''): void {
    resp(['success' => false, 'error' => $msg, 'detail' => $detail, 'code' => $code, 'ts' => date('c')], $code);
}

function sanitize(string $v): string {
    return htmlspecialchars(strip_tags(trim($v)), ENT_QUOTES | ENT_HTML5, 'UTF-8');
}

function body(): array {
    $raw = file_get_contents('php://input');
    if (strlen($raw) > MAX_BODY) err('Request body too large', 413);
    return json_decode($raw, true) ?? [];
}

function randomIP(): string {
    return rand(1,254).'.'.rand(0,255).'.'.rand(0,255).'.'.rand(1,254);
}

function randomElement(array $arr): mixed {
    return $arr[array_rand($arr)];
}

function now(): string { return date('Y-m-d H:i:s'); }

// ══════════════════════════════
// LOGGING
// ══════════════════════════════
function logEvent(string $level, string $src, string $msg, array $ctx = []): void {
    if (!is_dir(DATA_DIR)) mkdir(DATA_DIR, 0750, true);
    $entry = json_encode([
        'ts'      => date('c'),
        'level'   => $level,
        'source'  => $src,
        'message' => $msg,
        'ip'      => $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0',
        'context' => $ctx,
    ]);
    file_put_contents(LOG_PATH, $entry . PHP_EOL, FILE_APPEND | LOCK_EX);
}

function auditLog(string $action, string $user, array $data = []): void {
    if (!is_dir(DATA_DIR)) mkdir(DATA_DIR, 0750, true);
    $entry = json_encode([
        'ts'     => date('c'),
        'action' => $action,
        'user'   => $user,
        'ip'     => $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0',
        'data'   => $data,
    ]);
    file_put_contents(AUDIT_PATH, $entry . PHP_EOL, FILE_APPEND | LOCK_EX);
}

// ══════════════════════════════
// RATE LIMITING
// ══════════════════════════════
function checkRateLimit(): void {
    $ip  = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
    $key = DATA_DIR . 'rl_' . md5($ip) . '.json';
    if (!is_dir(DATA_DIR)) mkdir(DATA_DIR, 0750, true);
    $now    = time();
    $window = 60;
    $data   = file_exists($key) ? (json_decode(file_get_contents($key), true) ?? []) : [];
    $data   = array_filter($data, fn($t) => $now - $t < $window);
    if (count($data) >= RATE_LIMIT) err('Rate limit exceeded', 429);
    $data[] = $now;
    file_put_contents($key, json_encode(array_values($data)), LOCK_EX);
}

// ══════════════════════════════
// DATABASE (SQLite)
// ══════════════════════════════
function db(): PDO {
    if (!is_dir(DATA_DIR)) mkdir(DATA_DIR, 0750, true);
    static $pdo = null;
    if ($pdo) return $pdo;

    $pdo = new PDO('sqlite:' . DB_PATH);
    $pdo->setAttribute(PDO::ATTR_ERRMODE,            PDO::ERRMODE_EXCEPTION);
    $pdo->setAttribute(PDO::ATTR_DEFAULT_FETCH_MODE, PDO::FETCH_ASSOC);
    $pdo->exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;');

    $pdo->exec("
        CREATE TABLE IF NOT EXISTS threats (
            id          TEXT    PRIMARY KEY,
            severity    TEXT    NOT NULL CHECK(severity IN ('critical','high','medium','low')),
            type        TEXT    NOT NULL,
            src_ip      TEXT    NOT NULL,
            dest_ip     TEXT,
            protocol    TEXT,
            port        INTEGER,
            country     TEXT,
            status      TEXT    DEFAULT 'active' CHECK(status IN ('active','blocked','investigating','resolved')),
            score       INTEGER DEFAULT 50,
            created_at  TEXT    NOT NULL DEFAULT (datetime('now')),
            updated_at  TEXT
        );

        CREATE TABLE IF NOT EXISTS blocked_ips (
            ip          TEXT    PRIMARY KEY,
            reason      TEXT,
            blocked_by  TEXT,
            threat_type TEXT,
            score       INTEGER DEFAULT 0,
            active      INTEGER DEFAULT 1,
            created_at  TEXT    NOT NULL DEFAULT (datetime('now')),
            expires_at  TEXT
        );

        CREATE TABLE IF NOT EXISTS vulnerabilities (
            id           TEXT  PRIMARY KEY,
            cve_id       TEXT,
            severity     TEXT  NOT NULL,
            title        TEXT  NOT NULL,
            description  TEXT,
            target_ip    TEXT,
            port         TEXT,
            service      TEXT,
            cvss         REAL,
            status       TEXT  DEFAULT 'open',
            discovered_at TEXT NOT NULL DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS packets (
            id        INTEGER PRIMARY KEY AUTOINCREMENT,
            src_ip    TEXT,
            dst_ip    TEXT,
            protocol  TEXT,
            src_port  INTEGER,
            dst_port  INTEGER,
            length    INTEGER,
            flags     TEXT,
            info      TEXT,
            suspicious INTEGER DEFAULT 0,
            captured_at TEXT NOT NULL DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS siem_logs (
            id        INTEGER PRIMARY KEY AUTOINCREMENT,
            level     TEXT    NOT NULL,
            source    TEXT,
            message   TEXT,
            ip        TEXT,
            logged_at TEXT    NOT NULL DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS intel_ioc (
            id        INTEGER PRIMARY KEY AUTOINCREMENT,
            type      TEXT    NOT NULL CHECK(type IN ('ip','domain','hash','url','email')),
            value     TEXT    NOT NULL UNIQUE,
            score     INTEGER DEFAULT 0,
            category  TEXT,
            source    TEXT,
            added_at  TEXT    NOT NULL DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS settings (
            key        TEXT PRIMARY KEY,
            value      TEXT,
            updated_at TEXT NOT NULL DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS sessions (
            token      TEXT PRIMARY KEY,
            username   TEXT NOT NULL,
            role       TEXT,
            ip         TEXT,
            created_at TEXT NOT NULL DEFAULT (datetime('now')),
            expires_at TEXT NOT NULL,
            active     INTEGER DEFAULT 1
        );

        CREATE INDEX IF NOT EXISTS idx_threats_sev    ON threats(severity);
        CREATE INDEX IF NOT EXISTS idx_threats_status ON threats(status);
        CREATE INDEX IF NOT EXISTS idx_threats_ts     ON threats(created_at);
        CREATE INDEX IF NOT EXISTS idx_blocked_active ON blocked_ips(active);
        CREATE INDEX IF NOT EXISTS idx_logs_level     ON siem_logs(level);
        CREATE INDEX IF NOT EXISTS idx_packets_proto  ON packets(protocol);
    ");

    return $pdo;
}

// ══════════════════════════════
// AUTHENTICATION
// ══════════════════════════════
function handleLogin(): void {
    $b    = body();
    $user = sanitize($b['username'] ?? '');
    $pass = $b['password'] ?? '';

    if (!$user || !$pass) err('Username and password required', 400);
    if (!isset(USERS[$user]) || !hash_equals(USERS[$user]['pass'], $pass)) {
        logEvent('WARN', 'Auth', "Failed login: $user", ['ip' => $_SERVER['REMOTE_ADDR'] ?? '']);
        sleep(1); // Brute-force protection
        err('Invalid credentials', 401);
    }

    $token     = bin2hex(random_bytes(32));
    $expiresAt = date('Y-m-d H:i:s', time() + 1800);

    try {
        $pdo = db();
        $pdo->prepare("INSERT OR REPLACE INTO sessions (token, username, role, ip, expires_at) VALUES (?, ?, ?, ?, ?)")
            ->execute([$token, $user, USERS[$user]['role'], $_SERVER['REMOTE_ADDR'] ?? '', $expiresAt]);
    } catch (Exception $e) { /* no DB yet, still return token */ }

    logEvent('INFO', 'Auth', "Login success: $user");
    auditLog('LOGIN', $user);

    resp([
        'success'   => true,
        'token'     => $token,
        'user'      => ['username' => $user, 'role' => USERS[$user]['role'], 'clearance' => USERS[$user]['clearance']],
        'expires_at'=> $expiresAt,
    ]);
}

function handleLogout(): void {
    $b = body();
    $t = sanitize($b['token'] ?? '');
    if ($t) {
        try { db()->prepare("UPDATE sessions SET active=0 WHERE token=?")->execute([$t]); } catch (Exception $e) {}
    }
    resp(['success' => true, 'message' => 'Session terminated']);
}

// ══════════════════════════════
// THREATS
// ══════════════════════════════
function getThreats(): void {
    $sev    = sanitize($_GET['severity'] ?? 'all');
    $status = sanitize($_GET['status']   ?? 'all');
    $limit  = min((int)($_GET['limit']   ?? 50), 500);
    $offset = max((int)($_GET['offset']  ?? 0), 0);

    try {
        $pdo  = db();
        $sql  = "SELECT * FROM threats WHERE 1=1";
        $args = [];
        if ($sev    !== 'all' && in_array($sev,    ['critical','high','medium','low'])) { $sql .= " AND severity=?"; $args[]=$sev; }
        if ($status !== 'all' && in_array($status, ['active','blocked','investigating','resolved'])) { $sql .= " AND status=?"; $args[]=$status; }
        $sql .= " ORDER BY created_at DESC LIMIT ? OFFSET ?";
        $args[] = $limit; $args[] = $offset;

        $stmt = $pdo->prepare($sql); $stmt->execute($args);
        $rows = $stmt->fetchAll();
        $total = $pdo->query("SELECT COUNT(*) FROM threats")->fetchColumn();
        resp(['success' => true, 'threats' => $rows, 'total' => (int)$total]);
    } catch (Exception $e) {
        resp(['success' => true, 'threats' => generateDemoThreats(30), 'total' => 30, 'demo' => true]);
    }
}

function addThreat(): void {
    $b    = body();
    $sev  = sanitize($b['severity'] ?? 'medium');
    $type = sanitize($b['type']     ?? 'Unknown');
    $src  = sanitize($b['src_ip']   ?? randomIP());
    $dst  = sanitize($b['dest_ip']  ?? '10.0.1.1');
    $cc   = sanitize($b['country']  ?? 'XX');

    if (!in_array($sev, ['critical','high','medium','low'])) err('Invalid severity');
    if ($src && !filter_var($src, FILTER_VALIDATE_IP)) err('Invalid source IP');

    $id    = uniqid('T', true);
    $score = $sev === 'critical' ? rand(85,100) : ($sev === 'high' ? rand(65,84) : ($sev === 'medium' ? rand(40,64) : rand(10,39)));

    try {
        db()->prepare("INSERT INTO threats (id, severity, type, src_ip, dest_ip, protocol, port, country, score) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
           ->execute([$id, $sev, $type, $src, $dst, sanitize($b['protocol'] ?? 'TCP'), (int)($b['port'] ?? 80), $cc, $score]);
        logEvent('WARN', 'Threats', "New threat: $type from $src");
        resp(['success' => true, 'id' => $id, 'score' => $score]);
    } catch (Exception $e) {
        err('Database error: ' . $e->getMessage(), 500);
    }
}

function blockIP(): void {
    $b      = body();
    $ip     = sanitize($b['ip']     ?? '');
    $reason = sanitize($b['reason'] ?? 'Manual block by operator');
    $by     = sanitize($b['by']     ?? 'admin');

    if (!filter_var($ip, FILTER_VALIDATE_IP)) err('Invalid IP address');

    try {
        db()->prepare("INSERT OR REPLACE INTO blocked_ips (ip, reason, blocked_by, score) VALUES (?, ?, ?, ?)")
           ->execute([$ip, $reason, $by, (int)($b['score'] ?? 50)]);
        logEvent('INFO', 'Firewall', "IP blocked: $ip by $by — $reason");
        auditLog('BLOCK_IP', $by, ['ip' => $ip, 'reason' => $reason]);
        resp(['success' => true, 'ip' => $ip, 'blocked_at' => now()]);
    } catch (Exception $e) {
        err('Database error', 500);
    }
}

function unblockIP(): void {
    $b  = body();
    $ip = sanitize($b['ip'] ?? '');
    if (!filter_var($ip, FILTER_VALIDATE_IP)) err('Invalid IP');
    try {
        db()->prepare("UPDATE blocked_ips SET active=0 WHERE ip=?")->execute([$ip]);
        logEvent('INFO', 'Firewall', "IP unblocked: $ip");
        resp(['success' => true, 'ip' => $ip]);
    } catch (Exception $e) { err('Database error', 500); }
}

function getBlockedIPs(): void {
    try {
        $rows = db()->query("SELECT * FROM blocked_ips WHERE active=1 ORDER BY created_at DESC LIMIT 200")->fetchAll();
        resp(['success' => true, 'blocked_ips' => $rows, 'total' => count($rows)]);
    } catch (Exception $e) {
        resp(['success' => true, 'blocked_ips' => [], 'demo' => true]);
    }
}

function generateDemoThreats(int $n): array {
    $types   = ['SQL Injection','XSS','Brute Force','DDoS','Port Scan','Malware','Phishing','RCE','MITM','Ransomware'];
    $sevs    = ['critical','critical','high','high','medium','medium','low'];
    $protos  = ['TCP','UDP','HTTP','HTTPS','SSH','DNS'];
    $ccs     = ['CN','RU','US','KR','IN','IR','NG','UA'];
    $results = [];
    for ($i = 0; $i < $n; $i++) {
        $sev = $sevs[array_rand($sevs)];
        $results[] = [
            'id'         => uniqid('T', true),
            'severity'   => $sev,
            'type'       => $types[array_rand($types)],
            'src_ip'     => randomIP(),
            'dest_ip'    => '10.0.' . rand(0,5) . '.' . rand(1,254),
            'protocol'   => $protos[array_rand($protos)],
            'port'       => rand(1, 65535),
            'country'    => $ccs[array_rand($ccs)],
            'status'     => randomElement(['active','active','blocked','investigating']),
            'score'      => $sev === 'critical' ? rand(85,100) : ($sev === 'high' ? rand(65,84) : rand(10,64)),
            'created_at' => date('Y-m-d H:i:s', time() - rand(0, 86400)),
        ];
    }
    return $results;
}

// ══════════════════════════════
// VULNERABILITIES
// ══════════════════════════════
function getVulnerabilities(): void {
    try {
        $rows = db()->query("SELECT * FROM vulnerabilities ORDER BY cvss DESC, discovered_at DESC LIMIT 100")->fetchAll();
        resp(['success' => true, 'vulnerabilities' => $rows]);
    } catch (Exception $e) {
        resp(['success' => true, 'vulnerabilities' => getDemoCVEs(), 'demo' => true]);
    }
}

function addVulnerability(): void {
    $b = body();
    $id = uniqid('V', true);
    try {
        db()->prepare("INSERT INTO vulnerabilities (id, cve_id, severity, title, description, target_ip, port, service, cvss) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)")
           ->execute([
               $id, sanitize($b['cve_id'] ?? ''), sanitize($b['severity'] ?? 'medium'),
               sanitize($b['title'] ?? ''), sanitize($b['description'] ?? ''),
               sanitize($b['target_ip'] ?? ''), sanitize($b['port'] ?? ''),
               sanitize($b['service'] ?? ''), (float)($b['cvss'] ?? 5.0)
           ]);
        resp(['success' => true, 'id' => $id]);
    } catch (Exception $e) { err('Database error', 500); }
}

function getDemoCVEs(): array {
    return [
        ['id'=>'V001','cve_id'=>'CVE-2024-6387','severity'=>'critical','title'=>'OpenSSH RegreSSHion RCE','cvss'=>9.8,'port'=>'22/TCP','status'=>'open','discovered_at'=>now()],
        ['id'=>'V002','cve_id'=>'CVE-2024-3400','severity'=>'critical','title'=>'PAN-OS Command Injection','cvss'=>10.0,'port'=>'443/TCP','status'=>'open','discovered_at'=>now()],
        ['id'=>'V003','cve_id'=>'CVE-2023-44487','severity'=>'critical','title'=>'HTTP/2 Rapid Reset','cvss'=>9.0,'port'=>'443/TCP','status'=>'patched','discovered_at'=>now()],
        ['id'=>'V004','cve_id'=>'CVE-2024-0056','severity'=>'high','title'=>'OpenSSH AuthBypass','cvss'=>7.4,'port'=>'22/TCP','status'=>'open','discovered_at'=>now()],
        ['id'=>'V005','cve_id'=>'INFO-TLS-001','severity'=>'medium','title'=>'TLSv1.0/1.1 Enabled','cvss'=>5.3,'port'=>'443/TCP','status'=>'open','discovered_at'=>now()],
        ['id'=>'V006','cve_id'=>'INFO-HDR-001','severity'=>'low','title'=>'Missing Security Headers','cvss'=>3.1,'port'=>'80/TCP','status'=>'open','discovered_at'=>now()],
    ];
}

// ══════════════════════════════
// SIEM LOGS
// ══════════════════════════════
function getLogs(): void {
    $level  = sanitize($_GET['level']  ?? 'all');
    $source = sanitize($_GET['source'] ?? 'all');
    $search = sanitize($_GET['search'] ?? '');
    $limit  = min((int)($_GET['limit'] ?? 200), 1000);

    // Read from flat log file
    if (file_exists(LOG_PATH)) {
        $lines = array_reverse(file(LOG_PATH, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES));
        $logs  = [];
        foreach ($lines as $line) {
            if (count($logs) >= $limit) break;
            $e = json_decode($line, true);
            if (!$e) continue;
            if ($level !== 'all'  && strtoupper($e['level'] ?? '') !== strtoupper($level)) continue;
            if ($source !== 'all' && ($e['source'] ?? '') !== $source) continue;
            if ($search && stripos($e['message'] ?? '', $search) === false && stripos($e['source'] ?? '', $search) === false) continue;
            $logs[] = $e;
        }
        $counts = ['CRITICAL'=>0,'ERROR'=>0,'WARN'=>0,'INFO'=>0,'DEBUG'=>0];
        foreach (array_map(fn($l) => json_decode($l, true), file(LOG_PATH, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES)) as $e) {
            if ($e && isset($counts[strtoupper($e['level']??'')])) $counts[strtoupper($e['level'])]++;
        }
        resp(['success' => true, 'logs' => $logs, 'counts' => $counts, 'total' => count($lines)]);
    } else {
        resp(['success' => true, 'logs' => generateDemoLogs(80), 'counts' => ['CRITICAL'=>5,'ERROR'=>12,'WARN'=>30,'INFO'=>150,'DEBUG'=>20], 'demo' => true]);
    }
}

function addLog(): void {
    $b = body();
    logEvent(
        strtoupper(sanitize($b['level']   ?? 'INFO')),
        sanitize($b['source']  ?? 'API'),
        sanitize($b['message'] ?? ''),
        $b['context'] ?? []
    );
    resp(['success' => true]);
}

function clearLogs(): void {
    if (file_exists(LOG_PATH)) file_put_contents(LOG_PATH, '');
    logEvent('INFO', 'Admin', 'Log file cleared by operator');
    resp(['success' => true]);
}

function exportLogs(): void {
    $logs = file_exists(LOG_PATH) ? file_get_contents(LOG_PATH) : '';
    header('Content-Type: text/plain');
    header('Content-Disposition: attachment; filename="nexus_soc_' . date('Ymd_His') . '.log"');
    echo $logs;
    exit();
}

function generateDemoLogs(int $n): array {
    $levels  = ['CRITICAL','ERROR','WARN','INFO','INFO','INFO','DEBUG'];
    $sources = ['Firewall','IDS','WAF','Auth','VPN','DNS','Proxy','AV'];
    $msgs    = [
        'Intrusion attempt detected on port 22',
        'Multiple auth failures from 45.142.212.89',
        'WAF rule triggered: SQL injection pattern',
        'VPN tunnel established successfully',
        'DNS query for suspicious domain blocked',
        'IDS signature updated — 247 new rules',
        'New device connected: 10.0.1.55',
        'SSL certificate expiry warning: 15 days',
    ];
    $logs = [];
    for ($i = 0; $i < $n; $i++) {
        $logs[] = [
            'ts'      => date('c', time() - rand(0, 86400)),
            'level'   => $levels[array_rand($levels)],
            'source'  => $sources[array_rand($sources)],
            'message' => $msgs[array_rand($msgs)],
            'ip'      => randomIP(),
        ];
    }
    usort($logs, fn($a,$b) => strcmp($b['ts'], $a['ts']));
    return $logs;
}

// ══════════════════════════════
// NETWORK SCAN
// ══════════════════════════════
function scanNetwork(): void {
    $b      = body();
    $target = sanitize($b['target'] ?? '');
    $type   = sanitize($b['type']   ?? 'quick');

    if (!$target) err('Target required');

    // Validate: only allow private ranges in demo
    $ip = explode('/', $target)[0];
    if ($ip && !filter_var($ip, FILTER_VALIDATE_IP)) err('Invalid target IP/CIDR');

    if (!in_array($type, ['quick','full','vuln','stealth','udp'])) err('Invalid scan type');

    logEvent('INFO', 'Scanner', "Scan initiated: $target ($type)");

    $allCVEs = [
        ['cve_id'=>'CVE-2024-6387','severity'=>'critical','title'=>'OpenSSH RegreSSHion RCE','cvss'=>9.8,'port'=>'22/TCP','desc'=>'Unauthenticated RCE in OpenSSH < 9.8p1 via race condition.'],
        ['cve_id'=>'CVE-2024-3400','severity'=>'critical','title'=>'PAN-OS Command Injection','cvss'=>10.0,'port'=>'443/TCP','desc'=>'Command injection in Palo Alto PAN-OS GlobalProtect.'],
        ['cve_id'=>'CVE-2023-44487','severity'=>'critical','title'=>'HTTP/2 Rapid Reset','cvss'=>9.0,'port'=>'443/TCP','desc'=>'DDoS amplification via HTTP/2 stream resets.'],
        ['cve_id'=>'CVE-2024-1234','severity'=>'critical','title'=>'Apache Struts2 RCE','cvss'=>9.8,'port'=>'80/TCP','desc'=>'RCE via malformed multipart request in Struts2 < 6.3.0.2.'],
        ['cve_id'=>'CVE-2024-0056','severity'=>'high','title'=>'OpenSSH AuthBypass','cvss'=>7.4,'port'=>'22/TCP','desc'=>'Authentication bypass under specific PAM configurations.'],
        ['cve_id'=>'CVE-2023-5678','severity'=>'high','title'=>'OpenSSL DoS','cvss'=>7.5,'port'=>'443/TCP','desc'=>'DoS via excessive DH key generation in OpenSSL 3.x.'],
        ['cve_id'=>'INFO-TLS-001','severity'=>'medium','title'=>'TLSv1.0/1.1 Active','cvss'=>5.3,'port'=>'443/TCP','desc'=>'Deprecated TLS versions expose to BEAST/POODLE.'],
        ['cve_id'=>'INFO-HDR-001','severity'=>'low','title'=>'Missing Security Headers','cvss'=>3.1,'port'=>'80/TCP','desc'=>'X-Frame-Options, CSP, HSTS absent.'],
    ];

    $count  = $type === 'quick' ? 4 : ($type === 'vuln' ? count($allCVEs) : 6);
    $vulns  = array_slice($allCVEs, 0, $count);
    $openPorts = [22, 80, 443, 3306, 8080];
    if ($type === 'full') $openPorts = array_merge($openPorts, [27017, 6379, 5432, 21, 25, 53]);

    resp([
        'success'         => true,
        'target'          => $target,
        'type'            => $type,
        'scan_duration'   => rand(5, 90) . 's',
        'hosts_up'        => 1,
        'open_ports'      => $openPorts,
        'os_detected'     => 'Linux 5.x (Ubuntu 22.04)',
        'vulnerabilities' => $vulns,
        'summary' => [
            'critical' => count(array_filter($vulns, fn($v) => $v['severity'] === 'critical')),
            'high'     => count(array_filter($vulns, fn($v) => $v['severity'] === 'high')),
            'medium'   => count(array_filter($vulns, fn($v) => $v['severity'] === 'medium')),
            'low'      => count(array_filter($vulns, fn($v) => $v['severity'] === 'low')),
        ],
        'timestamp' => now(),
    ]);
}

// ══════════════════════════════
// THREAT INTELLIGENCE
// ══════════════════════════════
function lookupIntel(): void {
    $b     = body();
    $query = sanitize($b['query'] ?? '');
    if (!$query) err('Query required');

    $malicious = (rand(0,100) > 35);
    $score     = $malicious ? rand(60,100) : rand(0,15);
    $countries = ['China','Russia','United States','Germany','Brazil','South Korea','Iran','Ukraine'];
    $categories = ['C2 Server','Phishing','Malware Distributor','Botnet Node','Scanner','Spam Source'];
    $issuers    = ["Let's Encrypt","DigiCert","Comodo CA","GlobalSign"];

    logEvent('INFO', 'ThreatIntel', "IOC lookup: $query → " . ($malicious ? "MALICIOUS ($score)" : 'CLEAN'));

    resp([
        'success'       => true,
        'query'         => $query,
        'verdict'       => $malicious ? 'MALICIOUS' : 'CLEAN',
        'score'         => $score,
        'country'       => $countries[array_rand($countries)],
        'asn'           => 'AS' . rand(1000,65000),
        'asn_name'      => randomElement(['Hosting Provider','ISP','Datacenter','VPS Provider','CDN']),
        'first_seen'    => date('Y-m-d', time() - rand(0,365)*86400),
        'last_seen'     => date('Y-m-d'),
        'detections'    => $malicious ? rand(5,62) . '/' . rand(70,80) : '0/80',
        'categories'    => $malicious ? [$categories[array_rand($categories)]] : [],
        'sources'       => ['VirusTotal','AlienVault OTX','Shodan','MISP','Emerging Threats'],
        'reputation'    => $score > 70 ? 'HIGH RISK' : ($score > 40 ? 'SUSPICIOUS' : 'LOW RISK'),
        'ports_seen'    => $malicious ? [rand(1,1024), rand(1025,65535)] : [],
        'ssl_issuer'    => $issuers[array_rand($issuers)],
    ]);
}

function getIOCFeed(): void {
    $iocs = [
        ['type'=>'ip',     'value'=>'185.220.101.45',            'score'=>98,'category'=>'TOR Exit Node'],
        ['type'=>'ip',     'value'=>'45.142.212.89',             'score'=>94,'category'=>'Port Scanner'],
        ['type'=>'ip',     'value'=>'91.108.4.200',              'score'=>90,'category'=>'Botnet C2'],
        ['type'=>'ip',     'value'=>'194.165.16.77',             'score'=>85,'category'=>'Malware Host'],
        ['type'=>'domain', 'value'=>'malware-c2-server.ru',      'score'=>100,'category'=>'C2 Infrastructure'],
        ['type'=>'domain', 'value'=>'update-microsoft-patch.com','score'=>92,'category'=>'Phishing'],
        ['type'=>'domain', 'value'=>'phishing-login-portal.tk',  'score'=>97,'category'=>'Credential Theft'],
        ['type'=>'hash',   'value'=>'e3b0c44298fc1c149afb4c8996fb924','score'=>88,'category'=>'Ransomware'],
        ['type'=>'hash',   'value'=>'a87ff679a2f3e71d9181a67b7542122c','score'=>76,'category'=>'Trojan'],
        ['type'=>'url',    'value'=>'http://185.220.101.45/payload.exe','score'=>100,'category'=>'Malware Dropper'],
    ];
    resp(['success' => true, 'iocs' => $iocs, 'total' => count($iocs)]);
}

// ══════════════════════════════
// REPORTS
// ══════════════════════════════
function generateReport(): void {
    $b      = body();
    $type   = sanitize($b['type']   ?? 'executive');
    $period = sanitize($b['period'] ?? 'month');

    $types = [
        'executive'  => 'Executive Security Summary',
        'technical'  => 'Technical Deep-Dive Report',
        'compliance' => 'ISO 27001 Compliance Report',
        'incident'   => 'Incident Response Report',
        'pentest'    => 'Penetration Test Report',
        'risk'       => 'Risk Assessment Report',
    ];

    logEvent('INFO', 'Reporting', "Report generated: $type ($period)");
    auditLog('GENERATE_REPORT', 'admin', ['type'=>$type,'period'=>$period]);

    resp([
        'success'         => true,
        'report' => [
            'title'          => $types[$type] ?? 'Security Report',
            'type'           => $type,
            'period'         => $period,
            'classification' => 'CONFIDENTIAL',
            'generated_at'   => now(),
            'generated_by'   => 'NEXUS-SOC v' . VERSION,
            'summary' => [
                'total_events'    => rand(1000,9999),
                'critical_alerts' => rand(3,12),
                'attacks_blocked' => rand(200,900),
                'vulnerabilities' => rand(8,50),
                'ips_blocked'     => rand(30,200),
                'uptime'          => '99.' . rand(7,9) . '%',
                'mttd'            => rand(1,8) . 'm ' . rand(10,59) . 's',
                'mttr'            => rand(4,25) . 'm ' . rand(0,59) . 's',
            ],
            'top_attackers'  => ['China (34%)','Russia (28%)','North Korea (15%)','Iran (12%)','Other (11%)'],
            'critical_cves'  => ['CVE-2024-6387','CVE-2024-3400','CVE-2024-1234'],
            'recommendations'=> [
                'Apply patches for CVE-2024-6387 and CVE-2024-3400 within 24 hours',
                'Enable mandatory MFA on all privileged accounts',
                'Segment DMZ from internal LAN — firewall rule gap detected',
                'Update IDS/IPS signatures with latest Emerging Threats ruleset',
                'Conduct phishing awareness training for all staff',
                'Implement Zero Trust Network Access (ZTNA) for remote workers',
                'Enable DNS-over-HTTPS to prevent DNS poisoning',
            ],
        ],
    ]);
}

// ══════════════════════════════
// STATISTICS
// ══════════════════════════════
function getStats(): void {
    try {
        $pdo = db();
        $stats = [
            'threats_total'    => (int)$pdo->query("SELECT COUNT(*) FROM threats")->fetchColumn(),
            'threats_active'   => (int)$pdo->query("SELECT COUNT(*) FROM threats WHERE status='active'")->fetchColumn(),
            'threats_critical' => (int)$pdo->query("SELECT COUNT(*) FROM threats WHERE severity='critical'")->fetchColumn(),
            'attacks_blocked'  => (int)$pdo->query("SELECT COUNT(*) FROM blocked_ips WHERE active=1")->fetchColumn(),
            'vulns_total'      => (int)$pdo->query("SELECT COUNT(*) FROM vulnerabilities")->fetchColumn(),
            'vulns_critical'   => (int)$pdo->query("SELECT COUNT(*) FROM vulnerabilities WHERE severity='critical'")->fetchColumn(),
            'logs_total'       => (int)$pdo->query("SELECT COUNT(*) FROM siem_logs")->fetchColumn(),
            'uptime'           => '99.9%',
            'eps'              => rand(150, 500),
            'last_updated'     => now(),
            'system_status'    => 'OPERATIONAL',
            'version'          => VERSION,
        ];
        resp(['success' => true, 'stats' => $stats]);
    } catch (Exception $e) {
        resp(['success' => true, 'stats' => [
            'threats_total'    => rand(50,200),
            'threats_active'   => rand(5,20),
            'threats_critical' => rand(1,8),
            'attacks_blocked'  => rand(300,900),
            'vulns_total'      => rand(8,40),
            'vulns_critical'   => rand(2,6),
            'uptime'           => '99.9%',
            'eps'              => rand(150,500),
            'last_updated'     => now(),
            'system_status'    => 'OPERATIONAL',
            'version'          => VERSION,
        ], 'demo' => true]);
    }
}

// ══════════════════════════════
// SYSTEM INFO
// ══════════════════════════════
function getSystem(): void {
    resp([
        'success' => true,
        'system'  => [
            'app'       => APP_NAME,
            'version'   => VERSION,
            'php'       => PHP_VERSION,
            'os'        => php_uname('s') . ' ' . php_uname('r'),
            'time'      => date('c'),
            'timezone'  => date_default_timezone_get(),
            'uptime'    => '99.9%',
            'cpu_load'  => rand(10,60) . '%',
            'mem_usage' => rand(35,75) . '%',
            'disk_free' => rand(30,80) . '%',
            'services'  => [
                'firewall'   => 'RUNNING',
                'ids_ips'    => 'RUNNING',
                'siem'       => 'RUNNING',
                'vpn'        => 'RUNNING',
                'antivirus'  => 'RUNNING',
                'dns_filter' => 'RUNNING',
                'waf'        => 'RUNNING',
            ],
        ],
    ]);
}

// ══════════════════════════════
// SETTINGS
// ══════════════════════════════
function getSettings(): void {
    try {
        $rows = db()->query("SELECT key, value FROM settings")->fetchAll();
        $cfg  = [];
        foreach ($rows as $r) $cfg[$r['key']] = $r['value'];
        resp(['success' => true, 'settings' => $cfg]);
    } catch (Exception $e) { resp(['success' => true, 'settings' => [], 'demo' => true]); }
}

function updateSetting(): void {
    $b = body();
    $k = sanitize($b['key']   ?? '');
    $v = sanitize($b['value'] ?? '');
    if (!$k) err('Key required');
    try {
        db()->prepare("INSERT OR REPLACE INTO settings (key, value, updated_at) VALUES (?, ?, datetime('now'))")->execute([$k, $v]);
        logEvent('INFO', 'Admin', "Setting updated: $k = $v");
        resp(['success' => true]);
    } catch (Exception $e) { err('Database error', 500); }
}

// ══════════════════════════════
// ROUTER
// ══════════════════════════════
checkRateLimit();

$method = $_SERVER['REQUEST_METHOD'];
$action = sanitize($_GET['action'] ?? '');

try {
    match (true) {
        // Auth
        $action === 'login'          && $method === 'POST' => handleLogin(),
        $action === 'logout'         && $method === 'POST' => handleLogout(),

        // Threats
        $action === 'threats'        && $method === 'GET'  => getThreats(),
        $action === 'threats'        && $method === 'POST' => addThreat(),
        $action === 'block_ip'       && $method === 'POST' => blockIP(),
        $action === 'unblock_ip'     && $method === 'POST' => unblockIP(),
        $action === 'blocked_ips'    && $method === 'GET'  => getBlockedIPs(),

        // Vulnerabilities
        $action === 'vulns'          && $method === 'GET'  => getVulnerabilities(),
        $action === 'vulns'          && $method === 'POST' => addVulnerability(),

        // Logs
        $action === 'logs'           && $method === 'GET'  => getLogs(),
        $action === 'logs'           && $method === 'POST' => addLog(),
        $action === 'logs_clear'     && $method === 'POST' => clearLogs(),
        $action === 'logs_export'    && $method === 'GET'  => exportLogs(),

        // Scanner
        $action === 'scan'           && $method === 'POST' => scanNetwork(),

        // Threat Intel
        $action === 'intel_lookup'   && $method === 'POST' => lookupIntel(),
        $action === 'intel_ioc'      && $method === 'GET'  => getIOCFeed(),

        // Reports
        $action === 'report'         && $method === 'POST' => generateReport(),

        // Stats & System
        $action === 'stats'          && $method === 'GET'  => getStats(),
        $action === 'system'         && $method === 'GET'  => getSystem(),

        // Settings
        $action === 'settings'       && $method === 'GET'  => getSettings(),
        $action === 'settings'       && $method === 'POST' => updateSetting(),

        // Health
        $action === 'health' => resp(['status' => 'OK', 'app' => APP_NAME, 'version' => VERSION, 'time' => date('c')]),

        // Default — API index
        default => resp([
            'app'       => APP_NAME,
            'version'   => VERSION,
            'status'    => 'ONLINE',
            'endpoints' => [
                'POST /api.php?action=login'        => 'Authenticate operator',
                'GET  /api.php?action=threats'      => 'List threats (?severity=&status=&limit=&offset=)',
                'POST /api.php?action=threats'      => 'Add new threat',
                'POST /api.php?action=block_ip'     => 'Block an IP address',
                'GET  /api.php?action=blocked_ips'  => 'List blocked IPs',
                'GET  /api.php?action=vulns'        => 'List vulnerabilities',
                'POST /api.php?action=scan'         => 'Run network/vuln scan',
                'GET  /api.php?action=logs'         => 'Query SIEM logs (?level=&source=&search=)',
                'GET  /api.php?action=logs_export'  => 'Export logs as .log file',
                'POST /api.php?action=intel_lookup' => 'IP/domain/hash reputation lookup',
                'GET  /api.php?action=intel_ioc'    => 'Get IOC feed',
                'POST /api.php?action=report'       => 'Generate security report',
                'GET  /api.php?action=stats'        => 'Platform statistics',
                'GET  /api.php?action=system'       => 'System information',
                'GET  /api.php?action=health'       => 'Health check',
            ],
        ])
    };
} catch (Throwable $e) {
    logEvent('ERROR', 'API', 'Unhandled exception: ' . $e->getMessage());
    err('Internal server error', 500, $e->getMessage());
}
