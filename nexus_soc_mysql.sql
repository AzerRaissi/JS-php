-- ═══════════════════════════════════════════════════════════════
-- NEXUS-SOC // SECURITY OPERATIONS CENTER
-- Base de Données MySQL — Compatible XAMPP / phpMyAdmin
-- Version: 4.2.0
-- ═══════════════════════════════════════════════════════════════
-- UTILISATION:
--   1. Ouvre phpMyAdmin → http://localhost/phpmyadmin
--   2. Clique sur "Nouvelle base de données" → nexus_soc → Créer
--   3. Clique sur "Importer" → sélectionne ce fichier → Exécuter
-- ═══════════════════════════════════════════════════════════════

CREATE DATABASE IF NOT EXISTS nexus_soc
    CHARACTER SET utf8mb4
    COLLATE utf8mb4_unicode_ci;

USE nexus_soc;

-- ══════════════════════════════════════════════
-- TABLE: users
-- ══════════════════════════════════════════════
CREATE TABLE IF NOT EXISTS users (
    id          INT             AUTO_INCREMENT PRIMARY KEY,
    username    VARCHAR(50)     NOT NULL UNIQUE,
    password    VARCHAR(255)    NOT NULL,
    role        ENUM('ADMINISTRATOR','SOC_ANALYST','CISO','THREAT_HUNTER') NOT NULL,
    clearance   TINYINT         NOT NULL DEFAULT 1,
    email       VARCHAR(100),
    full_name   VARCHAR(100),
    active      TINYINT(1)      NOT NULL DEFAULT 1,
    last_login  DATETIME,
    created_at  DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at  DATETIME        ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ══════════════════════════════════════════════
-- TABLE: sessions
-- ══════════════════════════════════════════════
CREATE TABLE IF NOT EXISTS sessions (
    token       VARCHAR(64)     PRIMARY KEY,
    user_id     INT             NOT NULL,
    username    VARCHAR(50)     NOT NULL,
    role        VARCHAR(50),
    ip          VARCHAR(45),
    user_agent  TEXT,
    created_at  DATETIME        NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at  DATETIME        NOT NULL,
    active      TINYINT(1)      NOT NULL DEFAULT 1,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ══════════════════════════════════════════════
-- TABLE: threats
-- ══════════════════════════════════════════════
CREATE TABLE IF NOT EXISTS threats (
    id           VARCHAR(32)    PRIMARY KEY,
    severity     ENUM('critical','high','medium','low') NOT NULL,
    type         VARCHAR(100)   NOT NULL,
    src_ip       VARCHAR(45)    NOT NULL,
    dest_ip      VARCHAR(45),
    protocol     VARCHAR(20),
    port         SMALLINT UNSIGNED,
    country      CHAR(2),
    country_name VARCHAR(60),
    status       ENUM('active','blocked','investigating','resolved') NOT NULL DEFAULT 'active',
    score        TINYINT UNSIGNED NOT NULL DEFAULT 50,
    assigned_to  VARCHAR(50),
    notes        TEXT,
    created_at   DATETIME       NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at   DATETIME       ON UPDATE CURRENT_TIMESTAMP,
    resolved_at  DATETIME,
    FOREIGN KEY (assigned_to) REFERENCES users(username) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ══════════════════════════════════════════════
-- TABLE: blocked_ips
-- ══════════════════════════════════════════════
CREATE TABLE IF NOT EXISTS blocked_ips (
    id           INT            AUTO_INCREMENT PRIMARY KEY,
    ip           VARCHAR(45)    NOT NULL UNIQUE,
    reason       TEXT,
    blocked_by   VARCHAR(50),
    threat_type  VARCHAR(100),
    score        TINYINT UNSIGNED NOT NULL DEFAULT 0,
    active       TINYINT(1)     NOT NULL DEFAULT 1,
    auto_block   TINYINT(1)     NOT NULL DEFAULT 0,
    created_at   DATETIME       NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at   DATETIME,
    unblocked_at DATETIME,
    unblocked_by VARCHAR(50),
    FOREIGN KEY (blocked_by) REFERENCES users(username) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ══════════════════════════════════════════════
-- TABLE: vulnerabilities
-- ══════════════════════════════════════════════
CREATE TABLE IF NOT EXISTS vulnerabilities (
    id            VARCHAR(32)   PRIMARY KEY,
    cve_id        VARCHAR(30),
    severity      ENUM('critical','high','medium','low','info') NOT NULL,
    title         VARCHAR(200)  NOT NULL,
    description   TEXT,
    target_ip     VARCHAR(45),
    port          VARCHAR(20),
    service       VARCHAR(100),
    cvss          DECIMAL(3,1),
    status        ENUM('open','patched','accepted','mitigated','false_positive') NOT NULL DEFAULT 'open',
    exploitable   TINYINT(1)    NOT NULL DEFAULT 0,
    patch_url     VARCHAR(500),
    assigned_to   VARCHAR(50),
    discovered_at DATETIME      NOT NULL DEFAULT CURRENT_TIMESTAMP,
    patched_at    DATETIME,
    FOREIGN KEY (assigned_to) REFERENCES users(username) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ══════════════════════════════════════════════
-- TABLE: packets
-- ══════════════════════════════════════════════
CREATE TABLE IF NOT EXISTS packets (
    id          INT            AUTO_INCREMENT PRIMARY KEY,
    src_ip      VARCHAR(45),
    dst_ip      VARCHAR(45),
    src_port    SMALLINT UNSIGNED,
    dst_port    SMALLINT UNSIGNED,
    protocol    VARCHAR(10),
    length      SMALLINT UNSIGNED,
    flags       VARCHAR(20),
    info        VARCHAR(255),
    payload     TEXT,
    suspicious  TINYINT(1)     NOT NULL DEFAULT 0,
    captured_at DATETIME       NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_proto     (protocol),
    INDEX idx_suspicious (suspicious),
    INDEX idx_captured  (captured_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ══════════════════════════════════════════════
-- TABLE: siem_logs
-- ══════════════════════════════════════════════
CREATE TABLE IF NOT EXISTS siem_logs (
    id          INT            AUTO_INCREMENT PRIMARY KEY,
    level       ENUM('CRITICAL','ERROR','WARN','INFO','DEBUG') NOT NULL,
    source      VARCHAR(50)    NOT NULL,
    message     TEXT           NOT NULL,
    ip          VARCHAR(45),
    user        VARCHAR(50),
    context     JSON,
    logged_at   DATETIME       NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_level     (level),
    INDEX idx_source    (source),
    INDEX idx_logged_at (logged_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ══════════════════════════════════════════════
-- TABLE: intel_ioc
-- ══════════════════════════════════════════════
CREATE TABLE IF NOT EXISTS intel_ioc (
    id           INT            AUTO_INCREMENT PRIMARY KEY,
    type         ENUM('ip','domain','hash','url','email') NOT NULL,
    value        VARCHAR(512)   NOT NULL UNIQUE,
    score        TINYINT UNSIGNED NOT NULL DEFAULT 0,
    category     VARCHAR(50),
    source       VARCHAR(100),
    threat_actor VARCHAR(100),
    country      CHAR(2),
    tags         JSON,
    active       TINYINT(1)     NOT NULL DEFAULT 1,
    added_at     DATETIME       NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at   DATETIME,
    INDEX idx_type   (type),
    INDEX idx_score  (score),
    INDEX idx_active (active)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ══════════════════════════════════════════════
-- TABLE: reports
-- ══════════════════════════════════════════════
CREATE TABLE IF NOT EXISTS reports (
    id           INT            AUTO_INCREMENT PRIMARY KEY,
    type         VARCHAR(50)    NOT NULL,
    title        VARCHAR(200)   NOT NULL,
    period       VARCHAR(50),
    content      LONGTEXT,
    generated_by VARCHAR(50),
    generated_at DATETIME       NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (generated_by) REFERENCES users(username) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ══════════════════════════════════════════════
-- TABLE: network_assets
-- ══════════════════════════════════════════════
CREATE TABLE IF NOT EXISTS network_assets (
    id          INT            AUTO_INCREMENT PRIMARY KEY,
    ip          VARCHAR(45)    NOT NULL UNIQUE,
    hostname    VARCHAR(100),
    mac         VARCHAR(17),
    type        ENUM('server','workstation','router','firewall','switch','iot','unknown') DEFAULT 'unknown',
    os          VARCHAR(100),
    services    JSON,
    criticality ENUM('critical','high','medium','low') NOT NULL DEFAULT 'medium',
    location    VARCHAR(100),
    owner       VARCHAR(100),
    active      TINYINT(1)     NOT NULL DEFAULT 1,
    first_seen  DATETIME       NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_seen   DATETIME       NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ══════════════════════════════════════════════
-- TABLE: audit_trail
-- ══════════════════════════════════════════════
CREATE TABLE IF NOT EXISTS audit_trail (
    id          INT            AUTO_INCREMENT PRIMARY KEY,
    action      VARCHAR(100)   NOT NULL,
    username    VARCHAR(50)    NOT NULL,
    ip          VARCHAR(45),
    target      VARCHAR(200),
    details     JSON,
    result      ENUM('success','failure','error') NOT NULL DEFAULT 'success',
    created_at  DATETIME       NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_username   (username),
    INDEX idx_created_at (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ══════════════════════════════════════════════
-- TABLE: alerts
-- ══════════════════════════════════════════════
CREATE TABLE IF NOT EXISTS alerts (
    id          INT            AUTO_INCREMENT PRIMARY KEY,
    type        VARCHAR(50)    NOT NULL,
    severity    ENUM('critical','high','medium','low') NOT NULL,
    title       VARCHAR(200)   NOT NULL,
    message     TEXT,
    source      VARCHAR(50),
    threat_id   VARCHAR(32),
    `read`      TINYINT(1)     NOT NULL DEFAULT 0,
    dismissed   TINYINT(1)     NOT NULL DEFAULT 0,
    created_at  DATETIME       NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_read     (`read`, dismissed),
    INDEX idx_severity (severity),
    FOREIGN KEY (threat_id) REFERENCES threats(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ══════════════════════════════════════════════
-- TABLE: settings
-- ══════════════════════════════════════════════
CREATE TABLE IF NOT EXISTS settings (
    `key`       VARCHAR(100)   PRIMARY KEY,
    value       TEXT,
    description TEXT,
    category    VARCHAR(50)    NOT NULL DEFAULT 'general',
    updated_by  VARCHAR(50),
    updated_at  DATETIME       NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

-- ══════════════════════════════════════════════
-- INDEX supplémentaires
-- ══════════════════════════════════════════════
CREATE INDEX idx_threats_sev      ON threats(severity);
CREATE INDEX idx_threats_status   ON threats(status);
CREATE INDEX idx_threats_created  ON threats(created_at);
CREATE INDEX idx_threats_src_ip   ON threats(src_ip);
CREATE INDEX idx_blocked_active   ON blocked_ips(active);
CREATE INDEX idx_vulns_sev        ON vulnerabilities(severity);
CREATE INDEX idx_vulns_status     ON vulnerabilities(status);
CREATE INDEX idx_vulns_cvss       ON vulnerabilities(cvss);
CREATE INDEX idx_sessions_active  ON sessions(active, expires_at);

-- ══════════════════════════════════════════════
-- VUES
-- ══════════════════════════════════════════════

CREATE OR REPLACE VIEW v_dashboard_stats AS
SELECT
    (SELECT COUNT(*) FROM threats WHERE status = 'active')                            AS threats_active,
    (SELECT COUNT(*) FROM threats WHERE severity = 'critical')                        AS threats_critical,
    (SELECT COUNT(*) FROM blocked_ips WHERE active = 1)                               AS ips_blocked,
    (SELECT COUNT(*) FROM vulnerabilities WHERE status = 'open')                      AS vulns_open,
    (SELECT COUNT(*) FROM vulnerabilities WHERE severity = 'critical' AND status = 'open') AS vulns_critical,
    (SELECT COUNT(*) FROM intel_ioc WHERE active = 1)                                 AS ioc_total,
    (SELECT COUNT(*) FROM siem_logs WHERE level = 'CRITICAL' AND logged_at > NOW() - INTERVAL 24 HOUR) AS critical_logs_24h,
    (SELECT COUNT(*) FROM alerts WHERE `read` = 0 AND dismissed = 0)                  AS unread_alerts;

CREATE OR REPLACE VIEW v_top_attack_sources AS
SELECT src_ip, country, country_name, COUNT(*) AS attack_count, MAX(score) AS max_score
FROM threats
GROUP BY src_ip, country, country_name
ORDER BY attack_count DESC
LIMIT 10;

CREATE OR REPLACE VIEW v_active_critical_threats AS
SELECT id, type, src_ip, country_name, score, created_at
FROM threats
WHERE status = 'active' AND severity = 'critical'
ORDER BY score DESC, created_at DESC;

-- ══════════════════════════════════════════════
-- TRIGGERS
-- ══════════════════════════════════════════════

DELIMITER $$

-- Alerte automatique pour chaque menace critique
CREATE TRIGGER trg_critical_threat_alert
AFTER INSERT ON threats
FOR EACH ROW
BEGIN
    IF NEW.severity = 'critical' THEN
        INSERT INTO alerts (type, severity, title, message, source, threat_id)
        VALUES (
            'threat',
            'critical',
            CONCAT('Menace Critique: ', NEW.type),
            CONCAT('Source: ', NEW.src_ip, ' → ', COALESCE(NEW.dest_ip, 'Unknown'), ' | Score: ', NEW.score),
            'IDS/IPS',
            NEW.id
        );
    END IF;
END$$

-- Log automatique quand une IP est bloquée
CREATE TRIGGER trg_log_block_ip
AFTER INSERT ON blocked_ips
FOR EACH ROW
BEGIN
    INSERT INTO siem_logs (level, source, message, ip)
    VALUES ('INFO', 'Firewall', CONCAT('IP bloquée: ', NEW.ip, ' — ', COALESCE(NEW.reason, 'Raison non spécifiée')), NEW.ip);
END$$

-- Log quand une vulnérabilité est patchée
CREATE TRIGGER trg_log_vuln_patched
AFTER UPDATE ON vulnerabilities
FOR EACH ROW
BEGIN
    IF OLD.status != 'patched' AND NEW.status = 'patched' THEN
        INSERT INTO siem_logs (level, source, message, ip)
        VALUES ('INFO', 'Scanner', CONCAT('Vulnérabilité corrigée: ', NEW.cve_id, ' — ', NEW.title), NEW.target_ip);
    END IF;
END$$

DELIMITER ;

-- ══════════════════════════════════════════════
-- DONNÉES INITIALES (SEED DATA)
-- ══════════════════════════════════════════════

-- ── Utilisateurs ──────────────────────────────
INSERT IGNORE INTO users (username, password, role, clearance, email, full_name) VALUES
('admin',   'nexus2024',  'ADMINISTRATOR', 5, 'admin@nexus-soc.local',   'System Administrator'),
('analyst', 'analyst123', 'SOC_ANALYST',   3, 'analyst@nexus-soc.local', 'SOC Analyst L1'),
('ciso',    'ciso2024',   'CISO',           5, 'ciso@nexus-soc.local',    'Chief Information Security Officer'),
('hunter',  'hunt3r!',    'THREAT_HUNTER',  4, 'hunter@nexus-soc.local',  'Threat Hunter Specialist');

-- ── Menaces ───────────────────────────────────
INSERT IGNORE INTO threats (id, severity, type, src_ip, dest_ip, protocol, port, country, country_name, status, score) VALUES
('T001', 'critical', 'Ransomware',             '185.220.101.45', '10.0.1.10', 'TCP',   445,  'RU', 'Russia',        'active',        97),
('T002', 'critical', 'SQL Injection',           '45.142.212.89',  '10.0.2.5',  'HTTP',  80,   'CN', 'China',         'active',        93),
('T003', 'critical', 'Remote Code Execution',   '91.108.56.130',  '10.0.1.20', 'HTTPS', 443,  'IR', 'Iran',          'investigating', 91),
('T004', 'critical', 'Zero-Day Exploit',        '5.188.86.172',   '10.0.3.1',  'TCP',   22,   'KR', 'South Korea',   'active',        89),
('T005', 'high',     'DDoS Flood',              '103.75.190.22',  '10.0.0.1',  'UDP',   53,   'CN', 'China',         'blocked',       82),
('T006', 'high',     'Brute Force Attack',      '194.165.16.72',  '10.0.1.5',  'SSH',   22,   'RU', 'Russia',        'blocked',       78),
('T007', 'high',     'Spear Phishing',          '23.95.218.91',   '10.0.1.15', 'SMTP',  25,   'NG', 'Nigeria',       'active',        74),
('T008', 'high',     'MITM Attack',             '77.247.110.55',  '10.0.2.10', 'TCP',   8080, 'UA', 'Ukraine',       'investigating', 71),
('T009', 'medium',   'Port Scan',               '162.158.92.15',  '10.0.0.1',  'TCP',   0,    'US', 'United States', 'active',        55),
('T010', 'medium',   'Cross-Site Scripting',    '104.21.45.67',   '10.0.2.5',  'HTTP',  80,   'BR', 'Brazil',        'resolved',      48),
('T011', 'medium',   'DNS Poisoning',           '8.248.153.254',  '10.0.0.2',  'UDP',   53,   'IN', 'India',         'active',        52),
('T012', 'medium',   'Credential Stuffing',     '192.241.206.70', '10.0.1.5',  'HTTPS', 443,  'TR', 'Turkey',        'blocked',       60),
('T013', 'low',      'ARP Spoofing',            '10.0.1.99',      '10.0.1.1',  'ARP',   0,    'US', 'United States', 'resolved',      22),
('T014', 'low',      'Buffer Overflow Attempt', '62.210.180.229', '10.0.3.5',  'TCP',   3306, 'FR', 'France',        'blocked',       30),
('T015', 'critical', 'Malware Dropper',         '185.234.218.23', '10.0.1.50', 'HTTP',  80,   'RO', 'Romania',       'active',        95);

-- ── IPs Bloquées ──────────────────────────────
INSERT IGNORE INTO blocked_ips (ip, reason, blocked_by, threat_type, score) VALUES
('185.220.101.45', 'Ransomware C2 server',              'admin',   'Ransomware',         97),
('45.142.212.89',  'Repeated SQL injection attempts',   'admin',   'SQL Injection',       93),
('103.75.190.22',  'DDoS flood source',                 'analyst', 'DDoS Flood',          82),
('194.165.16.72',  'SSH brute force — 847 attempts',    'admin',   'Brute Force Attack',  78),
('192.241.206.70', 'Credential stuffing campaign',      'hunter',  'Credential Stuffing', 60),
('62.210.180.229', 'Port scan + exploit attempt',       'analyst', 'Port Scan',           45);

-- ── Vulnérabilités ────────────────────────────
INSERT IGNORE INTO vulnerabilities (id, cve_id, severity, title, description, target_ip, port, service, cvss, status, exploitable) VALUES
('V001', 'CVE-2024-6387', 'critical', 'OpenSSH RegreSSHion RCE',
 'Unauthenticated Remote Code Execution in OpenSSH server < 9.8p1. Race condition in signal handler.',
 '10.0.1.10', '22/TCP', 'OpenSSH 8.4', 9.8, 'open', 1),
('V002', 'CVE-2024-3400', 'critical', 'PAN-OS Command Injection',
 'Command injection in Palo Alto PAN-OS GlobalProtect. CVSS 10.0.',
 '10.0.0.1', '443/TCP', 'PAN-OS', 10.0, 'open', 1),
('V003', 'CVE-2023-44487', 'critical', 'HTTP/2 Rapid Reset DDoS',
 'DDoS amplification via HTTP/2 rapid stream resets.',
 '10.0.2.5', '443/TCP', 'nginx/1.18.0', 9.0, 'patched', 1),
('V004', 'CVE-2024-1234', 'critical', 'Apache Struts2 RCE',
 'RCE via malformed multipart request in Apache Struts2 < 6.3.0.2.',
 '10.0.2.5', '80/TCP', 'Apache/2.4.51', 9.8, 'open', 1),
('V005', 'CVE-2024-0056', 'high', 'OpenSSH Authentication Bypass',
 'Authentication bypass in OpenSSH < 9.6 under specific PAM configurations.',
 '10.0.1.10', '22/TCP', 'OpenSSH 8.4', 7.4, 'open', 0),
('V006', 'CVE-2023-5678', 'high', 'OpenSSL Denial of Service',
 'DoS via excessive DH key generation in OpenSSL 3.x.',
 '10.0.2.5', '443/TCP', 'OpenSSL 3.0.2', 7.5, 'open', 0),
('V007', 'CVE-2024-2741', 'high', 'MySQL Privilege Escalation',
 'Local privilege escalation in MySQL 8.0 < 8.0.37 via UDF injection.',
 '10.0.3.5', '3306/TCP', 'MySQL 5.7.36', 7.1, 'open', 0),
('V008', 'INFO-TLS-001', 'medium', 'TLSv1.0/1.1 Enabled',
 'Deprecated TLS versions. Vulnerable to BEAST and POODLE attacks.',
 '10.0.2.5', '443/TCP', 'nginx/1.18.0', 5.3, 'open', 0),
('V009', 'INFO-HDR-001', 'low', 'Missing Security Headers',
 'X-Frame-Options, CSP, HSTS headers absent.',
 '10.0.2.5', '80/TCP', 'Apache/2.4.51', 3.1, 'open', 0),
('V010', 'INFO-BNR-001', 'low', 'Service Banner Exposure',
 'SSH, FTP, SMTP banners reveal version information.',
 '10.0.1.10', 'Various', 'Multiple', 2.5, 'open', 0);

-- ── Logs SIEM ─────────────────────────────────
INSERT INTO siem_logs (level, source, message, ip) VALUES
('CRITICAL', 'IDS/IPS',  'Ransomware behavior detected — file encryption started on 10.0.1.50',    '185.234.218.23'),
('CRITICAL', 'Firewall', 'Intrusion detected on critical server 10.0.1.10 via CVE-2024-6387',      '185.220.101.45'),
('ERROR',    'Auth',     'Multiple auth failures: admin@10.0.1.5 — 47 attempts in 2 minutes',       '194.165.16.72'),
('ERROR',    'WAF',      'SQL injection pattern detected — request blocked (rule #4412)',            '45.142.212.89'),
('ERROR',    'VPN',      'SSL certificate validation failed on VPN gateway',                         '10.0.0.1'),
('WARN',     'Firewall', 'Port scan detected from 162.158.92.15 — 1,247 ports probed',              '162.158.92.15'),
('WARN',     'Auth',     'Unusual login time: analyst logged in at 03:17 UTC from unknown location', '203.0.113.5'),
('WARN',     'DNS',      'Query for known malicious domain blocked: malware-c2.xyz',                 '10.0.1.55'),
('WARN',     'Firewall', 'Bandwidth spike detected: 940 Mbps — possible DDoS in progress',          '103.75.190.22'),
('INFO',     'IDS/IPS',  'IDS signatures updated to v2024.11 — 15,420 rules active',                '127.0.0.1'),
('INFO',     'Backup',   'Daily backup completed successfully — 4.7GB archived',                    '10.0.0.5'),
('INFO',     'VPN',      'VPN tunnel established: analyst@203.0.113.5',                             '203.0.113.5'),
('INFO',     'SIEM',     'Threat intel feed synced: 1,847 new IOCs imported',                       '127.0.0.1'),
('INFO',     'Network',  'New device joined network: 10.0.1.45 — MAC unknown',                     '10.0.1.45'),
('DEBUG',    'SIEM',     'Rule evaluation completed — 0.3ms avg latency',                           '127.0.0.1'),
('DEBUG',    'Auth',     'Session token rotated for uid:1042',                                       '127.0.0.1');

-- ── IOC ───────────────────────────────────────
INSERT IGNORE INTO intel_ioc (type, value, score, category, source, threat_actor, country) VALUES
('ip',     '185.220.101.45',                95, 'ransomware', 'VirusTotal', 'Lazarus Group', 'RU'),
('ip',     '45.142.212.89',                 88, 'scanner',    'Shodan',     'APT28',         'CN'),
('ip',     '91.108.56.130',                 92, 'c2',         'MISP',       'APT41',         'IR'),
('ip',     '194.165.16.72',                 79, 'bruteforce', 'AlienVault', 'Unknown',       'RU'),
('domain', 'malware-c2-server.xyz',         97, 'c2',         'MISP',       'Carbanak',      'UA'),
('domain', 'phishing-nexus-bank.com',       91, 'phishing',   'VirusTotal', 'Unknown',       'NG'),
('domain', 'ransomware-payment.onion',      99, 'ransomware', 'FBI IC3',    'REvil',         'RU'),
('hash',   'd41d8cd98f00b204e9800998ecf8427e', 85, 'malware', 'VirusTotal', 'Unknown',       'CN'),
('hash',   '5d41402abc4b2a76b9719d911017c592', 78, 'trojan',  'VirusTotal', 'APT28',         'RU'),
('url',    'http://185.220.101.45/payload.exe', 96, 'dropper','URLhaus',    'Lazarus Group', 'RU'),
('email',  'phishing@secure-nexus-alert.com', 88, 'phishing', 'PhishTank',  'Unknown',       'NG'),
('ip',     '5.188.86.172',                  83, 'exploit',    'Shodan',     'Unknown',       'KR'),
('domain', 'exploit-kit-landing.net',       90, 'exploit',    'MISP',       'RIG-EK',        'RO'),
('ip',     '103.75.190.22',                 86, 'ddos',       'AlienVault', 'Unknown',       'CN'),
('hash',   'aab3238922bcc25a6f606eb525ffdc56', 72, 'adware',  'VirusTotal', 'Unknown',       'IN');

-- ── Actifs réseau ─────────────────────────────
INSERT IGNORE INTO network_assets (ip, hostname, type, os, services, criticality, location, owner) VALUES
('10.0.0.1',  'fw-main',       'firewall',    'FortiOS 7.4',         '["firewall","vpn"]',          'critical', 'DMZ',      'Network Team'),
('10.0.0.2',  'dns-primary',   'server',      'Ubuntu 22.04',        '["dns","bind9"]',             'high',     'DMZ',      'Network Team'),
('10.0.1.5',  'auth-server',   'server',      'Windows Server 2022', '["ldap","kerberos","rdp"]',   'critical', 'Internal', 'IT Team'),
('10.0.1.10', 'web-prod-01',   'server',      'Ubuntu 22.04',        '["ssh","http","https"]',      'critical', 'DMZ',      'Dev Team'),
('10.0.1.20', 'app-server-01', 'server',      'Ubuntu 20.04',        '["ssh","https","8080"]',      'high',     'Internal', 'Dev Team'),
('10.0.1.50', 'file-server',   'server',      'Windows Server 2019', '["smb","ftp","rdp"]',         'critical', 'Internal', 'IT Team'),
('10.0.2.5',  'nginx-proxy',   'server',      'Debian 11',           '["http","https"]',            'high',     'DMZ',      'Network Team'),
('10.0.3.1',  'db-primary',    'server',      'Ubuntu 22.04',        '["mysql","ssh"]',             'critical', 'Internal', 'DB Team'),
('10.0.3.5',  'db-replica',    'server',      'Ubuntu 22.04',        '["mysql","ssh"]',             'high',     'Internal', 'DB Team'),
('10.0.0.5',  'backup-server', 'server',      'Ubuntu 22.04',        '["ssh","rsync","sftp"]',      'high',     'Internal', 'IT Team');

-- ── Alertes ───────────────────────────────────
INSERT INTO alerts (type, severity, title, message, source, threat_id) VALUES
('threat', 'critical', 'Ransomware Détecté!',
 'Comportement de ransomware détecté sur 10.0.1.50 — chiffrement de fichiers en cours.',
 'IDS/IPS', 'T015'),
('vuln',   'critical', 'Nouvelle CVE Critique',
 'CVE-2024-3400 détectée sur le pare-feu principal 10.0.0.1. Score CVSS: 10.0.',
 'Scanner', NULL),
('intel',  'high',     'Nouveau IOC Synchronisé',
 '1,847 nouveaux indicateurs de compromission importés depuis MISP.',
 'Threat Intel', NULL),
('system', 'medium',   'Certificat SSL Expire',
 'Le certificat SSL du serveur VPN expire dans 15 jours.',
 'System', NULL);

-- ── Settings ──────────────────────────────────
INSERT IGNORE INTO settings (`key`, value, description, category, updated_by) VALUES
('real_time_alerts',      'true',      'Alertes en temps réel',                   'notifications', 'admin'),
('email_notifications',   'true',      'Notifications email',                      'notifications', 'admin'),
('slack_webhook',         'false',     'Intégration Slack',                        'notifications', 'admin'),
('alarm_sound',           'false',     'Son alarme alertes critiques',             'notifications', 'admin'),
('critical_threshold',    '7',         'Score minimum alerte critique',            'notifications', 'admin'),
('log_retention_days',    '90',        'Conservation des logs (jours)',            'retention',     'admin'),
('alert_retention_days',  '30',        'Conservation des alertes (jours)',         'retention',     'admin'),
('auto_purge',            'true',      'Purge automatique anciens logs',           'retention',     'admin'),
('log_compression',       'true',      'Compression logs archivés',               'retention',     'admin'),
('encrypted_storage',     'true',      'Chiffrement stockage données',            'retention',     'admin'),
('splunk_siem',           'true',      'Intégration Splunk SIEM',                 'integrations',  'admin'),
('virustotal_api',        'false',     'API VirusTotal',                           'integrations',  'admin'),
('shodan_api',            'false',     'API Shodan',                               'integrations',  'admin'),
('active_directory',      'true',      'Synchronisation Active Directory',        'integrations',  'admin'),
('thehive_soar',          'false',     'Intégration TheHive SOAR',                'integrations',  'admin'),
('misp_sharing',          'false',     'Partage MISP',                             'integrations',  'admin'),
('force_2fa',             'true',      'Authentification 2FA obligatoire',        'security',      'admin'),
('session_timeout_min',   '30',        'Durée session (minutes)',                  'security',      'admin'),
('audit_trail',           'true',      'Traçabilité complète',                     'security',      'admin'),
('ip_whitelist',          'true',      'Liste blanche IPs',                        'security',      'admin'),
('bruteforce_protection', 'true',      'Protection brute-force',                   'security',      'admin'),
('app_name',              'NEXUS-SOC', 'Nom application',                          'general',       'admin'),
('app_version',           '4.2.0',     'Version application',                      'general',       'admin'),
('timezone',              'UTC',        'Fuseau horaire système',                  'general',       'admin'),
('max_login_attempts',    '5',          'Max tentatives de connexion',             'security',      'admin'),
('db_host',               'localhost',  'Hôte MySQL',                              'database',      'admin'),
('db_name',               'nexus_soc',  'Nom base de données',                     'database',      'admin');

-- ═══════════════════════════════════════════════════════════════
-- FIN — Base de données NEXUS-SOC prête !
-- Connexion: host=localhost | db=nexus_soc | user=root | pass=
-- ═══════════════════════════════════════════════════════════════
