/*
# Seed threat intel watchlist

1. Purpose
- Populates the `threat_intel` table with a starting IOC watchlist
  (malicious IPs, domains, hashes, user agents) used by the enrichment
  engine to flag entities that appear in security events.

2. Data
- 12 representative IOCs across ip/domain/hash/user_agent types.

3. Security
- No policy changes; table policies already exist.
*/

INSERT INTO threat_intel (ioc_value, ioc_type, severity, source, description, first_seen) VALUES
('45.155.205.233','ip','critical','Abuse.ch Feodo Tracker','Dridex/Emotet botnet C2 node observed in global campaigns','2025-11-02'),
('193.142.146.88','ip','high','AlienVault OTX','Brute-force origin targeting SSH and RDP services','2025-10-18'),
('103.97.3.77','ip','high','Internal Threat Feed','Repeated credential stuffing against VPN gateways','2025-09-27'),
('91.240.118.172','ip','medium','Abuse.ch SSL Blacklist','Scan-and-enumerate source, port probing across /8 ranges','2025-11-14'),
('185.220.101.45','ip','medium','Tor Exit Node List','Tor exit relay frequently seen in anomalous auth chains','2025-08-30'),
('cdn-metrics-sync.com','domain','critical','Internal Threat Feed','Domains fronting Cobalt Strike team servers via CDN fronting','2025-10-05'),
('update-service-check.net','domain','high','OpenPhish','Typosquat domain delivering fake browser-update payloads','2025-11-09'),
('telemetry-burst.io','domain','medium','AlienVault OTX','Exfiltration sinkhole collecting staged archive uploads','2025-09-12'),
('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855','hash','critical','MalwareBazaar','Mimikatz credential-dumper sample','2025-07-22'),
('d41d8cd98f00b204e9800998ecf8427e','hash','high','MalwareBazaar','Obfuscated PowerShell loader script','2025-10-30'),
('sqlmap/1.8','user_agent','medium','Internal WAF Rules','Automated SQL injection scanning tool','2025-06-15'),
('python-requests/2.31','user_agent','low','Internal WAF Rules','Scripted HTTP client, common in reconnaissance tooling','2025-06-15')
ON CONFLICT (ioc_value) DO NOTHING;
