# Wazuh Detection Rules Mapped to MITRE ATT&CK

> [!warning] Written for Wazuh 4.x, not yet checked against this homelab
> The homelab manager runs **Wazuh 5.0.0 (rc3)**. Its ruleset is the new engine format
> (JSON decoders/integrations under `/var/wazuh-manager/data/ruleset`). None of the 4.x
> built-in rule IDs below (5716, 5720, 5760, 5763, 60105-60228, 504) are in it, and the
> `/var/ossec/...` paths don't exist there. Treat this as an ATT&CK mapping plan. The
> rules have to be ported to 5.0 and tested against real alerts before anyone calls them
> deployable.

Detection rules for Ramiro's single-node Wazuh (Docker) homelab, written against the Wazuh 4.x ruleset.
Built-in rule IDs (100000-range reserved for custom) are from the current Wazuh 4.x ruleset.
Custom rules go in `/var/ossec/etc/rules/local_rules.xml` (IDs 100000–119999); each
custom rule carries a `<mitre>` block so mappings surface in the MITRE ATT&CK tab of
the dashboard. Technique IDs follow the current ATT&CK (v16+) enterprise matrix.

## Rules

| # | Rule name | Wazuh rule it maps to | ATT&CK technique | Rationale |
|---|-----------|----------------------|------------------|-----------|
| 1 | SSH brute force detected | Built-in `5716`/`5760` (sshd: authentication failed) with frequency rule `5720`/`5763` (Multiple authentication failures, T1110.001) | T1110.001 – Brute Force: Password Guessing | Correlates repeated sshd auth failures; the classic first alert on any exposed Linux host. |
| 2 | Windows logon failures / RDP brute force | Built-in `60105` (Windows Logon Failure, event 4625) wrapped in a frequency rule | T1110 – Brute Force | Catches RDP/SMB password guessing on Windows endpoints feeding the same SIEM. |
| 3 | Login from a never-before-seen account (valid accounts baseline) | Custom rule `100001` hanging off built-in `60106` (Windows Logon Success) with a per-user `if_matched_sid` baseline | T1078 – Valid Accounts | Anomalous but successful auth = likely compromised credential rather than broken password. |
| 4 | New local account created | Built-in `60109` (User account enabled or created, event 4720) | T1136.001 – Create Account: Local | Persistence via account creation is rare on managed endpoints; flag every one. |
| 5 | PowerShell spawned by an office or script parent | Custom rule `100003` on `4688` process creation (cmdline contains `powershell` + `-enc`/`-nop`) | T1059.001 – Command and Scripting Interpreter: PowerShell | Encoded/no-profile PowerShell from winword/excel parents is a top phishing payload pattern. |
| 6 | Bash/reverse shell from a web or DB process | Custom rule `100004` on Linux auditd/sysmon `4688`-equivalent (parent = httpd/nginx/mysqld, child = sh/bash) | T1059.004 – Command and Scripting Interpreter: Unix Shell | Shells descending from service accounts usually mean webshell or RCE, not admin work. |
| 7 | LSASS access by non-system process | Custom rule `100005` on Sysmon EID 10 (target `lsass.exe`, granted `ProcessAccess`) | T1003.001 – OS Credential Dumping: LSASS Memory | Credential dumping is the pivot step between initial access and lateral movement. |
| 8 | Scheduled task created | Built-in `60228` (A scheduled task was created, event 4698; ships mapped to T1053) | T1053.005 – Scheduled Task/Job | Tasks are the most common persistence mechanism in ATT&CK-informed intrusions. |
| 9 | Run-key persistence in registry | Custom rule `100007` on registry/syscheck for `HKLM/HKCU ...\Run` keys | T1547.001 – Boot or Logon Autostart: Registry Run Keys | Autostart persistence should be a rare, deliberate change. |
| 10 | Sudo escalation beyond allowlist | Custom rule `100008` on sudo log ("user NOT in sudoers" + `su`/`sudo` failures) | T1548.003 – Abuse Elevation Control: Sudo and Sudo Caching | Failed sudo attempts before success hint at privilege-escalation probing. |
| 11 | Windows audit log cleared | Built-in `60117` (Windows audit log was cleared, event 1102) | T1070.001 – Indicator Removal: Clear Windows Event Logs | Attackers wipe logs to cover tracks; always worth an alert on servers. |
| 12 | Defender/AV disabled or tampered with | Custom rule `100009` on Windows Defender event 5001/`real-time protection off` | T1562.001 – Impair Defenses: Disable or Modify Tools | Turning off the AV is often the first move after compromise. |
| 13 | Integrity change on critical files | Built-in `550` (syscheck: integrity checksum changed; ships mapped to T1565.001) | T1565.001 – Stored Data Manipulation | FIM on /etc/passwd, sudoers, web roots catches config tampering and webshell drops. |
| 14 | Archive utility used to stage data | Custom rule `100010` on Linux/Windows process creation (`tar`, `zip`, `7z`, `rar` with >N files) | T1560.001 – Collection: Archive Collected Data via Utility | Staging before exfil — noisy on workstations, sharp on servers. |
| 15 | Outbound C2 over HTTP/HTTPS from server subnet | Custom rule `100011` on firewall/proxy log or `rule.group: internet` + known-bad/unknown destination frequency | T1071.001 – Application Layer Protocol: Web Protocols | Beacons to unusual external hosts are the tell-tale of post-compromise C2. |
| 16 | Port scan / service discovery from internal host | Custom rule `100012` on firewall DROP burst (frequency: many distinct dst ports from one src in 60s) | T1046 – Network Service Discovery | Scanning precedes exploitation; catches internal reconnaissance early. |
| 17 | RDP logon from unusual source or after hours | Custom rule `100013` on event `4624` type 10 with geo/time deviation from baseline | T1021.001 – Remote Services: Remote Desktop Protocol | Valid RDP sessions from odd hours/sources = likely stolen credential. |
| 18 | SMB lateral movement burst | Custom rule `100014` on event `5140`/`4624` type 3 (admin share access) frequency per host | T1021.002 – Remote Services: SMB/Windows Admin Shares | Rapid SMB connections across many hosts trace worm-like lateral movement. |
| 19 | Obfuscated/encoded command line detected | Custom rule `100015` on `4688` where cmdline matches base64 blob or caret/quote obfuscation patterns | T1027 – Obfuscated Files or Information | Encoding is the cheapest evasion; one regex catches a lot of malware families. |
| 20 | Agent offline / disconnection | Built-in `504` (Wazuh agent disconnected; ships mapped to T1562.001) | T1562.001 – Impair Defenses: Disable or Modify Tools | A silent agent may mean down host *or* killed agent — treat as triage trigger. |

## Deployment notes

- Custom rules (IDs 100001–100015) live in `/var/ossec/etc/rules/local_rules.xml` on the
  manager container; reload with `/var/ossec/bin/wazuh-control restart`.
- Every custom rule should carry a `<mitre><id>Txxxx</id><id>Txxxx.001</id></mitre>` block
  so findings land in the dashboard's MITRE ATT&CK tab and can feed AI triage in the
  `ai-soc` repo.
- Rules 1, 2, 13 and 20 fire out of the box; the rest need the matching log source
  (Windows eventchannel via Wazuh agent, auditd, Sysmon, or firewall logs) enabled first.
- Tune frequency/timeframe values after two weeks of production alerts; the ai-soc
  triager should treat level 3–7 alerts as its working queue.
