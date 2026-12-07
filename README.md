# CyberDefenders DFIR & SOC Lab Write-Ups

Hands-on incident response, memory forensics, malware triage, and network traffic analysis write-ups from **CyberDefenders** blue-team labs.

## Completed Investigations

| Lab Name | Category | Tools Used | Key Findings & Write-Up |
| :--- | :--- | :--- | :--- |
| **Lockdown** | Endpoint / Incident Response | Splunk, Sysmon, Event Logs | [View Write-Up](./lockdown/README.md) — Privilege escalation, persistence, and lateral movement triage |
| **XLMRat** | Malware & Memory Forensics | Volatility 3, Wireshark | [View Write-Up](./xlmrat/README.md) — Process injection, C2 extraction, and payload analysis |
| **Web Investigation** | Network Forensics | Wireshark, GeoIP | [View Write-Up](./web-investigation/README.md) — `sqlmap` SQLi on `search.php`, credential dump, and `NVri2vhp.php` upload |

## Core Skills Demonstrated
* **Network Forensics:** PCAP triage, HTTP stream reconstruction, SQL injection & web shell detection (`Wireshark`)
* **Memory & Endpoint Forensics:** Process tree inspection, injected code detection, timeline reconstruction (`Volatility 3`, `Sysmon`)
* **Reporting & Frameworks:** Structured IOC extraction, MITRE ATT&CK mapping, and containment recommendations
