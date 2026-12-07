# CyberDefenders: Web Investigation — Web Server Compromise & SQLi Write-Up

* **Platform:** CyberDefenders
* **Category:** Network Forensics
* **Tools Used:** Wireshark, OSINT / IP Geolocation
* **Artifacts Analyzed:** Network Packet Capture (`.pcap`)

---

## Executive Summary

An investigation into abnormal HTTP traffic targeting the **BookWorld** web server revealed a full web application intrusion chain. Analysis of the packet capture identified the external attacker IP, geolocation origin, vulnerable PHP endpoint, initial SQL injection probe, exposed database table, discovered admin directory, compromised credentials, and uploaded malicious PHP script.

---

## Investigation Walkthrough
