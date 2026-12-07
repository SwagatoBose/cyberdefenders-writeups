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


### Stage 1: Attacker IP Identification & Traffic Triage

> **Q1:** By knowing the attacker's IP, we can analyze all logs and actions related to that IP and determine the extent of the attack, the duration of the attack, and the techniques used. Can you provide the attacker's IP?

Reviewing **Statistics -> Conversations (IPv4)** in Wireshark initially highlighted `170.40.150.126` sending SYN probes to port `80`, but filtering HTTP traffic from that source showed no malicious follow-on requests. Pivoting to the highest-volume talker (`111.224.250.131`) and filtering its HTTP requests (`ip.src == 111.224.250.131 && http`) confirmed active SQL injection attempts against the web server.

```text
Pivot:    Statistics -> Conversations -> IPv4 -> filter ip.src == 111.224.250.131 && http
Image:    ./01-attacker-ip-sqli-traffic.png
```

![Wireshark HTTP filter showing SQL injection requests originating from 111.224.250.131](./01-attacker-ip-sqli-traffic.png)

* **Attacker IP Address:** `111.224.250.131`
* **Why it matters:** Separating noisy port-scan background traffic (`170.40.150.126`) from the IP executing actual application-layer exploitation (`111.224.250.131`) prevents false-positive scoping and isolates every subsequent reconnaissance, SQLi, and upload action to a single threat source.


### Stage 2: Attacker Geolocation Attribution

> **Q2:** If the geographical origin of an IP address is known to be from a region that has no business or expected traffic with our network, this can be an indicator of a targeted attack. Can you determine the origin city of the attacker?

Performing a GeoIP lookup on the confirmed attacker IP address (`111.224.250.131`) mapped the source infrastructure to **Shijiazhuang** (Hebei Province, China).

```text
Pivot:    GeoIP lookup for 111.224.250.131
```

* **Origin City:** `Shijiazhuang`
* **Why it matters:** Correlating anomalous SQL injection activity with an external geographic region outside expected business traffic strengthens alert confidence, supports geo-fencing or firewall rule tuning, and enriches threat intelligence context for incident reporting.
