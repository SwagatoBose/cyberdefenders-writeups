# Lockdown — CyberDefenders Write-Up

## Overview
* **Platform:** CyberDefenders
* **Category:** Network Forensics / Incident Response
* **Tools Used:** Wireshark, CyberChef, Volatility3, VirusTotal
* **Target Artifact:** PCAP Network Capture

## Executive Summary
An IIS web server experienced high-volume reconnaissance probing followed by targeted exploitation. Network packet analysis identified the scanning source IP, traced the attack chain across the capture, and extracted the key Indicators of Compromise (IoCs).

### Stage 1: Reconnaissance & Initial Scanning

> **Q1:** After flooding the IIS host with rapid-fire probes, the attacker reveals their origin. Which IP address generated this reconnaissance traffic?

In Wireshark, I navigated to **Statistics -> Conversations** (under the **IPv4** tab) and sorted by packet/byte volume to locate hosts generating high-volume traffic toward the target IIS server.

![Wireshark IPv4 Conversations showing high packet volume from the scanning IP](./01-conversations.png)

* **Attacker IP:** `10.0.2.4` generated `6007` packets during rapid-fire probing against the IIS host (`10.0.2.15`).
* **Why it matters:** A spike in outbound/probe packets from a single source IP toward a web server is a classic indicator of automated reconnaissance or port/directory scanning prior to exploitation.

> **Q2:** The attacker is carrying out targeted enumeration against the HTTP service on the IIS host. Based on the HTTP request headers, which tool is being used?

Filtering HTTP traffic from the attacker's IP in Wireshark (`ip.src == <10.0.2.4> && http`) revealed requests containing `/nmaplowercheck1725847084` along with HTTP request headers associated with Nmap enumeration.

![Wireshark HTTP request showing nmaplowercheck and request headers](./02-http-nmap.png)

* **Tool Identified:** **Nmap** (`nmap`)

### Stage 2: SMB Enumeration & Share Access

> **Q3:** While reviewing the SMB traffic, you observe two consecutive Tree Connect requests that expose the first shares the intruder probes on the IIS host. Which two full UNC paths are accessed?

In Wireshark, I filtered for SMB2 traffic targeting the IIS host (`10.0.2.15`) to inspect consecutive `Tree Connect Request` messages:

```text
Filter: ip.src == 10.0.2.4 && smb2
Image:  ./03-smb2-tree-connect.png

* **Why it matters:** Nmap's HTTP library/scripts send `nmaplowercheck<timestamp>` probes to detect custom or non-standard 404 responses during web enumeration, signaling active reconnaissance against the IIS service.
