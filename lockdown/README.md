# Lockdown — CyberDefenders Write-Up

## Overview
* **Platform:** CyberDefenders
* **Category:** Network Forensics / Incident Response
* **Tools Used:** Wireshark, CyberChef, Volatility3, VirusTotal
* **Target Artifact:** PCAP Network Capture

## Executive Summary
An IIS web server experienced high-volume reconnaissance probing followed by targeted exploitation. Network packet analysis identified the scanning source IP, traced the attack chain across the capture, and extracted the key Indicators of Compromise (IoCs).

---### Stage 1: Reconnaissance & Initial Scanning

> **Q1:** After flooding the IIS host with rapid-fire probes, the attacker reveals their origin. Which IP address generated this reconnaissance traffic?

In Wireshark, I navigated to **Statistics -> Conversations** (under the **IPv4** tab) and sorted by packet/byte volume to locate hosts generating high-volume traffic toward the target IIS server.

![Wireshark IPv4 Conversations showing high packet volume from the scanning IP](./01-conversations.png)

* **Attacker IP:** `10.0.2.4` generated `6007` packets during rapid-fire probing against the IIS host (`10.0.2.15`).
* **Why it matters:** A spike in outbound/probe packets from a single source IP toward a web server is a classic indicator of automated reconnaissance or port/directory scanning prior to exploitation.
