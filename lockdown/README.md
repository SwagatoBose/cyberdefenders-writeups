### Stage 1: Reconnaissance & Initial Scanning

> **Q1:** After flooding the IIS host with rapid-fire probes, the attacker reveals their origin. Which IP address generated this reconnaissance traffic?

In Wireshark, I navigated to **Statistics -> Conversations** (under the **IPv4** tab) and sorted by packet/byte volume to locate hosts generating high-volume traffic toward the target IIS server.

![Wireshark IPv4 Conversations showing high packet volume from the scanning IP](./01-conversations.png)

* **Attacker IP:** `[Attacker_IP_Defanged, e.g., 198[.]51[.]100[.]25]` generated `[X]` packets during rapid-fire probing against the IIS host (`[Target_IIS_IP_Defanged]`).
* **Why it matters:** A spike in outbound/probe packets from a single source IP toward a web server is a classic indicator of automated reconnaissance or port/directory scanning prior to exploitation.
