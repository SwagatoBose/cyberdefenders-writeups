# Lockdown — CyberDefenders Write-Up

## Overview
* **Platform:** CyberDefenders
* **Category:** Network Forensics / Incident Response
* **Tools Used:** Wireshark, Volatility3, VirusTotal
* **Target Artifact:** PCAP Network Capture

## Executive Summary
An IIS web server experienced high-volume reconnaissance probing followed by targeted exploitation. Network packet analysis identified the scanning source IP, traced the attack chain across the capture, and extracted the key Indicators of Compromise (IoCs).

---

## Indicators of Compromise (IoCs)

| Type | Indicator | Context |
| :--- | :--- | :--- |
| **Attacker IP** | `10.0.2.4` | Source of Nmap scans, SMB enumeration, web shell upload, and reverse shell listener |
| **Target Host IP** | `10.0.2.15` | Compromised Windows IIS web server |
| **Network Port** | `4443/TCP` | Outbound reverse shell callback port |
| **Web Shell** | `shell.aspx` | Uploaded via SMB2 to achieve Remote Code Execution on IIS |
| **Persistence Binary** | `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\updatenow.exe` | Dropped by `w3wp.exe` (PID `4332`) for reboot persistence |
| **File Hash (SHA-256)** | `c25a6673a24d169de1bb399d226c12cdc666e0fa534149fc9fa7896ee61d406f` | `updatenow.exe` (UPX-packed AgentTesla sample) |
| **C2 Domain** | `cp8nl.hyperhost.ua` | Command-and-Control domain contacted by `updatenow.exe` |

---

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

In Wireshark, I filtered for SMB2 traffic from the attacker (`10.0.2.4`) to inspect consecutive `Tree Connect Request` messages targeting the IIS host (`10.0.2.15`):

```text
Filter: ip.src == 10.0.2.4 && smb2
Image:  ./03-smb2-tree-connect.png
```

![Wireshark SMB2 Tree Connect requests showing UNC paths to Documents and IPC$](./03-smb2-tree-connect.png)

* **UNC Paths Accessed:** `\\10.0.2.15\Documents` and `\\10.0.2.15\IPC$` * **Why it matters:** Connecting to `IPC$` enables inter-process communication and remote enumeration of shares and named pipes via RPC, while probing `Documents` shows the attacker checking for accessible file shares on the target host.


### Stage 3: Initial Access & Web Shell Deployment

> **Q4:** Inside the share, the attacker plants a web-accessible payload that will grant remote code execution. What is the filename of the malicious file they uploaded?

Right after the SMB2 Tree Connect requests from the attacker (`10.0.2.4`) to the IIS host (`10.0.2.15`), filtering SMB2 traffic revealed `Create Request` and `Write Request` operations creating an `.aspx` file on the share:

```text
Filter: ip.addr == 10.0.2.4 && smb2
Image:  ./04-smb2-shell-upload.png
```

![Wireshark SMB2 Create and Write requests showing shell.aspx](./04-smb2-shell-upload.png)

* **Malicious Filename:** `shell.aspx`
* **Why it matters:** Writing an `.aspx` web shell into an IIS-accessible directory lets the attacker execute arbitrary system commands on the Windows server through HTTP requests.

### Stage 4: Command Execution & Reverse Shell Callback

> **Q5:** The newly planted shell calls back to the attacker over an uncommon but firewall-friendly port. Which listening port did the attacker use for the reverse shell?

Right after the upload/execution of `shell.aspx`, filtering TCP traffic involving the IIS host (`10.0.2.15`) and the attacker (`10.0.2.4`) revealed an outbound TCP connection initiating a reverse shell callback to port `4443`:

```text
Filter: ip.addr == 10.0.2.15 && tcp
Image:  ./05-tcp-reverse-shell-4443.png
```

![Wireshark TCP stream showing reverse shell callback on port 4443](./05-tcp-reverse-shell-4443.png)

* **Attacker Listening Port:** `4443`
* **Why it matters:** Attackers frequently use alternative ports like `4443` for reverse shells to blend in or bypass restrictive outbound firewall rules, giving them an interactive shell on the compromised IIS server.

### Stage 5: Memory Forensics & Kernel Context

> **Q6:** Your memory snapshot captures the system’s kernel in situ, providing vital context for the breach. What is the kernel base address in the dump?

In Linux, I ran the Volatility 3 `windows.info` plugin against the memory dump to inspect system and kernel details, locating the kernel base address in the output:

```text
Command: vol -f <memdump.mem> windows.info
Image:   ./06-vol3-windows-info.png
```

![Volatility 3 windows.info output showing kernel base address 0xf80079213000](./06-vol3-windows-info.png)

* **Kernel Base Address:** `0xf80079213000`
* **Why it matters:** Confirming the kernel base address and OS profile validates that the memory image parsed cleanly and establishes the baseline kernel address space needed to correlate running processes, network connections, and injected code during post-exploitation analysis.


### Stage 6: Post-Exploitation & Persistence

> **Q7:** A trusted service launches an unfamiliar executable residing outside the usual IIS stack, signalling a persistence implant. What is the final full on-disk path of that executable?

Running Volatility 3's `windows.pstree` plugin against the memory dump showed `w3wp.exe` spawning a suspicious child process whose executable path points to the Windows Startup directory:

```text
Command: vol -f <memory_dump.mem> windows.pstree
Image:   ./07-vol3-pstree-updatenow.png
```

![Volatility 3 windows.pstree output showing w3wp.exe spawning updatenow.exe in Startup](./07-vol3-pstree-updatenow.png)

* **Full On-Disk Path:** `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\updatenow.exe` (spawned by parent process `w3wp.exe`)
* **Why it matters:** An IIS worker process (`w3wp.exe`) launching a binary placed in the all-users `Startup` folder indicates command execution from the web compromise being used to establish persistence across reboots.


> **Q8:** The reverse shell’s outbound traffic is handled by a built-in Windows process that also spawns the implanted executable. What is the name of this process, and what PID does it run under?

Reviewing the same `windows.pstree` output (and confirming via `windows.netscan` for the outbound connection to `10.0.2.4:4443`) identifies the IIS worker process `w3wp.exe` running under PID `4332` as the parent of `updatenow.exe` and the handler of the reverse shell session *(see screenshot `./07-vol3-pstree-updatenow.png` above)*.

```text
Command: vol -f <memory_dump.mem> windows.pstree
```

* **Process Name & PID:** `w3wp.exe` (PID `4332`)
* **Why it matters:** Pinpointing the exact PID of the compromised IIS worker process allows incident responders to isolate its memory space, trace all child processes it spawned, and scope the full blast radius of the web shell execution.


### Stage 7: Malware Sample & Packer Analysis

> **Q9:** Static inspection reveals the binary has been packed to hinder analysis. Which packer was used to obfuscate it?

After extracting `updatenow.exe` (or referencing the provided sample) and generating its SHA-256 hash (`c25a6673a24d169de1bb399d226c12cdc666e0fa534149fc9fa7896ee61d406f`), looking up the sample on VirusTotal identified **UPX** packing.

```text
Lookup: SHA-256 hash of updatenow.exe on VirusTotal (c25a6673a24d169de1bb399d226c12cdc666e0fa534149fc9fa7896ee61d406f)
```

* **Packer Used:** `UPX`
* **Why it matters:** Attackers use UPX compression/packing to shrink binaries and obscure strings or PE headers against basic static signatures and quick triage before unpacking.

> **Q10:** Threat-intel analysis shows the malware beaconing to its command-and-control host. Which fully qualified domain name (FQDN) does it contact?

Checking the `updatenow.exe` sample (`c25a6673a24d169de1bb399d226c12cdc666e0fa534149fc9fa7896ee61d406f`) on VirusTotal under network/contacted domains and relations revealed the C2 domain `cp8nl.hyperhost.ua`.

```text
Lookup: VirusTotal relations / contacted domains for updatenow.exe (c25a6673a24d169de1bb399d226c12cdc666e0fa534149fc9fa7896ee61d406f)
Image:  ./10-vt-c2-domain.png
```

![VirusTotal relations tab showing C2 domain cp8nl.hyperhost.ua](./10-vt-c2-domain.png)

* **C2 FQDN:** `cp8nl.hyperhost.ua`
* **Why it matters:** Extracting the C2 domain gives SOC and threat-intel teams an actionable indicator to block in DNS/proxy logs, hunt for other hosts contacting `cp8nl.hyperhost.ua`, and pivot to related infrastructure.


> **Q11:** Sandbox and threat-intel reports associate that hash with a well-known commodity infostealer/RAT. To which malware family does the final payload belong?

Reviewing the VirusTotal detection names, threat-intelligence tags, and sandbox reports for `updatenow.exe` (`c25a6673a24d169de1bb399d226c12cdc666e0fa534149fc9fa7896ee61d406f`) attributes the payload to the **AgentTesla** malware family.

```text
Lookup: VirusTotal detection summary & threat-intel tags for updatenow.exe (c25a6673a24d169de1bb399d226c12cdc666e0fa534149fc9fa7896ee61d406f)
```

* **Malware Family:** `AgentTesla`
* **Why it matters:** Identifying the exact malware family clarifies the attacker's objectives—such as credential theft, keylogging, and data exfiltration—guiding immediate password resets, account audits, and detection rule updates.

---

## Defensive Recommendations & Remediation

* **Restrict SMB Exposure & Share Permissions:** Disable SMBv1/unnecessary SMB exposure, enforce SMB signing, and remove write permissions on network shares mapped to web-accessible directories.
* **Harden IIS & Web Root Integrity:** Block execution of unauthorized script extensions inside upload/shared directories and monitor web roots (`inetpub\wwwroot`) for newly created `.aspx` files.
* **Egress Filtering:** Restrict outbound connections from web servers so `w3wp.exe` cannot initiate arbitrary outbound TCP sessions on non-standard ports such as `4443`.
* **Endpoint & DNS Detections:** Alert on child processes spawned by `w3wp.exe` (MITRE ATT&CK **T1505.003**), file
