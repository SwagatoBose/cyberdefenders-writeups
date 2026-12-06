# CyberDefenders: XLMRat — Network Forensics & Malware Triage Write-Up

* **Platform:** CyberDefenders
* **Category:** Network Forensics / Malware Analysis
* **Tools Used:** Wireshark, CyberChef / Python, VirusTotal
* **Artifacts Analyzed:** Network Packet Capture (`.pcap`)

---

## Executive Summary

An investigation into suspicious HTTP traffic captured from a compromised Windows host revealed a multi-stage **XLMRat** infection initiated via an obfuscated stager (`xlm.txt`). By reconstructing split strings in the initial HTTP stream, the loader fetched a disguised script payload (`mdm.jpg`) from `http://45.126.209.4:222/mdm.jpg`. Subsequent stages used `#`-character string obfuscation and underscore-delimited hexadecimal arrays to unpack a Windows PE payload in memory, injecting the final **XLMRat** binary into the legitimate Microsoft .NET utility `RegSvcs.exe` before establishing Command-and-Control (C2) communication with `[C2_IP:PORT / DOMAIN]`.

---

## Attack Chain Overview

1. **Initial Stager (`xlm.txt`):** Reconstructed concatenated URL strings pointing to `http://45.126.209.4:222/mdm.jpg`.
2. **Stage-1 Script Delivery (`mdm.jpg`):** Disguised HTTP payload carrying obfuscated loader logic and secondary stage references (`[STAGE_2_FILENAME]`).
3. **Deobfuscation & PE Extraction:** Stripped `#` obfuscation characters and converted underscore-delimited hex bytes (`4D_5A...`) into the raw Windows executable (`SHA-256: [PAYLOAD_SHA256]`).
4. **Defense Evasion (`RegSvcs.exe`):** Injected the unpacked **XLMRat** payload into `C:\Windows\Microsoft.NET\Framework\v4.0.30319\RegSvcs.exe` via process hollowing.
5. **Command & Control:** Established outbound C2 traffic to `[C2_IP:PORT / DOMAIN]`.

## Indicators of Compromise (IoCs)

| Type | Indicator | Context |
| :--- | :--- | :--- |
| **URL** | `http://45.126.209.4:222/mdm.jpg` | First-stage payload download URL from `xlm.txt` |
| **IP / Provider** | `45.126.209.4` (`ReliableSite.net`) | Hosting provider owning the staging IP |
| **SHA-256** | `1eb7b02e18f67420f42b1d94e74f3b6289d92672a0fb1786c30c03d68e81d798` | Secondary malware executable hash |
| **Malware Family** | `AsyncRAT` (Alibaba) | Malware family label on VirusTotal |
| **PE Timestamp** | `2023-10-30 15:08` | Malware PE header compile (Creation Time) |
| **Binary Path** | `C:\Windows\Microsoft.NET\Framework\v4.0.30319\RegSvcs.exe` | LOLBin referenced in deobfuscated `mdm.jpg` stream |
| **Dropped Files** | `Conted.vbs`, `Conted.ps1`, `Conted.bat` | Files dropped by the script per VirusTotal |

---


## Investigation Walkthrough

### Stage 1: Initial Stager & Download URL

> **Q1:** The attacker successfully executed a command to download the first stage of the malware. What is the URL from which the first malware stage was installed?

Following the HTTP stream for `xlm.txt` in Wireshark and concatenating the split/obfuscated string fragments revealed the download URL for the first malware stage (`mdm.jpg`).

```text
Pivot:    Follow HTTP stream for xlm.txt in Wireshark & concatenate split strings
Image:    ./01-xlm-txt-download-url.png
```

![Wireshark HTTP stream of xlm.txt showing concatenated URL http://45.126.209.4:222/mdm.jpg](./01-xlm-txt-download-url.png)

* **First-Stage Download URL:** `http://45.126.209.4:222/mdm.jpg`
* **Why it matters:** Capturing the exact staging URL and non-standard port (`222`) lets SOC and threat-intel teams block the hosting infrastructure, search proxy/firewall logs for other hosts fetching `mdm.jpg`, and pivot to the dropped payload.

### Stage 2: Infrastructure Attribution & Hosting Provider

> **Q2:** Which hosting provider owns the associated IP address?

Querying the staging IP address (`45.126.209.4`) via open-source IP intelligence/WHOIS lookup identified the Autonomous System (`AS23470`) and hosting provider owning the netblock.

```text
Pivot:    OSINT / WHOIS & ASN lookup for 45.126.209.4
```

* **Hosting Provider:** `ReliableSite.net` (`ReliableSite.Net LLC` — `AS23470`)
* **Why it matters:** Attributing the staging server to commercial dedicated/VPS hosting (`AS23470`, `45.126.209.0/24`) confirms the payload was served from leased infrastructure rather than a compromised consumer endpoint, providing an abuse contact (`complaints@reliablesite.net`) for takedown reporting and ASN-level threat hunting.



### Stage 3: Payload Extraction & Malware SHA-256 Hash

> **Q3:** By analyzing the malicious scripts, two payloads were identified: a loader and a secondary executable. What is the SHA256 of the malware executable?

Inspecting the downloaded script artifacts revealed the embedded loader and secondary executable components, allowing extraction of the malware executable and calculation of its cryptographic hash for threat intelligence lookup.

```text
Pivot:    Extract secondary executable payload from script artifacts & compute SHA-256 hash
```

* **Malware Executable SHA-256:** `1eb7b02e18f67420f42b1d94e74f3b6289d92672a0fb1786c30c03d68e81d798`
* **Why it matters:** Hashing the extracted executable provides an exact file-level indicator for VirusTotal/sandbox lookups, EDR/antivirus rule deployment, and historical hash hunting across internal endpoints.



### Stage 4: Malware Family Attribution via VirusTotal

> **Q4:** What is the malware family label based on Alibaba?

Searching the SHA-256 hash (`1eb7b02e18f67420f42b1d94e74f3b6289d92672a0fb1786c30c03d68e81d798`) on VirusTotal confirmed widespread malicious detections and showed the **Alibaba** engine classifying the sample under the **AsyncRAT** family (`Backdoor:MSIL/AsyncRat`).

```text
Pivot:    VirusTotal hash lookup for 1eb7b02e18f67420f42b1d94e74f3b6289d92672a0fb1786c30c03d68e81d798 -> Alibaba engine detection
```

* **Malware Family (Alibaba):** `AsyncRAT` (`Backdoor:MSIL/AsyncRat`)
* **Why it matters:** Confirming the exact malware family links the network artifacts to known **AsyncRAT** behaviors—such as .NET execution, remote command execution, credential/data theft, and C2 beaconing—guiding containment and threat-hunting scope across the environment.


### Stage 5: PE Header Compile Timestamp

> **Q5:** What is the PE header compile (Creation Time) timestamp of the malware?

Inspecting the **Details** tab for the **AsyncRAT** sample (`1eb7b02e18f67420f42b1d94e74f3b6289d92672a0fb1786c30c03d68e81d798`) on VirusTotal revealed the `TimeDateStamp` value recorded in the Portable Executable (PE) file header.

```text
Pivot:    VirusTotal hash lookup -> Details tab -> PE Header Creation Time / TimeDateStamp
```

* **PE Compile Timestamp (Creation Time):** `2023-10-30 15:08`
* **Why it matters:** Recording the PE compile timestamp establishes when the binary was built, helps correlate samples from the same build campaign or threat actor shift, and highlights whether a timestamp looks legitimate or altered/forged during threat intelligence analysis.


### Stage 6: LOLBin Execution & Script Deobfuscation

> **Q6:** Which LOLBin is leveraged for stealthy process execution in this script? Provide the full path.

Following the HTTP stream for the `mdm.jpg` `GET` request in Wireshark and deobfuscating the embedded script revealed the target Living-off-the-Land Binary (`RegSvcs.exe`) used for stealthy execution/injection.

```text
Pivot:    Follow HTTP stream for mdm.jpg GET request in Wireshark & deobfuscate script
Image:    ./06-regsvcs-lolbin-deobfuscation.png
```

![Deobfuscated mdm.jpg script showing RegSvcs.exe path](./06-regsvcs-lolbin-deobfuscation.png)

* **LOLBin Full Path:** `C:\Windows\Microsoft.NET\Framework\v4.0.30319\RegSvcs.exe`
* **Why it matters:** Abusing a signed Microsoft .NET utility (`RegSvcs.exe`) allows the malware to execute or host code under a trusted binary path and bypass basic allowlisting or filename checks—making `RegSvcs.exe` spawned from unusual parent processes or exhibiting unexpected network connections a strong detection pivot in EDR/Sysmon logs.


### Stage 7: Dropped Files Analysis via Exported HTTP Object & VirusTotal

> **Q7:** The script is designed to drop several files. List the names of the files dropped by the script.

Exporting `mdm.jpg` via Wireshark (**File -> Export Objects -> HTTP**) and uploading the file to VirusTotal revealed the files dropped by the script under the **Dropped Files** / **Behavior** details.

```text
Pivot:    Wireshark (File -> Export Objects -> HTTP) -> export mdm.jpg -> upload to VirusTotal -> Dropped Files
Image:    ./07-dropped-files-virustotal.png
```

![VirusTotal dropped files for mdm.jpg showing Conted.vbs, Conted.ps1, and Conted.bat](./07-dropped-files-virustotal.png)

* **Dropped File Names:** `Conted.vbs`, `Conted.ps1`, `Conted.bat`
* **Why it matters:** Identifying the exact staged script filenames (`Conted.vbs`, `Conted.ps1`, `Conted.bat`) gives defenders concrete artifacts to hunt across temporary/staging directories, script block logs, and EDR file-creation events to trace how the multi-language execution chain advances.
