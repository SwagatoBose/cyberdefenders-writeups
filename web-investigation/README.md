# CyberDefenders: Web Investigation — Web Server Compromise & SQLi Write-Up

* **Platform:** CyberDefenders
* **Category:** Network Forensics
* **Tools Used:** Wireshark, OSINT / IP Geolocation
* **Artifacts Analyzed:** Network Packet Capture (`.pcap`)

---

## Executive Summary

An investigation into abnormal HTTP traffic targeting the **BookWorld** web server revealed a full web application intrusion chain. Analysis of the packet capture identified the external attacker IP, geolocation origin, vulnerable PHP endpoint, initial SQL injection probe, exposed database table, discovered admin directory, compromised credentials, and uploaded malicious PHP script.

---

## Investigation Summary

| Question | Finding | Key Evidence / Pivot |
| :--- | :--- | :--- |
| **Q1 — Attacker IP** | `111.224.250.131` | Highest-volume IP with SQLi HTTP traffic (`ip.src == 111.224.250.131 && http`), separating it from SYN scanner `170.40.150.126` |
| **Q2 — Origin City** | `Shijiazhuang` | GeoIP lookup on `111.224.250.131` (Hebei Province, China) |
| **Q3 — Vulnerable Script** | `search.php` | SQL injection parameters targeting `search.php` |
| **Q4 — First SQLi URI** | `/search.php?search=book%20and%201=1;%20--%20-` | Earliest boolean SQLi test (`book and 1=1; -- -`) |
| **Q5 — DB Enumeration URI** | `/search.php?search=book%27%20UNION%20ALL%20SELECT%20NULL%2CCONCAT%280x7178766271%2CJSON_ARRAYAGG%28CONCAT_WS%280x7a76676a636b%2Cschema_name%29%29%2C0x7176706a71%29%20FROM%20INFORMATION_SCHEMA.SCHEMATA--%20-` | Automated `sqlmap` `UNION ALL SELECT` querying `INFORMATION_SCHEMA.SCHEMATA` |
| **Q6 — Users Table** | `customers` | HTTP stream `1548` (`tcp.stream eq 1548`) showing tables `admin`, `books`, and `customers` |
| **Q7 — Hidden Directory** | `/admin/` | Frame `88648` (`frame.number == 88648`) showing `/admin/` discovery |
| **Q8 — Admin Credentials** | `admin:admin123!` | HTTP `POST` stream to `/admin/login.php` |
| **Q9 — Uploaded Script** | `NVri2vhp.php` | HTTP stream for `/admin/upload/NVri2vhp.php` (HTTP `500` response) |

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


### Stage 3: Vulnerable Endpoint Identification

> **Q3:** Identifying the exploited script allows security teams to understand exactly which vulnerability was used in the attack. This knowledge is critical for finding the appropriate patch or workaround to close the security gap and prevent future exploitation. Can you provide the vulnerable PHP script name?

Inspecting the HTTP requests from `111.224.250.131` in Wireshark (as seen in the Q1 capture) showed SQL injection probes targeting `search.php` on the BookWorld web server.

```text
Pivot:    Wireshark HTTP stream/request URI inspection from 111.224.250.131 -> search.php
```

* **Vulnerable PHP Script:** `search.php`
* **Why it matters:** Pinpointing `search.php` narrows remediation to the exact application endpoint handling unsanitized user input, letting teams apply parameterized queries/prepared statements, review web access logs for `search.php` parameters, and deploy targeted WAF rules.


### Stage 4: Initial SQL Injection Probe & Timeline Baseline

> **Q4:** Establishing the timeline of an attack, starting from the initial exploitation attempt, what is the complete request URI of the first SQLi attempt by the attacker?

Filtering chronological HTTP GET requests from `111.224.250.131` to `search.php` in Wireshark isolated the attacker's first boolean-based SQL injection test (`and 1=1; -- -`) used to verify whether the `search` parameter was injectable.

```text
Pivot:    Wireshark HTTP requests from 111.224.250.131 -> earliest SQLi payload on search.php
Image:    ./04-first-sqli-request-uri.png
```

![Wireshark HTTP packet showing the first SQL injection URI targeting search.php](./04-first-sqli-request-uri.png)

* **First SQLi Request URI (Raw):** `/search.php?search=book%20and%201=1;%20--%20-`
* **Decoded Payload:** `/search.php?search=book and 1=1; -- -`
* **Why it matters:** Capturing the exact timestamp and raw request URI of the initial `1=1` probe establishes the start of the active exploitation phase (`t0`), allowing SOC analysts to correlate web server access logs, database query logs, and subsequent `UNION SELECT` enumeration attempts.


### Stage 5: Database Schema Enumeration via `UNION SELECT`

> **Q5:** Can you provide the complete request URI that was used to read the web server's available databases?

Filtering Wireshark HTTP requests from `111.224.250.131` for `INFORMATION_SCHEMA` revealed an automated `sqlmap` `UNION ALL SELECT` query enumerating `schema_name` from `INFORMATION_SCHEMA.SCHEMATA`.

```text
Pivot:    Wireshark HTTP filter http.request.uri contains "INFORMATION_SCHEMA" -> locate schema_name query
Image:    ./05-database-schema-enumeration.png
```

![Wireshark HTTP request URI querying INFORMATION_SCHEMA.SCHEMATA to enumerate database schemas](./05-database-schema-enumeration.png)

* **Database Enumeration URI (Raw):** `/search.php?search=book%27%20UNION%20ALL%20SELECT%20NULL%2CCONCAT%280x7178766271%2CJSON_ARRAYAGG%28CONCAT_WS%280x7a76676a636b%2Cschema_name%29%29%2C0x7176706a71%29%20FROM%20INFORMATION_SCHEMA.SCHEMATA--%20-`
* **Decoded Payload:** `/search.php?search=book' UNION ALL SELECT NULL,CONCAT(0x7178766271,JSON_ARRAYAGG(CONCAT_WS(0x7a76676a636b,schema_name)),0x7176706a71) FROM INFORMATION_SCHEMA.SCHEMATA-- -`
* **Why it matters:** Observing automated `sqlmap` marker hex strings (`0x7178766271` / `0x7176706a71`) querying `INFORMATION_SCHEMA.SCHEMATA` confirms that the attacker moved beyond probing into full database discovery, signaling the need to audit all exposed schemas for credential or PII exfiltration.



### Stage 6: User Table Identification (`customers`)

> **Q6:** Assessing the impact of the breach and data access is crucial, including the potential harm to the organization's reputation. What's the table name containing the website users data?

Following HTTP stream `1548` in Wireshark (`tcp.stream eq 1548`) for the table-enumeration traffic from `111.224.250.131` revealed the database tables `admin`, `books`, and `customers`, identifying `customers` as the table storing website user records.

```text
Pivot:    Wireshark tcp.stream eq 1548 -> inspect HTTP response payload for table names
Image:    ./06-customers-table-stream-1548.png
```

![Wireshark stream 1548 showing enumerated database tables including customers](./06-customers-table-stream-1548.png)

* **Users Data Table Name:** `customers`
* **Why it matters:** Confirming exposure of the `customers` table defines customer PII/account impact, guides breach notification and regulatory reporting, and helps determine which user accounts or credentials could be abused next.


### Stage 7: Hidden Directory Discovery (`/admin/`)

> **Q7:** The website directories hidden from the public could serve as an unauthorized access point or contain sensitive functionalities not intended for public access. Can you provide the name of the directory discovered by the attacker?

Inspecting frame `88648` in Wireshark (`frame.number == 88648`) for traffic from `111.224.250.131` showed directory enumeration/access activity targeting the `/admin/` directory on the web server.

```text
Pivot:    Wireshark frame.number == 88648 -> inspect HTTP request/response for discovered path
Image:    ./07-admin-directory-frame-88648.png
```

![Wireshark frame 88648 showing discovery and access to the /admin/ directory](./07-admin-directory-frame-88648.png)

* **Discovered Directory:** `/admin/`
* **Why it matters:** Locating `/admin/` reveals the administrative control surface used for privilege escalation and unauthorized management actions, highlighting the need to restrict admin paths by IP, enforce strong authentication, and monitor HTTP `200`/`302` hits on administrative routes.



### Stage 8: Compromised Admin Credentials (`admin:admin123!`)

> **Q8:** Knowing which credentials were used allows us to determine the extent of account compromise. What are the credentials used by the attacker for logging in?

Filtering for `HTTP POST` requests from `111.224.250.131` to `/admin/login.php` in Wireshark and following the HTTP stream revealed the plaintext login form submission containing the username `admin` and password `admin123!`.

```text
Pivot:    Wireshark http.request.method == "POST" && ip.src == 111.224.250.131 -> Follow HTTP Stream on /admin/login.php
Image:    ./08-admin-login-credentials.png
```

![Wireshark HTTP POST stream to /admin/login.php showing credentials admin:admin123!](./08-admin-login-credentials.png)

* **Compromised Credentials:** `admin:admin123!`
* **Why it matters:** Identifying the exact compromised admin account and weak static password confirms unauthorized administrative access, requiring immediate password rotation, session token invalidation, MFA enforcement, and an audit of all subsequent actions executed under the `admin` session.


### Stage 9: Malicious Web Shell / Script Upload (`NVri2vhp.php`)

> **Q9:** We need to determine if the attacker gained further access or control of our web server. What's the name of the malicious script uploaded by the attacker?

Following the HTTP stream for the request targeting `/admin/upload/NVri2vhp.php` from `111.224.250.131` in Wireshark identified the uploaded PHP script (`NVri2vhp.php`) and showed an HTTP `500` server response on that request.

```text
Pivot:    Wireshark HTTP request/stream for /admin/upload/NVri2vhp.php -> inspect filename and HTTP response status (500)
Image:    ./09-malicious-script-nvri2vhp-php.png
```

![Wireshark HTTP stream for /admin/upload/NVri2vhp.php showing the uploaded script and HTTP 500 response](./09-malicious-script-nvri2vhp-php.png)

* **Uploaded Malicious Script:** `NVri2vhp.php`
* **Observed HTTP Status in Stream:** `500`
* **Why it matters:** Discovering an uploaded PHP file inside `/admin/upload/` indicates attempted web shell or remote command execution staging; even when an HTTP `500` error appears during testing, defenders must quarantine the file, inspect upload directory permissions and PHP error logs, and check for other uploaded payloads or persistence.
