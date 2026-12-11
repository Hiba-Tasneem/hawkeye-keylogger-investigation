# HawkEye Keylogger — Network Forensics & Red / Blue / Purple Team Analysis

Comprehensive investigation of the **HawkEye Keylogger (Reborn v9)** incident (`stealer.pcap`) from the CyberDefenders Blue Team CTF challenge, covering offensive tradecraft (Red Team), packet-level forensics and Base64 decoding (Blue Team), and joint detection/hardening handover (Purple Team).

## Lab & Incident Overview

| Parameter | Details |
| :--- | :--- |
| **Challenge Platform** | CyberDefenders — Blue Team CTF Lab: HawkEye |
| **Evidence File** | `stealer.pcap` (`2,454 kB` \| `4,003` packets \| Duration: `01:03:41`) |
| **Capture SHA-256** | `22106927c11836d29078dfbec20be9d6b61b1f3f47f95c758acc47a1fb424e51` |
| **Compromised Host** | `BEIJING-5CD1-PC` (`10.4.10.132`, MAC: `00:08:02:1c:47:ae` — Hewlett-Packard, Windows 7 / NT 6.1 WOW64) |
| **Internal DNS / DHCP Server** | `10.4.10.4` (MAC: `a4:1f:72:c2:09:6a` — Dell) |
| **Malicious Payload** | `tkraw_Protected99.exe` (`2,025,472` bytes, PE `MZ` header) |
| **Staging & C2 Infrastructure** | Payload Host: `proforma-invoices.com` (`217.182.138.150`, OVH SAS, ASN 16276, Roubaix, France) \| SMTP Exfil Server: `23.229.162.69` (ESMTP Exim 4.91) |
| **Exfiltration Mailbox** | `sales.del@macwinlogistics.in` (Automated 10-minute keystroke & credential dumps) |
| **MITRE ATT&CK Tactics** | Initial Access, Execution, Stealth, Credential Access, Discovery, Collection, Command and Control, Exfiltration |
| **Completion Proof** | Lab solved on CyberDefenders; the achievement page can be shown on request |

---

## Tools Used

| Step | Tool |
| :--- | :--- |
| Analysis workstation | Kali Linux (VMware) |
| Packet analysis: protocol filters, Follow TCP Stream, Endpoints, Export HTTP Objects | Wireshark |
| File hashing (MD5, SHA-1, SHA-256) | CertUtil |
| Malware reputation check | VirusTotal |
| Decoding Base64 SMTP and email content | Online Base64 decoder (base64decode.org) |
| IP ownership and location of `217.182.138.150` | Online IP geolocation lookup |

**Not used:** the lab supplies only a packet capture, so no SIEM, EDR, sandbox or live endpoint was involved. The payload was exported and hashed but never executed.

---

## Part 1: Blue Team Network Forensics Investigation

### 1.1 Environment & Timestamp Setup
- Opened `stealer.pcap` in Wireshark on Kali Linux and set timestamps to **UTC** (`View > Time Display Format`) for consistent forensic correlation.
- Identified host, IP, MAC, and DNS/DHCP details via **Statistics > Capture File Properties**, **Statistics > Endpoints > IPv4**, and protocol filters (`dns`, `dhcp`).

![Wireshark UTC Time Format](images/images01-wireshark-utc-time-format.png)
![Capture File Properties](images/images02-capture-file-properties.png)
![DHCP Inform Victim MAC](images/images03-dhcp-inform-victim-mac.png)
![Endpoints IPv4 Summary](images/images04-endpoints-ipv4-summary.png)

### 1.2 Step-by-Step Packet Analysis

1. **Initial Access via DNS & HTTP (`dns`, `tcp.stream eq 14`)**
   - **Frame 204:** `10.4.10.132` queried internal DNS `10.4.10.4` for `proforma-invoices.com`.
   - **Frame 206:** Resolved to `217.182.138.150` (hosted by OVH SAS in Roubaix, France, ASN 16276).
   - **Frame 210 (`tcp.stream eq 14`):** Browser (`MSIE 7.0; Trident/7.0`) sent `HTTP GET /proforma/tkraw_Protected99.exe`; LiteSpeed server responded `HTTP/1.1 200 OK` with a `2,025,472`-byte Windows executable (`MZ` header).

![DNS Filter and Frame 204](images/images05-dns-filter-and-frame-204.png)
![DNS Response Frame 206](images/images06-dns-response-frame-206.png)
![IP Geolocation 217.182.138.150](images/images07-ip-geolocation-217-182-138-150.png)
![HTTP GET Stream 14 Frame 210](images/images08-http-get-stream-14-frame-210.png)
![TCP Stream 14 PE MZ Header](images/images09-tcp-stream-14-pe-mz-header.png)

2. **Extracting & Verifying the Payload (`File > Export Objects > HTTP`)**
   - Exported `tkraw_Protected99.exe` (Frame 3155) without executing it and computed file hashes:
     - **MD5:** `71826ba081e303866ce2a2534491a2f7`
     - **SHA-1:** `b482d64a43f6bfbf758166ecba680b7f0c59a4f7`
     - **SHA-256:** `62099532750dad1054b127689680c38590033fa0bdfa4fb40c7b4dcb2607fb11`
   - **VirusTotal:** Flagged by **58 / 71** security vendors and **3 sandboxes** as **HawkEye Keylogger** (persistence, clipboard monitoring, WMI discovery).

![Export HTTP Objects List](images/images10-export-http-objects-list.png)
![CertUtil MD5 Hash](images/images11-certutil-md5-hash.png)
![VirusTotal Detection Summary](images/images12-virustotal-detection-summary.png)

3. **Public IP Discovery Check**
   - Following download, `10.4.10.132` made repeated `HTTP GET` requests to `bot.whatismyipaddress.com` (`tcp.stream eq 15` and HTTP export frames `3166`, `3297`, `3384`, `3469`, `3584`, `3839`, `3917`), receiving public IP `173.66.146.112` to tag exfiltrated logs.

![HTTP Stream 15 Public IP](images/images13-http-stream-15-public-ip.png)

4. **SMTP Exfiltration & Base64 Decoding (`smtp`, `tcp.stream eq 21`)**
   - Observed periodic outbound SMTP connections from `10.4.10.132` to `23.229.162.69` (ESMTP Exim 4.91) every **10 minutes** (Frames `3179`, `3310`, `3397`, `3482`, `3597`, `3852`, `3930`).
   - Followed TCP Stream 21 and decoded the Base64 `AUTH LOGIN` and MIME payloads with an online Base64 decoder (base64decode.org). Passwords found in the lab data are redacted in this write-up:

| Artifact Category | Encoded / Raw Evidence | Decoded Finding |
| :--- | :--- | :--- |
| **Attacker SMTP Username** | `c2FsZXMuZGVsQG1hY3dpbmxvZ2lzdGljcy5pbg==` | `sales.del@macwinlogistics.in` |
| **Attacker SMTP Password** | Base64 `AUTH LOGIN` line (redacted) | Decoded and confirmed; value redacted |
| **Malware Variant & Subject** | `=?utf-8?B?SGF3a0V5ZSBLZXlsb2dnZXIgLSBSZWJvcm4gdjk...` | `HawkEye Keylogger - Reborn v9` |
| **Stolen AOL Web Login** | Base64 email body payload (`IE 7.0-9.0`) | User: `roman.mcguire914@aol.com` \| Pass: redacted |
| **Stolen Outlook POP3 Login** | Base64 email body payload (`pop.pizzajukebox.com:995`) | User: `roman.mcguire` \| Pass: redacted |

![SMTP 10-Minute Intervals](images/images14-smtp-10-minute-intervals.png)
![TCP Stream 21 SMTP Exfiltration](images/images15-tcp-stream-21-smtp-exfil.png)
![Base64 Decoded Password](images/images16-base64-decoded-password.png)
![Base64 Decoded Credentials](images/images17-base64-decoded-credentials.png)

### 1.3 Incident Timeline & MITRE ATT&CK Mapping

| Timestamp (UTC) | ATT&CK Tactic & ID | Observed Event Summary |
| :--- | :--- | :--- |
| `20:37:53` | Initial Access (`T1566.002`) | Victim resolves phishing domain `proforma-invoices.com` (`217.182.138.150`). |
| `20:37:54` | Execution (`T1204.002`) | `tkraw_Protected99.exe` downloaded over HTTP (`tcp.stream eq 14`) and executed. |
| `20:38:15` | Discovery (`T1016`) | Malware queries `bot.whatismyipaddress.com` and retrieves public IP `173.66.146.112`. |
| `20:38:16` – `21:38:42` | Collection & Exfiltration (`T1056.001` / `T1048.003`) | Keylogger harvests AOL and Outlook credentials and emails logs via SMTP to `23.229.162.69` every 10 minutes. |

### 1.4 Indicators of Compromise (IoCs) & Blue Team Remediation
- **Domain & Staging IP:** `proforma-invoices.com`, `217.182.138.150`
- **C2 Mail Server & Mailbox:** `23.229.162.69`, `sales.del@macwinlogistics.in`
- **File & Hash:** `tkraw_Protected99.exe` (MD5: `71826ba081e303866ce2a2534491a2f7`)
- **Remediation:**
  1. Block outbound SMTP ports (`TCP 25`, `465`, `587`) at the perimeter firewall for standard user workstations.
  2. Reset passwords and enforce MFA on `roman.mcguire914@aol.com` and `roman.mcguire@pizzajukebox.com`.
  3. Add hashes, domain, and IPs to EDR and DNS sinkhole blocklists.

---

## Part 2: Red Team Perspective (Adversary Attack Simulation)

- **Objective:** Gain covert foothold on a Windows workstation, harvest stored browser/email credentials and keystrokes, and exfiltrate over SMTP to blend into business mail traffic.
- **Execution Flow:**
  1. **Infrastructure & Delivery (`T1105`):** Stage `tkraw_Protected99.exe` on `proforma-invoices.com` (`217.182.138.150`) using an invoice lure to prompt HTTP download onto `BEIJING-5CD1-PC` (`10.4.10.132`).
  2. **Collection (`T1056.001`, `T1552.001`):** Hook keystrokes and extract credentials from browsers (Bank of America, AOL Mail) and email clients (Microsoft Outlook) without requiring privilege escalation.
  3. **Exfiltration (`T1048.003`, `T1029`):** Authenticate via Base64 `AUTH LOGIN` to `sales.del@macwinlogistics.in` on `23.229.162.69` and send dumps on a 10-minute schedule.

---

## Part 3: Purple Team Joint Handover & Hardening

### 3.1 Control Gaps Identified
1. Unrestricted HTTP executable downloads from newly registered domains.
2. Legacy Windows 7 endpoint running without EDR behavioral blocking.
3. Unmonitored outbound SMTP connections directly from standard workstation subnets.

### 3.2 Red-to-Blue Detection & Prevention Mapping

| Red Team Tactic | Blue Team Telemetry Indicator | Detection Rule & Preventive Control |
| :--- | :--- | :--- |
| Executable download from `proforma-invoices.com` | HTTP `GET` returning PE header (`MZ`) for `tkraw_Protected99.exe` | Block direct `.exe` downloads at web proxy; alert on HTTP responses with `MZ` header from uncategorized domains. |
| Periodic 10-minute SMTP beaconing to `23.229.162.69` | `10.4.10.132` initiating outbound `TCP/25` or `TCP/587` | Block outbound SMTP from non-mail-relay subnets at perimeter firewall; alert on periodic outbound SMTP sessions. |
| Base64 credential exfiltration | SMTP `AUTH LOGIN` and subject lines matching `HawkEye Keylogger` | Deploy Suricata/Snort IDS signatures for HawkEye SMTP subjects; enforce TLS inspection and MFA on webmail/banking accounts. |

### 3.3 Handover Action Items
1. Isolate `BEIJING-5CD1-PC` (`10.4.10.132`), block `217.182.138.150` and `23.229.162.69`, and block MD5 `71826ba081e303866ce2a2534491a2f7` in EDR.
2. Force password resets and session revocations on compromised Bank of America, AOL, and Outlook accounts.
3. Enforce egress SMTP filtering across workstation VLANs and validate SIEM alerts with safe simulated SMTP beacon tests.
