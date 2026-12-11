# Incident Report: NetSupport RAT Infection on DESKTOP-5OMVI3L

> **Note:** This is an analysis of a public training exercise (Malware-Traffic-Analysis.net, "The Lucky Turkey", 2026-11-10), not a real incident. All names and addresses come from that exercise.

## 1. Executive summary

On 10 November 2026 at 18:22 UTC, the Windows workstation **DESKTOP-5OMVI3L (10.11.10.147)**, used by **edward.winslow**, began sending HTTP POST requests to **93.152.209[.]36** every 60 seconds. This matches the NetSupport RAT alert that triggered the investigation. The beaconing continued for at least 2 hours (about 125 check-ins) until the end of the capture.

Shortly before the first beacon, the host retrieved a **PowerShell script disguised as a web page** from vericheckusgo[.]com, and then downloaded a file named `5555.mp4` from the same server. The "video" is a valid MP4 container that also contains a marker used by the script's own decryption routine, which suggests a hidden payload.

**Assessment:** True positive. The host is compromised and should be isolated. Confidence is high for the command-and-control communication and medium for the exact delivery chain (see section 9).

## 2. Scope and environment

| Item | Value |
|---|---|
| Evidence | One packet capture (pcap) of the infected host |
| Network | 10.11.10.0/24, domain theluckyturkey[.]com |
| Domain controller | LUCKYTURKEY-DC (10.11.10.10) |
| Alert | NetSupport RAT to 93.152.209[.]36 on port 443 |
| Analysis environment | Linux (GitHub Codespaces) with tshark; no files were executed |

## 3. Key findings

| Question | Finding | Evidence |
|---|---|---|
| Date and start time of the RAT traffic | 2026-11-10, 18:22:07 UTC (first packet to the C2 server) | evidence/01 |
| IP address of infected client | 10.11.10.147 | evidence/01 |
| MAC address | 00:12:f0:e5:17:43 | evidence/02 |
| Host name | DESKTOP-5OMVI3L | evidence/03, 04 |
| User account | edward.winslow | evidence/03 |

## 4. Timeline (UTC, 10 November 2026)

| Time | Event | Evidence |
|---|---|---|
| 18:19:52 | Host starts up and contacts the domain controller (normal) | evidence/05 |
| 18:20:30 | User browses Google services | evidence/07 |
| 18:20:43 | Browser connects to crownherliving[.]com, then adsmanagertgo[.]click | evidence/08, 10 |
| 18:21:49 | HTTP GET to vericheckusgo[.]com (96.62.224[.]200); response is a 15,995-byte script labelled text/html | evidence/06, 09 |
| 18:21:52 | TLS connection to www.python.org | evidence/12 |
| 18:21:59 | HTTP GET http://96.62.224[.]200/5555.mp4 (6,045,311 bytes, video/mp4) | evidence/06, 09 |
| 18:22:07 | First connection to 93.152.209[.]36; first POST /fakeurl.htm | evidence/01, 06 |
| 18:23 to 20:24 | POST /fakeurl.htm repeats about every 60 seconds; last beacon 20:24:25 | evidence/11 |

![Beacon timeline](../screenshots/beacon-timeline.png)

## 5. Technical analysis

### 5.1 Command-and-control beaconing
The host sent HTTP POST requests to `/fakeurl.htm` on 93.152.209[.]36, port 443, about 125 times at a median interval of 60 seconds. The traffic was plain HTTP on port 443, which is normally used for encrypted HTTPS. Regular timing is typical of automated check-ins. The `/fakeurl.htm` path is a known pattern for NetSupport RAT, which supports the alert, although this analysis did not independently identify the malware family.

### 5.2 Loader delivered as a web page
The response from vericheckusgo[.]com was labelled `text/html` but contained a **PowerShell script**. Reading the script (never running it) showed that it:
- exits if the computer name matches certain patterns (for example names containing "CLEAN"), a common way to avoid analysts' test machines;
- hides its own console window;
- checks for a marker file named `.ch_d5855b208b12` in the ProgramData folder, to avoid infecting a host twice;
- contains a large Base64 block that decodes to a Python script.

### 5.3 Hidden Python stage
The decoded Python script (3,681 bytes) contains:
- the URL `http://96.62.224[.]200/5555.mp4`;
- download addresses for the embeddable Python 3.12.7 packages on python.org (amd64 and win32);
- a function that looks for a 4-byte marker (`1A 1D FA 00`) and decrypts the data that follows.

The TLS connection to python.org at 18:21:52 is consistent with the script fetching Python.

### 5.4 The "video"
`5555.mp4` is identified as a valid MP4 by the `file` command. The decryption marker from the script appears at byte 2,986 of the 6,045,311-byte file. This is a strong indicator of an encrypted payload hidden inside a real video. The payload was **not decrypted**, so its contents are unknown.

### 5.5 What the pcap does not show
No separate executable download was visible between the "video" and the first beacon. The step connecting the downloaded files to the RAT is therefore inferred from timing and the loader's design, not directly observed.

## 6. Indicators of compromise (defanged)

| Type | Indicator | Context | Confidence |
|---|---|---|---|
| IP | 93.152.209[.]36 | C2 server; POST /fakeurl.htm every 60 s | High |
| IP | 96.62.224[.]200 | Hosts the loader script and 5555.mp4 | High |
| Domain | vericheckusgo[.]com | Served the PowerShell loader as a web page | High |
| URL | hxxp://96.62.224[.]200/5555.mp4 | MP4 with hidden-payload marker | High |
| Domain | crownherliving[.]com (66.223.49[.]89) | Contacted 18:20:43; role unconfirmed | Low |
| Domain | adsmanagertgo[.]click | Contacted 18:20:44; role unconfirmed | Low |
| SHA-256 | 998778d2ccb8b0fea3c24388cc29b48f836167f63c452e24520683ea90596409 | Loader script | High |
| SHA-256 | 28982b1bb2c69394cb2fe0b77e1452f36ffc919f3af32ff4b74fb82cc42e2082 | 5555.mp4 | High |
| File | ProgramData\.ch_d5855b208b12 | Infection marker checked by the loader | Medium |
| Folder | .v16c936eb5ae | Data folder name in the Python stage | Medium |

www.python.org, Microsoft and Google domains are legitimate and are not indicators.

## 7. MITRE ATT&CK mapping

| Tactic | Technique | Basis | Confidence |
|---|---|---|---|
| Initial Access | T1189 Drive-by Compromise | Browsing activity followed by the loader download | Suspected |
| Execution | T1059.001 PowerShell | Loader script content | Medium |
| Execution | T1059.006 Python | Embedded Python stage | Medium |
| Defense Evasion | T1027 Obfuscated Files or Information | Base64 layering, encrypted blob | High |
| Defense Evasion | T1036 Masquerading | Script served as text/html; payload inside an MP4 | High |
| Defense Evasion | T1564.003 Hidden Window | Console window hidden by the script | High |
| Defense Evasion | T1480 Execution Guardrails | Computer-name check | Medium |
| Command and Control | T1219 Remote Access Software | NetSupport RAT alert and beaconing | High |
| Command and Control | T1071.001 Web Protocols | HTTP POST beacons | High |
| Command and Control | T1571 Non-Standard Port | HTTP traffic on port 443 | High |
| Command and Control | T1105 Ingress Tool Transfer | Download of 5555.mp4 | Medium |

## 8. Recommendations

**Immediate**
1. Isolate DESKTOP-5OMVI3L (10.11.10.147) from the network.
2. Block 93.152.209[.]36, 96.62.224[.]200, vericheckusgo[.]com, crownherliving[.]com and adsmanagertgo[.]click at the firewall, proxy and DNS.
3. Reset the password of edward.winslow and review that account's recent sign-ins.

**Short term**
4. Search other hosts' DNS, proxy and firewall logs for the IOCs above and for POST requests to `/fakeurl.htm`.
5. Check the host for the ProgramData marker file and for NetSupport client files, then reimage the machine if compromise is confirmed.
6. Review browser and ad-blocking controls, and brief users on malicious ads and fake verification pages.

## 9. Confidence and limitations
- High confidence: the infected host details and the C2 beaconing.
- Medium confidence: the loader and Python stage, which were read but never run.
- Not confirmed: the initial click that started the chain, the contents of the hidden payload, and the exact link between the downloaded files and the RAT.
- Not assessed: data theft or movement to other hosts. A full investigation would also need host logs and endpoint data.

## 10. Method and evidence index
Analysis used `tshark` and `capinfos` on the pcap, plus Python to read the extracted files as text. Nothing was executed.

| File | Contents |
|---|---|
| evidence/00-capture-summary.txt | Capture overview |
| evidence/01-first-contact-with-c2.txt | First packets to the C2 server |
| evidence/02-mac-address.txt | MAC address of the infected host |
| evidence/03-kerberos-names.txt | Host and user names (Kerberos) |
| evidence/04-hostname-nbns.txt | Host name confirmation (NetBIOS) |
| evidence/05-dns-queries.txt | DNS lookups |
| evidence/06-http-requests.txt | HTTP requests |
| evidence/07-tls-sites.txt | HTTPS sites (TLS handshake names) |
| evidence/08-suspicious-dns.txt | DNS answers for suspicious domains |
| evidence/09-suspicious-http-responses.txt | Responses for the page and the MP4 |
| evidence/10-tls-suspicious-window.txt | HTTPS sites near the infection time |
| evidence/11-beacons.txt | Timestamps of every beacon |
| evidence/12-connections-infection-window.txt | New connections 18:21 to 18:22 |
| evidence/13-mp4-hash.txt | SHA-256 of 5555.mp4 |
| evidence/14-loader-hash.txt | SHA-256 of the loader script |
| evidence/15-hidden-blob-check.txt | Search for the marker inside the MP4 |

## 11. Source and attribution
The packet capture comes from Malware-Traffic-Analysis.net (Brad Duncan), exercise "The Lucky Turkey", 2026-11-10. The pcap and the extracted files are **not** included in this repository.