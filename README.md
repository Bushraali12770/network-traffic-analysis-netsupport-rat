# 🔎 Network Traffic Analysis: NetSupport RAT Incident Report

A SOC-style investigation of a packet capture from a compromised Windows workstation. Starting from a single alert (NetSupport RAT beaconing to 93.152.209[.]36), I identified the infected host, reconstructed the timeline, analysed the loader that delivered the malware, extracted indicators of compromise and mapped the activity to MITRE ATT&CK.

**👉 Read the full report: [report/incident-report.md](report/incident-report.md)**

![Beacon timeline](screenshots/beacon-timeline.png)

## Key findings
- Infected host: **10.11.10.147** (DESKTOP-5OMVI3L), user **edward.winslow**
- C2 beaconing to **93.152.209[.]36** every 60 seconds for 2+ hours (about 125 check-ins)
- A **PowerShell loader disguised as a web page** was delivered from vericheckusgo[.]com
- A "video" (`5555.mp4`) contained a marker for a hidden, encrypted payload
- IOCs, MITRE ATT&CK mapping and response recommendations are in the report

## Skills demonstrated
Packet analysis (tshark), incident timeline reconstruction, host identification (Kerberos, NBNS, MAC), IOC extraction and hashing, safe static analysis of an obfuscated loader, MITRE ATT&CK mapping, incident report writing, honest confidence levels

## Repository contents
- `report/` incident report
- `evidence/` outputs of each analysis step
- `scripts/` beacon chart script
- `screenshots/` charts

## Safety
This repo contains no malware and no pcap. The analysis was done on Linux and nothing from the capture was executed.

## Source
Exercise "The Lucky Turkey" (2026-11-10) from [Malware-Traffic-Analysis.net](https://malware-traffic-analysis.net/) by Brad Duncan. This is a training exercise, not a real incident.

## Author
Bushra, MSc Applied Cybersecurity, Heriot-Watt University Dubai