# Advance Cybersecurity Toolkit (Python)

A modular collection of offensive and defensive cybersecurity utilities built in Python (**Projects 17–30**), centered around a unified CLI dashboard (`23_Unified_Toolkit/toolkit.py`) with audit logging (`logs/toolkit_audit`).

**Author:** Alpa Meherkar

> **Authorized Use Only:** These tools are intended for authorized security testing, lab environments, incident response, and educational research. Always obtain explicit permission before scanning, sniffing, or testing any network, host, or application.

## Repository Structure

| # | Folder | Focus Area |
| :--- | :--- | :--- |
| 17 | `17_Dynamic_ARP_Spoof_Detector` | Layer-2 ARP spoofing detection |
| 18 | `18_Custom_File_Encryptor` | Custom file encryption & secure vault utilities |
| 19 | `19_TCP_Port_Scanner` | TCP port discovery |
| 20 | `20_Web_Directory_Fuzzer` | HTTP directory & path enumeration |
| 21 | `21_Subdomain_Enumerator` | Subdomain discovery |
| 22 | `22_Head_Auditor` | HTTP response header auditing |
| 23 | `23_Unified_Toolkit` | Central CLI dashboard (`toolkit.py`) & `TOOL_REGISTRY` |
| 24 | `24_Web_Vuln_Scanner` | Automated web vulnerability & misconfiguration checks |
| 25 | `25_File_Integrity_Monitor` | Real-time file integrity monitoring (FIM) |
| 26 | `26_SSL_TLS_Auditor` | SSL/TLS certificate & cipher suite inspection |
| 27 | `27_Packet_Sniffer` | Packet capture & protocol analysis (`TOOL_REGISTRY` `"7"`) |
| 28 | `28_JWT_Auditor` | JWT inspection & security auditing (`TOOL_REGISTRY` `"8"`) |
| 29 | `29_IR_Triage` | Incident response triage & artifact collection (`TOOL_REGISTRY` `"9"`) |
| 30 | `30_Race_Condition_Tester` | Concurrent HTTP burst & race-condition testing (`TOOL_REGISTRY` `"10"`) |
| — | `logs` | Runtime audit logs (`toolkit_audit`) |

## Getting Started

1. **Clone the repository:**
   ```powershell
   git clone [https://github.com/](https://github.com/)alpameherkar22/Advance-Cybersecurity-Toolkit-Python.git
   cd Advance-Cybersecurity-Toolkit-Python
