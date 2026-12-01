# LogWatch-Sec — Server & Access Log Security Analyzer

A modular, zero-dependency command-line security log analyzer built with Python 3. Designed to parse structured server access logs via regular expressions, flag suspicious IP patterns (such as brute-force login attempts and unauthorized endpoint probing), export audit reports in JSON and CSV formats, and provide a bilingual terminal interface (`EN` / `ID`).

## Key Features
- **Regex Log Parsing & Validation:** Extracts timestamps, source IP addresses, HTTP methods, endpoints, and status codes while counting malformed lines gracefully.
- **Suspicious IP & Threat Detection:** Aggregates failed/unauthorized responses (`401` / `403`) against a configurable threshold and classifies severity levels (`MEDIUM` / `HIGH`).
- **Traffic & Error Breakdown:** Summarizes total requests, unique source IPs, `5xx` server errors, and HTTP status distributions.
- **JSON & CSV Audit Exports:** Generates timestamped `security_audit_*.json` and `suspicious_ips_*.csv` reports inside `reports/`.
- **Bilingual CLI (`EN` / `ID`) & Unit Tests:** Supports runtime language switching in the terminal and includes automated `unittest` coverage in `test_analyzer.py`.

## Project Structure
```text
logwatch-sec/
├── main.py              # Bilingual CLI interface and interactive audit workflow
├── analyzer_engine.py   # Regex parser, threat detection logic, & JSON/CSV exporters
├── sample_generator.py  # Realistic sample access log generator with simulated attacks
├── test_analyzer.py     # Automated unit tests using Python's unittest
├── logs/                # Generated or input log files (git-ignored)
└── reports/             # Exported JSON and CSV audit reports (git-ignored)
```

## Quick Start (Ubuntu / Linux)
1. **Clone the repository:**
   ```bash
   git clone [https://github.com/azkafazapranajaya2007-cell/logwatch-sec.git](https://github.com/azkafazapranajaya2007-cell/logwatch-sec.git)
   cd logwatch-sec
   ```
2. **Run the application** (requires Python 3.8+):
   ```bash
   python3 main.py
   ```
3. **Run the automated unit tests:**
   ```bash
   python3 -m unittest discover -v
   ```

## Sample Terminal Output
```text
==============================================================================
  LOGWATCH-SEC — SERVER & ACCESS LOG SECURITY ANALYZER
  Language: ENGLISH [EN] | Threshold: 5
==============================================================================

>> SECURITY & TRAFFIC AUDIT SUMMARY
  Total Valid Requests : 63
  Unique Source IPs    : 6
  Server Errors (5xx)  : 6
  Malformed Lines      : 0
  HTTP Status Breakdown: {200: 36, 201: 4, 401: 12, 403: 6, 500: 3, 503: 2}

>> DETECTED SUSPICIOUS IPs (BRUTE-FORCE / PROBING)
IP ADDRESS         | ATTEMPTS  | SEVERITY  | WINDOW (FIRST -> LAST)
----------------------------------------------------------------------------------
203.0.113.77       | 12        | HIGH      | 2026-12-01 08:12:00 -> 2026-12-01 08:12:44
198.51.100.42      | 6         | MEDIUM    | 2026-12-01 08:15:00 -> 2026-12-01 08:15:15
----------------------------------------------------------------------------------
```
