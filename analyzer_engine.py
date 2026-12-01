import csv
import json
import os
import re
from collections import Counter, defaultdict
from datetime import datetime

REPORT_DIR = "reports"

LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s*\|\s*"
    r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s*\|\s*"
    r"(?P<method>[A-Z]+)\s*\|\s*"
    r"(?P<endpoint>\S+)\s*\|\s*"
    r"(?P<status>\d{3})$"
)


class LogAnalyzerException(Exception):
    """Custom exception for log parsing and audit operations."""
    pass


class LogSecurityAnalyzer:
    def __init__(self, brute_force_threshold: int = 5):
        self.brute_force_threshold = brute_force_threshold
        self.records = []
        self.malformed_lines = 0

    def parse_file(self, filepath: str) -> dict:
        if not os.path.exists(filepath):
            raise LogAnalyzerException("FILE_NOT_FOUND")

        self.records = []
        self.malformed_lines = 0

        with open(filepath, "r", encoding="utf-8") as f:
            for line in f:
                cleaned = line.strip()
                if not cleaned:
                    continue
                match = LOG_PATTERN.match(cleaned)
                if match:
                    data = match.groupdict()
                    data["status"] = int(data["status"])
                    self.records.append(data)
                else:
                    self.malformed_lines += 1

        if not self.records:
            raise LogAnalyzerException("NO_VALID_RECORDS")

        return self.generate_summary()

    def generate_summary(self) -> dict:
        if not self.records:
            raise LogAnalyzerException("NO_DATA_LOADED")

        total_requests = len(self.records)
        status_counts = Counter(r["status"] for r in self.records)
        ip_counts = Counter(r["ip"] for r in self.records)
        endpoint_counts = Counter(r["endpoint"] for r in self.records)

        auth_failures = defaultdict(list)
        server_errors = []

        for r in self.records:
            if r["status"] in (401, 403):
                auth_failures[r["ip"]].append(r)
            if r["status"] >= 500:
                server_errors.append(r)

        suspicious_ips = []
        for ip, events in auth_failures.items():
            if len(events) >= self.brute_force_threshold:
                suspicious_ips.append({
                    "ip": ip,
                    "failed_attempts": len(events),
                    "first_seen": events[0]["timestamp"],
                    "last_seen": events[-1]["timestamp"],
                    "threat_type": "Brute-Force / Unauthorized Probing",
                    "severity": "HIGH" if len(events) >= 10 else "MEDIUM"
                })

        suspicious_ips.sort(key=lambda x: x["failed_attempts"], reverse=True)

        return {
            "total_requests": total_requests,
            "malformed_lines": self.malformed_lines,
            "unique_ips": len(ip_counts),
            "status_breakdown": dict(sorted(status_counts.items())),
            "top_ips": ip_counts.most_common(5),
            "top_endpoints": endpoint_counts.most_common(5),
            "suspicious_ips": suspicious_ips,
            "server_error_count": len(server_errors),
        }

    def export_audit_report(self, output_dir: str = REPORT_DIR) -> tuple[str, str]:
        summary = self.generate_summary()
        os.makedirs(output_dir, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")

        json_path = os.path.join(output_dir, f"security_audit_{stamp}.json")
        csv_path = os.path.join(output_dir, f"suspicious_ips_{stamp}.csv")

        with open(json_path, "w", encoding="utf-8") as jf:
            json.dump(summary, jf, indent=4)

        with open(csv_path, "w", newline="", encoding="utf-8") as cf:
            writer = csv.DictWriter(
                cf,
                fieldnames=["ip", "failed_attempts", "first_seen", "last_seen", "threat_type", "severity"]
            )
            writer.writeheader()
            writer.writerows(summary["suspicious_ips"])

        return json_path, csv_path
