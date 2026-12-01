import os
import random
from datetime import datetime, timedelta

LOG_DIR = "logs"
DEFAULT_LOG_FILE = os.path.join(LOG_DIR, "access.log")


def generate_sample_log(filepath: str = DEFAULT_LOG_FILE) -> str:
    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    base_time = datetime(2026, 12, 1, 8, 0, 0)

    normal_ips = ["192.168.1.10", "192.168.1.24", "10.0.0.15", "172.16.0.8"]
    attacker_ip = "203.0.113.77"
    scanner_ip = "198.51.100.42"

    endpoints = [
        ("GET", "/api/v1/books", 200),
        ("GET", "/api/v1/status", 200),
        ("POST", "/api/v1/checkout", 201),
        ("GET", "/dashboard", 200),
        ("GET", "/api/v1/reports", 500),
        ("GET", "/api/v1/sync", 503),
    ]

    entries = []
    # 1. Normal traffic + occasional 5xx errors
    for i in range(45):
        ts = (base_time + timedelta(seconds=i * 15)).strftime("%Y-%m-%d %H:%M:%S")
        ip = random.choice(normal_ips)
        method, path, status = random.choices(
            endpoints, weights=[35, 25, 15, 15, 6, 4], k=1
        )[0]
        entries.append(f'{ts} | {ip} | {method} | {path} | {status}')

    # 2. Simulated Brute-Force Attack (12 failed logins in 1 minute)
    for i in range(12):
        ts = (base_time + timedelta(minutes=12, seconds=i * 4)).strftime("%Y-%m-%d %H:%M:%S")
        entries.append(f'{ts} | {attacker_ip} | POST | /api/v1/auth/login | 401')

    # 3. Simulated Endpoint Enumeration / Forbidden Probing
    probe_paths = ["/admin", "/.env", "/config.php", "/wp-admin", "/server-status", "/backup.zip"]
    for i, path in enumerate(probe_paths):
        ts = (base_time + timedelta(minutes=15, seconds=i * 3)).strftime("%Y-%m-%d %H:%M:%S")
        entries.append(f'{ts} | {scanner_ip} | GET | {path} | 403')

    random.shuffle(entries)
    entries.sort(key=lambda line: line.split(" | ")[0])

    with open(filepath, "w", encoding="utf-8") as f:
        for line in entries:
            f.write(line + "\n")

    return filepath
