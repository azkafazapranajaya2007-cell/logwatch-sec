import os
import sys
from analyzer_engine import LogSecurityAnalyzer, LogAnalyzerException
from sample_generator import generate_sample_log, DEFAULT_LOG_FILE

RESET = "\033[0m"
BOLD = "\033[1m"
CYAN = "\033[96m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
DIM = "\033[2m"

TEXTS = {
    "EN": {
        "title": "LOGWATCH-SEC — SERVER & ACCESS LOG SECURITY ANALYZER",
        "lang": "Language: ENGLISH [EN]",
        "menu": [
            "1. Generate Sample Server Log (logs/access.log)",
            "2. Analyze Log File (Default or Custom Path)",
            "3. Configure Brute-Force Threshold",
            "4. Export Security Audit Report (JSON + CSV)",
            "5. Switch Language (EN <-> ID)",
            "0. Exit"
        ],
        "choose": "Select option: ",
        "prompt_path": f"Enter log file path [default: {DEFAULT_LOG_FILE}]: ",
        "prompt_thresh": "Enter failed-attempt threshold (integer >= 2): ",
        "succ_gen": "Sample log generated at:",
        "succ_thresh": "Brute-force threshold updated to:",
        "succ_export": "Security reports exported successfully:",
        "summary_hdr": "SECURITY & TRAFFIC AUDIT SUMMARY",
        "threat_hdr": "DETECTED SUSPICIOUS IPs (BRUTE-FORCE / PROBING)",
        "no_threats": "No suspicious IP activity exceeded the threshold.",
        "err_FILE_NOT_FOUND": "Error: Log file not found.",
        "err_NO_VALID_RECORDS": "Error: No valid log entries matched expected format.",
        "err_NO_DATA_LOADED": "Error: Please analyze a log file first before exporting.",
        "err_num": "Input Error: Please enter a valid integer.",
        "invalid": "Invalid menu selection.",
        "pause": "\nPress [Enter] to continue...",
        "bye": "Exiting LogWatch-Sec. Stay secure!"
    },
    "ID": {
        "title": "LOGWATCH-SEC — ANALISIS KEAMANAN LOG SERVER & AKSES",
        "lang": "Bahasa: INDONESIA [ID]",
        "menu": [
            "1. Buat Contoh Log Server (logs/access.log)",
            "2. Analisis File Log (Default atau Path Kustom)",
            "3. Atur Ambang Batas Deteksi Brute-Force",
            "4. Ekspor Laporan Audit Keamanan (JSON + CSV)",
            "5. Ganti Bahasa / Switch Language (ID <-> EN)",
            "0. Keluar"
        ],
        "choose": "Pilih menu: ",
        "prompt_path": f"Masukkan path file log [default: {DEFAULT_LOG_FILE}]: ",
        "prompt_thresh": "Masukkan batas gagal login (angka bulat >= 2): ",
        "succ_gen": "Contoh log berhasil dibuat di:",
        "succ_thresh": "Ambang batas brute-force diperbarui menjadi:",
        "succ_export": "Laporan keamanan berhasil diekspor:",
        "summary_hdr": "RINGKASAN AUDIT TRAFIK & KEAMANAN",
        "threat_hdr": "IP MENCURIGAKAN TERDETEKSI (BRUTE-FORCE / PROBING)",
        "no_threats": "Tidak ada aktivitas IP mencurigakan yang melewati batas.",
        "err_FILE_NOT_FOUND": "Error: File log tidak ditemukan.",
        "err_NO_VALID_RECORDS": "Error: Tidak ada baris log yang sesuai format.",
        "err_NO_DATA_LOADED": "Error: Silakan analisis file log terlebih dahulu sebelum ekspor.",
        "err_num": "Error Input: Harap masukkan angka bulat yang valid.",
        "invalid": "Pilihan menu tidak valid.",
        "pause": "\nTekan [Enter] untuk melanjutkan...",
        "bye": "Keluar dari LogWatch-Sec. Tetap aman!"
    }
}


class LogWatchCLI:
    def __init__(self):
        self.analyzer = LogSecurityAnalyzer(brute_force_threshold=5)
        self.lang = "EN"

    def t(self, key: str):
        return TEXTS[self.lang][key]

    def clear(self):
        os.system("cls" if os.name == "nt" else "clear")

    def pause(self):
        input(f"{DIM}{self.t('pause')}{RESET}")

    def header(self):
        self.clear()
        print(f"{CYAN}{BOLD}{'=' * 78}{RESET}")
        print(f"{CYAN}{BOLD}  {self.t('title')}{RESET}")
        print(f"{YELLOW}  {self.t('lang')} | Threshold: {self.analyzer.brute_force_threshold}{RESET}")
        print(f"{CYAN}{BOLD}{'=' * 78}{RESET}\n")

    def render_summary(self, summary: dict):
        print(f"\n{GREEN}{BOLD}>> {self.t('summary_hdr')}{RESET}")
        print(f"  Total Valid Requests : {BOLD}{summary['total_requests']}{RESET}")
        print(f"  Unique Source IPs    : {BOLD}{summary['unique_ips']}{RESET}")
        print(f"  Server Errors (5xx)  : {RED}{summary['server_error_count']}{RESET}")
        print(f"  Malformed Lines      : {DIM}{summary['malformed_lines']}{RESET}")
        print(f"  HTTP Status Breakdown: {summary['status_breakdown']}")

        print(f"\n{RED}{BOLD}>> {self.t('threat_hdr')}{RESET}")
        threats = summary["suspicious_ips"]
        if not threats:
            print(f"  {GREEN}{self.t('no_threats')}{RESET}")
            return

        print(f"{BOLD}{'IP ADDRESS':<18} | {'ATTEMPTS':<9} | {'SEVERITY':<9} | {'WINDOW (FIRST -> LAST)'}{RESET}")
        print("-" * 82)
        for item in threats:
            sev_color = RED if item["severity"] == "HIGH" else YELLOW
            print(
                f"{item['ip']:<18} | {item['failed_attempts']:<9} | "
                f"{sev_color}{item['severity']:<9}{RESET} | {item['first_seen']} -> {item['last_seen']}"
            )
        print("-" * 82)

    def run(self):
        while True:
            self.header()
            for item in self.t("menu"):
                print(f"  {item}")
            choice = input(f"\n{BOLD}{self.t('choose')}{RESET}").strip()

            try:
                if choice == "1":
                    path = generate_sample_log()
                    print(f"\n{GREEN}{self.t('succ_gen')} {CYAN}{path}{RESET}")
                    self.pause()

                elif choice == "2":
                    path = input(f"\n{self.t('prompt_path')}").strip() or DEFAULT_LOG_FILE
                    summary = self.analyzer.parse_file(path)
                    self.render_summary(summary)
                    self.pause()

                elif choice == "3":
                    val = int(input(f"\n{self.t('prompt_thresh')}"))
                    if val < 2:
                        raise ValueError()
                    self.analyzer.brute_force_threshold = val
                    print(f"\n{GREEN}{self.t('succ_thresh')} {val}{RESET}")
                    self.pause()

                elif choice == "4":
                    j_path, c_path = self.analyzer.export_audit_report()
                    print(f"\n{GREEN}{self.t('succ_export')}{RESET}")
                    print(f"  JSON: {CYAN}{j_path}{RESET}")
                    print(f"  CSV : {CYAN}{c_path}{RESET}")
                    self.pause()

                elif choice == "5":
                    self.lang = "ID" if self.lang == "EN" else "EN"

                elif choice == "0":
                    print(f"\n{GREEN}{self.t('bye')}{RESET}")
                    sys.exit(0)

                else:
                    print(f"{RED}{self.t('invalid')}{RESET}")
                    self.pause()

            except ValueError:
                print(f"\n{RED}{self.t('err_num')}{RESET}")
                self.pause()
            except LogAnalyzerException as exc:
                print(f"\n{RED}{self.t(f'err_{exc}')}{RESET}")
                self.pause()


if __name__ == "__main__":
    LogWatchCLI().run()

