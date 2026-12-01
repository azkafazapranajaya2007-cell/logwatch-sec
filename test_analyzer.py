import os
import tempfile
import unittest
from analyzer_engine import LogSecurityAnalyzer, LogAnalyzerException
from sample_generator import generate_sample_log


class TestLogSecurityAnalyzer(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.log_path = os.path.join(self.temp_dir.name, "test_access.log")
        generate_sample_log(self.log_path)
        self.analyzer = LogSecurityAnalyzer(brute_force_threshold=5)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_parse_and_detect_threats(self):
        summary = self.analyzer.parse_file(self.log_path)
        self.assertEqual(summary["total_requests"], 63)
        self.assertEqual(len(summary["suspicious_ips"]), 2)
        self.assertEqual(summary["suspicious_ips"][0]["ip"], "203.0.113.77")
        self.assertEqual(summary["suspicious_ips"][0]["severity"], "HIGH")

    def test_export_reports(self):
        self.analyzer.parse_file(self.log_path)
        json_out, csv_out = self.analyzer.export_audit_report(output_dir=self.temp_dir.name)
        self.assertTrue(os.path.exists(json_out))
        self.assertTrue(os.path.exists(csv_out))

    def test_missing_file_raises_exception(self):
        with self.assertRaises(LogAnalyzerException) as ctx:
            self.analyzer.parse_file("non_existent.log")
        self.assertEqual(str(ctx.exception), "FILE_NOT_FOUND")


if __name__ == "__main__":
    unittest.main(verbosity=2)
