"""Unit tests for Aegis Log IDS."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from aegis_cli import main
from dashboard import render_html_dashboard
from detectors import analyze_lines, generate_demo_log


class TestAegisLogIDS(unittest.TestCase):
    def test_detects_sqli_xss_lfi_scanner_and_ssh_bruteforce(self) -> None:
        demo_lines = generate_demo_log().splitlines()
        summary = analyze_lines(demo_lines)

        rule_ids = {a.rule_id for a in summary.alerts}
        self.assertIn("AEGIS-WEB-001", rule_ids)
        self.assertIn("AEGIS-WEB-002", rule_ids)
        self.assertIn("AEGIS-WEB-003", rule_ids)
        self.assertIn("AEGIS-WEB-004", rule_ids)
        self.assertIn("AEGIS-BOT-001", rule_ids)
        self.assertIn("AEGIS-BURST-404", rule_ids)
        self.assertIn("AEGIS-SSH-001", rule_ids)
        self.assertGreaterEqual(len(summary.ip_risk_ranking), 3)

    def test_benign_traffic_produces_zero_alerts(self) -> None:
        clean_lines = [
            '192.0.2.5 - - [06/Dec/2026:12:00:00 +0800] "GET /index.html HTTP/1.1" 200 1024 "-" "Mozilla/5.0"',
            '192.0.2.5 - - [06/Dec/2026:12:00:02 +0800] "GET /about HTTP/1.1" 200 2048 "-" "Mozilla/5.0"',
        ]
        summary = analyze_lines(clean_lines)
        self.assertEqual(summary.alerts, [])
        self.assertEqual(summary.parsed_events, 2)

    def test_cli_generates_json_and_html_dashboard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log_path = root / "demo.log"
            json_out = root / "report.json"
            html_out = root / "report.html"

            self.assertEqual(main(["demo-log", "--output", str(log_path)]), 0)
            self.assertEqual(main(["analyze", str(log_path), "--format", "json", "--output", str(json_out)]), 0)
            self.assertEqual(main(["analyze", str(log_path), "--format", "html", "--output", str(html_out)]), 0)

            payload = json.loads(json_out.read_text(encoding="utf-8"))
            self.assertGreater(payload["total_alerts"], 0)
            html_text = html_out.read_text(encoding="utf-8")
            self.assertIn("Aegis Log IDS", html_text)
            self.assertIn("Top Suspicious Source IPs", html_text)


if __name__ == "__main__":
    unittest.main()
