"""Command-line interface for Aegis Log IDS."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from dashboard import render_html_dashboard
from detectors import AnalysisSummary, analyze_lines, generate_demo_log


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="aegis-log-ids",
        description="Blue-team web access & SSH log anomaly and intrusion detection engine.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    analyze_cmd = sub.add_parser("analyze", help="Analyze a log file for intrusion indicators.")
    analyze_cmd.add_argument("logfile", type=Path, help="Path to access or auth log file.")
    analyze_cmd.add_argument("--format", choices=("text", "json", "html"), default="text")
    analyze_cmd.add_argument("--output", type=Path, default=None, help="Output file path.")
    analyze_cmd.add_argument("--brute-threshold", type=int, default=5)
    analyze_cmd.add_argument("--enum-threshold", type=int, default=8)
    analyze_cmd.add_argument("--fail-on-alerts", action="store_true")

    demo_cmd = sub.add_parser("demo-log", help="Generate a realistic sample attack log.")
    demo_cmd.add_argument("--output", type=Path, default=Path("sample_security.log"))
    return parser


def format_text(summary: AnalysisSummary, source_label: str) -> str:
    lines = [
        f"Aegis Log IDS | source={source_label} | lines={summary.total_lines} | parsed={summary.parsed_events}",
        f"Alerts: {len(summary.alerts)} | Severity={summary.severity_counts}",
    ]
    if summary.ip_risk_ranking:
        lines.append("\nTop Risky IPs:")
        for item in summary.ip_risk_ranking[:5]:
            lines.append(
                f"  - {item['ip']} (score={item['risk_score']}, alerts={item['alert_count']}, rules={','.join(item['rules'])})"
            )
    if summary.alerts:
        lines.append("\nDetected Threats:")
        for idx, alert in enumerate(summary.alerts, start=1):
            lines.append(
                f"  {idx}. [{alert.severity}] {alert.rule_id} {alert.title} | IP={alert.source_ip}\n"
                f"     Evidence: {alert.evidence}"
            )
    else:
        lines.append("\nOK: No suspicious activity detected.")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "demo-log":
        args.output.write_text(generate_demo_log(), encoding="utf-8")
        print(f"Sample log written to {args.output}")
        return 0

    if not args.logfile.is_file():
        print(f"Error: log file not found: {args.logfile}", file=sys.stderr)
        return 2

    lines = args.logfile.read_text(encoding="utf-8", errors="ignore").splitlines()
    summary = analyze_lines(
        lines,
        brute_force_threshold=args.brute_threshold,
        enum_404_threshold=args.enum_threshold,
    )

    if args.format == "json":
        rendered = json.dumps(summary.to_dict(), indent=2)
    elif args.format == "html":
        rendered = render_html_dashboard(summary, str(args.logfile))
    else:
        rendered = format_text(summary, str(args.logfile))

    if args.output is not None:
        args.output.write_text(rendered, encoding="utf-8")
        print(f"Report written to {args.output}")
    else:
        print(rendered)

    if args.fail_on_alerts and summary.alerts:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
