"""Log parsers and blue-team intrusion detection rules for Aegis Log IDS."""

from __future__ import annotations

import re
import urllib.parse
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Iterable


ACCESS_LOG_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<timestamp>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)\s+HTTP/[^"]+"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\S+)'
    r'(?:\s+"[^"]*"\s+"(?P<ua>[^"]*)")?'
)

SSH_FAILED_RE = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+\S+\s+sshd\[\d+\]:\s+"
    r"(?:Failed password|Invalid user)\s+(?:for\s+(?:invalid user\s+)?)?(?P<user>\S+)\s+from\s+(?P<ip>\d+\.\d+\.\d+\.\d+)"
)

PAYLOAD_SIGNATURES: tuple[tuple[str, str, str, re.Pattern[str]], ...] = (
    (
        "AEGIS-WEB-001",
        "SQL Injection Probe",
        "HIGH",
        re.compile(
            r"(?i)(?:union\s+select|select\s+.*\s+from|or\s+1\s*=\s*1|'\s*or\s*'1'\s*=\s*'1|sleep\(\d+\)|benchmark\(|information_schema)"
        ),
    ),
    (
        "AEGIS-WEB-002",
        "Cross-Site Scripting (XSS) Payload",
        "HIGH",
        re.compile(r"(?i)(?:<script\b|javascript:|onerror\s*=|onload\s*=|<svg\b[^>]*onload)"),
    ),
    (
        "AEGIS-WEB-003",
        "Path Traversal / LFI Attempt",
        "CRITICAL",
        re.compile(r"(?i)(?:\.\./\.\./|/etc/passwd|/etc/shadow|boot\.ini|win\.ini|%2e%2e%2f)"),
    ),
    (
        "AEGIS-WEB-004",
        "Sensitive Config / Admin Probing",
        "MEDIUM",
        re.compile(r"(?i)(?:/\.env\b|/\.git/config|/wp-login\.php|/phpmyadmin|/actuator/env)"),
    ),
    (
        "AEGIS-WEB-005",
        "Command Injection Pattern",
        "CRITICAL",
        re.compile(r"(?i)(?:;\s*(?:cat|id|whoami|uname|wget|curl)\b|\|\s*(?:sh|bash)\b|\$\([^)]+\))"),
    ),
)

SCANNER_UA_RE = re.compile(r"(?i)(?:sqlmap|nikto|nuclei|masscan|nmap|dirbuster|gobuster|wpscan)")

SEVERITY_SCORE = {"CRITICAL": 35, "HIGH": 20, "MEDIUM": 10, "LOW": 5}
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


@dataclass(frozen=True)
class Alert:
    """Single security alert emitted by Aegis Log IDS."""

    rule_id: str
    title: str
    severity: str
    source_ip: str
    timestamp: str
    evidence: str
    recommendation: str

    def to_dict(self) -> dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class AnalysisSummary:
    """Aggregated statistics and findings for a log analysis run."""

    total_lines: int
    parsed_events: int
    alerts: list[Alert]
    ip_risk_ranking: list[dict[str, object]]
    severity_counts: dict[str, int]
    rule_counts: dict[str, int]

    def to_dict(self) -> dict[str, object]:
        return {
            "total_lines": self.total_lines,
            "parsed_events": self.parsed_events,
            "total_alerts": len(self.alerts),
            "severity_counts": self.severity_counts,
            "rule_counts": self.rule_counts,
            "ip_risk_ranking": self.ip_risk_ranking,
            "alerts": [a.to_dict() for a in self.alerts],
        }


def _parse_access_time(raw: str) -> datetime | None:
    try:
        return datetime.strptime(raw.split()[0], "%d/%b/%Y:%H:%M:%S")
    except ValueError:
        return None


def analyze_lines(
    lines: Iterable[str],
    brute_force_threshold: int = 5,
    enum_404_threshold: int = 8,
) -> AnalysisSummary:
    """Analyze mixed web access and SSH auth log lines for anomalies."""
    alerts: list[Alert] = []
    ip_404_times: dict[str, list[tuple[datetime | None, str]]] = defaultdict(list)
    ip_ssh_fails: dict[str, list[tuple[str, str]]] = defaultdict(list)
    total_lines = 0
    parsed_events = 0

    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        total_lines += 1

        access_match = ACCESS_LOG_RE.match(line)
        if access_match:
            parsed_events += 1
            ip = access_match.group("ip")
            ts = access_match.group("timestamp")
            method = access_match.group("method")
            raw_path = access_match.group("path")
            decoded_path = urllib.parse.unquote_plus(raw_path)
            status = int(access_match.group("status"))
            ua = access_match.group("ua") or ""

            for rule_id, title, severity, pattern in PAYLOAD_SIGNATURES:
                if pattern.search(decoded_path) or pattern.search(raw_path):
                    alerts.append(
                        Alert(
                            rule_id=rule_id,
                            title=title,
                            severity=severity,
                            source_ip=ip,
                            timestamp=ts,
                            evidence=f"{method} {raw_path[:120]} (HTTP {status})",
                            recommendation="Validate and sanitize inputs; block offending IP at WAF/reverse proxy if malicious.",
                        )
                    )

            if ua and SCANNER_UA_RE.search(ua):
                alerts.append(
                    Alert(
                        rule_id="AEGIS-BOT-001",
                        title="Automated Vulnerability Scanner User-Agent",
                        severity="MEDIUM",
                        source_ip=ip,
                        timestamp=ts,
                        evidence=f'UA="{ua[:100]}" on {method} {raw_path[:80]}',
                        recommendation="Rate-limit or block automated scanner signatures at the edge proxy.",
                    )
                )

            if status in (401, 403, 404):
                ip_404_times[ip].append((_parse_access_time(ts), ts))
            continue

        ssh_match = SSH_FAILED_RE.match(line)
        if ssh_match:
            parsed_events += 1
            ip = ssh_match.group("ip")
            ts = ssh_match.group("timestamp")
            user = ssh_match.group("user")
            ip_ssh_fails[ip].append((ts, user))

    for ip, events in ip_404_times.items():
        if len(events) >= enum_404_threshold:
            alerts.append(
                Alert(
                    rule_id="AEGIS-BURST-404",
                    title="Directory / Endpoint Enumeration Burst",
                    severity="MEDIUM",
                    source_ip=ip,
                    timestamp=events[-1][1],
                    evidence=f"{len(events)} failed/404 HTTP probes observed from {ip}",
                    recommendation="Enable fail2ban or nginx limit_req rate limiting for bursty 404 sources.",
                )
            )

    for ip, fails in ip_ssh_fails.items():
        if len(fails) >= brute_force_threshold:
            users = sorted({u for _, u in fails})[:5]
            alerts.append(
                Alert(
                    rule_id="AEGIS-SSH-001",
                    title="SSH Brute-Force / Credential Stuffing",
                    severity="HIGH",
                    source_ip=ip,
                    timestamp=fails[-1][0],
                    evidence=f"{len(fails)} failed SSH logins targeting users: {', '.join(users)}",
                    recommendation="Disable SSH password auth in favor of Ed25519 keys and jail IP via fail2ban.",
                )
            )

    alerts.sort(key=lambda a: (SEVERITY_ORDER.get(a.severity, 99), a.source_ip, a.rule_id))

    sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    rule_counts: Counter[str] = Counter()
    ip_scores: Counter[str] = Counter()
    ip_alert_counts: Counter[str] = Counter()
    ip_top_rules: dict[str, set[str]] = defaultdict(set)

    for alert in alerts:
        sev_counts[alert.severity] = sev_counts.get(alert.severity, 0) + 1
        rule_counts[f"{alert.rule_id}: {alert.title}"] += 1
        ip_scores[alert.source_ip] += SEVERITY_SCORE.get(alert.severity, 5)
        ip_alert_counts[alert.source_ip] += 1
        ip_top_rules[alert.source_ip].add(alert.rule_id)

    ip_ranking = [
        {
            "ip": ip,
            "risk_score": score,
            "alert_count": ip_alert_counts[ip],
            "rules": sorted(ip_top_rules[ip]),
        }
        for ip, score in ip_scores.most_common(15)
    ]

    return AnalysisSummary(
        total_lines=total_lines,
        parsed_events=parsed_events,
        alerts=alerts,
        ip_risk_ranking=ip_ranking,
        severity_counts=sev_counts,
        rule_counts=dict(rule_counts.most_common()),
    )


def generate_demo_log() -> str:
    """Create a realistic sample log containing normal traffic and simulated attacks."""
    sample_lines = [
        '192.0.2.10 - - [06/Dec/2026:10:00:01 +0800] "GET / HTTP/1.1" 200 2048 "-" "Mozilla/5.0"',
        '192.0.2.10 - - [06/Dec/2026:10:00:05 +0800] "GET /docs HTTP/1.1" 200 4096 "-" "Mozilla/5.0"',
        '198.51.100.44 - - [06/Dec/2026:10:01:10 +0800] "GET /items?id=1%20UNION%20SELECT%20username,password%20FROM%20users HTTP/1.1" 403 512 "-" "sqlmap/1.8"',
        '198.51.100.44 - - [06/Dec/2026:10:01:12 +0800] "GET /download?file=../../../../etc/passwd HTTP/1.1" 403 512 "-" "curl/8.4.0"',
        '203.0.113.77 - - [06/Dec/2026:10:02:01 +0800] "GET /search?q=<script>alert(1)</script> HTTP/1.1" 400 320 "-" "Mozilla/5.0"',
        '203.0.113.77 - - [06/Dec/2026:10:02:03 +0800] "GET /.env HTTP/1.1" 404 162 "-" "Nuclei - Open-source project"',
    ]
    for idx in range(1, 10):
        sample_lines.append(
            f'203.0.113.99 - - [06/Dec/2026:10:03:{idx:02d} +0800] "GET /admin/panel_{idx} HTTP/1.1" 404 162 "-" "gobuster/3.6"'
        )
    for idx, user in enumerate(["root", "admin", "ubuntu", "deploy", "postgres", "root"], start=1):
        sample_lines.append(
            f"Dec  6 10:05:{idx:02d} bastion-01 sshd[4412]: Failed password for invalid user {user} from 198.51.100.88 port 51234 ssh2"
        )
    return "\n".join(sample_lines) + "\n"
