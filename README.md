# Aegis Log IDS

A lightweight **Blue-Team Log Anomaly & Intrusion Detection Engine** built with Python 3.12+ (zero external dependencies). It parses Nginx/Apache web access logs and Linux `sshd` authentication logs to uncover active attacks and generate an interactive dark-theme HTML SOC dashboard.

## Capabilities

- **Web Attack Detection**: Flags SQL Injection (`SQLi`), Cross-Site Scripting (`XSS`), Path Traversal / LFI, Command Injection, and sensitive endpoint probing (`/.env`, `/.git/config`).
- **Scanner & Brute-Force Correlation**: Identifies automated vulnerability scanners (`sqlmap`, `nikto`, `nuclei`, `gobuster`), 404 enumeration bursts, and SSH credential-stuffing / brute-force campaigns.
- **IP Risk Scoring**: Ranks offending source IPs by weighted severity score (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`).
- **Interactive HTML Dashboard & JSON Export**: Produces a self-contained HTML security report with severity filters alongside machine-readable JSON alerts.

## Project Structure

```text
aegis-log-ids/
├── detectors.py        # Access/SSH log parsers, attack signatures & IP risk ranking
├── dashboard.py        # Self-contained dark-mode HTML SOC dashboard renderer
├── aegis_cli.py        # CLI entry point + synthetic attack log generator
├── test_aegis_ids.py   # Unit test suite
├── LICENSE
└── README.md
```

## Quick Start

Generate a synthetic security log and inspect it in the terminal:

```bash
python aegis_cli.py demo-log --output sample_security.log
python aegis_cli.py analyze sample_security.log
```

Export an interactive HTML SOC dashboard:

```bash
python aegis_cli.py analyze sample_security.log --format html --output security_report.html
```

Export JSON for downstream SIEM pipelines:

```bash
python aegis_cli.py analyze /var/log/nginx/access.log --format json --output alerts.json
```

## Running Tests

```bash
python -m unittest discover -s . -v
```

## License

MIT License.
