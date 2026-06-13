# Router Security Audit Toolkit

A Windows-compatible engineering-grade toolkit for auditing router security posture.

## Features
- **Network Discovery**: Automatic gateway detection and ping sweeping.
- **Fingerprinting**: Identifies brands like Huawei, ZTE, TP-Link, Nokia, and Fiberhome.
- **Auth Testing**: Multi-threaded credential testing and automated form detection.
- **CVE Exploitation**: Targeted exploits for known vulnerabilities (e.g., CVE-2018-10561).
- **Reporting**: JSON, Text, and color-coded HTML reports.

## Installation
```bash
pip install -r requirements.txt
```

## Usage
```bash
python router_toolkit/main.py
```

## Testing
```bash
python -m pytest router_toolkit/tests/
```
