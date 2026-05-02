# 🔍 nmap-auto-scanner

<div align="center">

![Python](https://img.shields.io/badge/Python-3.8+-3776AB?style=flat&logo=python&logoColor=white)
![Nmap](https://img.shields.io/badge/Requires-Nmap-0E83CD?style=flat)
![License](https://img.shields.io/badge/License-MIT-green?style=flat)
![Purpose](https://img.shields.io/badge/Purpose-Educational-orange?style=flat)

**Automated Nmap scanner with risk analysis, color output and Markdown/JSON reports.**

</div>

> ⚠️ **Disclaimer** — For educational purposes only. Use exclusively on systems you own or have explicit written permission to test. Unauthorized scanning is illegal.

---

## ✨ Features

- **6 scan modes** — quick, standard, full, stealth, UDP, vuln
- **Automatic risk analysis** — 30+ ports mapped to CVE-linked risks
- **Risk scoring** — global score 0-100 with severity breakdown
- **Two report formats** — JSON (machine-readable) + Markdown (human-readable)
- **Color-coded terminal output** — CRITICAL / HIGH / MEDIUM / LOW / INFO
- **Host fingerprinting** — OS, MAC address, latency, hostname extraction
- **Custom flags** — pass any extra nmap flag with `--flag`

---

## 📋 Requirements

```bash
# Python 3.8+ (stdlib only — no pip install needed)
python3 --version

# Nmap
sudo apt install nmap      # Debian/Ubuntu/Kali
brew install nmap           # macOS
```

---

## 🚀 Usage

```bash
# Clone
git clone https://github.com/Noejimgre/nmap-auto-scanner.git
cd nmap-auto-scanner

# Standard scan (default — top 1000 ports + service detection)
python3 nmap_auto_scanner.py 192.168.1.1

# Quick scan — top 100 ports
python3 nmap_auto_scanner.py 192.168.1.1 --mode quick

# Full scan — all 65535 ports + NSE scripts
python3 nmap_auto_scanner.py 192.168.1.1 --mode full

# Stealth SYN scan (requires root)
sudo python3 nmap_auto_scanner.py 192.168.1.1 --mode stealth

# Vulnerability scan (uses Nmap NSE vuln scripts)
python3 nmap_auto_scanner.py 192.168.1.1 --mode vuln

# Scan a range / CIDR
python3 nmap_auto_scanner.py 192.168.1.0/24

# Scan without saving reports
python3 nmap_auto_scanner.py 192.168.1.1 --no-save

# Save reports to a specific folder
python3 nmap_auto_scanner.py 192.168.1.1 --output-dir ./reports

# Add custom nmap flags
python3 nmap_auto_scanner.py 192.168.1.1 --flag -Pn --script=http-title

# Test on a safe legal target
python3 nmap_auto_scanner.py scanme.nmap.org
```

---

## 📊 Example Output

```
──────────────────────────────────────────────────────────────
  OPEN PORTS  (4 found)
──────────────────────────────────────────────────────────────
  PORT             SERVICE          VERSION
  ─────────────    ─────────────    ──────────────────────────
  22/tcp           ssh              OpenSSH 8.2p1 Ubuntu
  80/tcp           http             Apache httpd 2.4.41
  3306/tcp         mysql            MySQL 8.0.27
  3389/tcp         ms-wbt-server

──────────────────────────────────────────────────────────────
  RISK ANALYSIS  (4 findings  |  Score: 63/100)
──────────────────────────────────────────────────────────────

  [CRITICAL ]  3306/tcp       MySQL
               ⚠  Database exposed directly to network
               ✔  Bind to localhost only, use SSH tunnel

  [HIGH     ]  3389/tcp       RDP
               ⚠  RDP targeted by BlueKeep, brute-force, ransomware
               ✔  Use NLA, MFA, restrict by IP, use VPN

  [LOW      ]  80/tcp         HTTP
               ⚠  Unencrypted web traffic
               ✔  Redirect all traffic to HTTPS

  [LOW      ]  22/tcp         SSH
               ⚠  SSH — standard remote access
               ✔  Disable root login, use key auth, change default port
```

---

## 🔍 Scan Modes

| Mode | Command | Ports scanned | Time |
|---|---|---|---|
| `quick` | `-T4 --top-ports 100` | Top 100 | ~30s |
| `standard` | `-T4 -sV --top-ports 1000` | Top 1000 + versions | ~2min |
| `full` | `-T4 -sV -sC -p-` | All 65535 + scripts | 10-20min |
| `stealth` | `-T2 -sS` | Top 500 | ~5min |
| `udp` | `-sU --top-ports 100` | Top 100 UDP | ~10min |
| `vuln` | `-sV --script=vuln` | Top 1000 + vuln scripts | ~15min |

---

## 📄 Reports

Each scan generates two files in the output directory:

**`scan_<target>_<timestamp>.json`** — machine-readable, all data structured
```json
{
  "meta": { "target": "192.168.1.1", "mode": "standard", "score": 63 },
  "open_ports": [{ "port": "22/tcp", "service": "ssh", "version": "OpenSSH 8.2" }],
  "risk_findings": [{ "port": "3306/tcp", "risk": "CRITICAL", "recommendation": "..." }]
}
```

**`scan_<target>_<timestamp>.md`** — human-readable Markdown report with tables

---

## 🧠 Concepts learned

Building this tool covers: **subprocess**, **regex**, **argparse**, **JSON reporting**, **Path handling**, **port scanning theory**, **CVE risk mapping**, **Nmap flags and NSE scripts**.

---

## 👤 Author

**Noé Jimenez-Greverent** — BTS CIEL | Cybersécurité Offensive

[![LinkedIn](https://img.shields.io/badge/LinkedIn-0077B5?style=flat&logo=linkedin&logoColor=white)](https://www.linkedin.com/in/noé-jimenez-greverent)
[![GitHub](https://img.shields.io/badge/GitHub-100000?style=flat&logo=github&logoColor=white)](https://github.com/Noejimgre)
