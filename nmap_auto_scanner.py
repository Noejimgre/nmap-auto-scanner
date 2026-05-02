#!/usr/bin/env python3
"""
nmap_auto_scanner.py — Automated Nmap Scanner with Risk Analysis & Reports
Author  : Noé Jimenez-Greverent
GitHub  : github.com/Noejimgre
Version : 2.0
Usage   : python3 nmap_auto_scanner.py <target> [options]

⚠️  Educational purposes only.
    Use exclusively on systems you own or have explicit written permission to test.
    Unauthorized scanning is illegal (CFAA / Article 323-1 Code Pénal).
"""

import subprocess
import argparse
import json
import sys
import re
from datetime import datetime
from pathlib import Path

# ─────────────────────────────────────────────
#  BANNER & CONFIG
# ─────────────────────────────────────────────

BANNER = r"""
  _   _ __  __    _    ____     ____   ____    _    _   _ _   _ _____ ____
 | \ | |  \/  |  / \  |  _ \  / ___| / ___|  / \  | \ | | \ | | ____|  _ \
 |  \| | |\/| | / _ \ | |_) | \___ \| |     / _ \ |  \| |  \| |  _| | |_) |
 | |\  | |  | |/ ___ \|  __/   ___) | |___ / ___ \| |\  | |\  | |___|  _ <
 |_| \_|_|  |_/_/   \_\_|     |____/ \____/_/   \_\_| \_|_| \_|_____|_| \_\

           Automated Nmap Scanner v2.0 — github.com/Noejimgre
           ⚠  Authorized testing only
"""

SCAN_MODES = {
    "quick": {
        "flags":  ["-T4", "--top-ports", "100", "--open"],
        "desc":   "Quick — top 100 ports, ~30s"
    },
    "standard": {
        "flags":  ["-T4", "-sV", "--top-ports", "1000", "--open"],
        "desc":   "Standard — top 1000 ports + service detection, ~2min"
    },
    "full": {
        "flags":  ["-T4", "-sV", "-sC", "-p-", "--open"],
        "desc":   "Full — all 65535 ports + scripts, ~10-20min"
    },
    "stealth": {
        "flags":  ["-T2", "-sS", "--top-ports", "500", "--open"],
        "desc":   "Stealth — SYN scan, slower, less noisy (requires root)"
    },
    "udp": {
        "flags":  ["-sU", "--top-ports", "100", "--open"],
        "desc":   "UDP — top 100 UDP ports (requires root)"
    },
    "vuln": {
        "flags":  ["-T4", "-sV", "--script=vuln", "--top-ports", "1000", "--open"],
        "desc":   "Vuln — runs Nmap vulnerability scripts (slow)"
    },
}

# Risk database — port → (service, risk level, description, recommendation)
PORT_RISK = {
    "21/tcp":    ("FTP",         "HIGH",     "FTP transmits credentials in plain text",                    "Disable FTP, use SFTP instead"),
    "23/tcp":    ("Telnet",      "CRITICAL", "Telnet sends everything unencrypted including passwords",     "Disable immediately, replace with SSH"),
    "25/tcp":    ("SMTP",        "MEDIUM",   "Open SMTP may allow email relay abuse",                      "Restrict relay, enable authentication"),
    "53/tcp":    ("DNS",         "MEDIUM",   "DNS TCP may allow zone transfers",                           "Restrict zone transfers to authorized IPs"),
    "80/tcp":    ("HTTP",        "LOW",       "Unencrypted web traffic",                                   "Redirect all traffic to HTTPS"),
    "110/tcp":   ("POP3",        "MEDIUM",   "POP3 may transmit credentials in plain text",                "Use POP3S (port 995)"),
    "111/tcp":   ("RPCbind",     "HIGH",     "RPCbind can expose sensitive service information",           "Disable if not needed, firewall it"),
    "135/tcp":   ("MSRPC",       "HIGH",     "Windows RPC endpoint commonly targeted by exploits",         "Firewall from external access"),
    "139/tcp":   ("NetBIOS",     "HIGH",     "Legacy Windows file sharing, exploitable",                   "Disable NetBIOS over TCP/IP"),
    "143/tcp":   ("IMAP",        "MEDIUM",   "IMAP may transmit credentials in plain text",                "Use IMAPS (port 993)"),
    "389/tcp":   ("LDAP",        "MEDIUM",   "LDAP without TLS transmits data in plain text",              "Use LDAPS (port 636)"),
    "443/tcp":   ("HTTPS",       "INFO",     "HTTPS — verify TLS config and certificate",                  "Run ssllabs.com/ssltest for full audit"),
    "445/tcp":   ("SMB",         "CRITICAL", "SMB is the primary vector for ransomware (EternalBlue)",     "Patch MS17-010, firewall externally, disable SMBv1"),
    "512/tcp":   ("rexec",       "HIGH",     "Remote execution service, legacy and insecure",              "Disable immediately"),
    "513/tcp":   ("rlogin",      "HIGH",     "Remote login service, no encryption",                        "Disable immediately"),
    "514/tcp":   ("rsh",         "HIGH",     "Remote shell, transmits in plain text",                      "Disable immediately"),
    "1433/tcp":  ("MSSQL",       "HIGH",     "SQL Server exposed to network — check auth",                 "Restrict access, use strong passwords, disable SA"),
    "1521/tcp":  ("Oracle DB",   "HIGH",     "Oracle DB exposed to network",                               "Restrict to internal networks only"),
    "2049/tcp":  ("NFS",         "HIGH",     "NFS shares can expose filesystem to network",                "Restrict exports, use Kerberos auth"),
    "2375/tcp":  ("Docker",      "CRITICAL", "Docker API without auth — full container control",           "Never expose Docker socket, use TLS"),
    "3000/tcp":  ("Dev Server",  "MEDIUM",   "Development server may have debug features enabled",         "Never expose dev servers to internet"),
    "3306/tcp":  ("MySQL",       "HIGH",     "Database exposed directly to network",                       "Bind to localhost only, use SSH tunnel"),
    "3389/tcp":  ("RDP",         "HIGH",     "RDP targeted by BlueKeep, brute-force, ransomware",         "Use NLA, MFA, restrict by IP, use VPN"),
    "4444/tcp":  ("Metasploit",  "CRITICAL", "Default Metasploit listener port — likely backdoor!",        "Investigate immediately"),
    "5432/tcp":  ("PostgreSQL",  "HIGH",     "Database exposed directly to network",                       "Bind to localhost, use strong passwords"),
    "5900/tcp":  ("VNC",         "HIGH",     "VNC often has weak or no authentication",                    "Disable or tunnel through SSH, use strong password"),
    "6379/tcp":  ("Redis",       "CRITICAL", "Redis has no auth by default — full data exposure",          "Enable auth, bind to localhost only"),
    "8080/tcp":  ("HTTP-Alt",    "LOW",      "Alternative HTTP port, often dev/proxy",                     "Ensure it runs production config, not debug"),
    "8443/tcp":  ("HTTPS-Alt",   "LOW",      "Alternative HTTPS port",                                     "Verify TLS config"),
    "9200/tcp":  ("Elasticsearch","CRITICAL","Elasticsearch has no auth by default",                       "Enable X-Pack security, firewall externally"),
    "22/tcp":    ("SSH",         "LOW",      "SSH — standard remote access",                               "Disable root login, use key auth, change default port"),
    "27017/tcp": ("MongoDB",     "CRITICAL", "MongoDB has no auth by default — full DB access",            "Enable auth, bind to localhost, update to latest"),
}

# Colors for terminal output
class C:
    RED    = "\033[91m"
    GREEN  = "\033[92m"
    YELLOW = "\033[93m"
    BLUE   = "\033[94m"
    CYAN   = "\033[96m"
    BOLD   = "\033[1m"
    DIM    = "\033[2m"
    RESET  = "\033[0m"

RISK_COLOR = {
    "CRITICAL": C.RED,
    "HIGH":     C.RED,
    "MEDIUM":   C.YELLOW,
    "LOW":      C.GREEN,
    "INFO":     C.CYAN,
}


# ─────────────────────────────────────────────
#  HELPERS
# ─────────────────────────────────────────────

def pr(text, color=C.RESET, end="\n"):
    print(f"{color}{text}{C.RESET}", end=end)

def section(title):
    pr(f"\n{'─'*60}", C.BLUE)
    pr(f"  {title}", C.BOLD)
    pr(f"{'─'*60}", C.BLUE)

def check_nmap() -> bool:
    try:
        result = subprocess.run(
            ["nmap", "--version"], capture_output=True, text=True, timeout=5
        )
        version_line = result.stdout.splitlines()[0] if result.stdout else "unknown"
        pr(f"[✓] {version_line}", C.GREEN)
        return True
    except FileNotFoundError:
        pr("[✗] nmap not found. Install: sudo apt install nmap", C.RED)
        return False
    except Exception as e:
        pr(f"[✗] Error checking nmap: {e}", C.RED)
        return False

def validate_target(target: str) -> bool:
    """Basic validation — IP address or hostname."""
    ip_pattern = r"^\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?$"
    hostname_pattern = r"^[a-zA-Z0-9]([a-zA-Z0-9\-\.]*[a-zA-Z0-9])?$"
    return bool(re.match(ip_pattern, target) or re.match(hostname_pattern, target))


# ─────────────────────────────────────────────
#  CORE SCAN
# ─────────────────────────────────────────────

def run_nmap(target: str, mode: str, extra_flags: list = None) -> tuple[str, str]:
    mode_config = SCAN_MODES[mode]
    flags = mode_config["flags"].copy()
    if extra_flags:
        flags.extend(extra_flags)

    cmd = ["nmap"] + flags + [target]

    pr(f"\n  Mode     : {C.CYAN}{mode.upper()}{C.RESET} — {mode_config['desc']}")
    pr(f"  Target   : {C.CYAN}{target}{C.RESET}")
    pr(f"  Command  : {C.DIM}{' '.join(cmd)}{C.RESET}")
    pr(f"  Started  : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    pr(f"\n{'─'*60}", C.BLUE)

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=1800  # 30 min max
        )
        return result.stdout, result.stderr
    except subprocess.TimeoutExpired:
        pr("[!] Scan timed out after 30 minutes.", C.YELLOW)
        return "", ""
    except KeyboardInterrupt:
        pr("\n[!] Interrupted by user.", C.YELLOW)
        return "", ""


# ─────────────────────────────────────────────
#  PARSING
# ─────────────────────────────────────────────

def parse_ports(raw_output: str) -> list[dict]:
    """Extract open port info from nmap output."""
    ports = []
    for line in raw_output.splitlines():
        # Match lines like: 22/tcp   open  ssh     OpenSSH 8.2
        m = re.match(r"(\d+/(tcp|udp))\s+(open)\s+(\S+)\s*(.*)", line.strip())
        if m:
            ports.append({
                "port":    m.group(1),
                "proto":   m.group(2),
                "state":   m.group(3),
                "service": m.group(4),
                "version": m.group(5).strip(),
            })
    return ports


def extract_host_info(raw_output: str) -> dict:
    """Extract host-level info (OS, latency, hostname)."""
    info = {}
    for line in raw_output.splitlines():
        if "Nmap scan report for" in line:
            info["hostname"] = line.split("for")[-1].strip()
        if "Host is up" in line:
            m = re.search(r"\((.*?) latency\)", line)
            if m:
                info["latency"] = m.group(1)
        if "OS details:" in line:
            info["os"] = line.split("OS details:")[-1].strip()
        if "MAC Address:" in line:
            info["mac"] = line.split("MAC Address:")[-1].strip()
    return info


# ─────────────────────────────────────────────
#  RISK ANALYSIS
# ─────────────────────────────────────────────

def analyze_risks(ports: list[dict]) -> list[dict]:
    """Match open ports against risk database."""
    findings = []
    for p in ports:
        port_key = p["port"]
        if port_key in PORT_RISK:
            service, risk, desc, rec = PORT_RISK[port_key]
            findings.append({
                "port":           port_key,
                "service":        service,
                "risk":           risk,
                "description":    desc,
                "recommendation": rec,
            })
    # Sort by risk severity
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    return sorted(findings, key=lambda x: order.get(x["risk"], 5))


def risk_score(findings: list[dict]) -> int:
    """Calculate overall risk score 0-100."""
    weights = {"CRITICAL": 40, "HIGH": 20, "MEDIUM": 10, "LOW": 3, "INFO": 0}
    total = sum(weights.get(f["risk"], 0) for f in findings)
    return min(100, total)


# ─────────────────────────────────────────────
#  OUTPUT
# ─────────────────────────────────────────────

def print_ports(ports: list[dict]):
    section(f"OPEN PORTS  ({len(ports)} found)")
    if not ports:
        pr("  No open ports found.", C.YELLOW)
        return
    pr(f"  {'PORT':<16} {'SERVICE':<16} {'VERSION'}", C.DIM)
    pr(f"  {'─'*14}  {'─'*14}  {'─'*30}", C.DIM)
    for p in ports:
        version = p["version"][:40] if p["version"] else ""
        pr(f"  {C.GREEN}{p['port']:<16}{C.RESET} {p['service']:<16} {C.DIM}{version}{C.RESET}")


def print_risk_analysis(findings: list[dict], score: int):
    section(f"RISK ANALYSIS  ({len(findings)} findings  |  Score: {score}/100)")
    if not findings:
        pr("  ✅ No known risks for the detected open ports.", C.GREEN)
        return

    for f in findings:
        color = RISK_COLOR.get(f["risk"], C.RESET)
        pr(f"\n  {color}[{f['risk']:<8}]{C.RESET}  {f['port']:<14} {f['service']}", color)
        pr(f"  {'':>10}  ⚠  {f['description']}", C.YELLOW)
        pr(f"  {'':>10}  ✔  {f['recommendation']}", C.GREEN)


def print_summary(target: str, mode: str, ports: list, findings: list, score: int, host_info: dict):
    section("SCAN SUMMARY")

    risk_label = (
        f"{C.RED}CRITICAL{C.RESET}"  if score >= 70 else
        f"{C.RED}HIGH{C.RESET}"      if score >= 50 else
        f"{C.YELLOW}MEDIUM{C.RESET}" if score >= 30 else
        f"{C.GREEN}LOW{C.RESET}"     if score >  0  else
        f"{C.GREEN}NONE{C.RESET}"
    )

    pr(f"  Target       : {target}")
    pr(f"  Mode         : {mode.upper()}")
    pr(f"  Date         : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    if host_info.get("hostname"): pr(f"  Hostname     : {host_info['hostname']}")
    if host_info.get("latency"):  pr(f"  Latency      : {host_info['latency']}")
    if host_info.get("os"):       pr(f"  OS           : {host_info['os']}")
    if host_info.get("mac"):      pr(f"  MAC          : {host_info['mac']}")
    pr(f"  Open ports   : {len(ports)}")
    pr(f"  Risk score   : {score}/100  [{risk_label}]")

    counts = {}
    for f in findings:
        counts[f["risk"]] = counts.get(f["risk"], 0) + 1
    for level in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        if counts.get(level):
            color = RISK_COLOR[level]
            pr(f"  {level:<12} : {counts[level]} finding(s)", color)


# ─────────────────────────────────────────────
#  REPORTING
# ─────────────────────────────────────────────

def save_report(target: str, mode: str, ports: list, findings: list,
                score: int, host_info: dict, raw: str, output_dir: str = "."):
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_target = re.sub(r"[^\w\-]", "_", target)
    base = Path(output_dir) / f"scan_{safe_target}_{ts}"

    report = {
        "meta": {
            "tool":    "nmap_auto_scanner v2.0",
            "target":  target,
            "mode":    mode,
            "date":    datetime.now().isoformat(),
            "score":   score,
        },
        "host_info":   host_info,
        "open_ports":  ports,
        "risk_findings": findings,
        "raw_output":  raw,
    }

    # JSON
    json_path = str(base) + ".json"
    with open(json_path, "w") as f:
        json.dump(report, f, indent=2)

    # Markdown report
    md_path = str(base) + ".md"
    with open(md_path, "w") as f:
        f.write(f"# Scan Report — {target}\n\n")
        f.write(f"| Field | Value |\n|---|---|\n")
        f.write(f"| Target | `{target}` |\n")
        f.write(f"| Mode | {mode.upper()} |\n")
        f.write(f"| Date | {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} |\n")
        f.write(f"| Risk Score | **{score}/100** |\n\n")

        f.write(f"## Open Ports ({len(ports)})\n\n")
        f.write("| Port | Service | Version |\n|---|---|---|\n")
        for p in ports:
            f.write(f"| `{p['port']}` | {p['service']} | {p['version']} |\n")

        f.write(f"\n## Risk Findings ({len(findings)})\n\n")
        for fi in findings:
            f.write(f"### [{fi['risk']}] {fi['port']} — {fi['service']}\n")
            f.write(f"- **Issue:** {fi['description']}\n")
            f.write(f"- **Fix:** {fi['recommendation']}\n\n")

        f.write(f"\n## Raw Nmap Output\n\n```\n{raw}\n```\n")

    pr(f"\n[+] JSON report  → {json_path}", C.GREEN)
    pr(f"[+] MD report    → {md_path}", C.GREEN)
    return json_path, md_path


# ─────────────────────────────────────────────
#  MAIN
# ─────────────────────────────────────────────

def main():
    pr(BANNER, C.CYAN)

    parser = argparse.ArgumentParser(
        description="Automated Nmap Scanner with Risk Analysis",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="\n".join([f"  {k:<12} — {v['desc']}" for k, v in SCAN_MODES.items()])
    )
    parser.add_argument("target",
        help="Target IP, hostname or CIDR (e.g. 192.168.1.1 or scanme.nmap.org)")
    parser.add_argument("--mode", "-m",
        choices=list(SCAN_MODES.keys()), default="standard",
        help="Scan mode (default: standard)")
    parser.add_argument("--output-dir", "-o",
        default=".", help="Directory to save reports (default: current dir)")
    parser.add_argument("--no-save",
        action="store_true", help="Do not save report files")
    parser.add_argument("--flag", "-f",
        nargs="+", metavar="FLAG",
        help="Additional nmap flags (e.g. --flag -Pn --script=http-title)")
    args = parser.parse_args()

    # Validate
    if not validate_target(args.target):
        pr(f"[!] Invalid target: '{args.target}'", C.RED)
        sys.exit(1)

    # Check nmap
    section("ENVIRONMENT CHECK")
    if not check_nmap():
        sys.exit(1)

    # Run scan
    section("SCAN IN PROGRESS")
    stdout, stderr = run_nmap(args.target, args.mode, args.flag)

    if not stdout:
        pr("[!] No output returned from nmap.", C.RED)
        sys.exit(1)

    # Print raw nmap output
    print(stdout)

    # Parse
    ports     = parse_ports(stdout)
    host_info = extract_host_info(stdout)
    findings  = analyze_risks(ports)
    score     = risk_score(findings)

    # Print analysis
    print_ports(ports)
    print_risk_analysis(findings, score)
    print_summary(args.target, args.mode, ports, findings, score, host_info)

    # Save reports
    if not args.no_save:
        Path(args.output_dir).mkdir(parents=True, exist_ok=True)
        save_report(
            args.target, args.mode, ports, findings,
            score, host_info, stdout, args.output_dir
        )

    pr(f"\n[✓] Done — {datetime.now().strftime('%H:%M:%S')}\n", C.GREEN)


if __name__ == "__main__":
    main()
