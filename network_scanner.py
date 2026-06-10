"""
Network Security Scanner
Author: Chabane MANSOURI
Description: A Python tool for scanning open ports and detecting potential vulnerabilities.
GitHub: github.com/chabane-mansouri
"""

import socket
import concurrent.futures
import datetime
import sys

# ─── Configuration ────────────────────────────────────────────────────────────

COMMON_PORTS = {
    21:   "FTP",
    22:   "SSH",
    23:   "Telnet",
    25:   "SMTP",
    53:   "DNS",
    80:   "HTTP",
    110:  "POP3",
    135:  "RPC",
    139:  "NetBIOS",
    143:  "IMAP",
    443:  "HTTPS",
    445:  "SMB",
    993:  "IMAPS",
    995:  "POP3S",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP-Proxy",
    8443: "HTTPS-Alt",
    9200: "Elasticsearch",
    27017: "MongoDB",
}

HIGH_RISK_PORTS = {21, 23, 135, 139, 445, 1433, 3389, 5900, 6379, 9200, 27017}
MEDIUM_RISK_PORTS = {22, 25, 110, 143, 3306, 5432, 8080}

TIMEOUT = 1.0  # seconds per port


# ─── Core Functions ────────────────────────────────────────────────────────────

def scan_port(host: str, port: int) -> dict:
    """Attempt to connect to a single port and return its status."""
    result = {
        "port": port,
        "service": COMMON_PORTS.get(port, "Unknown"),
        "status": "closed",
        "banner": None,
    }
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(TIMEOUT)
        connection = sock.connect_ex((host, port))
        if connection == 0:
            result["status"] = "open"
            # Try to grab banner
            try:
                sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
                banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()
                result["banner"] = banner[:80] if banner else None
            except Exception:
                pass
        sock.close()
    except socket.timeout:
        result["status"] = "filtered"
    except socket.error:
        result["status"] = "closed"
    return result


def get_risk_level(port: int, status: str) -> str:
    """Classify risk level for an open port."""
    if status != "open":
        return "—"
    if port in HIGH_RISK_PORTS:
        return "HIGH ⚠"
    if port in MEDIUM_RISK_PORTS:
        return "MEDIUM"
    return "LOW"


def resolve_host(host: str) -> str:
    """Resolve hostname to IP address."""
    try:
        return socket.gethostbyname(host)
    except socket.gaierror:
        print(f"[ERROR] Cannot resolve host: {host}")
        sys.exit(1)


def print_banner():
    print("=" * 60)
    print("  Network Security Scanner — by Chabane MANSOURI")
    print("  Ethical use only | For authorized targets only")
    print("=" * 60)


def print_report(host: str, ip: str, results: list, duration: float):
    """Print a formatted scan report."""
    open_ports = [r for r in results if r["status"] == "open"]
    filtered   = [r for r in results if r["status"] == "filtered"]
    closed     = [r for r in results if r["status"] == "closed"]

    print(f"\n{'─' * 60}")
    print(f"  Scan Report — {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  Target : {host} ({ip})")
    print(f"  Duration: {duration:.2f}s")
    print(f"{'─' * 60}")
    print(f"  Scanned : {len(results)} ports")
    print(f"  Open    : {len(open_ports)}")
    print(f"  Filtered: {len(filtered)}")
    print(f"  Closed  : {len(closed)}")
    print(f"{'─' * 60}\n")

    if not open_ports:
        print("  No open ports found.\n")
        return

    print(f"  {'PORT':<8} {'SERVICE':<16} {'STATUS':<10} {'RISK':<10} {'BANNER'}")
    print(f"  {'─'*7} {'─'*15} {'─'*9} {'─'*9} {'─'*20}")

    for r in sorted(open_ports, key=lambda x: x["port"]):
        risk   = get_risk_level(r["port"], r["status"])
        banner = (r["banner"][:30] + "...") if r["banner"] else ""
        print(f"  {r['port']:<8} {r['service']:<16} {r['status']:<10} {risk:<10} {banner}")

    high_risk = [r for r in open_ports if "HIGH" in get_risk_level(r["port"], r["status"])]
    if high_risk:
        print(f"\n  ⚠  WARNING: {len(high_risk)} high-risk port(s) detected!")
        for r in high_risk:
            print(f"     → Port {r['port']} ({r['service']}) — consider closing or firewalling")
    print()


# ─── Main Scanner ──────────────────────────────────────────────────────────────

def scan(host: str, ports: list = None, threads: int = 50) -> list:
    """
    Scan a host for open ports using multithreading.

    Args:
        host    : Target IP address or hostname
        ports   : List of ports to scan (defaults to COMMON_PORTS)
        threads : Number of concurrent threads

    Returns:
        List of result dicts with port, service, status, banner
    """
    if ports is None:
        ports = list(COMMON_PORTS.keys())

    results = []
    print(f"\n[*] Starting scan on {host} — {len(ports)} ports, {threads} threads")
    print(f"[*] Scanning", end="", flush=True)

    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as executor:
        futures = {executor.submit(scan_port, host, port): port for port in ports}
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            results.append(result)
            if result["status"] == "open":
                print(f"\n[+] Port {result['port']}/tcp open ({result['service']})", end="", flush=True)
            else:
                print(".", end="", flush=True)

    print("\n[*] Scan complete.")
    return results


# ─── Entry Point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print_banner()

    # Default target (change this or pass via CLI)
    target = input("\nEnter target host (IP or domain): ").strip()
    if not target:
        target = "127.0.0.1"

    ip = resolve_host(target)
    print(f"[*] Resolved: {target} → {ip}")
    print("[!] Ensure you have authorization to scan this target.\n")

    start = datetime.datetime.now()
    scan_results = scan(host=ip)
    duration = (datetime.datetime.now() - start).total_seconds()

    print_report(target, ip, scan_results, duration)
