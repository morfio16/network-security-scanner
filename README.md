# 🔐 Network Security Scanner

A Python tool for scanning open ports and identifying potential security vulnerabilities on authorized targets.

Built by **Chabane MANSOURI** — Software Engineer & Cybersecurity Specialist.

---

## Features

- Multi-threaded port scanning (fast)
- Banner grabbing on open ports
- Risk level classification (High / Medium / Low)
- Clean terminal report
- Supports custom port lists

## Usage

```bash
python network_scanner.py
```

Enter the target IP or hostname when prompted.

## Example Output

```
============================================================
  Network Security Scanner — by Chabane MANSOURI
============================================================

[*] Starting scan on 192.168.1.1 — 24 ports, 50 threads
[+] Port 22/tcp open (SSH)
[+] Port 80/tcp open (HTTP)
[+] Port 443/tcp open (HTTPS)

──────────────────────────────────────────────────────────
  Scan Report — 2025-06-10 14:32:01
  Target : 192.168.1.1
  Duration: 3.21s
──────────────────────────────────────────────────────────
  Scanned : 24 ports
  Open    : 3
  Filtered: 2
  Closed  : 19
```

## Requirements

- Python 3.7+
- No external libraries needed (uses only stdlib)

## Legal Notice

This tool is for **authorized security testing only**.  
Always obtain permission before scanning any system you do not own.

## Author

**Chabane MANSOURI**  
Software Engineer & Cybersecurity Specialist  
Algeria | Remote  
mansourichabane5@gmail.com
