#  Cybera — Unified Cybersecurity Dashboard

Cybera is a single-window desktop application that brings together three independent security tools — a live network sniffer, an email breach scanner, and a password breach checker — into one PySide6 interface. Built as an OOP/Cybersecurity coursework project.

![Python](https://img.shields.io/badge/Python-3.6+-blue)
![PySide6](https://img.shields.io/badge/GUI-PySide6-green)
![License](https://img.shields.io/badge/License-MIT-lightgrey)

---

## Modules

All three tools live behind a single hub screen and share one navigation system (`QStackedWidget`) — no separate windows to manage.

###  Network Sniffer (DarkTrace Engine)
A live packet capture and traffic analysis console.
- Captures live TCP / UDP / ICMP / DNS traffic with [Scapy](https://scapy.net/)
- Resolves source/destination IPs to friendly names (LAN node, Google, Meta, ChatGPT, known public DNS, etc.)
- Identifies common services by port (HTTP, HTTPS, SSH, FTP, SMTP, IMAP, POP3, DNS, QUIC)
- Live metrics: total packets, TCP/UDP/ICMP counters, packets-per-second
- Real-time bandwidth graph (PyQtGraph)
- Protocol filter (All / TCP / UDP / ICMP) and free-text search over the live feed
- One-click CSV export of the full capture log
- Logs every packet automatically to `csv_files/network_log.csv`

###  Identity Scanner
Checks an email address against public breach data sources using the [LeakCheck](https://leakcheck.io/) public API, and shows a running session history of scanned addresses.

###  Password Armor
Checks a password against the [Have I Been Pwned](https://haveibeenpwned.com/API/v3#PwnedPasswords) k-Anonymity range API (the password itself is never sent — only a SHA-1 prefix). If the password is found in a breach, it reports the exposure count and generates a stronger alternative suggestion.

---

##  Preview

> Hub → pick a tool → use it → **← DASHBOARD** (or `Esc`) to return. No tool ever opens a separate window.

---

## Tech Stack

| Layer | Library |
|---|---|
| GUI | [PySide6](https://doc.qt.io/qtforpython/) |
| Packet capture | [Scapy](https://scapy.net/) |
| Live charting | [PyQtGraph](https://www.pyqtgraph.org/) |
| HTTP requests | [Requests](https://docs.python-requests.org/) |

---

##  Installation

### 1. Clone the repo
```bash
git clone https://github.com/<your-username>/cybera.git
cd cybera
```

### 2. Install dependencies
```bash
pip install PySide6 scapy pyqtgraph requests
```

> Tip: if you're on multiple Python installs or Windows, make sure pip installs into the same interpreter you'll run the app with — `py -m pip install ...` is a safe bet on Windows.

### 3. Run it
```bash
python cybera.py
```

**Windows:** the Network Sniffer needs raw-socket access, so run your terminal **as Administrator** or the capture will fail to start.
**Linux/macOS:** run with `sudo` instead, e.g. `sudo python3 cybera.py`.

---

##  Project Structure

```
cybera/
├── cybera.py            # Main application — hub UI + all 3 tool pages + entry point
├── sniffer.py           # Network Sniffer backend (packet capture engine, CSV logger)
├── email_backend.py     # Identity Scanner backend (LeakCheck API client)
├── password_backend.py  # Password Armor backend (HIBP API client + suggestion generator)
└── csv_files/           # Auto-created at runtime — stores network_log.csv
```

The app follows a simple split: each tool's **UI page** lives in `cybera.py`, and its **logic/API calls** live in a dedicated backend module. This keeps network/crypto code testable and reusable independent of the GUI.

---

##  Notes & Limitations

- The sniffer requires elevated privileges (Administrator/root) to open a raw socket — this is an OS requirement, not a bug.
- Hostname resolution for unknown IPs runs asynchronously and may briefly show "Resolving..." before updating.
- The Identity Scanner and Password Armor tools depend on third-party public APIs (LeakCheck, HaveIBeenPwned) and require an internet connection. If either service is unreachable, the app surfaces a clear connection error instead of crashing.
- This project was built for educational purposes as part of university coursework. Please use the Network Sniffer only on networks you own or have explicit permission to monitor.

---

## 📄 License

MIT — feel free to fork, learn from, or build on this project.
