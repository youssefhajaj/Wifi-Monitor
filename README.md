<div align="center">

# NETSIGHT

### Network Intelligence Dashboard

<br>

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.0+-000000?style=for-the-badge&logo=flask&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-003B57?style=for-the-badge&logo=sqlite&logoColor=white)
![Scapy](https://img.shields.io/badge/Scapy-Network-00C853?style=for-the-badge)
![JavaScript](https://img.shields.io/badge/JavaScript-ES6+-F7DF1E?style=for-the-badge&logo=javascript&logoColor=black)
![Chart.js](https://img.shields.io/badge/Chart.js-4.0-FF6384?style=for-the-badge&logo=chartdotjs&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-orange?style=for-the-badge)

<br>

> **See everything. Control everything. Block anything.**
>
> A self-hosted WiFi monitoring & control dashboard that shows every device on your network, what apps they're using, how long they've been on, and lets you block, kick, or schedule restrictions — all from one dark, hacker-style interface.

<br>

<img src="screenshots/overview.png" width="100%" alt="NetSight Dashboard">

</div>

---

<br>

## Table of Contents

- [Features](#features)
- [Screenshots](#screenshots)
- [How It Works](#how-it-works)
- [Tech Stack](#tech-stack)
- [Installation](#installation)
- [Usage Guide](#usage-guide)
- [Project Structure](#project-structure)
- [API Reference](#api-reference)
- [Security](#security)
- [Supported Routers](#supported-routers)
- [Contributing](#contributing)
- [Author](#author)

<br>

---

<br>

## Features

<table>
<tr>
<td width="50%">

### Real-Time Monitoring
- Live device tracking with status, speed & bandwidth
- App detection via **DNS + TLS SNI capture**
- Identifies Instagram, TikTok, YouTube, WhatsApp & 50+ services
- Screen time tracking per device (hours, minutes, seconds)
- Connection history heatmap (7-day view)

</td>
<td width="50%">

### Network Control
- Block any app/website with one click
- Scheduled blocking (bedtime mode) with multi-app select
- Kick or temporarily disconnect any device
- Change WiFi name, password, channel, visibility
- Reboot or disable WiFi remotely

</td>
</tr>
<tr>
<td width="50%">

### DNS Intelligence
- Full DNS query logging with service classification
- Parental control with 4 family DNS providers
- Custom DNS configuration
- DNS-over-HTTPS/TLS bypass detection
- Top domains & live query feed

</td>
<td width="50%">

### Diagnostics & Reports
- Network health score (0-100) with issue detection
- WiFi channel analysis & nearby network scan
- Best channel recommendation with one-click switch
- Built-in internet speed test
- 7-day usage reports with CSV export
- Browser push notifications

</td>
</tr>
</table>

<br>

---

<br>

## Screenshots

<details>
<summary><strong>Click to expand all screenshots</strong></summary>

<br>

### Login Page
> Clean, secure login with optional router credential update when switching WiFi networks.

<img src="screenshots/login.png" width="500" alt="Login">

<br>

### Overview Dashboard
> Real-time view of all connected devices, bandwidth charts, app activity detection, and live DNS feed.

<img src="screenshots/overview.png" width="100%" alt="Overview">

<br>

### App Activity
> See what every device is doing — Instagram, YouTube, Netflix, WhatsApp — classified by category with usage stats.

<img src="screenshots/app-activity.png" width="100%" alt="App Activity">

<br>

### DNS Intelligence
> Top queried domains across all devices, with service classification and recent query timeline.

<img src="screenshots/dns-intelligence.png" width="100%" alt="DNS Intelligence">

<br>

### Control Panel
> Three-panel layout: instant app blocking, scheduled blocking (bedtime mode), and per-device screen time tracking.

<img src="screenshots/control-panel.png" width="100%" alt="Control Panel">

<br>

### Reports
> 7-day usage history, hourly activity breakdown, connection history heatmap, and CSV data export.

<img src="screenshots/reports.png" width="100%" alt="Reports">

<br>

### Router Control
> Full router management: change SSID, password, channel, hide network, reboot, kick/disconnect devices.

<img src="screenshots/router.png" width="100%" alt="Router">

<br>

### Diagnostics
> Network health score, channel congestion analysis, nearby WiFi scan, speed test, and top bandwidth users.

<img src="screenshots/diagnostics.png" width="100%" alt="Diagnostics">

<br>

### DNS Control & Parental
> Switch DNS providers, enable parental control (blocks adult content), or set custom DNS — with auto router reboot.

<img src="screenshots/dns-control.png" width="100%" alt="DNS Control">

</details>

<br>

---

<br>

## How It Works

NetSight combines **four detection methods** to give you complete visibility over your network:

<br>

### 1. Router Scraping
> Polls your router's admin pages every 60 seconds to collect device info.

```
Router (192.168.1.1)
    |
    |-- DHCP Client Table ──> Device names, IPs, MACs
    |-- Wireless Client Table ──> TX/RX packets, link speed
    |-- Status Page ──> DSL speed, uptime, channel
```

The app logs into your router's web interface (just like you would in a browser) and scrapes the HTML tables to extract connected devices and their bandwidth usage.

<br>

### 2. DNS Proxy
> Runs a DNS forwarder on port 53 that logs every domain query.

```python
# When a device asks "where is instagram.com?"
# Our DNS proxy:
#   1. Logs it (who asked, what domain, when)
#   2. Checks the blocklist (is it blocked?)
#   3. If blocked: returns 0.0.0.0 (page won't load)
#   4. If allowed: forwards to real DNS (8.8.8.8) and returns the answer
```

This catches all **plain-text DNS** queries. But modern apps like Instagram and TikTok use encrypted DNS to hide their traffic — that's where method 3 comes in.

<br>

### 3. TLS SNI Capture (ARP Spoofing)
> Intercepts HTTPS connections to read the destination domain from TLS handshakes.

```
Normal traffic flow:
  Phone ──> Router ──> Internet

With NetSight ARP spoofing:
  Phone ──> NetSight (reads SNI) ──> Router ──> Internet
```

Every HTTPS connection starts with a **TLS ClientHello** message that contains the **Server Name Indication (SNI)** — the domain being connected to, in plain text. NetSight uses ARP spoofing to position itself between devices and the router, then extracts the SNI from every connection.

```python
def extract_sni(raw_bytes):
    """Extract hostname from TLS ClientHello SNI extension."""
    # TLS record type 0x16 = Handshake
    # Handshake type 0x01 = ClientHello
    # Extension type 0x0000 = SNI
    # Parse through: session_id, cipher_suites, compression, extensions
    # Find SNI extension and extract the hostname
```

This catches **everything** — Instagram, TikTok, WhatsApp, games, any app — regardless of which DNS method they use.

<br>

### 4. App Classification
> Maps raw domains to known services using a 60+ entry lookup table.

```python
SERVICE_MAP = {
    "instagram":    {"name": "Instagram",   "category": "Social Media",  "color": "#E1306C"},
    "cdninstagram": {"name": "Instagram",   "category": "Social Media",  "color": "#E1306C"},
    "tiktok":       {"name": "TikTok",      "category": "Social Media",  "color": "#000000"},
    "youtube":      {"name": "YouTube",     "category": "Streaming",     "color": "#FF0000"},
    "whatsapp":     {"name": "WhatsApp",    "category": "Messaging",     "color": "#25D366"},
    "netflix":      {"name": "Netflix",     "category": "Streaming",     "color": "#E50914"},
    # ... 50+ more services
}
```

When a domain like `scontent-mrs2-2.cdninstagram.com` is detected (via DNS or SNI), it gets classified as **Instagram / Social Media** with the correct icon and color.

<br>

---

<br>

## Tech Stack

| Layer | Technology | Purpose |
|-------|-----------|---------|
| **Backend** | Python 3.10+ | Core application logic |
| **Web Framework** | Flask 3.0 | REST API + HTML serving |
| **Database** | SQLite | Device data, DNS logs, bandwidth history |
| **Packet Capture** | Scapy | ARP spoofing + TLS SNI extraction |
| **DNS** | dnslib | DNS proxy server (port 53) |
| **Router Scraping** | Requests + BeautifulSoup | Automated router control |
| **Frontend** | Vanilla JavaScript | Single-page app, no frameworks |
| **Charts** | Chart.js 4 | Bandwidth, latency, and usage graphs |
| **Auth** | Flask Sessions + SHA-256 | Dashboard password protection |
| **Networking** | macOS pf (packet filter) | NAT rules + DNS-over-TLS blocking |

<br>

---

<br>

## Installation

### Prerequisites

- **Python 3.10+**
- **macOS** (for ARP spoofing and packet filter) or **Linux** (with iptables)
- **sudo access** (required for DNS proxy on port 53 and packet capture)
- A WiFi router with a web admin interface

### Quick Start

```bash
# 1. Clone the repository
git clone https://github.com/youssefhajaj/Wifi-Monitor.git
cd Wifi-Monitor

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run with sudo (required for DNS proxy + packet capture)
sudo python3 app.py
```

### First-Time Setup

1. Open **http://localhost:5555** in your browser
2. You'll see the **Setup Wizard**:

| Field | Description |
|-------|------------|
| Router IP | Your router's admin address (usually `192.168.1.1` or `192.168.0.1`) |
| Router Username | Admin username (usually `admin`) |
| Router Password | Your router's admin password |
| Dashboard Password | Choose a password for the NetSight dashboard |

3. The app **tests the router connection** before saving — wrong credentials are rejected
4. You're in! Data collection starts immediately

### Auto-Start on Boot (macOS)

```bash
# Create a LaunchDaemon for auto-start
sudo cp com.wifimonitor.plist /Library/LaunchDaemons/
sudo launchctl load /Library/LaunchDaemons/com.wifimonitor.plist
```

<br>

---

<br>

## Usage Guide

### Overview Tab
> Your command center. See all connected devices, their bandwidth usage, and what apps they're running.

- **Device list** (left): Click any device to see its bandwidth graph and app activity
- **Bandwidth chart** (center): Real-time download/upload per device
- **Live feed** (right): Every DNS query and TLS connection in real-time
- **Edit button**: Click `edit` next to any device name to rename it (e.g., "Samsung" to "Living Room TV")

### App Activity Tab
> Global view of what apps are being used across your entire network.

- See all active apps with the devices using them
- Category breakdown chart (Social Media, Streaming, Messaging, etc.)
- Per-device app usage with query counts

### DNS Intelligence Tab
> Deep dive into every domain query on your network.

- **Top domains**: Most queried domains with hit count and service classification
- **Recent queries**: Real-time feed with device name, service icon, and domain

### Control Panel Tab
> Block apps, schedule restrictions, and track screen time.

| Section | What It Does |
|---------|-------------|
| **Block Apps** | Instantly block any domain/app. Quick-block buttons for TikTok, Instagram, etc. |
| **Scheduled Blocking** | Select multiple apps, set time window (e.g., 22:00-08:00), pick days. Auto-enforced. |
| **Screen Time** | Click a device to see per-app usage in hours/minutes/seconds with session tracking. |

### Reports Tab
> Historical data and exports.

- **7-day chart**: DNS queries per day with top apps
- **Hourly breakdown**: Click a device to see hour-by-hour activity
- **Connection history**: Heatmap showing when each device was online over 7 days
- **CSV Export**: Download devices, bandwidth, or DNS data as CSV files

### Router Tab
> Full router control without opening the router's admin page.

| Action | Description |
|--------|------------|
| Change SSID | Rename your WiFi network |
| Change Password | Set new WiFi password (all devices disconnect) |
| Change Channel | Switch WiFi channel (20-second restart) |
| Hide/Show SSID | Make network invisible or visible |
| Reboot | Restart the router (~60 seconds) |
| Disable/Enable WiFi | Turn wireless on or off |
| Kick | Permanently block a device (MAC filter) |
| Disconnect | Temporarily disconnect (device auto-reconnects) |
| Allow | Unblock a kicked device |

**Network Interceptor Toggle** — Found in **Dashboard Settings** at the bottom-right of the Router tab. This toggle controls the ARP spoof + TLS SNI capture engine that routes all network traffic through your Mac for deep app detection.

| State | What Happens |
|-------|-------------|
| **ON** | Your Mac acts as the network gateway — all device traffic flows through it, enabling full app detection (Instagram, TikTok, WhatsApp, etc.) even when apps use encrypted DNS |
| **OFF** | Normal network routing is restored — devices connect directly to the router. App detection falls back to DNS-only mode. Recommended when not actively monitoring, as interception can slow down the network (especially after sleep/wake cycles) |

The setting persists across restarts — if you turn it off, it stays off until you re-enable it from the dashboard.

### Diagnostics Tab
> Network health check and optimization.

- **Health score** (0-100): Auto-diagnosis of latency, packet loss, channel congestion
- **Speed test**: Download/upload speed measurement via Cloudflare
- **Channel analysis**: See competing networks, channel scores, and best channel recommendation
- **Top users**: Who's consuming the most bandwidth today

### DNS Control Tab
> DNS server management and parental control.

**Parental Control Providers:**

| Provider | DNS Servers | What It Blocks |
|----------|-----------|----------------|
| Cloudflare Family | `1.1.1.3` / `1.0.0.3` | Adult content |
| OpenDNS FamilyShield | `208.67.222.123` / `208.67.220.123` | Adult content |
| CleanBrowsing Family | `185.228.168.168` / `185.228.169.168` | Adult + SafeSearch + YouTube restricted |
| AdGuard Family | `94.140.14.15` / `94.140.15.16` | Adult + ads + trackers |

One click to enable, auto-reboots router to apply.

<br>

---

<br>

## Project Structure

```
Wifi-Monitor/
|
|-- app.py                  # Main application (Flask + all APIs + services)
|   |-- Config management   # Dynamic config from config.json
|   |-- Authentication      # Login, setup, session management
|   |-- Router scraper      # Polls router for device/bandwidth data
|   |-- DNS proxy           # Port 53 forwarder with blocklist
|   |-- Ping monitor        # Latency/jitter/loss tracking
|   |-- Scheduler           # Enforces time-based app blocks
|   |-- Router control      # SSID, password, channel, kick, DNS
|   |-- 25+ REST APIs       # All dashboard data endpoints
|
|-- interceptor.py          # Network interception engine
|   |-- ARP spoofing        # Man-in-the-middle positioning
|   |-- TLS SNI extraction  # Read domains from HTTPS handshakes
|   |-- Packet forwarding   # NAT rules for transparent proxying
|
|-- templates/
|   |-- index.html          # Main dashboard (single-page app, ~1500 lines)
|   |-- login.html          # Login page with router credential update
|   |-- setup.html          # First-time setup wizard
|
|-- screenshots/            # Dashboard screenshots for README
|-- config.json             # Router + dashboard credentials (gitignored)
|-- wifi_monitor.db         # SQLite database (gitignored)
|-- requirements.txt        # Python dependencies
|-- .gitignore              # Excludes credentials and private data
```

<br>

---

<br>

## API Reference

<details>
<summary><strong>Click to expand full API list</strong></summary>

<br>

All endpoints require authentication (session cookie from `/login`).

### Monitoring
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/overview` | All devices, stats, alerts, events |
| GET | `/api/bandwidth/<mac>` | 24h bandwidth for a device |
| GET | `/api/bandwidth_summary` | Today's bandwidth per device |
| GET | `/api/activity/<ip>` | Active apps for a device |
| GET | `/api/network_activity` | Active apps across all devices |
| GET | `/api/screentime/<ip>` | Screen time per app with sessions |
| GET | `/api/connection_history` | 7-day online/offline heatmap |

### DNS
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/dns_recent` | Last 100 DNS queries |
| GET | `/api/dns_top_domains` | Top 50 domains today |
| GET | `/api/dns/<ip>` | DNS queries for a specific device |
| GET | `/api/dns_timeline` | Hourly DNS breakdown |

### Control
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET/POST | `/api/blocklist` | List or add blocked domains |
| DELETE | `/api/blocklist/<id>` | Remove a block |
| POST | `/api/blocklist/<id>/toggle` | Pause/resume a block |
| GET/POST | `/api/schedules` | List or add scheduled blocks |
| DELETE | `/api/schedules/<id>` | Remove a schedule |
| POST | `/api/device/rename` | Rename a device |

### Interceptor
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/interceptor/status` | Check if interceptor is active |
| POST | `/api/interceptor/toggle` | Start or stop the interceptor (`{"enable": true/false}`) |

### Router
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/router/status` | SSID, channel, uptime, speeds |
| POST | `/api/router/reboot` | Reboot the router |
| POST | `/api/router/ssid` | Change WiFi name |
| POST | `/api/router/password` | Change WiFi password |
| POST | `/api/router/channel` | Change WiFi channel |
| POST | `/api/router/hidden` | Hide/show SSID |
| POST | `/api/router/kick` | Block device (MAC filter) |
| POST | `/api/router/disconnect` | Temporary deauth |
| POST | `/api/router/unkick` | Unblock device |
| GET/POST | `/api/router/dns` | Get/set DNS servers |
| GET | `/api/router/blocked_macs` | List blocked MACs |

### Reports & Diagnostics
| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/diagnostics` | Health score, channel analysis, top users |
| POST | `/api/speedtest` | Run download/upload speed test |
| GET | `/api/history/daily` | 7-day usage summary |
| GET | `/api/history/hourly/<ip>` | Hourly activity for a device |
| GET | `/api/export/csv/<type>` | Download CSV (devices/bandwidth/dns) |

</details>

<br>

---

<br>

## Security

| Feature | Implementation |
|---------|---------------|
| **Dashboard auth** | Password hashed with SHA-256, session-based |
| **Config protection** | `config.json` created with `chmod 600` (owner-only) |
| **API protection** | All endpoints require active session |
| **Credential validation** | Router login tested before saving |
| **No cloud** | Everything runs locally, zero external data transmission |
| **Gitignored secrets** | `config.json` and `wifi_monitor.db` never committed |

<br>

---

<br>

## Supported Routers

The **monitoring features** (device tracking, app detection, DNS logging, screen time) work with **any router** — they don't depend on the router model.

The **control features** (change SSID, kick devices, reboot) use the router's web admin interface. Currently tested with:

| Router | Status |
|--------|--------|
| **DSL-124 (D-Link)** | Fully supported |
| Other D-Link models | Likely compatible |
| TP-Link | May need adapter code |
| Other routers | Monitoring works, control needs adaptation |

> Want to add support for your router? The router control is isolated in the `RouterControl` class in `app.py`. Override the methods with your router's CGI endpoints.

<br>

---

<br>

## Contributing

Contributions are welcome! Here's how:

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

### Ideas for Contributions
- Support for more router models (TP-Link, Netgear, etc.)
- Linux support (iptables instead of pf)
- Mobile-responsive dashboard
- Dark/light theme toggle
- Bandwidth speed limiting per device (QoS)

<br>

---

<br>

<div align="center">

## Author

**Made by Youssef Hajaj**

If you found this useful, give it a star and share it with others!

Thanks for reading.

<br>

[![GitHub](https://img.shields.io/badge/GitHub-youssefhajaj-181717?style=for-the-badge&logo=github)](https://github.com/youssefhajaj)

</div>
