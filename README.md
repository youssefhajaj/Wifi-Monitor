<div align="center">

<br>

<img src="https://img.shields.io/badge/%E2%96%88%E2%96%88%E2%96%88-NETSIGHT-00f0ff?style=for-the-badge&labelColor=0a1118" alt="NetSight">

# `N E T S I G H T`

### **Network Intelligence Dashboard**

<br>

[![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=flat-square&logo=python&logoColor=white)](https://python.org)
[![Flask](https://img.shields.io/badge/Flask-3.0+-000000?style=flat-square&logo=flask&logoColor=white)](https://flask.palletsprojects.com)
[![SQLite](https://img.shields.io/badge/SQLite-003B57?style=flat-square&logo=sqlite&logoColor=white)](https://sqlite.org)
[![Scapy](https://img.shields.io/badge/Scapy-Network_Capture-00C853?style=flat-square)](https://scapy.net)
[![Chart.js](https://img.shields.io/badge/Chart.js-4.0-FF6384?style=flat-square&logo=chartdotjs&logoColor=white)](https://chartjs.org)
[![License](https://img.shields.io/badge/License-MIT-orange?style=flat-square)](LICENSE)

<br>

```
 ╔═══════════════════════════════════════════════════════════╗
 ║   See everything.  Control everything.  Block anything.  ║
 ╚═══════════════════════════════════════════════════════════╝
```

A self-hosted WiFi monitoring & control dashboard that shows every device
on your network, what apps they're using, how long they've been on, and
lets you block, kick, or schedule restrictions — all from one dark,
hacker-style interface.

<br>

<img src="screenshots/overview.png" width="100%" alt="NetSight Dashboard">

<br>

</div>

---

<br>

## 📑 Table of Contents

> **Jump to any section**

| | Section | What You'll Find |
|---|---------|-----------------|
| 🔍 | [Features](#-features) | What NetSight can do |
| 📸 | [Screenshots](#-screenshots) | Every tab of the dashboard |
| ⚙️ | [How It Works](#%EF%B8%8F-how-it-works) | The 4 detection methods explained |
| 🧱 | [Tech Stack](#-tech-stack) | Technologies used |
| 📦 | [Installation](#-installation) | Setup in 3 commands |
| 📖 | [Usage Guide](#-usage-guide) | Tab-by-tab walkthrough |
| 🗂️ | [Project Structure](#%EF%B8%8F-project-structure) | File organization |
| 🔌 | [API Reference](#-api-reference) | All 30+ REST endpoints |
| 🔒 | [Security](#-security) | How your data stays safe |
| 📡 | [Supported Routers](#-supported-routers) | Compatibility info |
| 🤝 | [Contributing](#-contributing) | How to add features |
| 👤 | [Author](#-author) | Who made this |

<br>

---

<br>

## 🔍 Features

<table>
<tr>
<td width="50%">

### 📡 Real-Time Monitoring
> _Know exactly who's on your network and what they're doing_

- ✅ Live device tracking with status, speed & bandwidth
- ✅ App detection via **DNS + TLS SNI capture**
- ✅ Identifies Instagram, TikTok, YouTube, WhatsApp & **50+ services**
- ✅ Screen time tracking per device (hours, minutes, seconds)
- ✅ Connection history heatmap (7-day view)

</td>
<td width="50%">

### 🎮 Network Control
> _Your network, your rules_

- ✅ Block any app/website with one click
- ✅ Scheduled blocking (bedtime mode) with multi-app select
- ✅ Kick or temporarily disconnect any device
- ✅ Change WiFi name, password, channel, visibility
- ✅ Reboot or disable WiFi remotely

</td>
</tr>
<tr>
<td width="50%">

### 🧠 DNS Intelligence
> _See every query, classify every domain_

- ✅ Full DNS query logging with service classification
- ✅ Parental control with 4 family DNS providers
- ✅ Custom DNS configuration
- ✅ DNS-over-HTTPS/TLS bypass detection
- ✅ Top domains & live query feed

</td>
<td width="50%">

### 📊 Diagnostics & Reports
> _Health checks, speed tests, and exportable data_

- ✅ Network health score (0-100) with issue detection
- ✅ WiFi channel analysis & nearby network scan
- ✅ Best channel recommendation with one-click switch
- ✅ Built-in internet speed test
- ✅ 7-day usage reports with CSV export
- ✅ Browser push notifications

</td>
</tr>
</table>

<br>

---

<br>

## 📸 Screenshots

> [!TIP]
> Click any screenshot to view it full-size.

<br>

<div align="center">

#### 🔐 Login Page
> Clean, secure login with optional router credential update when switching WiFi networks.

<img src="screenshots/login.png" width="600" alt="Login">

</div>

<br>

---

<div align="center">

#### 📊 Overview Dashboard
> Real-time view of all connected devices, bandwidth charts, app activity detection, and live DNS feed.

<img src="screenshots/overview.png" width="100%" alt="Overview">

</div>

<br>

---

<div align="center">

#### 📱 App Activity
> See what every device is doing — Instagram, YouTube, Netflix, WhatsApp — classified by category with usage stats.

<img src="screenshots/app-activity.png" width="100%" alt="App Activity">

</div>

<br>

---

<div align="center">

#### 🧠 DNS Intelligence
> Top queried domains across all devices, with service classification and recent query timeline.

<img src="screenshots/dns-intelligence.png" width="100%" alt="DNS Intelligence">

</div>

<br>

---

<div align="center">

#### 🛡️ Control Panel
> Three-panel layout: instant app blocking, scheduled blocking (bedtime mode), and per-device screen time tracking.

<img src="screenshots/control-panel.png" width="100%" alt="Control Panel">

</div>

<br>

---

<div align="center">

#### 📈 Reports
> 7-day usage history, hourly activity breakdown, connection history heatmap, and CSV data export.

<img src="screenshots/reports.png" width="100%" alt="Reports">

</div>

<br>

---

<div align="center">

#### 🔧 Router Control
> Full router management: change SSID, password, channel, hide network, reboot, kick/disconnect devices.

<img src="screenshots/router.png" width="100%" alt="Router">

</div>

<br>

---

<div align="center">

#### 🩺 Diagnostics
> Network health score, channel congestion analysis, nearby WiFi scan, speed test, and top bandwidth users.

<img src="screenshots/diagnostics.png" width="100%" alt="Diagnostics">

</div>

<br>

---

<div align="center">

#### 🌐 DNS Control & Parental
> Switch DNS providers, enable parental control (blocks adult content), or set custom DNS — with auto router reboot.

<img src="screenshots/dns-control.png" width="100%" alt="DNS Control">

</div>

<br>

---

<br>

## ⚙️ How It Works

> [!NOTE]
> NetSight combines **four detection methods** to give you complete visibility over your network.
> Each layer catches what the others miss.

<br>

```mermaid
graph LR
    A[📱 Devices] -->|DNS queries| B[🔤 DNS Proxy]
    A -->|HTTPS traffic| C[🔍 SNI Sniffer]
    D[🌐 Router] -->|Device info| E[📡 Router Scraper]
    B --> F[(🗄️ SQLite DB)]
    C --> F
    E --> F
    F --> G[📊 Dashboard]
    
    style A fill:#1a1a2e,stroke:#00f0ff,color:#fff
    style B fill:#1a1a2e,stroke:#ff9f1a,color:#fff
    style C fill:#1a1a2e,stroke:#00ff88,color:#fff
    style D fill:#1a1a2e,stroke:#a855f7,color:#fff
    style E fill:#1a1a2e,stroke:#a855f7,color:#fff
    style F fill:#1a1a2e,stroke:#3b82f6,color:#fff
    style G fill:#1a1a2e,stroke:#00f0ff,color:#fff
```

<br>

### `01` Router Scraping

> Polls your router's admin pages every 60 seconds to collect device info.

```
Router (192.168.1.1)
    │
    ├── DHCP Client Table ──────► Device names, IPs, MACs
    ├── Wireless Client Table ──► TX/RX packets, link speed
    └── Status Page ────────────► DSL speed, uptime, channel
```

The app logs into your router's web interface (just like you would in a browser) and scrapes the HTML tables to extract connected devices and their bandwidth usage.

<br>

### `02` DNS Proxy

> Runs a DNS forwarder on port 53 that logs every domain query.

```python
# When a device asks "where is instagram.com?"
# Our DNS proxy:
#   1. Logs it (who asked, what domain, when)
#   2. Checks the blocklist (is it blocked?)
#   3. If blocked → returns 0.0.0.0 (page won't load)
#   4. If allowed → forwards to real DNS (8.8.8.8) and returns the answer
```

This catches all **plain-text DNS** queries. But modern apps like Instagram and TikTok use encrypted DNS to hide their traffic — that's where method 3 comes in.

<br>

### `03` TLS SNI Capture (ARP Spoofing)

> [!IMPORTANT]
> This is the key feature that separates NetSight from basic DNS monitors.
> It catches **every** app — even those using encrypted DNS.

```mermaid
graph LR
    subgraph "Normal Traffic Flow"
        P1[📱 Phone] -->|direct| R1[🌐 Router] -->|direct| I1[☁️ Internet]
    end
    
    style P1 fill:#1a1a2e,stroke:#ff3355,color:#fff
    style R1 fill:#1a1a2e,stroke:#ff3355,color:#fff
    style I1 fill:#1a1a2e,stroke:#ff3355,color:#fff
```

```mermaid
graph LR
    subgraph "With NetSight Interception"
        P2[📱 Phone] -->|spoofed| N[💻 NetSight] -->|forwards| R2[🌐 Router] --> I2[☁️ Internet]
        N -->|reads SNI| DB[(🗄️ Logs)]
    end
    
    style P2 fill:#1a1a2e,stroke:#00ff88,color:#fff
    style N fill:#1a1a2e,stroke:#00f0ff,color:#fff
    style R2 fill:#1a1a2e,stroke:#00ff88,color:#fff
    style I2 fill:#1a1a2e,stroke:#00ff88,color:#fff
    style DB fill:#1a1a2e,stroke:#ff9f1a,color:#fff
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

> [!TIP]
> The interceptor can be **toggled on/off** from the dashboard without restarting.
> Go to **Router tab → Dashboard Settings → Network Interceptor** toggle.
> When off, your Mac returns to normal routing and app detection falls back to DNS-only.

<br>

### `04` App Classification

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

## 🧱 Tech Stack

```mermaid
graph TB
    subgraph "🖥️ Frontend"
        JS[⚡ Vanilla JS] --> CJ[📊 Chart.js 4]
    end
    
    subgraph "🐍 Backend"
        FL[🌐 Flask 3.0] --> DB[(🗄️ SQLite)]
        FL --> AUTH[🔐 SHA-256 Auth]
    end
    
    subgraph "📡 Network Layer"
        SC[🔍 Scapy] --> ARP[📡 ARP Spoof]
        SC --> SNI[🔤 SNI Extract]
        DNS[📨 dnslib] --> PROXY[🛡️ DNS Proxy]
        RS[🔧 Requests + BS4] --> ROUTER[🌐 Router Scrape]
        PF[🛡️ macOS pf] --> NAT[🔄 NAT Rules]
    end
    
    JS --> FL
    ARP --> DB
    SNI --> DB
    PROXY --> DB
    ROUTER --> DB
    
    style JS fill:#1a1a2e,stroke:#F7DF1E,color:#fff
    style CJ fill:#1a1a2e,stroke:#FF6384,color:#fff
    style FL fill:#1a1a2e,stroke:#000,color:#fff
    style DB fill:#1a1a2e,stroke:#003B57,color:#fff
    style AUTH fill:#1a1a2e,stroke:#ff9f1a,color:#fff
    style SC fill:#1a1a2e,stroke:#00C853,color:#fff
    style ARP fill:#1a1a2e,stroke:#00f0ff,color:#fff
    style SNI fill:#1a1a2e,stroke:#00ff88,color:#fff
    style DNS fill:#1a1a2e,stroke:#a855f7,color:#fff
    style PROXY fill:#1a1a2e,stroke:#a855f7,color:#fff
    style RS fill:#1a1a2e,stroke:#3b82f6,color:#fff
    style ROUTER fill:#1a1a2e,stroke:#3b82f6,color:#fff
    style PF fill:#1a1a2e,stroke:#ff3355,color:#fff
    style NAT fill:#1a1a2e,stroke:#ff3355,color:#fff
```

| Layer | Technology | Purpose |
|:------|:-----------|:--------|
| 🐍 **Backend** | Python 3.10+ | Core application logic |
| 🌐 **Web Framework** | Flask 3.0 | REST API + HTML serving |
| 🗄️ **Database** | SQLite | Device data, DNS logs, bandwidth history |
| 📡 **Packet Capture** | Scapy | ARP spoofing + TLS SNI extraction |
| 🔤 **DNS** | dnslib | DNS proxy server (port 53) |
| 🔧 **Router Scraping** | Requests + BeautifulSoup | Automated router control |
| ⚡ **Frontend** | Vanilla JavaScript | Single-page app, no frameworks |
| 📊 **Charts** | Chart.js 4 | Bandwidth, latency, and usage graphs |
| 🔐 **Auth** | Flask Sessions + SHA-256 | Dashboard password protection |
| 🛡️ **Networking** | macOS pf (packet filter) | NAT rules + DNS-over-TLS blocking |

<br>

---

<br>

## 📦 Installation

### Prerequisites

> [!WARNING]
> **sudo access is required** — NetSight needs root privileges for DNS proxy (port 53) and packet capture.

- **Python 3.10+**
- **macOS** (for ARP spoofing and packet filter) or **Linux** (with iptables)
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
|:------|:-----------|
| 🌐 Router IP | Your router's admin address (usually `192.168.1.1` or `192.168.0.1`) |
| 👤 Router Username | Admin username (usually `admin`) |
| 🔑 Router Password | Your router's admin password |
| 🔒 Dashboard Password | Choose a password for the NetSight dashboard |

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

## 📖 Usage Guide

> [!NOTE]
> NetSight is a single-page app with **8 tabs**. Here's what each one does.

<br>

<table>
<tr>
<td width="50%">

### `OVERVIEW`
#### Your Command Center

> See all connected devices, their bandwidth usage, and what apps they're running.

- **Device list** (left): Click any device to see its bandwidth graph and app activity
- **Bandwidth chart** (center): Real-time download/upload per device
- **Live feed** (right): Every DNS query and TLS connection in real-time
- **Edit button**: Click `edit` next to any device name to rename it

</td>
<td width="50%">

### `APP ACTIVITY`
#### Global App View

> See what every device is doing — classified by category.

- See all active apps with the devices using them
- Category breakdown chart (Social Media, Streaming, Messaging, etc.)
- Per-device app usage with query counts

</td>
</tr>
<tr>
<td width="50%">

### `DNS INTELLIGENCE`
#### Domain Deep Dive

> Every DNS query on your network, classified and searchable.

- **Top domains**: Most queried domains with hit count and service classification
- **Recent queries**: Real-time feed with device name, service icon, and domain

</td>
<td width="50%">

### `CONTROL PANEL`
#### Block, Schedule, Monitor

> Block apps, schedule restrictions, and track screen time.

- 🚫 **Block Apps** — Instantly block any domain/app
- ⏰ **Scheduled Blocking** — Bedtime mode with multi-app select
- ⏱️ **Screen Time** — Per-app usage tracking with sessions

</td>
</tr>
<tr>
<td width="50%">

### `REPORTS`
#### Historical Data & Exports

> 7 days of data, visualized and downloadable.

- **7-day chart**: DNS queries per day with top apps
- **Hourly breakdown**: Click a device for hour-by-hour activity
- **Connection history**: 7-day online/offline heatmap
- **CSV Export**: Download devices, bandwidth, or DNS data

</td>
<td width="50%">

### `DIAGNOSTICS`
#### Network Health

> Auto-diagnosis, speed tests, and channel optimization.

- **Health score** (0-100): Latency, packet loss, channel congestion
- **Speed test**: Download/upload via Cloudflare
- **Channel analysis**: Best channel recommendation
- **Top users**: Biggest bandwidth consumers

</td>
</tr>
</table>

<br>

### `ROUTER` — Full Router Control

> Manage your router without opening its admin page.

| Action | Description |
|:-------|:-----------|
| 📝 Change SSID | Rename your WiFi network |
| 🔑 Change Password | Set new WiFi password (all devices disconnect) |
| 📻 Change Channel | Switch WiFi channel (20-second restart) |
| 👁️ Hide/Show SSID | Make network invisible or visible |
| 🔄 Reboot | Restart the router (~60 seconds) |
| ⚡ Disable/Enable WiFi | Turn wireless on or off |
| 🚫 Kick | Permanently block a device (MAC filter) |
| ⏏️ Disconnect | Temporarily disconnect (device auto-reconnects) |
| ✅ Allow | Unblock a kicked device |

> [!IMPORTANT]
> **Network Interceptor Toggle** — Found in **Dashboard Settings** at the bottom-right of the Router tab.
>
> | State | What Happens |
> |:------|:------------|
> | **🟢 ON** | Your Mac acts as the network gateway — all device traffic flows through it, enabling full app detection even when apps use encrypted DNS |
> | **⚫ OFF** | Normal routing restored — devices connect directly to the router. App detection falls back to DNS-only. **Recommended when not actively monitoring** |
>
> The setting persists across restarts.

<br>

### `DNS CONTROL` — Parental Controls & DNS

> One-click parental control with auto router reboot.

| Provider | DNS Servers | What It Blocks |
|:---------|:-----------|:---------------|
| 🛡️ Cloudflare Family | `1.1.1.3` / `1.0.0.3` | Adult content |
| 🛡️ OpenDNS FamilyShield | `208.67.222.123` / `208.67.220.123` | Adult content |
| 🛡️ CleanBrowsing Family | `185.228.168.168` / `185.228.169.168` | Adult + SafeSearch + YouTube restricted |
| 🛡️ AdGuard Family | `94.140.14.15` / `94.140.15.16` | Adult + ads + trackers |

<br>

---

<br>

## 🗂️ Project Structure

```
Wifi-Monitor/
│
├── app.py                  # Main application (Flask + all APIs + services)
│   ├── Config management   # Dynamic config from config.json
│   ├── Authentication      # Login, setup, session management
│   ├── Router scraper      # Polls router for device/bandwidth data
│   ├── DNS proxy           # Port 53 forwarder with blocklist
│   ├── Ping monitor        # Latency/jitter/loss tracking
│   ├── Scheduler           # Enforces time-based app blocks
│   ├── Router control      # SSID, password, channel, kick, DNS
│   └── 30+ REST APIs       # All dashboard data endpoints
│
├── interceptor.py          # Network interception engine
│   ├── ARP spoofing        # Man-in-the-middle positioning
│   ├── TLS SNI extraction  # Read domains from HTTPS handshakes
│   └── Packet forwarding   # NAT rules for transparent proxying
│
├── dns_proxy.py            # Standalone DNS forwarder
├── templates/
│   ├── index.html          # Main dashboard (single-page app, ~1800 lines)
│   ├── login.html          # Login page with router credential update
│   └── setup.html          # First-time setup wizard
│
├── screenshots/            # Dashboard screenshots for README
├── config.json             # Router + dashboard credentials (gitignored)
├── wifi_monitor.db         # SQLite database (gitignored)
├── requirements.txt        # Python dependencies
└── .gitignore              # Excludes credentials and private data
```

<br>

---

<br>

## 🔌 API Reference

> All endpoints require authentication (session cookie from `/login`).

<br>

#### 📡 Monitoring

| Method | Endpoint | Description |
|:-------|:---------|:------------|
| `GET` | `/api/overview` | All devices, stats, alerts, events |
| `GET` | `/api/bandwidth/<mac>` | 24h bandwidth for a device |
| `GET` | `/api/bandwidth_summary` | Today's bandwidth per device |
| `GET` | `/api/activity/<ip>` | Active apps for a device |
| `GET` | `/api/network_activity` | Active apps across all devices |
| `GET` | `/api/screentime/<ip>` | Screen time per app with sessions |
| `GET` | `/api/connection_history` | 7-day online/offline heatmap |

#### 🧠 DNS

| Method | Endpoint | Description |
|:-------|:---------|:------------|
| `GET` | `/api/dns_recent` | Last 100 DNS queries |
| `GET` | `/api/dns_top_domains` | Top 50 domains today |
| `GET` | `/api/dns/<ip>` | DNS queries for a specific device |
| `GET` | `/api/dns_timeline` | Hourly DNS breakdown |

#### 🎮 Control

| Method | Endpoint | Description |
|:-------|:---------|:------------|
| `GET/POST` | `/api/blocklist` | List or add blocked domains |
| `DELETE` | `/api/blocklist/<id>` | Remove a block |
| `POST` | `/api/blocklist/<id>/toggle` | Pause/resume a block |
| `GET/POST` | `/api/schedules` | List or add scheduled blocks |
| `DELETE` | `/api/schedules/<id>` | Remove a schedule |
| `POST` | `/api/device/rename` | Rename a device |

#### 🔄 Interceptor

| Method | Endpoint | Description |
|:-------|:---------|:------------|
| `GET` | `/api/interceptor/status` | Check if interceptor is active |
| `POST` | `/api/interceptor/toggle` | Start or stop (`{"enable": true/false}`) |

#### 🔧 Router

| Method | Endpoint | Description |
|:-------|:---------|:------------|
| `GET` | `/api/router/status` | SSID, channel, uptime, speeds |
| `POST` | `/api/router/reboot` | Reboot the router |
| `POST` | `/api/router/ssid` | Change WiFi name |
| `POST` | `/api/router/password` | Change WiFi password |
| `POST` | `/api/router/channel` | Change WiFi channel |
| `POST` | `/api/router/hidden` | Hide/show SSID |
| `POST` | `/api/router/kick` | Block device (MAC filter) |
| `POST` | `/api/router/disconnect` | Temporary deauth |
| `POST` | `/api/router/unkick` | Unblock device |
| `GET/POST` | `/api/router/dns` | Get/set DNS servers |
| `GET` | `/api/router/blocked_macs` | List blocked MACs |

#### 📊 Reports & Diagnostics

| Method | Endpoint | Description |
|:-------|:---------|:------------|
| `GET` | `/api/diagnostics` | Health score, channel analysis, top users |
| `POST` | `/api/speedtest` | Run download/upload speed test |
| `GET` | `/api/history/daily` | 7-day usage summary |
| `GET` | `/api/history/hourly/<ip>` | Hourly activity for a device |
| `GET` | `/api/export/csv/<type>` | Download CSV (devices/bandwidth/dns) |

<br>

---

<br>

## 🔒 Security

> [!CAUTION]
> NetSight uses ARP spoofing and packet capture. **Only use it on networks you own or have permission to monitor.**

| Feature | Implementation |
|:--------|:--------------|
| 🔐 **Dashboard auth** | Password hashed with SHA-256, session-based |
| 📄 **Config protection** | `config.json` created with `chmod 600` (owner-only) |
| 🛡️ **API protection** | All endpoints require active session |
| ✅ **Credential validation** | Router login tested before saving |
| 🏠 **No cloud** | Everything runs locally, zero external data transmission |
| 🚫 **Gitignored secrets** | `config.json` and `wifi_monitor.db` never committed |

<br>

---

<br>

## 📡 Supported Routers

> [!NOTE]
> **Monitoring features** (device tracking, app detection, DNS logging, screen time) work with **any router**.
> **Control features** (change SSID, kick devices, reboot) depend on the router's web interface.

| Router | Status |
|:-------|:-------|
| ✅ **DSL-124 (D-Link)** | Fully supported |
| 🟡 Other D-Link models | Likely compatible |
| 🟡 TP-Link | May need adapter code |
| 🔵 Other routers | Monitoring works, control needs adaptation |

> Want to add support for your router? The router control is isolated in the `RouterControl` class in `app.py`. Override the methods with your router's CGI endpoints.

<br>

---

<br>

## 🤝 Contributing

Contributions are welcome! Here's how:

```bash
# 1. Fork the repository
# 2. Create your feature branch
git checkout -b feature/amazing-feature

# 3. Commit your changes
git commit -m 'Add amazing feature'

# 4. Push to the branch
git push origin feature/amazing-feature

# 5. Open a Pull Request
```

#### 💡 Ideas for Contributions

- 🔧 Support for more router models (TP-Link, Netgear, etc.)
- 🐧 Linux support (iptables instead of pf)
- 📱 Mobile-responsive dashboard
- 🎨 Dark/light theme toggle
- 📊 Bandwidth speed limiting per device (QoS)

<br>

---

<br>

<div align="center">

## 👤 Author

<br>

**Made with 💻 by Youssef Hajaj**

If you found this useful, give it a ⭐ and share it!

<br>

[![GitHub](https://img.shields.io/badge/GitHub-youssefhajaj-181717?style=for-the-badge&logo=github)](https://github.com/youssefhajaj)

<br>

```
 ╔════════════════════════════════════════╗
 ║   Thanks for checking out NetSight!   ║
 ╚════════════════════════════════════════╝
```

</div>
