# NetSight — Network Intelligence Dashboard

A powerful, self-hosted network monitoring and control dashboard. See every device on your WiFi, what apps they're using, block websites, manage screen time, and control your router — all from one sleek hacker-style interface.

![Python](https://img.shields.io/badge/python-3.10+-blue) ![Flask](https://img.shields.io/badge/flask-3.0+-green) ![License](https://img.shields.io/badge/license-MIT-orange)

## Features

- **Device Monitoring** — See all connected devices with real-time status, bandwidth, and connection speed
- **App Detection** — Identify what apps each device is using (Instagram, TikTok, YouTube, WhatsApp, etc.) via DNS + TLS SNI capture
- **Screen Time** — Track how long each device spends on each app (hours/minutes/seconds)
- **DNS Intelligence** — Full DNS query logging with service classification and live feed
- **Website/App Blocking** — Block any domain or app across the network with one click (parental controls)
- **Router Control** — Change WiFi name, password, channel, hide SSID, reboot, enable/disable WiFi
- **Device Management** — Kick or temporarily disconnect any device from the network
- **Historical Reports** — 7-day usage history, hourly breakdowns, top apps per device
- **Latency Monitor** — Real-time ping graph with jitter and packet loss tracking
- **Connection Alerts** — Get notified when devices join or leave the network
- **Login System** — Password-protected dashboard with setup wizard
- **No Hardcoded Credentials** — All config stored locally, never in source code

## Screenshots

The dashboard features a dark, hacker-style NOC interface with 6 tabs:
1. **Overview** — Live device list, bandwidth charts, app activity, DNS feed
2. **App Activity** — Global app usage across all devices with category breakdown
3. **DNS Intelligence** — Top domains, recent queries, service classification
4. **Control Panel** — Block apps/websites, screen time per device
5. **Reports** — 7-day history, hourly activity charts
6. **Router** — Full router control panel (SSID, password, channel, kick devices)

## Requirements

- Python 3.10+
- macOS (for ARP spoofing and TLS SNI capture) or Linux
- A WiFi router with web admin interface
- Must run with `sudo` for DNS proxy (port 53) and network interception

## Installation

```bash
git clone https://github.com/youssefhajaj/Wifi-Monitor.git
cd Wifi-Monitor
pip install -r requirements.txt
sudo python3 app.py
```

## Setup

1. Open `http://localhost:5555` in your browser
2. You'll see the **Setup Wizard** — enter:
   - Your router's IP address (usually `192.168.1.1`)
   - Router admin username and password
   - A password for the NetSight dashboard
3. The app verifies the router connection before saving
4. You're in! The dashboard starts collecting data immediately

## How It Works

### Device Discovery
Polls your router's DHCP and wireless client tables every 60 seconds to track connected devices, bandwidth usage, and connection quality.

### App Detection
Uses two methods to identify what apps/websites devices are using:

1. **DNS Proxy** — Runs a DNS forwarder on port 53. When configured as the network's DNS server, all plain-text DNS queries flow through it and get logged.

2. **TLS SNI Capture** — Uses ARP spoofing to intercept network traffic and reads the Server Name Indication (SNI) field from TLS handshakes. This catches apps that use encrypted DNS (DoH/DoT) like Instagram, TikTok, and WhatsApp.

### App Blocking
The DNS proxy can return `0.0.0.0` for blocked domains, preventing devices from accessing specific apps or websites.

### Router Control
Automates the router's web admin interface via HTTP requests — same actions you'd do manually, but from the NetSight dashboard.

## Configuration

All configuration is stored in `config.json` (auto-created during setup, never committed to git):

```json
{
  "router_ip": "192.168.1.1",
  "router_user": "admin",
  "router_pass": "your_router_password",
  "dashboard_pass_hash": "sha256_hash",
  "secret_key": "random_session_key"
}
```

You can update router credentials anytime from:
- The **Login page** (click "Change WiFi / Router?")
- The **Router tab** → Dashboard Settings

## Project Structure

```
app.py              # Main Flask app — all APIs, routes, and services
interceptor.py      # ARP spoofing + TLS SNI extraction engine
templates/
  index.html        # Main dashboard (single-page app)
  setup.html        # First-time setup wizard
  login.html        # Login page with router credential update
requirements.txt    # Python dependencies
.gitignore          # Excludes config.json and wifi_monitor.db
```

## Security Notes

- Dashboard is password-protected with SHA-256 hashed passwords
- `config.json` is created with `600` permissions (owner-only readable)
- All API endpoints require authentication
- Router passwords are stored locally, never transmitted to external services
- The app runs entirely on your local network — no cloud, no external servers

## Supported Routers

Tested with DSL-124 (D-Link). The router control features (SSID change, kick, reboot) are router-specific. The monitoring features (device tracking, app detection, DNS logging) work with any router.

## License

MIT
