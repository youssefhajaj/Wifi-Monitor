#!/usr/bin/env python3
"""NetSight — Advanced Network Intelligence Dashboard"""

import sqlite3
import threading
import time
import re
import os
import subprocess
import json
import secrets
import hashlib
from datetime import datetime, timedelta
from collections import defaultdict
from functools import wraps

import requests
from bs4 import BeautifulSoup
from flask import Flask, render_template, jsonify, request, redirect, session, url_for

# ── Config ──────────────────────────────────────────────────────────────────
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(BASE_DIR, "config.json")
DB_PATH = os.path.join(BASE_DIR, "wifi_monitor.db")
POLL_INTERVAL = 60

app = Flask(__name__)
app.secret_key = None  # set during init


# ── Config Management ───────────────────────────────────────────────────────
def load_config():
    """Load config from config.json. Returns None if not configured yet."""
    if not os.path.exists(CONFIG_PATH):
        return None
    try:
        with open(CONFIG_PATH, "r") as f:
            return json.load(f)
    except Exception:
        return None


def save_config(cfg):
    """Save config to config.json."""
    with open(CONFIG_PATH, "w") as f:
        json.dump(cfg, f, indent=2)
    os.chmod(CONFIG_PATH, 0o600)  # only owner can read


def get_config_val(key, default=""):
    cfg = load_config()
    return cfg.get(key, default) if cfg else default


# Config accessors (used throughout the app)
def ROUTER_IP():
    return get_config_val("router_ip", "192.168.1.1")

def ROUTER_USER():
    return get_config_val("router_user", "admin")

def ROUTER_PASS():
    return get_config_val("router_pass", "")

def DASHBOARD_PASS():
    return get_config_val("dashboard_pass_hash", "")


# ── Authentication ──────────────────────────────────────────────────────────
def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        cfg = load_config()
        if not cfg:
            return redirect("/setup")
        if not session.get("authenticated"):
            return redirect("/login")
        return f(*args, **kwargs)
    return decorated


def api_auth_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        cfg = load_config()
        if not cfg:
            return jsonify({"error": "Not configured"}), 403
        if not session.get("authenticated"):
            return jsonify({"error": "Not authenticated"}), 401
        return f(*args, **kwargs)
    return decorated

# In-memory real-time stats
realtime_stats = {
    "dns_per_sec": 0,
    "total_dns_today": 0,
    "last_poll": None,
    "router_uptime": "",
    "dsl_downstream": "",
    "dsl_upstream": "",
    "wifi_channel": "",
    "ssid": "",
    "firmware": "",
    "router_model": "",
    "connections_log": [],  # last 200 connection events
}
_dns_counter_lock = threading.Lock()
_dns_counts = []  # timestamps of recent DNS queries for rate calc


# ── Database ────────────────────────────────────────────────────────────────
def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS devices (
            mac TEXT PRIMARY KEY,
            name TEXT,
            ip TEXT,
            vendor TEXT DEFAULT '',
            device_type TEXT DEFAULT 'unknown',
            custom_name TEXT DEFAULT '',
            first_seen TEXT,
            last_seen TEXT
        );
        CREATE TABLE IF NOT EXISTS bandwidth (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            mac TEXT,
            ts TEXT,
            tx_packets INTEGER,
            rx_packets INTEGER,
            tx_rate REAL,
            power_saving INTEGER DEFAULT 0,
            FOREIGN KEY (mac) REFERENCES devices(mac)
        );
        CREATE TABLE IF NOT EXISTS dns_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT,
            client_ip TEXT,
            domain TEXT,
            query_type TEXT DEFAULT 'A'
        );
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT,
            level TEXT,
            message TEXT,
            device_mac TEXT
        );
        CREATE TABLE IF NOT EXISTS connection_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT,
            mac TEXT,
            event_type TEXT,
            details TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_bw_ts ON bandwidth(ts);
        CREATE INDEX IF NOT EXISTS idx_bw_mac ON bandwidth(mac);
        CREATE INDEX IF NOT EXISTS idx_dns_ts ON dns_log(ts);
        CREATE INDEX IF NOT EXISTS idx_dns_client ON dns_log(client_ip);
        CREATE INDEX IF NOT EXISTS idx_dns_domain ON dns_log(domain);
        CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
        CREATE INDEX IF NOT EXISTS idx_conn_ts ON connection_events(ts);
        CREATE TABLE IF NOT EXISTS blocklist (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain_pattern TEXT,
            service_name TEXT,
            target_ip TEXT DEFAULT '',
            created_at TEXT,
            active INTEGER DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS alert_thresholds (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            metric TEXT UNIQUE,
            threshold REAL,
            enabled INTEGER DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS schedules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT,
            domain_pattern TEXT,
            service_name TEXT,
            start_time TEXT,
            end_time TEXT,
            days TEXT DEFAULT '0,1,2,3,4,5,6',
            active INTEGER DEFAULT 1,
            created_at TEXT
        );
        INSERT OR IGNORE INTO alert_thresholds (metric, threshold, enabled) VALUES
            ('packet_delta', 50000, 1),
            ('dns_rate_per_device', 200, 1),
            ('latency_ms', 300, 1);
    """)
    conn.commit()

    # ── Migrations: add columns that may be missing on older DBs ──
    migrations = [
        ("devices", "custom_name", "TEXT DEFAULT ''"),
        ("devices", "vendor", "TEXT DEFAULT ''"),
        ("devices", "device_type", "TEXT DEFAULT 'unknown'"),
        ("bandwidth", "power_saving", "INTEGER DEFAULT 0"),
        ("dns_log", "query_type", "TEXT DEFAULT 'A'"),
    ]
    for table, col, col_type in migrations:
        try:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {col_type}")
            conn.commit()
        except Exception:
            pass  # column already exists

    conn.close()


# ── Blocklist (in-memory for fast lookup) ───────────────────────────────────
_blocklist = set()
_blocklist_lock = threading.Lock()


def reload_blocklist():
    global _blocklist
    try:
        conn = get_db()
        rows = conn.execute("SELECT domain_pattern FROM blocklist WHERE active=1").fetchall()
        conn.close()
        with _blocklist_lock:
            _blocklist = {r["domain_pattern"].lower() for r in rows}
    except Exception:
        pass


def is_blocked(domain):
    domain_l = domain.lower()
    with _blocklist_lock:
        for pattern in _blocklist:
            if pattern in domain_l:
                return True
    return False


# ── MAC Vendor Lookup (local OUI) ──────────────────────────────────────────
KNOWN_VENDORS = {
    "3a:6a:57": "Samsung",
    "7c:0a:3f": "Samsung Electronics",
    "a4:83:e7": "Apple Inc.",
    "92:74:0b": "Infinix/Transsion",
    "bc:0f:9a": "D-Link/Router",
}


def lookup_vendor(mac):
    prefix = mac[:8].lower()
    return KNOWN_VENDORS.get(prefix, "Unknown")


# ── App/Service Classification ──────────────────────────────────────────────
SERVICE_MAP = {
    # Social Media
    "instagram":    {"name": "Instagram",    "category": "Social Media",  "icon": "instagram",  "color": "#E1306C"},
    "cdninstagram": {"name": "Instagram",    "category": "Social Media",  "icon": "instagram",  "color": "#E1306C"},
    "facebook":     {"name": "Facebook",     "category": "Social Media",  "icon": "facebook",   "color": "#1877F2"},
    "fbcdn":        {"name": "Facebook",     "category": "Social Media",  "icon": "facebook",   "color": "#1877F2"},
    "fbsbx":        {"name": "Facebook",     "category": "Social Media",  "icon": "facebook",   "color": "#1877F2"},
    "fb.com":       {"name": "Facebook",     "category": "Social Media",  "icon": "facebook",   "color": "#1877F2"},
    "tiktok":       {"name": "TikTok",       "category": "Social Media",  "icon": "tiktok",     "color": "#000000"},
    "tiktokcdn":    {"name": "TikTok",       "category": "Social Media",  "icon": "tiktok",     "color": "#000000"},
    "musical.ly":   {"name": "TikTok",       "category": "Social Media",  "icon": "tiktok",     "color": "#000000"},
    "twitter":      {"name": "X/Twitter",    "category": "Social Media",  "icon": "twitter",    "color": "#1DA1F2"},
    "twimg":        {"name": "X/Twitter",    "category": "Social Media",  "icon": "twitter",    "color": "#1DA1F2"},
    "x.com":        {"name": "X/Twitter",    "category": "Social Media",  "icon": "twitter",    "color": "#1DA1F2"},
    "snapchat":     {"name": "Snapchat",     "category": "Social Media",  "icon": "snapchat",   "color": "#FFFC00"},
    "snap.com":     {"name": "Snapchat",     "category": "Social Media",  "icon": "snapchat",   "color": "#FFFC00"},
    "sc-cdn":       {"name": "Snapchat",     "category": "Social Media",  "icon": "snapchat",   "color": "#FFFC00"},
    "reddit":       {"name": "Reddit",       "category": "Social Media",  "icon": "reddit",     "color": "#FF4500"},
    "redd.it":      {"name": "Reddit",       "category": "Social Media",  "icon": "reddit",     "color": "#FF4500"},
    "linkedin":     {"name": "LinkedIn",     "category": "Social Media",  "icon": "linkedin",   "color": "#0A66C2"},
    "pinterest":    {"name": "Pinterest",    "category": "Social Media",  "icon": "pinterest",  "color": "#E60023"},
    "threads.net":  {"name": "Threads",      "category": "Social Media",  "icon": "threads",    "color": "#000000"},
    # Messaging
    "whatsapp":     {"name": "WhatsApp",     "category": "Messaging",     "icon": "whatsapp",   "color": "#25D366"},
    "telegram":     {"name": "Telegram",     "category": "Messaging",     "icon": "telegram",   "color": "#0088CC"},
    "t.me":         {"name": "Telegram",     "category": "Messaging",     "icon": "telegram",   "color": "#0088CC"},
    "signal.org":   {"name": "Signal",       "category": "Messaging",     "icon": "signal",     "color": "#3A76F0"},
    "discord":      {"name": "Discord",      "category": "Messaging",     "icon": "discord",    "color": "#5865F2"},
    "viber":        {"name": "Viber",        "category": "Messaging",     "icon": "viber",      "color": "#665CAC"},
    # Video & Streaming
    "youtube":      {"name": "YouTube",      "category": "Streaming",     "icon": "youtube",    "color": "#FF0000"},
    "googlevideo":  {"name": "YouTube",      "category": "Streaming",     "icon": "youtube",    "color": "#FF0000"},
    "ytimg":        {"name": "YouTube",      "category": "Streaming",     "icon": "youtube",    "color": "#FF0000"},
    "yt3.ggpht":    {"name": "YouTube",      "category": "Streaming",     "icon": "youtube",    "color": "#FF0000"},
    "netflix":      {"name": "Netflix",      "category": "Streaming",     "icon": "netflix",    "color": "#E50914"},
    "nflxvideo":    {"name": "Netflix",      "category": "Streaming",     "icon": "netflix",    "color": "#E50914"},
    "nflximg":      {"name": "Netflix",      "category": "Streaming",     "icon": "netflix",    "color": "#E50914"},
    "twitch":       {"name": "Twitch",       "category": "Streaming",     "icon": "twitch",     "color": "#9146FF"},
    "primevideo":   {"name": "Prime Video",  "category": "Streaming",     "icon": "prime",      "color": "#00A8E1"},
    "disneyplus":   {"name": "Disney+",      "category": "Streaming",     "icon": "disney",     "color": "#113CCF"},
    "shahid":       {"name": "Shahid",       "category": "Streaming",     "icon": "shahid",     "color": "#0BBF63"},
    # Music
    "spotify":      {"name": "Spotify",      "category": "Music",         "icon": "spotify",    "color": "#1DB954"},
    "scdn.co":      {"name": "Spotify",      "category": "Music",         "icon": "spotify",    "color": "#1DB954"},
    "deezer":       {"name": "Deezer",       "category": "Music",         "icon": "deezer",     "color": "#A238FF"},
    "anghami":      {"name": "Anghami",      "category": "Music",         "icon": "anghami",    "color": "#7B2BFC"},
    "apple-music":  {"name": "Apple Music",  "category": "Music",         "icon": "applemusic", "color": "#FA2D48"},
    "music.apple":  {"name": "Apple Music",  "category": "Music",         "icon": "applemusic", "color": "#FA2D48"},
    "soundcloud":   {"name": "SoundCloud",   "category": "Music",         "icon": "soundcloud", "color": "#FF5500"},
    # Gaming
    "steampowered": {"name": "Steam",        "category": "Gaming",        "icon": "steam",      "color": "#171A21"},
    "steamcontent": {"name": "Steam",        "category": "Gaming",        "icon": "steam",      "color": "#171A21"},
    "epicgames":    {"name": "Epic Games",   "category": "Gaming",        "icon": "epic",       "color": "#313131"},
    "roblox":       {"name": "Roblox",       "category": "Gaming",        "icon": "roblox",     "color": "#E2231A"},
    "garena":       {"name": "Free Fire",    "category": "Gaming",        "icon": "freefire",   "color": "#FF5500"},
    "pubg":         {"name": "PUBG",         "category": "Gaming",        "icon": "pubg",       "color": "#F2A900"},
    # Google
    "google":       {"name": "Google",       "category": "Google",        "icon": "google",     "color": "#4285F4"},
    "googleapis":   {"name": "Google",       "category": "Google",        "icon": "google",     "color": "#4285F4"},
    "gstatic":      {"name": "Google",       "category": "Google",        "icon": "google",     "color": "#4285F4"},
    "gmail":        {"name": "Gmail",        "category": "Google",        "icon": "gmail",      "color": "#EA4335"},
    "google.com":   {"name": "Google",       "category": "Google",        "icon": "google",     "color": "#4285F4"},
    "googlesyndication": {"name": "Google Ads", "category": "Ads/Tracking", "icon": "ads",    "color": "#FBBC04"},
    "doubleclick":  {"name": "Google Ads",   "category": "Ads/Tracking",  "icon": "ads",        "color": "#FBBC04"},
    "googleadservices": {"name": "Google Ads", "category": "Ads/Tracking", "icon": "ads",      "color": "#FBBC04"},
    # Microsoft
    "microsoft":    {"name": "Microsoft",    "category": "Microsoft",     "icon": "microsoft",  "color": "#00A4EF"},
    "office":       {"name": "Office 365",   "category": "Microsoft",     "icon": "microsoft",  "color": "#D83B01"},
    "outlook":      {"name": "Outlook",      "category": "Microsoft",     "icon": "microsoft",  "color": "#0078D4"},
    "live.com":     {"name": "Microsoft",    "category": "Microsoft",     "icon": "microsoft",  "color": "#00A4EF"},
    # Apple
    "apple":        {"name": "Apple",        "category": "Apple",         "icon": "apple",      "color": "#A2AAAD"},
    "icloud":       {"name": "iCloud",       "category": "Apple",         "icon": "apple",      "color": "#3693F3"},
    "mzstatic":     {"name": "App Store",    "category": "Apple",         "icon": "apple",      "color": "#0D84FF"},
    # Shopping
    "amazon":       {"name": "Amazon",       "category": "Shopping",      "icon": "amazon",     "color": "#FF9900"},
    "jumia":        {"name": "Jumia",        "category": "Shopping",      "icon": "jumia",      "color": "#F68B1E"},
    "aliexpress":   {"name": "AliExpress",   "category": "Shopping",      "icon": "aliexpress", "color": "#E62E04"},
    # AI
    "openai":       {"name": "ChatGPT",      "category": "AI",            "icon": "chatgpt",    "color": "#10A37F"},
    "chatgpt":      {"name": "ChatGPT",      "category": "AI",            "icon": "chatgpt",    "color": "#10A37F"},
    "anthropic":    {"name": "Claude",       "category": "AI",            "icon": "claude",     "color": "#D4A27F"},
    "claude.ai":    {"name": "Claude",       "category": "AI",            "icon": "claude",     "color": "#D4A27F"},
    # Ads/Tracking
    "analytics":    {"name": "Analytics",    "category": "Ads/Tracking",  "icon": "tracking",   "color": "#666"},
    "adsense":      {"name": "AdSense",      "category": "Ads/Tracking",  "icon": "ads",        "color": "#FBBC04"},
    "appsflyer":    {"name": "AppsFlyer",    "category": "Ads/Tracking",  "icon": "tracking",   "color": "#666"},
    "adjust.com":   {"name": "Adjust",       "category": "Ads/Tracking",  "icon": "tracking",   "color": "#666"},
    "branch.io":    {"name": "Branch",       "category": "Ads/Tracking",  "icon": "tracking",   "color": "#666"},
    "crashlytics":  {"name": "Crashlytics",  "category": "Ads/Tracking",  "icon": "tracking",   "color": "#666"},
    "firebase":     {"name": "Firebase",     "category": "Ads/Tracking",  "icon": "tracking",   "color": "#FFCA28"},
    "datadoghq":    {"name": "Datadog",      "category": "Ads/Tracking",  "icon": "tracking",   "color": "#632CA6"},
    # CDN/Infrastructure (usually behind apps)
    "akamai":       {"name": "Akamai CDN",   "category": "Infrastructure","icon": "cdn",        "color": "#555"},
    "cloudflare":   {"name": "Cloudflare",   "category": "Infrastructure","icon": "cdn",        "color": "#F38020"},
    "cloudfront":   {"name": "AWS CDN",      "category": "Infrastructure","icon": "cdn",        "color": "#555"},
    "fastly":       {"name": "Fastly CDN",   "category": "Infrastructure","icon": "cdn",        "color": "#555"},
}


def classify_domain(domain):
    """Classify a domain into a known service/app."""
    domain_l = domain.lower()
    for key, info in SERVICE_MAP.items():
        if key in domain_l:
            return info
    return {"name": domain, "category": "Other", "icon": "other", "color": "#5a7a8a"}


def guess_device_type(name, vendor):
    name_l = name.lower()
    if any(x in name_l for x in ["tv", "smart-tv", "smarttv", "lg-tv", "roku"]):
        return "tv"
    if any(x in name_l for x in ["iphone", "galaxy", "pixel", "redmi", "infinix", "hot"]):
        return "phone"
    if any(x in name_l for x in ["ipad", "tab", "tablet"]):
        return "tablet"
    if any(x in name_l for x in ["macbook", "air", "pro", "laptop", "desktop", "pc"]):
        return "computer"
    if "samsung" == name_l and "Samsung" in vendor:
        return "tv"  # bare "Samsung" hostname is usually a TV
    return "unknown"


# ── Router Scraper ──────────────────────────────────────────────────────────
class RouterScraper:
    def __init__(self):
        self.session = requests.Session()
        self.logged_in = False
        self.prev_wireless = {}

    def login(self):
        try:
            self.session.post(
                f"http://{ROUTER_IP()}/login.cgi",
                data={
                    "username": ROUTER_USER(),
                    "password": ROUTER_PASS(),
                    "submit.htm?login.htm": "Send",
                },
                timeout=10,
            )
            self.logged_in = True
            return True
        except Exception as e:
            print(f"[Router] Login failed: {e}")
            self.logged_in = False
            return False

    def get_router_status(self):
        """Scrape router status page for system info."""
        try:
            r = self.session.get(f"http://{ROUTER_IP()}/status.htm", timeout=10)
            text = r.text
            def extract(label):
                m = re.search(label + r".*?<td[^>]*>\s*([^<]+)", text, re.DOTALL)
                return m.group(1).strip() if m else ""
            realtime_stats["router_uptime"] = extract("Uptime")
            realtime_stats["dsl_downstream"] = extract("Downstream Speed")
            realtime_stats["dsl_upstream"] = extract("Upstream Speed")
            realtime_stats["firmware"] = extract("Firmware Version")
            realtime_stats["router_model"] = extract("Alias Name")
            # channel
            m = re.search(r"Current Channel.*?<td[^>]*>\s*(\d+)", text, re.DOTALL)
            if m:
                realtime_stats["wifi_channel"] = m.group(1)
            # SSID
            m = re.search(r"SSID.*?<td[^>]*>\s*([^<]+)", text, re.DOTALL)
            if m:
                realtime_stats["ssid"] = m.group(1).strip()
        except Exception as e:
            print(f"[Router] Status fetch failed: {e}")

    def get_dhcp_clients(self):
        try:
            r = self.session.get(f"http://{ROUTER_IP()}/dhcptbl.htm", timeout=10)
            soup = BeautifulSoup(r.text, "html.parser")
            rows = soup.find_all("tr")
            clients = {}
            for row in rows:
                cells = row.find_all("td")
                if len(cells) == 5 and cells[0].get("bgcolor"):
                    name = cells[0].get_text(strip=True)
                    ip = cells[1].get_text(strip=True)
                    mac = cells[2].get_text(strip=True).lower()
                    expiry = cells[3].get_text(strip=True)
                    clients[mac] = {"name": name, "ip": ip, "mac": mac, "expiry": expiry}
            return clients
        except Exception as e:
            print(f"[Router] DHCP fetch failed: {e}")
            return {}

    def get_wireless_clients(self):
        try:
            r = self.session.get(f"http://{ROUTER_IP()}/wlstatbl.htm", timeout=10)
            soup = BeautifulSoup(r.text, "html.parser")
            rows = soup.find_all("tr")
            clients = {}
            for row in rows:
                cells = row.find_all("td")
                if len(cells) == 6 and cells[0].find("font"):
                    try:
                        mac = cells[0].get_text(strip=True).lower()
                        tx_packets = int(cells[1].get_text(strip=True))
                        rx_packets = int(cells[2].get_text(strip=True))
                        tx_rate = float(cells[3].get_text(strip=True))
                        power_saving = cells[4].get_text(strip=True).lower() == "yes"
                    except (ValueError, IndexError):
                        continue
                    clients[mac] = {
                        "tx_packets": tx_packets,
                        "rx_packets": rx_packets,
                        "tx_rate": tx_rate,
                        "power_saving": power_saving,
                    }
            return clients
        except Exception as e:
            print(f"[Router] Wireless clients fetch failed: {e}")
            return {}

    def poll(self):
        if not self.logged_in:
            if not self.login():
                return

        dhcp = self.get_dhcp_clients()
        wireless = self.get_wireless_clients()
        self.get_router_status()

        if not dhcp and not wireless:
            self.logged_in = False
            if self.login():
                dhcp = self.get_dhcp_clients()
                wireless = self.get_wireless_clients()

        now = datetime.now().isoformat()
        realtime_stats["last_poll"] = now
        conn = get_db()

        # Detect new/disconnected devices
        current_macs = set(wireless.keys())
        prev_macs = set(self.prev_wireless.keys())
        for mac in current_macs - prev_macs:
            name = dhcp.get(mac, {}).get("name", mac)
            conn.execute(
                "INSERT INTO connection_events (ts, mac, event_type, details) VALUES (?,?,?,?)",
                (now, mac, "connected", f"{name} joined the network"),
            )
            conn.execute(
                "INSERT INTO alerts (ts, level, message, device_mac) VALUES (?,?,?,?)",
                (now, "info", f"Device connected: {name}", mac),
            )
        for mac in prev_macs - current_macs:
            name_row = conn.execute("SELECT name FROM devices WHERE mac=?", (mac,)).fetchone()
            name = name_row["name"] if name_row else mac
            conn.execute(
                "INSERT INTO connection_events (ts, mac, event_type, details) VALUES (?,?,?,?)",
                (now, mac, "disconnected", f"{name} left the network"),
            )

        self.prev_wireless = dict(wireless)

        for mac, info in dhcp.items():
            vendor = lookup_vendor(mac)
            dtype = guess_device_type(info["name"], vendor)
            conn.execute(
                """INSERT INTO devices (mac, name, ip, vendor, device_type, first_seen, last_seen)
                   VALUES (?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(mac) DO UPDATE SET
                       name=excluded.name, ip=excluded.ip, vendor=excluded.vendor,
                       device_type=excluded.device_type, last_seen=excluded.last_seen""",
                (mac, info["name"], info["ip"], vendor, dtype, now, now),
            )

        for mac, stats in wireless.items():
            conn.execute(
                "INSERT INTO bandwidth (mac, ts, tx_packets, rx_packets, tx_rate, power_saving) VALUES (?,?,?,?,?,?)",
                (mac, now, stats["tx_packets"], stats["rx_packets"], stats["tx_rate"],
                 1 if stats["power_saving"] else 0),
            )

        conn.commit()
        conn.close()
        print(f"[{now[:19]}] Polled: {len(dhcp)} DHCP, {len(wireless)} wireless clients")


# ── DNS Proxy (replaces tcpdump — captures ALL devices' queries) ────────────
def start_dns_proxy():
    """Run a DNS forwarder on port 53 that logs all queries and forwards to 8.8.8.8."""
    import socket
    from dnslib import DNSRecord

    UPSTREAM_DNS = "8.8.8.8"
    QTYPES = {1:"A", 28:"AAAA", 5:"CNAME", 15:"MX", 65:"HTTPS",
              33:"SRV", 16:"TXT", 2:"NS", 6:"SOA", 12:"PTR"}

    def handle_query(data, addr, sock):
        client_ip = addr[0]
        try:
            request = DNSRecord.parse(data)
            qname = str(request.q.qname).rstrip(".")
            qtype_str = QTYPES.get(request.q.qtype, str(request.q.qtype))

            if qname and not qname.endswith(".local") and not qname.endswith(".arpa") and not qname.startswith("_"):
                now = datetime.now()
                with _dns_counter_lock:
                    _dns_counts.append(now.timestamp())
                try:
                    conn = get_db()
                    conn.execute(
                        "INSERT INTO dns_log (ts, client_ip, domain, query_type) VALUES (?,?,?,?)",
                        (now.isoformat(), client_ip, qname, qtype_str),
                    )
                    conn.commit()
                    conn.close()
                except Exception:
                    pass

                # Check blocklist — return 0.0.0.0 if blocked
                if is_blocked(qname):
                    reply = request.reply()
                    from dnslib import RR, A, QTYPE
                    reply.add_answer(RR(qname, QTYPE.A, rdata=A("0.0.0.0"), ttl=60))
                    sock.sendto(reply.pack(), addr)
                    print(f"[BLOCKED] {client_ip} -> {qname}")
                    return

            # Forward to upstream
            up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            up.settimeout(5)
            up.sendto(data, (UPSTREAM_DNS, 53))
            response, _ = up.recvfrom(4096)
            up.close()
            sock.sendto(response, addr)
        except Exception:
            try:
                up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                up.settimeout(5)
                up.sendto(data, (UPSTREAM_DNS, 53))
                response, _ = up.recvfrom(4096)
                up.close()
                sock.sendto(response, addr)
            except Exception:
                pass

    def _run():
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("0.0.0.0", 53))
            print("[DNS Proxy] Listening on port 53 — capturing all network DNS queries")
            while True:
                data, addr = sock.recvfrom(4096)
                threading.Thread(target=handle_query, args=(data, addr, sock), daemon=True).start()
        except PermissionError:
            print("[DNS Proxy] Need sudo to bind port 53 — falling back to tcpdump")
            _fallback_tcpdump()
        except OSError as e:
            print(f"[DNS Proxy] Port 53 busy: {e} — falling back to tcpdump")
            _fallback_tcpdump()

    def _fallback_tcpdump():
        try:
            proc = subprocess.Popen(
                ["tcpdump", "-l", "-n", "-i", "en0", "udp", "port", "53"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
            )
            for line in proc.stdout:
                m = re.search(
                    r"(\d+\.\d+\.\d+\.\d+)\.\d+ > .+?\.53: .+? (A|AAAA|HTTPS|SRV|TXT|MX|CNAME)\? ([^\s]+)", line)
                if m:
                    client_ip, qtype, domain = m.group(1), m.group(2), m.group(3).rstrip(".")
                    if domain and not domain.endswith(".local") and not domain.endswith(".arpa"):
                        now = datetime.now()
                        with _dns_counter_lock:
                            _dns_counts.append(now.timestamp())
                        try:
                            conn = get_db()
                            conn.execute(
                                "INSERT INTO dns_log (ts, client_ip, domain, query_type) VALUES (?,?,?,?)",
                                (now.isoformat(), client_ip, domain, qtype))
                            conn.commit()
                            conn.close()
                        except Exception:
                            pass
        except Exception as e:
            print(f"[DNS] tcpdump fallback failed: {e}")

    t = threading.Thread(target=_run, daemon=True)
    t.start()


def _calc_dns_rate():
    """Calculate DNS queries/sec over last 60s."""
    now = time.time()
    cutoff = now - 60
    with _dns_counter_lock:
        while _dns_counts and _dns_counts[0] < cutoff:
            _dns_counts.pop(0)
        return len(_dns_counts) / 60.0


# ── Ping Monitor ────────────────────────────────────────────────────────────
ping_stats = {"latency": 0, "loss": 0, "jitter": 0, "history": []}


def start_ping_monitor():
    def _run():
        while True:
            try:
                result = subprocess.run(
                    ["ping", "-c", "5", "-W", "2", "8.8.8.8"],
                    capture_output=True, text=True, timeout=15,
                )
                output = result.stdout
                # Parse loss
                m = re.search(r"(\d+\.?\d*)% packet loss", output)
                ping_stats["loss"] = float(m.group(1)) if m else 0
                # Parse latency
                m = re.search(r"min/avg/max/stddev = ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)", output)
                if m:
                    ping_stats["latency"] = float(m.group(2))
                    ping_stats["jitter"] = float(m.group(4))
                    ping_stats["history"].append({
                        "ts": datetime.now().strftime("%H:%M:%S"),
                        "min": float(m.group(1)),
                        "avg": float(m.group(2)),
                        "max": float(m.group(3)),
                        "jitter": float(m.group(4)),
                    })
                    ping_stats["history"] = ping_stats["history"][-120:]
            except Exception:
                ping_stats["latency"] = -1
                ping_stats["loss"] = 100
            time.sleep(10)

    t = threading.Thread(target=_run, daemon=True)
    t.start()


# ── Background Poller ───────────────────────────────────────────────────────
# ── Schedule Enforcer ───────────────────────────────────────────────────────
_active_schedules = set()  # IDs of currently enforced schedules


def start_scheduler():
    """Check schedules every 30s and add/remove blocklist entries."""
    def _loop():
        while True:
            try:
                now = datetime.now()
                current_time = now.strftime("%H:%M")
                current_day = str(now.weekday())  # 0=Monday

                conn = get_db()
                schedules = conn.execute("SELECT * FROM schedules WHERE active=1").fetchall()

                for sched in schedules:
                    sid = sched["id"]
                    days = sched["days"].split(",")
                    start = sched["start_time"]
                    end = sched["end_time"]

                    # Check if current time is within schedule
                    if start <= end:
                        in_window = start <= current_time <= end and current_day in days
                    else:  # overnight (e.g. 22:00 - 08:00)
                        in_window = (current_time >= start or current_time <= end) and current_day in days

                    if in_window and sid not in _active_schedules:
                        # Activate: add to blocklist
                        existing = conn.execute(
                            "SELECT id FROM blocklist WHERE domain_pattern=? AND service_name LIKE '%[schedule]%'",
                            (sched["domain_pattern"],),
                        ).fetchone()
                        if not existing:
                            conn.execute(
                                "INSERT INTO blocklist (domain_pattern, service_name, target_ip, created_at, active) VALUES (?,?,?,?,1)",
                                (sched["domain_pattern"], f"{sched['service_name']} [schedule]", "", now.isoformat()),
                            )
                            conn.commit()
                            reload_blocklist()
                            print(f"[Scheduler] Activated: {sched['service_name']} ({sched['domain_pattern']})")
                        _active_schedules.add(sid)

                    elif not in_window and sid in _active_schedules:
                        # Deactivate: remove from blocklist
                        conn.execute(
                            "DELETE FROM blocklist WHERE domain_pattern=? AND service_name LIKE '%[schedule]%'",
                            (sched["domain_pattern"],),
                        )
                        conn.commit()
                        reload_blocklist()
                        _active_schedules.discard(sid)
                        print(f"[Scheduler] Deactivated: {sched['service_name']} ({sched['domain_pattern']})")

                conn.close()
            except Exception as e:
                print(f"[Scheduler] Error: {e}")
            time.sleep(30)

    t = threading.Thread(target=_loop, daemon=True)
    t.start()


def start_poller():
    scraper = RouterScraper()

    def _loop():
        while True:
            try:
                scraper.poll()
            except Exception as e:
                print(f"[Poller] Error: {e}")
            time.sleep(POLL_INTERVAL)

    t = threading.Thread(target=_loop, daemon=True)
    t.start()


# ── Auth middleware ──────────────────────────────────────────────────────────
@app.before_request
def check_auth():
    """Protect all pages/APIs except setup, login, and static files."""
    open_paths = {"/setup", "/login", "/static"}
    if any(request.path.startswith(p) for p in open_paths):
        return None
    cfg = load_config()
    if not cfg:
        if request.path.startswith("/api/"):
            return jsonify({"error": "Not configured — visit /setup"}), 403
        return redirect("/setup")
    if not session.get("authenticated"):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Not authenticated"}), 401
        return redirect("/login")
    return None


# ── Flask Routes ────────────────────────────────────────────────────────────
@app.route("/")
def index():
    cfg = load_config()
    if not cfg:
        return redirect("/setup")
    if not session.get("authenticated"):
        return redirect("/login")
    return render_template("index.html")


@app.route("/setup", methods=["GET", "POST"])
def setup():
    # Allow reconfigure if logged in, or if no config exists
    cfg = load_config()
    if cfg and not session.get("authenticated") and not request.args.get("reset"):
        return redirect("/login")
    if request.method == "POST":
        data = request.form
        router_ip = data.get("router_ip", "").strip()
        router_user = data.get("router_user", "").strip()
        router_pass = data.get("router_pass", "")
        dashboard_pass = data.get("dashboard_pass", "")
        if not router_ip or not dashboard_pass:
            return render_template("setup.html", error="Router IP and dashboard password are required")
        # Test router connection and credentials
        try:
            s = requests.Session()
            r = s.get(f"http://{router_ip}/", timeout=5)
            if r.status_code != 200:
                return render_template("setup.html", error=f"Cannot reach router at {router_ip}")
            # Test login
            login_resp = s.post(f"http://{router_ip}/login.cgi",
                data={"username": router_user or "admin", "password": router_pass, "submit.htm?login.htm": "Send"}, timeout=5)
            if "error" in login_resp.text.lower() or "login.htm" in login_resp.text:
                return render_template("setup.html", error="Router login failed — wrong username or password")
        except requests.exceptions.ConnectionError:
            return render_template("setup.html", error=f"Cannot connect to {router_ip} — check the IP and your WiFi")
        except Exception:
            return render_template("setup.html", error=f"Cannot connect to {router_ip}")
        # Save config
        cfg = {
            "router_ip": router_ip,
            "router_user": router_user or "admin",
            "router_pass": router_pass,
            "dashboard_pass_hash": hash_password(dashboard_pass),
            "secret_key": secrets.token_hex(32),
        }
        save_config(cfg)
        app.secret_key = cfg["secret_key"]
        session["authenticated"] = True
        return redirect("/")
    return render_template("setup.html", error=None)


@app.route("/login", methods=["GET", "POST"])
def login():
    cfg = load_config()
    if not cfg:
        return redirect("/setup")
    if request.method == "POST":
        password = request.form.get("password", "")
        if hash_password(password) != cfg.get("dashboard_pass_hash"):
            return render_template("login.html", error="Wrong password",
                                   router_ip=cfg.get("router_ip"), router_user=cfg.get("router_user"))
        # Check if user is updating router credentials
        new_ip = request.form.get("router_ip", "").strip()
        new_user = request.form.get("router_user", "").strip()
        new_pass = request.form.get("router_pass", "")
        if new_ip:
            r_user = new_user or "admin"
            r_pass = new_pass if new_pass else cfg.get("router_pass", "")
            # Test router connection and login
            try:
                test_session = requests.Session()
                r = test_session.get(f"http://{new_ip}/", timeout=5)
                if r.status_code != 200:
                    return render_template("login.html", error=f"Cannot reach router at {new_ip}",
                                           router_ip=new_ip, router_user=r_user)
                # Try to login to router and check response
                login_resp = test_session.post(f"http://{new_ip}/login.cgi",
                    data={"username": r_user, "password": r_pass, "submit.htm?login.htm": "Send"}, timeout=5)
                if "error" in login_resp.text.lower() or "login.htm" in login_resp.text:
                    return render_template("login.html", error="Router login failed — wrong username or password",
                                           router_ip=new_ip, router_user=r_user)
            except requests.exceptions.ConnectionError:
                return render_template("login.html", error=f"Cannot connect to {new_ip} — are you on the right WiFi?",
                                       router_ip=new_ip, router_user=r_user)
            except Exception as e:
                return render_template("login.html", error=f"Router connection error: {str(e)[:80]}",
                                       router_ip=new_ip, router_user=r_user)
            # All good — save new credentials
            cfg["router_ip"] = new_ip
            cfg["router_user"] = r_user
            if new_pass:
                cfg["router_pass"] = r_pass
            save_config(cfg)
        session["authenticated"] = True
        return redirect("/")
    return render_template("login.html", error=None,
                           router_ip=cfg.get("router_ip"), router_user=cfg.get("router_user"))


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/login")


@app.route("/api/overview")
def api_overview():
    """Master overview endpoint — single call for all dashboard data."""
    conn = get_db()
    today = datetime.now().strftime("%Y-%m-%d")

    # Devices
    devices = conn.execute("SELECT * FROM devices ORDER BY last_seen DESC").fetchall()
    device_list = []
    for d in devices:
        bw = conn.execute(
            "SELECT tx_packets, rx_packets, tx_rate, power_saving FROM bandwidth WHERE mac=? ORDER BY ts DESC LIMIT 1",
            (d["mac"],),
        ).fetchone()
        # Calc bandwidth delta (last 2 polls)
        last2 = conn.execute(
            "SELECT tx_packets, rx_packets FROM bandwidth WHERE mac=? ORDER BY ts DESC LIMIT 2",
            (d["mac"],),
        ).fetchall()
        tx_delta = max(0, last2[0]["tx_packets"] - last2[1]["tx_packets"]) if len(last2) == 2 else 0
        rx_delta = max(0, last2[0]["rx_packets"] - last2[1]["rx_packets"]) if len(last2) == 2 else 0

        # DNS count today
        dns_count = conn.execute(
            "SELECT COUNT(*) as cnt FROM dns_log WHERE client_ip=? AND ts>=?",
            (d["ip"], today),
        ).fetchone()["cnt"]

        # Top domain today
        top_domain = conn.execute(
            "SELECT domain, COUNT(*) as cnt FROM dns_log WHERE client_ip=? AND ts>=? GROUP BY domain ORDER BY cnt DESC LIMIT 1",
            (d["ip"], today),
        ).fetchone()

        custom = ""
        try:
            custom = d["custom_name"] or ""
        except (IndexError, KeyError):
            pass
        display_name = custom if custom else d["name"]
        device_list.append({
            "mac": d["mac"],
            "name": display_name,
            "original_name": d["name"],
            "custom_name": custom,
            "ip": d["ip"],
            "vendor": d["vendor"],
            "device_type": d["device_type"],
            "first_seen": d["first_seen"],
            "last_seen": d["last_seen"],
            "tx_packets": bw["tx_packets"] if bw else 0,
            "rx_packets": bw["rx_packets"] if bw else 0,
            "tx_rate": bw["tx_rate"] if bw else 0,
            "power_saving": bool(bw["power_saving"]) if bw else False,
            "tx_delta": tx_delta,
            "rx_delta": rx_delta,
            "dns_queries_today": dns_count,
            "top_domain": top_domain["domain"] if top_domain else None,
            "online": _is_recent(d["last_seen"], minutes=3),
        })

    # Total DNS today
    total_dns = conn.execute(
        "SELECT COUNT(*) as cnt FROM dns_log WHERE ts>=?", (today,)
    ).fetchone()["cnt"]

    # Alerts
    alerts = conn.execute(
        "SELECT * FROM alerts ORDER BY id DESC LIMIT 20"
    ).fetchall()

    # Recent connection events
    events = conn.execute(
        "SELECT ce.*, d.name as device_name FROM connection_events ce LEFT JOIN devices d ON ce.mac=d.mac ORDER BY ce.id DESC LIMIT 30"
    ).fetchall()

    conn.close()

    return jsonify({
        "devices": device_list,
        "router": {
            "ip": ROUTER_IP(),
            "model": realtime_stats["router_model"],
            "firmware": realtime_stats["firmware"],
            "uptime": realtime_stats["router_uptime"],
            "ssid": realtime_stats["ssid"],
            "channel": realtime_stats["wifi_channel"],
            "dsl_down": realtime_stats["dsl_downstream"],
            "dsl_up": realtime_stats["dsl_upstream"],
            "last_poll": realtime_stats["last_poll"],
        },
        "network": {
            "latency_ms": ping_stats["latency"],
            "packet_loss": ping_stats["loss"],
            "jitter_ms": ping_stats["jitter"],
            "dns_rate": round(_calc_dns_rate(), 2),
            "total_dns_today": total_dns,
            "online_devices": sum(1 for d in device_list if d["online"]),
            "total_devices": len(device_list),
        },
        "alerts": [dict(a) for a in alerts],
        "events": [dict(e) for e in events],
        "ping_history": ping_stats["history"][-60:],
    })


@app.route("/api/bandwidth/<mac>")
def api_bandwidth(mac):
    conn = get_db()
    since = (datetime.now() - timedelta(hours=24)).isoformat()
    rows = conn.execute(
        "SELECT ts, tx_packets, rx_packets, tx_rate FROM bandwidth WHERE mac=? AND ts>=? ORDER BY ts",
        (mac, since),
    ).fetchall()

    labels = []
    tx_deltas = []
    rx_deltas = []
    rates = []
    for i in range(1, len(rows)):
        labels.append(rows[i]["ts"][11:16])
        tx_deltas.append(max(0, rows[i]["tx_packets"] - rows[i - 1]["tx_packets"]))
        rx_deltas.append(max(0, rows[i]["rx_packets"] - rows[i - 1]["rx_packets"]))
        rates.append(rows[i]["tx_rate"])

    conn.close()
    return jsonify({"labels": labels, "tx": tx_deltas, "rx": rx_deltas, "rates": rates})


@app.route("/api/bandwidth_summary")
def api_bandwidth_summary():
    conn = get_db()
    today = datetime.now().strftime("%Y-%m-%d")
    rows = conn.execute(
        """SELECT b.mac, d.name, d.device_type,
                  MIN(b.tx_packets) as tx_min, MAX(b.tx_packets) as tx_max,
                  MIN(b.rx_packets) as rx_min, MAX(b.rx_packets) as rx_max,
                  COUNT(*) as polls
           FROM bandwidth b
           JOIN devices d ON b.mac = d.mac
           WHERE b.ts >= ?
           GROUP BY b.mac""",
        (today,),
    ).fetchall()

    result = []
    for r in rows:
        tx_total = max(0, (r["tx_max"] or 0) - (r["tx_min"] or 0))
        rx_total = max(0, (r["rx_max"] or 0) - (r["rx_min"] or 0))
        result.append({
            "mac": r["mac"],
            "name": r["name"],
            "device_type": r["device_type"],
            "tx_total": tx_total,
            "rx_total": rx_total,
            "total": tx_total + rx_total,
            "polls": r["polls"],
        })

    conn.close()
    return jsonify(sorted(result, key=lambda x: x["total"], reverse=True))


@app.route("/api/dns/<ip>")
def api_dns(ip):
    conn = get_db()
    since = (datetime.now() - timedelta(hours=24)).isoformat()
    rows = conn.execute(
        """SELECT domain, query_type, COUNT(*) as cnt, MAX(ts) as last_seen
           FROM dns_log WHERE client_ip=? AND ts>=?
           GROUP BY domain ORDER BY cnt DESC LIMIT 200""",
        (ip, since),
    ).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.route("/api/dns_timeline")
def api_dns_timeline():
    """DNS queries per hour for the last 24h, grouped by device."""
    conn = get_db()
    since = (datetime.now() - timedelta(hours=24)).isoformat()
    rows = conn.execute(
        """SELECT substr(ts, 1, 13) as hour, client_ip, COUNT(*) as cnt
           FROM dns_log WHERE ts>=?
           GROUP BY hour, client_ip ORDER BY hour""",
        (since,),
    ).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.route("/api/dns_recent")
def api_dns_recent():
    conn = get_db()
    rows = conn.execute(
        """SELECT dl.ts, dl.client_ip, dl.domain, dl.query_type, d.name as device_name
           FROM dns_log dl
           LEFT JOIN devices d ON dl.client_ip = d.ip
           ORDER BY dl.id DESC LIMIT 100"""
    ).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.route("/api/dns_top_domains")
def api_dns_top_domains():
    """Top queried domains across all devices today."""
    conn = get_db()
    today = datetime.now().strftime("%Y-%m-%d")
    rows = conn.execute(
        """SELECT domain, COUNT(*) as cnt, COUNT(DISTINCT client_ip) as unique_clients
           FROM dns_log WHERE ts>=?
           GROUP BY domain ORDER BY cnt DESC LIMIT 50""",
        (today,),
    ).fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.route("/api/activity/<ip>")
def api_activity(ip):
    """Live activity: what apps/services a device is using RIGHT NOW and today."""
    conn = get_db()
    now = datetime.now()
    today = now.strftime("%Y-%m-%d")

    # Last 5 minutes = "active now"
    recent = (now - timedelta(minutes=5)).isoformat()
    recent_rows = conn.execute(
        "SELECT domain, COUNT(*) as cnt FROM dns_log WHERE client_ip=? AND ts>=? GROUP BY domain ORDER BY cnt DESC",
        (ip, recent),
    ).fetchall()

    # Today totals
    today_rows = conn.execute(
        "SELECT domain, COUNT(*) as cnt, MAX(ts) as last_seen FROM dns_log WHERE client_ip=? AND ts>=? GROUP BY domain ORDER BY cnt DESC",
        (ip, today),
    ).fetchall()

    # Classify into apps
    active_apps = {}
    for r in recent_rows:
        svc = classify_domain(r["domain"])
        key = svc["name"]
        if key not in active_apps:
            active_apps[key] = {**svc, "queries": 0, "domains": []}
        active_apps[key]["queries"] += r["cnt"]
        if r["domain"] not in active_apps[key]["domains"]:
            active_apps[key]["domains"].append(r["domain"])

    today_apps = {}
    for r in today_rows:
        svc = classify_domain(r["domain"])
        key = svc["name"]
        if key not in today_apps:
            today_apps[key] = {**svc, "queries": 0, "last_seen": "", "domains": []}
        today_apps[key]["queries"] += r["cnt"]
        today_apps[key]["last_seen"] = r["last_seen"]
        if r["domain"] not in today_apps[key]["domains"] and len(today_apps[key]["domains"]) < 10:
            today_apps[key]["domains"].append(r["domain"])

    # Category breakdown
    categories = {}
    for app_info in today_apps.values():
        cat = app_info["category"]
        if cat not in categories:
            categories[cat] = {"queries": 0, "apps": []}
        categories[cat]["queries"] += app_info["queries"]
        if app_info["name"] not in categories[cat]["apps"]:
            categories[cat]["apps"].append(app_info["name"])

    # Timeline: queries per 10min bucket for last 2 hours
    two_hours_ago = (now - timedelta(hours=2)).isoformat()
    timeline_rows = conn.execute(
        "SELECT ts, domain FROM dns_log WHERE client_ip=? AND ts>=? ORDER BY ts",
        (ip, two_hours_ago),
    ).fetchall()

    buckets = defaultdict(lambda: defaultdict(int))
    for r in timeline_rows:
        t = r["ts"][:15] + "0"  # round to 10min
        svc = classify_domain(r["domain"])
        buckets[t][svc["name"]] += 1

    conn.close()
    return jsonify({
        "active_now": sorted(active_apps.values(), key=lambda x: -x["queries"]),
        "today": sorted(today_apps.values(), key=lambda x: -x["queries"]),
        "categories": {k: v for k, v in sorted(categories.items(), key=lambda x: -x[1]["queries"])},
        "timeline": dict(buckets),
    })


@app.route("/api/network_activity")
def api_network_activity():
    """Global activity across ALL devices — what apps are being used now."""
    conn = get_db()
    now = datetime.now()
    recent = (now - timedelta(minutes=5)).isoformat()
    today = now.strftime("%Y-%m-%d")

    rows = conn.execute(
        """SELECT dl.domain, dl.client_ip, d.name as device_name, COUNT(*) as cnt
           FROM dns_log dl LEFT JOIN devices d ON dl.client_ip = d.ip
           WHERE dl.ts>=? GROUP BY dl.domain, dl.client_ip ORDER BY cnt DESC""",
        (recent,),
    ).fetchall()

    apps = {}
    for r in rows:
        svc = classify_domain(r["domain"])
        key = svc["name"]
        if key not in apps:
            apps[key] = {**svc, "queries": 0, "devices": []}
        apps[key]["queries"] += r["cnt"]
        dev = r["device_name"] or r["client_ip"]
        if dev not in apps[key]["devices"]:
            apps[key]["devices"].append(dev)

    # Today's category totals
    cat_rows = conn.execute(
        "SELECT domain, COUNT(*) as cnt FROM dns_log WHERE ts>=? GROUP BY domain ORDER BY cnt DESC",
        (today,),
    ).fetchall()
    categories = defaultdict(int)
    for r in cat_rows:
        svc = classify_domain(r["domain"])
        categories[svc["category"]] += r["cnt"]

    conn.close()
    return jsonify({
        "active_apps": sorted(apps.values(), key=lambda x: -x["queries"]),
        "categories": dict(categories),
    })


def _is_recent(ts_str, minutes=3):
    try:
        ts = datetime.fromisoformat(ts_str)
        return (datetime.now() - ts).total_seconds() < minutes * 60
    except Exception:
        return False


# ── Blocklist API ───────────────────────────────────────────────────────────
@app.route("/api/blocklist", methods=["GET"])
def api_blocklist_get():
    conn = get_db()
    rows = conn.execute("SELECT * FROM blocklist ORDER BY id DESC").fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.route("/api/blocklist", methods=["POST"])
def api_blocklist_add():
    data = request.json or {}
    pattern = data.get("domain_pattern", "").strip().lower()
    service = data.get("service_name", pattern)
    target_ip = data.get("target_ip", "")
    if not pattern:
        return jsonify({"error": "domain_pattern required"}), 400
    conn = get_db()
    conn.execute(
        "INSERT INTO blocklist (domain_pattern, service_name, target_ip, created_at, active) VALUES (?,?,?,?,1)",
        (pattern, service, target_ip, datetime.now().isoformat()),
    )
    conn.commit()
    conn.close()
    reload_blocklist()
    return jsonify({"ok": True, "blocked": pattern})


@app.route("/api/blocklist/<int:rule_id>", methods=["DELETE"])
def api_blocklist_delete(rule_id):
    conn = get_db()
    conn.execute("DELETE FROM blocklist WHERE id=?", (rule_id,))
    conn.commit()
    conn.close()
    reload_blocklist()
    return jsonify({"ok": True})


@app.route("/api/blocklist/<int:rule_id>/toggle", methods=["POST"])
def api_blocklist_toggle(rule_id):
    conn = get_db()
    conn.execute("UPDATE blocklist SET active = CASE WHEN active=1 THEN 0 ELSE 1 END WHERE id=?", (rule_id,))
    conn.commit()
    conn.close()
    reload_blocklist()
    return jsonify({"ok": True})


# ── Screen Time API ─────────────────────────────────────────────────────────
@app.route("/api/screentime/<ip>")
def api_screentime(ip):
    """Detailed screen time per app with sessions, duration in h/m/s."""
    conn = get_db()
    today = datetime.now().strftime("%Y-%m-%d")
    rows = conn.execute(
        "SELECT ts, domain, query_type FROM dns_log WHERE client_ip=? AND ts>=? ORDER BY ts",
        (ip, today),
    ).fetchall()

    # Group by service
    app_data = defaultdict(lambda: {"timestamps": [], "svc": None, "connections": 0, "sni_hits": 0, "dns_hits": 0})
    for r in rows:
        svc = classify_domain(r["domain"])
        key = svc["name"]
        app_data[key]["timestamps"].append(r["ts"])
        app_data[key]["svc"] = svc
        app_data[key]["connections"] += 1
        if r["query_type"] == "SNI":
            app_data[key]["sni_hits"] += 1
        else:
            app_data[key]["dns_hits"] += 1

    screen_times = []
    total_seconds = 0
    for app_name, data in app_data.items():
        timestamps = data["timestamps"]
        if not timestamps:
            continue

        # Calculate sessions: group timestamps where gap < 3 min
        sessions = []
        sess_start = timestamps[0]
        last_ts = timestamps[0]
        for ts in timestamps[1:]:
            try:
                t1 = datetime.fromisoformat(last_ts)
                t2 = datetime.fromisoformat(ts)
                gap = (t2 - t1).total_seconds()
                if gap > 180:  # 3 min gap = new session
                    dur = max(30, (t1 - datetime.fromisoformat(sess_start)).total_seconds())
                    sessions.append({"start": sess_start[11:19], "end": last_ts[11:19], "duration": dur})
                    sess_start = ts
            except Exception:
                pass
            last_ts = ts

        # Close last session
        try:
            dur = max(30, (datetime.fromisoformat(last_ts) - datetime.fromisoformat(sess_start)).total_seconds())
        except Exception:
            dur = 30
        sessions.append({"start": sess_start[11:19], "end": last_ts[11:19], "duration": dur})

        total_secs = sum(s["duration"] for s in sessions)
        total_seconds += total_secs
        svc = data["svc"]

        # Format duration
        h = int(total_secs // 3600)
        m = int((total_secs % 3600) // 60)
        s = int(total_secs % 60)
        if h > 0:
            duration_str = f"{h}h {m}m {s}s"
        elif m > 0:
            duration_str = f"{m}m {s}s"
        else:
            duration_str = f"{s}s"

        screen_times.append({
            "name": app_name,
            "seconds": round(total_secs),
            "minutes": round(total_secs / 60, 1),
            "duration_str": duration_str,
            "connections": data["connections"],
            "sni_hits": data["sni_hits"],
            "dns_hits": data["dns_hits"],
            "sessions": len(sessions),
            "session_list": sessions[-5:],  # last 5 sessions
            "first_seen": timestamps[0][11:19],
            "last_seen": timestamps[-1][11:19],
            "is_active": _is_recent(timestamps[-1], minutes=3),
            "icon": svc.get("icon", "other"),
            "color": svc.get("color", "#5a7a8a"),
            "category": svc.get("category", "Other"),
        })

    # Total formatted
    th = int(total_seconds // 3600)
    tm = int((total_seconds % 3600) // 60)
    ts_val = int(total_seconds % 60)

    conn.close()
    screen_times.sort(key=lambda x: -x["seconds"])
    return jsonify({
        "total_seconds": round(total_seconds),
        "total_minutes": round(total_seconds / 60, 1),
        "total_hours": round(total_seconds / 3600, 1),
        "total_str": f"{th}h {tm}m {ts_val}s",
        "total_sessions": sum(a["sessions"] for a in screen_times),
        "total_connections": sum(a["connections"] for a in screen_times),
        "apps": screen_times,
    })


# ── Historical Reports API ──────────────────────────────────────────────────
@app.route("/api/history/daily")
def api_history_daily():
    """Daily usage summary for last 7 days."""
    conn = get_db()
    result = []
    for days_ago in range(7):
        day = (datetime.now() - timedelta(days=days_ago)).strftime("%Y-%m-%d")
        day_next = (datetime.now() - timedelta(days=days_ago - 1)).strftime("%Y-%m-%d")

        # DNS count per device
        dns = conn.execute(
            """SELECT d.name, dl.client_ip, COUNT(*) as cnt
               FROM dns_log dl LEFT JOIN devices d ON dl.client_ip=d.ip
               WHERE dl.ts>=? AND dl.ts<? GROUP BY dl.client_ip ORDER BY cnt DESC""",
            (day, day_next),
        ).fetchall()

        # Bandwidth per device
        bw = conn.execute(
            """SELECT b.mac, d.name,
                      MIN(b.tx_packets) as tx_min, MAX(b.tx_packets) as tx_max,
                      MIN(b.rx_packets) as rx_min, MAX(b.rx_packets) as rx_max
               FROM bandwidth b JOIN devices d ON b.mac=d.mac
               WHERE b.ts>=? AND b.ts<? GROUP BY b.mac""",
            (day, day_next),
        ).fetchall()

        # Top apps
        all_domains = conn.execute(
            "SELECT domain, COUNT(*) as cnt FROM dns_log WHERE ts>=? AND ts<? GROUP BY domain ORDER BY cnt DESC",
            (day, day_next),
        ).fetchall()
        top_apps = {}
        for r in all_domains:
            svc = classify_domain(r["domain"])
            if svc["name"] not in top_apps:
                top_apps[svc["name"]] = {"name": svc["name"], "icon": svc["icon"], "color": svc["color"], "queries": 0}
            top_apps[svc["name"]]["queries"] += r["cnt"]

        result.append({
            "date": day,
            "total_dns": sum(r["cnt"] for r in dns),
            "devices": [{"name": r["name"] or r["client_ip"], "queries": r["cnt"]} for r in dns],
            "bandwidth": [{
                "name": r["name"],
                "tx": max(0, (r["tx_max"] or 0) - (r["tx_min"] or 0)),
                "rx": max(0, (r["rx_max"] or 0) - (r["rx_min"] or 0)),
            } for r in bw],
            "top_apps": sorted(top_apps.values(), key=lambda x: -x["queries"])[:10],
        })

    conn.close()
    return jsonify(result)


@app.route("/api/history/hourly/<ip>")
def api_history_hourly(ip):
    """Hourly activity breakdown for a device today."""
    conn = get_db()
    today = datetime.now().strftime("%Y-%m-%d")
    rows = conn.execute(
        "SELECT substr(ts,12,2) as hour, domain, COUNT(*) as cnt FROM dns_log WHERE client_ip=? AND ts>=? GROUP BY hour, domain ORDER BY hour",
        (ip, today),
    ).fetchall()

    hours = defaultdict(lambda: {"total": 0, "apps": defaultdict(int)})
    for r in rows:
        h = r["hour"]
        svc = classify_domain(r["domain"])
        hours[h]["total"] += r["cnt"]
        hours[h]["apps"][svc["name"]] += r["cnt"]

    result = []
    for h in range(24):
        hh = f"{h:02d}"
        info = hours.get(hh, {"total": 0, "apps": {}})
        top = sorted(info["apps"].items(), key=lambda x: -x[1])[:5] if info["apps"] else []
        result.append({"hour": hh, "total": info["total"], "top_apps": [{"name": n, "cnt": c} for n, c in top]})

    conn.close()
    return jsonify(result)


# ── Alert Thresholds API ────────────────────────────────────────────────────
@app.route("/api/alerts/thresholds", methods=["GET"])
def api_alert_thresholds():
    conn = get_db()
    rows = conn.execute("SELECT * FROM alert_thresholds").fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.route("/api/alerts/thresholds", methods=["POST"])
def api_alert_thresholds_set():
    data = request.json or {}
    if "metric" not in data or "threshold" not in data:
        return jsonify({"error": "metric and threshold required"}), 400
    conn = get_db()
    conn.execute(
        "INSERT INTO alert_thresholds (metric, threshold, enabled) VALUES (?,?,?) ON CONFLICT(metric) DO UPDATE SET threshold=excluded.threshold, enabled=excluded.enabled",
        (data["metric"], data["threshold"], data.get("enabled", 1)),
    )
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


# ── Router Control API ─────────────────────────────────────────────────────
class RouterControl:
    """Control the DSL-124 router via its web interface."""

    def __init__(self):
        self.session = requests.Session()

    def _login(self):
        self.session.post(
            f"http://{ROUTER_IP()}/login.cgi",
            data={"username": ROUTER_USER(), "password": ROUTER_PASS(), "submit.htm?login.htm": "Send"},
            timeout=10,
        )

    def _get(self, page):
        self._login()
        return self.session.get(f"http://{ROUTER_IP()}/{page}", timeout=10)

    def _post(self, cgi, data):
        self._login()
        return self.session.post(f"http://{ROUTER_IP()}/{cgi}", data=data, timeout=15)

    def get_status(self):
        """Get full router status."""
        r = self._get("status.htm")
        text = r.text
        def extract(label):
            m = re.search(label + r".*?<td[^>]*>\s*([^<]+)", text, re.DOTALL)
            return m.group(1).strip() if m else ""
        # Get SSID and channel from wlbasic
        r2 = self._get("wlbasic.htm")
        ssid_m = re.search(r'value=\s*"([^"]+)"\s*>', r2.text)
        ssid = ""
        for m in re.finditer(r'name=ssid.*?value=\s*"([^"]+)"', r2.text, re.DOTALL):
            ssid = m.group(1)
        chan_m = re.search(r'Current Channel.*?</b>\s*(\d+)', r2.text, re.DOTALL)
        channel = chan_m.group(1) if chan_m else ""
        band_m = re.search(r'band\.value\s*=\s*(\d+)', r2.text)
        band = band_m.group(1) if band_m else ""
        # Hidden SSID from advanced
        r3 = self._get("wladvanced.htm")
        hidden = "hiddenSSID[0].checked = true" in r3.text  # 0=Enabled broadcast, so hidden=false
        return {
            "model": extract("Alias Name"),
            "firmware": extract("Firmware Version"),
            "uptime": extract("Uptime"),
            "dsl_down": extract("Downstream Speed"),
            "dsl_up": extract("Upstream Speed"),
            "ssid": ssid,
            "channel": channel,
            "band": band,
            "hidden": not hidden,  # inverted: hiddenSSID[0]=broadcast ON means NOT hidden
            "ip": ROUTER_IP(),
            "router_user": ROUTER_USER(),
        }

    def reboot(self):
        self._post("form2Reboot.cgi", {"reboot": "Reboot", "submit.htm?reboot.htm": "Send"})
        return True

    def change_ssid(self, new_ssid):
        self._post("form2WlanSetup.cgi", {
            "wlanDisabled": "OFF", "band": "10", "mode": "0",
            "ssid": new_ssid, "chan": "0", "txpower": "0",
            "chanwid": "0", "ctlband": "0",
            "basicrates": "15", "operrates": "4095",
            "submit.htm?wlbasic.htm": "Send",
        })
        return True

    def change_channel(self, channel):
        self._post("form2WlanSetup.cgi", {
            "wlanDisabled": "OFF", "band": "10", "mode": "0",
            "ssid": realtime_stats.get("ssid", ""),
            "chan": str(channel), "txpower": "0",
            "chanwid": "0", "ctlband": "0",
            "basicrates": "15", "operrates": "4095",
            "submit.htm?wlbasic.htm": "Send",
        })
        return True

    def change_password(self, new_password):
        self._post("form2WlEncrypt.cgi", {
            "wlanDisabled": "OFF", "method": "4",  # WPA2
            "wpaSSID": "0", "pskFormat": "0",
            "pskValue": new_password,
            "submit.htm?wlwpa.htm": "Send",
        })
        return True

    def set_hidden(self, hidden=True):
        """Hide or show SSID broadcast."""
        val = "1" if hidden else "0"  # 1=hidden (broadcast disabled)
        self._post("form2AdvanceSetup.cgi", {
            "wlanDisabled": "OFF",
            "hiddenSSID": val,
            "authType": "2", "preamble": "0",
            "fragThreshold": "2346", "rtsThreshold": "2347",
            "beaconInterval": "100", "dtimInterval": "1",
            "txRate": "0", "block": "0", "BlockEth2Wir": "0", "mc2uc": "0",
            "submit.htm?wladvanced.htm": "Send",
        })
        return True

    def _get_acl_mode(self):
        """Check current MAC filter mode: 0=disabled, 1=allow, 2=deny."""
        r = self._get("wlactrl.htm")
        m = re.search(r"selectedIndex\s*=\s*(\d+)", r.text)
        return int(m.group(1)) if m else 0

    def _get_blocked_macs(self):
        """Get list of currently blocked MACs."""
        r = self._get("wlactrl.htm")
        return re.findall(r"([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})", r.text)

    def kick_device(self, mac_address):
        """Block a device by adding its MAC to the deny list."""
        mac_clean = mac_address.replace(":", "").replace("-", "").lower()
        # Only change mode if not already in deny mode
        current_mode = self._get_acl_mode()
        if current_mode != 2:
            self._post("form2WlAc.cgi", {
                "wlanAcEnabled": "2",  # Deny Listed
                "setFilterMode": "Apply Changes",
                "submit.htm?wlactrl.htm": "Send",
            })
            time.sleep(2)  # wait for WiFi restart
        # Add the MAC to deny list
        self._post("form2WlAc.cgi", {
            "mac": mac_clean,
            "addFilterMac": "Add",
            "submit.htm?wlactrl.htm": "Send",
        })
        return True

    def unkick_device(self, mac_address):
        """Remove a specific MAC from the deny list, or disable filter if last one."""
        # If no specific MAC, just disable the filter
        if not mac_address:
            self._post("form2WlAc.cgi", {
                "wlanAcEnabled": "0",
                "setFilterMode": "Apply Changes",
                "submit.htm?wlactrl.htm": "Send",
            })
            return True
        # Try to delete the specific MAC using the router's delete form
        mac_clean = mac_address.replace(":", "").replace("-", "").lower()
        # Format MAC with colons for the router
        mac_fmt = ":".join(mac_clean[i:i+2] for i in range(0, 12, 2))
        self._post("form2WlAcDel.cgi", {
            "select": mac_fmt,
            "deleteSelFilterMac": "Delete Selected",
            "submit.htm?wlactrl.htm": "Send",
        })
        # If no more blocked MACs, disable the filter entirely
        remaining = self._get_blocked_macs()
        if not remaining:
            self._post("form2WlAc.cgi", {
                "wlanAcEnabled": "0",
                "setFilterMode": "Apply Changes",
                "submit.htm?wlactrl.htm": "Send",
            })
        return True

    def disconnect_device(self, mac_address):
        """Temporarily disconnect a device using deauth frames (scapy).
        Device can reconnect automatically."""
        try:
            from scapy.all import RadioTap, Dot11, Dot11Deauth, sendp
            mac_target = mac_address.lower()
            # Get router BSSID
            bssid = "ff:ff:ff:ff:ff:ff"  # fallback broadcast
            try:
                from scapy.all import get_if_hwaddr
                # Read from our device list
                conn = get_db()
                r = conn.execute("SELECT mac FROM devices WHERE ip=?", (ROUTER_IP(),)).fetchone()
                conn.close()
                if r:
                    bssid = r["mac"]
            except Exception:
                pass
            # Send deauth frames
            pkt = RadioTap() / Dot11(type=0, subtype=12, addr1=mac_target, addr2=bssid, addr3=bssid) / Dot11Deauth(reason=7)
            sendp(pkt, count=10, inter=0.1, iface="en0", verbose=False)
            return True
        except Exception as e:
            print(f"[Disconnect] Deauth failed: {e}")
            return False

    def disable_wifi(self):
        self._post("form2WlanSetup.cgi", {
            "wlanDisabled": "ON",
            "submit.htm?wlbasic.htm": "Send",
        })
        return True

    def enable_wifi(self):
        self._post("form2WlanSetup.cgi", {
            "wlanDisabled": "OFF", "band": "10", "mode": "0",
            "ssid": realtime_stats.get("ssid", ""),
            "chan": "0", "txpower": "0",
            "chanwid": "0", "ctlband": "0",
            "basicrates": "15", "operrates": "4095",
            "submit.htm?wlbasic.htm": "Send",
        })
        return True


    # ── DNS Control ──────────────────────────────────────────────────────
    DNS_PRESETS = {
        "default": {"name": "Default (ISP)", "dns1": "", "dns2": "", "dns3": "", "mode": "0"},
        "google": {"name": "Google DNS", "dns1": "8.8.8.8", "dns2": "8.8.4.4", "dns3": "", "mode": "1"},
        "cloudflare": {"name": "Cloudflare DNS", "dns1": "1.1.1.1", "dns2": "1.0.0.1", "dns3": "", "mode": "1"},
        "parental_cloudflare": {"name": "Cloudflare Family (blocks adult)", "dns1": "1.1.1.3", "dns2": "1.0.0.3", "dns3": "", "mode": "1"},
        "parental_opendns": {"name": "OpenDNS FamilyShield (blocks adult)", "dns1": "208.67.222.123", "dns2": "208.67.220.123", "dns3": "", "mode": "1"},
        "parental_cleanbrowsing": {"name": "CleanBrowsing Family (blocks adult + safe search)", "dns1": "185.228.168.168", "dns2": "185.228.169.168", "dns3": "", "mode": "1"},
        "parental_adguard": {"name": "AdGuard Family (blocks adult + ads)", "dns1": "94.140.14.15", "dns2": "94.140.15.16", "dns3": "", "mode": "1"},
    }

    def get_dns_settings(self):
        """Get current DNS settings from both dns.htm and dhcpd.htm."""
        # WAN DNS (router's own DNS)
        r = self._get("dns.htm")
        wan_mode = "0"
        if 'value="1" name="dnsMode"' in r.text and "checked" in r.text.split('value="1"')[1][:50]:
            wan_mode = "1"
        elif 'checked' in r.text.split('value="0"')[1][:50]:
            wan_mode = "0"

        wan_dns = re.findall(r'name="dns[123]".*?value=\s*\n?\s*([^\s<]+)', r.text)

        # DHCP DNS (what devices get)
        r2 = self._get("dhcpd.htm")
        dhcp_dns = re.findall(r'name="dns[123]".*?value=\s*\n?\s*([^\s<]+)', r2.text)

        # Detect if parental control is active
        parental = "off"
        all_dns = wan_dns + dhcp_dns
        parental_ips = {"1.1.1.3", "1.0.0.3", "208.67.222.123", "208.67.220.123",
                        "185.228.168.168", "185.228.169.168", "94.140.14.15", "94.140.15.16"}
        if any(d in parental_ips for d in all_dns):
            parental = "on"
            for preset_id, preset in self.DNS_PRESETS.items():
                if preset["dns1"] in all_dns and preset_id.startswith("parental_"):
                    parental = preset_id

        return {
            "wan_mode": wan_mode,
            "wan_dns": wan_dns,
            "dhcp_dns": dhcp_dns,
            "parental": parental,
            "presets": {k: v["name"] for k, v in self.DNS_PRESETS.items()},
        }

    def set_dns(self, dns1, dns2="", dns3="", mode="1"):
        """Set DNS on both WAN (dns.htm) and DHCP (dhcpd.htm)."""
        # Set WAN DNS
        self._post("form2Dns.cgi", {
            "dnsMode": mode,
            "dns1": dns1, "dns2": dns2, "dns3": dns3,
            "submit.htm?dns.htm": "Send",
        })
        # Set DHCP DNS (what devices receive)
        if mode == "1" and dns1:
            rip = ROUTER_IP()
            # Derive DHCP range from router IP (e.g. 192.168.1.1 -> 192.168.1.2 - 192.168.1.254)
            parts = rip.rsplit(".", 1)
            prefix = parts[0] if len(parts) == 2 else "192.168.1"
            self._post("form2Dhcpd.cgi", {
                "lan_ip": rip, "lan_mask": "255.255.255.0",
                "dhcpmode": "2",
                "lan1": "lan1", "lan2": "lan2", "lan3": "lan3", "lan4": "lan4",
                "wlan": "wlan", "vap0": "vap0", "vap1": "vap1", "vap2": "vap2", "vap3": "vap3",
                "dhcpRangeStart": f"{prefix}.2", "dhcpRangeEnd": f"{prefix}.254",
                "dhcpSubnetMask": "255.255.255.0", "dfgw": rip,
                "ltime": "1440", "dname": "",
                "dns1": dns1, "dns2": dns2 or "8.8.8.8", "dns3": dns3 or "8.8.4.4",
                "relayaddr": "192.168.2.242",
                "submit.htm?dhcpd.htm": "Send",
            })
        return True

    def set_dns_preset(self, preset_id):
        """Apply a DNS preset (default, google, parental, etc.)."""
        preset = self.DNS_PRESETS.get(preset_id)
        if not preset:
            return False
        return self.set_dns(preset["dns1"], preset["dns2"], preset["dns3"], preset["mode"])


router_ctl = RouterControl()


@app.route("/api/router/status")
def api_router_status():
    try:
        return jsonify(router_ctl.get_status())
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/router/reboot", methods=["POST"])
def api_router_reboot():
    try:
        router_ctl.reboot()
        return jsonify({"ok": True, "msg": "Router is rebooting... wait 60 seconds"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/router/ssid", methods=["POST"])
def api_router_ssid():
    data = request.json
    try:
        router_ctl.change_ssid(data["ssid"])
        return jsonify({"ok": True, "msg": f"SSID changed to {data['ssid']}. WiFi will restart."})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/router/channel", methods=["POST"])
def api_router_channel():
    data = request.json
    try:
        router_ctl.change_channel(data["channel"])
        return jsonify({"ok": True, "msg": f"Channel changed to {data['channel']}. WiFi will restart."})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/router/password", methods=["POST"])
def api_router_password():
    data = request.json
    try:
        router_ctl.change_password(data["password"])
        return jsonify({"ok": True, "msg": "WiFi password changed. All devices will need to reconnect."})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/router/hidden", methods=["POST"])
def api_router_hidden():
    data = request.json
    try:
        router_ctl.set_hidden(data.get("hidden", True))
        return jsonify({"ok": True, "msg": f"SSID {'hidden' if data.get('hidden') else 'visible'}"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/router/kick", methods=["POST"])
def api_router_kick():
    data = request.json or {}
    try:
        router_ctl.kick_device(data["mac"])
        return jsonify({"ok": True, "msg": f"Device {data['mac']} blocked from WiFi"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/router/unkick", methods=["POST"])
def api_router_unkick():
    data = request.json or {}
    mac = data.get("mac", "")
    try:
        router_ctl.unkick_device(mac)
        msg = f"Device {mac} unblocked" if mac else "All MAC filters removed — everyone allowed"
        return jsonify({"ok": True, "msg": msg})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/router/disconnect", methods=["POST"])
def api_router_disconnect():
    data = request.json or {}
    try:
        ok = router_ctl.disconnect_device(data["mac"])
        if ok:
            return jsonify({"ok": True, "msg": f"Deauth sent to {data['mac']} — device will reconnect shortly"})
        else:
            return jsonify({"error": "Deauth failed — may need monitor mode"}), 500
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/router/blocked_macs")
def api_router_blocked():
    try:
        macs = router_ctl._get_blocked_macs()
        mode = router_ctl._get_acl_mode()
        return jsonify({"mode": mode, "blocked": macs})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/router/wifi", methods=["POST"])
def api_router_wifi():
    data = request.json
    try:
        if data.get("enabled"):
            router_ctl.enable_wifi()
            return jsonify({"ok": True, "msg": "WiFi enabled"})
        else:
            router_ctl.disable_wifi()
            return jsonify({"ok": True, "msg": "WiFi disabled"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/router/dns", methods=["GET"])
def api_router_dns_get():
    try:
        return jsonify(router_ctl.get_dns_settings())
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/router/dns", methods=["POST"])
def api_router_dns_set():
    data = request.json or {}
    try:
        preset = data.get("preset")
        if preset:
            router_ctl.set_dns_preset(preset)
            name = router_ctl.DNS_PRESETS.get(preset, {}).get("name", preset)
        else:
            dns1 = data.get("dns1", "")
            dns2 = data.get("dns2", "")
            dns3 = data.get("dns3", "")
            mode = data.get("mode", "1")
            router_ctl.set_dns(dns1, dns2, dns3, mode)
            name = f"Custom ({dns1})"
        # Auto-reboot so changes take effect
        router_ctl.reboot()
        return jsonify({"ok": True, "msg": f"DNS set to {name}. Router rebooting to apply changes (~60s)..."})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── Diagnostics API ─────────────────────────────────────────────────────────
@app.route("/api/diagnostics")
def api_diagnostics():
    """Full network diagnostics: health, nearby WiFi, channel analysis, top users."""
    issues = []
    score = 100  # health score out of 100

    # 1. Ping / latency
    lat = ping_stats.get("latency", 0)
    loss = ping_stats.get("loss", 0)
    jitter = ping_stats.get("jitter", 0)
    if lat < 0 or loss >= 100:
        issues.append({"level": "critical", "msg": "No internet connection", "fix": "Reboot router"})
        score -= 40
    elif loss > 10:
        issues.append({"level": "warning", "msg": f"High packet loss: {loss}%", "fix": "Reboot router or check DSL line"})
        score -= 20
    elif loss > 2:
        issues.append({"level": "info", "msg": f"Minor packet loss: {loss}%", "fix": "Monitor — may resolve itself"})
        score -= 5
    if lat > 200:
        issues.append({"level": "warning", "msg": f"High latency: {lat:.0f}ms", "fix": "Too many devices or ISP issue"})
        score -= 15
    elif lat > 100:
        issues.append({"level": "info", "msg": f"Moderate latency: {lat:.0f}ms", "fix": "Normal for ADSL"})
        score -= 5
    if jitter > 50:
        issues.append({"level": "warning", "msg": f"High jitter: {jitter:.0f}ms", "fix": "Unstable connection — reboot may help"})
        score -= 10

    # 2. DSL speed
    dsl_down = realtime_stats.get("dsl_downstream", "")
    dsl_up = realtime_stats.get("dsl_upstream", "")
    try:
        down_kbps = int(dsl_down.split()[0])
        if down_kbps < 5000:
            issues.append({"level": "warning", "msg": f"Low download speed: {down_kbps} kbps", "fix": "Check DSL cable or contact ISP"})
            score -= 15
        elif down_kbps < 10000:
            issues.append({"level": "info", "msg": f"Moderate download: {down_kbps} kbps", "fix": "Normal for ADSL line"})
    except Exception:
        pass

    # 3. Connected devices load
    conn = get_db()
    today = datetime.now().strftime("%Y-%m-%d")
    devices = conn.execute("SELECT * FROM devices ORDER BY last_seen DESC").fetchall()
    online = [d for d in devices if _is_recent(d["last_seen"], minutes=3)]
    if len(online) > 8:
        issues.append({"level": "warning", "msg": f"{len(online)} devices connected — network may be overloaded", "fix": "Disconnect unused devices"})
        score -= 10

    # 4. Top users by bandwidth today
    bw_rows = conn.execute(
        """SELECT b.mac, d.name, d.device_type,
                  MIN(b.tx_packets) as tx_min, MAX(b.tx_packets) as tx_max,
                  MIN(b.rx_packets) as rx_min, MAX(b.rx_packets) as rx_max
           FROM bandwidth b JOIN devices d ON b.mac=d.mac
           WHERE b.ts>=? GROUP BY b.mac ORDER BY (MAX(b.tx_packets)-MIN(b.tx_packets)) DESC""",
        (today,),
    ).fetchall()
    top_users = []
    for r in bw_rows:
        tx = max(0, (r["tx_max"] or 0) - (r["tx_min"] or 0))
        rx = max(0, (r["rx_max"] or 0) - (r["rx_min"] or 0))
        total = tx + rx
        # Estimate MB (rough: avg packet ~500 bytes)
        est_mb = round(total * 500 / 1024 / 1024, 1)
        top_users.append({
            "name": r["name"], "mac": r["mac"], "device_type": r["device_type"],
            "tx_packets": tx, "rx_packets": rx, "total_packets": total,
            "est_mb": est_mb,
        })

    # 5. Top users by DNS (app usage)
    dns_users = conn.execute(
        """SELECT d.name, dl.client_ip, COUNT(*) as cnt
           FROM dns_log dl LEFT JOIN devices d ON dl.client_ip=d.ip
           WHERE dl.ts>=? GROUP BY dl.client_ip ORDER BY cnt DESC""",
        (today,),
    ).fetchall()

    conn.close()

    # 6. Nearby WiFi scan
    nearby = []
    channel_map = defaultdict(int)  # channel -> count of networks
    our_channel = realtime_stats.get("wifi_channel", "")
    try:
        result = subprocess.run(
            ["system_profiler", "SPAirPortDataType"],
            capture_output=True, text=True, timeout=15,
        )
        # Parse current network
        cur_match = re.search(r"Signal / Noise: (-?\d+) dBm / (-?\d+) dBm", result.stdout)
        our_signal = int(cur_match.group(1)) if cur_match else 0
        our_noise = int(cur_match.group(2)) if cur_match else -90

        # Parse other networks
        other_section = result.stdout.split("Other Local Wi-Fi Networks:")
        if len(other_section) > 1:
            blocks = re.split(r"\n\s{12}\S", other_section[1])
            for block in blocks:
                ch_m = re.search(r"Channel: (\d+)", block)
                sig_m = re.search(r"Signal / Noise: (-?\d+) dBm / (-?\d+) dBm", block)
                sec_m = re.search(r"Security: (.+)", block)
                if ch_m and sig_m:
                    ch = int(ch_m.group(1))
                    sig = int(sig_m.group(1))
                    if sig != 0:  # skip dummy entries
                        channel_map[ch] += 1
                        nearby.append({
                            "channel": ch,
                            "signal": sig,
                            "security": sec_m.group(1).strip() if sec_m else "Unknown",
                            "strength": "Strong" if sig > -50 else "Medium" if sig > -70 else "Weak",
                        })
    except Exception:
        pass

    # Count our channel too
    if our_channel:
        our_ch = int(our_channel)
        competitors = channel_map.get(our_ch, 0)
        # Also count overlapping channels (within +/-2 for 20MHz)
        overlap = sum(channel_map.get(c, 0) for c in range(our_ch - 2, our_ch + 3) if c != our_ch and c > 0 and c <= 13)
        if competitors > 0:
            issues.append({
                "level": "warning",
                "msg": f"Channel {our_ch} has {competitors} competing network{'s' if competitors > 1 else ''}",
                "fix": f"Change channel — see recommendation below",
            })
            score -= min(20, competitors * 8)
        if overlap > 0:
            issues.append({
                "level": "info",
                "msg": f"{overlap} nearby network{'s' if overlap > 1 else ''} on overlapping channels",
                "fix": "Consider switching to a non-overlapping channel (1, 6, or 11)",
            })
            score -= min(10, overlap * 3)

    # 7. Best channel recommendation
    # Score each of channels 1, 6, 11 (non-overlapping)
    channel_scores = {}
    for ch in [1, 6, 11]:
        # Count networks on this channel and overlapping (+/-2)
        direct = channel_map.get(ch, 0)
        near = sum(channel_map.get(c, 0) for c in range(ch - 2, ch + 3) if c != ch and c > 0 and c <= 13)
        # Also weight by signal strength of competitors
        strong_on_ch = sum(1 for n in nearby if n["channel"] == ch and n["signal"] > -60)
        channel_scores[ch] = {
            "channel": ch,
            "networks": direct,
            "overlapping": near,
            "strong_competitors": strong_on_ch,
            "score": max(0, 100 - direct * 25 - near * 10 - strong_on_ch * 15),
        }
    best_ch = max(channel_scores.values(), key=lambda x: x["score"])

    # 8. Uptime check
    uptime = realtime_stats.get("router_uptime", "")
    needs_reboot = False
    try:
        days = int(uptime.split()[0]) if uptime else 0
        if days > 14:
            issues.append({"level": "info", "msg": f"Router uptime: {uptime} — consider periodic reboot", "fix": "Reboot to clear memory and refresh connections"})
            needs_reboot = True
            score -= 5
    except Exception:
        pass

    score = max(0, min(100, score))
    health = "Excellent" if score >= 85 else "Good" if score >= 70 else "Fair" if score >= 50 else "Poor" if score >= 30 else "Critical"

    return jsonify({
        "health": {"score": score, "label": health, "needs_reboot": needs_reboot or score < 50},
        "connection": {
            "latency": lat, "loss": loss, "jitter": jitter,
            "dsl_down": dsl_down, "dsl_up": dsl_up,
            "signal": our_signal if 'our_signal' in dir() else 0,
            "noise": our_noise if 'our_noise' in dir() else -90,
        },
        "devices": {"online": len(online), "total": len(devices)},
        "issues": issues,
        "top_users": top_users[:6],
        "dns_users": [{"name": r["name"] or r["client_ip"], "queries": r["cnt"]} for r in dns_users[:6]],
        "nearby_networks": sorted(nearby, key=lambda x: -x["signal"]),
        "channel_analysis": {
            "current": int(our_channel) if our_channel else 0,
            "scores": list(channel_scores.values()),
            "best": best_ch,
            "channel_map": dict(channel_map),
        },
        "uptime": uptime,
    })


# ── Data Export API ────────────────────────────────────────────────────────
@app.route("/api/export/csv/<report_type>")
def api_export_csv(report_type):
    """Export data as CSV. Types: devices, dns, bandwidth, screentime."""
    import io
    import csv

    conn = get_db()
    today = datetime.now().strftime("%Y-%m-%d")
    output = io.StringIO()
    writer = csv.writer(output)

    if report_type == "devices":
        writer.writerow(["Name", "IP", "MAC", "Vendor", "Type", "First Seen", "Last Seen"])
        rows = conn.execute("SELECT * FROM devices ORDER BY last_seen DESC").fetchall()
        for r in rows:
            name = r["custom_name"] if r["custom_name"] else r["name"]
            writer.writerow([name, r["ip"], r["mac"], r["vendor"], r["device_type"], r["first_seen"], r["last_seen"]])

    elif report_type == "dns":
        writer.writerow(["Timestamp", "Client IP", "Domain", "Query Type"])
        rows = conn.execute("SELECT * FROM dns_log WHERE ts>=? ORDER BY ts DESC LIMIT 5000", (today,)).fetchall()
        for r in rows:
            writer.writerow([r["ts"], r["client_ip"], r["domain"], r["query_type"]])

    elif report_type == "bandwidth":
        writer.writerow(["Device", "MAC", "TX Packets", "RX Packets", "Est. MB"])
        rows = conn.execute(
            """SELECT d.name, d.custom_name, b.mac,
                      MIN(b.tx_packets) as tx_min, MAX(b.tx_packets) as tx_max,
                      MIN(b.rx_packets) as rx_min, MAX(b.rx_packets) as rx_max
               FROM bandwidth b JOIN devices d ON b.mac=d.mac
               WHERE b.ts>=? GROUP BY b.mac ORDER BY (MAX(b.tx_packets)-MIN(b.tx_packets)) DESC""",
            (today,),
        ).fetchall()
        for r in rows:
            name = r["custom_name"] if r["custom_name"] else r["name"]
            tx = max(0, (r["tx_max"] or 0) - (r["tx_min"] or 0))
            rx = max(0, (r["rx_max"] or 0) - (r["rx_min"] or 0))
            writer.writerow([name, r["mac"], tx, rx, round((tx + rx) * 500 / 1024 / 1024, 1)])

    elif report_type == "screentime":
        ip = request.args.get("ip", "")
        writer.writerow(["App", "Category", "Duration (min)", "Connections", "First Seen", "Last Seen"])
        if ip:
            rows = conn.execute(
                "SELECT domain, COUNT(*) as cnt, MIN(ts) as first, MAX(ts) as last FROM dns_log WHERE client_ip=? AND ts>=? GROUP BY domain ORDER BY cnt DESC",
                (ip, today),
            ).fetchall()
            for r in rows:
                svc = classify_domain(r["domain"])
                writer.writerow([svc["name"], svc["category"], round(r["cnt"] * 0.5, 1), r["cnt"], r["first"][11:19], r["last"][11:19]])

    else:
        conn.close()
        return jsonify({"error": f"Unknown report type: {report_type}"}), 400

    conn.close()
    from flask import Response
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment;filename=netsight_{report_type}_{today}.csv"},
    )


# ── Speed Test API ─────────────────────────────────────────────────────────
@app.route("/api/speedtest", methods=["POST"])
def api_speedtest():
    """Run a simple download speed test using a known file."""
    try:
        # Download test: use Cloudflare's speed test endpoint (10MB)
        import time as _time
        url = "https://speed.cloudflare.com/__down?bytes=5000000"  # 5MB
        start = _time.time()
        r = requests.get(url, timeout=30, stream=True)
        total = 0
        for chunk in r.iter_content(8192):
            total += len(chunk)
        elapsed = _time.time() - start
        download_mbps = round((total * 8) / (elapsed * 1000000), 2) if elapsed > 0 else 0

        # Upload test: POST data to Cloudflare
        upload_data = b"0" * 1000000  # 1MB
        start = _time.time()
        requests.post("https://speed.cloudflare.com/__up", data=upload_data, timeout=30)
        elapsed = _time.time() - start
        upload_mbps = round((len(upload_data) * 8) / (elapsed * 1000000), 2) if elapsed > 0 else 0

        # Ping
        lat = ping_stats.get("latency", 0)

        return jsonify({
            "ok": True,
            "download_mbps": download_mbps,
            "upload_mbps": upload_mbps,
            "latency_ms": round(lat, 1),
            "download_bytes": total,
            "timestamp": datetime.now().isoformat(),
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ── Schedules API ──────────────────────────────────────────────────────────
@app.route("/api/schedules", methods=["GET"])
def api_schedules_get():
    conn = get_db()
    rows = conn.execute("SELECT * FROM schedules ORDER BY id DESC").fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


@app.route("/api/schedules", methods=["POST"])
def api_schedules_add():
    data = request.json or {}
    pattern = data.get("domain_pattern", "").strip().lower()
    name = data.get("name", "").strip()
    service = data.get("service_name", pattern)
    start_time = data.get("start_time", "").strip()
    end_time = data.get("end_time", "").strip()
    days = data.get("days", "0,1,2,3,4,5,6")

    if not pattern:
        return jsonify({"error": "Domain pattern required"}), 400
    if not start_time or not end_time:
        return jsonify({"error": "Start and end time required"}), 400
    # Validate time format HH:MM
    import re as _re
    if not _re.match(r"^\d{2}:\d{2}$", start_time) or not _re.match(r"^\d{2}:\d{2}$", end_time):
        return jsonify({"error": "Time must be HH:MM format"}), 400

    conn = get_db()
    conn.execute(
        "INSERT INTO schedules (name, domain_pattern, service_name, start_time, end_time, days, active, created_at) VALUES (?,?,?,?,?,?,1,?)",
        (name or service, pattern, service, start_time, end_time, days, datetime.now().isoformat()),
    )
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.route("/api/schedules/<int:sched_id>", methods=["DELETE"])
def api_schedules_delete(sched_id):
    conn = get_db()
    # Also remove any active blocklist entries from this schedule
    sched = conn.execute("SELECT domain_pattern FROM schedules WHERE id=?", (sched_id,)).fetchone()
    if sched:
        conn.execute(
            "DELETE FROM blocklist WHERE domain_pattern=? AND service_name LIKE '%[schedule]%'",
            (sched["domain_pattern"],),
        )
        _active_schedules.discard(sched_id)
    conn.execute("DELETE FROM schedules WHERE id=?", (sched_id,))
    conn.commit()
    conn.close()
    reload_blocklist()
    return jsonify({"ok": True})


@app.route("/api/schedules/<int:sched_id>/toggle", methods=["POST"])
def api_schedules_toggle(sched_id):
    conn = get_db()
    conn.execute("UPDATE schedules SET active = CASE WHEN active=1 THEN 0 ELSE 1 END WHERE id=?", (sched_id,))
    # If disabling, also remove blocklist entry
    sched = conn.execute("SELECT active, domain_pattern FROM schedules WHERE id=?", (sched_id,)).fetchone()
    if sched and not sched["active"]:
        conn.execute(
            "DELETE FROM blocklist WHERE domain_pattern=? AND service_name LIKE '%[schedule]%'",
            (sched["domain_pattern"],),
        )
        _active_schedules.discard(sched_id)
    conn.commit()
    conn.close()
    reload_blocklist()
    return jsonify({"ok": True})


# ── Connection History API ──────────────────────────────────────────────────
@app.route("/api/connection_history")
def api_connection_history():
    """Hourly online/offline status for each device over the past 7 days."""
    conn = get_db()
    since = (datetime.now() - timedelta(days=7)).isoformat()

    # Get all devices
    devices = conn.execute("SELECT mac, name, custom_name, device_type FROM devices").fetchall()

    # Get bandwidth entries (each entry = device was online at that time)
    rows = conn.execute(
        "SELECT mac, ts FROM bandwidth WHERE ts>=? ORDER BY ts",
        (since,),
    ).fetchall()

    # Also get connection events
    events = conn.execute(
        "SELECT mac, ts, event_type FROM connection_events WHERE ts>=? ORDER BY ts",
        (since,),
    ).fetchall()

    conn.close()

    # Build hourly presence map per device
    # Key: mac -> {date_hour: True/False}
    presence = defaultdict(set)
    for r in rows:
        hour_key = r["ts"][:13]  # "2026-12-27T14"
        presence[r["mac"]].add(hour_key)

    # Generate all hour slots for past 7 days
    now = datetime.now()
    all_hours = []
    for h in range(7 * 24):
        t = now - timedelta(hours=h)
        all_hours.append(t.strftime("%Y-%m-%dT%H"))
    all_hours.reverse()

    result = []
    for d in devices:
        mac = d["mac"]
        name = d["custom_name"] if d["custom_name"] else d["name"]
        device_hours = presence.get(mac, set())

        # Build timeline: 1=online, 0=offline for each hour
        timeline = []
        online_hours = 0
        for h in all_hours:
            is_on = 1 if h in device_hours else 0
            timeline.append(is_on)
            online_hours += is_on

        # Daily breakdown
        daily = defaultdict(int)
        for h in all_hours:
            day = h[:10]
            if h in device_hours:
                daily[day] += 1

        result.append({
            "mac": mac,
            "name": name,
            "device_type": d["device_type"],
            "timeline": timeline,
            "hours_labels": [h[5:13] for h in all_hours],  # "12-27T14"
            "online_hours": online_hours,
            "total_hours": len(all_hours),
            "online_pct": round(online_hours / max(1, len(all_hours)) * 100, 1),
            "daily": dict(daily),
        })

    # Connection events for timeline
    event_list = [{"mac": e["mac"], "ts": e["ts"], "type": e["event_type"]} for e in events[-100:]]

    return jsonify({
        "devices": sorted(result, key=lambda x: -x["online_hours"]),
        "hours_labels": [h[5:13] for h in all_hours],
        "events": event_list,
    })


# ── Device Naming API ───────────────────────────────────────────────────────
@app.route("/api/device/rename", methods=["POST"])
def api_device_rename():
    data = request.json or {}
    mac = data.get("mac", "").strip().lower()
    new_name = data.get("name", "").strip()
    if not mac:
        return jsonify({"error": "MAC address required"}), 400
    if not new_name:
        return jsonify({"error": "Name required"}), 400
    if len(new_name) > 30:
        return jsonify({"error": "Name too long (max 30 chars)"}), 400
    conn = get_db()
    conn.execute("UPDATE devices SET custom_name=? WHERE mac=?", (new_name, mac))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.route("/api/device/rename", methods=["DELETE"])
def api_device_rename_reset():
    data = request.json or {}
    mac = data.get("mac", "").strip().lower()
    if not mac:
        return jsonify({"error": "MAC address required"}), 400
    conn = get_db()
    conn.execute("UPDATE devices SET custom_name='' WHERE mac=?", (mac,))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


# ── Settings API ────────────────────────────────────────────────────────────
@app.route("/api/settings/dashboard-password", methods=["POST"])
def api_change_dashboard_pass():
    data = request.json or {}
    new_pass = data.get("password", "")
    if len(new_pass) < 4:
        return jsonify({"error": "Password must be at least 4 characters"}), 400
    cfg = load_config()
    if not cfg:
        return jsonify({"error": "Not configured"}), 400
    cfg["dashboard_pass_hash"] = hash_password(new_pass)
    save_config(cfg)
    return jsonify({"ok": True})


@app.route("/api/interceptor/status")
@api_auth_required
def api_interceptor_status():
    try:
        from interceptor import is_interceptor_active
        return jsonify({"active": is_interceptor_active()})
    except Exception:
        return jsonify({"active": False})


@app.route("/api/interceptor/toggle", methods=["POST"])
@api_auth_required
def api_interceptor_toggle():
    data = request.json or {}
    enable = data.get("enable", False)
    try:
        # Persist setting so it survives restarts
        cfg = load_config()
        if cfg:
            cfg["interceptor_enabled"] = enable
            save_config(cfg)

        if enable:
            from interceptor import start_interceptor, is_interceptor_active
            if not is_interceptor_active():
                threading.Thread(target=start_interceptor, daemon=True).start()
            return jsonify({"ok": True, "active": True, "msg": "Interceptor starting..."})
        else:
            from interceptor import stop_interceptor
            threading.Thread(target=stop_interceptor, daemon=True).start()
            return jsonify({"ok": True, "active": False, "msg": "Interceptor stopping..."})
    except Exception as e:
        return jsonify({"ok": False, "msg": str(e)}), 500


@app.route("/api/settings/router-credentials", methods=["POST"])
def api_change_router_creds():
    data = request.json or {}
    router_ip = data.get("router_ip", "").strip()
    if not router_ip:
        return jsonify({"error": "Router IP required"}), 400
    cfg = load_config()
    if not cfg:
        return jsonify({"error": "Not configured"}), 400
    cfg["router_ip"] = router_ip
    cfg["router_user"] = data.get("router_user", "admin")
    cfg["router_pass"] = data.get("router_pass", "")
    save_config(cfg)
    return jsonify({"ok": True, "msg": "Credentials updated"})


# ── DNS Interception (force all DNS through us) ─────────────────────────────
def start_dns_interceptor():
    """Use ARP announcements to tell devices we are the DNS server.
    This supplements the DHCP setting for devices that haven't renewed."""
    def _run():
        import struct
        try:
            # Send gratuitous ARP periodically isn't needed since DHCP is configured.
            # Instead, we use pf (packet filter) to redirect any DNS going to external
            # servers back to us. This catches apps using hardcoded DNS like 8.8.8.8.
            #
            # Note: This only works for PLAIN DNS (port 53).
            # DNS-over-HTTPS (DoH) on port 443 cannot be intercepted without
            # breaking HTTPS — no router or software can do this safely.
            # DNS-over-TLS (port 853) could be blocked to force fallback to plain DNS.

            # Enable IP forwarding and set up pf rules to redirect DNS
            subprocess.run(["sysctl", "-w", "net.inet.ip.forwarding=1"], capture_output=True)

            pf_rules = """
# NetSight DNS interception
rdr pass on en0 proto udp from any to any port 53 -> 127.0.0.1 port 53
rdr pass on en0 proto tcp from any to any port 53 -> 127.0.0.1 port 53
# Block DNS-over-TLS to force plain DNS fallback
block drop quick on en0 proto tcp from any to any port 853
"""
            rules_path = "/tmp/netsight_pf.conf"
            with open(rules_path, "w") as f:
                f.write(pf_rules)

            # Load pf rules (may fail if not root or pf is managed by another tool)
            result = subprocess.run(
                ["pfctl", "-ef", rules_path],
                capture_output=True, text=True,
            )
            if result.returncode == 0:
                print("[DNS Interceptor] pf rules loaded — intercepting all DNS on network")
                print("[DNS Interceptor] Blocked port 853 (DoT) to force plain DNS")
            else:
                print(f"[DNS Interceptor] pf setup skipped: {result.stderr.strip()}")

        except Exception as e:
            print(f"[DNS Interceptor] Setup failed: {e}")

    t = threading.Thread(target=_run, daemon=True)
    t.start()


# ── Main ────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    init_db()
    reload_blocklist()

    # Set secret key from config, or generate temporary one
    cfg = load_config()
    if cfg:
        app.secret_key = cfg.get("secret_key", secrets.token_hex(32))
        # Start background services only if configured
        start_poller()
        start_dns_proxy()
        start_ping_monitor()
        start_scheduler()
        # Start network interception (ARP spoof + TLS SNI capture)
        # Only auto-start if not explicitly disabled in config
        if cfg.get("interceptor_enabled", True):
            try:
                from interceptor import start_interceptor
                start_interceptor()
            except Exception as e:
                print(f"[Interceptor] Failed to start: {e}")
                try:
                    start_dns_interceptor()
                except Exception:
                    pass
        else:
            print("[Interceptor] Disabled in config — skipping")
    else:
        app.secret_key = secrets.token_hex(32)
        print("[Setup] No config found — visit http://localhost:5555/setup to configure")

    print(f"NetSight starting on http://localhost:5555")
    app.run(host="0.0.0.0", port=5555, debug=False)
