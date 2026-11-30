#!/usr/bin/env python3
"""
AndroidGuard - Threat Intelligence & Tracker Dataset Ingestion
Downloads, normalizes, and packages commercial tracker datasets and active malware/C2 feeds:
1. Disconnect.me Services (Commercial Trackers: Ads, Analytics, Social, Fingerprinting)
2. URLhaus (Abuse.ch) Active Malicious / C2 Domains
3. Dynamic DNS & Fast-Flux Tunneling Suffixes (Attacker Exfiltration Infrastructure)
4. Out-of-Band Exfiltration Webhook Bins

Outputs:
- datasets/trackers/threat_intelligence.json
- datasets/trackers/threat_intelligence.db (SQLite with indexed lookups)
"""

import os
import sys
import json
import sqlite3
import datetime
import urllib.request
import re

DATASETS_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "datasets", "trackers")
JSON_OUTPUT = os.path.join(DATASETS_DIR, "threat_intelligence.json")
SQLITE_OUTPUT = os.path.join(DATASETS_DIR, "threat_intelligence.db")

# Known Dynamic DNS and tunneling providers abused for data exfiltration
DYNAMIC_DNS_SUFFIXES = [
    "duckdns.org",
    "ngrok.io",
    "ngrok-free.app",
    "ngrok.app",
    "trycloudflare.com",
    "localtunnel.me",
    "loca.lt",
    "serveo.net",
    "pagekite.me",
    "dynu.net",
    "freeddns.org",
    "freedns.afraid.org",
    "mooo.com",
    "portmap.host",
    "portmap.io",
    "bore.pub",
    "playit.gg",
    "no-ip.com",
    "no-ip.org",
    "no-ip.biz",
    "zapto.org",
    "hopto.org",
    "myftp.biz",
    "myftp.org",
    "serveftp.com",
    "ddns.net",
    "bounceme.net",
]

# Out-of-band data exfiltration bins & request catchers
EXFILTRATION_BINS = [
    "webhook.site",
    "requestcatcher.com",
    "pipedream.net",
    "beeceptor.com",
    "oastify.com",
    "burpcollaborator.net",
    "interactsh.com",
    "requestbin.com",
    "hookbin.com",
]

# Suspicious non-standard ports typically associated with raw exfiltration or backdoors
SUSPICIOUS_PORTS = [
    21,    # FTP plaintext
    23,    # Telnet plaintext
    1337,  # Common backdoor / CTF
    4444,  # Metasploit default payload
    5555,  # ADB port / unauthorized access
    6667,  # IRC botnet C2
    8888,  # Plaintext proxy / debug
    9999,  # Reverse shell
    31337  # Back Orifice legacy backdoor
]

# Offline fallback seeds in case remote fetch fails
OFFLINE_TRACKER_FALLBACK = {
    "google-analytics.com": {"category": "Analytics", "entity": "Google"},
    "googletagmanager.com": {"category": "Analytics", "entity": "Google"},
    "app-measurement.com": {"category": "Analytics", "entity": "Google"},
    "adservice.google.com": {"category": "Advertising", "entity": "Google"},
    "pagead2.googlesyndication.com": {"category": "Advertising", "entity": "Google"},
    "graph.facebook.com": {"category": "Social", "entity": "Meta"},
    "facebook.net": {"category": "Advertising", "entity": "Meta"},
    "appsflyer.com": {"category": "Analytics", "entity": "AppsFlyer"},        # Source: AppsFlyer attribution portal (appsflyer.com)
    "app.appsflyer.com": {"category": "Analytics", "entity": "AppsFlyer"},
    "appsflyersdk.com": {"category": "Analytics", "entity": "AppsFlyer"},     # Source: AppsFlyer Android SDK endpoints (dev.appsflyer.com)
    "adikteev.com": {"category": "Advertising", "entity": "Adikteev"},       # Source: Adikteev mobile retargeting SDK (adikteev.com)
    "adjust.com": {"category": "Analytics", "entity": "Adjust"},
    "app.adjust.com": {"category": "Analytics", "entity": "Adjust"},
    "branch.io": {"category": "Analytics", "entity": "Branch"},
    "api.branch.io": {"category": "Analytics", "entity": "Branch"},
    "amplitude.com": {"category": "Analytics", "entity": "Amplitude"},
    "api.amplitude.com": {"category": "Analytics", "entity": "Amplitude"},
    "flurry.com": {"category": "Analytics", "entity": "Yahoo"},
    "crashlytics.com": {"category": "Analytics", "entity": "Google"},
    "inmobi.com": {"category": "Advertising", "entity": "InMobi"},
    "unityads.unity3d.com": {"category": "Advertising", "entity": "Unity Ads"},
    "unity3d.com": {"category": "Advertising", "entity": "Unity Ads"},
    "liftoff.io": {"category": "Advertising", "entity": "Liftoff Mobile"},
    "liftoff-creatives.io": {"category": "Advertising", "entity": "Liftoff Mobile"},
    "applovin.com": {"category": "Advertising", "entity": "AppLovin"},
    "chartboost.com": {"category": "Advertising", "entity": "Chartboost"},
    "vungle.com": {"category": "Advertising", "entity": "Vungle / Liftoff"},
    "mopub.com": {"category": "Advertising", "entity": "MoPub"},
    "ironsrc.com": {"category": "Advertising", "entity": "ironSource"},
    "pangle.io": {"category": "Advertising", "entity": "ByteDance Pangle"},
    "startappservice.com": {"category": "Advertising", "entity": "Start.io"},
}

# Benign public static asset, font, script-library, and media CDN domains (suffix-matched in Rule 5b)
BENIGN_CDN_DOMAINS = [
    "fonts.gstatic.com",             # Source: Google Fonts static webfont delivery
    "fonts.googleapis.com",          # Source: Google Fonts CSS API
    "www.gstatic.com",               # Source: Google static web assets CDN
    "lh3.googleusercontent.com",     # Source: Google Play / profile image CDN
    "lh4.googleusercontent.com",     # Source: Google Play / profile image CDN
    "lh5.googleusercontent.com",     # Source: Google Play / profile image CDN
    "lh6.googleusercontent.com",     # Source: Google Play / profile image CDN
    "redirector.gvt1.com",           # Source: Google Video / Play static distribution CDN
    "redirector.gvt1-cn.com",        # Source: Google Video / Play static distribution CDN
    "code.jquery.com",               # Source: OpenJS Foundation jQuery public JS CDN (releases.jquery.com)
    "cdnjs.cloudflare.com",          # Source: Cloudflare cdnjs open-source library CDN (cdnjs.com)
    "unpkg.com",                     # Source: UNPKG open-source npm static asset CDN (unpkg.com)
    "cdn.jsdelivr.net",              # Source: jsDelivr open-source JS/CSS CDN (jsdelivr.com)
    "jsdelivr.net",                  # Source: jsDelivr root CDN domain (jsdelivr.com)
    "ssl-images-amazon.com",         # Source: Amazon CloudFront static product/cover image CDN
    "nflxso.net",                    # Source: Netflix static box-art & media image CDN (netflix.com)
]

OFFLINE_MALWARE_FALLBACK = [
    "evil-c2-server.duckdns.org",
    "stealer-exfil.ngrok.io",
    "malicious-payload-drop.xyz",
    "botnet-controller.ru",
    "data-harvest.top",
]

def fetch_disconnect_trackers() -> dict:
    """Fetches and normalizes Disconnect.me tracker domain catalog."""
    url = "https://raw.githubusercontent.com/disconnectme/disconnect-tracking-protection/master/services.json"
    print(f"[*] Fetching commercial trackers from Disconnect.me ({url})...")
    trackers = {}
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "AndroidGuard-Auditor/1.0"})
        with urllib.request.urlopen(req, timeout=12) as resp:
            data = json.loads(resp.read().decode("utf-8"))

        categories = data.get("categories", {})
        for cat_name, entity_list in categories.items():
            for entity_obj in entity_list:
                for entity_name, url_mapping in entity_obj.items():
                    for main_url, domain_list in url_mapping.items():
                        for domain in domain_list:
                            clean_domain = domain.strip().lower()
                            if clean_domain:
                                trackers[clean_domain] = {
                                    "category": cat_name,
                                    "entity": entity_name
                                }
        print(f"[+] Successfully normalized {len(trackers)} commercial tracker domains from Disconnect.me.")
    except Exception as e:
        print(f"[!] Warning: Failed to fetch Disconnect.me live feed ({e}). Using offline baseline.")
        trackers = OFFLINE_TRACKER_FALLBACK.copy()

    # Ensure core mobile ad SDK domains are always present
    for dom, meta in OFFLINE_TRACKER_FALLBACK.items():
        if dom not in trackers:
            trackers[dom] = meta

    return trackers


def fetch_easyprivacy_trackers(existing_trackers: dict) -> list:
    """Fetches and normalizes EasyPrivacy tracker domains not already in Disconnect.me."""
    url = "https://v.firebog.net/hosts/Easyprivacy.txt"
    print(f"[*] Fetching EasyPrivacy tracker domains ({url})...")
    ep_domains = []
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "AndroidGuard-Auditor/1.0"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            content = resp.read().decode("utf-8", errors="ignore")

        for line in content.splitlines():
            line = line.strip().lower()
            if not line or line.startswith(("#", "!")):
                continue
            if "." in line and not line.startswith(".") and line not in existing_trackers:
                ep_domains.append(line)

        ep_domains = sorted(set(ep_domains))
        print(f"[+] Successfully parsed {len(ep_domains)} additional tracker domains from EasyPrivacy.")
    except Exception as e:
        print(f"[!] Warning: Failed to fetch EasyPrivacy feed ({e}). Using minimal baseline.")
        ep_domains = ["et.nytimes.com", "metrics.icloud.com", "pixel.advertising.com"]

    return ep_domains


def fetch_urlhaus_malware() -> list:
    """Fetches active malware and C2 domains from URLhaus community filter."""
    url = "https://raw.githubusercontent.com/curbengh/urlhaus-filter/master/urlhaus-filter-domains.txt"
    print(f"[*] Fetching active malware/C2 domains from URLhaus ({url})...")
    malware_domains = []
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "AndroidGuard-Auditor/1.0"})
        with urllib.request.urlopen(req, timeout=12) as resp:
            content = resp.read().decode("utf-8", errors="ignore")

        for line in content.splitlines():
            line = line.strip().lower()
            if not line or line.startswith("#"):
                continue
            # Basic validation for domain/hostname
            if "." in line and not line.startswith("."):
                malware_domains.append(line)

        print(f"[+] Successfully parsed {len(malware_domains)} active malware C2 domains from URLhaus.")
    except Exception as e:
        print(f"[!] Warning: Failed to fetch URLhaus feed ({e}). Using offline baseline.")
        malware_domains = OFFLINE_MALWARE_FALLBACK.copy()

    return malware_domains


def build_sqlite_database(data: dict, db_path: str):
    """Builds an optimized SQLite database with B-tree indexes for instant lookups."""
    if os.path.exists(db_path):
        os.remove(db_path)

    conn = sqlite3.connect(db_path)
    cur = conn.cursor()

    # 1. Trackers table
    cur.execute("""
        CREATE TABLE trackers (
            domain TEXT PRIMARY KEY,
            category TEXT NOT NULL,
            entity TEXT NOT NULL
        )
    """)
    cur.execute("CREATE INDEX idx_trackers_domain ON trackers(domain)")

    tracker_rows = [
        (domain, info["category"], info["entity"])
        for domain, info in data["trackers"].items()
    ]
    cur.executemany("INSERT OR REPLACE INTO trackers VALUES (?, ?, ?)", tracker_rows)

    # 2. EasyPrivacy additional trackers table
    cur.execute("""
        CREATE TABLE easyprivacy_trackers (
            domain TEXT PRIMARY KEY
        )
    """)
    cur.execute("CREATE INDEX idx_easyprivacy_domain ON easyprivacy_trackers(domain)")
    ep_rows = [(d,) for d in data.get("easyprivacy_domains", [])]
    cur.executemany("INSERT OR IGNORE INTO easyprivacy_trackers VALUES (?)", ep_rows)

    # 3. Malware C2 table
    cur.execute("""
        CREATE TABLE malware_c2 (
            domain TEXT PRIMARY KEY
        )
    """)
    cur.execute("CREATE INDEX idx_malware_domain ON malware_c2(domain)")

    malware_rows = [(d,) for d in data["malware_c2_domains"]]
    cur.executemany("INSERT OR IGNORE INTO malware_c2 VALUES (?)", malware_rows)

    # 4. Dynamic DNS table
    cur.execute("""
        CREATE TABLE dynamic_dns (
            suffix TEXT PRIMARY KEY
        )
    """)
    ddns_rows = [(s,) for s in data["dynamic_dns_suffixes"]]
    cur.executemany("INSERT OR REPLACE INTO dynamic_dns VALUES (?)", ddns_rows)

    # 5. Benign static CDNs table
    cur.execute("""
        CREATE TABLE benign_cdns (
            domain TEXT PRIMARY KEY
        )
    """)
    cdn_rows = [(c,) for c in data.get("benign_cdn_domains", [])]
    cur.executemany("INSERT OR REPLACE INTO benign_cdns VALUES (?)", cdn_rows)

    # 6. Metadata table
    cur.execute("""
        CREATE TABLE metadata (
            key TEXT PRIMARY KEY,
            value TEXT
        )
    """)
    cur.execute("INSERT INTO metadata VALUES ('version', ?)", (data["version"],))
    cur.execute("INSERT INTO metadata VALUES ('generated_at', ?)", (data["generated_at"],))
    cur.execute("INSERT INTO metadata VALUES ('tracker_count', ?)", (str(len(tracker_rows)),))
    cur.execute("INSERT INTO metadata VALUES ('malware_count', ?)", (str(len(malware_rows)),))

    conn.commit()
    conn.close()
    print(f"[+] SQLite database successfully built: {db_path} ({os.path.getsize(db_path) / 1024 / 1024:.2f} MB)")


def main():
    os.makedirs(DATASETS_DIR, exist_ok=True)

    print("==================================================================")
    print(" AndroidGuard Threat Intelligence & Tracker Normalization Pipeline")
    print("==================================================================")

    trackers = fetch_disconnect_trackers()
    easyprivacy_domains = fetch_easyprivacy_trackers(trackers)
    malware_domains = fetch_urlhaus_malware()

    payload = {
        "version": "1.3.0",
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "metadata": {
            "tracker_count": len(trackers),
            "easyprivacy_count": len(easyprivacy_domains),
            "benign_cdn_count": len(BENIGN_CDN_DOMAINS),
            "malware_domain_count": len(malware_domains),
            "dynamic_dns_count": len(DYNAMIC_DNS_SUFFIXES),
            "exfiltration_bin_count": len(EXFILTRATION_BINS),
        },
        "trackers": trackers,
        "easyprivacy_domains": easyprivacy_domains,
        "benign_cdn_domains": BENIGN_CDN_DOMAINS,
        "dynamic_dns_suffixes": DYNAMIC_DNS_SUFFIXES,
        "exfiltration_bins": EXFILTRATION_BINS,
        "suspicious_ports": SUSPICIOUS_PORTS,
        "malware_c2_domains": malware_domains,
    }

    # Write compact JSON payload (optimal for on-device Android asset footprint)
    print(f"[*] Writing compact JSON payload to {JSON_OUTPUT}...")
    with open(JSON_OUTPUT, "w", encoding="utf-8") as f:
        json.dump(payload, f, separators=(",", ":"))
    print(f"[+] JSON output saved: {JSON_OUTPUT} ({os.path.getsize(JSON_OUTPUT) / 1024 / 1024:.2f} MB)")

    # Sync directly to Android App assets if directory exists
    android_asset = os.path.join(os.path.dirname(DATASETS_DIR), "..", "android_app", "app", "src", "main", "assets", "threat_intelligence.json")
    android_asset = os.path.abspath(android_asset)
    if os.path.exists(os.path.dirname(android_asset)):
        import shutil
        shutil.copyfile(JSON_OUTPUT, android_asset)
        print(f"[+] Synced asset to Android App: {android_asset}")

    # Build SQLite indexed database
    print(f"[*] Generating indexed SQLite threat database...")
    build_sqlite_database(payload, SQLITE_OUTPUT)

    print("\n[✓] Threat Intelligence ingestion completed successfully!")


if __name__ == "__main__":
    main()
