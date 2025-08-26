# 4. Show only Google DNS traffic

from scapy.all import sniff, DNSQR
from collections import Counter, defaultdict
import time, re

queries = defaultdict(list)  # domain -> [timestamps]

# Trusted Google services (normal)
google_whitelist = {
    "clients1.google.com.",
    "www.google.com.",
    "lh3.google.com.",
    "lh2.l.google.com.",
    "play.google.com.",
    "accounts.google.com.",
    "ogs.google.com.",
    "clients.l.google.com."
}

# Common Google-owned domains
google_ecosystem = {
    "gstatic.com",        # images, JS, fonts
    "googleapis.com",     # API calls
    "doubleclick.net",    # ads/tracking
    "googletagservices.com",
    "googletagmanager.com",
    "youtube.com",
    "ytimg.com"
}

def classify_domain(domain):
    # Exact whitelist
    if domain in google_whitelist:
        return "✅ Normal Google"
    
    # Belongs to ecosystem
    if any(domain.endswith("." + d) or domain == d for d in google_ecosystem):
        return "ℹ️ Google Ecosystem"

    # Looks like google.com but not in whitelist
    if domain.endswith("google.com.") and domain not in google_whitelist:
        return "⚠️ Suspicious Google (Unrecognized service)"
    
    # Random-looking (entropy)
    if re.match(r'^[a-z0-9]{15,}\..+\..+$', domain):
        return "🚨 Possible malware/C2 domain"
    
    return "Other"

def dns_monitor(pkt):
    if pkt.haslayer(DNSQR):
        qname = pkt[DNSQR].qname.decode()
        now = time.time()
        queries[qname].append(now)

        # Frequency check (last 10s)
        recent = [t for t in queries[qname] if now - t < 10]
        if len(recent) > 5:
            print(f"⚠️ High-frequency query: {qname} ({len(recent)} times in 10s)")

        category = classify_domain(qname)
        print(f"{category}: {qname}")

print("Sniffing DNS traffic... Press Ctrl+C to stop")
try:
    sniff(filter="udp port 53", prn=dns_monitor, store=0)
except KeyboardInterrupt:
    print("\n=== DNS Summary ===")
    for domain, times in queries.items():
        print(f"{domain}: {len(times)} queries --> {classify_domain(domain)}")
