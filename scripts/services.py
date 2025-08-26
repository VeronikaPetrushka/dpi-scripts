# 6. Check what services are used by Slack / Telegram / Chrome

from scapy.all import sniff, DNSQR

def dns_apps(pkt):
    if pkt.haslayer(DNSQR):
        qname = pkt[DNSQR].qname.decode()
        if any(app in qname for app in ["slack", "telegram", "facebook", "microsoft"]):
            print("App-related DNS:", qname)

sniff(filter="udp port 53", prn=dns_apps, store=0)