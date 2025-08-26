# 1. Access log parser (Nginx/Apache)

from collections import Counter
from scapy.all import rdpcap, IP

packets = rdpcap("/Users/veronika/Desktop/test.pcapng")

ips = []
for pkt in packets:
    if IP in pkt:
        ips.append(pkt[IP].src)

print("Top 5 source IPs:", Counter(ips).most_common(5))