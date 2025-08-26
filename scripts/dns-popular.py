# 5. Count most frequent domains

from scapy.all import sniff, DNSQR
from collections import Counter

counter = Counter()

def dns_counter(pkt):
    if pkt.haslayer(DNSQR):
        qname = pkt[DNSQR].qname.decode()
        counter[qname] += 1
        if counter[qname] % 5 == 0:  # каждые 5 запросов
            print("Top domains so far:", counter.most_common(3))

sniff(filter="udp port 53", prn=dns_counter, store=0)

# run in separate terminal -> sudo tcpdump -i any udp port 53