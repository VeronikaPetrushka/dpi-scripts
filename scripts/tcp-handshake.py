# 7. TCP packets analysis

from scapy.all import sniff, TCP, IP

def tcp_monitor(pkt):
    if pkt.haslayer(TCP) and pkt.haslayer(IP):
        flags = pkt[TCP].flags
        src = pkt[IP].src
        dst = pkt[IP].dst
        if flags == "S":   # SYN
            print(f"SYN from {src} to {dst}")
        elif flags == "SA":  # SYN-ACK
            print(f"SYN-ACK from {src} to {dst}")
        elif flags == "A":   # ACK
            print(f"ACK from {src} to {dst}")

sniff(filter="tcp", prn=tcp_monitor, store=0)