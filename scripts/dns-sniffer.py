# 2. DNS Sniffer (requires root + scapy)

from scapy.all import sniff, DNSQR

def dns_monitor(pkt):
    if pkt.haslayer(DNSQR):
        print("DNS Query:", pkt[DNSQR].qname.decode())

sniff(filter="udp port 53", prn=dns_monitor, store=0)





# -------------------------------------------------------- #

# sniff — функция из Scapy, которая перехватывает пакеты с сетевого интерфейса в реальном времени.
# DNSQR — слой DNS Query Record (часть DNS-пакета, где содержится запрос: имя домена, который ищем).


# pkt.haslayer(DNSQR) → проверяем, содержит ли пакет DNS-запрос (UDP порт 53).
# pkt[DNSQR].qname.decode() → достаём имя домена (например google.com.) из запроса и превращаем из байтов в строку.


# с помощью Scapy поймала вживую DNS-трафик → это именно то, чем занимается DPI (Deep Packet Inspection): анализ содержимого пакетов, чтобы понять, какой сервис используется (в данном случае Microsoft telemetry).