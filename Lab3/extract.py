from scapy.all import rdpcap

packets = rdpcap("capture-7 (3).pcap")

for i, pkt in enumerate(packets, start=1):
    if pkt.haslayer("Dot11"):
        dot11 = pkt.getlayer("Dot11")

        if dot11.FCfield & 0x40:
            print("Frame:", i)
            print("Transmitter:", dot11.addr2)
            print("Packet:", pkt.summary())