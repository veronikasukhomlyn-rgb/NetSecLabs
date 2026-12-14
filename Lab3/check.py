
from scapy.all import rdpcap, Dot11, Dot11CCMP

pcap = "capture-7 (3).pcap"
packets = rdpcap(pcap)

target = "f0:18:98:b3:ea:c5"

print("FRAME | PN | LENGTH | RETRY")
print("-" * 50)

for number, pkt in enumerate(packets, start=1):

    if not pkt.haslayer(Dot11CCMP):
        continue

    wifi = pkt[Dot11]
    ccmp = pkt[Dot11CCMP]

    if wifi.addr2 != target:
        continue

    try:
        pn_bytes = bytes([
            ccmp.PN0,
            ccmp.PN1,
            ccmp.PN2,
            ccmp.PN3,
            ccmp.PN4,
            ccmp.PN5
        ])

        pn = int.from_bytes(pn_bytes, "little")

        print(
            number,
            "|", pn,
            "|", len(bytes(ccmp)),
            "|", bool(wifi.FCfield & 0x08)
        )

    except Exception as e:
        print("Error in frame", number, e)

print("\nDetails of frames 190 and 385:")

for number in [190, 385]:
    if number <= len(packets):
        pkt = packets[number - 1]
        if pkt.haslayer(Dot11CCMP):
            print("\nFRAME", number)
            print(pkt[Dot11CCMP].show(dump=True))
