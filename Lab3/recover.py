
from scapy.all import rdpcap, Dot11CCMP

packets = rdpcap("capture-7 (3).pcap")

old_body = bytes(packets[189][Dot11CCMP].data)
new_body = bytes(packets[384][Dot11CCMP].data)

with open("expense-form.txt", "rb") as f:
    known = f.read()

print("Old body:", len(old_body))
print("New body:", len(new_body))
print("Known file:", len(known))

results = []

for offset in range(len(new_body)):
    count = min(len(known), len(new_body) - offset)

    if count < 20:
        continue

    recovered = bytes(
        old_body[offset + i] ^
        new_body[offset + i] ^
        known[i]
        for i in range(count)
    )

    printable = sum(
        32 <= b <= 126 or b in (9, 10, 13)
        for b in recovered
    ) / len(recovered)

    results.append((printable, offset, recovered))

results.sort(reverse=True, key=lambda x: x[0])

for score, offset, recovered in results[:10]:
    print("\n" + "=" * 50)
    print("Offset:", offset)
    print("Printable:", round(score * 100, 1), "%")
    print(recovered.decode("utf-8", errors="replace"))

    if b"netsec{" in recovered:
        start = recovered.find(b"netsec{")
        end = recovered.find(b"}", start)
        if end != -1:
            print("FLAG:", recovered[start:end + 1].decode())
