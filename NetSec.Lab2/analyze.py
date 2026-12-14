import struct
import socket
import re
from collections import defaultdict

PCAP_FILE = "capture-7 (5).pcap"
TS_HZ = 250
TS_TOLERANCE = 20 


def parse_tcp_options(options):
    i = 0
    while i < len(options):
        kind = options[i]
        if kind == 0:
            break
        if kind == 1:
            i += 1
            continue
        if i + 1 >= len(options):
            break
        length = options[i + 1]
        if length < 2 or i + length > len(options):
            break
        if kind == 8 and length == 10:
            return struct.unpack("!II", options[i + 2:i + 10])[0]
        i += length
    return None


def read_pcap(filename):
    with open(filename, "rb") as f:
        header = f.read(24)
        magic = header[:4]
        formats = {
            b"\xd4\xc3\xb2\xa1": ("<", 1e-6),
            b"\xa1\xb2\xc3\xd4": (">", 1e-6),
            b"\x4d\x3c\xb2\xa1": ("<", 1e-9),
            b"\xa1\xb2\x3c\x4d": (">", 1e-9),
        }
        if magic not in formats:
            raise ValueError("Unsupported PCAP format")

        endian, time_scale = formats[magic]
        _, _, _, _, _, link_type = struct.unpack(endian + "HHIIII", header[4:])
        if link_type != 1:
            raise ValueError("This script expects Ethernet PCAP")

        flows = {}
        packets_by_flow = defaultdict(list)
        next_id = 0

        while True:
            packet_header = f.read(16)
            if not packet_header:
                break
            if len(packet_header) != 16:
                break

            sec, fraction, captured_len, _ = struct.unpack(endian + "IIII", packet_header)
            frame = f.read(captured_len)
            timestamp = sec + fraction * time_scale

            if len(frame) < 14:
                continue

            ether_type = struct.unpack("!H", frame[12:14])[0]
            offset = 14
            if ether_type == 0x8100 and len(frame) >= 18:
                ether_type = struct.unpack("!H", frame[16:18])[0]
                offset = 18
            if ether_type != 0x0800 or len(frame) < offset + 20:
                continue

            ip = frame[offset:]
            ip_header_len = (ip[0] & 0x0F) * 4
            if ip[9] != 6:
                continue

            total_len = struct.unpack("!H", ip[2:4])[0]
            if len(ip) < ip_header_len + 20:
                continue

            src_ip = socket.inet_ntoa(ip[12:16])
            dst_ip = socket.inet_ntoa(ip[16:20])
            tcp = ip[ip_header_len:total_len]
            src_port, dst_port, seq, ack = struct.unpack("!HHII", tcp[:12])
            tcp_header_len = (tcp[12] >> 4) * 4
            flags = tcp[13]
            options = tcp[20:tcp_header_len]
            payload = tcp[tcp_header_len:]
            tsval = parse_tcp_options(options)

            direction = (src_ip, src_port, dst_ip, dst_port)
            reverse = (dst_ip, dst_port, src_ip, src_port)
            flow_key = tuple(sorted((direction, reverse)))
            if flow_key not in flows:
                flows[flow_key] = next_id
                next_id += 1
            flow_id = flows[flow_key]

            packets_by_flow[flow_id].append({
                "time": timestamp,
                "direction": direction,
                "src_port": src_port,
                "dst_port": dst_port,
                "seq": seq,
                "flags": flags,
                "payload": payload,
                "tsval": tsval,
            })

    return packets_by_flow


def extract_requests(packets):
    """Return HTTP headers and the client's initial TCP timestamp for each flow."""
    result = {}

    for flow_id, items in packets.items():
        client_packets = [p for p in items if p["dst_port"] == 80]
        if not client_packets:
            continue

        syn_packets = [p for p in client_packets if p["flags"] & 0x02 and p["tsval"] is not None]
        if not syn_packets:
            continue
        first_syn = min(syn_packets, key=lambda p: p["time"])

        ordered = sorted(client_packets, key=lambda p: p["time"])
        raw = b"".join(p["payload"] for p in ordered)
        text = raw.decode("latin1", errors="ignore")
        headers = re.findall(
            r"(?:GET|POST|HEAD|PUT|DELETE|OPTIONS) [^\r\n]*\r\n(?:[^\r\n]*\r\n)*?\r\n",
            text,
            flags=re.IGNORECASE,
        )

        traces = []
        is_admin = False
        for header in headers:
            if re.search(r"POST /admin/login(?:\s|\?)", header, re.IGNORECASE):
                is_admin = True
            match = re.search(r"X-Trace:\s*([1-8])-([0-9a-f]{6})", header, re.IGNORECASE)
            if match:
                traces.append((int(match.group(1)), match.group(2).lower()))

        if traces or is_admin:
            result[flow_id] = {
                "time": first_syn["time"],
                "tsval": first_syn["tsval"],
                "traces": traces,
                "admin": is_admin,
            }

    return result


def signed_u32_difference(a, b):
    return ((a - b + 2**31) % 2**32) - 2**31


def main():
    packets = read_pcap(PCAP_FILE)
    flows = extract_requests(packets)

    admin_flows = [(flow_id, data) for flow_id, data in flows.items() if data["admin"]]
    if len(admin_flows) != 1:
        raise RuntimeError(f"Expected exactly one admin login flow, found {len(admin_flows)}")

    admin_id, admin = admin_flows[0]
    admin_offset = (admin["tsval"] - round(admin["time"] * TS_HZ)) % 2**32

    selected = defaultdict(list)
    print(f"Admin flow: {admin_id}")
    print(f"Admin TCP timestamp: {admin['tsval']}")
    print("\nMatching connections:")

    for flow_id, data in flows.items():
        offset = (data["tsval"] - round(data["time"] * TS_HZ)) % 2**32
        difference = signed_u32_difference(offset, admin_offset)
        if abs(difference) <= TS_TOLERANCE:
            for number, fragment in data["traces"]:
                selected[number].append((fragment, flow_id, difference))
                print(f"Stream {flow_id}: fragment {number} = {fragment}, clock difference = {difference} ticks")

    fragments = {}
    for number in range(1, 9):
        values = {item[0] for item in selected[number]}
        if len(values) != 1:
            raise RuntimeError(
                f"Fragment {number} is missing or ambiguous: {sorted(values)}. "
                "Do not submit a guessed flag."
            )
        fragments[number] = values.pop()

    token = "".join(fragments[n] for n in range(1, 9))
    print("\nFragments:")
    for number in range(1, 9):
        print(f"{number}: {fragments[number]}")
    print("\nFLAG: netsec{" + token + "}")


if __name__ == "__main__":
    main()
