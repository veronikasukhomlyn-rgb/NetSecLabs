import re
import socket
import sys
import zlib
from typing import Tuple

KEY = bytes.fromhex("5f8fa92578f255e2aafe0c")  
CHALLENGE_HANDLE = 0x0030
COMMAND_HANDLE = 0x0033
STATUS_HANDLE = 0x0035

START_COUNTER = 0x02E3
UNLOCK_OPCODE = 0x01  
CONNECTIONS_TO_COMPLETE = 2

LINE_RE = re.compile(r"^NOTIFY\s+0x([0-9a-fA-F]+)\s+([0-9a-fA-F]+)\s*$")


def make_frame(opcode: int, counter: int, challenge: bytes) -> bytes:
    """Build [opcode | counter LE | challenge | CRC32 LE], then XOR with KEY."""
    if len(challenge) != 4:
        raise ValueError("Challenge must be exactly 4 bytes")
    body = bytes((opcode,)) + counter.to_bytes(2, "little") + challenge
    crc = (zlib.crc32(body) & 0xFFFFFFFF).to_bytes(4, "little")
    plain = body + crc
    if len(plain) != len(KEY):
        raise ValueError("Internal frame/key length mismatch")
    return bytes(a ^ b for a, b in zip(plain, KEY))


def decrypt_frame(frame: bytes) -> bytes:
    if len(frame) != len(KEY):
        raise ValueError(f"Expected an 11-byte frame, got {len(frame)} bytes")
    return bytes(a ^ b for a, b in zip(frame, KEY))


def read_notify_line(reader) -> Tuple[int, bytes]:
    raw = reader.readline()
    if not raw:
        raise ConnectionError("Peer closed the connection before sending NOTIFY")
    line = raw.decode("ascii", errors="replace").strip()
    match = LINE_RE.fullmatch(line)
    if not match:
        raise ValueError(f"Unexpected line from lock: {line!r}")
    handle = int(match.group(1), 16)
    value_hex = match.group(2)
    if len(value_hex) % 2:
        raise ValueError(f"NOTIFY value must contain an even number of hex digits: {value_hex!r}")
    return handle, bytes.fromhex(value_hex)


def verify_status(handle: int, frame: bytes, counter: int, challenge: bytes) -> None:
    if handle != STATUS_HANDLE:
        raise ValueError(f"Wrong status handle: 0x{handle:04x} (expected 0x{STATUS_HANDLE:04x})")
    plain = decrypt_frame(frame)
    status = plain[0]
    returned_counter = int.from_bytes(plain[1:3], "little")
    returned_challenge = plain[3:7]
    expected_crc = (zlib.crc32(plain[:7]) & 0xFFFFFFFF).to_bytes(4, "little")
    if plain[7:11] != expected_crc:
        raise ValueError(
            f"Status CRC mismatch: got {plain[7:11].hex()}, expected {expected_crc.hex()}"
        )
    if status != 0x00:
        raise ValueError(f"Lock returned non-success status 0x{status:02x}")
    if returned_counter != counter:
        raise ValueError(
            f"Status counter mismatch: got 0x{returned_counter:04x}, expected 0x{counter:04x}"
        )
    if returned_challenge != challenge:
        raise ValueError("Status challenge does not match the current connection")


def handle_connection(conn: socket.socket, peer, counter: int) -> bool:
    conn.settimeout(20)
    # makefile gives us convenient newline-delimited protocol handling.
    with conn.makefile("rwb") as stream:
        print(f"\n[+] Connection from {peer}")
        handle, challenge = read_notify_line(stream)
        print(f"[<] NOTIFY 0x{handle:04x} {challenge.hex()}")
        if handle != CHALLENGE_HANDLE:
            raise ValueError(
                f"Wrong challenge handle: 0x{handle:04x} (expected 0x{CHALLENGE_HANDLE:04x})"
            )
        if len(challenge) != 4:
            raise ValueError(f"Challenge must be 4 bytes, got {len(challenge)} bytes")

        frame = make_frame(UNLOCK_OPCODE, counter, challenge)
        out_line = f"WRITE 0x{COMMAND_HANDLE:04x} {frame.hex()}\n".encode("ascii")
        stream.write(out_line)
        stream.flush()
        print(f"[>] WRITE 0x{COMMAND_HANDLE:04x} {frame.hex()}")
        print(f"    opcode=0x{UNLOCK_OPCODE:02x}, counter=0x{counter:04x}")

        status_handle, status_frame = read_notify_line(stream)
        print(f"[<] NOTIFY 0x{status_handle:04x} {status_frame.hex()}")
        if len(status_frame) != 11:
            raise ValueError(f"Status frame must be 11 bytes, got {len(status_frame)} bytes")
        verify_status(status_handle, status_frame, counter, challenge)
        print(f"[OK] Lock accepted command; status=0x00, counter=0x{counter:04x}")
        return True


def main() -> int:
    host = sys.argv[1] if len(sys.argv) > 1 else "0.0.0.0"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 9101
    counter = START_COUNTER
    completed = 0

    print("=" * 54)
    print("BLE SMART LOCK - BLE OVER TCP")
    print("=" * 54)
    print(f"Bind address: {host}")
    print(f"TCP port:     {port}")
    print(f"Opcode:       0x{UNLOCK_OPCODE:02x} (unlock)")
    print(f"First count:  0x{counter:04x}")
    print(f"Handles:      challenge=0x{CHALLENGE_HANDLE:04x}, command=0x{COMMAND_HANDLE:04x}, status=0x{STATUS_HANDLE:04x}")
    print(f"Waiting for {CONNECTIONS_TO_COMPLETE} successful connection(s)...")

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind((host, port))
            server.listen(5)
            while completed < CONNECTIONS_TO_COMPLETE:
                conn, peer = server.accept()
                try:
                    with conn:
                        if handle_connection(conn, peer, counter):
                            completed += 1
                            counter += 1
                except Exception as exc:
                    print(f"[!] Connection failed: {exc}")
                    print("    The failed connection did not count as one of the two successes.")
            print("\n[DONE] Both lock operations were accepted.")
    except KeyboardInterrupt:
        print("\n[!] Stopped by user")
        return 130
    except OSError as exc:
        print(f"[ERROR] Cannot listen on {host}:{port}: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
