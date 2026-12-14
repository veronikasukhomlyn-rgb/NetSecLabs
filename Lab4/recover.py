import socketserver
import struct
import threading
import zlib

CHALLENGE_HANDLE = "0x0030"
COMMAND_HANDLE = "0x0033"
STATUS_HANDLE = "0x0035"

OPCODE_UNLOCK = 0x02
KEY = bytes.fromhex("5f53ab2578f255d625c213")
INITIAL_COUNTER = 1000  # строго більше за 738


def xor_crypt(data: bytes) -> bytes:
    return bytes(b ^ k for b, k in zip(data, KEY))


def build_unlock_frame(counter: int, challenge: bytes) -> str:
    header = struct.pack("<BH", OPCODE_UNLOCK, counter) + challenge
    crc = zlib.crc32(header) & 0xFFFFFFFF
    plain_frame = header + struct.pack("<I", crc)
    return xor_crypt(plain_frame).hex()


class BLEBridgeHandler(socketserver.StreamRequestHandler):
    def handle(self):
        while True:
            raw_line = self.rfile.readline()
            if not raw_line:
                break

            line = raw_line.decode("utf-8").strip()
            if not line:
                continue

            print(f"[<] {line}")
            parts = line.split()
            if len(parts) != 3 or parts[0] != "NOTIFY":
                continue

            handle = parts[1].lower()
            if handle == CHALLENGE_HANDLE:
                challenge = bytes.fromhex(parts[2])

                with self.server.lock:
                    self.server.counter += 1
                    current_counter = self.server.counter

                frame_hex = build_unlock_frame(current_counter, challenge)
                response = f"WRITE {COMMAND_HANDLE} {frame_hex}\n"
                print(f"[>] {response.strip()} (counter={current_counter})")

                self.wfile.write(response.encode("utf-8"))
                self.wfile.flush()

            elif handle == STATUS_HANDLE:
                plain_status = xor_crypt(bytes.fromhex(parts[2]))
                print(
                    f"[*] Status: 0x{plain_status[0]:02x} "
                    f"({'OK' if plain_status[0] == 0 else 'ERROR'})"
                )


class BLEBridgeServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True

    def __init__(self, server_address, RequestHandlerClass, start_counter: int):
        super().__init__(server_address, RequestHandlerClass)
        self.counter = start_counter
        self.lock = threading.Lock()


if __name__ == "__main__":
    HOST = "0.0.0.0"
    PORT = 9101
    with BLEBridgeServer((HOST, PORT), BLEBridgeHandler, INITIAL_COUNTER) as server:
        print(f"Listening on {HOST}:{PORT}...")
        server.serve_forever()