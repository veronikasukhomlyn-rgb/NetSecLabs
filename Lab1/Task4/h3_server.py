
import asyncio
import hashlib

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3Connection, H3_ALPN
from aioquic.h3.events import HeadersReceived, DataReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated


class MyH3Server(QuicConnectionProtocol):

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        self.http = None
        self.requests = {}

    def quic_event_received(self, event):

        if isinstance(event, ProtocolNegotiated):
            self.http = H3Connection(self._quic)

        if self.http is None:
            return

        for http_event in self.http.handle_event(event):
            self.http_event_received(http_event)

    def http_event_received(self, event):

        if isinstance(event, HeadersReceived):

            headers = dict(event.headers)
            stream_id = event.stream_id

            self.requests[stream_id] = {
                "method": headers.get(b":method", b"").decode(),
                "path": headers.get(b":path", b"").decode(),
                "body": bytearray()
            }

            if event.stream_ended:
                self.process_request(stream_id)

        elif isinstance(event, DataReceived):

            stream_id = event.stream_id

            if stream_id not in self.requests:
                return

            self.requests[stream_id]["body"].extend(event.data)

            if event.stream_ended:
                self.process_request(stream_id)

    def process_request(self, stream_id):

        request = self.requests.pop(stream_id)

        method = request["method"]
        path = request["path"]
        body = bytes(request["body"])

        status = 200

        if method == "GET" and path == "/":
            response = b"HTTP/3 server works"

        elif method == "GET" and path == "/proto":
            response = b"HTTP/3"

        elif method == "POST" and path == "/hash":
            response = hashlib.sha256(body).hexdigest().encode("ascii")

        else:
            status = 404
            response = b"Not Found"

        self.http.send_headers(
            stream_id=stream_id,
            headers=[
                (b":status", str(status).encode()),
                (b"content-type", b"text/plain"),
                (b"content-length", str(len(response)).encode())
            ]
        )

        self.http.send_data(
            stream_id=stream_id,
            data=response,
            end_stream=True
        )

        self.transmit()


async def main():

    configuration = QuicConfiguration(
        is_client=False,
        alpn_protocols=H3_ALPN
    )

    configuration.load_cert_chain(
        "server.crt",
        "server.key"
    )

    await serve(
        "0.0.0.0",
        4433,
        configuration=configuration,
        create_protocol=MyH3Server
    )

    print("HTTP/3 UDP server is running!", flush=True)

    await asyncio.Event().wait()


if __name__ == "__main__":

    print("Starting HTTP/3 server...", flush=True)

    try:
        asyncio.run(main())

    except Exception as e:
        print("SERVER ERROR:", repr(e), flush=True)
        input("Press Enter to exit...")
